use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use lrk_mitm::ca;
use lrk_mitm::capture::{FlowStore, serve_inspect};
use lrk_mitm::config::{ClientAllowlist, Config, DomainAllowlist};
use lrk_mitm::dae_export::{ExportProto, describe_modules, export_dae_rules};
use lrk_mitm::ingress::serve_unified;
use lrk_mitm::js_engine::{PersistentStore, validate_script_syntax};
use lrk_mitm::proxy::SharedProxyState;
use lrk_mitm::rules::RuleSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "lrk-mitm",
    version,
    about = "Optional high-performance Rust MITM rewrite & ad-blocking proxy for linux-router-kit"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the unified HTTP/HTTPS + SOCKS5 MITM proxy server
    Serve {
        /// Path to TOML config file
        #[arg(long)]
        config: Option<PathBuf>,

        /// Listen address (overrides config)
        #[arg(long)]
        listen: Option<SocketAddr>,

        /// Directory storing ca.crt and ca.key (0600)
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Initialize Root CA automatically if missing in ca_dir
        #[arg(long)]
        auto_init_ca: bool,

        /// Allowed client IP or CIDR (repeatable; defaults to loopback only)
        #[arg(long = "allow-ip")]
        allow_ips: Vec<String>,

        /// Allowed target domain for MITM (repeatable; merged with [MITM] hostname)
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,

        /// Allow wildcard [MITM] hostnames like *.example.com (disabled by default for safety)
        #[arg(long)]
        allow_wildcard: bool,

        /// .sgmodule / .plugin / .conf module files or directories (repeatable)
        #[arg(long = "module")]
        modules: Vec<PathBuf>,

        /// Max body size in bytes to buffer for rewrite (larger responses stream directly)
        #[arg(long)]
        max_body_bytes: Option<usize>,

        /// QuickJS script execution timeout in milliseconds
        #[arg(long)]
        js_timeout_ms: Option<u64>,

        /// Path to $persistentStore JSON file
        #[arg(long)]
        store_path: Option<PathBuf>,

        /// Loopback address for the in-memory HTTP flow inspect API (e.g. 127.0.0.1:8889)
        #[arg(long)]
        inspect_listen: Option<SocketAddr>,

        /// Start with in-memory flow capture enabled immediately
        #[arg(long)]
        capture: bool,
    },

    /// Manage the local Root CA (init, info, destroy)
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },

    /// Parse .sgmodule/.plugin modules and export DAE DNS reject + mitm_local routing rules
    ExportDae {
        /// .sgmodule / .plugin / .conf files or directories
        #[arg(long = "module")]
        modules: Vec<PathBuf>,

        /// Allowed client IP/CIDR for DAE sip(...) filter
        #[arg(long = "allow-ip")]
        allow_ips: Vec<String>,

        /// Additional target domains for DAE mitm_local routing
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,

        /// Listen address of lrk-mitm for DAE node definition
        #[arg(long, default_value = "127.0.0.1:8888")]
        listen: SocketAddr,

        /// Proxy protocol for DAE node URL
        #[arg(long, value_enum, default_value_t = CliProto::Socks5)]
        proto: CliProto,

        /// Include wildcard [MITM] hostnames (skipped by default for safety)
        #[arg(long)]
        allow_wildcard: bool,

        /// Output format
        #[arg(long, value_enum, default_value_t = ExportFormat::Snippet)]
        format: ExportFormat,

        /// Write output to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Emit a versioned JSON structural description of parsed modules (no DAE syntax)
    Describe {
        /// .sgmodule / .plugin / .conf files or directories
        #[arg(long = "module")]
        modules: Vec<PathBuf>,

        /// Additional target domains merged with module [MITM] hostnames
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,

        /// Include wildcard [MITM] hostnames (skipped by default for safety)
        #[arg(long)]
        allow_wildcard: bool,

        /// Write JSON output to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Validate config, .sgmodule regexes, and QuickJS script syntax
    Validate {
        #[arg(long)]
        config: Option<PathBuf>,

        #[arg(long = "module")]
        modules: Vec<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum CaAction {
    /// Generate a new ECDSA P-256 Root CA (ca.crt + 0600 ca.key)
    Init {
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        #[arg(long, default_value = "Linux Router Kit Local MITM CA")]
        common_name: String,

        /// Overwrite existing CA files
        #[arg(long)]
        force: bool,
    },

    /// Inspect the local Root CA certificate and key permissions
    Info {
        #[arg(long)]
        ca_dir: Option<PathBuf>,
    },

    /// Securely delete ca.crt and ca.key from ca_dir
    Destroy {
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Confirm permanent removal of CA key and certificate
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProto {
    Socks5,
    Http,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Snippet,
    Json,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Ca { action } => handle_ca(action),
        Commands::ExportDae {
            modules,
            allow_ips,
            allow_domains,
            listen,
            proto,
            allow_wildcard,
            format,
            out,
        } => {
            let rules = RuleSet::load_paths(&modules)?;
            for w in &rules.warnings {
                eprintln!("WARN: {w}");
            }
            let p = match proto {
                CliProto::Socks5 => ExportProto::Socks5,
                CliProto::Http => ExportProto::Http,
            };
            let exported = export_dae_rules(
                &rules,
                &allow_ips,
                &allow_domains,
                listen,
                p,
                allow_wildcard,
            );
            let rendered = match format {
                ExportFormat::Snippet => exported.render_snippet(),
                ExportFormat::Json => serde_json::to_string_pretty(&exported)?,
            };
            if let Some(out_path) = out {
                std::fs::write(&out_path, rendered)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        Commands::Describe {
            modules,
            allow_domains,
            allow_wildcard,
            out,
        } => {
            let rules = RuleSet::load_paths(&modules)?;
            let desc = describe_modules(&rules, &allow_domains, allow_wildcard);
            let rendered = serde_json::to_string_pretty(&desc)?;
            if let Some(out_path) = out {
                std::fs::write(&out_path, rendered)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        Commands::Validate { config, modules } => {
            let mut cfg = if let Some(p) = config {
                Config::from_toml_file(&p)?
            } else {
                Config::default()
            };
            if !modules.is_empty() {
                cfg.modules = modules;
            }
            let _nets = cfg.parsed_allowed_clients()?;
            let rules = RuleSet::load_paths(&cfg.modules)?;
            for w in &rules.warnings {
                eprintln!("WARN: {w}");
            }
            for s in &rules.scripts {
                validate_script_syntax(Path::new(&s.script_path), &s.script_source)?;
            }
            let mut domain_patterns = cfg.allowed_domains.clone();
            domain_patterns.extend(rules.mitm_hostnames.clone());
            let (_domains, skipped_wildcards) =
                DomainAllowlist::from_patterns(&domain_patterns, cfg.allow_wildcard_mitm);
            for w in skipped_wildcards {
                eprintln!("WARN: wildcard MITM hostname `{w}` skipped (allow_wildcard_mitm=false)");
            }
            println!(
                "OK: modules={} dns_rules={} url_rewrites={} body_rewrites={} map_locals={} scripts={} warnings={}",
                rules.module_names.len(),
                rules.dns_rules.len(),
                rules.url_rewrites.len(),
                rules.body_rewrites.len(),
                rules.map_locals.len(),
                rules.scripts.len(),
                rules.warnings.len(),
            );
            Ok(())
        }
        Commands::Serve {
            config,
            listen,
            ca_dir,
            auto_init_ca,
            allow_ips,
            allow_domains,
            allow_wildcard,
            modules,
            max_body_bytes,
            js_timeout_ms,
            store_path,
            inspect_listen,
            capture,
        } => {
            let mut cfg = if let Some(p) = config {
                Config::from_toml_file(&p)?
            } else {
                Config::default()
            };
            if let Some(l) = listen {
                cfg.listen = l;
            }
            if let Some(d) = ca_dir {
                cfg.ca_dir = d;
            }
            if !allow_ips.is_empty() {
                cfg.allowed_clients = allow_ips;
            }
            if !allow_domains.is_empty() {
                cfg.allowed_domains.extend(allow_domains);
            }
            if allow_wildcard {
                cfg.allow_wildcard_mitm = true;
            }
            if !modules.is_empty() {
                cfg.modules.extend(modules);
            }
            if let Some(m) = max_body_bytes {
                cfg.max_body_bytes = m;
            }
            if let Some(t) = js_timeout_ms {
                cfg.js_timeout_ms = t;
            }
            if let Some(s) = store_path {
                cfg.store_path = s;
            }
            if let Some(il) = inspect_listen {
                cfg.inspect_listen = Some(il);
            }
            if capture {
                cfg.capture_enabled = true;
            }

            if let Some(il) = cfg.inspect_listen
                && !il.ip().is_loopback()
            {
                anyhow::bail!(
                    "inspect_listen ({il}) must bind to loopback only (127.0.0.1 or ::1)"
                );
            }

            if auto_init_ca {
                let info = ca::ensure_ca(&cfg.ca_dir, "Linux Router Kit Local MITM CA")?;
                tracing::info!(
                    cert = %info.cert_path.display(),
                    fp = %info.sha256_fingerprint,
                    "Root CA ready"
                );
            }
            let authority = ca::load_authority(&cfg.ca_dir, 1024)?;
            let client_nets = cfg.parsed_allowed_clients()?;
            let rules = RuleSet::load_paths(&cfg.modules)?;
            for w in &rules.warnings {
                tracing::warn!(warning = %w, "module parse warning");
            }

            let mut domain_patterns = cfg.allowed_domains.clone();
            domain_patterns.extend(rules.mitm_hostnames.clone());
            let (domain_allowlist, skipped) =
                DomainAllowlist::from_patterns(&domain_patterns, cfg.allow_wildcard_mitm);
            for w in skipped {
                tracing::warn!(hostname = %w, "skipped wildcard [MITM] hostname (pass --allow-wildcard to opt in)");
            }
            if domain_allowlist.is_empty() {
                tracing::warn!(
                    "no MITM target domains configured; all TLS connections will be tunneled without interception"
                );
            }

            let store = PersistentStore::load_or_new(cfg.store_path.clone());
            let flow_store = Arc::new(FlowStore::new(cfg.capture_enabled, cfg.capture_capacity));
            let state = Arc::new(SharedProxyState {
                rules: Arc::new(rules),
                client_allowlist: Arc::new(ClientAllowlist::new(client_nets)),
                domain_allowlist: Arc::new(domain_allowlist),
                store,
                max_body_bytes: cfg.max_body_bytes,
                js_timeout_ms: cfg.js_timeout_ms,
                js_memory_limit_bytes: cfg.js_memory_limit_bytes,
                trust_loopback_ingress: true,
                flow_store: Arc::clone(&flow_store),
            });

            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            if let Some(il) = cfg.inspect_listen {
                let mut inspect_rx = shutdown_rx.clone();
                let fs_clone = Arc::clone(&flow_store);
                tokio::spawn(async move {
                    if let Err(e) = serve_inspect(
                        il,
                        fs_clone,
                        async move {
                            while !*inspect_rx.borrow() {
                                if inspect_rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        },
                        None,
                    )
                    .await
                    {
                        tracing::error!(error = %e, "inspect API exited");
                    }
                });
            }

            let mut proxy_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("received shutdown signal");
                let _ = shutdown_tx.send(true);
            });

            serve_unified(
                cfg.listen,
                authority,
                state,
                async move {
                    while !*proxy_rx.borrow() {
                        if proxy_rx.changed().await.is_err() {
                            break;
                        }
                    }
                },
                None,
            )
            .await
        }
    }
}

fn handle_ca(action: CaAction) -> Result<()> {
    match action {
        CaAction::Init {
            ca_dir,
            common_name,
            force,
        } => {
            let dir = ca_dir.unwrap_or_else(lrk_mitm::config::default_ca_dir);
            let info = ca::init_ca(&dir, &common_name, force)?;
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }
        CaAction::Info { ca_dir } => {
            let dir = ca_dir.unwrap_or_else(lrk_mitm::config::default_ca_dir);
            let info = ca::ca_info(&dir)?;
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }
        CaAction::Destroy { ca_dir, yes } => {
            if !yes {
                anyhow::bail!("refusing to destroy Root CA without --yes");
            }
            let dir = ca_dir.unwrap_or_else(lrk_mitm::config::default_ca_dir);
            ca::destroy_ca(&dir)?;
            println!("destroyed CA in {}", dir.display());
            Ok(())
        }
    }
}
