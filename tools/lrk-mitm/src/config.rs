use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_JS_TIMEOUT_MS: u64 = 100;
pub const DEFAULT_JS_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_CAPTURE_CAPACITY: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub listen: SocketAddr,
    pub ca_dir: PathBuf,
    pub allowed_clients: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub allow_wildcard_mitm: bool,
    pub max_body_bytes: usize,
    pub js_timeout_ms: u64,
    pub js_memory_limit_bytes: usize,
    pub modules: Vec<PathBuf>,
    pub store_path: PathBuf,
    pub upstream_proxy: Option<String>,
    pub inspect_listen: Option<SocketAddr>,
    pub capture_enabled: bool,
    pub capture_capacity: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8888".parse().expect("valid default listen addr"),
            ca_dir: default_ca_dir(),
            allowed_clients: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            allowed_domains: Vec::new(),
            allow_wildcard_mitm: false,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            js_timeout_ms: DEFAULT_JS_TIMEOUT_MS,
            js_memory_limit_bytes: DEFAULT_JS_MEMORY_LIMIT_BYTES,
            modules: Vec::new(),
            store_path: default_store_path(),
            upstream_proxy: None,
            inspect_listen: None,
            capture_enabled: false,
            capture_capacity: DEFAULT_CAPTURE_CAPACITY,
        }
    }
}

impl Config {
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn parsed_allowed_clients(&self) -> Result<Vec<IpNet>> {
        let mut nets = Vec::with_capacity(self.allowed_clients.len());
        for raw in &self.allowed_clients {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                nets.push(net);
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                nets.push(IpNet::from(ip));
            } else {
                anyhow::bail!("invalid allowed_clients entry: {trimmed}");
            }
        }
        Ok(nets)
    }
}

pub fn default_ca_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".local/share/lrk-mitm/ca");
        return p;
    }
    PathBuf::from("/var/lib/lrk-mitm/ca")
}

pub fn default_store_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/lrk-mitm/persistent_store.json");
    }
    PathBuf::from("/var/lib/lrk-mitm/persistent_store.json")
}

#[derive(Debug, Clone)]
pub struct ClientAllowlist {
    nets: Vec<IpNet>,
}

impl ClientAllowlist {
    pub fn new(nets: Vec<IpNet>) -> Self {
        Self { nets }
    }

    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        if self.nets.is_empty() {
            return ip.is_loopback();
        }
        self.nets.iter().any(|net| net.contains(&ip))
    }
}

#[derive(Debug, Clone, Default)]
pub struct DomainAllowlist {
    exact: Vec<String>,
    suffixes: Vec<String>,
    excludes: Vec<String>,
    allow_wildcard: bool,
}

impl DomainAllowlist {
    pub fn from_patterns<I, S>(patterns: I, allow_wildcard: bool) -> (Self, Vec<String>)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = Self {
            allow_wildcard,
            ..Default::default()
        };
        let mut skipped_wildcards = Vec::new();
        for pat in patterns {
            let p = pat.as_ref().trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if let Some(exc) = p.strip_prefix('-') {
                let exc = exc.trim().trim_start_matches("*.").to_string();
                if !exc.is_empty() {
                    out.excludes.push(exc);
                }
                continue;
            }
            if p.starts_with("*.") || p.starts_with('.') {
                let suffix = p
                    .trim_start_matches('*')
                    .trim_start_matches('.')
                    .to_string();
                if suffix.is_empty() {
                    continue;
                }
                if allow_wildcard {
                    out.suffixes.push(suffix);
                } else {
                    skipped_wildcards.push(p);
                }
                continue;
            }
            if p == "*" {
                skipped_wildcards.push(p);
                continue;
            }
            out.exact.push(p);
        }
        out.exact.sort();
        out.exact.dedup();
        out.suffixes.sort();
        out.suffixes.dedup();
        out.excludes.sort();
        out.excludes.dedup();
        (out, skipped_wildcards)
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffixes.is_empty()
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = host
            .split(':')
            .next()
            .unwrap_or(&host)
            .trim_matches(|c| c == '[' || c == ']');
        if host.is_empty() {
            return false;
        }
        if self
            .excludes
            .iter()
            .any(|ex| host == ex || host.ends_with(&format!(".{ex}")))
        {
            return false;
        }
        if self.exact.iter().any(|e| e == host) {
            return true;
        }
        if self.allow_wildcard {
            return self
                .suffixes
                .iter()
                .any(|s| host == s || host.ends_with(&format!(".{s}")));
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_allowlist_blocks_wildcards_by_default() {
        let (list, skipped) = DomainAllowlist::from_patterns(
            ["api.example.com", "*.cdn.example.com", "-skip.example.com"],
            false,
        );
        assert!(list.matches("api.example.com"));
        assert!(!list.matches("v1.cdn.example.com"));
        assert!(!list.matches("skip.example.com"));
        assert_eq!(skipped, vec!["*.cdn.example.com".to_string()]);
    }

    #[test]
    fn domain_allowlist_allows_wildcards_when_opted_in() {
        let (list, skipped) =
            DomainAllowlist::from_patterns(["*.example.com", "-auth.example.com"], true);
        assert!(skipped.is_empty());
        assert!(list.matches("api.example.com"));
        assert!(!list.matches("auth.example.com"));
    }

    #[test]
    fn client_allowlist_checks_cidr_and_loopback() {
        let list = ClientAllowlist::new(vec![
            "127.0.0.1/32".parse().unwrap(),
            "10.77.0.10/32".parse().unwrap(),
        ]);
        assert!(list.is_allowed("127.0.0.1".parse().unwrap()));
        assert!(list.is_allowed("10.77.0.10".parse().unwrap()));
        assert!(!list.is_allowed("10.77.0.11".parse().unwrap()));
    }
}
