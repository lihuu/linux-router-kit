use anyhow::{Context, Result};
use base64::Engine;
use fancy_regex::Regex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// 1x1 transparent GIF (43 bytes).
pub const TINY_GIF_BYTES: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRule {
    pub kind: DnsRuleKind,
    pub pattern: String,
    pub policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectKind {
    Empty200,
    NoContent204,
    Dict200,
    Array200,
    TinyGif200,
}

#[derive(Debug, Clone)]
pub enum UrlRewriteAction {
    Reject(RejectKind),
    Redirect { status: u16, target: String },
    RewriteUrl { replacement: String },
}

#[derive(Debug, Clone)]
pub struct UrlRewriteRule {
    pub pattern: Regex,
    pub pattern_raw: String,
    pub action: UrlRewriteAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteStage {
    HttpRequest,
    HttpResponse,
}

#[derive(Debug, Clone)]
pub struct BodyRewriteRule {
    pub stage: RewriteStage,
    pub url_pattern: Regex,
    pub url_pattern_raw: String,
    pub search_pattern: Regex,
    pub search_pattern_raw: String,
    pub replacement: String,
}

#[derive(Debug, Clone)]
pub struct MapLocalRule {
    pub url_pattern: Regex,
    pub url_pattern_raw: String,
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ScriptRule {
    pub name: String,
    pub stage: RewriteStage,
    pub url_pattern: Regex,
    pub url_pattern_raw: String,
    pub requires_body: bool,
    pub binary_body_mode: bool,
    pub max_size: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub script_path: String,
    pub script_source: String,
    pub argument: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub module_names: Vec<String>,
    pub mitm_hostnames: Vec<String>,
    pub dns_rules: Vec<DnsRule>,
    pub url_rewrites: Vec<UrlRewriteRule>,
    pub body_rewrites: Vec<BodyRewriteRule>,
    pub map_locals: Vec<MapLocalRule>,
    pub scripts: Vec<ScriptRule>,
    pub warnings: Vec<String>,
}

impl RuleSet {
    pub fn load_paths(paths: &[PathBuf]) -> Result<Self> {
        let mut merged = RuleSet::default();
        let mut files = Vec::new();
        for p in paths {
            if p.is_dir() {
                for entry in std::fs::read_dir(p)
                    .with_context(|| format!("failed to read module dir {}", p.display()))?
                {
                    let entry = entry?;
                    let fp = entry.path();
                    if fp.is_file() && is_module_ext(&fp) {
                        files.push(fp);
                    }
                }
            } else {
                files.push(p.clone());
            }
        }
        files.sort();
        for file in files {
            let one = Self::from_file(&file)?;
            merged.merge(one);
        }
        Ok(merged)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read module file {}", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Ok(Self::parse_str(&text, base_dir))
    }

    pub fn parse_str(input: &str, base_dir: &Path) -> Self {
        let mut rs = RuleSet::default();
        let mut section = String::new();
        let mut default_args: HashMap<String, String> = HashMap::new();

        for (lineno, raw_line) in input.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(meta) = line.strip_prefix("#!") {
                if let Some(name) = meta.strip_prefix("name=") {
                    rs.module_names.push(name.trim().to_string());
                } else if let Some(args) = meta.strip_prefix("arguments=") {
                    for pair in split_csv_respecting_quotes(args) {
                        if let Some((k, v)) = pair.split_once(':') {
                            default_args.insert(k.trim().to_string(), v.trim().to_string());
                        }
                    }
                }
                continue;
            }
            if line.starts_with('#') || line.starts_with("//") || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }

            match section.as_str() {
                "mitm" => parse_mitm_line(line, &mut rs),
                "rule" => parse_rule_line(line, &mut rs),
                "url rewrite" | "rewrite_local" => {
                    parse_url_rewrite_or_qx_line(line, lineno + 1, base_dir, &mut rs)
                }
                "body rewrite" => parse_body_rewrite_line(line, lineno + 1, &mut rs),
                "map local" => parse_map_local_line(line, lineno + 1, base_dir, &mut rs),
                "script" => parse_script_line(line, lineno + 1, base_dir, &default_args, &mut rs),
                _ => {}
            }
        }
        rs
    }

    pub fn merge(&mut self, other: RuleSet) {
        self.module_names.extend(other.module_names);
        self.mitm_hostnames.extend(other.mitm_hostnames);
        self.dns_rules.extend(other.dns_rules);
        self.url_rewrites.extend(other.url_rewrites);
        self.body_rewrites.extend(other.body_rewrites);
        self.map_locals.extend(other.map_locals);
        self.scripts.extend(other.scripts);
        self.warnings.extend(other.warnings);
    }

    pub fn has_response_rules_for(&self, url: &str) -> bool {
        self.body_rewrites.iter().any(|r| {
            r.stage == RewriteStage::HttpResponse && r.url_pattern.is_match(url).unwrap_or(false)
        }) || self.scripts.iter().any(|s| {
            s.stage == RewriteStage::HttpResponse && s.url_pattern.is_match(url).unwrap_or(false)
        })
    }

    pub fn has_binary_response_script_for(&self, url: &str) -> bool {
        self.scripts.iter().any(|s| {
            s.stage == RewriteStage::HttpResponse
                && s.binary_body_mode
                && s.url_pattern.is_match(url).unwrap_or(false)
        })
    }
}

fn is_module_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("sgmodule" | "plugin" | "conf" | "list")
    )
}

fn parse_mitm_line(line: &str, rs: &mut RuleSet) {
    let Some((k, v)) = line.split_once('=') else {
        return;
    };
    if !k.trim().eq_ignore_ascii_case("hostname") {
        return;
    }
    let val = v
        .trim()
        .trim_start_matches("%APPEND%")
        .trim_start_matches("%INSERT%")
        .trim();
    for item in val.split(',') {
        let host = item.trim().trim_matches('"').trim_matches('\'');
        if !host.is_empty() {
            rs.mitm_hostnames.push(host.to_string());
        }
    }
}

fn parse_rule_line(line: &str, rs: &mut RuleSet) {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 3 {
        return;
    }
    let kind = match parts[0].to_ascii_uppercase().as_str() {
        "DOMAIN" | "HOST" => DnsRuleKind::Domain,
        "DOMAIN-SUFFIX" | "HOST-SUFFIX" => DnsRuleKind::DomainSuffix,
        "DOMAIN-KEYWORD" | "HOST-KEYWORD" => DnsRuleKind::DomainKeyword,
        _ => return,
    };
    let pattern = parts[1].to_ascii_lowercase();
    let policy = parts[2].to_ascii_uppercase();
    if !pattern.is_empty() && policy.starts_with("REJECT") {
        rs.dns_rules.push(DnsRule {
            kind,
            pattern,
            policy,
        });
    }
}

fn parse_url_rewrite_or_qx_line(line: &str, lineno: usize, base_dir: &Path, rs: &mut RuleSet) {
    let tokens = split_shell_tokens(line);
    if tokens.len() < 3 {
        rs.warnings
            .push(format!("line {lineno}: invalid URL rewrite syntax: {line}"));
        return;
    }

    // Quantumult X syntax: <regex> url <action> [args...]
    if tokens[1].eq_ignore_ascii_case("url") {
        let pat_raw = &tokens[0];
        let Ok(pat) = Regex::new(pat_raw) else {
            rs.warnings
                .push(format!("line {lineno}: invalid regex `{pat_raw}`"));
            return;
        };
        let action_kw = tokens[2].to_ascii_lowercase();
        match action_kw.as_str() {
            "reject" | "reject-200" => rs.url_rewrites.push(UrlRewriteRule {
                pattern: pat,
                pattern_raw: pat_raw.clone(),
                action: UrlRewriteAction::Reject(RejectKind::Empty200),
            }),
            "reject-204" | "reject-no-drop" => rs.url_rewrites.push(UrlRewriteRule {
                pattern: pat,
                pattern_raw: pat_raw.clone(),
                action: UrlRewriteAction::Reject(RejectKind::NoContent204),
            }),
            "reject-dict" => rs.url_rewrites.push(UrlRewriteRule {
                pattern: pat,
                pattern_raw: pat_raw.clone(),
                action: UrlRewriteAction::Reject(RejectKind::Dict200),
            }),
            "reject-array" => rs.url_rewrites.push(UrlRewriteRule {
                pattern: pat,
                pattern_raw: pat_raw.clone(),
                action: UrlRewriteAction::Reject(RejectKind::Array200),
            }),
            "reject-tinygif" | "reject-img" => rs.url_rewrites.push(UrlRewriteRule {
                pattern: pat,
                pattern_raw: pat_raw.clone(),
                action: UrlRewriteAction::Reject(RejectKind::TinyGif200),
            }),
            "302" | "307" if tokens.len() >= 4 => {
                let status = if action_kw == "307" { 307 } else { 302 };
                rs.url_rewrites.push(UrlRewriteRule {
                    pattern: pat,
                    pattern_raw: pat_raw.clone(),
                    action: UrlRewriteAction::Redirect {
                        status,
                        target: tokens[3].clone(),
                    },
                });
            }
            "response-body" if tokens.len() >= 5 => {
                let search_raw = &tokens[3];
                let replace_idx =
                    if tokens.len() >= 6 && tokens[4].eq_ignore_ascii_case("response-body") {
                        5
                    } else {
                        4
                    };
                if let Some(replace) = tokens.get(replace_idx) {
                    if let Ok(search_re) = Regex::new(search_raw) {
                        rs.body_rewrites.push(BodyRewriteRule {
                            stage: RewriteStage::HttpResponse,
                            url_pattern: pat,
                            url_pattern_raw: pat_raw.clone(),
                            search_pattern: search_re,
                            search_pattern_raw: search_raw.clone(),
                            replacement: replace.clone(),
                        });
                    } else {
                        rs.warnings.push(format!(
                            "line {lineno}: invalid body search regex `{search_raw}`"
                        ));
                    }
                }
            }
            "script-response-body"
            | "script-request-body"
            | "script-response-header"
            | "script-request-header"
                if tokens.len() >= 4 =>
            {
                let stage = if action_kw.contains("request") {
                    RewriteStage::HttpRequest
                } else {
                    RewriteStage::HttpResponse
                };
                let requires_body = action_kw.ends_with("body");
                let script_path = tokens[3].clone();
                match load_script_source(&script_path, base_dir) {
                    Ok(source) => rs.scripts.push(ScriptRule {
                        name: format!("qx-line-{lineno}"),
                        stage,
                        url_pattern: pat,
                        url_pattern_raw: pat_raw.clone(),
                        requires_body,
                        binary_body_mode: false,
                        max_size: None,
                        timeout_ms: None,
                        script_path,
                        script_source: source,
                        argument: String::new(),
                    }),
                    Err(e) => rs.warnings.push(format!("line {lineno}: {e}")),
                }
            }
            _ => {
                rs.warnings.push(format!(
                    "line {lineno}: unsupported QX rewrite action `{}`",
                    tokens[2]
                ));
            }
        }
        return;
    }

    // Surge syntax: <regex> <replacement> <type>
    let pat_raw = &tokens[0];
    let replacement = &tokens[1];
    let rtype = tokens[2].to_ascii_lowercase();
    let Ok(pat) = Regex::new(pat_raw) else {
        rs.warnings
            .push(format!("line {lineno}: invalid regex `{pat_raw}`"));
        return;
    };

    let action = match rtype.as_str() {
        "reject" | "reject-200" => UrlRewriteAction::Reject(RejectKind::Empty200),
        "reject-204" => UrlRewriteAction::Reject(RejectKind::NoContent204),
        "reject-dict" => UrlRewriteAction::Reject(RejectKind::Dict200),
        "reject-array" => UrlRewriteAction::Reject(RejectKind::Array200),
        "reject-tinygif" | "reject-img" => UrlRewriteAction::Reject(RejectKind::TinyGif200),
        "302" => UrlRewriteAction::Redirect {
            status: 302,
            target: replacement.clone(),
        },
        "307" => UrlRewriteAction::Redirect {
            status: 307,
            target: replacement.clone(),
        },
        "header" => UrlRewriteAction::RewriteUrl {
            replacement: replacement.clone(),
        },
        other => {
            rs.warnings.push(format!(
                "line {lineno}: unsupported URL Rewrite type `{other}`"
            ));
            return;
        }
    };

    rs.url_rewrites.push(UrlRewriteRule {
        pattern: pat,
        pattern_raw: pat_raw.clone(),
        action,
    });
}

fn parse_body_rewrite_line(line: &str, lineno: usize, rs: &mut RuleSet) {
    let tokens = split_shell_tokens(line);
    if tokens.len() < 4 {
        rs.warnings.push(format!(
            "line {lineno}: invalid Body Rewrite syntax: {line}"
        ));
        return;
    }
    let stage = match tokens[0].to_ascii_lowercase().as_str() {
        "http-response" => RewriteStage::HttpResponse,
        "http-request" => RewriteStage::HttpRequest,
        other => {
            rs.warnings.push(format!(
                "line {lineno}: unsupported Body Rewrite stage `{other}`"
            ));
            return;
        }
    };
    let Ok(url_pattern) = Regex::new(&tokens[1]) else {
        rs.warnings
            .push(format!("line {lineno}: invalid URL regex `{}`", tokens[1]));
        return;
    };
    let Ok(search_pattern) = Regex::new(&tokens[2]) else {
        rs.warnings.push(format!(
            "line {lineno}: invalid search regex `{}`",
            tokens[2]
        ));
        return;
    };
    rs.body_rewrites.push(BodyRewriteRule {
        stage,
        url_pattern,
        url_pattern_raw: tokens[1].clone(),
        search_pattern,
        search_pattern_raw: tokens[2].clone(),
        replacement: tokens[3].clone(),
    });
}

fn parse_map_local_line(line: &str, lineno: usize, base_dir: &Path, rs: &mut RuleSet) {
    let tokens = split_shell_tokens(line);
    if tokens.is_empty() {
        return;
    }
    let Ok(url_pattern) = Regex::new(&tokens[0]) else {
        rs.warnings.push(format!(
            "line {lineno}: invalid Map Local regex `{}`",
            tokens[0]
        ));
        return;
    };
    let mut data_type = "text".to_string();
    let mut data_val = String::new();
    let mut status = 200u16;
    for tok in &tokens[1..] {
        if let Some((k, v)) = tok.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "data-type" => data_type = v.trim().to_ascii_lowercase(),
                "data" => data_val = v.to_string(),
                "status-code" => {
                    if let Ok(code) = v.trim().parse::<u16>() {
                        status = code;
                    }
                }
                _ => {}
            }
        }
    }

    let (content_type, body) = match data_type.as_str() {
        "tiny-gif" => ("image/gif".to_string(), TINY_GIF_BYTES.to_vec()),
        "json" => (
            "application/json; charset=utf-8".to_string(),
            data_val.into_bytes(),
        ),
        "base64" => match base64::engine::general_purpose::STANDARD.decode(data_val.trim()) {
            Ok(b) => ("application/octet-stream".to_string(), b),
            Err(e) => {
                rs.warnings
                    .push(format!("line {lineno}: invalid Map Local base64 data: {e}"));
                return;
            }
        },
        "file" => {
            let p = resolve_path(&data_val, base_dir);
            match std::fs::read(&p) {
                Ok(b) => ("application/octet-stream".to_string(), b),
                Err(e) => {
                    rs.warnings.push(format!(
                        "line {lineno}: failed to read Map Local file {}: {e}",
                        p.display()
                    ));
                    return;
                }
            }
        }
        _ => (
            "text/plain; charset=utf-8".to_string(),
            data_val.into_bytes(),
        ),
    };

    rs.map_locals.push(MapLocalRule {
        url_pattern,
        url_pattern_raw: tokens[0].clone(),
        status,
        content_type,
        body,
    });
}

fn parse_script_line(
    line: &str,
    lineno: usize,
    base_dir: &Path,
    default_args: &HashMap<String, String>,
    rs: &mut RuleSet,
) {
    let Some((name_part, kv_part)) = line.split_once('=') else {
        rs.warnings
            .push(format!("line {lineno}: invalid Script line: {line}"));
        return;
    };
    let name = name_part.trim().to_string();
    let mut kv: HashMap<String, String> = HashMap::new();
    for pair in split_csv_respecting_quotes(kv_part) {
        if let Some((k, v)) = pair.split_once('=') {
            let val = unquote(v.trim());
            kv.insert(k.trim().to_ascii_lowercase(), val);
        }
    }

    let stage = match kv.get("type").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("http-response") => RewriteStage::HttpResponse,
        Some("http-request") => RewriteStage::HttpRequest,
        Some(other) => {
            rs.warnings.push(format!(
                "line {lineno}: skipping unsupported script type `{other}`"
            ));
            return;
        }
        None => {
            rs.warnings
                .push(format!("line {lineno}: script `{name}` missing `type=`"));
            return;
        }
    };

    let Some(pat_raw) = kv.get("pattern") else {
        rs.warnings
            .push(format!("line {lineno}: script `{name}` missing `pattern=`"));
        return;
    };
    let Ok(url_pattern) = Regex::new(pat_raw) else {
        rs.warnings
            .push(format!("line {lineno}: invalid script pattern `{pat_raw}`"));
        return;
    };

    let Some(script_path) = kv.get("script-path").cloned() else {
        rs.warnings.push(format!(
            "line {lineno}: script `{name}` missing `script-path=`"
        ));
        return;
    };
    let script_source = match load_script_source(&script_path, base_dir) {
        Ok(s) => s,
        Err(e) => {
            rs.warnings.push(format!("line {lineno}: {e}"));
            return;
        }
    };

    let requires_body = kv
        .get("requires-body")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let binary_body_mode = kv
        .get("binary-body-mode")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let max_size = kv.get("max-size").and_then(|v| v.parse::<usize>().ok());
    let timeout_ms = kv.get("timeout").and_then(|v| {
        let n = v.parse::<u64>().ok()?;
        // Surge timeout is in seconds if small (e.g. 5 or 10), milliseconds if >= 50.
        Some(if n < 50 { n * 1000 } else { n })
    });

    let mut argument = kv.get("argument").cloned().unwrap_or_default();
    if argument.is_empty()
        && let Some(arg_val) = default_args.get(&name)
    {
        argument = arg_val.clone();
    }

    rs.scripts.push(ScriptRule {
        name,
        stage,
        url_pattern,
        url_pattern_raw: pat_raw.clone(),
        requires_body,
        binary_body_mode,
        max_size,
        timeout_ms,
        script_path,
        script_source,
        argument,
    });
}

fn load_script_source(script_path: &str, base_dir: &Path) -> Result<String> {
    if script_path.starts_with("http://") || script_path.starts_with("https://") {
        // Offline-first router design: check local cache file next to module by basename before failing.
        if let Some(fname) = script_path
            .rsplit('/')
            .next()
            .and_then(|s| s.split(['?', '#']).next())
            .filter(|s| !s.is_empty() && !s.contains(".."))
        {
            let local_candidate = base_dir.join("scripts").join(fname);
            if local_candidate.exists() {
                return std::fs::read_to_string(&local_candidate).with_context(|| {
                    format!("failed to read cached script {}", local_candidate.display())
                });
            }
        }
        anyhow::bail!(
            "remote script-path `{script_path}` requires local file (or cached scripts/<name> beside module)"
        );
    }
    let resolved = resolve_path(script_path, base_dir);
    std::fs::read_to_string(&resolved)
        .with_context(|| format!("failed to read script file {}", resolved.display()))
}

fn resolve_path(raw: &str, base_dir: &Path) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

pub fn expand_regex_captures(template: &str, caps: &fancy_regex::Captures<'_, str>) -> String {
    let mut out = String::with_capacity(template.len());
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            let mut idx = 0usize;
            while j < chars.len() && chars[j].is_ascii_digit() {
                idx = idx * 10 + (chars[j] as usize - '0' as usize);
                j += 1;
            }
            if let Some(m) = caps.get(idx) {
                out.push_str(m.as_str());
            }
            i = j;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn split_csv_respecting_quotes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            cur.push(ch);
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            cur.push(ch);
            quote = Some(ch);
        } else if ch == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn split_shell_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut has_token = false;
    for ch in s.chars() {
        if escaped {
            if ch != '"' && ch != '\'' && ch != '\\' {
                cur.push('\\');
            }
            cur.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            // Preserve regex backslashes outside quotes, and keep regex escapes inside quotes.
            if quote.is_none() {
                cur.push(ch);
                has_token = true;
            } else {
                escaped = true;
            }
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            has_token = true;
        } else if ch.is_whitespace() {
            if has_token {
                out.push(std::mem::take(&mut cur));
                has_token = false;
            }
        } else {
            cur.push(ch);
            has_token = true;
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> String {
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_surge_sgmodule_and_qx_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let script_path = tmp.path().join("feed.js");
        std::fs::write(
            &script_path,
            "let obj = JSON.parse($response.body); $done({body: JSON.stringify(obj)});",
        )
        .unwrap();

        let sg = r#"
#!name=Demo Adblock
#!desc=Test module

[Rule]
DOMAIN,ads.example.com,REJECT
DOMAIN-SUFFIX,tracker.example.net,REJECT-TINYGIF
DOMAIN-KEYWORD,adservice,REJECT

[MITM]
hostname = %APPEND% api.example.com, -pay.example.com, *.wildcard.example.com

[URL Rewrite]
^https://api\.example\.com/v1/splash - reject-dict
^https://api\.example\.com/v1/pixel - reject-tinygif
^https://api\.example\.com/old/(.*)$ https://api.example.com/new/$1 302
^https://api\.example\.com/html url response-body "<div class=\"ad\">.*?</div>" response-body ""

[Body Rewrite]
http-response ^https://api\.example\.com/page "<script>ad\(\)</script>" ""

[Script]
feed_clean = type=http-response,pattern=^https://api\.example\.com/v1/feed,requires-body=1,timeout=100,script-path=feed.js,argument="mode=strict,limit=5"
"#;

        let rs = RuleSet::parse_str(sg, tmp.path());
        assert_eq!(rs.module_names, vec!["Demo Adblock"]);
        assert_eq!(rs.dns_rules.len(), 3);
        assert_eq!(
            rs.mitm_hostnames,
            vec![
                "api.example.com",
                "-pay.example.com",
                "*.wildcard.example.com"
            ]
        );
        assert_eq!(rs.url_rewrites.len(), 3);
        assert_eq!(rs.body_rewrites.len(), 2);
        assert_eq!(rs.scripts.len(), 1);
        assert_eq!(rs.scripts[0].argument, "mode=strict,limit=5");
        assert!(rs.has_response_rules_for("https://api.example.com/v1/feed"));
        assert!(!rs.has_response_rules_for("https://api.example.com/v1/other"));
    }

    #[test]
    fn expand_captures_works() {
        let re = Regex::new(r"^https://a\.com/item/(\d+)/(\w+)$").unwrap();
        let caps = re.captures("https://a.com/item/42/foo").unwrap().unwrap();
        let out = expand_regex_captures("https://b.com/$2?id=$1", &caps);
        assert_eq!(out, "https://b.com/foo?id=42");
    }
}
