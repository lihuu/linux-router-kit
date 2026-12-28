use crate::rules::{DnsRuleKind, RuleSet};
use ipnet::IpNet;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ModuleDescriptor {
    pub schema_version: u32,
    pub module_names: Vec<String>,
    pub exact_domains: Vec<String>,
    pub wildcard_suffixes: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub skipped_wildcards: Vec<String>,
    pub dns_reject_domains: Vec<String>,
    pub dns_reject_suffixes: Vec<String>,
    pub dns_reject_keywords: Vec<String>,
    pub script_paths: Vec<String>,
    pub unsupported_items: Vec<String>,
}

/// Produces a versioned, DAE-syntax-free structural description of parsed MITM
/// modules so the Go orchestrator can assemble DAE configuration unidirectionally.
pub fn describe_modules(
    rules: &RuleSet,
    extra_domains: &[String],
    allow_wildcard: bool,
) -> ModuleDescriptor {
    let mut dns_domains = Vec::new();
    let mut dns_suffixes = Vec::new();
    let mut dns_keywords = Vec::new();
    for r in &rules.dns_rules {
        match r.kind {
            DnsRuleKind::Domain => dns_domains.push(r.pattern.clone()),
            DnsRuleKind::DomainSuffix => dns_suffixes.push(r.pattern.clone()),
            DnsRuleKind::DomainKeyword => dns_keywords.push(r.pattern.clone()),
        }
    }
    dedup_sorted(&mut dns_domains);
    dedup_sorted(&mut dns_suffixes);
    dedup_sorted(&mut dns_keywords);

    let mut exact = Vec::new();
    let mut wildcards = Vec::new();
    let mut excluded = Vec::new();
    let mut skipped_wildcards = Vec::new();

    for raw in rules.mitm_hostnames.iter().chain(extra_domains.iter()) {
        let item = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if item.is_empty() {
            continue;
        }
        if let Some(exc) = item.strip_prefix('-') {
            let exc = exc.trim().trim_start_matches("*.").to_string();
            if !exc.is_empty() {
                excluded.push(exc);
            }
            continue;
        }
        if item.starts_with("*.") || item.starts_with('.') || item == "*" {
            let suffix = item
                .trim_start_matches('*')
                .trim_start_matches('.')
                .to_string();
            if allow_wildcard && !suffix.is_empty() {
                wildcards.push(suffix);
            } else {
                skipped_wildcards.push(item);
            }
            continue;
        }
        exact.push(item);
    }

    dedup_sorted(&mut exact);
    dedup_sorted(&mut wildcards);
    dedup_sorted(&mut excluded);
    dedup_sorted(&mut skipped_wildcards);
    exact.retain(|d| !excluded.contains(d));

    let mut script_paths: Vec<String> = rules.scripts.iter().map(|s| s.script_path.clone()).collect();
    dedup_sorted(&mut script_paths);

    let mut unsupported_items = rules.warnings.clone();
    for w in &skipped_wildcards {
        unsupported_items.push(format!("wildcard_skipped:{w}"));
    }

    ModuleDescriptor {
        schema_version: 1,
        module_names: rules.module_names.clone(),
        exact_domains: exact,
        wildcard_suffixes: wildcards,
        excluded_domains: excluded,
        skipped_wildcards,
        dns_reject_domains: dns_domains,
        dns_reject_suffixes: dns_suffixes,
        dns_reject_keywords: dns_keywords,
        script_paths,
        unsupported_items,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportProto {
    Socks5,
    Http,
}

#[derive(Debug, Clone, Serialize)]
pub struct DaeExport {
    pub node_name: String,
    pub node_url: String,
    pub allowed_clients: Vec<String>,
    pub dns_reject_domains: Vec<String>,
    pub dns_reject_suffixes: Vec<String>,
    pub dns_reject_keywords: Vec<String>,
    pub mitm_exact_domains: Vec<String>,
    pub mitm_wildcard_domains: Vec<String>,
    pub mitm_excluded_domains: Vec<String>,
    pub skipped_wildcards: Vec<String>,
    pub dns_routing_lines: Vec<String>,
    pub routing_lines: Vec<String>,
    pub has_lan_clients: bool,
}

pub fn export_dae_rules(
    rules: &RuleSet,
    allowed_clients: &[String],
    extra_domains: &[String],
    listen: SocketAddr,
    proto: ExportProto,
    allow_wildcard: bool,
) -> DaeExport {
    let scheme = match proto {
        ExportProto::Socks5 => "socks5",
        ExportProto::Http => "http",
    };
    let node_name = "mitm_local".to_string();
    let node_url = format!("{scheme}://{listen}");

    let mut dns_domains = Vec::new();
    let mut dns_suffixes = Vec::new();
    let mut dns_keywords = Vec::new();
    for r in &rules.dns_rules {
        match r.kind {
            DnsRuleKind::Domain => dns_domains.push(r.pattern.clone()),
            DnsRuleKind::DomainSuffix => dns_suffixes.push(r.pattern.clone()),
            DnsRuleKind::DomainKeyword => dns_keywords.push(r.pattern.clone()),
        }
    }
    dedup_sorted(&mut dns_domains);
    dedup_sorted(&mut dns_suffixes);
    dedup_sorted(&mut dns_keywords);

    let mut dns_routing_lines = Vec::new();
    for chunk in dns_domains.chunks(20) {
        let args = chunk
            .iter()
            .map(|d| format!("full: {d}"))
            .collect::<Vec<_>>()
            .join(", ");
        dns_routing_lines.push(format!("qname({args}) -> reject"));
    }
    for chunk in dns_suffixes.chunks(20) {
        let args = chunk
            .iter()
            .map(|d| format!("suffix: {d}"))
            .collect::<Vec<_>>()
            .join(", ");
        dns_routing_lines.push(format!("qname({args}) -> reject"));
    }
    for chunk in dns_keywords.chunks(20) {
        let args = chunk
            .iter()
            .map(|d| format!("keyword: {d}"))
            .collect::<Vec<_>>()
            .join(", ");
        dns_routing_lines.push(format!("qname({args}) -> reject"));
    }

    let mut exact = Vec::new();
    let mut wildcards = Vec::new();
    let mut excluded = Vec::new();
    let mut skipped_wildcards = Vec::new();

    for raw in rules.mitm_hostnames.iter().chain(extra_domains.iter()) {
        let item = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if item.is_empty() {
            continue;
        }
        if let Some(exc) = item.strip_prefix('-') {
            let exc = exc.trim().trim_start_matches("*.").to_string();
            if !exc.is_empty() {
                excluded.push(exc);
            }
            continue;
        }
        if item.starts_with("*.") || item.starts_with('.') || item == "*" {
            let suffix = item
                .trim_start_matches('*')
                .trim_start_matches('.')
                .to_string();
            if allow_wildcard && !suffix.is_empty() {
                wildcards.push(suffix);
            } else {
                skipped_wildcards.push(item);
            }
            continue;
        }
        exact.push(item);
    }

    dedup_sorted(&mut exact);
    dedup_sorted(&mut wildcards);
    dedup_sorted(&mut excluded);
    dedup_sorted(&mut skipped_wildcards);

    // Strip any excluded exact domains from exact list too.
    exact.retain(|d| !excluded.contains(d));

    let mut sip_list: Vec<String> = Vec::new();
    for raw in allowed_clients {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_loopback_entry(trimmed) {
            continue;
        }
        let normalized = if let Ok(net) = trimmed.parse::<IpNet>() {
            let truncated = net.trunc();
            truncated.to_string()
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            ip.to_string()
        } else {
            trimmed.to_string()
        };
        if !sip_list.contains(&normalized) {
            sip_list.push(normalized);
        }
    }
    let has_lan_clients = !sip_list.is_empty();
    let sip_expr = sip_list.join(", ");

    let mut routing_lines = Vec::new();
    if has_lan_clients && (!exact.is_empty() || !wildcards.is_empty()) {
        if !excluded.is_empty() {
            let ex_expr = excluded
                .iter()
                .map(|d| format!("full: {d}"))
                .collect::<Vec<_>>()
                .join(", ");
            routing_lines.push(format!("domain({ex_expr}) -> direct"));
        }
        for chunk in exact.chunks(20) {
            let dom_expr = chunk
                .iter()
                .map(|d| format!("full: {d}"))
                .collect::<Vec<_>>()
                .join(", ");
            routing_lines.push(format!(
                "sip({sip_expr}) && domain({dom_expr}) -> {node_name}"
            ));
        }
        for chunk in wildcards.chunks(20) {
            let dom_expr = chunk
                .iter()
                .map(|d| format!("suffix: {d}"))
                .collect::<Vec<_>>()
                .join(", ");
            routing_lines.push(format!(
                "sip({sip_expr}) && domain({dom_expr}) -> {node_name}"
            ));
        }
    }

    DaeExport {
        node_name,
        node_url,
        allowed_clients: sip_list,
        dns_reject_domains: dns_domains,
        dns_reject_suffixes: dns_suffixes,
        dns_reject_keywords: dns_keywords,
        mitm_exact_domains: exact,
        mitm_wildcard_domains: wildcards,
        mitm_excluded_domains: excluded,
        skipped_wildcards,
        dns_routing_lines,
        routing_lines,
        has_lan_clients,
    }
}

fn is_loopback_entry(s: &str) -> bool {
    if let Ok(net) = s.parse::<IpNet>() {
        return net.addr().is_loopback();
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

impl DaeExport {
    pub fn render_snippet(&self) -> String {
        let mut out = String::new();
        out.push_str("# Generated by lrk-mitm export-dae\n");
        if !self.skipped_wildcards.is_empty() {
            out.push_str("# WARNING: skipped wildcard [MITM] hostnames (pass --allow-wildcard to override):\n");
            for w in &self.skipped_wildcards {
                out.push_str(&format!("#   - {w}\n"));
            }
        }
        out.push_str("\nnode {\n");
        out.push_str(&format!("  {}: '{}'\n", self.node_name, self.node_url));
        out.push_str("}\n\n");

        out.push_str("group {\n");
        out.push_str(&format!("  {} {{\n", self.node_name));
        out.push_str(&format!("    filter: name({})\n", self.node_name));
        out.push_str("    policy: fixed(0)\n");
        out.push_str("  }\n");
        out.push_str("}\n\n");

        out.push_str("# Merge into dns.routing.request {\n");
        for line in &self.dns_routing_lines {
            out.push_str(&format!("#   {line}\n"));
        }
        if self.dns_routing_lines.is_empty() {
            out.push_str("#   (no [Rule] REJECT rules found)\n");
        }
        out.push_str("# }\n\n");

        out.push_str("# Merge into top-level routing {\n");
        for line in &self.routing_lines {
            out.push_str(&format!("  {line}\n"));
        }
        if self.routing_lines.is_empty() {
            if !self.has_lan_clients {
                out.push_str(
                    "  # (no non-loopback LAN client IPs configured in allowed_clients)\n",
                );
            } else {
                out.push_str("  # (no exact [MITM] hostnames found)\n");
            }
        }
        out.push_str("# }\n");
        out
    }
}

fn dedup_sorted(v: &mut Vec<String>) {
    v.sort();
    v.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn exports_dns_reject_and_strict_mitm_routing() {
        let sg = r#"
[Rule]
DOMAIN,ad.example.com,REJECT
DOMAIN-SUFFIX,track.example.net,REJECT
DOMAIN-KEYWORD,adstat,REJECT

[MITM]
hostname = %APPEND% api.example.com, -pay.example.com, *.cdn.example.com
"#;
        let rs = RuleSet::parse_str(sg, Path::new("."));
        let exp = export_dae_rules(
            &rs,
            &["127.0.0.1/32".to_string(), "192.168.2.10".to_string()],
            &["extra.example.com".to_string()],
            "127.0.0.1:8888".parse().unwrap(),
            ExportProto::Socks5,
            false,
        );
        assert!(exp.has_lan_clients);
        assert_eq!(exp.allowed_clients, vec!["192.168.2.10"]);
        assert_eq!(exp.skipped_wildcards, vec!["*.cdn.example.com"]);
        assert_eq!(
            exp.mitm_exact_domains,
            vec!["api.example.com", "extra.example.com"]
        );
        assert_eq!(
            exp.dns_routing_lines,
            vec![
                "qname(full: ad.example.com) -> reject",
                "qname(suffix: track.example.net) -> reject",
                "qname(keyword: adstat) -> reject",
            ]
        );
        assert_eq!(
            exp.routing_lines,
            vec![
                "domain(full: pay.example.com) -> direct",
                "sip(192.168.2.10) && domain(full: api.example.com, full: extra.example.com) -> mitm_local",
            ]
        );
        assert!(exp.render_snippet().contains("filter: name(mitm_local)"));
    }

    #[test]
    fn exports_dual_stack_ipv6_clients_and_filters_loopback() {
        let sg = r#"
[MITM]
hostname = %APPEND% api.example.com
"#;
        let rs = RuleSet::parse_str(sg, Path::new("."));
        let exp = export_dae_rules(
            &rs,
            &[
                "127.0.0.1/32".to_string(),
                "::1/128".to_string(),
                "::1".to_string(),
                "192.168.2.10/32".to_string(),
                "fd00::10/128".to_string(),
                "2001:db8:1::1/64".to_string(),
                "fd00::10/128".to_string(),
            ],
            &[],
            "127.0.0.1:8888".parse().unwrap(),
            ExportProto::Socks5,
            false,
        );
        assert!(exp.has_lan_clients);
        assert_eq!(
            exp.allowed_clients,
            vec!["192.168.2.10/32", "fd00::10/128", "2001:db8:1::/64"]
        );
        assert_eq!(
            exp.routing_lines,
            vec![
                "sip(192.168.2.10/32, fd00::10/128, 2001:db8:1::/64) && domain(full: api.example.com) -> mitm_local",
            ]
        );
    }

    #[test]
    fn describe_modules_matches_export_semantics_without_dae_statements() {
        let sg = r#"
#!name=Semantic Parity Module
[Rule]
DOMAIN,ad.example.com,REJECT
DOMAIN-SUFFIX,track.example.net,REJECT
DOMAIN-KEYWORD,adstat,REJECT

[MITM]
hostname = %APPEND% api.example.com, -pay.example.com, *.cdn.example.com

[URL Rewrite]
invalid-line
"#;
        let rs = RuleSet::parse_str(sg, Path::new("."));
        let desc = describe_modules(&rs, &["extra.example.com".to_string()], false);
        let exp = export_dae_rules(
            &rs,
            &["192.168.2.10".to_string()],
            &["extra.example.com".to_string()],
            "127.0.0.1:8888".parse().unwrap(),
            ExportProto::Socks5,
            false,
        );

        assert_eq!(desc.schema_version, 1);
        assert_eq!(desc.module_names, vec!["Semantic Parity Module"]);
        assert_eq!(desc.exact_domains, exp.mitm_exact_domains);
        assert_eq!(desc.wildcard_suffixes, exp.mitm_wildcard_domains);
        assert_eq!(desc.excluded_domains, exp.mitm_excluded_domains);
        assert_eq!(desc.skipped_wildcards, exp.skipped_wildcards);
        assert_eq!(desc.dns_reject_domains, exp.dns_reject_domains);
        assert_eq!(desc.dns_reject_suffixes, exp.dns_reject_suffixes);
        assert_eq!(desc.dns_reject_keywords, exp.dns_reject_keywords);
        assert!(desc.unsupported_items.iter().any(|w| w.contains("wildcard_skipped:*.cdn.example.com")));
        assert!(desc.unsupported_items.iter().any(|w| w.contains("invalid URL rewrite syntax")));
    }
}
