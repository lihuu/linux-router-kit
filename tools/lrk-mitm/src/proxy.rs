use crate::capture::{FlowStore, MAX_CAPTURE_PEEK_BYTES, NewFlow};
use crate::codec::{
    CollectedBody, ContentEncoding, collect_body_bounded, decode_body, encode_body,
    is_rewritable_content_type, parse_content_encoding, parse_content_length,
};
use crate::config::{ClientAllowlist, DomainAllowlist};
use crate::js_engine::{
    JsRequestInput, JsResponseInput, PersistentStore, SyntheticResponse, run_script_blocking,
};
use crate::rules::{
    RejectKind, RewriteStage, RuleSet, TINY_GIF_BYTES, UrlRewriteAction, expand_regex_captures,
};
use bytes::Bytes;
use http::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION,
    TRANSFER_ENCODING,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio_rustls::rustls::server::ClientHello;

#[derive(Clone)]
pub struct SharedProxyState {
    pub rules: Arc<RuleSet>,
    pub client_allowlist: Arc<ClientAllowlist>,
    pub domain_allowlist: Arc<DomainAllowlist>,
    pub store: PersistentStore,
    pub max_body_bytes: usize,
    pub js_timeout_ms: u64,
    pub js_memory_limit_bytes: usize,
    /// When true, loopback connections coming from our unified ingress dispatcher are trusted
    /// because the ingress already verified the external peer IP against `client_allowlist`.
    pub trust_loopback_ingress: bool,
    pub flow_store: Arc<FlowStore>,
}

impl SharedProxyState {
    pub fn effective_js_timeout_ms(&self, script_timeout: Option<u64>) -> u64 {
        script_timeout
            .map(|t| t.min(self.js_timeout_ms))
            .unwrap_or(self.js_timeout_ms)
    }
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    url: String,
    host: String,
    method: String,
    client_ip: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    started_at: Instant,
    outcome: String,
    matched_rule: Option<String>,
}

#[derive(Clone)]
pub struct LrkHandler {
    state: Arc<SharedProxyState>,
    current_req: Option<CapturedRequest>,
}

impl LrkHandler {
    pub fn new(state: Arc<SharedProxyState>) -> Self {
        Self {
            state,
            current_req: None,
        }
    }

    fn is_client_allowed(&self, ip: IpAddr) -> bool {
        if self.state.trust_loopback_ingress && ip.is_loopback() {
            return true;
        }
        self.state.client_allowlist.is_allowed(ip)
    }

    pub async fn process_request_with_ip(
        &mut self,
        client_ip: IpAddr,
        mut req: Request<Body>,
    ) -> RequestOrResponse {
        self.current_req = None;
        let started_at = Instant::now();

        if req.method() == Method::CONNECT {
            return RequestOrResponse::Request(req);
        }
        if !self.is_client_allowed(client_ip) {
            return RequestOrResponse::Request(req);
        }

        let host = extract_request_host(&req);
        if !host.is_empty() && !self.state.domain_allowlist.matches(&host) {
            return RequestOrResponse::Request(req);
        }

        let mut url_str = build_full_url(&req);
        let client_ip_str = client_ip.to_string();
        let mut req_outcome = "pass".to_string();
        let mut req_matched_rule: Option<String> = None;

        // 1. [Map Local]
        for rule in &self.state.rules.map_locals {
            if rule.url_pattern.is_match(&url_str).unwrap_or(false) {
                tracing::info!(url = %url_str, status = rule.status, "matched Map Local rule");
                let resp = build_static_response(
                    rule.status,
                    &rule.content_type,
                    Bytes::from(rule.body.clone()),
                );
                self.state.flow_store.record(NewFlow {
                    client_ip: client_ip_str,
                    method: req.method().to_string(),
                    host,
                    url: url_str,
                    status: resp.status().as_u16(),
                    duration_ms: started_at.elapsed().as_millis() as u64,
                    outcome: "map_local".to_string(),
                    matched_rule: Some(rule.url_pattern_raw.clone()),
                    req_headers: headers_to_pairs(req.headers()),
                    req_body: b"",
                    resp_headers: resp.headers(),
                    resp_body: Some(&rule.body),
                    resp_body_note: None,
                    resp_body_size: Some(rule.body.len()),
                });
                return RequestOrResponse::Response(resp);
            }
        }

        // 2. [URL Rewrite]
        for rule in &self.state.rules.url_rewrites {
            if let Ok(Some(caps)) = rule.pattern.captures(url_str.as_str()) {
                match &rule.action {
                    UrlRewriteAction::Reject(kind) => {
                        tracing::info!(url = %url_str, kind = ?kind, "matched URL Rewrite reject");
                        let resp = build_reject_response(kind);
                        let resp_len = parse_content_length(resp.headers()).unwrap_or(0);
                        self.state.flow_store.record(NewFlow {
                            client_ip: client_ip_str,
                            method: req.method().to_string(),
                            host,
                            url: url_str,
                            status: resp.status().as_u16(),
                            duration_ms: started_at.elapsed().as_millis() as u64,
                            outcome: "rejected".to_string(),
                            matched_rule: Some(rule.pattern_raw.clone()),
                            req_headers: headers_to_pairs(req.headers()),
                            req_body: b"",
                            resp_headers: resp.headers(),
                            resp_body: None,
                            resp_body_note: Some("[rejected locally]"),
                            resp_body_size: Some(resp_len),
                        });
                        return RequestOrResponse::Response(resp);
                    }
                    UrlRewriteAction::Redirect { status, target } => {
                        let expanded = expand_regex_captures(target, &caps);
                        tracing::info!(url = %url_str, target = %expanded, status = status, "matched URL Rewrite redirect");
                        let resp = build_redirect_response(*status, &expanded);
                        self.state.flow_store.record(NewFlow {
                            client_ip: client_ip_str,
                            method: req.method().to_string(),
                            host,
                            url: url_str,
                            status: resp.status().as_u16(),
                            duration_ms: started_at.elapsed().as_millis() as u64,
                            outcome: "redirected".to_string(),
                            matched_rule: Some(rule.pattern_raw.clone()),
                            req_headers: headers_to_pairs(req.headers()),
                            req_body: b"",
                            resp_headers: resp.headers(),
                            resp_body: None,
                            resp_body_note: Some("[redirected]"),
                            resp_body_size: Some(0),
                        });
                        return RequestOrResponse::Response(resp);
                    }
                    UrlRewriteAction::RewriteUrl { replacement } => {
                        let expanded = expand_regex_captures(replacement, &caps);
                        if let Ok(new_uri) = expanded.parse::<Uri>() {
                            tracing::info!(old = %url_str, new = %expanded, "matched URL Rewrite header");
                            *req.uri_mut() = new_uri;
                            url_str = expanded;
                            req_outcome = "url_rewritten".to_string();
                            req_matched_rule = Some(rule.pattern_raw.clone());
                        }
                    }
                }
            }
        }

        let has_req_body_rewrite = self.state.rules.body_rewrites.iter().any(|r| {
            r.stage == RewriteStage::HttpRequest
                && r.url_pattern.is_match(&url_str).unwrap_or(false)
        });
        let matching_req_scripts: Vec<_> = self
            .state
            .rules
            .scripts
            .iter()
            .filter(|s| {
                s.stage == RewriteStage::HttpRequest
                    && s.url_pattern.is_match(&url_str).unwrap_or(false)
            })
            .cloned()
            .collect();

        let mut req_body_bytes = Vec::new();
        if has_req_body_rewrite || !matching_req_scripts.is_empty() {
            let need_body =
                has_req_body_rewrite || matching_req_scripts.iter().any(|s| s.requires_body);
            if need_body
                && parse_content_length(req.headers())
                    .is_none_or(|n| n <= self.state.max_body_bytes)
            {
                let (mut parts, body) = req.into_parts();
                match collect_body_bounded(body, self.state.max_body_bytes).await {
                    Ok(CollectedBody::Complete(bytes)) => {
                        let mut modified = false;
                        let mut working = bytes.to_vec();

                        // Apply [Body Rewrite] (http-request)
                        if has_req_body_rewrite && let Ok(text) = std::str::from_utf8(&working) {
                            let mut s = text.to_string();
                            for r in &self.state.rules.body_rewrites {
                                if r.stage == RewriteStage::HttpRequest
                                    && r.url_pattern.is_match(&url_str).unwrap_or(false)
                                {
                                    let next = r
                                        .search_pattern
                                        .replace_all(&s, r.replacement.as_str())
                                        .into_owned();
                                    if next != s {
                                        s = next;
                                        modified = true;
                                    }
                                }
                            }
                            if modified {
                                working = s.into_bytes();
                            }
                        }

                        // Apply [Script] (http-request)
                        for script in &matching_req_scripts {
                            let req_input = JsRequestInput {
                                url: url_str.clone(),
                                method: parts.method.to_string(),
                                headers: headers_to_pairs(&parts.headers),
                                body: working.clone(),
                            };
                            let store = self.state.store.clone();
                            let timeout = self.state.effective_js_timeout_ms(script.timeout_ms);
                            let mem = self.state.js_memory_limit_bytes;
                            let s_name = script.name.clone();
                            let s_src = script.script_source.clone();
                            let s_arg = script.argument.clone();

                            match tokio::task::spawn_blocking(move || {
                                run_script_blocking(
                                    &s_name, &s_src, &s_arg, req_input, None, store, timeout, mem,
                                )
                            })
                            .await
                            {
                                Ok(Ok(Some(done))) => {
                                    if let Some(synth) = done.short_circuit_response {
                                        let resp = build_synthetic_response(synth);
                                        let rlen =
                                            parse_content_length(resp.headers()).unwrap_or(0);
                                        self.state.flow_store.record(NewFlow {
                                            client_ip: client_ip_str,
                                            method: parts.method.to_string(),
                                            host,
                                            url: url_str,
                                            status: resp.status().as_u16(),
                                            duration_ms: started_at.elapsed().as_millis() as u64,
                                            outcome: "script_short_circuit".to_string(),
                                            matched_rule: Some(script.name.clone()),
                                            req_headers: headers_to_pairs(&parts.headers),
                                            req_body: &working,
                                            resp_headers: resp.headers(),
                                            resp_body: None,
                                            resp_body_note: Some("[short-circuited by JS]"),
                                            resp_body_size: Some(rlen),
                                        });
                                        return RequestOrResponse::Response(resp);
                                    }
                                    if let Some(new_url) = done.url
                                        && let Ok(u) = new_url.parse::<Uri>()
                                    {
                                        parts.uri = u;
                                        url_str = new_url;
                                        req_outcome = "req_rewritten".to_string();
                                        req_matched_rule = Some(script.name.clone());
                                    }
                                    if let Some(new_method) = done.method
                                        && let Ok(m) = new_method.parse::<Method>()
                                    {
                                        parts.method = m;
                                        req_outcome = "req_rewritten".to_string();
                                        req_matched_rule = Some(script.name.clone());
                                    }
                                    if let Some(new_headers) = done.headers {
                                        apply_headers_map(&mut parts.headers, &new_headers);
                                        req_outcome = "req_rewritten".to_string();
                                        req_matched_rule = Some(script.name.clone());
                                    }
                                    if let Some(new_body) = done.body {
                                        working = new_body;
                                        modified = true;
                                        req_outcome = "req_rewritten".to_string();
                                        req_matched_rule = Some(script.name.clone());
                                    }
                                }
                                Ok(Ok(None)) => {}
                                Ok(Err(e)) => {
                                    tracing::warn!(script = %script.name, error = %e, "http-request JS failed; keeping original request");
                                }
                                Err(e) => {
                                    tracing::warn!(script = %script.name, error = %e, "http-request JS join error");
                                }
                            }
                        }

                        if modified {
                            update_content_length(&mut parts.headers, working.len());
                        }
                        req_body_bytes = working.clone();
                        req = Request::from_parts(parts, Body::from(Bytes::from(working)));
                    }
                    Ok(CollectedBody::Oversized(stream_body)) => {
                        req = Request::from_parts(parts, stream_body);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to read request body");
                        req = Request::from_parts(parts, Body::empty());
                    }
                }
            } else {
                // Header-only http-request script
                let (mut parts, body) = req.into_parts();
                for script in &matching_req_scripts {
                    let req_input = JsRequestInput {
                        url: url_str.clone(),
                        method: parts.method.to_string(),
                        headers: headers_to_pairs(&parts.headers),
                        body: Vec::new(),
                    };
                    let store = self.state.store.clone();
                    let timeout = self.state.effective_js_timeout_ms(script.timeout_ms);
                    let mem = self.state.js_memory_limit_bytes;
                    let s_name = script.name.clone();
                    let s_src = script.script_source.clone();
                    let s_arg = script.argument.clone();

                    if let Ok(Ok(Some(done))) = tokio::task::spawn_blocking(move || {
                        run_script_blocking(
                            &s_name, &s_src, &s_arg, req_input, None, store, timeout, mem,
                        )
                    })
                    .await
                    {
                        if let Some(synth) = done.short_circuit_response {
                            let resp = build_synthetic_response(synth);
                            let rlen = parse_content_length(resp.headers()).unwrap_or(0);
                            self.state.flow_store.record(NewFlow {
                                client_ip: client_ip_str,
                                method: parts.method.to_string(),
                                host,
                                url: url_str,
                                status: resp.status().as_u16(),
                                duration_ms: started_at.elapsed().as_millis() as u64,
                                outcome: "script_short_circuit".to_string(),
                                matched_rule: Some(script.name.clone()),
                                req_headers: headers_to_pairs(&parts.headers),
                                req_body: b"",
                                resp_headers: resp.headers(),
                                resp_body: None,
                                resp_body_note: Some("[short-circuited by JS]"),
                                resp_body_size: Some(rlen),
                            });
                            return RequestOrResponse::Response(resp);
                        }
                        if let Some(new_url) = done.url
                            && let Ok(u) = new_url.parse::<Uri>()
                        {
                            parts.uri = u;
                            url_str = new_url;
                            req_outcome = "req_rewritten".to_string();
                            req_matched_rule = Some(script.name.clone());
                        }
                        if let Some(new_method) = done.method
                            && let Ok(m) = new_method.parse::<Method>()
                        {
                            parts.method = m;
                            req_outcome = "req_rewritten".to_string();
                            req_matched_rule = Some(script.name.clone());
                        }
                        if let Some(new_headers) = done.headers {
                            apply_headers_map(&mut parts.headers, &new_headers);
                            req_outcome = "req_rewritten".to_string();
                            req_matched_rule = Some(script.name.clone());
                        }
                    }
                }
                req = Request::from_parts(parts, body);
            }
        } else if self.state.flow_store.is_enabled()
            && is_rewritable_content_type(req.headers())
            && parse_content_length(req.headers())
                .is_some_and(|n| n > 0 && n <= MAX_CAPTURE_PEEK_BYTES)
        {
            let (parts, body) = req.into_parts();
            match collect_body_bounded(body, MAX_CAPTURE_PEEK_BYTES).await {
                Ok(CollectedBody::Complete(b)) => {
                    req_body_bytes = b.to_vec();
                    req = Request::from_parts(parts, Body::from(b));
                }
                Ok(CollectedBody::Oversized(stream_body)) => {
                    req = Request::from_parts(parts, stream_body);
                }
                Err(_) => {
                    req = Request::from_parts(parts, Body::empty());
                }
            }
        }

        self.current_req = Some(CapturedRequest {
            url: url_str,
            host,
            method: req.method().to_string(),
            client_ip: client_ip_str,
            headers: headers_to_pairs(req.headers()),
            body: req_body_bytes,
            started_at,
            outcome: req_outcome,
            matched_rule: req_matched_rule,
        });

        RequestOrResponse::Request(req)
    }

    pub async fn process_response(&mut self, res: Response<Body>) -> Response<Body> {
        let Some(req_ctx) = self.current_req.take() else {
            return res;
        };

        let capture_on = self.state.flow_store.is_enabled();
        if !self.state.rules.has_response_rules_for(&req_ctx.url) {
            if !capture_on {
                return res;
            }
            if is_rewritable_content_type(res.headers())
                && parse_content_length(res.headers()).is_some_and(|n| n <= MAX_CAPTURE_PEEK_BYTES)
            {
                let enc = parse_content_encoding(res.headers());
                let (parts, body) = res.into_parts();
                if let Ok(CollectedBody::Complete(raw_bytes)) =
                    collect_body_bounded(body, MAX_CAPTURE_PEEK_BYTES).await
                {
                    let preview_owned = if !matches!(enc, ContentEncoding::Unsupported(_)) {
                        decode_body(&enc, &raw_bytes, MAX_CAPTURE_PEEK_BYTES * 4).ok()
                    } else {
                        None
                    };
                    let preview_slice = preview_owned
                        .as_deref()
                        .unwrap_or_else(|| raw_bytes.as_ref());
                    record_response_flow(
                        &self.state.flow_store,
                        &req_ctx,
                        parts.status.as_u16(),
                        &parts.headers,
                        Some(preview_slice),
                        None,
                        Some(raw_bytes.len()),
                    );
                    return Response::from_parts(parts, Body::from(raw_bytes));
                }
                return Response::from_parts(parts, Body::empty());
            }
            let rlen = parse_content_length(res.headers());
            record_response_flow(
                &self.state.flow_store,
                &req_ctx,
                res.status().as_u16(),
                res.headers(),
                None,
                Some("[streamed or >64KiB without rewrite rules]"),
                rlen,
            );
            return res;
        }

        let max_bytes = self.state.max_body_bytes;
        if let Some(len) = parse_content_length(res.headers())
            && len > max_bytes
        {
            tracing::debug!(url = %req_ctx.url, content_length = len, "streaming oversized response");
            record_response_flow(
                &self.state.flow_store,
                &req_ctx,
                res.status().as_u16(),
                res.headers(),
                None,
                Some("[oversized response streamed]"),
                Some(len),
            );
            return res;
        }

        if !is_rewritable_content_type(res.headers())
            && !self
                .state
                .rules
                .has_binary_response_script_for(&req_ctx.url)
        {
            tracing::debug!(url = %req_ctx.url, "streaming non-textual response");
            let rlen = parse_content_length(res.headers());
            record_response_flow(
                &self.state.flow_store,
                &req_ctx,
                res.status().as_u16(),
                res.headers(),
                None,
                Some("[non-textual response streamed]"),
                rlen,
            );
            return res;
        }

        let encoding = parse_content_encoding(res.headers());
        if matches!(encoding, ContentEncoding::Unsupported(_)) {
            let rlen = parse_content_length(res.headers());
            record_response_flow(
                &self.state.flow_store,
                &req_ctx,
                res.status().as_u16(),
                res.headers(),
                None,
                Some("[unsupported content-encoding]"),
                rlen,
            );
            return res;
        }

        let (mut parts, body) = res.into_parts();
        let raw_bytes = match collect_body_bounded(body, max_bytes).await {
            Ok(CollectedBody::Complete(b)) => b,
            Ok(CollectedBody::Oversized(stream_body)) => {
                tracing::debug!(url = %req_ctx.url, "chunked response exceeded max_body_bytes; streaming");
                record_response_flow(
                    &self.state.flow_store,
                    &req_ctx,
                    parts.status.as_u16(),
                    &parts.headers,
                    None,
                    Some("[chunked response exceeded max_body_bytes]"),
                    None,
                );
                return Response::from_parts(parts, stream_body);
            }
            Err(e) => {
                tracing::warn!(url = %req_ctx.url, error = %e, "error collecting response body");
                return Response::from_parts(parts, Body::empty());
            }
        };

        let max_decompressed = max_bytes.saturating_mul(8).max(16 * 1024 * 1024);
        let decoded = match decode_body(&encoding, &raw_bytes, max_decompressed) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(url = %req_ctx.url, error = %e, "body decode failed; passing through original bytes");
                record_response_flow(
                    &self.state.flow_store,
                    &req_ctx,
                    parts.status.as_u16(),
                    &parts.headers,
                    None,
                    Some("[body decode failed]"),
                    Some(raw_bytes.len()),
                );
                return Response::from_parts(parts, Body::from(raw_bytes));
            }
        };

        let mut working = decoded.to_vec();
        let mut modified = false;
        let mut final_outcome = req_ctx.outcome.clone();
        let mut final_rule = req_ctx.matched_rule.clone();

        // 1. Native [Body Rewrite] (http-response)
        let matching_body_rules: Vec<_> = self
            .state
            .rules
            .body_rewrites
            .iter()
            .filter(|r| {
                r.stage == RewriteStage::HttpResponse
                    && r.url_pattern.is_match(&req_ctx.url).unwrap_or(false)
            })
            .collect();

        if !matching_body_rules.is_empty()
            && let Ok(text) = std::str::from_utf8(&working)
        {
            let mut current = text.to_string();
            let mut body_changed = false;
            for r in matching_body_rules {
                let next = r
                    .search_pattern
                    .replace_all(&current, r.replacement.as_str())
                    .into_owned();
                if next != current {
                    current = next;
                    modified = true;
                    body_changed = true;
                    final_outcome = "rewritten".to_string();
                    final_rule = Some(r.search_pattern_raw.clone());
                }
            }
            if body_changed {
                working = current.into_bytes();
            }
        }

        // 2. QuickJS [Script] (http-response)
        let matching_scripts: Vec<_> = self
            .state
            .rules
            .scripts
            .iter()
            .filter(|s| {
                s.stage == RewriteStage::HttpResponse
                    && s.url_pattern.is_match(&req_ctx.url).unwrap_or(false)
            })
            .cloned()
            .collect();

        for script in matching_scripts {
            if let Some(limit) = script.max_size
                && working.len() > limit
            {
                continue;
            }
            let req_in = JsRequestInput {
                url: req_ctx.url.clone(),
                method: req_ctx.method.clone(),
                headers: req_ctx.headers.clone(),
                body: req_ctx.body.clone(),
            };
            let resp_in = JsResponseInput {
                status: parts.status.as_u16(),
                headers: headers_to_pairs(&parts.headers),
                body: working.clone(),
            };
            let store = self.state.store.clone();
            let timeout = self.state.effective_js_timeout_ms(script.timeout_ms);
            let mem = self.state.js_memory_limit_bytes;
            let s_name = script.name.clone();
            let s_src = script.script_source.clone();
            let s_arg = script.argument.clone();

            match tokio::task::spawn_blocking(move || {
                run_script_blocking(
                    &s_name,
                    &s_src,
                    &s_arg,
                    req_in,
                    Some(resp_in),
                    store,
                    timeout,
                    mem,
                )
            })
            .await
            {
                Ok(Ok(Some(done))) => {
                    let mut script_changed = false;
                    if let Some(code) = done.status
                        && let Ok(st) = StatusCode::from_u16(code)
                    {
                        parts.status = st;
                        modified = true;
                        script_changed = true;
                    }
                    if let Some(hdrs) = done.headers {
                        apply_headers_map(&mut parts.headers, &hdrs);
                        modified = true;
                        script_changed = true;
                    }
                    if let Some(new_body) = done.body {
                        working = new_body;
                        modified = true;
                        script_changed = true;
                    }
                    if script_changed {
                        final_outcome = "rewritten".to_string();
                        final_rule = Some(script.name.clone());
                    }
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(script = %script.name, url = %req_ctx.url, error = %e, "http-response JS failed; falling back");
                }
                Err(e) => {
                    tracing::warn!(script = %script.name, url = %req_ctx.url, error = %e, "http-response JS join error");
                }
            }
        }

        if !modified {
            record_response_flow_with(
                &self.state.flow_store,
                &req_ctx,
                parts.status.as_u16(),
                &parts.headers,
                Some(&working),
                None,
                Some(raw_bytes.len()),
                final_outcome,
                final_rule,
            );
            return Response::from_parts(parts, Body::from(raw_bytes));
        }

        let working_preview = working.clone();
        let final_bytes = match encode_body(&encoding, &working) {
            Ok(encoded) => encoded,
            Err(e) => {
                tracing::warn!(url = %req_ctx.url, error = %e, "re-encode failed; sending uncompressed body");
                parts.headers.remove(CONTENT_ENCODING);
                Bytes::from(working)
            }
        };
        update_content_length(&mut parts.headers, final_bytes.len());
        record_response_flow_with(
            &self.state.flow_store,
            &req_ctx,
            parts.status.as_u16(),
            &parts.headers,
            Some(&working_preview),
            None,
            Some(final_bytes.len()),
            final_outcome,
            final_rule,
        );
        Response::from_parts(parts, Body::from(final_bytes))
    }
}

fn record_response_flow(
    store: &FlowStore,
    req_ctx: &CapturedRequest,
    status: u16,
    resp_headers: &HeaderMap,
    resp_body: Option<&[u8]>,
    resp_body_note: Option<&str>,
    resp_body_size: Option<usize>,
) {
    record_response_flow_with(
        store,
        req_ctx,
        status,
        resp_headers,
        resp_body,
        resp_body_note,
        resp_body_size,
        req_ctx.outcome.clone(),
        req_ctx.matched_rule.clone(),
    );
}

#[allow(clippy::too_many_arguments)]
fn record_response_flow_with(
    store: &FlowStore,
    req_ctx: &CapturedRequest,
    status: u16,
    resp_headers: &HeaderMap,
    resp_body: Option<&[u8]>,
    resp_body_note: Option<&str>,
    resp_body_size: Option<usize>,
    outcome: String,
    matched_rule: Option<String>,
) {
    store.record(NewFlow {
        client_ip: req_ctx.client_ip.clone(),
        method: req_ctx.method.clone(),
        host: req_ctx.host.clone(),
        url: req_ctx.url.clone(),
        status,
        duration_ms: req_ctx.started_at.elapsed().as_millis() as u64,
        outcome,
        matched_rule,
        req_headers: req_ctx.headers.clone(),
        req_body: &req_ctx.body,
        resp_headers,
        resp_body,
        resp_body_note,
        resp_body_size,
    });
}

impl HttpHandler for LrkHandler {
    async fn should_intercept_connect(&mut self, ctx: &HttpContext, req: &Request<Body>) -> bool {
        if !self.is_client_allowed(ctx.client_addr.ip()) {
            tracing::debug!(client = %ctx.client_addr, "skipping MITM CONNECT: client not allowlisted");
            return false;
        }
        let Some(authority) = req.uri().authority() else {
            return false;
        };
        let host = authority.host().trim_matches(|c| c == '[' || c == ']');
        // If destination is a literal IP (e.g. DAE dial_mode=ip), inspect SNI in should_intercept_tls.
        if host.parse::<IpAddr>().is_ok() {
            return true;
        }
        let allowed = self.state.domain_allowlist.matches(host);
        if !allowed {
            tracing::trace!(host = %host, "tunneling non-allowlisted domain without MITM");
        }
        allowed
    }

    async fn should_intercept_tls(
        &mut self,
        ctx: &HttpContext,
        client_hello: ClientHello<'_>,
    ) -> bool {
        if !self.is_client_allowed(ctx.client_addr.ip()) {
            return false;
        }
        let Some(sni) = client_hello.server_name() else {
            tracing::debug!(client = %ctx.client_addr, "skipping MITM TLS without SNI");
            return false;
        };
        let allowed = self.state.domain_allowlist.matches(sni);
        if !allowed {
            tracing::trace!(sni = %sni, "bypassing TLS MITM for non-allowlisted SNI");
        }
        allowed
    }

    async fn handle_request(&mut self, ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        self.process_request_with_ip(ctx.client_addr.ip(), req)
            .await
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        self.process_response(res).await
    }
}

fn extract_request_host(req: &Request<Body>) -> String {
    if let Some(auth) = req.uri().authority() {
        return auth
            .host()
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
    }
    if let Some(host_val) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        return host_val
            .split(':')
            .next()
            .unwrap_or(host_val)
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
    }
    String::new()
}

fn build_full_url(req: &Request<Body>) -> String {
    let uri = req.uri();
    let pq = uri.path_and_query().map(|x| x.as_str()).unwrap_or("/");
    if let (Some(scheme), Some(auth)) = (uri.scheme_str(), uri.authority()) {
        let is_default_port = matches!(
            (scheme, auth.port_u16()),
            ("http", Some(80)) | ("https", Some(443))
        );
        if is_default_port {
            let auth_no_port = auth
                .as_str()
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or_else(|| auth.host());
            return format!("{scheme}://{auth_no_port}{pq}");
        }
        return uri.to_string();
    }
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if host.is_empty() {
        pq.to_string()
    } else {
        let normalized_host = host.strip_suffix(":80").unwrap_or(host);
        format!("http://{normalized_host}{pq}")
    }
}

fn build_reject_response(kind: &RejectKind) -> Response<Body> {
    match kind {
        RejectKind::Empty200 => {
            build_static_response(200, "text/plain; charset=utf-8", Bytes::new())
        }
        RejectKind::NoContent204 => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(CONTENT_LENGTH, "0")
            .body(Body::empty())
            .expect("valid 204 response"),
        RejectKind::Dict200 => build_static_response(
            200,
            "application/json; charset=utf-8",
            Bytes::from_static(b"{}"),
        ),
        RejectKind::Array200 => build_static_response(
            200,
            "application/json; charset=utf-8",
            Bytes::from_static(b"[]"),
        ),
        RejectKind::TinyGif200 => {
            build_static_response(200, "image/gif", Bytes::from_static(TINY_GIF_BYTES))
        }
    }
}

fn build_static_response(status: u16, content_type: &str, body: Bytes) -> Response<Body> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    Response::builder()
        .status(code)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .expect("valid static response")
}

fn build_redirect_response(status: u16, location: &str) -> Response<Body> {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
    Response::builder()
        .status(code)
        .header(LOCATION, location)
        .header(CONTENT_LENGTH, "0")
        .body(Body::empty())
        .expect("valid redirect response")
}

fn build_synthetic_response(synth: SyntheticResponse) -> Response<Body> {
    let code = StatusCode::from_u16(synth.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(code);
    for (k, v) in &synth.headers {
        let lower = k.to_ascii_lowercase();
        if lower == "content-length" || lower == "content-encoding" || lower == "transfer-encoding"
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    let len = synth.body.len();
    builder
        .header(CONTENT_LENGTH, len.to_string())
        .body(Body::from(Bytes::from(synth.body)))
        .expect("valid synthetic response")
}

fn headers_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect()
}

fn apply_headers_map(target: &mut HeaderMap, updated: &HashMap<String, String>) {
    // Replace headers provided by JS while skipping hop-by-hop / framing headers managed by hyper.
    for (k, v) in updated {
        let lower = k.to_ascii_lowercase();
        if lower == "content-length" || lower == "transfer-encoding" || lower == "content-encoding"
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            target.insert(hn, hv);
        }
    }
}

fn update_content_length(headers: &mut HeaderMap, len: usize) {
    headers.remove(TRANSFER_ENCODING);
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(CONTENT_LENGTH, val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_full_url_strips_default_ports_and_preserves_custom_ports() {
        let req_http_80 = Request::builder()
            .uri("http://api.example.test:80/v1/feed?a=1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            build_full_url(&req_http_80),
            "http://api.example.test/v1/feed?a=1"
        );

        let req_https_443 = Request::builder()
            .uri("https://api.example.test:443/v1/splash")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            build_full_url(&req_https_443),
            "https://api.example.test/v1/splash"
        );

        let req_http_8080 = Request::builder()
            .uri("http://api.example.test:8080/v1/feed")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            build_full_url(&req_http_8080),
            "http://api.example.test:8080/v1/feed"
        );

        let req_https_8443 = Request::builder()
            .uri("https://api.example.test:8443/v1/feed")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            build_full_url(&req_https_8443),
            "https://api.example.test:8443/v1/feed"
        );

        let req_ipv6_80 = Request::builder()
            .uri("http://[::1]:80/v1/feed")
            .body(Body::empty())
            .unwrap();
        assert_eq!(build_full_url(&req_ipv6_80), "http://[::1]/v1/feed");

        let req_rel_host_80 = Request::builder()
            .uri("/v1/feed")
            .header(http::header::HOST, "api.example.test:80")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            build_full_url(&req_rel_host_80),
            "http://api.example.test/v1/feed"
        );

        let req_rel_host_8080 = Request::builder()
            .uri("/v1/feed")
            .header(http::header::HOST, "api.example.test:8080")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            build_full_url(&req_rel_host_8080),
            "http://api.example.test:8080/v1/feed"
        );
    }
}
