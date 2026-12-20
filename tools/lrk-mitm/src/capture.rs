use anyhow::{Context, Result};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use serde::Serialize;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

pub const DEFAULT_CAPTURE_CAPACITY: usize = 200;
pub const MAX_BODY_PREVIEW_BYTES: usize = 16 * 1024;
pub const MAX_CAPTURE_PEEK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CaptureStatus {
    pub enabled: bool,
    pub count: usize,
    pub capacity: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowSummary {
    pub id: u64,
    pub timestamp_ms: u64,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub url: String,
    pub status: u16,
    pub duration_ms: u64,
    pub outcome: String,
    pub matched_rule: Option<String>,
    pub req_body_size: usize,
    pub resp_body_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowDetail {
    pub id: u64,
    pub timestamp_ms: u64,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub url: String,
    pub status: u16,
    pub duration_ms: u64,
    pub outcome: String,
    pub matched_rule: Option<String>,
    pub req_headers: Vec<(String, String)>,
    pub req_body_preview: String,
    pub req_body_size: usize,
    pub req_body_truncated: bool,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body_preview: String,
    pub resp_body_size: usize,
    pub resp_body_truncated: bool,
}

impl FlowDetail {
    pub fn summary(&self) -> FlowSummary {
        FlowSummary {
            id: self.id,
            timestamp_ms: self.timestamp_ms,
            client_ip: self.client_ip.clone(),
            method: self.method.clone(),
            host: self.host.clone(),
            url: self.url.clone(),
            status: self.status,
            duration_ms: self.duration_ms,
            outcome: self.outcome.clone(),
            matched_rule: self.matched_rule.clone(),
            req_body_size: self.req_body_size,
            resp_body_size: self.resp_body_size,
        }
    }
}

pub struct NewFlow<'a> {
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub url: String,
    pub status: u16,
    pub duration_ms: u64,
    pub outcome: String,
    pub matched_rule: Option<String>,
    pub req_headers: Vec<(String, String)>,
    pub req_body: &'a [u8],
    pub resp_headers: &'a HeaderMap,
    pub resp_body: Option<&'a [u8]>,
    pub resp_body_note: Option<&'a str>,
    pub resp_body_size: Option<usize>,
}

/// Bounded, in-memory-only HTTP/HTTPS flow ring buffer. Never persisted to disk.
pub struct FlowStore {
    enabled: AtomicBool,
    next_id: AtomicU64,
    capacity: usize,
    flows: Mutex<VecDeque<FlowDetail>>,
}

impl FlowStore {
    pub fn new(enabled: bool, capacity: usize) -> Self {
        let cap = capacity.clamp(10, 2000);
        Self {
            enabled: AtomicBool::new(enabled),
            next_id: AtomicU64::new(1),
            capacity: cap,
            flows: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    pub fn disabled() -> Self {
        Self::new(false, DEFAULT_CAPTURE_CAPACITY)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, val: bool) {
        self.enabled.store(val, Ordering::Relaxed);
    }

    pub fn status(&self) -> CaptureStatus {
        let count = self.flows.lock().map(|g| g.len()).unwrap_or(0);
        CaptureStatus {
            enabled: self.is_enabled(),
            count,
            capacity: self.capacity,
        }
    }

    pub fn clear(&self) -> CaptureStatus {
        if let Ok(mut g) = self.flows.lock() {
            g.clear();
        }
        self.status()
    }

    pub fn record(&self, input: NewFlow<'_>) {
        if !self.is_enabled() {
            return;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let (req_body_preview, req_body_truncated) =
            format_body_preview(input.req_body, header_content_type(&input.req_headers));

        let resp_headers_vec: Vec<(String, String)> = input
            .resp_headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|s| (k.as_str().to_string(), s.to_string()))
            })
            .collect();
        let resp_ct = input
            .resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());

        let (resp_body_preview, resp_body_size, resp_body_truncated) = match input.resp_body {
            Some(bytes) => {
                let (prev, trunc) = format_body_preview(bytes, resp_ct);
                (prev, input.resp_body_size.unwrap_or(bytes.len()), trunc)
            }
            None => (
                input.resp_body_note.unwrap_or("").to_string(),
                input.resp_body_size.unwrap_or(0),
                false,
            ),
        };

        let entry = FlowDetail {
            id,
            timestamp_ms: ts,
            client_ip: input.client_ip,
            method: input.method,
            host: input.host,
            url: input.url,
            status: input.status,
            duration_ms: input.duration_ms,
            outcome: input.outcome,
            matched_rule: input.matched_rule,
            req_headers: input.req_headers,
            req_body_preview,
            req_body_size: input.req_body.len(),
            req_body_truncated,
            resp_headers: resp_headers_vec,
            resp_body_preview,
            resp_body_size,
            resp_body_truncated,
        };

        if let Ok(mut g) = self.flows.lock() {
            while g.len() >= self.capacity {
                g.pop_front();
            }
            g.push_back(entry);
        }
    }

    pub fn summaries_newest_first(&self) -> Vec<FlowSummary> {
        let Ok(g) = self.flows.lock() else {
            return Vec::new();
        };
        g.iter().rev().map(FlowDetail::summary).collect()
    }

    pub fn get(&self, id: u64) -> Option<FlowDetail> {
        let Ok(g) = self.flows.lock() else {
            return None;
        };
        g.iter().find(|f| f.id == id).cloned()
    }
}

fn header_content_type(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
}

fn is_probably_textual(content_type: Option<&str>, bytes: &[u8]) -> bool {
    if let Some(ct) = content_type {
        let l = ct.to_ascii_lowercase();
        if l.starts_with("text/")
            || l.contains("json")
            || l.contains("javascript")
            || l.contains("xml")
            || l.contains("x-www-form-urlencoded")
        {
            return true;
        }
        if l.starts_with("image/")
            || l.starts_with("video/")
            || l.starts_with("audio/")
            || l.contains("octet-stream")
            || l.contains("protobuf")
        {
            return false;
        }
    }
    if bytes.is_empty() {
        return true;
    }
    let sample = &bytes[..bytes.len().min(512)];
    std::str::from_utf8(sample).is_ok() && !sample.contains(&0)
}

pub fn format_body_preview(bytes: &[u8], content_type: Option<&str>) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    if !is_probably_textual(content_type, bytes) {
        return (format!("[binary payload: {} bytes]", bytes.len()), false);
    }
    let truncated = bytes.len() > MAX_BODY_PREVIEW_BYTES;
    let slice = if truncated {
        &bytes[..MAX_BODY_PREVIEW_BYTES]
    } else {
        bytes
    };
    let text = match std::str::from_utf8(slice) {
        Ok(s) => s.to_string(),
        Err(e) => {
            let valid = &slice[..e.valid_up_to()];
            String::from_utf8_lossy(valid).into_owned()
        }
    };
    (text, truncated)
}

/// Starts a loopback-only HTTP inspect API for router-kit Web UI / CLI consumption.
pub async fn serve_inspect(
    addr: SocketAddr,
    store: Arc<FlowStore>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ready_tx: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    if !addr.ip().is_loopback() {
        anyhow::bail!("inspect_listen ({addr}) must be a loopback address (127.0.0.1 or ::1)");
    }
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind inspect listener on {addr}"))?;
    let bound = listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(bound);
    }
    tracing::info!(inspect = %bound, "lrk-mitm loopback inspect API listening");

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let st = Arc::clone(&store);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        async move { Ok::<_, Infallible>(handle_inspect_req(&req, &st)) }
                    });
                    let _ = ServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }
    }
    Ok(())
}

fn handle_inspect_req(req: &Request<Incoming>, store: &FlowStore) -> Response<Full<Bytes>> {
    let path = req.uri().path();
    match (req.method(), path) {
        (&Method::GET, "/status") => json_ok(&store.status()),
        (&Method::GET, "/flows") => json_ok(&store.summaries_newest_first()),
        (&Method::POST, "/clear") => json_ok(&store.clear()),
        (&Method::POST, "/capture/enable") => {
            store.set_enabled(true);
            json_ok(&store.status())
        }
        (&Method::POST, "/capture/disable") => {
            store.set_enabled(false);
            json_ok(&store.status())
        }
        (&Method::GET, p) if p.starts_with("/flows/") => {
            let id_str = &p["/flows/".len()..];
            let Ok(id) = id_str.parse::<u64>() else {
                return json_err(StatusCode::BAD_REQUEST, "invalid flow id");
            };
            match store.get(id) {
                Some(detail) => json_ok(&detail),
                None => json_err(StatusCode::NOT_FOUND, "flow not found"),
            }
        }
        _ => json_err(StatusCode::NOT_FOUND, "unknown inspect endpoint"),
    }
}

fn json_ok<T: Serialize>(val: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .expect("valid json response")
}

fn json_err(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&serde_json::json!({ "error": msg }))
        .unwrap_or_else(|_| b"{\"error\":\"internal\"}".to_vec());
    Response::builder()
        .status(status)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .expect("valid json error response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_disabled_by_default_and_evicts_at_capacity() {
        let store = FlowStore::new(false, 10);
        let hdrs = HeaderMap::new();
        store.record(NewFlow {
            client_ip: "127.0.0.1".to_string(),
            method: "GET".to_string(),
            host: "example.com".to_string(),
            url: "https://example.com/a".to_string(),
            status: 200,
            duration_ms: 1,
            outcome: "pass".to_string(),
            matched_rule: None,
            req_headers: vec![],
            req_body: b"",
            resp_headers: &hdrs,
            resp_body: Some(b"hello"),
            resp_body_note: None,
            resp_body_size: None,
        });
        assert_eq!(store.summaries_newest_first().len(), 0);

        store.set_enabled(true);
        for i in 0..15u64 {
            store.record(NewFlow {
                client_ip: "127.0.0.1".to_string(),
                method: "GET".to_string(),
                host: "example.com".to_string(),
                url: format!("https://example.com/{i}"),
                status: 200,
                duration_ms: i,
                outcome: "pass".to_string(),
                matched_rule: None,
                req_headers: vec![],
                req_body: b"",
                resp_headers: &hdrs,
                resp_body: Some(b"ok"),
                resp_body_note: None,
                resp_body_size: None,
            });
        }
        let sums = store.summaries_newest_first();
        assert_eq!(sums.len(), 10);
        assert_eq!(sums[0].url, "https://example.com/14");
        assert_eq!(sums[9].url, "https://example.com/5");
    }

    #[test]
    fn truncates_large_text_and_summarizes_binary() {
        let big = vec![b'x'; MAX_BODY_PREVIEW_BYTES + 100];
        let (preview, truncated) = format_body_preview(&big, Some("application/json"));
        assert!(truncated);
        assert_eq!(preview.len(), MAX_BODY_PREVIEW_BYTES);

        let bin = vec![0u8, 1, 2, 255];
        let (bprev, btrunc) = format_body_preview(&bin, Some("image/png"));
        assert!(!btrunc);
        assert_eq!(bprev, "[binary payload: 4 bytes]");
    }
}
