use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use lrk_mitm::ca;
use lrk_mitm::capture::{FlowStore, serve_inspect};
use lrk_mitm::config::{ClientAllowlist, DomainAllowlist};
use lrk_mitm::ingress::serve_unified;
use lrk_mitm::js_engine::PersistentStore;
use lrk_mitm::proxy::SharedProxyState;
use lrk_mitm::rules::RuleSet;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start_mock_upstream() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let path = req.uri().path();
                            let resp = match path {
                                "/v1/feed" => {
                                    let raw = br#"{"items":[{"id":1,"is_ad":true},{"id":2,"is_ad":false}]}"#;
                                    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                                    enc.write_all(raw).unwrap();
                                    let gz = enc.finish().unwrap();
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .header("content-encoding", "gzip")
                                        .body(Full::new(Bytes::from(gz)))
                                        .unwrap()
                                }
                                "/v1/page" => {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/html; charset=utf-8")
                                        .body(Full::new(Bytes::from_static(
                                            b"<html><body><div class=\"ad\">BUY NOW</div><p>Article</p></body></html>"
                                        )))
                                        .unwrap()
                                }
                                "/v1/timeout" => {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from_static(b"{\"original\":true}")))
                                        .unwrap()
                                }
                                "/v1/large" => {
                                    let big = vec![b'A'; 64 * 1024];
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(big)))
                                        .unwrap()
                                }
                                _ => {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/plain")
                                        .body(Full::new(Bytes::from_static(b"untouched")))
                                        .unwrap()
                                }
                            };
                            Ok::<_, Infallible>(resp)
                        });
                        let _ = ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    (addr, stop_tx)
}

async fn start_test_proxy(
    allowed_clients: Vec<String>,
    allowed_domains: Vec<String>,
    max_body_bytes: usize,
) -> (
    SocketAddr,
    tempfile::TempDir,
    tokio::sync::oneshot::Sender<()>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let ca_dir = tmp.path().join("ca");
    ca::init_ca(&ca_dir, "LRK E2E CA", false).unwrap();
    let authority = ca::load_authority(&ca_dir, 64).unwrap();

    let scripts_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&scripts_dir).unwrap();
    std::fs::write(
        scripts_dir.join("feed.js"),
        r#"
        const data = JSON.parse($response.body);
        data.items = (data?.items ?? []).filter(x => !x.is_ad);
        $done({ body: JSON.stringify(data) });
        "#,
    )
    .unwrap();
    std::fs::write(scripts_dir.join("hang.js"), "while (true) {}").unwrap();

    let sgmodule = r#"
#!name=E2E Test Module

[URL Rewrite]
^http://.*/v1/splash$ - reject-dict
^http://.*/v1/pixel\.gif$ - reject-tinygif
^http://([^/]+)/old/(.*)$ http://$1/new/$2 302

[Body Rewrite]
http-response ^http://.*/v1/page$ "<div class=\"ad\">.*?</div>" ""

[Script]
clean_feed = type=http-response,pattern=^http://.*/v1/feed$,requires-body=1,timeout=100,script-path=scripts/feed.js
hang_guard = type=http-response,pattern=^http://.*/v1/timeout$,requires-body=1,timeout=40,script-path=scripts/hang.js
large_hook = type=http-response,pattern=^http://.*/v1/large$,requires-body=1,timeout=100,script-path=scripts/feed.js
"#;
    let mod_path = tmp.path().join("e2e.sgmodule");
    std::fs::write(&mod_path, sgmodule).unwrap();

    let rules = RuleSet::from_file(&mod_path).unwrap();
    assert!(rules.warnings.is_empty(), "warnings: {:?}", rules.warnings);

    let nets = allowed_clients.iter().map(|s| s.parse().unwrap()).collect();
    let (domain_allowlist, _) = DomainAllowlist::from_patterns(allowed_domains, false);
    let store = PersistentStore::load_or_new(tmp.path().join("store.json"));

    let state = Arc::new(SharedProxyState {
        rules: Arc::new(rules),
        client_allowlist: Arc::new(ClientAllowlist::new(nets)),
        domain_allowlist: Arc::new(domain_allowlist),
        store,
        max_body_bytes,
        js_timeout_ms: 50,
        js_memory_limit_bytes: 8 * 1024 * 1024,
        trust_loopback_ingress: true,
        flow_store: Arc::new(FlowStore::disabled()),
    });

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = serve_unified(
            "127.0.0.1:0".parse().unwrap(),
            authority,
            state,
            async move {
                let _ = stop_rx.await;
            },
            Some(ready_tx),
        )
        .await;
    });

    let proxy_addr = ready_rx.await.unwrap();
    (proxy_addr, tmp, stop_tx)
}

#[tokio::test]
async fn e2e_http_proxy_rewrites_gzip_js_streaming_and_timeout_fallback() {
    let (upstream_addr, upstream_stop) = start_mock_upstream().await;
    let (proxy_addr, _tmp, proxy_stop) = start_test_proxy(
        vec!["127.0.0.1/32".to_string()],
        vec!["127.0.0.1".to_string()],
        16 * 1024,
    )
    .await;

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{proxy_addr}")).unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. URL Rewrite reject-dict
    let r = client
        .get(format!("http://{upstream_addr}/v1/splash"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.text().await.unwrap(), "{}");

    // 2. URL Rewrite reject-tinygif
    let r = client
        .get(format!("http://{upstream_addr}/v1/pixel.gif"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.bytes().await.unwrap().len(), 43);

    // 3. URL Rewrite 302
    let r = client
        .get(format!("http://{upstream_addr}/old/item42"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(
        r.headers().get("location").unwrap().to_str().unwrap(),
        format!("http://{upstream_addr}/new/item42")
    );

    // 4. Native Body Rewrite on HTML
    let r = client
        .get(format!("http://{upstream_addr}/v1/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.text().await.unwrap(),
        "<html><body><p>Article</p></body></html>"
    );

    // 5. Gzipped JSON rewritten by QuickJS script
    let r = client
        .get(format!("http://{upstream_addr}/v1/feed"))
        .send()
        .await
        .unwrap();
    let body_text = r.text().await.unwrap();
    let json: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    assert_eq!(json["items"].as_array().unwrap().len(), 1);
    assert_eq!(json["items"][0]["id"], 2);

    // 6. JS timeout falls back to untouched original body
    let r = client
        .get(format!("http://{upstream_addr}/v1/timeout"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), r#"{"original":true}"#);

    // 7. Large body (>16 KB) streams cleanly without buffering error or truncation
    let r = client
        .get(format!("http://{upstream_addr}/v1/large"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.bytes().await.unwrap().len(), 64 * 1024);

    let _ = proxy_stop.send(());
    let _ = upstream_stop.send(());
}

#[tokio::test]
async fn e2e_socks5_ingress_rewrites_and_bypasses_non_allowlisted() {
    let (upstream_addr, upstream_stop) = start_mock_upstream().await;
    let (proxy_addr, _tmp, proxy_stop) = start_test_proxy(
        vec!["127.0.0.1/32".to_string()],
        vec!["127.0.0.1".to_string()],
        16 * 1024,
    )
    .await;

    // Connect via SOCKS5 to 127.0.0.1:<upstream_port> (allowlisted)
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    // Greeting: VER=5, NMETHODS=1, METHOD=0(NO AUTH)
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g_resp = [0u8; 2];
    s.read_exact(&mut g_resp).await.unwrap();
    assert_eq!(g_resp, [0x05, 0x00]);

    // CONNECT 127.0.0.1:upstream_port
    let port_be = upstream_addr.port().to_be_bytes();
    s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut c_resp = [0u8; 10];
    s.read_exact(&mut c_resp).await.unwrap();
    assert_eq!(c_resp[1], 0x00);

    // Send plaintext HTTP request through SOCKS5 tunnel -> should hit Body Rewrite!
    let http_req = format!(
        "GET /v1/page HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        upstream_addr.port()
    );
    s.write_all(http_req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    s.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.contains("<html><body><p>Article</p></body></html>"),
        "got: {resp_str}"
    );
    assert!(!resp_str.contains("BUY NOW"));

    let _ = proxy_stop.send(());
    let _ = upstream_stop.send(());
}

#[tokio::test]
async fn e2e_unauthorized_client_ip_rejected() {
    let (upstream_addr, upstream_stop) = start_mock_upstream().await;
    // Allowlist only 192.168.99.99, NOT 127.0.0.1
    let (proxy_addr, _tmp, proxy_stop) = start_test_proxy(
        vec!["192.168.99.99/32".to_string()],
        vec!["127.0.0.1".to_string()],
        16 * 1024,
    )
    .await;

    // HTTP proxy request from 127.0.0.1 -> 403
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();
    let r = client
        .get(format!("http://{upstream_addr}/v1/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // SOCKS5 request from 127.0.0.1 -> 0x02 (not allowed by ruleset)
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g_resp = [0u8; 2];
    s.read_exact(&mut g_resp).await.unwrap();
    assert_eq!(g_resp, [0x05, 0x00]);
    let port_be = upstream_addr.port().to_be_bytes();
    s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut c_resp = [0u8; 10];
    s.read_exact(&mut c_resp).await.unwrap();
    assert_eq!(c_resp[1], 0x02);

    let _ = proxy_stop.send(());
    let _ = upstream_stop.send(());
}

#[tokio::test]
async fn e2e_flow_capture_and_loopback_inspect_api() {
    let (upstream_addr, upstream_stop) = start_mock_upstream().await;
    let tmp = tempfile::tempdir().unwrap();
    ca::ensure_ca(tmp.path(), "Test CA").unwrap();
    let authority = ca::load_authority(tmp.path(), 64).unwrap();

    let sgmodule = r#"
[Body Rewrite]
http-response ^http://.*/v1/page$ "<div class=\"ad\">BUY NOW</div>" "" response-body

[MITM]
hostname = 127.0.0.1
"#;
    let mod_path = tmp.path().join("cap.sgmodule");
    std::fs::write(&mod_path, sgmodule).unwrap();
    let rules = RuleSet::from_file(&mod_path).unwrap();
    let nets = vec!["127.0.0.1/32".parse().unwrap()];
    let (domain_allowlist, _) = DomainAllowlist::from_patterns(&["127.0.0.1".to_string()], false);
    let flow_store = Arc::new(FlowStore::new(false, 50));

    let state = Arc::new(SharedProxyState {
        rules: Arc::new(rules),
        client_allowlist: Arc::new(ClientAllowlist::new(nets)),
        domain_allowlist: Arc::new(domain_allowlist),
        store: PersistentStore::load_or_new(tmp.path().join("store.json")),
        max_body_bytes: 64 * 1024,
        js_timeout_ms: 50,
        js_memory_limit_bytes: 8 * 1024 * 1024,
        trust_loopback_ingress: true,
        flow_store: Arc::clone(&flow_store),
    });

    let (p_ready_tx, p_ready_rx) = tokio::sync::oneshot::channel();
    let (i_ready_tx, i_ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    let mut rx1 = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_unified(
            "127.0.0.1:0".parse().unwrap(),
            authority,
            state,
            async move {
                while !*rx1.borrow() {
                    if rx1.changed().await.is_err() {
                        break;
                    }
                }
            },
            Some(p_ready_tx),
        )
        .await;
    });

    let mut rx2 = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_inspect(
            "127.0.0.1:0".parse().unwrap(),
            flow_store,
            async move {
                while !*rx2.borrow() {
                    if rx2.changed().await.is_err() {
                        break;
                    }
                }
            },
            Some(i_ready_tx),
        )
        .await;
    });

    let proxy_addr = p_ready_rx.await.unwrap();
    let inspect_addr = i_ready_rx.await.unwrap();

    let proxy_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();
    let plain_client = reqwest::Client::new();

    // Capture disabled -> 0 flows recorded
    let r0 = proxy_client
        .get(format!("http://{upstream_addr}/v1/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status(), StatusCode::OK);
    let flows0: serde_json::Value = serde_json::from_slice(
        &plain_client
            .get(format!("http://{inspect_addr}/flows"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(flows0.as_array().unwrap().len(), 0);

    // Enable capture via loopback inspect API -> request is recorded with rewritten body
    plain_client
        .post(format!("http://{inspect_addr}/capture/enable"))
        .send()
        .await
        .unwrap();

    let r1 = proxy_client
        .get(format!("http://{upstream_addr}/v1/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let flows1: serde_json::Value = serde_json::from_slice(
        &plain_client
            .get(format!("http://{inspect_addr}/flows"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let arr = flows1.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["outcome"], "rewritten");
    let fid = arr[0]["id"].as_u64().unwrap();

    let detail: serde_json::Value = serde_json::from_slice(
        &plain_client
            .get(format!("http://{inspect_addr}/flows/{fid}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        detail["resp_body_preview"]
            .as_str()
            .unwrap()
            .contains("<p>Article</p>")
    );

    // Clear resets ring buffer
    plain_client
        .post(format!("http://{inspect_addr}/clear"))
        .send()
        .await
        .unwrap();
    let flows2: serde_json::Value = serde_json::from_slice(
        &plain_client
            .get(format!("http://{inspect_addr}/flows"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(flows2.as_array().unwrap().len(), 0);

    let _ = stop_tx.send(true);
    let _ = upstream_stop.send(());
}
