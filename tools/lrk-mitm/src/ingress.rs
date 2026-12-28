use crate::proxy::{LrkHandler, SharedProxyState};
use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use hudsucker::{Proxy, certificate_authority::RcgenAuthority, rustls::crypto::aws_lc_rs};
use hyper::service::service_fn;
use hyper::{Request, Response, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

pub struct PrefixedStream<S> {
    prefix: Bytes,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let rem = &self.prefix[self.offset..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Starts the unified HTTP/HTTPS + SOCKS5 proxy server.
/// `ready_tx` (optional) receives the bound external `SocketAddr` (useful when binding `:0` in tests).
pub async fn serve_unified(
    listen_addr: SocketAddr,
    ca: RcgenAuthority,
    state: Arc<SharedProxyState>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ready_tx: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    // Bind internal Hudsucker HTTP/CONNECT engine on loopback ephemeral port.
    let internal_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed to bind internal Hudsucker loopback listener")?;
    let internal_addr = internal_listener.local_addr()?;

    let (hs_stop_tx, hs_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let handler = LrkHandler::new(Arc::clone(&state));
    let proxy = Proxy::builder()
        .with_listener(internal_listener)
        .with_ca(ca)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler)
        .with_graceful_shutdown(async move {
            let _ = hs_stop_rx.await;
        })
        .build()
        .map_err(|e| anyhow::anyhow!("failed to build Hudsucker proxy: {e}"))?;

    tokio::spawn(async move {
        if let Err(e) = proxy.start().await {
            tracing::error!(error = %e, "internal Hudsucker proxy stopped with error");
        }
    });

    let external_listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind external listener on {listen_addr}"))?;
    let bound_addr = external_listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(bound_addr);
    }

    tracing::info!(
        listen = %bound_addr,
        internal_hudsucker = %internal_addr,
        "lrk-mitm unified HTTP/SOCKS5 proxy listening"
    );

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let _ = hs_stop_tx.send(());
                break;
            }
            accepted = external_listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            if let Err(e) = handle_ingress_conn(stream, peer_addr, internal_addr, st).await {
                                tracing::debug!(peer = %peer_addr, error = %e, "connection closed");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept error");
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_ingress_conn(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    internal_addr: SocketAddr,
    state: Arc<SharedProxyState>,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = client.peek(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    let client_allowed = state.client_allowlist.is_allowed(peer_addr.ip());

    if first[0] == 0x05 {
        handle_socks5(client, peer_addr, client_allowed, internal_addr, state).await
    } else {
        if !client_allowed {
            tracing::warn!(peer = %peer_addr, "rejected unauthorized HTTP proxy client");
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let mut internal = TcpStream::connect(internal_addr).await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut internal).await;
        Ok(())
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    client_allowed: bool,
    internal_addr: SocketAddr,
    state: Arc<SharedProxyState>,
) -> Result<()> {
    // 1. Greeting: VER(1)=0x05, NMETHODS(1), METHODS(N)
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        anyhow::bail!("invalid SOCKS version {}", hdr[0]);
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xff]).await?;
        anyhow::bail!("SOCKS5 client does not support NO AUTH");
    }
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER(1)=0x05, CMD(1), RSV(1), ATYP(1), DST.ADDR, DST.PORT(2)
    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        // Command not supported
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        anyhow::bail!("unsupported SOCKS5 command {}", req_hdr[1]);
    }

    let target_host = match req_hdr[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr).await?;
            IpAddr::V4(Ipv4Addr::from(addr)).to_string()
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            client.read_exact(&mut len_b).await?;
            let mut dom = vec![0u8; len_b[0] as usize];
            client.read_exact(&mut dom).await?;
            String::from_utf8(dom).context("non-utf8 SOCKS5 domain")?
        }
        0x04 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr).await?;
            IpAddr::V6(Ipv6Addr::from(addr)).to_string()
        }
        other => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            anyhow::bail!("unsupported SOCKS5 ATYP {other}");
        }
    };

    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).await?;
    let target_port = u16::from_be_bytes(port_b);

    if !client_allowed {
        tracing::warn!(peer = %peer_addr, target = %target_host, "rejected unauthorized SOCKS5 client");
        // 0x02: connection not allowed by ruleset
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    // Reply success
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    // Read initial payload bytes to distinguish TLS vs plaintext HTTP vs non-HTTP TCP.
    let mut initial = BytesMut::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    initial.extend_from_slice(&buf[..n]);

    // If TLS ClientHello (0x16 0x03 ...), ensure full record is buffered for SNI inspection.
    if initial.len() >= 5 && initial[0] == 0x16 && initial[1] == 0x03 {
        let rec_len = u16::from_be_bytes([initial[3], initial[4]]) as usize;
        let total_needed = (5 + rec_len).min(16 * 1024);
        while initial.len() < total_needed {
            let m = client.read(&mut buf).await?;
            if m == 0 {
                break;
            }
            initial.extend_from_slice(&buf[..m]);
        }

        let sni = parse_tls_client_hello_sni(&initial);
        let effective_host = sni.as_deref().unwrap_or(&target_host);

        if state.domain_allowlist.matches(effective_host) {
            let authority = format_authority(effective_host, target_port);
            let mut hs = TcpStream::connect(internal_addr).await?;
            let connect_req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            hs.write_all(connect_req.as_bytes()).await?;
            read_http_connect_200(&mut hs).await?;

            let mut prefixed = PrefixedStream::new(initial.freeze(), client);
            let _ = tokio::io::copy_bidirectional(&mut prefixed, &mut hs).await;
            return Ok(());
        } else {
            tracing::trace!(target = %effective_host, "SOCKS5 TLS bypass (domain not allowlisted)");
            let mut prefixed = PrefixedStream::new(initial.freeze(), client);
            let mut upstream = connect_target(&target_host, target_port).await?;
            let _ = tokio::io::copy_bidirectional(&mut prefixed, &mut upstream).await;
            return Ok(());
        }
    }

    // Check plaintext HTTP over SOCKS5
    if looks_like_http_request(&initial) {
        while !initial.windows(4).any(|w| w == b"\r\n\r\n") && initial.len() < 4096 {
            let m = client.read(&mut buf).await?;
            if m == 0 {
                break;
            }
            initial.extend_from_slice(&buf[..m]);
        }
        let http_host = parse_http_host_header(&initial);
        let effective_host = http_host.as_deref().unwrap_or(&target_host);
        if state.domain_allowlist.matches(effective_host) {
            let authority_str = format_http_authority(effective_host, target_port);
            let prefixed = PrefixedStream::new(initial.freeze(), client);
            serve_plain_http_socks5(prefixed, peer_addr, authority_str, state).await?;
            return Ok(());
        }
    }

    // Direct TCP passthrough for all other SOCKS5 traffic
    let mut prefixed = PrefixedStream::new(initial.freeze(), client);
    let mut upstream = connect_target(&target_host, target_port).await?;
    let _ = tokio::io::copy_bidirectional(&mut prefixed, &mut upstream).await;
    Ok(())
}

async fn connect_target(host: &str, port: u16) -> Result<TcpStream> {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    TcpStream::connect(&addr)
        .await
        .with_context(|| format!("failed to connect upstream {addr}"))
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_http_authority(host: &str, port: u16) -> String {
    if port == 80 {
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else {
        format_authority(host, port)
    }
}

fn parse_http_host_header(buf: &[u8]) -> Option<String> {
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..header_end]).ok()?;
    for line in text.lines().skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("host") {
            continue;
        }
        let raw = val.trim();
        if raw.is_empty() {
            return None;
        }
        if let Some(rest) = raw.strip_prefix('[') {
            if let Some((ip6, _)) = rest.split_once(']') {
                return Some(ip6.to_string());
            }
            return None;
        }
        return Some(raw.split(':').next().unwrap_or(raw).to_string());
    }
    None
}

async fn read_http_connect_200(stream: &mut TcpStream) -> Result<()> {
    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while buf.len() < 8192 {
        let n = stream.read(&mut b).await?;
        if n == 0 {
            anyhow::bail!("unexpected EOF waiting for internal CONNECT response");
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&buf);
            if text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200") {
                return Ok(());
            }
            anyhow::bail!(
                "internal CONNECT rejected: {}",
                text.lines().next().unwrap_or("")
            );
        }
    }
    anyhow::bail!("internal CONNECT response headers too large");
}

fn looks_like_http_request(buf: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    PREFIXES.iter().any(|p| buf.starts_with(p))
}

async fn serve_plain_http_socks5(
    stream: PrefixedStream<TcpStream>,
    peer_addr: SocketAddr,
    authority: String,
    state: Arc<SharedProxyState>,
) -> Result<()> {
    use hudsucker::{Body, RequestOrResponse};
    use hyper_util::client::legacy::connect::HttpConnector;

    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    let client: Client<HttpConnector, Body> =
        Client::builder(TokioExecutor::new()).build(connector);

    let auth: http::uri::Authority = authority.parse().context("invalid authority")?;
    let handler = LrkHandler::new(state);

    let service = service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let client = client.clone();
        let mut handler = handler.clone();
        let auth = auth.clone();
        async move {
            if req.uri().scheme().is_none() {
                let mut parts = req.uri().clone().into_parts();
                parts.scheme = Some(http::uri::Scheme::HTTP);
                parts.authority = Some(auth);
                if let Ok(u) = Uri::from_parts(parts) {
                    *req.uri_mut() = u;
                }
            }
            let req = match handler
                .process_request_with_ip(peer_addr.ip(), req.map(Body::from))
                .await
            {
                RequestOrResponse::Request(r) => r,
                RequestOrResponse::Response(res) => return Ok::<_, Infallible>(res),
            };
            let mut outbound = req;
            outbound.headers_mut().remove(http::header::HOST);
            match client.request(outbound).await {
                Ok(res) => Ok(handler.process_response(res.map(Body::from)).await),
                Err(e) => {
                    tracing::warn!(error = %e, "SOCKS5 HTTP upstream error");
                    Ok(Response::builder()
                        .status(502)
                        .body(Body::empty())
                        .expect("valid 502"))
                }
            }
        }
    });

    ServerBuilder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await
        .map_err(|e| anyhow::anyhow!("SOCKS5 HTTP serve error: {e}"))?;

    Ok(())
}

/// Parses the SNI server_name extension from a raw TLS ClientHello record.
pub fn parse_tls_client_hello_sni(record: &[u8]) -> Option<String> {
    if record.len() < 5 || record[0] != 0x16 || record[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let payload = record.get(5..5usize.saturating_add(rec_len).min(record.len()))?;
    // Handshake header: msg_type(1)=0x01, length(3)
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let mut pos = 4;
    // client_version(2) + random(32)
    pos += 2 + 32;
    let sid_len = *payload.get(pos)? as usize;
    pos += 1 + sid_len;

    let cs_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;

    let cm_len = *payload.get(pos)? as usize;
    pos += 1 + cm_len;

    let ext_total_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total_len).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        let next = pos.saturating_add(ext_len).min(ext_end);
        if ext_type == 0x0000 && pos + 2 <= next {
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            let mut lpos = pos + 2;
            let lend = lpos.saturating_add(list_len).min(next);
            while lpos + 3 <= lend {
                let name_type = payload[lpos];
                let name_len = u16::from_be_bytes([payload[lpos + 1], payload[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len <= lend && name_type == 0x00 {
                    return std::str::from_utf8(&payload[lpos..lpos + name_len])
                        .ok()
                        .map(|s| s.to_string());
                }
                lpos += name_len;
            }
        }
        pos = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BufMut;

    #[test]
    fn parses_sni_from_synthetic_client_hello() {
        let sni = b"api.example.com";
        let mut sni_ext = BytesMut::new();
        let list_len = 1 + 2 + sni.len();
        sni_ext.put_u16(0x0000); // server_name ext
        sni_ext.put_u16((2 + list_len) as u16);
        sni_ext.put_u16(list_len as u16);
        sni_ext.put_u8(0x00); // host_name
        sni_ext.put_u16(sni.len() as u16);
        sni_ext.put_slice(sni);

        let mut ch = BytesMut::new();
        ch.put_u16(0x0303); // TLS 1.2
        ch.put_slice(&[0u8; 32]); // random
        ch.put_u8(0); // session id len
        ch.put_u16(2); // cipher suites len
        ch.put_u16(0x1301);
        ch.put_u8(1); // compression methods len
        ch.put_u8(0);
        ch.put_u16(sni_ext.len() as u16);
        ch.put_slice(&sni_ext);

        let mut hs = BytesMut::new();
        hs.put_u8(0x01); // ClientHello
        let ch_len = ch.len() as u32;
        hs.put_u8(((ch_len >> 16) & 0xff) as u8);
        hs.put_u8(((ch_len >> 8) & 0xff) as u8);
        hs.put_u8((ch_len & 0xff) as u8);
        hs.put_slice(&ch);

        let mut rec = BytesMut::new();
        rec.put_u8(0x16);
        rec.put_u16(0x0301);
        rec.put_u16(hs.len() as u16);
        rec.put_slice(&hs);

        assert_eq!(
            parse_tls_client_hello_sni(&rec).as_deref(),
            Some("api.example.com")
        );
    }

    #[test]
    fn parses_http_host_header_and_formats_http_authority() {
        assert_eq!(
            parse_http_host_header(b"GET /v1/feed HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
                .as_deref(),
            Some("api.example.test")
        );
        assert_eq!(
            parse_http_host_header(
                b"GET /v1/feed HTTP/1.1\r\nhost: api.example.test:8080\r\n\r\n"
            )
            .as_deref(),
            Some("api.example.test")
        );
        assert_eq!(
            parse_http_host_header(b"GET /v1/feed HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n")
                .as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(format_http_authority("api.example.test", 80), "api.example.test");
        assert_eq!(
            format_http_authority("api.example.test", 8080),
            "api.example.test:8080"
        );
        assert_eq!(format_http_authority("::1", 80), "[::1]");
        assert_eq!(format_http_authority("::1", 8080), "[::1]:8080");
    }
}
