# `lrk-mitm`

`lrk-mitm` is an optional, standalone Rust HTTPS/HTTP rewrite and ad-blocking proxy designed for [`linux-router-kit`](../../docs/specs/2026-12-17-router-architecture-and-optional-mitm-design.md).

## Key Features

- **Unified HTTP/CONNECT + SOCKS5 Ingress** on a single listen address (default `127.0.0.1:8888`) for zero-code-change integration with DAE `mitm_local` outbounds and local debugging.
- **Dual Allowlist Guardrail**: Only clients in `allowed_clients` AND exact hostnames in `allowed_domains` / `[MITM] hostname` (wildcards disabled unless `--allow-wildcard`) are TLS-intercepted; everything else tunnels untouched.
- **Local Root CA Management**: `ca init` (ECDSA P-256, `0600` private key), `ca info`, `ca destroy`.
- **Native Zero-JS URL/Body Rewriting**: `[URL Rewrite]` (`reject-200`, `reject-204`, `reject-dict`, `reject-array`, `reject-tinygif`, `302`/`307`, `header`), `[Body Rewrite]`, `[Map Local]`, and Quantumult X `[rewrite_local]` syntax using `fancy-regex`.
- **Codec & Streaming Passthrough**: Pure-Rust `gzip` / `deflate` / `br` / `zstd` decoding/encoding, automatic streaming passthrough for responses larger than `max_body_bytes` (default 2 MiB) or non-textual media types (`video/*`, `audio/*`, `image/*`, SSE).
- **QuickJS (`rquickjs`) Script Bridge**: ES2020+ compatible `$request`, `$response`, `$done`, `$persistentStore`, `$prefs`, `$argument`, `console`, `$notification.post` with a strict `100ms` timeout and `16 MiB` memory limit (automatically falling back to the original body on error/timeout).
- **DAE Rule Exporter**: Splits `.sgmodule` / `.plugin` files into DAE `dns.routing.request` (`-> reject`) and `sip(...) && domain(full: ...) -> mitm_local` routing rules.

## Quick Start

```bash
# 1. Build release binary
cargo build --release

# 2. Initialize local Root CA (0600 ca.key)
cargo run -- ca init --ca-dir ./tmp-ca

# 3. Validate module regexes & JS syntax
cargo run -- validate --module examples/demo-adblock.sgmodule

# 4. Export DAE routing & DNS reject rules
cargo run -- export-dae --module examples/demo-adblock.sgmodule --allow-ip 192.168.2.10

# 5. Start unified HTTP/SOCKS5 MITM proxy
cargo run -- serve --ca-dir ./tmp-ca --module examples/demo-adblock.sgmodule --allow-ip 127.0.0.1/32
```
