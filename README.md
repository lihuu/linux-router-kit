# Linux Router Kit

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/lihuu/linux-router-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/lihuu/linux-router-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A standalone IPv4 soft-router toolkit for **Ubuntu Server 26.04 LTS (amd64)**, delivered as a single `.deb` package with a unified Go control daemon, Netlink telemetry, an embedded React + Tabler + ECharts web console, and an optional Rust MITM rewrite & ad-blocking proxy (`lrk-mitm`).

> [!WARNING]
> Network takeover changes routing, firewall rules (`nftables`), DHCP/DNS, and interface bridges. Always validate in an isolated VM first and keep console access available.

## Why Linux Router Kit?

- **One host, native Ubuntu**: Runs directly on standard Ubuntu Server 26.04 LTS using `systemd`, `netplan.io`, `nftables`, `dnsmasq-base`, and `ppp` — no custom firmware forks or locked-down appliances.
- **Safe by design**: Every network transition runs as a `plan -> configure -> confirm` transaction with a **120-second automatic rollback timer** and an early-boot guard (`linux-router-kit-guard.service`).
- **Zero external runtime assets**: The management console (`web/`) is compiled into static assets and embedded inside the Go binary via `embed.FS` with strict CSP and no CDN requests.
- **Modular extras**: Keep the core router lean, or opt into DAE transparent proxying, Tailscale, Xray, `home-dns`, and the standalone `lrk-mitm` engine.

## Architecture

```mermaid
flowchart LR
    WAN["WAN (DHCP / Static / PPPoE)"] --> Host["Ubuntu Server 26.04 LTS"]
    subgraph Host
        Daemon["router-kit daemon<br/>(Go · Netlink · Conntrack)"]
        Guard["nftables (table inet lrk)<br/>+ early-boot guard"]
        DNS["dnsmasq (DHCP / DNS)"]
        Web["Embedded Web Console<br/>(React · Tabler · ECharts)"]
        MITM["lrk-mitm (optional)<br/>Rust · QuickJS · Root CA"]
        Addons["Optional Addons<br/>DAE / Tailscale / Xray"]
    end
    Host --> LAN["LAN Bridge (br-lan)"]
    Daemon --- Guard
    Daemon --- DNS
    Daemon --- Web
    Daemon --- Addons
    Addons -.-> MITM
```

## Key Features

### Core Routing & Guardrails
- **WAN Modes**: `dhcp`, `static`, and `pppoe` (`rp-pppoe.so`, isolated `0600` credential storage, automatic MSS clamping).
- **LAN & Forwarding**: Multi-port bridge (`br-lan`), `dnsmasq` DHCP/DNS, static leases, static routes, and `nftables` port forwarding with live packet/byte counters.
- **Transactional Rollback**: Explicit interface ownership checks, diff previews, and 120-second auto-rollback if new management access isn't confirmed.
- **SSH Audit & Hardening**: `router-kit ssh audit` and `router-kit ssh harden --confirm-keys` (writes a `00-linux-router-kit.conf` drop-in that overrides cloud-init defaults).

### Telemetry & Control Daemon
- Single `linux-router-kit.service` daemon with Netlink interface rate sampling, per-client traffic counters, and `conntrack` inspection/purging.
- Event-driven firewall and route reconciliation on link or PPPoE state changes.

### Embedded Web Console (`web/`)
- React 19 + TypeScript + Tabler + Apache ECharts, embedded via Go `//go:embed all:webdist`.
- Light/dark theme, accent color presets, responsive sidebar layout, and SPA history routing.
- Dedicated views for Overview, Traffic Monitoring, WAN/PPPoE, DHCP & Static Leases, Static Routes, Port Forwards, Security & SSH Audit, DAE, MITM, and Diagnostics.

### Optional Modular Components
- **Lifecycle CLI**: `router-kit init` interactive wizard and `router-kit components status|install|enable|disable|remove`.
- **DAE**: Transparent proxy integration with rule/geo/subscription systemd timers (binary and geo assets supplied separately or installed via CLI).
- **Tailscale**: On-demand WAN `udp/41641`, subnet routing, exit node forwarding, and NAT rules.
- **Xray / `home-dns` / `node-dns`**: Optional addon hooks for loopback proxy and split DNS (`home.arpa`).
- **[`lrk-mitm`](tools/lrk-mitm/README.md)**: Standalone Rust HTTPS/HTTP rewrite and ad-blocking proxy with:
  - Unified HTTP/CONNECT + SOCKS5 ingress (default `127.0.0.1:8888`)
  - Dual allowlist guardrail (`allowed_clients` CIDR + exact `allowed_domains`)
  - Local ECDSA P-256 Root CA (`0600` private key)
  - Surge/Quantumult X `.sgmodule` / `.plugin` rewriting with `fancy-regex`
  - QuickJS (`rquickjs`) script engine (`100 ms` timeout, `16 MiB` memory limit) and streaming passthrough for large/binary bodies
  - Atomic bidirectional DAE rule export (`router-kit mitm sync-dae|unsync-dae`)

## Quick Start

### 1. Try Offline Read-Only Validation (macOS or Linux)

Run against the bundled synthetic configs without modifying any network interface:

```sh
go build -o /tmp/router-kit ./cmd/router-kit
/tmp/router-kit discover -inventory examples/inventory.synthetic.json
/tmp/router-kit validate -config examples/static-single.json -inventory examples/inventory.synthetic.json
/tmp/router-kit preview -config examples/dhcp-bridge.json -inventory examples/inventory.synthetic.json
```

See [docs/usage/readonly-cli.md](docs/usage/readonly-cli.md) for exit codes and configuration fields.

### 2. Build a `.deb` Package (Linux)

Requires Go 1.25+, `dpkg-deb`, Node.js 20+ / `pnpm` (if rebuilding `web/`), and Rust (if bundling `lrk-mitm`):

```sh
# Build core + optional lrk-mitm
sh packaging/build-deb.sh 0.3.9 output

# Skip optional lrk-mitm or reuse existing internal/gateway/webdist/
ROUTER_KIT_SKIP_MITM=1 ROUTER_KIT_SKIP_WEB_BUILD=1 sh packaging/build-deb.sh 0.3.9 output
```

Supported build variables: `ROUTER_KIT_BIN`, `ROUTER_KIT_MITM_BIN`, `ROUTER_KIT_MITM_TARGET`, `ROUTER_KIT_SKIP_MITM`, `ROUTER_KIT_SKIP_WEB_BUILD`, `ROUTER_KIT_DAE` + `ROUTER_KIT_DAE_ASSETS`, and `ROUTER_KIT_ADDONS`.

### 3. Install & Bootstrap on Ubuntu Server 26.04 LTS

```sh
sudo apt install ./linux-router-kit_0.3.9_amd64.deb
sudo router-kit init       # Optional interactive component setup
sudo router-kit bootstrap  # Detect WAN/LAN, preview plan, apply with 120s rollback
```

Open `https://<lan-ip>/` (or `https://<lan-ip>:8443/`) from the LAN. Default first-login credentials are `admin` / `admin`; the console enforces an immediate password change before unlocking APIs.

To harden SSH after verifying key-based login works:

```sh
sudo router-kit ssh audit
sudo router-kit ssh harden --confirm-keys
```

## Project Layout

| Path | Description |
| --- | --- |
| `cmd/router-kit/` | CLI & daemon entrypoint |
| `internal/router/` | Config model, validation, discovery, and Netplan renderer |
| `internal/nettxn/` | Transactional state store & rollback journal |
| `internal/netstate/` | Netlink telemetry, `nftables` counter parsing, and `conntrack` |
| `internal/gateway/` | Unified daemon, firewall/PPPoE/Tailscale/SSH/DAE/MITM managers, Web API, and embedded frontend (`webdist/`) |
| `web/` | Vite + React 19 + TypeScript + Tabler + ECharts source |
| `tools/lrk-mitm/` | Optional Rust MITM rewrite & ad-blocking proxy |
| `packaging/` | `build-deb.sh`, systemd units, PPP hooks, and maintainer scripts |
| `examples/` | Synthetic configs and inventories for offline checks |
| `docs/specs/` | Architecture and feature design specs |
| `docs/usage/readonly-cli.md` | Read-only offline CLI guide |

## Development & Testing

```sh
# Go backend
go test -race -count=1 ./...
go vet ./...

# Web console
pnpm --dir web install --frozen-lockfile
pnpm --dir web run build

# Optional Rust MITM proxy
cargo test --manifest-path tools/lrk-mitm/Cargo.toml
cargo clippy --manifest-path tools/lrk-mitm/Cargo.toml --all-targets -- -D warnings
```

## Current Status & Known Limitations

- Verified on Ubuntu 26.04 LTS x86-64 soft-router hardware (DHCP WAN, multi-port `br-lan`, Web console, DAE, Tailscale, `lrk-mitm`, SSH hardening) and Hyper-V labs.
- **PPPoE** has been verified against a simulated `pppoe-server` in Hyper-V; testing on a live ISP bridge-mode modem is still recommended before cutover.
- **Fresh blank-VM end-to-end install** (`dpkg -i -> router-kit init -> bootstrap`) has unit tests and dry-run coverage; full cold-VM walkthrough is still on the checklist.
- **IPv4-only** at this time.

## Security

- Never expose the Web console directly to the public WAN.
- When enabling `tailscale_management`, restrict allowed devices via Tailscale ACLs rather than relying on `100.64.0.0/10` alone.
- Keep real site configs, PPPoE passwords, proxy nodes, subscription URLs, and private keys out of Git (`examples/site-home.json` is gitignored).
- See [SECURITY.md](SECURITY.md) for full trust boundaries and vulnerability reporting.

## License

[MIT License](LICENSE)
