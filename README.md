# Linux Router Kit

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/lihuu/linux-router-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/lihuu/linux-router-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A standalone IPv4/IPv6 dual-stack soft-router toolkit for **Ubuntu Server 26.04 LTS (amd64)**, delivered as a single `.deb` package with a unified Go control daemon, Netlink telemetry, an embedded React + Tabler + ECharts web console, and an optional Rust MITM rewrite & ad-blocking proxy (`lrk-mitm`).

> [!WARNING]
> Network takeover changes routing, firewall rules (`nftables`), DHCP/DNS, and interface bridges. Always validate in an isolated VM first and keep console access available.

## Why Linux Router Kit?

- **One host, native Ubuntu**: Runs directly on standard Ubuntu Server 26.04 LTS using `systemd`, `netplan.io`, `nftables`, `dnsmasq-base`, `ppp`, and `dhcpcd-base` — no custom firmware forks or locked-down appliances.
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
        DNS["dnsmasq (DHCP / DNS / RA)"]
        DHCP6C["dhcpcd (IPv6-only PD)"]
        Web["Embedded Web Console<br/>(React · Tabler · ECharts)"]
        MITM["lrk-mitm (optional)<br/>Rust · QuickJS · Root CA"]
        Addons["Optional Addons<br/>DAE / Tailscale / Xray"]
    end
    Host --> LAN["LAN Bridge (br-lan)"]
    Daemon --- Guard
    Daemon --- DNS
    Daemon --- DHCP6C
    Daemon --- Web
    Daemon --- Addons
    Addons -.-> MITM
```

## Key Features

### Core Routing & Guardrails
- **WAN Modes**: `dhcp`, `static`, and `pppoe` (`rp-pppoe.so`, isolated `0600` credential storage, automatic IPv4/IPv6 MSS clamping).
- **IPv4/IPv6 Dual-Stack (Opt-In)**:
  - Disabled by default for zero-impact IPv4 upgrades; decoupled WAN (`auto` / `static` / `disabled`) and LAN (`slaac` / `disabled` router-only + optional ULA) configuration.
  - Managed IPv6-only `dhcpcd` (`linux-router-kit-dhcp6c.service`) for DHCPv6-PD and PPPoE IPv6CP, paired with `dnsmasq` `constructor:<lan>` SLAAC + stateless DHCPv6 (RDNSS) and graceful prefix deprecation on re-dial.
  - Strict native stateful IPv6 firewall (no NAT66): default-drop WAN→LAN, RFC 4890 minimum ICMPv6, management ports isolated from WAN IPv6, and dynamic-prefix-resilient **IPv6 Pinhole** rules (`suffix` bitmask or `address` GUA).
  - Fault isolation: IPv6 `dhcp6c` or upstream PD failures never roll back or disrupt the IPv4 core.
- **LAN & Forwarding**: Multi-port bridge (`br-lan`), `dnsmasq` DHCP/DNS/RA, static leases, static routes, and `nftables` IPv4 port forwarding with live packet/byte counters.
- **Transactional Rollback**: Explicit interface ownership checks, diff previews, and 120-second auto-rollback if new management access isn't confirmed.
- **SSH Audit & Hardening**: `router-kit ssh audit` and `router-kit ssh harden --confirm-keys` (writes a `00-linux-router-kit.conf` drop-in that overrides cloud-init defaults).

### Telemetry & Control Daemon
- Single `linux-router-kit.service` daemon with Netlink interface rate sampling, per-client IPv4 traffic counters, IPv4/IPv6 routing & ARP/NDP neighbor tables, and `conntrack` inspection/purging (including IPv6 inbound conntrack purge on firewall self-heal).
- Event-driven firewall and route reconciliation on link, PPPoE, or DHCPv6-PD state changes.

### Embedded Web Console (`web/`)
- React 19 + TypeScript + Tabler + Apache ECharts, embedded via Go `//go:embed all:webdist`.
- Light/dark theme, accent color presets, responsive sidebar layout, and SPA history routing.
- Dedicated views for Overview, Traffic Monitoring, WAN/PPPoE & IPv6, DHCP & LAN IPv6 / NDP, Static Routes, Port Forwards & IPv6 Pinhole, Security & SSH Audit, DAE (masked subscriptions/single nodes, `routing {}` presets & rules editor, flat JSON `rule_sets` profile editor), MITM, and Dual-Stack Diagnostics (`ping`/`ping6`, `A`/`AAAA`, `dhcp6c` logs, read-only service inventory & health panel).

### Optional Modular Components & Decoupled Lifecycle
- **Interactive Wizard & Lifecycle CLI**: `router-kit init` interactive TUI (`huh`) with DAE release source selector (`--repo` / `--dae-repo`, quota-free direct release download redirect), `router-kit components status|install|enable|disable|remove`, `router-kit services [status|list|audit] [--json]|logs <unit>`, `router-kit timers [status|list] [--json]|run|enable|disable|logs`, and `router-kit ready core|lan`.
- **One-Way Core/Component Decoupling**: Core and optional units run inside `linux-router-kit.slice` with decoupled `linux-router-kit-core.target` and `linux-router-kit-components.target` (`After=` only, no `Requires=`/`Wants=`), a `needrestart` override protecting `linux-router-kit`, `systemd-networkd`, and `systemd-resolved` (`/etc/needrestart/conf.d/90-linux-router-kit.conf`), and a 30s daemon health loop feeding the Diagnostics UI panel.
- **DAE**: Transparent proxy integration with dual-stack LAN IPv6 support (`custom_dae`), rule/geo/subscription systemd timers, and Web UI management for masked subscriptions/single nodes, `routing {}` rules with presets, and flat JSON `rule_sets` profiles (`/etc/linux-router-kit/dae-rules.json`, validated with `dae validate` before atomic write & reload).
- **Tailscale**: On-demand WAN `udp/41641` IPv4/IPv6 dual-stack direct traversal, subnet routing, exit node forwarding, and NAT rules.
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
/tmp/router-kit validate -config examples/dual-stack-bridge.json -inventory examples/inventory.synthetic.json
```

See [docs/usage/readonly-cli.md](docs/usage/readonly-cli.md) for exit codes and configuration fields.

### 2. Build a `.deb` Package (Linux)

Requires Go 1.25+, `dpkg-deb`, Node.js 20+ / `pnpm` (if rebuilding `web/`), and Rust (if bundling `lrk-mitm`):

```sh
# Build core + optional lrk-mitm
sh packaging/build-deb.sh 0.5.0 output

# Skip optional lrk-mitm or reuse existing internal/gateway/webdist/
ROUTER_KIT_SKIP_MITM=1 ROUTER_KIT_SKIP_WEB_BUILD=1 sh packaging/build-deb.sh 0.5.0 output
```

Supported build variables: `ROUTER_KIT_BIN`, `ROUTER_KIT_MITM_BIN`, `ROUTER_KIT_MITM_TARGET`, `ROUTER_KIT_SKIP_MITM`, `ROUTER_KIT_SKIP_WEB_BUILD`, `ROUTER_KIT_DAE` + `ROUTER_KIT_DAE_ASSETS`, and `ROUTER_KIT_ADDONS`.

### 3. Install & Bootstrap on Ubuntu Server 26.04 LTS

```sh
sudo apt install ./linux-router-kit_0.5.0_amd64.deb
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

## Current Status & Phase 2 Roadmap

- Verified on Ubuntu 26.04 LTS x86-64 soft-router hardware (DHCP WAN, multi-port `br-lan`, Web console, DAE, Tailscale, `lrk-mitm`, SSH hardening) and Hyper-V labs (including IPv4/IPv6 dual-stack DHCPv6-PD, PPPoE IPv6CP, Pinhole rules, and lockdown/rollback checks).
- **PPPoE & Live ISP PD**: Verified against a simulated `pppoe-server` + DHCPv6-PD upstream in Hyper-V; testing on a live ISP bridge-mode modem is still recommended before cutover.
- **Fresh blank-VM end-to-end install** (`dpkg -i -> router-kit init -> bootstrap`) has unit tests and dry-run coverage; full cold-VM walkthrough remains on the verification checklist.
- **Shipped in `v0.5.0`**:
  - `router-kit init` interactive TUI (`huh`) with DAE release source selector (`--repo` / `--dae-repo`, quota-free direct release download redirect)
  - Web UI DAE subscription & single-node masked management (`dae_sources`), `routing {}` rules editor with presets, and flat JSON `rule_sets` profile editor (`/etc/linux-router-kit/dae-rules.json`)
  - Core / managed-component one-way decoupling (`linux-router-kit.slice`, `linux-router-kit-core.target` / `linux-router-kit-components.target`, `needrestart` override, `services` / `timers` / `ready` CLI, 30s daemon health loop, and read-only service inventory panel in Diagnostics)
- **Completed on `main` (post-`v0.5.0`)**:
  - Non-decrypting `tcpdump` `.pcap` capture download in the Diagnostics console (allowlisted iface/proto/port, capped at 15 s / 2000 packets / 4 MiB)
  - LAN-only IPv6 `:8443` listener support for the Web console (binds per-LAN-address only, never `[::]` or WAN IPv6, with hot-rebind and LAN-scoped `nftables` rules)
  - MAC-aggregated per-client dual-stack IPv4/IPv6 traffic accounting (`client_up6` / `client_down6` dynamic sets, combined totals + per-family breakdown, and stack toggle in Traffic UI)
  - Tailscale IPv6 subnet route advertisement & IPv6 Exit Node (strictly scoped to `fd7a:115c:a1e0::/48`, LAN IPv6 stays strictly non-NAT66)
  - `lrk-mitm` IPv6 client allowlists & DAE `sip(...)` export (NDP GUA/ULA device discovery, `::1/128` preservation, IPv4/IPv6 CIDR normalization)
- **Deferred to Phase 2**:
  - Stateful DHCPv6 (IA_NA server) / IPv6 static leases, and NAT66 / NDP Proxy evaluation (when upstream provides no PD)
  - AI-assisted configuration workflow phase 2 (expanding the installable `skills/linux-router-kit-config` Agent Skill and guided setup flow)

## Security

- Never expose the Web console directly to the public WAN.
- When enabling `tailscale_management`, restrict allowed devices via Tailscale ACLs rather than relying on `100.64.0.0/10` alone.
- Keep real site configs, PPPoE passwords, proxy nodes, subscription URLs, and private keys out of Git (`examples/site-home.json` is gitignored).
- See [SECURITY.md](SECURITY.md) for full trust boundaries and vulnerability reporting.

## License

[MIT License](LICENSE)
