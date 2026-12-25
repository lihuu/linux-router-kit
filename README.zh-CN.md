# Linux Router Kit

[English](README.md) | **简体中文**

[![CI](https://github.com/lihuu/linux-router-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/lihuu/linux-router-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

面向 **Ubuntu Server 26.04 LTS (amd64)** 的独立 IPv4/IPv6 双栈软路由套件。以单个 `.deb` 包交付，内置 Go 统一控制守护进程、Netlink 实时遥测、内嵌 React + Tabler + ECharts 局域网管理台，以及可选的 Rust MITM 改写/去广告代理（`lrk-mitm`）。

> [!WARNING]
> 接管网络会修改路由、防火墙规则（`nftables`）、DHCP/DNS 与网桥配置。请务必先在隔离虚拟机中验证，并保留本地控制台或带外管理通道。

## 设计特点

- **原生 Ubuntu，零魔改系统**：直接运行在标准 Ubuntu Server 26.04 LTS 之上，复用 `systemd`、`netplan.io`、`nftables`、`dnsmasq-base`、`ppp` 和 `dhcpcd-base`。
- **安全护栏与自动回滚**：网络变更采用 `plan -> configure -> confirm` 事务流程，提供 **120 秒超时自动回滚** 与开机早期护栏（`linux-router-kit-guard.service`）。
- **单二进制零外网依赖**：前端控制台（`web/`）构建后通过 Go `embed.FS` 内嵌进主程序，严格 CSP，运行时零外部 CDN 请求。
- **模块化按需扩展**：核心路由保持轻量，按需启用 DAE 透明代理、Tailscale、Xray、`home-dns` 与独立 Rust `lrk-mitm` 引擎。

## 核心功能

### 基础路由与安全防护
- **WAN 接入**：支持 `dhcp`、`static`、`pppoe`（`rp-pppoe.so`、`0600` 独立凭据存储、自动 IPv4/IPv6 MSS 钳制）。
- **IPv4/IPv6 双栈（默认关闭、按需显式开启）**：
  - WAN（`auto` / `static` / `disabled`）与 LAN（`slaac` / 仅路由器本机 `disabled` + 可选 ULA）解耦配置，既有纯 IPv4 升级零改动。
  - 受管 IPv6-only `dhcpcd`（`linux-router-kit-dhcp6c.service`）统一负责 DHCPv6-PD 与 PPPoE IPv6CP，联动 `dnsmasq`（`constructor:<lan>`）下发 SLAAC + 无状态 DHCPv6（RDNSS），重拨换前缀时自动废弃旧前缀。
  - 原生无 NAT66 + 严格有状态防火墙：默认拒绝 WAN→LAN 新建入站、按 RFC 4890 放行最小必需 ICMPv6、管理端口绝不暴露至 WAN IPv6，并提供抗动态换前缀的 **IPv6 入站放行（Pinhole）**（支持 `suffix` 接口后缀掩码与 `address` 完整公网地址两种模式）。
  - 故障隔离：上游无 PD 或 `dhcp6c` 异常不会触发 IPv4 事务回滚或中断基础网络。
- **LAN 与转发**：多口网桥（`br-lan`）、`dnsmasq` DHCP/DNS/RA、静态租约、静态路由、`nftables` IPv4 端口映射（含实时包/字节命中计数）。
- **事务保护**：显式检查网卡归属、可读变更预览、120 秒未确认自动恢复。
- **SSH 审计与加固**：`router-kit ssh audit` / `router-kit ssh harden --confirm-keys`（通过 `00-linux-router-kit.conf` 优先级覆盖 cloud-init 默认配置）。

### 统一守护进程与遥测
- 单一 `linux-router-kit.service` 守护进程，基于 Netlink 实现网卡速率采样、客户端 IPv4 流量计数、IPv4/IPv6 路由与 ARP/NDP 邻居观测，以及 `conntrack` 查询/清理（含防火墙自愈时清理残留 IPv6 入站连接）。
- 链路、PPPoE 或 DHCPv6-PD 状态变更时事件驱动自动调和防火墙与路由。

### 内嵌 Web 控制台（`web/`）
- 基于 React 19 + TypeScript + Tabler + Apache ECharts，支持浅色/深色主题、多套主色预设、响应式侧栏与 SPA 历史路由。
- 提供系统概览、流量监控、WAN/PPPoE 与 IPv6、DHCP 与 LAN IPv6/NDP、静态路由、端口映射与 IPv6 Pinhole、安全与 SSH 审计、DAE（脱敏订阅/单节点管理、含预设的 `routing {}` 规则编辑器与扁平 JSON `rule_sets` 配置编辑器）、MITM、双栈诊断（`ping`/`ping6`、`A`/`AAAA`、`dhcp6c` 日志与只读服务清单/健康面板）页面。

### 可选组件与单向解耦
- **交互向导与生命周期 CLI**：`router-kit init` 交互式 TUI（`huh`）支持 DAE 发布源选择（`--repo` / `--dae-repo`，优先无配额直链下载），并提供 `router-kit components status|install|enable|disable|remove`、`router-kit services [status|list|audit] [--json]|logs <unit>`、`router-kit timers [status|list] [--json]|run|enable|disable|logs` 与 `router-kit ready core|lan`。
- **核心与附加组件单向解耦**：核心与受管组件统一归入 `linux-router-kit.slice`，拆分为 `linux-router-kit-core.target` 与 `linux-router-kit-components.target`（仅 `After=` 排序、无 `Requires=`/`Wants=` 反向依赖），附带 `needrestart` 覆盖规则（`/etc/needrestart/conf.d/90-linux-router-kit.conf` 保护核心与网络单元），并由守护进程 30 秒健康巡检驱动诊断页只读服务面板。
- **DAE**：透明代理联动（支持双栈 `custom_dae` 放开 LAN IPv6）、规则/Geo/订阅定时更新 unit，以及 Web UI 脱敏订阅/单节点管理、含预设的 `routing {}` 规则编辑与扁平 JSON `rule_sets` 配置（`/etc/linux-router-kit/dae-rules.json`，保存时编译并经 `dae validate` 校验后原子写入与热重载）。
- **Tailscale**：按需联动 WAN `udp/41641` IPv4/IPv6 双栈直连打洞、子网路由、Exit Node 转发与 NAT。
- **Xray / `home-dns` / `node-dns`**：回环代理与 `home.arpa` 内网分流挂钩。
- **[`lrk-mitm`](tools/lrk-mitm/README.md)**：独立的 Rust HTTPS/HTTP 改写与去广告代理，支持 HTTP/CONNECT + SOCKS5 同端口入口、客户端 IP 与精确域名双白名单、ECDSA P-256 本地 Root CA、Surge/QX 规则改写、QuickJS（`rquickjs`）受限脚本引擎（100 ms 超时 / 16 MiB 内存上限）、大响应流式透传，以及 DAE 规则双向原子同步。

## 快速开始

### 1. 离线只读体验（macOS / Linux）

使用仓库内的合成配置体验命令行流程，不修改任何系统网络：

```sh
go build -o /tmp/router-kit ./cmd/router-kit
/tmp/router-kit discover -inventory examples/inventory.synthetic.json
/tmp/router-kit validate -config examples/static-single.json -inventory examples/inventory.synthetic.json
/tmp/router-kit preview -config examples/dhcp-bridge.json -inventory examples/inventory.synthetic.json
/tmp/router-kit validate -config examples/dual-stack-bridge.json -inventory examples/inventory.synthetic.json
```

退出码与字段说明见 [docs/usage/readonly-cli.md](docs/usage/readonly-cli.md)。

### 2. 构建 `.deb` 安装包（Linux）

需要 Go 1.25+、`dpkg-deb`；重编前端需 Node.js 20+ / `pnpm`，包含 `lrk-mitm` 需 Rust 工具链：

```sh
# 默认构建（含 lrk-mitm）
sh packaging/build-deb.sh 0.5.0 output

# 跳过 lrk-mitm 或复用已有 internal/gateway/webdist/
ROUTER_KIT_SKIP_MITM=1 ROUTER_KIT_SKIP_WEB_BUILD=1 sh packaging/build-deb.sh 0.5.0 output
```

### 3. 在 Ubuntu Server 26.04 LTS 上安装与初始化

```sh
sudo apt install ./linux-router-kit_0.5.0_amd64.deb
sudo router-kit init       # 交互式选择可选组件
sudo router-kit bootstrap  # 自动识别 WAN/LAN，预览后带 120 秒回滚接管
```

从局域网访问 `https://<lan-ip>/`（或 `https://<lan-ip>:8443/`）。首次登录默认账号密码为 `admin` / `admin`，系统会强制要求立即修改密码后才解锁管理 API。

确认公钥 SSH 登录正常后，可执行 SSH 加固：

```sh
sudo router-kit ssh audit
sudo router-kit ssh harden --confirm-keys
```

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `cmd/router-kit/` | CLI 与守护进程入口 |
| `internal/router/` | 配置模型、校验、发现与 Netplan 生成 |
| `internal/nettxn/` | 事务状态存储与回滚日志 |
| `internal/netstate/` | Netlink 遥测、`nftables` 计数解析与 `conntrack` |
| `internal/gateway/` | 守护进程、防火墙/PPPoE/Tailscale/SSH/DAE/MITM 管理、Web API 与内嵌前端 |
| `web/` | Vite + React 19 + TypeScript + Tabler + ECharts 前端源码 |
| `tools/lrk-mitm/` | 可选的独立 Rust MITM 改写与去广告代理 |
| `packaging/` | `build-deb.sh`、systemd unit、PPP hook 与打包脚本 |
| `examples/` | 供离线校验使用的合成配置与网卡清单 |
| `docs/specs/` | 核心架构与功能设计规范 |
| [核心与附加组件的单向依赖设计](docs/specs/2026-12-25-core-components-design.md) | 服务管理边界、五阶段改造计划与验收矩阵（提案） |
| `docs/usage/readonly-cli.md` | 只读离线 CLI 使用说明 |

## 开发与测试

```sh
go test -race -count=1 ./...
go vet ./...

pnpm --dir web install --frozen-lockfile
pnpm --dir web run build

cargo test --manifest-path tools/lrk-mitm/Cargo.toml
cargo clippy --manifest-path tools/lrk-mitm/Cargo.toml --all-targets -- -D warnings
```

## 当前状态与二期路线图

- 已在 Ubuntu 26.04 LTS x86-64 软路由与 Hyper-V 实验室验证基础路由、IPv4/IPv6 双栈（DHCPv6-PD、PPPoE IPv6CP、Pinhole 放行、失护锁定与回滚）、Web 控制台、DAE、Tailscale、`lrk-mitm` 与 SSH 加固。
- **PPPoE 与真实运营商 PD**：已在 Hyper-V 模拟 `pppoe-server` 与上游 DHCPv6-PD 验证，接入真实运营商桥接光猫前建议先实机核验首拨、前缀续租与 MTU/MSS。
- **空白 VM 全量链路**：`dpkg -i -> router-kit init -> bootstrap` 已有单测与 `--dry-run` 覆盖，完整冷启动实机验收仍待补齐。
- **`v0.5.0` 已完成**：
  - `router-kit init` 交互式 TUI（`huh`）与 DAE 发布源选择器（`--repo` / `--dae-repo`，优先无配额直链下载）
  - Web UI DAE 订阅与单节点脱敏管理（`dae_sources`）、含预设的 `routing {}` 规则编辑器与扁平 JSON `rule_sets` 配置编辑器（`/etc/linux-router-kit/dae-rules.json`）
  - 核心与受管组件单向解耦（`linux-router-kit.slice`、`linux-router-kit-core.target` / `linux-router-kit-components.target`、`needrestart` 覆盖规则、`services` / `timers` / `ready` CLI、30 秒健康巡检与诊断页服务面板）
- **`main` 已完成（`v0.5.0` 之后）**：
  - 诊断中心基于 `tcpdump` 的非解密 `.pcap` 抓包导出（白名单网卡/协议/端口过滤，上限 15 秒 / 2000 包 / 4 MB）
  - Web 管理台 `:8443` 仅 LAN 侧 IPv6 监听（逐地址绑定，绝不绑 `[::]` 或暴露 WAN IPv6，支持前缀变动热重载与 LAN 作用域防火墙放行）
  - 按 MAC 聚合的客户端双栈（IPv4/IPv6）流量统计（`client_up6` / `client_down6` 动态集合、总量与分项拆分及流量页协议切换）
  - Tailscale IPv6 子网路由通告与 IPv6 Exit Node（严格限定 `fd7a:115c:a1e0::/48`，LAN IPv6 保持无 NAT66）
  - `lrk-mitm` IPv6 客户端白名单与 DAE `sip(...)` 导出（支持 NDP GUA/ULA 设备识别、`::1/128` 保留与双栈 CIDR 规范化）
- **已移至二期的规划项**：
  - 有状态 DHCPv6（IA_NA 服务器）/ IPv6 静态租约，以及上游无 PD 场景下的 NAT66 / NDP Proxy 评估
  - AI 辅助配置二期能力（在现有可安装 Agent Skill `skills/linux-router-kit-config` 基础上继续扩展引导流程）

## 安全提示

- 请勿将 Web 管理台直接暴露到公网 WAN。
- 启用 `tailscale_management` 时，请在 Tailscale ACL 中收紧允许访问管理端口的设备，不要仅依赖 `100.64.0.0/10`。
- 请勿将真实站点配置、PPPoE 密码、节点链接、订阅地址或私钥提交到仓库（`examples/site-home.json` 已在 `.gitignore` 中忽略）。
- 完整安全边界与漏洞反馈方式见 [SECURITY.md](SECURITY.md)。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
