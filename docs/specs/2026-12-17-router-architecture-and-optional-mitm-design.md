# Linux Router Kit 架构演进结论与可选 MITM 去广告引擎设计（2026-12-17）

> 本文汇总 2026-12-16 至 2026-12-17 关于路由器核心边界、组件重写取舍、eBPF 分层、现网解耦升级（`0.3.1`），以及下一阶段独立 Rust MITM 去广告/改包组件的架构定稿结论，供后续开发与新会话直接衔接。

---

## 1. 核心定位与三层架构（已定稿并落地 `0.3.1`）

**核心原则**：`linux-router-kit` 是一个**纯粹、独立的 Linux (Ubuntu Server) 路由器系统核心**；所有代理、去广告、异地组网与 MITM 能力均为**独立可选组件**，摘除任意可选组件后基础路由必须 100% 独立稳定运行。

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ 层级 1：纯净路由核心（linux-router-kit，8 MB 核心 DEB，4 个核心单元）   │
│ - 基础数据面：Linux 内核转发 / nftables / dnsmasq / pppd（不重写底层）  │
│ - 统一控制面：linux-router-kit.service (router-kit daemon)              │
│   · internal/netstate（Netlink 只读采集、2s 采样、10m/24h 曲线、Conntrack）│
│   · 事件驱动自愈（NFNLGRP_NFTABLES 63ms 恢复防火墙 + 清理 WAN 入站会话） │
│   · 内置 :8443 TLS 1.3 LAN 管理台 + 事务防自锁回滚                      │
│ - 诊断抓包（二期规划）：基于 tcpdump 的非解密 .pcap 排障抓包            │
├─────────────────────────────────────────────────────────────────────────┤
│ 层级 2：流量增强单点（魔改 DAE，独立部署于 /usr/local，零多插件冲突）    │
│ - 原则：全网数据面仅挂 1 个 eBPF 入口，避免多插件 TC/tcx 短路与 mark 撞位│
│ - 直连流量：eBPF 内核态直接放行（不进用户态，满速千兆）                  │
│ - 代理分流：透明代理 + 既有 OUTBOUND_REJECT（内核 eBPF 原地 TCP RST，    │
│             零用户态拷贝、零连接泄漏、客户端 <1ms 立即失败不卡超时）     │
│ - DNS 去广告：直接收口在 DAE DNS 路由规则（-> reject + 白名单例外）      │
│ - MITM 引流：仅将白名单设备 + 精确目标域名导至本地 mitm_local 出站节点   │
├─────────────────────────────────────────────────────────────────────────┤
│ 层级 3：平级独立可选组件（全部脱离核心 dpkg，位于 /usr/local 或独立包）  │
│ - Tailscale（apt 独立包，防火墙/子网路由/Exit Node 联动）                │
│ - Xray / node-dns（/usr/local/bin/xray + /usr/local/share/xray/）       │
│ - home-dns（复用系统 /usr/sbin/dnsmasq，已淘汰自定义 dnsmasq-home）      │
│ - lrk-mitm（规划中：独立 Rust 单二进制 MITM 改包/去广告引擎，平时可关）  │
└─────────────────────────────────────────────────────────────────────────┘
```

### 1.1 组件重写与开源协议边界结论

1. **明确不重写**：Linux 内核转发、`nftables`、`pppd`、`dnsmasq`、DAE 底层代理协议栈、Xray、Tailscale。在 AI 时代重写久经考验的系统底层组件既换不来更高稳定性，也没有手写练手价值。
2. **值得自己做/持续打磨**：
   - 控制面与可观测底座（Step 1–3 已完成并实机验证）；
   - `router-kit components install/enable/disable/remove`：统一的可选组件一键安装与更新工具（支持本地魔改二进制 `--from-file` 与官方 Release）；
   - 独立 Rust MITM 引擎（下文第 2 节）。
3. **魔改 DAE 开源协议备忘**：上游 `daeuniverse/dae` 为 **`AGPL-3.0-only`**（非 MIT）。魔改 DAE 若未来作为独立项目公开发布，须继续遵守 AGPL-3.0（保留原版权声明并公开修改后源码），且与 `linux-router-kit` 核心包保持彻底分发解耦。

---

## 2. 独立可选组件设计：Rust 高性能 MITM 改包与去广告引擎

### 2.1 场景边界：抓包 vs 去广告 vs MITM

| 需求 | 是否需要 MITM | 归属位置 |
| --- | --- | --- |
| 网络排障抓包（五元组、DNS、丢包、RST、SNI） | **不需要** | `linux-router-kit` 核心诊断页（`tcpdump` 导出 `.pcap`） |
| 域名级去广告（独立广告域名） | **不需要** | DAE DNS 路由规则（`-> reject`，零额外组件） |
| HTTPS 明文查看 / 改写 Response Body（杀同域名 API 开屏/信息流广告、HTML 注入去广告） | **需要 MITM** | 独立可选组件 **`lrk-mitm`**（按需启停、双白名单精准引流） |

### 2.2 为什么独立项目 + 选择 Rust 技术栈

1. **为什么不塞进 `linux-router-kit` 核心进程**：
   - MITM 涉及 TLS 解密、HTTP/2 重组与响应体缓冲，必须与全屋主路由控制守护进程严格隔离，避免内存峰值或异常脚本拖垮主网；
   - 支持平时关闭（0 内存占用）、按需临时启停。
2. **为什么不用 `mitmproxy` 或 `Good-MITM`**：
   - `mitmproxy` 主逻辑与插件运行时仍依赖 Python，不适合追求极简无运行时依赖的软路由环境；
   - `Good-MITM` 采用自研 YAML 规则和基础 JS 支持，无法直接兼容 Surge / Loon / Shadowrocket / Quantumult X 社区现成去广告模块和 JS 脚本。
3. **核心选型：Rust（`Hudsucker` + `rquickjs` + `fancy-regex`）对比 Go（`gomitmproxy` + `goja`）**：
   - **现代 JS 语法兼容**：`rquickjs`（QuickJS）完整支持 ES2020+（`?.`、`??`、`Uint8Array` / Protobuf 解码等），直接兼容社区最新去广告脚本；`goja` 对新语法兼容性弱于 QuickJS。
   - **正则兼容**：Surge / QX 规则大量使用 PCRE 前瞻/后顾（`(?<!...)` / `(?!...)`）；Rust `fancy-regex` / `pcre2` 原生支持，而 Go 标准库 `regexp`（RE2）不支持。
   - **资源开销**：单二进制部署、QuickJS 引用计数执行完即释放、无 GC 停顿，预期常驻内存 `10–25 MB`。

### 2.3 与 DAE 的零改码联动架构

**不修改 DAE 源码、不新增第二套 eBPF hook、不占用额外 `skb->mark`**：

```text
装有自签 CA 的主力设备（如 192.168.2.10）
  │
  ├─ 99% 常规流量 & 视频/下载 CDN ──▶ DAE 内核 eBPF 直接放行（纯内核直连千兆）
  │
  ├─ 纯广告域名（[Rule] 导出）───────▶ DAE DNS 直接 reject（0ms，不进 MITM）
  │
  └─ 精确命中的目标域名（[MITM] hostname 导出）
       │  DAE 规则：sip(白名单设备IP) && domain(精确子域名) -> mitm_local
       ▼
     lrk-mitm（本机 127.0.0.1:8888，独立 systemd 服务）
       ├─ 大响应（> 2 MB）或音视频 Content-Type ──▶ 流式透传不缓冲
       ├─ URL Rewrite / Map Local ────────────────▶ 原生 Rust 0.05ms 直接处理（reject-200 / reject-dict / reject-tinygif / 302 / 正则替换）
       ├─ Script（http-request / http-response）──▶ QuickJS + Surge/QX 兼容桥改写（超时 100ms 失败自动透传原文）
       └─ 改写完成后出站 ─────────────────────────▶ 直连国内站点（或按需走本机 Xray 127.0.0.1:10808 出海）
```

### 2.4 性能与安全红线

1. **零拷贝认知与性能护栏**：
   - 修改 HTTPS Response Body 物理上必须拷贝至用户态完成解密、解压、改写与重加密；
   - 严禁将泛域名（如整个 `*.bilibili.com`）或视频/下载 CDN 域名导入 MITM，**只导精确 HTML / API 子域名**；
   - 默认开启大包透传阈值（如 `> 2 MB` 或非 `text/*` / `application/json` / `application/javascript` / `application/x-protobuf` 跳过缓冲）；
   - 在典型 x86 软路由（如 i3-7100U 带 AES-NI + 8 GB+ RAM）上，单次 50–200 KB API/HTML 改写预期额外耗时 `0.5–2 ms`、CPU 占用 `< 3%`。
2. **双白名单与 CA 安全红线**：
   - **绝不做全网无差别 MITM**（防银行/支付/微信/Apple/IoT 的 SSL Pinning 断网），必须同时满足“授权设备 IP 白名单 × 目标域名白名单”；
   - 本机私有 Root CA 私钥权限严格 `0600`，独立目录存储，严禁进入配置快照、日志或 Git 仓库；提供一键生成、证书下载、停用与彻底销毁流程；
   - **故障熔断**：`lrk-mitm` 停止或异常时，确保不拖垮全屋基础网络与常规直连流量。

---

## 3. 分阶段实施路线图

建议按独立仓库推进 `lrk-mitm`，同时在 `linux-router-kit` 侧补齐可选组件管理入口：

| 阶段 | 目标与交付物 | 验收标准 |
| --- | --- | --- |
| **Phase 0（样例定锚）** | 选定 1–2 个常用国内网站/App 的 `.sgmodule` / `.plugin` 去广告模块作为真实回归样例 | 明确其包含的 `[Rule]`、`[MITM]`、`[URL Rewrite]` 与 `[Script]` 语法子集 |
| **Phase 1（Rust MITM 核心）** | 独立 Rust 仓库基于 `Hudsucker` 实现单二进制代理 + 本地 Root CA 生成/动态签发 + `gzip/br/zstd` 编解码 + 大包流式透传 + 原生 `URL Rewrite`（`reject-200`/`reject-dict`/`reject-tinygif`/`302`/正则 Body 替换） | 针对样例接口完成零 JS 的响应拦截与 Body 改写，内存 `< 25 MB`，大文件透传无 OOM |
| **Phase 2（QuickJS 兼容桥）** | 集成 `rquickjs` + `fancy-regex`，实现 Surge/QX 最小运行时桥（`$request`、`$response.{status,headers,body,bodyBytes}`、`$done`、`$persistentStore`、`$argument`、`console.log`），加上 `100ms` 执行超时与异常直通保护 | 真实社区去广告 JS 脚本（含 ES2020 语法或字节流改写）在 Hyper-V / 本地实测跑通，脚本报错时自动回退原文 |
| **Phase 3（规则拆解与路由集成）** | 实现 `.sgmodule` 规则导出器（自动拆分输出 DAE DNS `reject` 列表 + DAE 精确 `mitm_local` 分流规则）；在 `linux-router-kit` 侧补齐 `router-kit components install/enable/disable/remove` 与 Web UI CA 证书下载入口 | 端到端通过 DAE 透明引流验证，非目标设备与银行/视频流 100% 走原内核直连，随时一键停用恢复纯净态 |
| **IPv6 双栈支持（一期 · 已完成 v0.4.0）** | 已按 [2026-12-21-ipv6-dual-stack-design.md](./2026-12-21-ipv6-dual-stack-design.md) 落地：WAN DHCP/PPPoE/Static 双栈与受管 `dhcpcd` PD、LAN SLAAC/无状态 DHCPv6、无 NAT66 有状态防火墙与动态前缀 Pinhole、DAE 底座双栈放开、双栈遥测与 Web UI、Tailscale UDP 41641 双栈直连 | 一期全部代码、单测与核心场景已落地 v0.4.0；其余扩展项与 `.pcap` 抓包导出移至二期 |
| **v0.5.0（已完成）** | `router-kit init` 交互式 TUI（`huh`）与 DAE 发布源选择器（`--repo` / `--dae-repo`，优先无配额直链下载）；Web UI DAE 订阅与单节点脱敏管理、`routing {}` 预设规则编辑器及扁平 JSON `rule_sets` 配置编辑器（`/etc/linux-router-kit/dae-rules.json`）；核心与受管组件单向解耦（`linux-router-kit.slice`、`core`/`components` target、`needrestart` 覆盖规则、`services`/`timers`/`ready` CLI、30s 健康巡检与诊断页服务面板） | 已随 `v0.5.0` 合入并发布 |
| **后续已完成（`v0.6.0`）** | 诊断中心非解密 `.pcap` 抓包导出（白名单过滤、上限 15s / 2000 包 / 4 MB）；Web 管理台 `:8443` 仅 LAN IPv6 监听与热重载（绝不绑 `[::]` 或暴露 WAN IPv6）；按 MAC 聚合的双栈（IPv4/IPv6）客户端流量统计与分项展示；Tailscale IPv6 子网路由通告与 IPv6 Exit Node（严控 `fd7a:115c:a1e0::/48`，LAN 保持无 NAT66） | 已通过全量单测并随 `v0.6.0` 发布 |
| **后续已完成（`main`）** | `lrk-mitm` IPv6 客户端白名单、NDP GUA/ULA 设备识别、`::1/128` 保留与 DAE `sip(...)` 双栈导出规范化 | 已通过 Rust/Go 单测与 Web 构建 |
| **二期规划（后续版本）** | 有状态 DHCPv6 / IPv6 静态租约及无 PD 场景 NAT66/NDP Proxy 评估；AI 辅助配置二期扩展（基于已落地的 `skills/linux-router-kit-config` 继续扩展引导流程） | 按二期独立设计规格排期实施 |
