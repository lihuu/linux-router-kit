# Linux Router Kit IPv4/IPv6 双栈支持设计规格（2026-12-21）

> 状态：**一期已实现并合入（v0.4.0）**（基于 [2026-12-21-ipv6-dual-stack-proposal.md](./2026-12-21-ipv6-dual-stack-proposal.md) 讨论收敛定稿，方案选型：受管 `dhcpcd` IPv6-only PD + 现有 `dnsmasq` RA/无状态 DHCPv6；二期延后项统一归入后续版本）。

---

## 1. 意图与背景

当前 `linux-router-kit` 是纯 IPv4 单栈软路由：从 Netplan 渲染（`dhcp6: false`、`accept-ra: false`、`link-local: []`）、`pppd`（`noipv6`）、`nftables`（`meta nfproto ipv6 drop`）、`system.go`（强断言接口仅有单一 IPv4 地址及 IPv4 DNS）到 DAE 启动参数（强设 `net.ipv6.conf.<lan>.disable_ipv6=1`），均在 MVP 阶段刻意封堵了 IPv6。

本次改造的目标是在**不削弱现有 120 秒事务回滚、失护锁定（fail-closed lockdown）与无 NAT 暴露防护底线**的前提下，将整套软路由底座系统性升级为可控、可回滚的 **IPv4/IPv6 双栈**：
- 支持将 **WAN 侧获取 IPv6**（DHCP、PPPoE、Static）与 **LAN 侧分发 IPv6** 解耦管理，并让 DHCP 与 PPPoE 走同一套全自动前缀委派（PD）与刷新流水线；
- 在公网无 NAT66 的前提下建立严格有状态 IPv6 防火墙，支持应对动态前缀的 **IPv6 入站放行规则（Pinhole）**；
- 放开 DAE 底座的 IPv6 限制，让用户的 `/etc/dae/config.dae` 能够自主接管与分流双栈流量及 DNS；
- 在一期末尾补齐 **Tailscale IPv4/IPv6 双栈打洞**（UDP 41641 双栈直连），显著提升跨网打洞成功率。

---

## 2. 目标、非目标与反目标

### 目标（一期范围）
1. **默认关闭、显式开启的双栈开关**：既有纯 IPv4 配置升级零改动；关闭 IPv6 时 100% 退回现有单栈行为与校验。
2. **WAN / LAN 解耦双栈配置与全模式覆盖**：
   - WAN 支持 `dhcp`（RS/RA + DHCPv6 IA_NA/IA_PD）、`pppoe`（IPv6CP + RS/RA + DHCPv6-PD）与 `static`（手配 WAN IPv6 地址/网关/DNS + 可选静态 LAN 前缀）。
   - LAN 采用 `dnsmasq` 统一提供 **SLAAC（RA + RDNSS）+ 无状态 DHCPv6**，自动追踪动态 PD 前缀变化并在重拨换前缀时优雅废弃旧前缀；支持可选开关启用 ULA（默认关闭）。
   - 当上游未下发 PD（如光猫路由模式仅给单个 `/64`）时，保持路由器本机 IPv6 可用并优雅降级 LAN，向 Web UI/诊断输出明确提示。
3. **原生无 NAT66 + 严格有状态防火墙 + 动态前缀 Pinhole**：
   - 默认丢弃一切 WAN→LAN 主动新建连接；仅放行 `established,related`、RFC 4890 最小必需 ICMPv6 与 link-local DHCPv6。
   - 管理面（`:8443`、SSH、`dnsmasq` 53）严禁经由 WAN IPv6 访问。
   - 首版提供 **IPv6 入站放行规则（Pinhole）**，同时支持按 **主机接口后缀（Interface ID）**（动态 PD 换前缀不失效）与 **完整单播地址** 两种匹配模式。
   - 补齐 PPPoE IPv6 专属 **MSS 钳制（`MTU - 60`，默认 1432）**，避免 Path MTU 黑洞。
4. **DAE 底座双栈放开**：
   - 开启双栈且使用 `custom_dae`（`/etc/dae/config.dae`）时，不再强设 `disable_ipv6=1`，开启 IPv6 内核转发并保持 LAN IPv6 DNS 请求经 `dnsmasq` 统一转发至 `127.0.0.1#15353`，同时通过 `inet lrk` 阻断 LAN→WAN 的 IPv6 明文 53 绕过。
5. **可观测性、Web UI 与事务安全**：
   - 扩展 `netstate` 采集 IPv6 地址、路由、邻居（NDP）表及防火墙自愈时的 IPv6 conntrack 清理。
   - Web UI 提供 WAN/LAN IPv6 配置、Pinhole 规则管理、PD 前缀与租期观测、双栈诊断。
6. **一期末尾收尾项：Tailscale 双栈打洞**：
   - 将 Tailscale `AllowWANDirect`（UDP 41641）放行扩展为 IPv4/IPv6 双栈，并验证双栈直连打洞与管理面隔离。

### 非目标（二期延后，一期不做）
- **NAT66 / NDP Proxy（Relay）中继模式**：上游不给 PD 时不做非标魔改，待有明确刚需再另行评估。
- **有状态 DHCPv6 地址分配（IA_NA 服务器）与 IPv6 静态租约**：首版采用全兼容的 SLAAC + 无状态 DHCPv6。
- **按设备粒度的 IPv6 细粒度流量统计图表**：现代设备会频繁轮换临时隐私 IPv6 地址，直接扩 `client_up`/`client_down` 集合会碎裂，延后至二期按 MAC 聚合重构（接口级总带宽已天然包含 IPv6）。
- **`lrk-mitm` IPv6 劫持与客户端白名单**：二期同步改造。
- **Tailscale IPv6 子网路由通告（`advertise-routes` IPv6）与 IPv6 Exit Node**：一期仅做 Tailscale 本机双栈直连打洞。
- **双栈 Web 管理台（`:8443`）与公网 IPv6 SSH 暴露**：管理台继续稳定绑定 IPv4 LAN / Tailscale。
- **诊断中心非解密 `.pcap` 抓包导出**：原 2026-12-17 架构规划项，已统一移至二期排期。

### 反目标（出现即视为失败）
- 开启 IPv6 后，外网主机可未经 Pinhole 规则主动连接任意内网设备的 TCP/UDP 端口，或可经 WAN IPv6 访问路由器 `:8443`/SSH/DNS。
- `guard` 失护锁定激活时，仍存在未拦截的 IPv6 转发、`dhcpcd` 仍在运行或 `net.ipv6.conf.all.forwarding != 0`。
- 上游暂未下发 IPv6 或无 PD 时，导致正常的 IPv4 路由事务触发 120 秒回滚或断网。
- 受管 `dhcpcd` 越权修改 IPv4 地址、IPv4 路由或覆盖 `/etc/resolv.conf`，破坏 Netplan 单一 IPv4 管家边界。
- 既有旧版 `Plan.Proxy`（纯 IPv4 白名单防泄漏模式）与 `ipv6.enabled=true` 静默共存导致 IPv6 绕过防泄漏策略。

---

## 3. 全局约束

- **目标平台**：Ubuntu Server 26.04 LTS x86-64，Go 1.25+，`systemd-networkd`、`systemd-resolved`、`netplan.io`、`nftables`、`dnsmasq-base`、`ppp`、新增 `dhcpcd-base`。
- **单一网络管家红线**：继续禁止 `/etc/systemd/network/*.network`、`/run/netplan/*.yaml`、`NetworkManager`、`ufw`、`firewalld` 与未受管的系统级 `dnsmasq.service` / `dhcpcd.service`；受管物理口与 `br-lan` 的基础网络定义仍独占自 `/etc/netplan/90-linux-router-kit.yaml`。
- **事务与不自锁约束**：所有 IPv6 开关、前缀模式与 Pinhole 变更仍必须经过 `Prepare -> Check -> store.Begin (120s 自动回滚) -> Confirm`；关闭 IPv6 时需完整撤销 LAN 上的动态 PD 地址并停止 `dhcp6c` 服务。
- **安全与质量门禁**：`go test -race -count=1 ./...`、`go vet ./...`、前端 `pnpm run build` 全绿，且新 `.deb` 必须经过 Hyper-V 隔离实验室（`lrk-wan-peer-2604` 模拟上游 RA + DHCPv6-PD + PPPoE IPv6CP，`lrk-router-2604`，`lrk-lan-client-2604`）全场景实测验证后方可升级现网。

---

## 4. 架构方案对比与选型

核心技术分叉在于：**由谁统一承担 WAN 侧（覆盖物理口 DHCP 与动态口 `ppp-wan` PPPoE）的 DHCPv6-PD 前缀获取、续租、重拨刷新与 LAN `/64` 注入？**

| 方案 | 架构说明 | 核心权衡 | 结论 |
| --- | --- | --- | --- |
| **方案 1（采用）：受管 `dhcpcd`（严格锁死 IPv6-only 模式）+ 现有 `dnsmasq`** | 新增受管单元 `linux-router-kit-dhcp6c.service`，配置在 `/run/` 下锁死 `ipv6only`/`noipv4`，统一监听 `wanL3()` 申请 IA_PD 并自动将 `/64` 注入 LAN 口；`dnsmasq` 通过 `constructor:<lan>` 自动通告 RA/无状态 DHCPv6 并废弃旧前缀；受管 hook 同步状态给 Go 守护进程 | 优点：对国内三大运营商 BRAS 与各品牌光猫 DHCPv6-PD 怪癖兼容性最强；DHCP 与 PPPoE 走同一套逻辑；不破坏 Netplan 单一渲染器红线；沿用项目“Go 编排 + 成熟工具干协议活”的一贯风格。<br>代价：新增官方源依赖 `dhcpcd-base` 与第 5 个核心 systemd 单元，需在 `checkSources()` 隔离系统自带 `dhcpcd.service` | **用户已拍板采用** |
| 方案 2：Go 守护进程内置自研/第三方库 DHCPv6-PD 状态机 + 现有 `dnsmasq` | 在 `linux-router-kit.service` 内通过 Go DHCPv6 库实现完整 RFC 8415 状态机，用 `netlink` 写 LAN `/64` 与生命周期 | 优点：零新增系统依赖与 systemd 单元，状态全在进程内存内。<br>代价：需自行踩坑并长期维护所有运营商 DHCPv6 兼容细节、DUID 持久化与 PPPoE 重拨竞态 | 放弃（协议兼容维护风险高） |
| 方案 3：复用 `systemd-networkd` 原生 `DHCPPrefixDelegation` + `IPv6SendRA` | 在 `/run/systemd/network/` 下写受管 `.network` / `.network.d` drop-in | 优点：无新增依赖。<br>代价：直接撞碎 `networkFile()` 禁止 drop-in 的 Netplan 独占校验；`systemd-networkd` 接管动态 `ppp-wan` 时序坑多，且无法复用 `dnsmasq` 无状态 DHCPv6 与 `ra-names` | 淘汰（与现有架构冲突） |

### 决策归属标注
- **用户明确拍板**：采用方案 1；WAN/LAN 解耦并支持 `dhcp`/`pppoe`/`static`；无 NAT66 严格有状态防火墙；首版纳入 IPv6 入站放行规则（Pinhole）；放开 DAE 底座由 `/etc/dae/config.dae` 自主控制分流；默认关闭开关、二期延后设备级 IPv6 流量图表与 `lrk-mitm` IPv6；Tailscale 双栈打洞排在一期末尾。
- **架构师代决默认项（审阅时可复核调整）**：
  1. LAN 侧采用 `dnsmasq` 的 `SLAAC + ra-stateless`（兼容 Android 且免新组件）；
  2. 上游无 PD 时不强行上 NAT66/NDP Relay，仅清晰告警降级；
  3. ULA 默认关闭（仅留可选配置字段）；
  4. WAN 动态 IPv6/PD 获取失败不触发 120s 事务回滚，保证 IPv4 业务不中断；
  5. 旧版 `Plan.Proxy`（纯 IPv4 白名单防泄漏模式）禁止与 `ipv6.enabled=true` 组合；
  6. WAN 侧 ICMPv6 `echo-request`（ping）默认丢弃，与现有 IPv4 策略保持一致；
  7. `ipv6.lan.mode == "disabled"` 语义定义为“仅路由器本机 WAN IPv6（Router-only）”，彻底关闭 LAN 口 IPv6（不配 link-local、不请求 PD、不转发、不生效 Pinhole）；
  8. 一期 `router-kit bootstrap` 与 `router-kit init` 保持纯 IPv4 首次接管（降低冷启动自锁风险），IPv6 通过 Web UI 或 `router-kit configure <config.json>` 显式开启。

---

## 5. 核心详细设计

### 5.1 配置模型与校验（`internal/router/model.go`、`validate.go`）

1. **顶层与 WAN/LAN 模型扩展**（向后兼容，所有新字段 `omitempty`，未配置即等同关闭 IPv6）：
   ```go
   type Config struct {
       WAN          WAN                `json:"wan"`
       LAN          LAN                `json:"lan"`
       IPv6         *IPv6Config        `json:"ipv6,omitempty"`
       Routes       []StaticRoute      `json:"routes,omitempty"`
       PortForwards []PortForward      `json:"port_forwards,omitempty"`
       IPv6Rules    []IPv6FirewallRule `json:"ipv6_rules,omitempty"`
       Tailscale    *TailscaleConfig   `json:"tailscale,omitempty"`
       ExpectedMAC  map[string]string  `json:"expected_mac,omitempty"`
   }

   type IPv6Config struct {
       Enabled bool        `json:"enabled"`
       WAN     IPv6WAN     `json:"wan"`
       LAN     IPv6LAN     `json:"lan"`
   }

   type IPv6WAN struct {
       // "auto"（跟随 WAN.Mode: dhcp/pppoe 启用 RA+DHCPv6-PD；static 要求填写静态项）
       // 或 "static"（允许 IPv4 DHCP/Static + 独立静态 IPv6，PPPoE 下仅允许 "auto"）
       // 或 "disabled"（仅保留 WAN 关闭，允许纯内网 ULA 场景，一般为 "auto"）
       Mode           string   `json:"mode,omitempty"`            // "auto" | "static" | "disabled"，默认 "auto"
       RequestPD      *bool    `json:"request_pd,omitempty"`      // 默认 true（auto 模式）
       PDHintLength   uint8    `json:"pd_hint_length,omitempty"`  // 0 表示默认 60，允许 48..64
       AddressCIDR    string   `json:"address_cidr,omitempty"`    // static 模式必填，如 "2001:db8:1::2/64"
       Gateway        string   `json:"gateway,omitempty"`         // static 模式必填，支持 GUA 或 fe80:: link-local
       DNS            []string `json:"dns,omitempty"`             // static 模式必填，合法单播 IPv6
   }

   type IPv6LAN struct {
       Mode         string `json:"mode,omitempty"`          // "slaac"（SLAAC+无状态DHCPv6，默认）| "disabled"
       StaticPrefix string `json:"static_prefix,omitempty"` // 静态 LAN /64 前缀（如 "2001:db8:2::/64"），供 static WAN 或固定前缀使用
       ULAEnabled   bool   `json:"ula_enabled,omitempty"`   // 默认 false
       ULAPrefix    string `json:"ula_prefix,omitempty"`    // 启用 ULA 时必填或由向导生成的唯一 /64（如 "fdxx:xxxx:xxxx::/64"）
   }

   type IPv6FirewallRule struct {
       Name      string `json:"name,omitempty"`
       Protocol  string `json:"protocol"`             // "tcp" | "udp" | "both"
       MatchMode string `json:"match_mode,omitempty"` // "suffix"（默认，动态前缀免疫）| "address"
       Target    string `json:"target"`               // suffix 模式为 "::xxxx:xxxx:xxxx:xxxx"（高64位全0且非::）；address 模式为完整单播 IPv6
       Port      uint16 `json:"port"`                 // 1..65535
       PortEnd   uint16 `json:"port_end,omitempty"`   // 可选端口段结束（0 表示单端口；非0 须 >= Port）
       Disabled  bool   `json:"disabled,omitempty"`
   }
   ```
   > 辅助方法：`c.IPv6Enabled() bool` 返回 `c.IPv6 != nil && c.IPv6.Enabled`。

2. **严格校验规则（`internal/router/validate.go`）**：
   - 当 `!c.IPv6Enabled()` 时：允许保留已停用的 `ipv6` / `ipv6_rules` 配置以便用户开关切换不丢配置（仍做基础格式校验防止脏配置落盘），但不激活任何 IPv6 运行时行为。
   - **WAN IPv6 校验**（`c.IPv6Enabled()` 时）：
     - `wan.mode == "pppoe"` 时 `ipv6.wan.mode` 仅允许 `""` / `"auto"`（禁止在 PPPoE 上手配静态地址）；
     - `wan.mode == "static"` 且 `ipv6.wan.mode == "auto"` 时视为静态（或要求显式 `ipv6.wan.mode == "static"`）；为减少歧义，规则明确为：**`wan.mode == "static"` 时 `ipv6.wan.mode` 必须为 `"static"` 或 `"disabled"`**；
     - `ipv6.wan.mode == "static"` 时：`address_cidr` 必须为合法全局单播 IPv6（`/1`..`/126`），`gateway` 必须为合法非本机单播或 `fe80::/10` 链路本地地址，`dns` 非空且不得为回环/组播/本机地址；
     - `ipv6.wan.mode == "auto"` 时：禁止填写 `address_cidr`/`gateway`/`dns`（报 `mixed_modes`）；`pd_hint_length` 允许 `0` 或 `48..64`。
   - **LAN IPv6 校验**：
     - 定义 `lanIPv6Active := c.IPv6Enabled() && c.IPv6.LAN.Mode != "disabled"`；
     - `ipv6.lan.mode` 仅允许 `""`、`"slaac"`、`"disabled"`；
     - 当 `ipv6.lan.mode == "disabled"` 时（Router-only IPv6 模式）：
       - 禁止同时设置 `ipv6.wan.mode == "disabled"`（WAN 与 LAN 不能同时禁用，否则请关闭 `ipv6.enabled`）；
       - 禁止配置 `static_prefix`、`ula_enabled == true` 或存在未禁用的 `ipv6_rules`（避免配置了 Pinhole/前缀却静默不生效）；
     - 当 `lanIPv6Active == true` 时：
       - 若填写 `static_prefix`：必须是规范化的 `/64` 全局单播前缀（`Masked() == p && Bits() == 64`），且不得与静态 WAN 前缀重叠；
       - 若 `ula_enabled == true`：`ula_prefix` 必须为合法 `fd00::/8` 内的规范化 `/64` 前缀（Web UI 提供基于 RFC 4193 一键随机生成按钮，避免手写冲突）；
       - 若 `ipv6.wan.mode == "disabled"` 且 `ula_enabled == false` 且 `static_prefix == ""`，报校验错误（无任何可用前缀源）。
   - **IPv6 Pinhole 规则校验（`ipv6_rules`）**：
     - `protocol` 为 `"tcp"` | `"udp"` | `"both"`；`port` 在 `1..65535`，`port_end` 为 `0` 或 `Port..65535`；
     - `match_mode == "suffix"`（或空）：解析为 IPv6 地址后，前 8 字节必须全 `0` 且后 8 字节不得全 `0`（防止写成 `::` 误放行全网段）；
     - `match_mode == "address"`：必须为**全局单播（GUA）**完整 IPv6 地址，严格拒绝 `fc00::/7`（ULA，与出站禁漏策略一致）、`fe80::/10`、组播、回环与未指定地址；
     - 检查同一 `(protocol, match_mode, target)` 下端口范围不重叠（忽略 `disabled: true` 的规则，或按一致语义检查去重）。
   - **与旧版 `Plan.Proxy` 的互斥**：在 `gateway.encode()` 中校验——当 `p.Proxy != nil && p.Config.IPv6Enabled()` 时明确报错 `policy proxy mode does not support IPv6 dual-stack; use custom_dae or disable IPv6`。
   - **IPv4 静态路由 / 端口映射**：保持现有 IPv4 校验不变；`routes` 一期继续限定 IPv4（不混入 IPv6 路由，保持边界清晰）。

---

### 5.2 Netplan、`pppd` 与受管 `dhcpcd` 协同编排

核心原则：**清晰切分四层职责，绝不让两个守护进程同时管同一个接口的同一协议族**。

| 接口 / 场景 | Netplan (`systemd-networkd`) | `pppd` (`linux-router-kit-pppoe`) | 受管 `dhcpcd` (`linux-router-kit-dhcp6c`) | `dnsmasq` (`linux-router-kit-dns`) |
| --- | --- | --- | --- | --- |
| **WAN 物理口 (`dhcp` 模式)** | `dhcp4: true`<br>`dhcp6: false`, `accept-ra: false`<br>`link-local: [ipv6]` | 不运行 | 在物理 WAN 口发 RS/收 RA、写 IPv6 默认路由、请求 `ia_na` + `ia_pd` 并向 LAN 注入 `/64` | 不监听 WAN |
| **WAN 物理口 (`pppoe` 模式)** | 纯 L2：`dhcp4: false`, `dhcp6: false`, `accept-ra: false`, `link-local: []`, `optional: true` | 拨号拉起 `ppp-wan`，启用 `+ipv6` 协商 IPv6CP 链路本地地址 | 在 `ppp-wan` 上发 RS/收 RA、写 IPv6 默认路由、请求 `ia_pd`（+ 可选 `ia_na`）并向 LAN 注入 `/64` | 不监听 WAN |
| **WAN 物理口 (`static` 模式)** | 配置 IPv4+IPv6 静态地址、双栈默认路由、双栈 DNS、`link-local: [ipv6]` | 不运行 | **不运行** | 不监听 WAN |
| **LAN 成员口（多口桥接时）** | 纯 L2 入桥：`dhcp4: false`, `dhcp6: false`, `accept-ra: false`, `link-local: []` | 无关 | 无关 | 不直接监听成员口 |
| **LAN 三层口 (`br-lan` 或单口)** | 配置 IPv4 网关地址、`link-local: [ipv6]`；若配了静态 LAN 前缀或 ULA，则额外配置 `<prefix>::1/64` | 无关 | 当 WAN 为动态模式且 `request_pd=true` 时，自动向该口注入/续租/废弃动态 PD `/64` 地址（后缀 `::1`） | 监听该口，启用 `enable-ra` + `ra-stateless` + `constructor:<lan>` 自动通告所有 GUA/ULA `/64` 与 IPv6 DNS |

#### 5.2.1 `internal/router/netplan.go` 变更
- 当 `!c.IPv6Enabled()` 时：**逐字节保持现有输出不变**。
- 当 `c.IPv6Enabled()` 时：
  - **LAN 三层口**（单口 LAN 或 `bridges.br-lan`）：
    - 若 `lanIPv6Active`（即 `ipv6.lan.mode != "disabled"`）：
      - `dhcp6: false`、`accept-ra: false`、`link-local: [ipv6]`；
      - `addresses:` 包含 IPv4 CIDR；若 `ipv6.lan.static_prefix != ""`，追加 `<static_prefix>::1/64`；若 `ipv6.lan.ula_enabled`，追加 `<ula_prefix>::1/64`。
    - 若 `ipv6.lan.mode == "disabled"`（Router-only IPv6 模式）：
      - LAN 口维持 `dhcp6: false`、`accept-ra: false`、`link-local: []`，仅配置 IPv4 CIDR。
  - **WAN 物理口**：
    - `dhcp` 模式 + `ipv6.wan.mode == "auto"`：`dhcp4: true`、`dhcp6: false`、`accept-ra: false`、`link-local: [ipv6]`（由 `dhcpcd` 独占 IPv6 RS/RA/DHCPv6，避免与 `networkd` 冲突）；
    - `dhcp` 模式 + `ipv6.wan.mode == "static"`：`dhcp4: true`、`dhcp6: false`、`accept-ra: false`、`link-local: [ipv6]`，追加静态 IPv6 地址、IPv6 默认路由与 IPv6 DNS；
    - `pppoe` 模式：物理口保持纯二层（`link-local: []` 不变）；
    - `static` 模式 + `ipv6.wan.mode == "static"`：`addresses` 同时含 IPv4/IPv6，`routes` 同时含 `default via <gw4>` 与 `default via <gw6>`，`nameservers.addresses` 合并双栈 DNS，`link-local: [ipv6]`。

#### 5.2.2 `pppd` IPv6CP 编排（`internal/gateway/pppoe.go`、`packaging/`）
- 当 `c.WAN.Mode == "pppoe"` 且 `c.IPv6Enabled()` 且 `ipv6.wan.mode == "auto"` 时：
  - `/etc/ppp/peers/linux-router-kit` 将 `noipv6` 替换为：
    ```text
    +ipv6
    ipv6cp-accept-local
    ipv6cp-accept-remote
    ```
  - 新增安装两个 PPPv6 钩子脚本：
    - `/etc/ppp/ipv6-up.d/90-linux-router-kit`：仅响应 `PPP_IPPARAM=linux-router-kit`，确保 `ppp-wan` 上 IPv6 已就绪（`disable_ipv6=0`、`accept_ra=0` 交由 `dhcpcd` 用户态处理 RA），通过 `systemctl reload-or-restart linux-router-kit-dhcp6c.service`（或发信号给 `dhcpcd` 重新绑定 `ppp-wan`）并 `SIGHUP` 通知 `linux-router-kit.service`。
    - `/etc/ppp/ipv6-down.d/90-linux-router-kit`：通知 `dhcp6c` 释放状态并 `SIGHUP` `linux-router-kit.service`。
- 当 `!c.IPv6Enabled()` 时，继续输出 `noipv6`，保持纯单栈基线。

#### 5.2.3 受管 `dhcpcd` 编排（新增 `internal/gateway/dhcp6c.go` 与 `packaging/linux-router-kit-dhcp6c.service`）
- **运行条件**：`!p.LinkOnly && p.Config.IPv6Enabled() && p.Config.IPv6.WAN.Mode == "auto"`（即 `dhcp` 或 `pppoe` 模式）。其他情况一律 `stopDHCP6C()` 并清理运行态文件。
- **DUID 持久化**：`dhcpcd 10.3.0`（Ubuntu 26.04 `dhcpcd-base`）不支持命令行 `--dbdir` 参数，且不支持 `allowinterfaces` 与 `denyinterfaces *` 同时配置（会阻断全部接口）；实际实现采用 `dhcpcd` 默认状态目录保存 DUID/租约，并仅通过 `allowinterfaces <wanL3> [<lan>]` 限定接口边界。
- **渲染配置 `/run/linux-router-kit-dhcp6c.conf`**（`0600` root-owned）：
  ```text
  # Managed by linux-router-kit
  duid
  persistent
  option rapid_commit
  ipv6only
  noipv4
  noarp
  noipv4ll
  nohook resolv.conf,hostname,ntp.conf,timezone,wpa_supplicant,lookup-hostname
  script /usr/lib/linux-router-kit/dhcp6c-hook
  allowinterfaces <wanL3> <lan>

  interface <lan>
    noipv6rs

  interface <wanL3>
    ipv6rs
    iaid 1
    ia_na 1
    # 当 request_pd=true 且 ipv6.lan.mode != "disabled" 时输出：
    ia_pd 1/::/<hintLen> <lan>/0/64
  ```
  > 注：关于 `ia_na` 与部分运营商“只发 IA_PD 不发 IA_NA（IA_PD-only）”的兼容性：需在 Hyper-V 实验室同时验证两种上游（同时返回 `IA_NA + IA_PD` 以及仅返回 `IA_PD`、拒绝 `IA_NA` 时 `dhcpcd` 是否自动回退成功拿到 PD；若实测需要 `ia_pd` 独立重试或允许 `NoAddrsAvail`，在配置与单元测试中固定下来）。
- **Systemd 单元 `packaging/linux-router-kit-dhcp6c.service`**：
  ```ini
  [Unit]
  Description=Router Kit IPv6 WAN and Prefix Delegation Client
  Requires=linux-router-kit-guard.service
  After=linux-router-kit-guard.service systemd-networkd.service

  [Service]
  Type=simple
  ExecStartPre=/usr/bin/router-kit dhcp6c preflight
  ExecStart=/usr/sbin/dhcpcd -B -6 -f /run/linux-router-kit-dhcp6c.conf
  Restart=on-failure
  RestartSec=5
  ```
  - `dhcp6c preflight` 复刻 `pppoe preflight` 的安全门禁：校验 `journal.json`、`managed` 配置已启用 IPv6 且 `checkGuard(p)` 通过，防火墙未生效时绝不启动 `dhcpcd`！
- **受管 Hook 脚本 `/usr/lib/linux-router-kit/dhcp6c-hook`**：
  - 由 `dhcpcd` 在 `ROUTERADVERT`、`BOUND6`、`RENEW6`、`REBIND6`、`DELEGATED6`、`EXPIRE6`、`STOP6`、`PREINIT` 等事件时触发，调用 `/usr/bin/router-kit dhcp6c hook`（读取 `dhcpcd` 传入的标准环境变量 `reason`、`interface`、`new_ip6_address`、`new_dhcp6_ia_pd1_prefix1`、`new_dhcp6_ia_pd1_prefix1_length`、`new_dhcp6_ia_pd1_prefix1_pltime`、`new_dhcp6_ia_pd1_prefix1_vltime`、`new_dhcp6_name_servers`、`new_rdnss` 等）：
    1. 原子写入状态快照 `/run/linux-router-kit-ipv6-state.json`（包含当前 WAN GUA、RA 默认网关、PD 前缀、PD 长度、Preferred/Valid 剩余租期、上游 IPv6 DNS、上次事件与时间戳、以及 `no_pd_detected` 告警标志）；
    2. 对上游 IPv6 DNS 做安全过滤（排除 `::1`、未指定地址、LAN 自身前缀）后，结合当前接口已有的 IPv4 DNS，通过 `resolvectl dns <wanL3> ...` 合并下发（**切忌用纯 IPv6 DNS 覆盖掉原有 IPv4 DNS**，必须先读现有 IPv4 DNS 或由 `router-kit` 合并写入）；
    3. 当 `DELEGATED6` / `EXPIRE6` 导致 LAN 前缀变化时，向 `linux-router-kit.service` 发 `SIGHUP` 触发事件刷新（`dnsmasq` 本身已通过内核 netlink 自动监听 `constructor:<lan>` 地址变更并立即发新 RA / 废弃旧前缀，无需重启 `dnsmasq` 导致 DHCPv4 抖动）。
- **冲突隔离（`checkSources()` 与 `postinst`）**：
  - `checkSources()` 禁止系统自带的未受管 `dhcpcd.service` 运行（与当前禁止系统 `dnsmasq.service` 一致）；
  - `postinst` 安装 `dhcpcd-base` 后若系统自带 `dhcpcd.service` 被默认启用，需确保不自动接管并在文档/检测中给出清晰提示（与 `dnsmasq` 同样用 `dhcpcd-base` 包，Ubuntu 26.04 的 `dhcpcd-base` 仅提供二进制不带自启系统服务——在 VM 构建时实测核验！）。

#### 5.2.4 `dnsmasq` LAN RA 与无状态 DHCPv6（`internal/gateway/policy.go` `Plan.dns()`）
当 `p.Config.IPv6Enabled() && p.Config.IPv6.LAN.Mode != "disabled"` 时，在现有 `/run/linux-router-kit.conf` 追加：
```ini
enable-ra
dhcp-range=::,constructor:<lan>,ra-stateless,ra-names,12h
dhcp-option=option6:dns-server,[::]
ra-param=<lan>,10,600
```
- `constructor:<lan>`：自动追踪 `<lan>` 接口上所有非 link-local 的 `/64` 前缀（包括动态 PD 前缀、静态前缀及可选 ULA）；当 `dhcpcd` 续租更新或换前缀时，`dnsmasq` 自动同步新生命周期并将已失效旧前缀的 `preferred_lifetime` 通告为 `0`，实现终端无缝切换。
- `ra-stateless`：下发 `A=1, M=0, O=1`，Android/iOS/macOS/Linux/Windows 全兼容，并通过 RDNSS + 无状态 DHCPv6 同时推送路由器 LAN IPv6 作为 DNS。
- `[::]`：由 `dnsmasq` 自动替换为当前 `<lan>` 接口的 IPv6 地址（动态前缀变化时自动跟变，绝不写死）。
- `ra-param=<lan>,10,600`：合理缩短 RA 广播间隔与路由寿命（600 秒），加快断线或换前缀后的终端收敛。
- **DNS 上游路由**：
  - 当启用 `CustomDAE` 时，原有 `no-resolv` + `cache-size=0` + `server=127.0.0.1#15353` 对 IPv4 和 IPv6 收到的 DNS 请求**全部生效**——LAN 客户端无论是发到 `192.168.x.1:53` 还是 `[<lan-ipv6>]:53` 的 `A`/`AAAA` 查询，都统一转发到 DAE 的 `127.0.0.1:15353`！
  - 无 DAE 时，则统一走 `/run/systemd/resolve/resolv.conf`（由 `systemd-resolved` 汇总双栈上游 DNS）。
- **验证兼容**：`attributeDNS()` 检查监听 `:53` / `:67` / `:547` 时，放行由 `dnsService`（`MainPID`）监听的 IPv6 套接字（注意 `[::1]` 回环与 `127.*` 一并跳过外部判定）。

---

### 5.3 防火墙、动态前缀 Pinhole 与失护锁定（`internal/gateway/policy.go`、`lockdown.go`）

#### 5.3.1 `inet lrk` 防火墙规则设计
当 `!c.IPv6Enabled()` 时，**逐行保留现有规则**（含 `meta nfproto ipv6 counter drop`）。

当 `c.IPv6Enabled()` 时，重构 `table inet lrk` 规则如下：

1. **`chain input`（`policy drop`）**：
   - `iifname "lo" accept`
   - `ct state invalid drop`
   - `ct state established,related counter accept`
   - **RFC 4890 最小必需 ICMPv6**：
     - 通用错误报文（PMTU 发现与排障必需）：
       `icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter accept`
     - 链路本地邻居发现（**必须带 `ip6 hoplimit 255`**，防止跨路由跳伪造 NDP 欺骗）：
       - `iifname <lan> ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld2-listener-report } accept`
       - `iifname <wanL3> ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept`
     - LAN 侧 ping 路由器：`iifname <lan> icmpv6 type echo-request accept`（WAN 侧 `echo-request` 默认丢弃，与 IPv4 一致）
   - **WAN DHCPv6 客户端**（`c.IPv6.WAN.Mode == "auto"`）：
     - `iifname <wanL3> ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`
   - **LAN 无状态 DHCPv6 与 IPv6 DNS**（`!p.LinkOnly && c.IPv6.LAN.Mode != "disabled"`）：
     - `iifname <lan> ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept`
     - `iifname <lan> meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 accept`
   - **原有 IPv4 规则**（DHCPv4、LAN ICMPv4、LAN DNS IPv4、LAN 管理端口 IPv4、TailscaleManagement IPv4）全部原样保留，**不向 WAN IPv6 放开任何管理端口（`:8443`/SSH/53）**。
   - **Tailscale WAN 直连打洞**（一期末尾项，已天然在 `inet lrk` 中生效）：
     - 当 `!p.LinkOnly && tsEnabled && c.Tailscale.AllowWANDirect` 时：
       `iifname <wanL3> udp dport 41641 counter accept`（不加 `ip` 前缀，自动对 IPv4 与 IPv6 同时生效；并可在 `checkGuardRules` 中验证）。
   - 末尾 `counter drop`。

2. **`chain forward`（`policy drop`）**：
   - 若 `!lanIPv6Active`（即 `ipv6.lan.mode == "disabled"` 的 Router-only IPv6 模式）：在 `chain forward` 开头保留 `meta nfproto ipv6 counter drop`（彻底禁止 LAN↔WAN IPv6 转发、PPPoE IPv6 MSS 钳制与 Pinhole 规则均不渲染）。
   - `ct state invalid drop`
   - **PPPoE 双栈 MSS 钳制**（`!p.LinkOnly && c.WAN.Mode == "pppoe"`）：
     - IPv4：`mss4 := int(c.WAN.EffectiveMTU()) - 40`（默认 1452）
       - `oifname "ppp-wan" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > <mss4> tcp option maxseg size set <mss4> counter`
       - `iifname "ppp-wan" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > <mss4> tcp option maxseg size set <mss4> counter`
     - IPv6（仅 `lanIPv6Active` 时渲染）：`mss6 := int(c.WAN.EffectiveMTU()) - 60`（默认 1432）
       - `oifname "ppp-wan" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > <mss6> tcp option maxseg size set <mss6> counter`
       - `iifname "ppp-wan" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > <mss6> tcp option maxseg size set <mss6> counter`
   - **DAE 防 DNS 绕过**：
     - 现有 `iifname <lan> meta l4proto {tcp, udp} th dport 53 counter drop` 在 `inet` 表中天然同时阻断 IPv4 与 IPv6 明文 53 绕过。
   - **IPv4 转发规则**：与现状完全一致。
   - **IPv6 转发规则**（`!p.LinkOnly && lanIPv6Active`）：
     - 防源地址伪造/链路本地泄漏：`iifname <lan> oifname <wanL3> ip6 saddr { fe80::/10, fc00::/7, ::1/128, ff00::/8 } counter drop`（绝不把 ULA 或 link-local 转发到公网 WAN！）
     - LAN → WAN 主动出站：`iifname <lan> oifname <wanL3> meta nfproto ipv6 counter accept`
     - WAN → LAN 回包放行：`iifname <wanL3> oifname <lan> meta nfproto ipv6 ct state established,related counter accept`
     - WAN → LAN 必要 ICMPv6 错误（确保 Path MTU 发现，特别是 `packet-too-big`）：
       `iifname <wanL3> oifname <lan> icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } ct state established,related counter accept`
     - **IPv6 入站放行规则（Pinhole）**：对每条未禁用的 `rule` in `c.IPv6Rules`：
       - `match_mode == "suffix"`：
         ```nft
         iifname "<wanL3>" oifname "<lan>" ip6 daddr != { fe80::/10, fc00::/7, ff00::/8 } ip6 daddr & ::ffff:ffff:ffff:ffff == <suffix> <proto> dport <portExpr> ct state new counter accept
         ```
         > 优势：运营商重拨更换 `/56` 或 `/60` 前缀时，无需修改或重载 `nftables`，规则零中断持续生效！同时配合终端设置固定接口后缀（如 Linux `addrgenmode` / `token`、静态 EUI-64 或禁用临时地址的服务器接口）即可实现公网稳定直连与打洞。
       - `match_mode == "address"`：
         ```nft
         iifname "<wanL3>" oifname "<lan>" ip6 daddr <target> <proto> dport <portExpr> ct state new counter accept
         ```
       - `<portExpr>`：单端口为 `<Port>`，端口段为 `<Port>-<PortEnd>`。
   - 末尾 `counter drop`。

3. **NAT 与统计链**：
   - `prerouting_nat` 与 `postrouting` 仅匹配 `ip`（IPv4），**严格不做 NAT66**。
   - `acct_up` / `acct_down` 一期维持 IPv4 客户端集合统计（二期再按 MAC 聚合重构双栈客户端统计）。

4. **防火墙自愈与失护锁定**：
   - `checkGuardRules()`：
     - 当 `!c.IPv6Enabled()` 时，断言 `input` 与 `forward` 链存在 `meta nfproto ipv6 counter drop`；
     - 当 `c.IPv6Enabled() && !lanIPv6Active`（Router-only）时，断言 `input` 不存在 `meta nfproto ipv6 counter drop`、而 `forward` 存在 `meta nfproto ipv6 counter drop`；
     - 当 `lanIPv6Active` 时，断言 `input` 与 `forward` 均不存在 `meta nfproto ipv6 counter drop`、PPPoE 模式下同时存在 IPv4 与 IPv6 两条 MSS 钳制规则、且启用的 Pinhole 规则存在。
   - `lockdown.go`：失护锁定 `lockdownRules()` **始终保留** `meta nfproto ipv6 counter drop` 与全链 `policy drop`，且 `applyFailClosedLockdown()` 必须先调用 `stopDHCP6C()` 并关闭 `net.ipv6.conf.all.forwarding=0`。
   - `netstate.PurgeInboundWANConntrack()`：扩展支持清理 `FAMILY_V6` 中非 LAN 发起（源地址非本机 LAN 前缀且非链路本地）的 conntrack 连接，确保防火墙丢失自愈后不会残留未经审查的 IPv6 入站状态！

---

### 5.4 内核参数（Sysctl）与 DAE 双栈联动（`system.go`、`proxy.go`）

1. **路由内核参数（`routingSysctls(p)`）**：
   - 当 `!c.IPv6Enabled()` 时：显式确保 `net.ipv6.conf.all.forwarding=0`、`net.ipv6.conf.default.forwarding=0`（以及原有 IPv4 参数）。
   - 当 `c.IPv6Enabled() && !lanIPv6Active`（Router-only IPv6，仅 WAN 开启、LAN 关闭）时：
     - `net.ipv6.conf.all.forwarding=0`、`net.ipv6.conf.default.forwarding=0`
     - `net.ipv6.conf.<wanL3>.disable_ipv6=0`、`net.ipv6.conf.<wanL3>.accept_ra=0`、`net.ipv6.conf.<wanL3>.accept_redirects=0`
     - `net.ipv6.conf.<lan>.disable_ipv6=1`
   - 当 `lanIPv6Active`（完整双栈路由）时，新增写入：
     - `net.ipv6.conf.all.forwarding=1`、`net.ipv6.conf.default.forwarding=1`
     - `net.ipv6.conf.<lan>.disable_ipv6=0`、`net.ipv6.conf.<lan>.forwarding=1`、`net.ipv6.conf.<lan>.accept_ra=0`、`net.ipv6.conf.<lan>.accept_redirects=0`
     - `net.ipv6.conf.<wanL3>.disable_ipv6=0`、`net.ipv6.conf.<wanL3>.forwarding=1`、`net.ipv6.conf.<wanL3>.accept_ra=0`（由 `dhcpcd` 用户态处理 RS/RA，避免内核同时自动配 SLAAC 路由冲突）、`net.ipv6.conf.<wanL3>.accept_redirects=0`
     - `net.ipv6.conf.all.accept_redirects=0`、`net.ipv6.conf.default.accept_redirects=0`
     - 若为多口桥接（`len(c.LAN.Interfaces) > 1`），每个桥接成员物理口保持 `disable_ipv6=1`（由 Netplan `link-local: []` 与 sysctl 双保险确保纯 L2）。
   - `suspendWAN()`：除现有 `net.ipv4.ip_forward=0` 外，同步执行 `net.ipv6.conf.all.forwarding=0` 并停止 `linux-router-kit-dhcp6c.service`。

2. **DAE 联动（`internal/gateway/proxy.go`）**：
   - 原 `configureDAE()` 第 200 行硬编码将 `net.ipv6.conf.<dev>.disable_ipv6` 设为 `1`。
   - 改造后：
     - 当 `lanIPv6Active` 为 `true` 时：`net.ipv6.conf.<dev>.disable_ipv6` 设为 **`0`**（开启 IPv6），`net.ipv6.conf.<dev>.forwarding` 设为 `1`，`send_redirects` 仍设为 `0`；
     - 当 `lanIPv6Active` 为 `false`（IPv6 关闭或 Router-only 模式）时：保持原有 `disable_ipv6=1`、`forwarding=1`（满足 DAE 内核校验）的行为不变。
   - **与 `/etc/dae/config.dae` 的职责边界**：
     - 底座不再阻断 LAN 的 IPv6 栈；用户在 `/etc/dae/config.dae` 中可自由配置国内直连走双栈、境外走 fake-ip 或通过 DAE DNS 规则按需丢弃 `AAAA`。
     - Web UI 的 DAE 页增加一条双栈提示卡片：说明“IPv6 双栈已开启，若代理节点不支持 IPv6 出站，请在 DAE 配置中为代理域名设置 `qtype(aaaa) -> reject` 或确认使用 fake-ip / `dial_mode: domain`”。

---

### 5.5 事务验收、回滚与生命周期（`system.go`、`daemon.go`）

1. **`lanLink(p)` 与 `link(p)` 校验演进**：
   - `!c.IPv6Enabled()`：100% 沿用现有纯 IPv4 严格断言（无任何回退风险）。
   - `c.IPv6Enabled()`：
     - `lanLink(p)`：
       - 若 `ipv6.lan.mode == "disabled"`（Router-only 模式）：仍严格沿用纯 IPv4-only 断言（LAN 口仅允许单一 IPv4 地址）；
       - 若 `lanIPv6Active`：桥接成员物理口仍严格要求 `len(addrs) == 0`；LAN 三层口必须包含**恰好 1 个** IPv4 地址且等于 `c.LAN.AddressCIDR`；允许存在 `fe80::/10` 链路本地、静态/ULA 前缀地址及动态 PD 下发的全局单播 `/64` 地址；若配置了 `static_prefix` 或 `ula_prefix`，断言对应 `<prefix>::1/64` 存在。
     - `link(p)`：
       - WAN IPv4 校验与重叠检测完全保留；
       - `ipv6.wan.mode == "static"` 时：严格校验 WAN 口存在配置的精确 IPv6 地址，且 `ip -6 route show default dev <wanL3>` 存在预期默认路由；
       - `ipv6.wan.mode == "auto"` 时：**允许动态 IPv6 地址/PD 异步就绪，不因上游暂未下发 IPv6 或无 PD 而失败回滚**（只校验不允许出现非法冲突地址，例如 WAN IPv6 与静态 LAN 前缀重叠）；
       - `resolvectl dns <wanL3>`：允许出现合法单播 IPv6 DNS（排除 `::1` 与 LAN 自身前缀），但至少要求有一个合法上游 DNS（IPv4 或 IPv6）。
2. **关闭 IPv6 / 事务回滚时的彻底清理**：
   - 在 `apply()` / `enableWithOpts()` 中，从「双栈开启」切回「双栈关闭」（或触发 120s 回滚）时：
     1. 停止并禁用 `linux-router-kit-dhcp6c.service`，清理 `/run/linux-router-kit-dhcp6c.conf` 与 `/run/linux-router-kit-ipv6-state.json`；
     2. 设置 `net.ipv6.conf.all.forwarding=0`，恢复 `netplan apply`（重新应用 `link-local: []` 与 `dhcp6: false`），并显式冲刷 `<lan>` 与 `<wanL3>` 上可能残留的动态 IPv6 地址；
     3. 重载单栈 `nftables`（恢复 `meta nfproto ipv6 counter drop`）与单栈 `dnsmasq`（去掉 `enable-ra` 与 `dhcp-range=::,...`）。
3. **CLI 边界（`bootstrap` / `init` / `configure`）**：
   - 一期 `router-kit bootstrap` 与 `router-kit init` 维持纯 IPv4 首次接管流程，不新增 IPv6 交互提示与命令行标志，降低初次纳管自锁风险；
   - 无头/自动化场景可直接通过 `router-kit configure <config.json>` 下发含 `ipv6` 与 `ipv6_rules` 的完整配置，交互式启用则通过 Web UI 完成。
   - 新增内部子命令 `router-kit dhcp6c preflight|hook|status` 供 systemd 单元与诊断调用。

4. **启动与卸载边界（`packaging/`）**：
   - `build-deb.sh`：`Depends:` 增加 `dhcpcd-base`；打包新增的 `linux-router-kit-dhcp6c.service`、`/usr/lib/linux-router-kit/dhcp6c-hook`、`/etc/ppp/ipv6-up.d/90-linux-router-kit`、`/etc/ppp/ipv6-down.d/90-linux-router-kit`。
   - `postinst`：不自动启用 `linux-router-kit-dhcp6c.service`（保持零自动接管）。
   - `prerm`：停止并禁用列表新增 `dhcp6c`。
   - `daemon.go`：监听 `SIGHUP`（来自 `dhcp6c-hook` / `ppp-ipv6-up`）与 Netlink IPv6 地址/路由变更事件，防抖刷新状态缓存与防火墙健康检查。

---

### 5.6 遥测观测（`internal/netstate/`）与 Web UI（`internal/gateway/web.go`、`web/src/`）

1. **`internal/netstate/` 双栈遥测扩展**：
   - `RouteState` 新增 `Family int`（`4` 或 `6`，兼容旧 JSON `omitempty`），`reader_linux.go` 增采 `netlink.RouteList(nil, netlink.FAMILY_V6)`（过滤 `RT_TABLE_MAIN`、排除链路本地自动噪声或标记 scope）；
   - `NeighborState` 新增 `Family int`（`4` 或 `6`），增采 `netlink.NeighList(lanIdx, netlink.FAMILY_V6)`（NDP 邻居表，关联 MAC 便于用户在 Web UI 中查找某设备的接口后缀来配置 Pinhole！）；
   - `LinkState.Addresses` 现有代码已使用 `netlink.FAMILY_ALL`，天然已采集 IPv6 地址，无需破坏结构；
   - `ConntrackSummary` 可选增采 `FAMILY_V6` 总连接数合并计入（或附加 `CountV6`），防止内核连接跟踪水位漏报 IPv6 连接。
2. **Web API 与前端页面（`web/src/`）**：
   - **状态 API 扩展**（`/api/status` / `/api/wan`）：返回 `ipv6` 运行态对象（`enabled`、`wan_addresses`、`wan_gateway`、`wan_dns`、`pd_prefix`、`pd_length`、`pd_preferred_lft`、`pd_valid_lft`、`lan_prefixes`、`no_pd_warning`、`dhcp6c_active`、`last_event`）。
   - **WAN 页面（`WanPage.tsx`）**：增加“IPv6 双栈”独立配置区块（总开关、WAN IPv6 模式、PD 申请开关与期望前缀长度、Static 模式下的 IPv6 地址/网关/DNS、实时获取状态与“无 PD 提示”横幅）。
   - **LAN / DHCP 页面（`DhcpPage.tsx`）**：增加“LAN IPv6 分发”区块（SLAAC + 无状态 DHCPv6 开关、当前生效的公网 `/64` 前缀展示、静态前缀与 ULA 高级折叠项含一键随机生成 `fdxx::/64` 按钮），并在已连接设备/邻居列表展示设备的 IPv6 地址与接口后缀（一键复制用于配置 Pinhole）。
   - **端口转发 / 防火墙页面（`ForwardsPage.tsx`）**：新增“IPv6 入站放行（Pinhole）”标签页/区块，支持增删改查、启停开关、`suffix`（动态前缀免疫，推荐）与 `address` 模式切换、端口/端口段配置，并提示“IPv6 无 NAT，仅放行入站流量，无需端口映射”。
   - **总览与诊断页面（`OverviewPage.tsx`、`DiagPage.tsx`）**：展示双栈 WAN 地址与 PD 前缀、IPv6 路由/NDP 邻居表，诊断工具新增 `ping6` 与 IPv6 DNS (`AAAA`) 探测及 `dhcp6c` 日志查看。
   - **DAE 页面（`DaePage.tsx`）**：展示双栈联动状态提示（节点不支持 IPv6 时的 DAE 配置建议）。

---

### 5.7 一期末尾：Tailscale IPv4/IPv6 双栈打洞优化

在双栈核心与 Web UI 跑通后，作为一期收尾任务落地：
1. **WAN 直连打洞放行**：确认 `AllowWANDirect` 生成的 `iifname <wanL3> udp dport 41641 counter accept` 在 `inet lrk` 中对 IPv6 生效，且 `checkGuardRules()` 校验该规则未误加 `ip` 协议族限定。
2. **状态观测与诊断**：`readTailscaleStatus()` 的 `TailscaleIPs` 已原生返回 IPv4+IPv6 地址，核查 Web UI 的安全/Tailscale 卡片明确显示“WAN UDP 41641（IPv4/IPv6 双栈直连已放行）”，并在诊断中辅助验证是否已从 DERP 中继升级为 IPv6 直连（`Relay == ""`）。
3. **安全核查**：确认 `TailscaleManagement` 规则仍严格限定受控管理端口，不因开启双栈放开未授权入站；确认 `tailscale0` 转发规则在未开启二期 IPv6 子网路由前不意外放通 IPv6 转发。

---

## 6. Hyper-V 隔离实验室验证矩阵（上线硬前置）

利用现有 3 节点隔离拓扑（`lrk-wan-peer-2604` ↔ `lrk-router-2604` ↔ `lrk-lan-client-2604`），须逐项实测留证：

| 编号 | 测试场景 | 验收标准 |
| --- | --- | --- |
| T1 | 单栈基线回归（`ipv6.enabled=false`） | Netplan / nftables / `pppd` / `dnsmasq` 与改前一致，`lan-client` 无 IPv6，原有全套测试通过 |
| T2 | DHCP WAN + RA + DHCPv6-PD（`/56` 与 `/60`） | `router` 获 WAN IPv6 + PD，`br-lan` 自动获 `/64`，`lan-client` 自动经 SLAAC 拿到 GUA + DNS 并 `ping6` 通上游 |
| T3 | DHCP WAN 仅 IA_PD（拒绝 IA_NA）与无 PD（仅单个 `/64`） | 仅 IA_PD 场景 `dhcpcd` 仍成功拿到 PD 下发 LAN；无 PD 场景 IPv4 事务不回滚，Web UI 清晰显示 `no_pd_warning` |
| T4 | PPPoE WAN（IPv6CP + DHCPv6-PD）与重拨换前缀 | `ppp-wan` 协商 IPv6CP 并拿到 PD，MSS 1432 钳制生效（大包测试不卡死）；模拟重拨换新前缀后，旧前缀自动废弃（`preferred_lft=0`），`lan-client` 无感切换 |
| T5 | Static WAN IPv6 + 静态 LAN 前缀 + 可选 ULA | 不启动 `dhcp6c`，静态双栈连通正常；开启 ULA 后内网可互通且 ULA 绝不泄漏至 WAN |
| T6 | 防火墙入站安全与动态前缀 Pinhole | 未配 Pinhole 时 `wan-peer` 扫描 `lan-client` 及路由器 `:8443`/SSH/53 全被拦截；配 `suffix` 模式 Pinhole 后指定端口可通，**模拟换前缀后该 Pinhole 无需改配置继续可通** |
| T7 | 失护锁定（`lockdown`）与防火墙自愈 | 触发失护时 `dhcp6c` 停止、`all.forwarding=0`、IPv6 全 drop；删除 `inet lrk` 触发自愈时自动恢复规则并清理残留 IPv6 入站 conntrack |
| T8 | DAE 双栈联动（`custom_dae`） | 启动 DAE 后 `lan` 的 `disable_ipv6` 保持 `0`；LAN 客户端经 IPv6 发的 DNS 请求进入 `127.0.0.1:15353`；LAN 直连公网 IPv6 DNS 53 被 `nftables` 拦截 |
| T9 | 关闭 IPv6 与 120s 事务回滚 | 开启后超时未确认自动回滚，或手动关闭 IPv6：`dhcp6c` 停止、LAN 动态 IPv6 清除、退回纯 IPv4 且 `meta nfproto ipv6 drop` 恢复 |
| T10 | Tailscale IPv6 UDP 41641 放行验证 | 开启 `AllowWANDirect` 后 `wan-peer` 发往 WAN IPv6 UDP 41641 的探测包命中 `nft` accept 计数器，关闭后恢复丢弃 |

---

## 7. 留给实施者决定的细节

以下实现细节可由实施者在编写计划与编码时按代码库风格自行敲定，无需反复回问：
- `dhcp6c-hook` 的具体实现形式（独立 shell 包装调用 `router-kit dhcp6c hook` 或直接指向符号链接二进制）。
- `/run/linux-router-kit-ipv6-state.json` 的精确字段命名与内存缓存结构。
- `web/src/` 中各表单控件的具体排版布局、文案措辞与 ECharts/表格样式复用。
- 单元测试中对 `dhcpcd` / `resolvectl` / `nft` 命令的 stub 注入方式与测试固件组织。
- `validate.go` 中新增错误码的具体字符串常量命名（遵循现有小写蛇形风格）。
