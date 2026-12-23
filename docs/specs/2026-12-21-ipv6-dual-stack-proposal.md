# Linux Router Kit IPv6 双栈支持提案（已定稿归档）

> 状态：**已收敛定稿并完成一期实施（v0.4.0）**（详见正式实施规格 [2026-12-21-ipv6-dual-stack-design.md](./2026-12-21-ipv6-dual-stack-design.md)；二期项已移入后续版本路线图）。

---

## 1. 背景与当前基线

当前 `linux-router-kit` 为纯 **IPv4 单栈**软路由，仓库内从文档到代码均**主动禁用**了 IPv6：

| 层级 | 文件位置 | 现状 |
| --- | --- | --- |
| MVP 规格 | `docs/specs/2026-12-12-router-mvp.md` | 明确在受管接口禁用 DHCPv6、RA、link-local 与静态 IPv6，`nftables` 默认丢弃 IPv6 入站与转发。 |
| Web UI 规格 | `docs/specs/2026-12-13-web-ui-v2-design.md` | 将 IPv6 列为非目标。 |
| PPPoE 规格 | `docs/specs/2026-12-15-pppoe-public-wan-design.md` | 明确不做 IPv6 PPPoE 前缀委派（PD）与双栈放行。 |
| Netplan 生成 | `internal/router/netplan.go` | 对受管物理口与 `br-lan` 硬编码 `dhcp6: false`、`accept-ra: false`、`link-local: []`。 |
| 防火墙策略 | `internal/gateway/policy.go` | `input` 与 `forward` 链均有 `meta nfproto ipv6 counter drop`；流量统计集合 `client_up` / `client_down` 仅 `type ipv4_addr`。 |
| 失护锁定 | `internal/gateway/lockdown.go` | `input` 与 `forward` 链显式丢弃 IPv6。 |
| PPPoE 拨号 | `internal/gateway/pppoe.go` | `pppd` 选项显式启用 `noipv6`。 |
| 配置与模块校验 | `internal/router/model.go`、`internal/gateway/bootstrap.go`、`internal/gateway/web.go`、`internal/gateway/tailscale.go` | 地址校验与业务逻辑均限定 `Is4()`。 |
| DAE 联动 | `internal/gateway/proxy.go` | 仅因 DAE 启动检查读取了 `net.ipv6.conf.<dev>.disable_ipv6` 与 `forwarding`，未实际开启 IPv6 转发。 |
| 遥测与前端 | `internal/netstate/`、`web/src/` | 暂无 IPv6 采集、展示或配置入口。 |

---

## 2. 评估范围（待讨论确认）

后续讨论需重点评估并明确以下 6 项：

1. **WAN 接入模式优先级**
   - 覆盖哪些模式：`dhcp`（DHCPv6 + PD）、`pppoe`（IPv6CP + DHCPv6-PD，如 `/56` 或 `/60` 下发）、`static`（静态 IPv6 + 委派前缀）？
   - 运营商重拨或租约变更导致动态前缀（PD）变化时，如何自动刷新 LAN 前缀并废弃旧前缀？
   - 选型评估：复用 `systemd-networkd` DHCPv6-PD，还是引入独立客户端（如 `wide-dhcpv6-client` / `dhcpcd`）？需保持与现有网络管家唯一性约束兼容。
2. **LAN 地址下发方式**
   - SLAAC（RA）+ RDNSS、无状态 DHCPv6、还是有状态 DHCPv6（`dnsmasq` vs `systemd-networkd` RA）？
   - 是否需要兼容无 IPv6 能力或仅支持 SLAAC 的终端（如部分 IoT / Android 设备）？
   - 局域网无公网前缀时（如断网或上级未分配 PD），是否启用 ULA（`fd00::/8`）及 DNS 策略？
3. **防火墙与安全模型（核心风险点）**
   - 公网 IPv6 无 NAT 隔离，必须重构 `nftables` `inet lrk` 规则：默认拒绝 WAN→LAN 新建入站；放行 `ct state established,related`、必需 ICMPv6（NS/NA/RS/RA、Packet Too Big 等）以及 DHCPv6（UDP 546/547）。
   - 管理面（`:8443`、SSH、`dnsmasq` 53）继续禁止从 WAN 经 IPv6 访问。
   - `guard` 失护锁定（`lockdown.go`）维持全 drop，不得因双栈改造放开未受护入站。
   - 端口放行 / IPv6 防火墙例外规则（对应 IPv4 的端口映射场景）是否纳入首版？
4. **DAE 透明代理与分流联动**
   - 开启 IPv6 后，如何避免客户端经 IPv6 直连绕过 DAE 分流或产生 DNS/IPv6 泄漏？
   - 代理策略选型：双栈透明代理 vs 对特定境外流量屏蔽 AAAA / 仅走 IPv4 出口 vs 按规则分流？
   - `internal/gateway/proxy.go` 中 `net.ipv6.conf.<dev>.disable_ipv6` 等内核参数读写与回滚逻辑需同步调整。
5. **周边组件与可观测性**
   - `policy.go` 流量统计集合（当前 `ipv4_addr`）是否扩展 `ipv6_addr` 集合，或在 `netstate` 中按双栈统计。
   - Tailscale 子网路由 / Exit Node 与 `home-dns` / `node-dns` 的 IPv6 行为核查。
   - `lrk-mitm` 白名单与 DAE `mitm_local` 规则对 IPv6 客户端地址的支持评估。
   - Web UI（WAN / LAN / 防火墙 / 诊断 / 流量）信息架构与开关设计（例如默认保持关闭、按需显式开启双栈）。
6. **回滚、兼容与验证前置条件**
   - 确保关闭 IPv6 时能完全回到当前单栈基线，不破坏既有事务回滚（120s 自动恢复）与无自锁约束。
   - 实施前需在 Hyper-V 隔离实验室搭建 IPv6 模拟环境（上游 RA + DHCPv6-PD、PPPoE IPv6CP、重拨换前缀、WAN→LAN 入站阻断与防火墙回滚测试）。

---

## 3. 待决策问题清单

下次专项讨论时优先敲定：

- [ ] 首版目标：先做 **LAN/WAN 原生双栈直连（PPPoE PD / DHCPv6-PD + SLAAC + 有状态防火墙）**，还是首版就包含 **DAE 双栈分流与统计**？
- [ ] 是否保持**默认关闭、显式开启**开关（降低既有单栈用户升级风险）？
- [ ] 现网运营商宽带接入条件确认（桥接 PPPoE 还是光猫后 DHCP、下发前缀长度 `/56` `/60` `/64`、是否支持重拨保留前缀）。
- [ ] IPv6 防火墙是否需要首版提供 Web UI 入站放行规则（pinhole）？
- [ ] 是否需要 ULA 内网地址与双栈管理台访问？
