# Linux Router Kit Web UI 阶段二设计规格（2026-12-13）

## 1. 目标与背景

当前 `linux-router-kit` 已在实体路由器完成部署，管理端（`internal/gateway/web.go` + `internal/gateway/console.html`）仅提供最小控制台：状态总览、WAN/DHCP 基础表单、内置实验代理 JSON 编辑与 3 项只读诊断。

在真实生产模式下（使用 `custom_dae: "/etc/dae/config.dae"` 与多条 `lan.static_leases`），现有页面存在明显缺口：
1. 在线 DHCP 租约不可见，`static_leases` 只能通过后端 JSON 维护。
2. 端口白名单（`lan.management`、`tailscale_management`）缺少表单管理。
3. `代理策略`页签将 `custom_dae` 误显示为“关闭”，既看不到 DAE 与三项定时任务（订阅/规则/Geo 数据库）状态，也无法触发校验、热重载与刷新。
4. 缺少常见连通性诊断（`ping`、`dig`）、系统资源概览、附加服务状态与登录后主动改密入口。

本规格定义阶段二 Web UI 升级的交互边界、API 协议与安全护栏。

## 2. 非目标与安全边界

以下能力明确**不纳入**本轮阶段二：
- 多网段 / VLAN 划分、端口映射 DNAT、UPnP、DDNS、限速、IPv6、PPPoE 拨号。
- 流量监控导出与报表（暂缓）。
- 任何需要向浏览器返回 `/etc/dae/config.dae`、`nodes.d/*.dae`、`subscription-sources.env` 原文的功能（禁止节点密钥或订阅 URL 泄露到前端）。
- 任意 shell 命令执行入口（所有诊断与运维动作必须经后端固定 `switch` 白名单与参数严格校验）。

保留全部现有安全约束：
- 仅监听 LAN 地址 `8443`（TLS 1.3），严格校对 `Host` 与 `Origin`。
- 严格 CSP：`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`。
- 所有配置变更继续复用 `webChange`（`Prepare -> preview(digest) -> apply(120s 确认回滚) -> confirm`），禁止网页修改 `wan.interface`、`lan.address_cidr`、`LinkOnly` 或移除 `tcp/8443` 管理端口，禁止网页用内置 `Proxy` 覆盖 `custom_dae`。

## 3. 架构方案选择

| 方案 | 特点 | 取舍结论 |
| --- | --- | --- |
| **方案一：延续 Go `go:embed` 原生单页 + 分模块 REST `/api`** | 零 Node/npm 构建链，单二进制极轻量，完全沿用现有 CSP 与 `web_test.go` 体系；需手写简洁原生 DOM 逻辑 | **采用** |
| 方案二：引入 React/Vite 前端构建再嵌入 | 表格/状态管理省力，但引入外部前端构建链，背离纯 Go + DEB 轻量离线目标 | 放弃 |

## 4. 功能与后端 API 设计

所有请求继续通过 `POST /api`（JSON，`router.Decode[request]` `DisallowUnknownFields()`）分发。以下新增字段加到 `request` 结构体中：`DiagMode`、`DiagHost`、`DAEAction`、`CurrentPassword`。

### 4.1 概览与在线租约（扩展 `action: "status"`）

在保留现有响应字段（`plan`、`links`、`forwarding`、`dns`、`dae`、`error`）基础上新增：
- `system`：`uptime_seconds`（`/proc/uptime`）、`loadavg`（`/proc/loadavg`）、`mem_total_kb` / `mem_avail_kb`（`/proc/meminfo`）。
- `addons`：固定列表中每个附加单元（`linux-router-kit-xray.service`、`linux-router-kit-node-dns.service`、`linux-router-kit-home-dns.service`）的 `name`、`enabled`、`active`。
- `leases`：解析 `/var/lib/linux-router-kit/dnsmasq.leases`（每行 `<expiry> <mac> <ip> <hostname> <clientid>`），输出 `expiry`、`mac`、`ip`、`hostname`、`static`（按 MAC/IP 对照当前 `Plan.Config.LAN.StaticLeases` 判定）。租约文件不存在时返回空数组而不报错。

### 4.2 DHCP 与静态租约管理（复用 `preview` / `apply` / `confirm`）

前端提供“DHCP 与设备”页签：
- 展示在线租约表（MAC、IP、主机名、剩余租期、类型标记），对动态租约行提供“固定 IP”按钮，一键预填到静态租约编辑区。
- 展示并编辑 `lan.dhcp_start`、`lan.dhcp_end` 以及 `lan.static_leases`（表格增删改 `mac`、`ip`、`name`）。
- 保存仍通过现有 `preview -> apply -> confirm` 120 秒回滚事务，后端由既有的 `Prepare` 与 `Plan.dns()` 完成全部网段、冲突与 `dnsmasq --test` 校验。

### 4.3 网络、静态路由、防火墙白名单与账号改密

- 前端“网络与安全”页签：
  - WAN 设置（`dhcp` / `static`、`address_cidr`、`gateway`、`dns`）。
  - **静态路由管理（`config.routes[]`：`to`、`via`、`scope`）**：
    - `router.Config` 新增可选字段 `Routes []StaticRoute`（`to` 为规范化 IPv4 CIDR，`via` 为下一跳 IPv4 地址，`scope` 固定枚举 `"lan"` / `"wan"`，默认 `"lan"`）。
    - `router.Validate` 严格校验：`to` 必须是有效 IPv4 网络号（`Masked() == p`），不得为 `0.0.0.0/0` 默认路由、不得与 LAN 网段重叠、同一目标网段不可重复；`via` 必须是有效单播 IPv4 地址，且当 `scope == "lan"` 时必须落在 LAN 子网内且不等于路由器 LAN 网关本身；当 `scope == "wan"` 且 WAN 为静态模式时必须与 WAN 在同一链路网段内（DHCP 模式校验为合法单播 IPv4 即可）。
    - `router.NetplanCandidate`：将 `scope == "lan"` 的路由渲染到实际 LAN 接口（单口渲染到该以太网口，多口渲染到 `bridges.br-lan`）；将 `scope == "wan"` 的路由渲染到 `wan.interface`（与现有静态 WAN 的 `default` 路由合并到同一个 `routes:` 块下），实现持久化生效、重启不丢。
    - `gateway.Plan.rules()`：对 `scope == "lan"` 的静态路由，在 `chain forward`（`policy drop`）自动补充受控双向放行规则（`iifname <lan> oifname <lan> ip saddr <lan_subnet> ip daddr <to> accept` 与 `iifname <lan> oifname <lan> ip saddr <to> ip daddr <lan_subnet> ct state established,related accept`），确保经由路由器转发给下游子网网关的流量不被默认 drop 拦死（`scope == "wan"` 已由既有 `l -> w` 与 `w -> l established,related` 放行）。
    - 变更统一走 `preview -> apply -> confirm` 120 秒回滚事务，不直接写盘绕过事务。
  - LAN 端口白名单（`lan.management` 的 `protocol`/`port` 表格增删）及 `tailscale_management` 开关；前端禁止移除 `tcp/8443`，后端 `webChange` 保留强制兜底校验。
- 登录后改密：
  - 保留首次强制改密逻辑（`mustChange == true` 时仅允许 `change_password`）。
  - 当 `mustChange == false`（已登录正常会话内主动改密）时，`change_password` 必须提供并校验 `current_password` 后才允许写入新密码，防止已解锁浏览器被旁人直接改密。

### 4.4 DAE 生产运维面板（`dae_status` & `dae_op`）

- 当 `plan.custom_dae` 非空时：
  - 前端在“DAE 与代理”页签显示生产模式状态（配置路径、服务运行状态）与定时任务状态表，隐藏不兼容的内置 `Proxy` JSON 编辑框。
  - 新增 `action: "dae_status"`（只读）：
    - 检查 `linux-router-kit-dae.service` 是否活跃及配置路径。
    - 读取固定白名单定时单元（`linux-router-kit-dae-sub.timer`、`linux-router-kit-dae-rules.timer`、`linux-router-kit-dae-geo.timer` 及其对应 `.service`）的 `UnitFileState`、`ActiveState`、`NextElapseUSecRealtime`、`LastTriggerUSec`、`Result`、`ExecMainCode`、`ExecMainStatus`、`ConditionResult`。
    - 读取上述单元最近 60 条 `journalctl --no-pager -o short-iso` 日志，并对可能出现的 URI 凭据做统一脱敏后返回。
  - 新增 `action: "dae_op"`（白名单受控动作，`dae_action` 仅允许以下枚举）：
    - `"validate"`：执行 `dae validate -c <custom_dae>`（注入 `DAE_LOCATION_ASSET=/usr/share/linux-router-kit/dae`）并返回输出。
    - `"reload"`：先执行 `validate`，通过后再执行 `systemctl reload linux-router-kit-dae.service`。
    - `"sub_refresh"`：要求 `linux-router-kit-dae.service` 活跃且 `/etc/dae/update-subscriptions.sh`、`/etc/dae/subscription-sources.env` 存在；使用独立 60 秒超时（不受默认 25 秒 `run` 限制）同步执行 `systemctl start linux-router-kit-dae-sub.service` 并返回其本次 journal 摘要。
    - `"rules_rebuild"`：要求 `/etc/dae/tools/apply-routing-rules.sh` 与 `/etc/dae/rules-src/remote-rule-sources.conf` 存在；使用独立 60 秒超时同步执行 `systemctl start linux-router-kit-dae-rules.service` 并返回其本次 journal 摘要。
    - `"geo_update"`：要求 `/etc/dae/update-geoip.sh` 存在；以 `systemctl start --no-block linux-router-kit-dae-geo.service` 异步触发，避免受慢速代理（如 14 KB/s）拖垮 HTTP 请求超时，前端提示前往状态/日志轮询查看完成情况。
- 当 `plan.custom_dae == ""` 时：沿用现有内置 `Proxy` 策略编辑器。

### 4.5 诊断中心增强（`diag` & `logs` 扩展）

- 保留现有 `rules`（`nft list table inet lrk`）、`logs`（guard/lease/online）与 `capture`（LAN 4 秒 12 条 ICMP 抓包）。
- 新增 `action: "diag"`，支持固定 `diag_mode`：
  - `"ping"`：对通过 `validateDiagHost` 校验的目标（合法 IPv4 或 ASCII 域名，长度 ≤253，禁止空白、`--` 开头及 shell 元字符）执行 `ping -4 -n -c 4 -W 2 <host>`。
  - `"dig"`：向本机 LAN DNS（`<lan_ip>:53`）执行 `dig +time=3 +tries=1 @<lan_ip> -p 53 <host> A`，用于直观看域名命中真实 IP 还是 FakeIP（`198.18.0.0/15`）。

## 5. 前端 UI 结构

将 `#workspace` 重组为 5 个清晰页签，并统一维持“全局通知条 + 120 秒待确认横幅 + 底部统一 Diff 预览抽屉”交互：
1. **概览**：核心状态卡片（WAN/LAN/转发/DNS/DAE/附加服务）、系统负载与内存、接口地址摘要。
2. **DHCP 与设备**：在线租约列表（支持一键固定 IP）、地址池起止与静态绑定表格编辑。
3. **网络与安全**：WAN 上网模式表单、静态路由（`to` / `via` / `scope`）表格增删、`lan.management` 端口白名单与 `tailscale_management` 开关、修改登录密码入口。
4. **DAE 与代理**：`custom_dae` 生产模式下展示服务状态、3 个定时任务表、安全操作按钮与脱敏日志；内置 `Proxy` 模式下保持策略编辑器。
5. **诊断**：`ping` / `dig` 表单 + `nft` 规则 / 系统日志 / LAN ICMP 抓包。

## 6. 验证与交付计划

1. 为新增 Go 静态路由模型校验、Netplan 渲染、nftables `forward` 规则生成、以及全部 Web API（租约解析、脱敏、`diag` 参数拦截、`change_password`、`dae_op` 枚举与 HTTP handler）补充单元测试（`internal/router/router_test.go`、`internal/gateway/policy_test.go`、`internal/gateway/web_test.go`），运行 `go test -race ./... && go vet ./...`。
2. 在工作树整理干净后，编译打包新版本 DEB，升级安装后实机在浏览器与 API 逐项验证：
   - 概览系统信息、附加服务与 8 条静态租约/在线租约对照；
   - 新增/修改一条测试静态租约走完 `preview -> apply -> confirm` 并回滚/恢复原配置；
   - 测试静态路由预览（验证 Netplan 与 `nft` 规则渲染正确）并取消/不留脏路由；
   - `dae_status`、`dae_op`（`validate`、`reload`、`sub_refresh`、`rules_rebuild`）及 `diag`（`ping`、`dig`）。
