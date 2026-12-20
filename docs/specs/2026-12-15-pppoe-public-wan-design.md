# Linux Router Kit PPPoE 拨号与公网直连防护设计规格（2026-12-15）

## 1. 意图与背景

当前 `linux-router-kit` 已在家庭路由场景稳定运行于光猫后方，但 `WAN.Mode` 仅支持 `dhcp` 与 `static`。当用户将光猫改为桥接模式、由软路由直接拨号承担主路由入口时，必须具备标准、可靠且安全闭环的 PPPoE 接入能力。

同时，安全评估指出：在 `0.2.2` 完成 `guard` 失护隔离基础上，若要安全接入公网 PPPoE，必须同时解决“物理口与 PPP 三层会话接口分离、MSS 1452 钳制、重拨换址与 DNS/DAE/NAT 一致性、凭据与事务快照隔离、失护时停止拨号并隔离物理口、本机管理面收敛核查”，以及在 Hyper-V 隔离环境中通过模拟 PPPoE Server 完成全量验收。

## 2. 目标、非目标与反目标

### 目标
1. 支持标准物理以太网口直连光猫桥接的 **PPPoE 拨号**（`wan.mode = "pppoe"`），只需输入宽带账号与密码即可稳定拨号上线与掉线重拨。
2. 完整打通三层接口隔离（物理口仅二层承载，受管 PPP 接口承载 IP/路由/NAT/防火墙/端口映射/Tailscale/DAE 出口保护）及 **MSS 1452 钳制**。
3. 宽带密码严格与 `router.Config`、`90-linux-router-kit.yaml`、`journal.json`、`preview`、Web API 响应及系统日志隔离（`0600` root 专用文件）。
4. 重拨换址、租约变更、冷启动、`guard` 失护锁定与恢复卸载全生命周期行为自洽且通过 Hyper-V 模拟 PPPoE 验收。
5. 补齐 Web UI（配置、独立设密、拨号状态与重拨、SSH 安全自检）与 CLI / `bootstrap` 支持。

### 非目标（本轮不做）
- WAN 口 802.1Q VLAN Tag 拨号（用户确认当前光猫桥接直接物理口连接，暂不需要 VLAN 子接口）。
- 同 WAN 口保留静态管理 IP 兼顾访问光猫后台网页（双链路/多归属路由）。
- 多拨 / 多线负载均衡、IPv6 PPPoE 前缀委派（PD）与双栈放行（继续坚持单栈 IPv4，`pppd` 显式启用 `noipv6` 并保留 `nft` IPv6 drop）。
- IPoE 或定制内核 PPP 驱动修改。

### 反目标（出现即视为失败）
- 宽带密码以任何形式出现在 `90-linux-router-kit.yaml`、`journal.json`、`/var/lib/linux-router-kit/*.json` 快照、`ps` 命令行参数、Web API 返回或 `journalctl` 日志中。
- `guard` 失护锁定或尚未生效前，允许 `pppd` 在无防火墙保护状态下建立公网连接或开放管理端口。
- 物理口与 `ppp` 接口混用导致转发、NAT、端口映射、MSS 钳制或 DAE `protect_output` 在重拨后失效。

## 3. 全局约束

- **运行时环境**：Ubuntu Server 26.04 LTS x86-64，Go 1.25+，`systemd-networkd` + `systemd-resolved` + `Netplan` + `nftables` + `dnsmasq-base` + `dae` + `ppp`。
- **事务与不自锁约束**：所有网络配置切换仍必须经过 `Prepare -> Check -> store.Begin (120s 回滚) -> Confirm`；不得引入 `NetworkManager` 或与现有 `systemd-networkd` 冲突的服务；Web UI 仍禁止修改 `wan.interface`、`lan.address_cidr` 或移除 `tcp/8443` 管理放行。
- **质量门禁**：全量 `go test -race -count=1 ./...` 与 `go vet ./...` 必须通过；新 `.deb` 必须经过 Hyper-V 隔离实验室（`lrk-wan-peer-2604` 模拟 PPPoE Server + `lrk-router-2604` + `lrk-lan-client-2604`）全场景实测留证后方可用于现网升级。

## 4. 架构方案对比与选型

| 方案 | 说明 | 取舍结论 |
| --- | --- | --- |
| **方案 A（采用）：标准 `pppd` + `rp-pppoe.so` + 独立 systemd 拨号单元 + 完整公网防护闭环** | Go 编排 Netplan（物理口二层保活）、`/etc/ppp/peers/linux-router-kit`、`0600` 凭据同步、`ip-up`/`ip-down` 钩子与 `linux-router-kit-pppoe.service`；固定受管 PPP 接口名；全量适配防火墙/MSS/DAE/Web UI/SSH 审计与 Hyper-V 模拟验收 | **采用**（原生稳定、职责清晰、可直接满足现网安全交付标准） |
| 方案 B：最小 CLI 拨号版 | 仅实现基础 `pppd` 拨号与 NAT，不做 Web UI 表单、重拨自愈闭环与 SSH 收敛审计 | 放弃（体验与公网直连安全闭环不完整） |
| 方案 C：引入 `NetworkManager` 或自研 Go PPPoE 协议栈 | 与 `checkSources()` 禁止多网络管家原则冲突，或需自行维护 RFC 2516/1661 状态机 | 淘汰（高风险且背离项目边界） |

## 5. 核心设计

### 5.1 配置模型与凭据隔离

1. **`internal/router/model.go`**：
   - `WAN.Mode` 新增 `"pppoe"`（合法枚举：`"dhcp"`、`"static"`、`"pppoe"`）。
   - `WAN` 新增可选字段 `PPPoE *PPPoEConfig`（`json:"pppoe,omitempty"`）：
     ```go
     type PPPoEConfig struct {
         Username string `json:"username"`
         MTU      uint16 `json:"mtu,omitempty"` // 默认 1492，允许范围 576..1492
     }
     ```
   - 辅助方法（或统一放在 `gateway.Plan`）：`EffectiveMTU()` 返回 `1492`（当 `MTU == 0` 时）。
2. **`internal/router/validate.go`**：
   - `wan.mode == "pppoe"` 时：
     - 禁止填写静态/DHCP 冲突字段（`address_cidr`、`gateway`、`dns` 非空则报错 `mixed_modes`）；
     - 要求 `wan.pppoe != nil`，`username` 非空、长度 `1..128`、不得包含控制字符/换行/空白两端未清理或非法字符（禁止双引号、反斜杠、控制字符以防 `pppd` 配置注入）；
     - `mtu` 为 `0` 或 `576..1492`；
     - 在 `Validate` 中，若物理 WAN 口在 `inv.Interfaces` 上观察到非预期残留 IPv4/IPv6 地址，不阻塞迁移（与 `confirm_migration` 协同），但校验时无需像 `dhcp` 那样要求预先存在 WAN IPv4 地址（`pppoe` 拨号前物理口没有 IP 属正常状态）；
     - 若物理 WAN 口当前是唯一的外部连接且将由 `pppoe` 接管，沿用既有的确认与防自锁流程。
   - **端口映射冲突**：`pppoe` 模式不使用 DHCPv4 客户端，不再对 `udp/68` 保留端口报错（仅 `dhcp` 模式保留）。
3. **凭据文件隔离**：
   - 主密码存储路径：`/etc/linux-router-kit/pppoe.secret`（目录 `/etc/linux-router-kit` `0700`，文件 `0600` root-owned，JSON 格式 `{"password":"..."}`，原子临时文件写入）。
   - `pppd` 认证同步：通过 `remotename lrk-wan` 隔离命名空间，在激活拨号前由 Go 安全写入 `/etc/ppp/pap-secrets` 与 `/etc/ppp/chap-secrets`（均强制 `0600`），仅维护带 `# BEGIN linux-router-kit` / `# END linux-router-kit` 标记的 `"<username>" lrk-wan "<escaped-password>" *` 行，不破坏文件内其他无关条目；停用 PPPoE 或恢复卸载时清理该受管块。
   - 密码长度 `1..128`，禁止换行及 `\x00` 等控制字符；写入 `pap-secrets`/`chap-secrets` 时对双引号和反斜杠做 `pppd` 转义。
   - 任何 `router.Config`、`Plan`、`preview`、`status`、`capture` 或日志输出均**严禁**包含密码。`status` 仅返回 `pppoe_secret_configured: bool` 与实时会话摘要。

### 5.2 受管 PPP 接口与 Netplan / `pppd` 编排

1. **受管 PPP 接口命名**：
   - 固定使用 `ppp-wan`（长度 7 <= IFNAMSIZ 15），在 `pppd` peer 配置中同时指定 `unit 0` 与 `ifname ppp-wan`。
   - 新增语义区分：
     - `p.wanPhysical()`：返回 `p.Config.WAN.Interface`（物理网卡，如 `enp1s0` / `eth0`）。
     - `p.wanL3()`：当 `p.Config.WAN.Mode == "pppoe"` 时返回 `"ppp-wan"`，否则返回 `p.Config.WAN.Interface`。
2. **`internal/router/netplan.go`**：
   - 当 `c.WAN.Mode == "pppoe"` 时，物理 WAN 口在 `ethernets:` 下渲染为纯二层激活：
     ```yaml
     "eth0":
       renderer: networkd
       match:
         name: "eth0"
         macaddress: "..."
       dhcp4: false
       dhcp6: false
       accept-ra: false
       link-local: []
     ```
   - `scope == "wan"` 的静态路由：在 `pppoe` 模式下由 `validate.go` 明确拒绝（或由开发者按需禁止与 `pppoe` 组合，因为物理口无 IP、PPP 为点对点默认出口），避免渲染到无 IP 物理口导致 `netplan apply` 失败。
3. **`pppd` Peer 配置与 Systemd 单元**：
   - 新增 Debian 包依赖：`ppp`（在构建/VM 验收时核验 Ubuntu 26.04 下 `/usr/lib/pppd/*/rp-pppoe.so` 归属并安装验证）。
   - Peer 文件 `/etc/ppp/peers/linux-router-kit`（`0600` root-owned）核心参数：
     - `plugin rp-pppoe.so`
     - `nic-<WAN物理口>`
     - `unit 0` / `ifname ppp-wan`
     - `user "<username>"` / `remotename lrk-wan`
     - `ipparam linux-router-kit`
     - `mtu <MTU>` / `mru <MTU>`（默认 1492）
     - `noauth`、`noipdefault`、`usepeerdns`、`defaultroute`、`replacedefaultroute`、`noipv6`
     - `lcp-echo-interval 10`、`lcp-echo-failure 3`
     - `persist`、`maxfail 0`、`holdoff 10`
     - `nodetach`（由 `systemd` 直接托管前景进程，便于 `systemctl` 状态追踪、停止与日志采集）
   - 新增 Systemd 单元 `packaging/linux-router-kit-pppoe.service`：
     - `Requires=linux-router-kit-guard.service`、`After=linux-router-kit-guard.service systemd-networkd.service`
     - 启动前可通过 `ExecStartPre=/usr/bin/router-kit pppoe preflight`（校验 `managed` + 防火墙 `checkGuard` + `journal.json` 完整，保护未就绪时绝对禁止拨号！）
     - `ExecStart=/usr/sbin/pppd call linux-router-kit`
     - `Restart=on-failure` / `RestartSec=5`
   - 安装与卸载边界：`postinst` 不启用该单元（保持零自动接管）；仅当提交并启用 `wan.mode == "pppoe"` 时由 `enable(p)` 启用/启动；切换回 `dhcp`/`static` 或 `uninstall --restore-original` / `prerm` 时停止并禁用之。

### 5.3 防火墙、MSS 钳制与 DAE/DNS/Tailscale 联动

1. **`internal/gateway/policy.go`**：
   - `Plan.rules()` 全面切换为基于 `w := p.wanL3()` 构建三层策略（`input`、`forward`、`prerouting_nat`、`postrouting`、`protect_output`）。
   - **MSS 钳制**：当 `c.WAN.Mode == "pppoe"` 时，计算 `mss := p.EffectiveMTU() - 40`（默认 `1452`），在 `chain forward` 中（`ct state invalid drop` 之后、放行规则之前）注入双向钳制规则：
     - `oifname "ppp-wan" tcp flags & (syn | rst) == syn tcp option maxseg size > <mss> tcp option maxseg size set <mss> counter`
     - `iifname "ppp-wan" tcp flags & (syn | rst) == syn tcp option maxseg size > <mss> tcp option maxseg size set <mss> counter`
     （具体语法经 `nft --check` 在 Ubuntu 26.04 实测校验；`checkGuard(p)` 必须断言 `maxseg size set` 规则存在）。
   - **入站保护**：`pppoe` 模式下不生成 `udp sport 67 udp dport 68` 放行；物理口与 `ppp-wan` 的 L3 `input` 均默认 `drop`（`ppp-wan` 仅放行 `ct state established,related` 及用户显式开启的 Tailscale `udp/41641`）。
2. **`ip-up` / `ip-down` 钩子与 DNS 一致性**：
   - 仅当 `PPP_IPPARAM == "linux-router-kit"`（或 `$6 == "linux-router-kit"`）时触发：
     - `/etc/ppp/ip-up.d/90-linux-router-kit`：若 `$DNS1`/`$DNS2` 非空，执行 `resolvectl dns "$PPP_IFACE" ...` 与 `resolvectl domain "$PPP_IFACE" "~."`，使 `/run/systemd/resolve/resolv.conf` 立即获得真实运营商上游 DNS（使 `dnsmasq` 直连与 `link()` 的 `resolvectl` 核验直接闭环）；随后非阻塞触发 `systemctl start --no-block linux-router-kit-lease.service`（执行 `router-kit lease-check`）。
     - `/etc/ppp/ip-down.d/90-linux-router-kit`：执行 `resolvectl revert "$PPP_IFACE"`（忽略退出码）并触发 `systemctl start --no-block linux-router-kit-lease.service`。
   - 重拨换址时，`reconcile()`（`lease-check`）会重新检查新 `ppp-wan` 地址是否与 LAN 重叠、重新核验 `checkGuard(p)`、确保 `dnsmasq` / `dae` 与转发状态一致。
   - 针对 `CustomDAE`（`/etc/dae/config.dae`）：文档与 Web UI 提示需确保 `wan_interface: auto`（或包含 `ppp-wan`）以便随重拨自动跟随；`Plan.Proxy` 模式与 `protect_output` 通过 `oifname "ppp-wan"` 天然生效。

### 5.4 生命周期、失护隔离与 `reconcile` 关键区分

1. **`Prepare(p)`（`internal/gateway/system.go`）**：
   - 在遍历 `inv.Interfaces` 校验托管设备时：若接口名为 `ppp-wan`，且（目标模式为 `pppoe`，或当前已托管且旧配置为 `pppoe`），跳过“未托管设备”报错及 `networkFile` 检查（`ppp-wan` 由 `pppd` 创建而非 `networkd`）。
   - 若 `c.WAN.Mode == "pppoe"`，校验 `/etc/linux-router-kit/pppoe.secret` 存在、权限 `0600`、root 属主且密码有效，以及 `pppd` 与 `rp-pppoe.so` 就绪。
2. **`link(p)` 与 `ready(p)`**：
   - `pppoe` 模式下：
     - 物理 WAN 口（`p.wanPhysical()`）：要求存在且无全球/链路本地 IPv4/IPv6 地址，无物理口默认路由；
     - `ppp-wan`（`p.wanL3()`）：要求接口存在、`UP`、仅有 1 个 IPv4 地址（点对点 `/32`）且不与 LAN 网段重叠；
     - 默认路由：`ip -4 route show default dev ppp-wan` 存在（兼容 `default dev ppp-wan ...` 与 `default via ... dev ppp-wan`）；
     - 上游 DNS：`resolvectl dns ppp-wan` 返回至少 1 个合法的非回环、非 LAN IPv4 地址。
   - `ready(p)` 针对 `pppoe` 适当延长等待上限（例如 25 秒，每 500ms 检测一次），覆盖真实拨号握手耗时；失败则自动回滚，绝不半成品上线。
3. **`quiet()` 与 `stopPPPoE()` 职责拆分，以及断网时保留 LAN DHCP（工程默认决策）**：
   - `quiet()`：仅停用 `ip_forward=0`、`dae`（以及在非 PPPoE/非保活场景下停 `dns`）。在 `pppoe` 模式下，只要受管 `br-lan`/LAN 口配置正常、防火墙 `checkGuard` 正常且未出现与 LAN 重叠的 WAN 地址，**PPPoE 尚未拨通或断线重拨等待期间必须保持 `linux-router-kit-dns.service`（LAN DHCP 与本地 DNS）与 `linux-router-kit-pppoe.service` 运行**，仅维持 `ip_forward=0` 与 `dae` 停止；避免光猫重启慢或宽带密码写错时，内网终端拿不到 IP 进而无法打开 `:8443` 网页修正配置。
   - `stopPPPoE()`：停止并禁用 `linux-router-kit-pppoe.service` 并清理 `pap-secrets`/`chap-secrets` 中的 `lrk-wan` 凭据行。仅在 `apply()` 切换模式/恢复原配置、`uninstall`、`failClosedLockdown()` 时调用。
4. **从 `pppoe` 卸载还原时的无上游放行（工程默认决策）**：
   - 从 `pppoe` 模式执行 `uninstall --restore-original`（以及对应的 `Verify()`）时，由于上级光猫处于桥接模式且无 DHCP 服务，还原原始 `dhcp` Netplan 后不会出现 `default via` 默认路由。因此退出 `pppoe` 模式时（或传 `--skip-uplink-wait`），在 `stopPPPoE()`、撤销 `table inet lrk`（仅在确认外网转发与拨号已停后）及 `netplan apply` 成功后，不再因 `waitOriginal()` 等不到上游 DHCP 路由而回滚卸载。
5. **失护隔离闭环（`internal/gateway/lockdown.go`）**：
   - `applyFailClosedLockdown()` 除了停转发、停 `dae`/`dns`/Web、加载仅放行 `lo` 的 `table inet lrk`、拉下物理 WAN 口外，**强制同步停止 `linux-router-kit-pppoe.service`**，杜绝任何无防护重拨窗口。
   - `linux-router-kit-pppoe.service` 的 `ExecStartPre=/usr/bin/router-kit pppoe preflight` 在启动拨号前独立核验 `journal.json` 完整性与 `checkGuard`，任一不符立即失败退出（`failClosedLockdown`）。

### 5.5 管理面收敛审计、CLI、Bootstrap 与 Web UI

1. **SSH 管理面审计与收敛（已按用户确认定稿）**：
   - **保留 `ssh.socket` 原状**：不覆盖或修改 Ubuntu 26.04 默认的 `ssh.socket` 22 端口监听配置；公网/WAN 侧 22 端口阻断统一由 `table inet lrk`（`policy drop`）承担。
   - **只读审计**：新增只读审计函数（集成到 `router-kit status`、`Web UI` 安全与远控面板、`router-kit ssh-audit`）：结合实际监听（`ss -Hlnutp`）、`table inet lrk` WAN 阻断状态、`sshd -T` 生效的 `PermitRootLogin` / `PasswordAuthentication` 策略，以及是否存在非 `root` 登录用户的 `authorized_keys`，清晰呈现当前收敛状态与风险提示。
   - **显式收敛命令（后期按需执行，不在配置 PPPoE 时自动启用）**：提供 `router-kit ssh harden --confirm-keys`，在强制核验至少存在一个非 `root` 用户的有效 `authorized_keys` 后，向 `/etc/ssh/sshd_config.d/90-linux-router-kit.conf` 写入 `PermitRootLogin no` 与 `PasswordAuthentication no`，执行 `sshd -t` 校验并重载 `ssh`；`uninstall` 时同步清理该 drop-in 文件。默认**不**在 `apply` 或 `bootstrap` 中静默修改 `sshd`。
2. **CLI 与 `bootstrap`**：
   - 新增 `router-kit pppoe status | set-secret --stdin | redial | preflight`。
   - `bootstrap` 扩展支持 `--wan-mode pppoe --pppoe-user <user> [--pppoe-mtu <mtu>] [--pppoe-password-stdin]`（交互模式下支持密码隐藏输入）。
3. **Web UI（[web.go](../../internal/gateway/web.go) & `web/`）**：
   - `request` 新增 `PPPoEAction string`（`"status"` / `"set_secret"` / `"redial"`）、`PPPoEPassword string`（仅入参写入 `0600` 文件，**永不回传**）、`PPPoEUser string`（仅辅助提示或独立更新）。
   - `status` 响应新增 `pppoe` 摘要对象：`secret_configured`、`unit_active`、`iface`、`local_ip`、`peer_ip`、`dns`、`mtu`、`logs`（经 `redactSecrets` 脱敏），以及 `ssh_audit` 摘要对象。
   - `WAN 上网` 页面支持选择 `PPPoE 宽带拨号`，填写宽带账号与 MTU，提供独立“设置/更新宽带密码”表单（保存密码与提交配置变更均清晰引导）以及实时拨号状态/“立即重拨”按钮；变更摘要预览卡片清晰展示 PPPoE 模式、账号、MTU 变更（不含密码）。
   - `安全与远控` 页面展示公网直连安全核查面板（`guard` 状态 + SSH 管理面审计项）。

## 6. 验证与 Hyper-V 模拟验收方案

在 Hyper-V 3 节点实验室执行真实模拟验收：
1. **模拟运营商接入端**：在 `lrk-wan-peer-2604` 部署 `pppoe` (`pppoe-server`) + `pppd`，配置隔离测试账号密码（PAP/CHAP）、双 IP 分配池（用于测试重拨换址）、下发可控 DNS，并保持上游模拟 HTTP (`:8080`) / SOCKS5 (`:1080`) 服务及可控 MTU 测试条件。
2. **必测矩阵**：
   - **单测与静态校验**：`go test -race -count=1 ./...`、`go vet ./...`、前端类型检查与构建。
   - **全新安装与 `bootstrap` / Web UI 配置**：在 `lrk-router-2604` 验证 `0600` 凭据隔离（检查快照、`journal.json`、Web 响应、进程参数均无明文密码），成功拨号取得 `ppp-wan` 地址并使 `lrk-lan-client-2604` 正常上网与 DNS 解析。
   - **大包与 MSS 1452 钳制**：抓包/TCP 连接验证 `ppp-wan` MTU 1492 下 TCP SYN `mss` 被精确钳制至 `<= 1452`，大载荷 HTTP/TLS 传输正常无卡死。
   - **重拨换址一致性**：在 `lrk-wan-peer-2604` 主动踢断会话并切换分配新 IP 与新 DNS，验证 `pppd` 自动重拨、`ip-up` 刷新 DNS/触发 `lease-check`、NAT/端口映射/DAE `protect_output` 持续生效且 `A07`/`A13` 阻断不退化。
   - **失护隔离与冷启动**：模拟删除 `table inet lrk`、`journal.json` 缺失后执行 `guard` 与重启，验证 `failClosedLockdown` 立即停止 `pppoe.service`、拉下物理 WAN 口、拒绝 `pppoe preflight` 拨号并保持全阻断隔离。
   - **恢复与卸载**：执行 `uninstall --restore-original` 与 `confirm`，验证 `pppoe.service` 停止禁用、受管凭据行清理、原网络恢复且 `systemctl --failed = 0`。

## 7. 留给实施阶段决策的细节

- `pppd` 实际 `rp-pppoe.so` 插件路径与 Ubuntu 26.04 `ppp` 包版本行为验证（如 `ifname ppp-wan` 重命名在 `2.5.x` 下的 `ip-up` 参数 `$1` 表现）。
- `ip-up.d` / `ip-down.d` 脚本安装位置（由 DEB 直接安装到 `/etc/ppp/ip-up.d/` 与 `/etc/ppp/ip-down.d/`，按 `IPPARAM == "linux-router-kit"` 严格过滤，确保不影响非本套件的 PPP 会话）。
- `nft` MSS 钳制规则的精确表达式在目标内核版本下的 `--check` 实测微调。
