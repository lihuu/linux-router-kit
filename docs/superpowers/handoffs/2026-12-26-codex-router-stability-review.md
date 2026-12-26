# linux-router-kit 独立只读审计报告

**评审结论：基础路由已经具备实际使用价值，但当前版本还不宜认定为可无人值守、可放心升级的稳定主路由。**

目前最值得投入的工作集中在故障恢复、网络事务边界、代理失效保护和服务生命周期。继续增加管理功能的优先级可以降低。

尤其需要关注三个可能直接影响日用的问题：

- 首次接管网络时，管理入口尚未验证就自动确认事务，可能失去自动回滚保护。
- Tailscale 组件管理存在重复获取事务锁的路径，可能造成管理操作持续阻塞。
- Custom DAE 已有故障保护规则，但运行中退出、启动未就绪及事务待确认期间的出口保护仍缺少闭环。

不建议用完成百分比评价当前状态。基础功能覆盖程度和生产可靠性是两个不同的判断维度。

---

## 一、审计范围与证据可信度

| 项目 | 核实结果 |
|---|---|
| 仓库 | `/Users/lihu/git/linux-router-kit` |
| 当前分支 | `main`，与本地 `origin/main` 一致 |
| 当前提交 | `e6db6f241bee1efa56b6e4502ab82d82dcbf1009` |
| 工作区 | 审计开始、结束均干净 |
| 项目指令 | 当前 checkout 没有根目录 `AGENTS.md`，遵循本次提供的全局约定 |
| 审计方式 | 需求、设计、交接、源码、测试代码、打包脚本及 Git 历史静态交叉核对 |

本次采用 acceptance-review 的证据核对方法。由于项目仍在开发，且任务严格限定只读，本报告属于独立静态评审，未执行正式动态验收或修复流程。

**没有运行 Go、Rust、前端测试或 Hyper-V 脚本，没有访问任何路由器、网关或私人配置，没有修改仓库和其他 Agent 的工作区。**

下文使用三种证据标记：

- **已核实**：当前源码或仓库文档可以直接证明。
- **推断**：源码存在明确的触发路径，实际运行结果仍需复现。
- **未验证**：仓库现有证据不足以判定通过。

### 既有验收记录如何评价

`README.zh-CN.md:124–138` 记录了 Ubuntu 26.04 和 Hyper-V 下的基础路由、双栈、PPPoE、DAE 等验证，同时明确指出空白 VM 完整安装与冷启动仍待补齐。

`docs/superpowers/handoffs/2026-12-25-service-review-handoff.md:22–24` 记录了旧基线的 Go race、vet、前端类型检查和脚本语法检查通过，明确未执行当轮 Hyper-V、生产设备及浏览器验收。

交接后已经合入：

| 提交 | 实际改进 |
|---|---|
| `9ddbb3e` | 卸载保护、跨进程锁、旧需求状态处理 |
| `30f8592` | Custom DAE 限制规则、Home DNS 动态协调 |
| `585cd24` | systemd 依赖调整、就绪命令、健康样本过期 |
| `c1b5777` | Hyper-V 清理失败退出码及非 DNS 出口检查 |

这些改动有实际价值。**旧交接中的七项问题不能原样照搬，也不能因为修复提交已合入就全部判定通过。**

之后的三个功能提交又涉及 IPv6 管理监听、双栈统计、Tailscale 和 MITM。当前仓库没有找到与 `e6db6f2` 对应、可以逐项复核的完整实机验收报告。

---

## 二、需求覆盖判断

主要依据以下设计基线：

- [基础路由 MVP](docs/specs/2026-12-12-router-mvp.md)
- [PPPoE 公网 WAN 设计](docs/specs/2026-12-15-pppoe-public-wan-design.md)
- [IPv6 双栈设计](docs/specs/2026-12-21-ipv6-dual-stack-design.md)
- [核心与组件解耦设计](docs/specs/2026-12-25-core-components-design.md)
- [服务管理评审交接](docs/superpowers/handoffs/2026-12-25-service-review-handoff.md)

| 模块 | 覆盖判断 | 距离稳定日用的主要差距 |
|---|---|---|
| IPv4 路由、DHCP WAN、静态 WAN | 基本覆盖 | WAN 异常对 LAN 服务的影响 |
| LAN、多口桥接、DHCP、静态租约 | 基本覆盖 | 首次接管、离线保活、恢复验证 |
| nftables、防火墙、NAT | 主路径完整 | 实效规则核验、代理失效窗口 |
| PPPoE | 主要功能覆盖 | 凭据变更回滚、真实运营商重拨 |
| IPv6、PD、SLAAC、Pinhole | 实现较完整 | 前缀撤销、续租、真实双栈回归 |
| DNS、Home DNS | 有降级机制 | 协议级健康检查、上游异常隔离 |
| DAE、代理策略 | 正常路径及部分降级覆盖 | 持续出口约束、故障恢复时序 |
| 服务管理 | 部分达到新架构目标 | 重入锁、归属、启动就绪、停机传播 |
| 安装、升级、卸载 | 具备工程化基础 | 空白安装、跨版本迁移和完整恢复 |
| 可观测、管理 UI | 日常操作能力较强 | 状态可信度、事务副作用、浏览器验收 |
| 生产安全 | 有明确保护机制 | 失护降级、外部资源所有权与恢复边界 |

这里没有把可选 MITM 的后续增强、更多插件或 UI 扩展列为基础日用阻塞项。

---

# 三、按严重程度排序的关键发现

共 **13 项**。其中 P0 建议作为对应使用场景的上线阻塞项，P1 建议在稳定版本前解决。

## P0 — 可能导致失联、策略失效或数据损失

### 1. 首次 bootstrap 提前确认网络事务，失去后续回滚机会

**已核实，影响首次安装。**

[`internal/gateway/bootstrap.go:862–896`](internal/gateway/bootstrap.go#L862) 的实际执行顺序：

1. 建立 120 秒网络事务。
2. 立即调用 `store.Confirm`。
3. 初始化 Web 管理服务。
4. 重启 daemon。
5. 尝试连接管理端口。
6. 即使一直没有连通，也会输出 Bootstrap complete。

而 [`internal/nettxn/store.go:377–379`](internal/nettxn/store.go#L377) 在确认后清除 Pending。

这意味着 Web 初始化失败、daemon 启动失败或管理端口不可达时，原来的事务已经无法依靠超时自动恢复。

此外，`bootstrap.go:151–175、186–216、680–690` 支持根据默认路由自动选择 WAN，并将其余接口作为 LAN。该行为与早期 MVP 的显式角色选择要求存在差异，进一步提高了首次接管验证的重要性。

**需求冲突：** `docs/specs/2026-12-12-router-mvp.md:73–76`，`README.zh-CN.md:82`。

**最低修复要求：** 管理通道验证或独立控制台明确确认之前保留 Pending。管理端口探测失败必须返回失败，并保留可恢复状态。

### 2. Tailscale 组件命令存在事务锁重入死锁路径

**代码路径已核实，实际阻塞行为为高置信推断。**

调用链如下：

```text
components enable/disable/remove tailscale
  → withComponentGuard
    → store.Inspect                 获取排他锁
      → setTailscaleComponentState
        → store.Inspect             再次获取排他锁
```

证据：

- [`components_install.go:192–205、268–285、330–355`](internal/gateway/components_install.go#L192)
- [`components_demand.go:55–68`](internal/gateway/components_demand.go#L55)
- [`tailscale.go:266–279`](internal/gateway/tailscale.go#L266)
- [`store.go:137–150、399–417`](internal/nettxn/store.go#L399)

已接管网络的机器满足内层 `owned` 条件。两次调用分别打开状态目录并执行阻塞式 `LOCK_EX`。

这是近期跨进程锁改造后需要优先验证的回归风险。锁被持续占用还可能影响其他依赖事务检查的管理操作。

现有 `lifecycle_isolation_test.go:90–288` 主要覆盖 Xray 和 Pending 拒绝，无法证明上述路径安全。

**最低修复要求：** 统一锁所有权，消除嵌套 Inspect，增加独立进程、有超时断言的 Tailscale 启用、停用、卸载测试。

### 3. Custom DAE 运行中失效时，出口保护仍依赖事后协调

**规则与调用时序已核实，实际流量泄漏未验证。**

`30f8592` 已补上 DAE 不可用时的 LAN→WAN 丢弃规则：

- [`policy.go:220–234`](internal/gateway/policy.go#L220)
- [`system.go:1304–1318`](internal/gateway/system.go#L1304)

但仍存在以下边界：

- `system.go:625–633` 根据服务是否 active 决定是否安装限制规则。
- `lease.go:85–101` 根据 active 状态恢复普通转发。
- `lease.go:181–183、208–213` 在事务 Pending 时提前返回，跳过后续 DAE 状态协调。
- `daemon.go:105–106` 设置 60 秒兜底协调周期。
- `proxy.go:265–275` 将 active 的 Custom DAE 直接判为 healthy。

进程 active 无法证明透明接管和 DNS 功能已成功建立。运行中退出到限制规则实际加载之间也没有得到连续保护证明。

现有 `network_extensions_test.go:77–103、190–205` 验证的是渲染输出和模拟协调结果。

**最低修复要求：** 在独立 LAN/WAN 环境验证启动、崩溃、接管失效、自动重启、Pending 和回滚全过程。包含双栈、新连接、已有连接和缓存地址，受限流量不得意外直连。

### 4. 防火墙实效检查不足以证明关键保护规则仍然存在

**已核实，实际失护影响待验证。**

[`system.go:736–800`](internal/gateway/system.go#L736) 的 `checkGuardRules` 对部分关键规则使用全表字符串匹配。

例如 Custom DAE 的 DNS 防绕行检查只要求出现 `th dport 53`。而 [`policy.go:164–174`](internal/gateway/policy.go#L164) 的 LAN DNS 入站允许规则本身也包含这一文本。

因此，检查成功无法独立证明 forward 链中的 DNS 限制仍然有效。其他 NAT、代理保护检查也有类似的语义覆盖不足。

另一个边界是 [`lease.go:130–133`](internal/gateway/lease.go#L130)，LinkOnly 在运行时防火墙检查之前提前返回。

故障自愈依赖检查结果，这会降低保护机制的可信度。

**最低修复要求：** 按链、方向、地址族、接口、动作和关键顺序核对实效策略。通过受控故障测试证明关键策略缺失时会识别并恢复或锁定。

### 5. 卸载仍缺少可靠的资源归属证明

**已核实，涉及第三方文件和服务。**

旧交接提到的忽略停用失败、共享 Xray 被直接移除等问题已有修复，但归属问题仍在。

- [`components_install.go:340–380`](internal/gateway/components_install.go#L340) 直接处理 Tailscale 软件包、DAE 二进制和配置目录。
- [`components_install.go:382–419`](internal/gateway/components_install.go#L382) 处理 MITM、Xray 及其目录。
- [`components_install.go:165–186`](internal/gateway/components_install.go#L165) 最终调用文件删除与递归删除操作。
- `components_install.go:467–472` 对已有 DAE 二进制可以直接复用。
- [`components_demand.go:166–177、207–218`](internal/gateway/components_demand.go#L166) 展示层保留旧实例的 unknown 状态，但卸载检查没有相应的未知归属拒绝机制。

因此，已有第三方安装、历史手工安装和项目安装尚不能可靠区分。

这与 `docs/specs/2026-12-25-core-components-design.md:16–18` 明确要求的外部实例保护存在差距。

**最低修复要求：** 建立可验证的安装归属记录。未知归属默认保留，卸载和 purge 只操作明确拥有的资源。

---

## P1 — 稳定日用前建议解决

### 6. DHCP 或静态 WAN 故障仍可能连带停止 LAN DHCP/DNS

**已核实。**

[`system.go:1010–1023、1051–1059`](internal/gateway/system.go#L1051) 将默认路由异常、没有上游 DNS 等情况判定为链路检查失败。

[`lease.go:162–179`](internal/gateway/lease.go#L162) 只对 PPPoE 提供特定离线保活路径。其他 WAN 模式进入 `sysQuiet()`。

[`system.go:616–623`](internal/gateway/system.go#L616) 随后停止 dnsmasq。

这意味着上游暂时没有 DNS、DHCP WAN 续租异常或默认路由变化时，LAN 客户端获取新租约的能力也可能受到影响。

`lease_test.go:99–131` 已覆盖瞬时错误不会直接触发 lockdown，但这不能证明 LAN DHCP 持续可用。

**最低修复要求：** 区分 WAN 不可用、地址重叠、LAN 不安全和防火墙失护。普通上游故障期间保留安全的 LAN DHCP、本地解析及管理入口。

### 7. PPPoE Web 预览可能已经永久改变拨号密码

**已核实，实际回滚后的拨号结果待复现。**

[`web/src/pages/WanPage.tsx:129–134、224–233`](web/src/pages/WanPage.tsx#L129) 在构建预览配置时调用 `set_secret`。

后端 [`web.go:1048–1069`](internal/gateway/web.go#L1048) 直接保存密码。

而：

- `pppoe.go:77–91` 将密码写入独立凭据文件。
- `nettxn/store.go:64–80` 的事务快照只包含 Netplan YAML。
- `pppoe.go:264–290` 在生成拨号配置时读取当前密码。

因此，取消预览、后续校验失败或网络事务回滚，并不保证拨号凭据同步恢复。

**最低修复要求：** 预览无持久化副作用。通过独立受保护的凭据暂存和提交机制实现一致回滚，继续保持密码不进入普通网络事务日志。

### 8. daemon 重启和软件升级可能重复重启健康 DAE

**已核实。**

实际调用链：

- `packaging/postinst:31–41` 升级时重启 daemon。
- `daemon.go:133–138、495–509` 每次启动先执行 boot 协调。
- `command.go:236–254` 调用 `enable`。
- `system.go:1254–1256、1304–1308` 调用 DAE 配置。
- [`proxy.go:225–251`](internal/gateway/proxy.go#L225) 最终执行 `systemctl restart`。

即使 DAE 配置未改变、服务运行正常，这条路径也没有健康实例接管或配置一致性短路。

同时 `postinst` 对多个 enable、restart 失败使用 `|| true`，包管理命令成功不足以证明升级后的管理服务可用。

**最低修复要求：** 健康且配置一致时复用现有实例。升级验收记录 DAE PID、现有连接、DNS 和管理入口连续性。

### 9. systemd 依赖、运行就绪与组件启停意图尚未统一

**已核实。**

- [`packaging/linux-router-kit-core.target:3–4`](packaging/linux-router-kit-core.target#L3) 依赖 guard 和 daemon。
- `packaging/linux-router-kit.service:8–10` 使用 `Type=simple`。
- `packaging/linux-router-kit-components.target:1–3` 只有排序关系。
- `packaging/linux-router-kit-dae.service:3–15` 包含依赖及 PartOf，但没有实际网络就绪检查和安装段。
- `internal/gateway/components_install.go:22–37、233–239` 内嵌单元同样如此，组件命令仍执行 `enable --now`。
- [`ready.go:22–37`](internal/gateway/ready.go#L22) 的 `ready core` 允许未接管状态，且直接在实际规则核验之前返回。

另外，`components_install.go:289–296` 停用 DAE 不会修改网络计划中的代理意图，而 `service_inventory.go:191–199` 又以该计划判断期望状态。

结果是组件命令、开机行为、服务清单可能对同一个实例给出不同结论。

**最低修复要求：** 明确服务持久启用意图、网络计划约束及单次停机的区别，验证手动启动、冷启动、整个平台停机和 daemon 独立重启。

### 10. IPv6 续租缺少旧 PD 和 DNS 消失时的充分处理证明

**源码行为已核实，真实上游事件组合为推断。**

[`dhcp6c.go:699–724`](internal/gateway/dhcp6c.go#L699) 在 `RENEW6`、`REBIND6` 等事件中：

- 只有成功提取新 PD 才更新对应状态。
- 只有过滤后仍存在 DNS 地址才更新 DNS。

先前状态从 `dhcp6c.go:604–605` 加载。显式清理主要位于 `754–772` 的过期、释放或断链事件。

`dhcp6c.go:928–938` 又会根据已有 PD 状态取消无 PD 告警。

如果上游在续租中撤销 PD 或 DNS，却没有按预期提供独立清理事件，就可能出现旧状态残留、管理页面错误显示或解析继续使用旧上游。

`dhcp6c_test.go:488–561` 已验证初始 RA、正常 PD 获取及 DNS 过滤，但不足以证明上述切换场景。

**最低修复要求：** 覆盖有 PD→无 PD、前缀替换、DNS 撤销、仅 IA_PD、PPPoE 重拨，核对真实地址、RA 生命周期、解析和 Web 状态。

### 11. 健康检查可能把端口可连接显示为功能正常

**已核实。**

[`service_health.go:254–304`](internal/gateway/service_health.go#L254) 实际健康巡检使用 TCP 连接探测，并调用：

```go
classifyComponentHealth(procActive, endpoint != "", localOK, false, false, false)
```

上游检测参数始终关闭。

同时：

- 基础 dnsmasq 不在该轮功能探测列表中。
- `lease.go:49–54` 的 Home DNS 可用性只验证 TCP 端口。
- `service_inventory.go:195` 判断代理降级时直接传入节点可达。
- `service_health.go:301–304` 记录退避状态，但这里没有执行对应恢复动作。
- `web/src/pages/DiagPage.tsx:603–606` 优先显示所获得的健康状态。

现有 TTL 和跨进程状态共享已经解决部分过期问题，但尚不能证明 DNS 真的返回正确结果、代理真的有可用出口。

**最低修复要求：** 增加受控 DNS 实际查询和代理出口探测。无法获得有效证据时显示未知，区分本地故障与上游故障。

### 12. PPPoE 对宿主机共享配置的清理存在误改风险

**已核实，具体影响取决于宿主机原有文件。**

[`pppoe.go:212–234`](internal/gateway/pppoe.go#L212) 的受管块移除逻辑没有检查开始、结束标记是否完整配对，同时会规范化换行和尾部空行。

[`pppoe.go:335–355`](internal/gateway/pppoe.go#L335) 会把处理后的内容写回共享 PAP、CHAP 文件。

さらに，`pppoe.go:359–377` 停用 PPPoE 时调用该清理逻辑，`system.go:1272–1275` 在非 PPPoE 模式也会执行停用路径。

如果遇到残缺受管块或原有第三方内容，不能保证逐字节保留。

**最低修复要求：** 无受管块时不写文件，标记不完整时拒绝自动处理。增加第三方内容、异常标记以及重复清理的无损测试。

---

## P1 — 系统级验收缺口

### 13. 当前 Hyper-V 脚本仍无法证明产品真实网络路径通过验收

**已核实，这是当前最重要的验证缺口。**

[`packaging/verify-hyperv.sh:189–207`](packaging/verify-hyperv.sh#L189) 验证安装、核心单元状态和 daemon PID 变化。

但后续网络测试存在明显边界：

- `209–245` 使用手工编写的 dnsmasq 配置。
- `251–272` 创建独立 `inet lrk_verify` 表及测试 DNS 配置。
- `274–299` 读取测试表计数器，并将部分失败或空响应作为判断依据。
- `199–204` 重新安装同一版本的 DEB，无法覆盖真实跨版本迁移。
- `46–55、80–81` 的 `--no-restore` 还会影响初始快照恢复，测试起点未必相同。

`46–76` 的快照恢复错误处理已有改善，应保留。

因此，即使这套脚本完全通过，也主要证明底层环境、打包和独立测试规则可以工作，仍不足以证明 Router Kit 实际生成、加载和协调的规则在故障时正确。

另外，现有仓库未找到覆盖最新管理 UI 操作链的浏览器端完整验收记录。`web_ipv6_test.go:233` 的真实回环 TLS 测试有意义，但无法替代独立 LAN 客户端与 WAN 边界验证。

**最低修复要求：** 继续保留底层冒烟测试，新增真实产品配置驱动的三节点系统回归，并保存逐场景证据。

---

# 四、走到稳定日用的最少剩余任务

建议只安排以下五批，暂缓增加新功能。

| 顺序 | 工作包 | 必须交付的结果 |
|---|---|---|
| 1 | 网络事务与管理通道 | bootstrap 保留回滚窗口、消除 Tailscale 锁重入、PPPoE 预览无副作用 |
| 2 | 核心出口保护 | DAE 故障全过程保护、实效防火墙核验、普通 WAN 故障保留 LAN |
| 3 | 安装及生命周期 | 资源归属、无损卸载、健康实例接管、就绪与启停意图统一 |
| 4 | 双栈与故障诊断 | PD/DNS 撤销状态正确、功能级健康探测、CLI 与 UI 结论一致 |
| 5 | 真实系统验收 | 空白安装、跨版本升级、冷启动、回滚、真实生成规则和客户端出口验证 |

第五批的测试设施可以提前建设，与前四批并行推进。

## 建议的最低验收门槛

以下是建议采用的发布门槛，**本次均未实际执行**。

| 验收场景 | 通过条件 |
|---|---|
| 空白 Ubuntu 26.04 VM | 安装、init、bootstrap、冷启动完整通过，管理入口可重新建立连接 |
| 首次接管失败 | Web 不可达、初始化失败或未确认时，自动恢复原网络 |
| IPv4 基础路由 | DHCP WAN、静态 WAN、单 LAN、多 LAN、NAT 和静态租约均通过独立客户端验证 |
| WAN 中断 | LAN DHCP、管理入口保留，WAN 恢复后自动恢复转发 |
| PPPoE | 离线启动、重拨、换址、错误凭据恢复、MTU/MSS 均符合预期 |
| IPv6 | 完成设计文档 `docs/specs/2026-12-21-ipv6-dual-stack-design.md:448–457` 的 T1–T10 |
| 防火墙 | 实效保护缺失能识别并恢复，失败进入保护状态，WAN 管理入口保持关闭 |
| DAE | 故障、恢复及事务切换期间受限流量无意外直连，允许流量行为符合配置 |
| 服务管理 | 无操作死锁、无未知归属误删、共享实例不被误停 |
| 软件升级 | 从上一实际发布版本升级，验证配置、服务 PID、LAN 连续性及回退能力 |
| 管理 UI | 浏览器完成登录、强制改密、预览、取消、确认、超时恢复及双栈访问 |
| 持续运行 | 建议至少 72 小时隔离环境稳定运行，包含重复断网、续租和服务重启 |

自动化质量检查继续沿用仓库已有要求：

```bash
go test -race -count=1 ./...
go vet ./...
pnpm --dir web run typecheck
pnpm --dir web run build
cargo test --manifest-path tools/lrk-mitm/Cargo.toml
```

涉及网络、systemd、DEB 和故障恢复的项目，应在另行授权的隔离实验室进行，保存版本、测试结果、实际出口、管理可达性与恢复记录。

---

## 五、最终建议

如果当前已有其他 Agent 持续开发，我建议直接把下一阶段目标定为 **稳定性收尾与真实系统验收**。

优先处理第 **1、2、3、4、5** 项。其中第 2 项具有非常明确的源码调用链，适合立即写回归测试。第 3、4 项决定代理和公网边界保护能否真正受信任。第 1、5 项决定安装与恢复操作是否值得放心执行。

对于已经在使用的基础路由环境，本次审计没有证据表明它必然无法正常工作，也没有证据证明已经发生流量泄漏或设备失联。

**当前最缺的是一组能够证明系统在故障、升级、重启和回滚期间仍然保持正确行为的证据。** 这组证据补齐后，才适合将其认定为稳定日用版本。