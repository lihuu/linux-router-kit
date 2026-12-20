# Linux Router Kit 第一阶段设计 Spec

状态：2026-12-13 定稿，覆盖基础路由 MVP 实施步骤。首个目标为 Ubuntu Server 26.04 LTS x86-64，宿主机原生安装，IPv4。[Ubuntu 26.04 LTS 发布说明](https://documentation.ubuntu.com/release-notes/26.04/)

## 目标与边界

普通 Ubuntu Server VM 在保留通用 Linux 系统能力的前提下，提供家庭网络所需的基础软路由。内核负责转发和连接跟踪；本项目负责前置检查、生成受管理配置、部署、状态检查及恢复。基础转发在本项目命令退出后继续工作。

MVP 聚焦基础路由和内部 DEB。DAE 先做隔离兼容性实验，正式集成、管理网页和最终 DEB 验收在 MVP 后进行。物理单口场景可以通过**预先存在、彼此隔离**的 Linux 虚拟接口映射 WAN/LAN；本阶段不负责创建这种底层隔离。WAN 和 LAN 至少需要两个不同的 Linux 接口，且分别属于不同二层网络。

## 用户可见能力

| ID | 要求 |
| --- | --- |
| R1 | 列出可用 Linux 网络接口、名称、类型、MAC、链路和地址；接口发现不自动决定 WAN/LAN 角色。 |
| R2 | 显式指定一个 WAN 接口和一个或多个 LAN 接口；拒绝重复、缺失或无法安全交接的接口。已有配置按下文分类处理。 |
| R3 | WAN 支持 DHCPv4 或静态 IPv4 地址、网关和 DNS；静态模式必须检查地址与网关关系。 |
| R4 | LAN 配置静态 IPv4 网关。单 LAN 可直接使用该接口；多个 LAN 组成 `br-lan`，地址放在 bridge 上，成员口无地址。 |
| R5 | 每次启动先验证防火墙，再开启 IPv4 forwarding；以 nftables 实现 LAN→WAN 转发、状态跟踪、源地址伪装、WAN→LAN 默认拒绝。 |
| R6 | dnsmasq 仅在 LAN 角色接口提供 DHCPv4 和 DNS 缓存/转发；DHCP 范围与网关同网段且不包含网关。 |
| R7 | 提供 install、configure、status、uninstall；重复执行相同配置应无副作用，卸载仅删除本项目拥有的配置并恢复接管前状态。 |
| R8 | 配置与服务随重启恢复；失败时有明确报错、备份及恢复操作。 |

## 配置模型与约束

第一版使用一份本地声明式配置，字段至少包含 `wan.interface`、`wan.mode`、静态 WAN 参数、`lan.interfaces[]`、`lan.address_cidr`、`lan.dhcp_start`、`lan.dhcp_end`、可选 LAN 管理服务允许列表。步骤 1 交付配置格式和示例，CLI 和 Web API 共用 Go 核心。接口使用 Linux 接口名作为显式选择，部署前再次校验；不依据接口枚举顺序猜测角色。桥名固定为 `br-lan`，若已存在且非本项目所有则拒绝。

部署前须验证：WAN/LAN 接口不同，LAN 接口不在 WAN 所在二层网络，WAN 与 LAN 子网不重叠，DHCP 池在 LAN 子网内且不含网络/广播/网关地址，静态 WAN 网关可经 WAN 接口到达，无其他进程在预定 LAN 地址或 DHCP 端口上冲突。对无法静态证明的二层隔离，要求操作者在 VM 控制台确认虚拟交换机连线后才能启用 DHCP。不得在运行时自动选择网卡。

### 接口交接

先核对接口名、MAC、交换机角色、运行状态、Netplan 所有来源及合并结果，识别 cloud-init、networkd、NetworkManager 等写入者。Netplan 的后置文件可能追加列表，不能靠文件名前缀消除旧定义。[Netplan 合并规则](https://netplan.readthedocs.io/en/stable/netplan-generate/)

| 判定 | 处理 |
| --- | --- |
| 空闲接口 | 显式选定并通过检查后，在项目文件中生成配置。 |
| 可识别、可独立迁移的配置 | 展示原始来源、迁移差异、管理连接影响和还原路径。经本次明确确认后备份原件及权限，交接所选定义并消除重复写入。保留无关定义，复核合并结果及重启后所有权。 |
| 多个活跃管理器、来源不明、会被重写或无法无损拆分 | 拒绝变更，列出接口、冲突来源和需要解决的事项。不得静默覆盖或全局停用其他管理器。 |

已由本项目接管的接口按已提交状态核对，重复应用不再次迁移。预览后若接口身份、配置或管理器发生变化，停止写入并重新预览。DHCP WAN 在取得和更新租约后复查子网重叠，冲突时不得放行受影响的转发或发放冲突租约。

### IPv6 边界

只在受管 WAN、单 LAN、`br-lan` 及其成员口禁用 DHCPv6、RA 接收与发送、IPv6 link-local 和静态 IPv6 地址，不改无关接口。Netplan 明确设置 `dhcp6: false`、`accept-ra: false`、`link-local: []`，同时检查实际地址、路由和服务。无法安全迁移既有 IPv6 配置时拒绝接管。[Netplan link-local 默认行为](https://netplan.readthedocs.io/en/stable/netplan-yaml/)

使用 nftables `inet` 族过滤本机入站和转发。受管接口的 IPv6 入站及三层转发默认拒绝，IPv4 例外不得放行 IPv6。WAN 不得经 IPv6 访问管理服务。桥内客户端仍在同一个可信二层域，不承诺成员间 IPv6 隔离。[nftables 地址族](https://wiki.nftables.org/wiki-nftables/index.php/Nftables_families)

## 组件与配置所有权

| 组件 | 任务 | 本项目拥有的配置 | 冲突处理 |
| --- | --- | --- | --- |
| Netplan → systemd-networkd | 接口地址、默认路由、bridge | 单独的 `/etc/netplan/90-linux-router-kit.yaml` | 仅在用户确认的迁移中处理旧定义，完成后同一接口只有一个配置所有者。 |
| sysctl | IPv4 forwarding | 由项目启动单元在过滤生效后设置 | 记录相关全局和接口参数、持久配置及原值。拒绝无法安全协调的既有转发或启动写入者。 |
| nftables | IPv4 NAT、双栈 input/forward 过滤 | 本项目独立表及加载单元；具体表名和启动方式在实现时验证 | 检查 UFW、firewalld、其他 nftables base chain/iptables 规则；无法证明安全组合时拒绝，而非清空现有规则。 |
| dnsmasq | LAN DHCP/DNS | 本项目专用配置及服务实例 | 优先验证 `dnsmasq-base` 与项目独立单元。不修改 `/etc/resolv.conf` 或关闭 systemd-resolved；检查 53/67 端口冲突。 |
| systemd-resolved | 主机上游 DNS | 保持 Ubuntu 默认所有权 | dnsmasq 上游不得指向自己的 LAN 监听地址；WAN DHCP DNS 变化后仍需验证解析。 |

dnsmasq 使用接口约束与动态绑定，只对 LAN 开放 DHCP/DNS；Ubuntu 的 systemd-resolved 继续为主机提供解析。具体 DNS 上游来源在目标 Ubuntu VM 上验证，避免读取 stub resolver 后形成循环。[dnsmasq 手册](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) · [systemd-resolved 手册](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html)

nftables 使用连接跟踪接受已建立/相关流量，`forward` 默认丢弃，只允许 LAN 发起到 WAN 的 IPv4 流量；NAT 仅在 WAN 出口和 LAN 源网段执行 masquerade。`input` 默认丢弃，允许 loopback，其余放行仅限受管接口上的 IPv4 已建立/相关连接、WAN DHCP 客户端所需流量、LAN DHCP/DNS、必要的 ICMP 和显式允许的 LAN 管理服务。默认无 WAN 管理入口，首次部署要求 VM 控制台可用。nftables 的 NAT 绑定依赖连接跟踪。[nftables NAT](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_%28NAT%29) · [nftables 状态规则](https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation)

## 防火墙与转发的生命周期

安全条件贯穿首次应用、开机、重载、升级、恢复和卸载。项目开启的转发必须始终有有效过滤。检查现有防火墙时分别记录开机启用状态、运行状态和实际规则。独立表仍可能影响整机流量，须检查其他接口和服务，无法保持其既有行为时拒绝接管。

1. 初次接管先确保转发关闭，在接口切换前保护 WAN 管理入口。验证项目规则语法，原子加载并核对实际挂接、默认策略与受管接口，再启用 IPv4 转发。禁止无条件通过早期 sysctl 配置开启转发。
2. 每次开机按相同依赖执行。过滤加载失败时禁止打开转发并报告错误。重载或升级失败时保留有效旧策略，无法保留时先关闭转发。禁止先清空再重建或执行全局 `flush ruleset`。[Ubuntu nftables 说明](https://documentation.ubuntu.com/security/security-features/network/firewall/nftables/)
3. 恢复和卸载时先停止项目发放租约，关停项目转发或确认原有保护已生效，才可撤回项目过滤。切换 `ip_forward` 可能重置相关网络参数，按依赖顺序恢复并比较受影响的内核参数、接口配置及规则。[Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html)

## 事务与恢复

- **安装**只准备程序、依赖和服务定义。包括依赖安装在内，不自动接管接口、开放管理服务或启用 LAN DHCP。
- **预览**执行只读发现和纯校验，展示变更、冲突、管理路径及迁移范围。首次切换前完成独立控制台登录和恢复演练，不能依赖现有 WAN SSH 会话。
- **应用**由 CLI 和 Web API 共用写入锁。确认后复核预览基线，分别保存首次接管前原件和本次变更前状态，记录权限、服务启用与运行状态、规则、地址、路由及相关内核参数。先检查候选 Netplan、nftables、dnsmasq 配置语法，再启动独立于调用进程的超时恢复机制，原子写入受管文件。
- **确认**按上述安全顺序应用，检查 WAN、LAN、DNS、DHCP、转发及管理路径。须能新建预期的管理连接或通过独立控制台确认。验证完成再提交状态并解除超时保护。重复应用相同配置不得中断连接。
- **失败与中断**回到本次变更前的可用状态。超时、进程退出或重启后遇到未提交事务须保持安全并恢复，不能将半成品作为成功配置启动。独立核验恢复结果。若恢复失败，停止自动写入，保留保护、备份和控制台手动恢复说明。[Netplan try 的已知限制](https://netplan.readthedocs.io/en/stable/netplan-try/)
- **状态与卸载**区分期望配置、实效配置、服务状态和实测连通性。卸载恢复首次接管前的配置与管理权，仅移除项目拥有的内容。发现第三方后续修改时停止冲突写入，列出差异和恢复路径，禁止按旧快照覆盖用户改动。

**首次验收限定在隔离 VM。**

## 约束与待实测判断

- 首轮只验证 26.04 LTS；其他 Ubuntu LTS 版本后续加入兼容矩阵，不能从文档推断已兼容。
- Ubuntu 文档推荐 Kea 用于专用 DHCP 服务，同时列出 dnsmasq 的 DHCP/DNS 合并能力。家庭 MVP 选 dnsmasq 减少组件数量；若目标 VM 出现版本或绑定问题，再记录证据重评。[Ubuntu 网络概览](https://ubuntu.com/server/docs/introduction-to-networking)
- 多个 LAN bridge 成员之间的二层通信由 Linux bridge 处理；nftables 的 IPv4 `forward` 链不能替代 bridge 内二层隔离策略。MVP 将这些端口视为同一可信 LAN。
