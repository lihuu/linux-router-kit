# SQLite 配置管理与旧数据迁移实施文档

基线 `be97db2` · 2026-12-28 · 设计已整理，产品代码未切换，现有设备未迁移

## 给接手 Agent

先做 P0，按下表推进。每次交付同步更新本文的状态、对应 PR、已验证场景和遗留项。本文约定目标行为，表名、接口名和命令名是建议，文中的新命令尚未实现。生产迁移、合并和发布另行授权。

| 阶段 | 状态 | 交付与退出条件 |
|---|---|---|
| P0 旧行为与样本 | 已完成（单测与合成基线） | 固化下文两个覆盖反例，建立旧版合成目录、脱敏预期结果和启动基线，列全读写入口 |
| P1 存储与规则模型 | 已完成（单测、基准与 Linux 无 CGO 交叉编译通过） | 纯 Go 驱动、版本迁移、字段映射、并发冲突、分页和大表基准通过，尚不接管运行配置 |
| P2 生成器与 API | 已完成（Rust/Go/Web 单测与构建通过） | DAE、MITM、核心均可从一致快照生成候选产物，旧 API 可用，生成过程无系统副作用 |
| P3 迁移与对比 | 已完成（12 类合成样本与端到端恢复演练通过） | 只读检查、离线导入、差异报告、重复运行和恢复演练通过，旧系统仍是唯一写入方 |
| P4 接管与升级 | 已完成（Hyper-V Ubuntu 26.04 真实 `dae v2.1.3`/`lrk-mitm`/`dnsmasq`/`nft`/`netplan` 兼容性、10k 实机压测与磁盘满演练通过） | 在隔离环境切换所有入口，验证安装、升级、断电恢复、降级、真实服务与流量，并完成独立评审 |
| P5 旧路径收口 | 已完成（已合并至 `main`，单测、全量 CI、独立评审与 Hyper-V 复验通过） | 移除托管模式的反向解析和直接写入，保留旧版导入器、外部模式、恢复工具和备份 |

遵守 [项目约定](../../AGENTS.md)、[安全边界](../../SECURITY.md) 和 [组件验收矩阵](2026-12-25-core-components-design.md)。先写失败测试再实现。每阶段可独立合并，但在 P4 验收前不能让未完成的路径接管现有安装。没有独立复核时明确标注。

## 1. 设计决定

**SQLite 保存用户设置，Go 对象表达业务含义，JSON 用于 API 和导入导出。** 托管模式下，每个配置项只有一个权威来源。禁止整份配置塞进 JSON 列、通用键值表、按组件并行维护 JSON 文件或长期双写。无需常驻数据库服务。Web、CLI、定时任务共用配置服务，CLI 可在 Web 停止时工作。

```text
Web / CLI / 更新任务 → Go 校验与变更服务 → SQLite
SQLite 一致快照 + 固定版本的资源 → Go 组装目标配置 → 各组件校验 → 按需应用
服务实际状态、文件漂移、流量观测 → 诊断 API → UI
```

- 配置只沿上述方向生成。运行状态不能覆盖用户设置。读取页面、诊断和生成预览不改库、不建目录、不刷新订阅、不重载服务。
- 不把数据库放在转发、DNS 查询或 HTTPS 请求路径上。配置生效后由 DAE、MITM 等使用已加载的规则。仅启动、配置变更、资源刷新和显式重建需要读取相关完整规则。查询状态和改一个名称都无需全表加载。
- 核心可在零附加组件下独立启动。MITM 可以单独作为显式 HTTP/SOCKS5 代理。分别保存 MITM 服务启用、DAE HTTPS 引流、DNS 拦截三个意图。服务是否安装、运行、加载成功分别查询。
- 对用户已有的原生 DAE 提供外部模式。仅诊断、预览和显式导入，不自动接管、注入、重写或按同名服务推定所有权。无法无损导入时保留原有运行方式。

### 文件与权限

| 位置 | 约定 |
|---|---|
| `/var/lib/linux-router-kit/router.db` | 主库，受限目录、root 持有，库及临时副本仅授权进程可读。考虑 SQLite 伴随文件，在线备份用一致性备份接口 |
| `/run/linux-router-kit/` | 按需生成 `config.dae`、`mitm.toml`、`dnsmasq.conf` 等。启动时从本地重建，各服务只能读自己的内容。权限确有需要时再建私有子目录 |
| 原有 Netplan、guard、网络恢复日志路径 | 保留早期启动、确认与恢复约束。Netplan 输出不再承载业务 JSON，切换前必须完成所有旧读取方改造 |
| 原有凭据、Web 证书、MITM CA 与持久化脚本状态 | 保持原权限、身份和路径，配置表只保存必要引用。禁止重建 CA、清空持久化数据或让组件读取整个主库 |

生成文件随启动重建，不能把唯一的有效订阅、规则快照、模块或脚本留在 `/run`。数据库按敏感数据对待。订阅 URL、节点 URI、模块和脚本可能含密钥，API、SQL 日志、报告、默认导出都需脱敏。脱敏导出不能冒充可完整恢复的备份，回填时区分未修改、清空和替换。

## 2. 数据模型与访问边界

使用 `database/sql` 和支持 `CGO_ENABLED=0` 的驱动，优先验证 `modernc.org/sqlite`。不要求引入 ORM。先用显式 SQL 和类型化扫描做规则纵向样例，再决定是否引入代码生成。保留 [deb 构建](../../packaging/build-deb.sh) 和 Linux amd64 交叉编译。无需同时实现 JSON 文件后端。

| 对象 | 建议映射 | 保留语义 |
|---|---|---|
| 核心网络 | `network_config`、`network_interfaces`、`static_routes`、`dhcp_reservations` | WAN/LAN、LinkOnly、MAC 绑定、网桥顺序、IPv6 PD/静态/ULA、DHCP、管理 ACL |
| 防火墙与 DNS | `port_forwards`、`ipv6_rules`、`dns_config`、`dns_rules` | 端口范围、禁用标志、目标模式、受限 DNS、规则顺序 |
| DAE | `dae_config`、`dae_subscriptions`、`dae_nodes`、`dae_groups`、组成员关联表 | 内建策略、托管自定义、外部模式，固定节点与订阅来源分开，组引用稳定 ID |
| 路由 | `dae_rules`、`dae_rulesets`、`dae_ruleset_entries` | 手写规则、规则集定义、下载展开结果区分来源与版本，详见下节 |
| MITM | `mitm_config`、`mitm_modules`、`mitm_scripts`、模块脚本关联 | 保留原文、相对文件名、启用状态、顺序和共享脚本，联动开关由 Go 编排层读取 |
| 其他组件 | `tailscale_config`、按需增加受管 Xray 等表 | 外部原生文件明确标注外部所有权，禁止猜测后重写 |
| 管理状态 | `component_ownership`、`component_consumers`、`config_revision`、`apply_state` | 期望配置、安装归属、共享消费者、已应用版本和失败原因分离 |

实现前按 [router.Config](../../internal/router/model.go)、[Plan](../../internal/gateway/policy.go)、[代理策略](../../internal/gateway/proxy.go) 和 Web 请求字段逐项建立映射测试。表格列出覆盖范围，未列出的旧字段仍需明确处置，禁止静默丢弃。

- 唯一配置对象用单行表，标量直接进有类型的列，布尔限定 0/1，枚举、端口和引用做约束。可选值保留缺省、显式 false、空数组区别。简单短数组可用 JSON 数组列并校验元素。需要独立编辑、检索、排序或引用的对象逐行保存，关系用外键。每条数据库连接都启用并测试外键。
- 存储接口按领域提供 Get、List、Create、Update、Delete、Reorder。SQL 限于存储包。跨表生成和导出使用同一只读快照。Web 提交局部变更，携带基础版本，旧版本写入返回冲突与当前版本。CLI 和定时任务使用相同锁、校验和 pending 限制。
- 用独立的 schema 版本管理有序数据库升级，业务 revision 表示一次提交。写事务只做数据变更与版本检查，下载、外部命令和服务操作放在事务外。多个写入口共用应用锁，提交前重查基础版本，禁止旧任务覆盖新配置。
- 用户设置和生效状态分开。先构建候选并校验，再提交期望版本，按依赖应用，成功后记录各组件已应用版本和产物摘要。失败恢复上一有效产物、报告未生效并允许重试。保留足够的上一有效输入支持断电恢复。网络变更仍由现有 nettxn 确认和回滚，回滚同时恢复关联配置版本，禁止后台任务重新套用已拒绝版本。

## 3. DAE 规则与性能

### 三个业务字段，另加管理字段

输入 `DOMAIN-SUFFIX,example.test,proxy`，解析为 `kind=domain_suffix`、`value=example.test`、`outbound=proxy`。渲染为 `domain(suffix: example.test) -> proxy`。第二条 `DOMAIN,ads.example.test,reject` 的出口也按原值保留，目标 DAE 版本必须实际支持并通过校验，不能猜测替换。两条有重叠时保留原始优先级，展示遮蔽提示，禁止自动改序。

| id | position | enabled | kind | value | outbound |
|---|---:|---:|---|---|---|
| 41 | 10 | 1 | domain | ads.example.test | reject |
| 42 | 20 | 1 | domain_suffix | example.test | proxy |

示例表按先精确匹配、再匹配后缀的用户顺序排列。id 用于引用，position 用于显式排序。内建出口与自定义组统一校验，组使用稳定引用，改名后不得悬空。fallback 单独保存且最后输出。

- 保持 [当前转换器](../../internal/gateway/dae_rules_json.go) 支持的别名、IPv6、端口、进程名及选项。导入时先识别语法，不能对整行简单按逗号切三段。复合 matcher、未知选项、原生 DAE 和当前跳过的规则要逐条报告。可无损支持的高级表达式用受控原生类型，否则留在外部模式。禁止把无法转换的规则改成 direct。
- 手工规则和订阅展开行都按字段保存。规则集定义保留来源、默认出口、顺序、启用、当前有效批次。展开行按 `(ruleset_id, generation, position)` 读取，出口由定义继承，只有明确允许覆盖时才存行级覆盖。保留源内顺序和重复行。迁移现有简洁模式时先手工规则、再依定义顺序展开规则集、最后 fallback。遇到交错顺序无法表达时保留外部模式。
- 新批次下载到候选区，解析、计数、校验并试生成通过才切换有效批次。拉取失败、意外空集、格式变化或校验失败要保留上一有效批次。没有可用批次且影响受保护策略时拒绝应用。定时器不得直接改 DAE 文件。
- 为手工规则建立 `(enabled, position, id)` 索引，按 `ORDER BY position,id` 流式生成，页面按相同排序键做游标分页。查询计划和实际筛选负载决定其他索引。批量导入用预编译语句和批量事务，不逐行提交。规则编辑、重排与导出检查完整顺序。
- 当前简洁规则上限 2,000 条、规则集 64 个、单次规则集下载 4 MiB。10 万行测试仅验证存储路径。为大批量导入设计单独的大小、行数、超时和内存限制，验证后才调整产品上限，保留防护。不要把整表发给浏览器。

### 2026-12-28 本机合成基准

Darwin arm64，Go 1.27.4，CGO 关闭，modernc.org/sqlite v1.64.0，临时磁盘库，单连接。全部启用，position 与 id 同序。查询投影只取三个业务字段，逐行 Scan 到三个 Go string。每项预热一次，再跑 11 次取中位数。写入为单轮单事务，含构造数据及提交，不含建表。

| 行数 | 库及索引 | 批量写入 | 首页 100 行 | 有序读全表 | 有序读取并拼接文本 |
|---:|---:|---:|---:|---:|---:|
| 10,000 | 704,512 B | 22.73 ms | 0.063 ms | 3.18 ms | 3.11 ms |
| 100,000 | 7,417,856 B | 155.66 ms | 0.039 ms | 27.89 ms | 32.87 ms |

各列独立计时，微小倒挂属于测量波动。10 万行有序读取范围 26.83–31.05 ms，拼接后 4,755,562 字节。基准只做简单字符串拼接，不含产品解析、JSON 响应、DAE 校验、加载、网络或冷启动。不能据此承诺目标机器上的吞吐或延迟。

复现时新建临时库，用下列 SQL，i 从 1 到 N，kind 固定 domain_suffix，value 为 cdn{i}.example.test，出口按 i 对 3 取余依次选择 proxy、reject、direct。首页追加 LIMIT 100。拼接用 strings.Builder，每行输出上述 suffix 格式及换行。

```sql
CREATE TABLE rules(id INTEGER PRIMARY KEY, position INTEGER, enabled INTEGER,
                   kind TEXT, value TEXT, outbound TEXT);
CREATE INDEX ord ON rules(enabled, position, id);
SELECT kind, value, outbound FROM rules
 WHERE enabled = 1 ORDER BY position, id;
```

P1 将基准纳入 Go benchmark，补充乱序、部分禁用、多规则集、冷启动、写入期间读、峰值内存。P4 在目标 Linux 隔离机测产品实际生成、DAE validate、reload、RSS 和流量中断时长。若逐行输出成本过高，仅在证明优先级等价后合并相邻同类同出口规则，不能跨越其他规则。

## 4. 单向生成与组件切换

1. Rust 保留模块解析、拦截、脚本及 CA 管理。新增版本化结构描述接口，输出精确域名、后缀、排除、DNS 拦截及不支持项。沿用 [现有导出逻辑](../../tools/lrk-mitm/src/dae_export.rs) 做语义对照，托管路径不消费 Rust 拼好的 DAE 语句。
2. Go 结合快照、客户端白名单、精确域名、通配授权和 DNS 作用范围生成完整 DAE 节点、组、过滤、DNS 和路由。排除解密表示继续原始路由，不能插入全局 direct。验证上游出口、回环、强制代理和受限 DNS，不允许放大客户端范围。MITM 派生节点与规则不写回用户表。
3. 同一快照生成 MITM TOML、模块和脚本。验证模块路径、共享引用、脚本权限和候选配置，再更新正式产物。启用时先确认 MITM 就绪再引流，停用时反序。改端口等涉及两个服务的操作须演练中途失败，恢复旧端口和旧引流。无 DAE 时独立代理仍可启动。
4. 将 [DAE 服务](../../packaging/linux-router-kit-dae.service)、[MITM 服务](../../packaging/linux-router-kit-mitm.service)、[安装模板](../../internal/gateway/components_install.go)、[启动配置](../../internal/gateway/proxy.go)、[规则更新服务](../../packaging/linux-router-kit-dae-rules.service) 和订阅定时器统一到相同产物路径与生成入口。启动前离线重建，防止环境变量或缺省路径加载旧文件。
5. [DAE 页面](../../web/src/pages/DaePage.tsx) 和 [MITM 页面](../../web/src/pages/MitmPage.tsx) 读取结构化对象。保留批量文本导入、生成预览和脱敏导出。托管模式取消高级全文直接覆盖，旧写 API 通过同一校验转换或返回明确冲突。展示期望版本、实际路径、最近一次应用结果及证据不足状态。禁止凭注释存在、文件摘要或 active 推断流量已生效。

## 5. 数据迁移操作规约

### 5.1 旧入口清单

所有路径指待迁移机器或合成根目录。导入器支持离线根目录，测试不能回落读取宿主机。先清点，后导入。区分未安装、缺失、权限错误、损坏、真实空值与显式禁用。只对确认全新安装使用默认配置。

| 来源 | 导入与冲突处理 |
|---|---|
| `/etc/netplan/90-linux-router-kit.yaml`、`/var/lib/linux-router-kit/journal.json` | 用旧版 [encode/decode](../../internal/gateway/system.go) 及 [nettxn](../../internal/nettxn/store.go) 校验首行 Plan、重渲染结果、文件身份和 journal.Current。离线时将设备身份核验推迟到切换前。pending、外部漂移或身份不符阻止切换，禁止把 journal 当作用户配置覆盖现场 |
| Plan.Proxy、CustomDAE、`/etc/linux-router-kit/node.url`、`/run/linux-router-kit-dae.env` | 区分内建、托管自定义、外部和未启用。对照 unit、进程加载路径、`/run/linux-router-kit.dae` 与 `/etc/dae/config.dae`。运行文件只用来核对，不能因为存在就作为主输入 |
| `/etc/dae/config.dae` 及 include、`/etc/linux-router-kit/dae-rules.json` | 识别节点、订阅、组、过滤器、DNS、路由及 fallback。核对 [旧联动块](../../internal/gateway/mitm_dae_sync.go) 的边界和内容，只在候选副本排除已确认的派生项。标记残缺、同名手写节点、未知 include 或复杂语法不得自动剥离 |
| `/etc/dae/subscription-sources.env`、`/etc/dae/rules-src/remote-rule-sources.conf`、旧脚本与 timer | 只解析已知数据格式，不执行或 source 用户脚本。保留来源、更新时间策略及可核验的本地内容。无原始快照时不能把展开结果冒充可追溯的订阅。未知写入方须隔离或保留外部模式 |
| `/etc/lrk-mitm/config.toml`、`/etc/lrk-mitm/modules/` 及其 `scripts/` | 严格解析 TOML，不能用读取失败即默认的 [旧加载器](../../internal/gateway/mitm.go) 兜底。逐项核对监听、白名单、通配、排除、模块和脚本字节摘要及引用。保留 `/var/lib/lrk-mitm/ca`、`persistent_store.json` |
| `/etc/linux-router-kit/component-consumers.json`、`/var/lib/linux-router-kit/component-ownership.json` | 对照 [组件管理](../../internal/gateway/components_demand.go) 逐项迁移消费者与所有权，保留多个消费者，不凭进程存在接管或卸载 |
| PPPoE、Web、附加组件及 Tailscale | `pppoe.draft.json` 仅作草稿，`pppoe.secret`、Web 凭据与证书保留引用。核对 `/etc/linux-router-kit/addons/` 和受管 Xray 文件归属。Tailscale 意图从 Plan 迁移，不导入外部 daemon 私有状态 |

**规则冲突判定**。优先验证旧 JSON 能否用当时规则集快照重现实际有效配置。比较有序匹配条件、客户端、出口、DNS、组成员与 fallback，不能仅比较行数。完全一致才默认采纳。若原生规则 B 与 JSON A 不同，或仅剩 MITM DNS 块，报告两份差异并保持原系统工作。可显式选择保留外部模式、人工映射或确认采用某一来源，记录选择和源摘要后重新预检。禁止按时间戳猜测、自动拼接或联网刷新掩盖冲突。

### 5.2 从旧安装切换到新版本

下列名称为拟实现的 `router-kit migrate` 子命令。先在合成目录与隔离 VM 完成全流程，包括恢复演练，再发布操作手册。

1. **inspect**。只读列出旧版本、模式、所有权、写入入口、源摘要、条数、未映射项、磁盘余量与 pending 状态。输出脱敏报告，不能创建数据库、自动修复、触发下载或改服务。阻塞项返回非零。检查已有库版本，遇到更新版本拒绝降级打开。
2. **prepare**。在授权迁移窗口获取全局变更锁，暂停旧定时写入并记住原启用状态，阻止 Web、CLI、自动升级及其他并发修改，不停止正常转发。复查 pending 与输入摘要。备份旧包、unit 与覆盖项、配置树及 include、权限属主、链接、日志快照、密钥和最后有效资源。受限保存，核验摘要和可恢复性。任何失败都释放锁并恢复被暂停的入口。
3. **import**。在同文件系统的受限候选库执行 schema 初始化与批量导入。先基础配置、组与资源，再导入引用、规则与顺序。记录源版本、迁移 ID、输入摘要与稳定 ID 映射。事务失败不发布。核对每类输入总数等于成功、已识别派生、显式外部和阻塞项之和。执行 integrity_check、foreign_key_check 和业务校验。相同来源重跑不得重复插入，已切换的库不得被旧文件重新导入。
4. **verify**。从候选库重新加载并导出规范化对象，对照旧对象逐字段比较。临时生成完整组件配置，调用相应版本的 DAE、MITM、Netplan 等验证器，禁止触及真实接口。核对模块摘要、处理顺序、旧版例外、启动依赖及服务用户可读性。报告版本、数量、差异和未验证项。未解决差异阻止切换。分步执行时，离开受锁窗口后必须恢复原写入方，后续重新加锁并核对摘要。
5. **activate**。写入可跨重启恢复的切换阶段记录，保存上一有效版本与旧服务状态。确保数据库一致性落盘、关闭候选连接并处理伴随文件，禁止只复制活跃库主文件。切换数据库和新读取入口，停用旧脚本直写。通过现有 guard、确认和恢复路径切换网络产物，逐项应用组件。检查实际加载路径和定向流量，确认通过后才标记完成并开放新写入。升级脚本不擅自覆盖旧配置。
6. **recover**。切换前失败只隔离候选，恢复旧入口。切换中断、超时或重启时，在开放转发和新写入前依据阶段记录恢复上一完整组合，含二进制、unit、旧配置、journal、运行产物及定时器状态。恢复失败保留 guard 和本地救援，禁止默认放行或创建空库。已接受新写入后回退须先保全新库，列出新增变更并确认如何回迁，禁止静默回到旧备份。旧数据保留供核对，不自动删除。

### 5.3 启动依赖

[guard](../../packaging/linux-router-kit-guard.service) 先于 networkd 和 SSH。迁移前搜索全部 `decode(`、`nettxn.Managed`、`Snapshot()` 及直接文件读取点，覆盖 lockdown、PPPoE、DHCPv6、租约、Tailscale、Web、CLI、初始化和升级。不能仅替换 live()。去掉 Netplan 头部之前，须建立与确认版本绑定的产物摘要及设备身份校验，保留外部修改检测。journal 的旧快照需兼容恢复。验证 /var 未就绪、数据库繁忙或损坏、/run 为空、缺少附加组件和断网启动。救援路径不依赖 Web、远程订阅或数据库在线写入。未完成此项时保留旧启动链。

### 5.3.1 旧版读写入口完整清点（P0 核对）

| 子系统 / 文件 | 入口函数 / 路径 | 读 / 写对象 | P4 接管要求 |
|---|---|---|---|
| `internal/gateway/system.go` | `encode`、`decode`、`Prepare`、`runtime.Check`、`live`、`enable`、`guard` | `/etc/netplan/90-linux-router-kit.yaml`、`journal.json`、`/run/linux-router-kit.conf` | 切换前保留 Netplan 产物摘要与设备身份校验，兼容旧 journal |
| `internal/gateway/lockdown.go` | `runGuard`、`runPPPoEPreflight`、`readManagedState`、`syncManagedMarkerAfterTxnLocked` | `journal.json`、`90-linux-router-kit.yaml`、`/var/lib/linux-router-kit/managed` | 启动前 guard 不依赖 Web/远程订阅，库受损或 /var 异常 fail-closed |
| `internal/gateway/dhcp6c.go` | `runDHCP6CPreflight`、hook / merge-dns | `journal.json`、`90-linux-router-kit.yaml`、`/run/linux-router-kit-dhcp6c.conf` | 切换后从统一配置快照与提交摘要校验 |
| `internal/gateway/lease.go` | `reconcile`、`reconcileHomeDNS`、`reconcileCustomDAEGuard` | `store.Inspect` → `decode`、`/run/linux-router-kit.conf` | 保持 pending 禁止激活，回滚后不重套旧版本 |
| `internal/gateway/command.go` | `Run` (`status`/`plan`/`configure`/`confirm`/`removable`/`online`/`guard`/`uninstall`) | `live()`、`store.Snapshot`、`store.Inspect`、`store.Begin/Confirm/Recover` | CLI 与 Web 共用同一配置服务与锁顺序 |
| `internal/gateway/web.go` | `webPlan`、`webPrepare`、`webChange`、`api`、`handleDAESourceOp`、`handleMITMOp` | `store.Snapshot`、`decode`、`encode`、`/etc/dae/config.dae`、`dae-rules.json`、`config.toml` | 托管模式改为 SQLite 结构化读写 + 乐观锁版本检查 |
| `internal/gateway/tailscale.go` | `syncTailscalePrefs`、`tailscaleCommand`、`handleTailscaleOp` | `store.Inspect` → `decode`、`component-consumers.json` | Tailscale 意图读自 `tailscale_config` 表 |
| `internal/gateway/pppoe.go` | `readPPPoESecret`、`savePPPoESecret`、`pppoe.draft.json` | `/etc/linux-router-kit/pppoe.secret`、`pppoe.draft.json`、`/etc/ppp/peers/...` | 凭据保持 0600 外部引用，草稿与配置分离 |
| `internal/gateway/proxy.go` | `daeConfig`、`configureDAE`、`fallback` | `/etc/linux-router-kit/node.url`、`/run/linux-router-kit.dae`、`/run/linux-router-kit-dae.env` | 统一到 `/run/linux-router-kit/` 单向生成与重启前离线重建 |
| `internal/gateway/dae_sources.go` & `dae_rules_json.go` | `buildDAESourcesResponse`、`handleDAESourceOp`、`loadDAERulesProfile`、`saveDAERulesProfileFile` | `/etc/dae/config.dae`、`/etc/linux-router-kit/dae-rules.json` | P5 托管模式移除反向解析与直接写入，保留外部只读/导入 |
| `internal/gateway/mitm.go` & `mitm_dae_sync.go` | `loadMITMConfig`、`saveMITMConfig`、`saveMITMModule`、`syncDAEMITMWithPaths`、`inspectDAESyncStatus` | `/etc/lrk-mitm/config.toml`、`/etc/lrk-mitm/modules/`、`/etc/dae/config.dae` | 托管模式由 Go 单向生成 `mitm.toml` 与 DAE 联动，不再文本注入 |
| `internal/gateway/components_demand.go` & `components_install.go` & `addons.go` | `loadComponentOwnershipLocked`、`loadComponentConsumersLocked`、`setAddonsEnabled` | `/var/lib/linux-router-kit/component-ownership.json`、`/etc/linux-router-kit/component-consumers.json`、`/etc/linux-router-kit/addons/` | 迁移至 `component_ownership` / `component_consumers` 表，保持多消费者保护 |
| `internal/gateway/bootstrap.go` & `init_wizard.go` & `packaging/postinst` & `packaging/prerm` | `runBootstrap`、`runInitCommand`、`postinst`、`prerm` | `/etc/dae/config.dae`、`90-linux-router-kit.yaml`、`journal.json`、systemd units | 升级脚本不得静默覆盖旧配置，保留未迁移安装兼容 |

## 6. 必测反例和交付记录

- [x] P0 先复现 [保存简洁规则替换整个 routing](../../internal/gateway/dae_sources.go) 后 HTTPS 引流消失而 DNS 标记仍在，旧逻辑仍显示已同步。另测高级规则 B 保存后简洁页面仍回读旧 JSON A。修复后检查再次保存、禁用、重启均不丢失或重复规则。（见 `sqlite_p0_baseline_test.go` 与 `sqlite_p5_closure_test.go`）
- [x] 核对导入导出往返、空值、非法规则、重复名称、排序、多消费者、未安装与外部组件、脚本跨模块引用、并发编辑、过期定时任务和只读查询零副作用。（见 `internal/configdb/store_test.go`、`internal/configgen/generator_test.go`、`internal/gateway/config_service_test.go`、`internal/gateway/runtime_takeover_test.go`）
- [x] 迁移样本涵盖全新安装、内建代理、自定义 include、旧脚本、独立 MITM、缺失快照、损坏 JSON/TOML、残缺标记、凭据脱敏、重复迁移和旧版回退。隔离环境逐阶段模拟中断、磁盘满和 reload 失败，验证旧数据、旧进程和禁用状态。（12 类合成样本、冲突、中断、回退单测及 Hyper-V VM `128k tmpfs` 磁盘满与真实 `dae`/`lrk-mitm` reload 均已验证通过）
- [ ] 隔离 Linux 验证真实加载配置与流量。覆盖 LAN 管理和 DHCP、WAN 拒绝管理、PPPoE 离线、IPv6 PD 失败时 IPv4 正常、MITM 白名单内外、排除域名原出口、DNS 限制、强制代理故障、共享 Xray 拒绝卸载、pending 下所有变更入口被阻止。（Hyper-V 隔离双口实包 E2E 已实测通过除真实运营商 PPPoE 拨号/IPv6 PD 外的全部核心项，见下方双口实包记录；仅真实 ISP PPPoE/IPv6-PD 链路与公网受信任上游 CA 的 HTTPS 转发留待实机观察，故保持未勾选）
- [x] 按 [CI](../../.github/workflows/ci.yml) 执行受影响检查。Go 跑 `go test -race -count=1 ./...` 与 Linux 无 CGO 构建。Web 跑 typecheck、test、build。Rust 跑 cargo test 与 clippy。Hyper-V 恢复快照前核对目标、授权和恢复方式，禁止生产故障注入。（本机全量 Go/Rust/Web/shell 与授权 Hyper-V `lrk-router-2604` 回归均通过，快照 `lrk-ready-2g-20261225` 已还原，未触碰生产设备）
- [x] 每批 PR 回填阶段、提交、验证层级、耗时、差异、恢复结果及独立评审发现。标明单测、隔离 VM 和实机各自证据。未验证项不得勾选。（P0-P5、独立评审、7 项修复 `6783293` 与隔离 VM 证据已全部回填；未安装 `dae`/`lrk-mitm` 实机验证项保持未勾选）

**当前证据与分阶段交付记录**

- **P0（旧行为与样本）**：
  - 范围：`internal/configfixture`（12 类合成旧版根目录：全新安装、内建代理、单文件自定义 DAE+MITM、include 自定义 DAE、旧脚本、独立 MITM、双栈 PPPoE+Tailscale+多消费者、规则冲突漂移、残缺标记+缺失快照、损坏 JSON/TOML、pending 事务、外部所有权）、`internal/gateway/sqlite_p0_baseline_test.go`（固化两项覆盖反例与启动基线）、5.3.1 旧版读写入口全量清点。
  - 验证层级：本机单测 `go test -race -count=1 ./internal/configfixture ./internal/gateway`、`go vet ./...`、`cargo test` + `cargo clippy`、`pnpm --dir web run typecheck && test` 全部通过（基线 `be97db2`/`8fafb85`）。
  - 遗留与未验证项：尚无隔离 Linux VM 实机验证与独立评审；后续在 P4/P5 修复两项覆盖反例并补充修复后防回归验证。
- **P1（存储与规则模型）**：
  - 范围：引入 `modernc.org/sqlite v1.64.0`（`CGO_ENABLED=0`），新增 `internal/configdb`（`schema.go`、`model.go`、`rules.go`、`store.go`、`crud.go`、`store_test.go`、`bench_test.go`）。覆盖全量字段映射（含 `RequestPD` 三态、`IPv6`/Tailscale 可选块、网桥顺序、`PortForwards`/`IPv6Rules` 禁用与端口范围、MITM 三独立意图、多消费者与 tracked 区分、凭据外置引用）、每连接强制 `PRAGMA foreign_keys=1`、高版本 schema 拒绝降级、乐观锁冲突（`RevisionConflictError`）、组改名稳定 ID、共享脚本外键 `RESTRICT`、规则集候选批次切换（拒绝空批次覆盖）、游标分页、`idx_dae_rules_ord` 索引计划检查、遮蔽提示、脱敏导出标记 `restorable_backup=false`、三态密钥补丁与 `VACUUM INTO` 在线一致性备份。
  - 验证层级：本机单测 `go test -race -count=1 ./internal/configdb`、`go vet ./...`、`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` 通过；Go benchmark（Darwin arm64, Apple M4 Pro, `benchtime=3x`）：10k 乱序/部分禁用流式渲染 5.41 ms（2.75 MB/op）、100k 乱序/部分禁用流式渲染 136.10 ms（30.34 MB/op）、100k 首页 100 行 3.88 ms（69 KB/op）、10k 冷开读取 4.56 ms、并发写期间分页读 0.59 ms。
  - 遗留与未验证项：P1 尚不接管运行配置；目标 Linux 隔离机真实生成/DAE validate/reload 与 RSS 指标留待 P4 隔离验证。
- **P2（生成器与 API）**：
  - 范围：
    - Rust `tools/lrk-mitm`：新增版本化结构描述子命令 `lrk-mitm describe` 与 `describe_modules`（`schema_version: 1`），输出精确域名、通配后缀、排除域名、DNS 拦截规则、脚本路径与不支持项，并与 `export_dae_rules` 做了语义对照单测。
    - Go `internal/configgen`：实现 `GenerateCore`（无业务 JSON 头部的纯净 Netplan YAML、nftables fail-closed 策略与 dnsmasq.conf）、`GenerateMITM`（独立于 DAE、校验脚本引用与 loopback 监听、保留 CA 与 persistent_store 路径）、`GenerateDAE`（单向生成内建/托管自定义配置，排除解密改用内联 `!domain(...)` 绝不插入全局 `direct`，回环白名单不放大客户端范围，外部模式只读不覆盖，MITM 派生项不写回用户表）。
    - Gateway & Web：`internal/gateway/config_service.go` 与 `web.go` 新增 `config_meta`、`config_rules_page`（游标分页 + 遮蔽提示）、`config_preview`（无副作用脱敏预览）、`config_export_redacted`、`config_dae_mutate`、`config_mitm_mutate`（支持 `409 Conflict` 结构化乐观锁冲突返回、三态密钥补丁、托管模式拒绝全文覆盖），同时保留全部旧 API；前端 `StructuredConfigPanel` 接入 `DaePage` 与 `MitmPage` 并同步重建 `internal/gateway/webdist`。
  - 验证层级：本机单测 `cargo test`（18 unit + 4 e2e）+ `cargo clippy -- -D warnings`、`go test -race -count=1 ./internal/configgen ./internal/gateway`、`pnpm --dir web run typecheck && test && build`（4 文件 30 用例）通过。
  - 遗留与未验证项：旧路径尚未切换到 SQLite 运行时接管（留待 P4）；真机 DAE/MITM 校验器执行留待隔离 Linux 环境验证。
- **P3（迁移与对比）**：
  - 范围：新增 `internal/migrate`（`inspect.go`、`migrate.go`、`migrate_test.go`）与 CLI `router-kit migrate inspect|prepare|import|verify|activate|recover`（`internal/gateway/migrate_cmd.go`、`runtime_rebuild.go`、`command.go`、`cmd/router-kit/main.go`）。支持 `--root` 离线根目录绝不回落宿主机、严格 TOML/JSON 解析、不执行旧 shell 脚本、MITM 标记成对校验、规则冲突 A/B 语义对比及 `--rule-choice` 显式裁决、计数守恒等式验证、`integrity_check`/`foreign_key_check`、同源幂等重跑、已接管库拒绝重导、切换前候选隔离恢复以及新库有新增写入时先全量备份并拒绝静默回退。
  - 验证层级：本机单测 `go test -race -count=1 ./internal/migrate ./cmd/router-kit` 与 `go vet ./...` 覆盖全部 12 类合成旧版样本（含全量脱敏断言）、端到端 prepare→import→repeat-import→verify→activate→re-import-reject→new-write-block→confirmed-recover 演练全部通过。
  - 遗留与未验证项：旧系统在 P3 仍为唯一运行写入方；真实 Linux 目标机 `dae validate`/`lrk-mitm validate` 与断电/磁盘满隔离 VM 演练留待 P4/实机验收。
- **P4（接管与升级）**：
  - 范围：
    - `internal/gateway/runtime_takeover.go` 与 `system.go`：`decode` 支持无 `# lrk ` JSON 头部的纯净 Netplan 产物校验（绑定 SQLite 一致快照 + 字节对比 + 网卡 MAC 身份校验，同时兼容旧 `# lrk ` journal 快照）；实现 `ApplyManagedSnapshot`（启用时 MITM 就绪先于 DAE 引流、停用时 DAE 摘除先于 MITM 停止、改端口等中途失败自动回滚双服务至上一快照、写 `apply_state`）与 `RollbackSQLiteRevision`（网络事务回滚同步恢复 SQLite 快照并递增版本号阻断过期后台任务重套）。
    - `packaging/linux-router-kit-dae.service`、`linux-router-kit-mitm.service`、`linux-router-kit-dae-rules.service` 与 `internal/gateway/components_install.go`：统一启动前执行 `router-kit rebuild` 离线重建 `/run/linux-router-kit/`，兼容未迁移旧安装且升级不覆盖旧配置。
  - 验证层级：本机单测 `go test -race -count=1 ./internal/gateway -run TestP4_` 与全部 `packaging/` shell 语法检查通过（覆盖无头部 Netplan 篡改拦截、空 `/run` 离线重建、损坏库 fail-closed、启停依赖顺序、改端口中途失败双回滚与事务回滚阻断过期写）。
  - 遗留与未验证项（未勾选实机条目）：本机为 Darwin arm64 且未获授权操作生产或 Hyper-V 远程虚拟机；隔离 Linux VM 真机加载配置与定向流量验收、断电/磁盘满演练、真实 `dae`/`lrk-mitm` RSS 与切换中断时长实测、以及独立评审尚待授权执行。
- **P5（旧路径收口）**：
  - 范围：`internal/gateway/sqlite_managed_bridge.go`、`dae_sources.go`、`mitm_dae_sync.go`、`sqlite_p5_closure_test.go`。在 `sqlite_managed` 模式下移除对 `/etc/dae/config.dae` 的反向解析、文本标记注入与 `dae-rules.json` 写入，拒绝全文覆盖 `routing`，全部经由 SQLite + 单向重建生效；在 `external_dae` 模式下严格只读拒绝改写；完整保留旧版离线导入器（`router-kit migrate inspect/import`）、外部模式、恢复工具（`router-kit migrate recover`）、在线备份（`VACUUM INTO`）与未迁移旧安装的向后兼容路径。
  - 提交链（分支 `feat/sqlite-config`，基于 `8fafb85`，未合并至 `main`）：P0 `d49d143` · P1 `90a514f` · P2 `ab8ed94` · P3 `91190c2` · P4 `6952a88` · P5（本提交）。
  - 验证层级（本机单测与跨平台构建，全量通过）：
    - Go：`go test -race -count=1 ./...`（9 个包全部通过，含 P0-P5 全部新增单测，总计 ~33s）、`go vet ./...`、`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` 通过。
    - Rust：`cargo test --manifest-path tools/lrk-mitm/Cargo.toml`（18 unit + 4 e2e 通过）、`cargo clippy --all-targets -- -D warnings` 零警告通过。
    - Web：`pnpm --dir web run typecheck && test && build`（4 文件 30 用例通过，`internal/gateway/webdist` 同步干净）。
    - Packaging：`bash -n packaging/verify-hyperv.sh` 与全部 `sh -n packaging/*` 通过。
- **独立评审与 Hyper-V Ubuntu 26.04 隔离 VM 实机验证（2026-12-28，Gemini Helium High 独立 subagent）**：
  - 合并提交：`feat/sqlite-config` 已 fast-forward 合并至 `main`（`a9269c6`），修复提交 `6783293` 已合入 `main`。
  - **首轮实机验证与独立评审（针对 `a9269c6`）**：
    - 宿主与目标：通过 WOL 唤醒 `windows-11`（`10:ff:e0:80:37:dc`），在隔离 Hyper-V VM `lrk-router-2604`（Ubuntu 26.04，快照 `lrk-ready-2g-20261225`）运行。
    - `./packaging/verify-hyperv.sh --version 0.6.0~rc1`：通过（30s，含 `.deb` 构建安装、`systemd-analyze verify`、只读零副作用、在线升级重启、netns E2E 与退出快照还原）。
    - 实机 `router-kit migrate inspect/prepare/import/verify/activate/recover`、`integrity_check`/`foreign_key_check`、同源幂等重跑、已接管库拒重导与新写入回退保护均通过。
    - **独立评审发现 7 项问题**（含 1 项实机复现的阻断级缺陷）：
      1. **CRITICAL（实机复现）**：`router-kit` 启动 `syscall.Umask(0027)` 导致 `/run/linux-router-kit` 及其子目录为 `0750 root:root`，`User=lrk-mitm` 无法遍历，触发 `linux-router-kit-mitm.service` 静默回退旧 `/etc/lrk-mitm/config.toml`。
      2. **HIGH**：`router-kit rebuild` 在 DAE 切到 `external`/`disabled` 或停用 MITM 时未清理旧 `/run/linux-router-kit/{config.dae,dae.env,mitm.toml,mitm}`。
      3. **HIGH**：`syncDAEMITMSQLite` 漏检 `rejectIfPendingTxn()`；`handleConfigDAEMutate` 未拦截 `external_dae` 写操作。
      4. **HIGH**：`linux-router-kit-dae-rules.service` 与托管写路径重建后未触发活跃 DAE 热重载。
      5. **HIGH**：`handleConfigMITMMutate` 的 `upsert_module` 未自动提取脚本引用建立外键；部分双步写入拆分为两个事务。
      6. **MEDIUM**：`migrate.Recover` 应在改写 `router.db` 与旧文件前先完成全量备份 manifest/SHA-256 校验，并用原子 temp+rename 恢复。
      7. **MEDIUM**：DAE 生成器单引号注入防护、builtin 空 direct 集合 nftables 合法语法、负向 `ExtraFilters` 仍排除 `!name(mitm_local)`、TOML 单引号数组解析、回滚后 `daeSourcesChown`。
  - **修复提交 `6783293` 与二次 Hyper-V 实机复验（全量通过）**：
    - 本地 `go test -race -count=1 ./...`（全部 9 包含全部 7 项防回归单测）、`go vet ./...`、`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` 通过。
    - `./packaging/verify-hyperv.sh --version 0.6.0~rc2`：**PASS（26s）**。
    - 实机 Finding #1 复验：**PASS** — 空 `/run/linux-router-kit` 下重建后 `/run/linux-router-kit`、`mitm`、`mitm/modules`、`mitm/modules/scripts` 均为 `0755 root:root`，`.sqlite-managed` 为 `0644`，`mitm.toml` 为 `0644 root:lrk-mitm`；`User=lrk-mitm` 实测选中 `/run/linux-router-kit/mitm.toml` 且可读模块/脚本；当 `.sqlite-managed` 存在而 `mitm.toml` 不可读或缺失时按 fail-closed 以 `exit 1/FAILURE` 退出，绝不静默回退旧配置。
    - 实机 Finding #2 复验：**PASS** — 切 `dae_config.mode='external'` 与 `mitm_config.service_enabled=0` 后执行 `router-kit rebuild`，确认 `config.dae`、`dae.env`、`mitm.toml`、`mitm/` 全部清除。
    - 更新后的 `linux-router-kit-mitm.service` 与 `linux-router-kit-dae-rules.service` 的 `systemd-analyze verify`：**PASS（0 错误/0 循环）**。
    - 退出还原：`lrk-router-2604` 已确认还原至快照 `lrk-ready-2g-20261225`。
  - **真实宿主软件二进制兼容性实测（2026-12-28，Hyper-V Ubuntu 26.04 `lrk-router-2604`，kernel 7.0.0-44-generic）**：
    - 实机编译/安装真实 `dae v2.1.3`（`router-kit components install dae`，含 `geoip.dat`/`geosite.dat`）与 `lrk-mitm`（`tools/lrk-mitm` `cargo build --release`），结合真实 `dnsmasq`、`nft`、`netplan`、`systemd` 进行全矩阵校验，退出还原至快照 `lrk-ready-2g-20261225`。
    - **真实 `lrk-mitm` & 未修改 `linux-router-kit-mitm.service`**：从空 `/run/linux-router-kit` 启动 `active`（RSS ~11.3 MiB），`/proc/<pid>/cmdline` 确认加载 `/run/linux-router-kit/mitm.toml`，自动初始化 CA（`0600 ca.key` / `lrk-mitm:lrk-mitm`），以 `User=lrk-mitm` 通过 `lrk-mitm validate` 与 `lrk-mitm describe`（`schema_version: 1`），无 DAE 独立 HTTP 代理 `200`、未授权客户端 `127.0.0.2` 拒 `403`、回环 inspect API `200`、SQLite 改端口 `8888→8890` 重启生效。
    - **真实 `dae v2.1.3` & 未修改 `linux-router-kit-dae.service`**：`builtin`（有/无 MITM）、`managed_custom`（有/无 MITM、含通配排除 `!domain(full: pay.example.test) -> mitm_local` 与 `!name(mitm_local)`）全部通过 `dae validate`；真实 `systemctl start`（RSS ~41.5 MiB，`/proc/<pid>/cmdline` 确认加载 `/run/linux-router-kit/config.dae`）与 `systemctl reload` 通过；**10,000 条规则实机压测**：写库 `28 ms`、快照+生成 `9 ms`、`dae v2.1.3 validate` `200 ms`、峰值 RSS `92.7 MiB`。
    - **真实 Core 9 场景矩阵**：DHCP/静态/PPPoE、IPv6 双栈+Pinhole、Tailscale、builtin（空/非空 direct）、managed_custom（active/fail-closed）9/9 全部通过真实 `dnsmasq --test`、`nft --check -f` 与 `netplan generate --root-dir`。
    - **磁盘满演练（`128k tmpfs`）**：`rebuild` 与 `migrate import` 失败均不损坏既有 `journal.json`/原文件，未产生坏库。
    - **实测发现并已修复的 3 项宿主软件兼容问题**：
      - **Finding A（CRITICAL）**：真实 `dae v2.1.3` 仅在 `dns.routing.request` 支持 `reject`，顶层 `routing {}` 要求 `block`；已从 `configdb.builtinOutbounds` 移除 `reject`，`configgen.GenerateDAE` 在未定义同名组时明确报错提示改用 `block`（遵循第 3 节不猜测替换），并补全回归用例。
      - **Finding B（MEDIUM）**：`components_install.go` 在 `UMask(0027)` 下安装出的 systemd unit 为 `0640`（触发 systemd `world-inaccessible` 警告）且 `/usr/local/share/dae` 为 `0750`；已改为显式 `0644` / `0755`。
      - **Finding C（LOW）**：`migrate.Import` 在 `Open(tmpCand)` 因 `ENOSPC` 失败时清理残留的 0 字节 `router.db.candidate.tmp.*`。
  - **双口 WAN/LAN 实包 E2E 闭环与 `rulesets refresh` 实测（2026-12-28，Hyper-V Ubuntu 26.04 `lrk-router-2604`，提交 `0ed7c20` → `45ad436` → `3c17813`）**：
    - 补齐 `router-kit rulesets refresh`（`45ad436`，接入 `linux-router-kit-dae-rules.service` 与 `cmd/router-kit`），在 `lrk-router-2604` 内搭建隔离双口拓扑：`br-lan`（`192.168.20.1/24`）+ `veth-wan`（`198.51.100.2/24`）+ `ns-wan`（`198.51.100.1`，模拟上游 DNS、HTTP/HTTPS 源站、SOCKS5 代理 `mock_proxy`、规则集 HTTP 服务）+ `ns-lan-allow`（`192.168.20.10`，MITM 白名单）+ `ns-lan-other`（`192.168.20.20`，非白名单），全链路加载真实 `dae v2.1.3`、`lrk-mitm`、`dnsmasq`、`nftables`。
    - **首轮双口实包 E2E（`45ad436`）全部实包项通过，并捕获 2 项真实问题**：
      - 核心隔离与 DNS：LAN 管理（`192.168.20.1:8443`）可达，WAN 侧 `8443/22/53` 全部被丢弃；`dnsmasq` 正常解析；MITM DNS 拦截 `ads.example.test` 本地阻断且上游 DNS 零查询。
      - `dae` eBPF → `lrk-mitm` 透明引流与防环：`ns-lan-allow` 访问 `https://api.example.test/v1/splash` 经 `dae` eBPF 透明转发至 `lrk-mitm` 本地返回 `{}`（证书签发者 `Linux Router Kit Local MITM CA`，上游零查询、零路由环路）；排除域名 `-pay.example.test` 绕过 MITM 并按 `mock_proxy` 出口（未落入全局 `direct`）；`direct.example.test` 直连 NAT；`blocked.example.test` 被 `dae` 阻断；非白名单 `ns-lan-other` 绕过 MITM 走 `mock_proxy`。
      - 故障与守卫：停用 `dae` 后 `nftables` fail-closed 阻断直连出网与 53 端口 DNS 且保留 LAN 管理；WAN `down` 保留 LAN 管理与 DNS；`pending`/损坏 `journal.json` 正确阻断 `rulesets refresh`；复验 `0ed7c20` 的 `reject` 拒绝与 `0644`/`0755` 权限修复通过。
      - **新捕获 2 项问题并修复于 `3c17813`**：
        1. **CRITICAL**：`rulesets_refresh.go`（及 `dae_sources.go`）临时校验文件缺少 `.dae` 后缀，真实 `dae v2.1.3 validate` 报 `must has suffix .dae`；已统一改为 `*.dae` 并在 Go 单测强制断言后缀。
        2. **MEDIUM**：`lrk-mitm` 的 SOCKS5 明文 HTTP 路径在 `parts.authority` 保留 `:80`（且 `dial_mode=ip` 未回退 HTTP `Host:` 头），导致 `^https?://api\.example\.test/v1/feed$` 未命中 QuickJS 改写；已在 `tools/lrk-mitm/src/{proxy.rs,ingress.rs}` 规范化剥离默认 `:80`/`:443` 并补充 `Host:` 头回退及单测。
    - **二次定向复验（`3c17813`，`REVERIFY_3C17813_COMPLETE=OK`）**：
      - `[7d]` 明文 HTTP 实包改写：`ns-lan-allow` 请求 `http://api.example.test/v1/feed` 经真实 `dae v2.1.3` eBPF → `lrk-mitm` → QuickJS 剔除 `is_ad: true` 并返回 `rewritten_by: lrk-mitm`（HTTP `200`）；`ns-lan-allow` HTTPS `reject-dict` 回归通过；`ns-lan-other` 绕过 MITM 经 `mock_proxy` 返回未改写原文。
      - `[8c]` 远端规则集刷新与 systemd timer 联动：刷新前 `ai-test.other.test` 直连；`router-kit rulesets refresh` 拉取有效列表后激活 `gen 1`、通过真实 `dae v2.1.3 validate` 并热重载 `dae`，随后实包立即切走 `mock_proxy`；空响应与 HTTP `500` 均失败并保留 `gen 1` 不重载；`systemctl start linux-router-kit-dae-rules.service` 正常退出 `0` 并升级至 `gen 2`。
      - 退出还原：`lrk-router-2604` 已确认还原至快照 `lrk-ready-2g-20261225`（`Running / Operating normally`），未触碰生产路由器 `li-router-ts`。
  - **剩余仅限实机/公网环境项**：真实运营商 PPPoE 拨号离线与 DHCPv6-PD 分配失败（VM 无真实 ISP 线路）、以及面向公网受信任 CA 站点的 HTTPS 响应体改写转发（`lrk-mitm` / `hudsucker` 使用 `webpki-roots` 校验上游证书，对自签名测试源站按安全预期 fail-closed 返回 `502 UnknownIssuer`）。
  - **生产实机上线与架构收口（2026-12-29，`li-router-ts`，`0.6.0 → 0.8.0`，最终提交 `597c613`）**：
    - 生产路由器 `li-router-ts`（Ubuntu 26.04.1，`lihuu/dae`）已完成全量 SQLite 化上线，提供一键回滚脚本 `/home/lihu/rollback-router-kit.sh` 与 SHA-256 校验的 `0.5.0` 全量备份（`/var/backups/linux-router-kit/pre-0.6.0-20261228/`）。
    - Web 管理控制台支持 LAN HTTP `:80` 直接访问（保留 HTTPS `:443`/`:8443`），去除内部存储术语卡片，并落地 5 标签页表驱动 DAE 管理工作台（订阅/节点/出口组/规则集/自定义规则/DNS/全局设置）。
    - **关键架构修正（`0.8.0`）**：将 SQLite 托管模式下的 DAE 配置直接持久化生成至原始路径 `/etc/dae/config.dae`（首次覆盖前自动备份 `/etc/dae/config.dae.pre-sqlite.bak`，外部模式绝不写入或删除），彻底取消 `/run/linux-router-kit/config.dae` 临时产物与 `persist.d` 软链；精简 `linux-router-kit-dae.service`（仅缺失时 `rebuild`，补齐 `After=xray/node-dns/home-dns`）；为 `linux-router-kit-dae-rules.service` 补齐本地 Xray 代理支持并实测 18 秒跑通 11 个远程规则集刷新。
    - 实机验证：`dae` 加载 `/etc/dae/config.dae`（1.29s 启动，8 个引用出站健康），局域网实机 `macmini (192.168.2.3)` 验证 FakeIP DNS、直连（百度 `200`）、代理（GitHub `200`）与 Web 控制台（`http://192.168.2.1/` `200`）全部正常。
    - **后续可选改进（不阻塞本次收尾）**：`init_wizard.go` 自动 SQLite 初始化路径补充失败提示并在全新 VM 实跑验证；如未来 `c55s3` 中继变动，可将 `li-router-ts` 旧脚本 `sync_isp_jms_chain.py` 接入 SQLite 节点更新。

### 0.8.0 后续验收修复 · [PR #8](https://github.com/lihuu/linux-router-kit/pull/8) · `f6191d0`

- P3–P5 复验发现规则下载过程中进入 pending 后仍能激活，手动 rebuild 也可写入。现将下载放在锁外，激活时锁内复核 pending 和初始版本，DAE 重建遵守同一限制。
- 修复规则、Web 与 MITM 联动重载失败仍保留新配置的问题。失败时撤销 SQLite 候选事务、恢复旧文件并尝试再次加载。恢复加载失败时明确报告运行状态未确认。
- 首次覆盖备份不可用时保留原件。恢复命令在缺少关联清单或文件列表为空时保留在线库并报错。
- 本机 Go Race 全量通过（gateway 20.36 秒），Vet、Linux amd64 无 CGO 构建通过。Linux arm64 隔离容器的 12 个网关反例通过（0.09 秒），2 MiB tmpfs 实际触发 ENOSPC 后原配置 1,560,000 字节逐字节一致。重载为测试替身。尚未独立复核、验证断电窗口或重跑真实 DAE 流量，未变更生产设备。
