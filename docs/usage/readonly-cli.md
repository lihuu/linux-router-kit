# 步骤 1：只读 CLI

步骤 1 **没有**安装、应用、服务启动、DHCP 发放或网络回滚命令。只构建 Go 程序（Go 1.25+，仅标准库）。离线回放可在开发机运行，不访问 VM：

```sh
go build -o /tmp/router-kit ./cmd/router-kit
/tmp/router-kit discover -inventory examples/inventory.synthetic.json
/tmp/router-kit validate -config examples/static-single.json -inventory examples/inventory.synthetic.json
/tmp/router-kit preview -config examples/dhcp-bridge.json -inventory examples/inventory.synthetic.json
/tmp/router-kit validate -config examples/dual-stack-bridge.json -inventory examples/inventory.synthetic.json
/tmp/router-kit validate -config examples/static-single.json -inventory examples/inventory-conflict.synthetic.json
```

以上命令依次为构建、离线发现、静态单口通过、DHCP 桥接待核验（退出码 3）、IPv4/IPv6 双栈桥接校验、以及配置冲突（退出码 2）。错误输出字段、原因及错误码；读文件、采集、参数或 JSON 格式错误返回 1。无问题的采集或静态校验返回 0，这不是上网、安防或 A01 实机验证。预览输出观测值、目标值、根据和迁移条件；发现错误时不生成变更提案，不输出可直接部署的配置。

目标 Ubuntu VM 上，`router-kit discover` 使用 `ip` 读取接口名称、类型、MAC、管理状态、运行状态、地址和 master，另列可能的配置文件路径及内核可见的 53/67 端口。采集不需修改系统；读不到的证据要保留为未知，不因未看到地址或进程就断定接口空闲。命令在非 Linux 主机要求显式传入 `-inventory`，不把 Mac 的接口当 Linux 证据。

## 配置与证据字段

| 字段 | 意义 |
| --- | --- |
| `wan.interface` / `lan.interfaces[]` | 由操作者指定 Linux 接口；不会猜测角色。同一个接口不能同时扮演两个角色。多个 LAN 口目标为 `br-lan`。 |
| `wan.mode` | `dhcp` 不填写静态参数；`static` 需要 IPv4 `address_cidr`、同网段的 `gateway` 及至少一个 `dns`；`pppoe` 需要 `wan.pppoe.username`（密码存放于独立 `0600` 凭据文件）。 |
| `lan.address_cidr`、`dhcp_start`、`dhcp_end` | LAN IPv4 网关和含端点的租约池；不含网络、广播和网关地址。 |
| `ipv6` / `ipv6_rules[]` | 可选 IPv4/IPv6 双栈配置（默认关闭）：`ipv6.wan` 支持 `auto`/`static`/`disabled`、`ipv6.lan` 支持 `slaac`/`disabled` 及可选 `static_prefix`/`ula_enabled`；`ipv6_rules` 定义 WAN→LAN 入站放行（Pinhole，`suffix` 接口后缀或 `address` 完整公网地址）。 |
| `lan.management[]` | 预期允许的既有 LAN TCP/UDP 服务，不启动监听。 |
| `expected_mac` | 可选，按接口名断言 MAC；不一致时拒绝。 |

输入为单个 JSON 对象。拒绝未知字段、重复键和额外 JSON 值。例子中的接口、地址、归属和验证标记均为**合成数据**，不要直接用于实际接管。

- 证据清单的 `ownership`：`idle`（无地址和已知写入者）、`managed`（已有受管证据）、`migratable`（给出唯一 `sources`、可解释的 `managers` 及 `lossless_migration: true`，本次仍须确认）、`unknown`（待核验）或 `conflict`（拒绝）。这些是证据字段，不是授权开关。实时发现不会自动认领配置文件、判断迁移无损，或推断套件已有所有权。
- 若发现 DNS/DHCP 全网监听或占用目标接口/目标 LAN 地址，预检会阻断；单独的 resolved 回环 stub 不等同于 LAN 端口冲突。实时采集无法完整归因监听者或设备绑定，保留 `listeners_verified: false`。
- 未核实二层隔离时留作现场项。DHCP 模式基于已观测 WAN IPv4 地址检查重叠，但不能把地址当成有来源的租约证据；首个租约与续租须在后续隔离 VM 核对。
- `preview -baseline old.json` 比较所选接口及相关网桥的 MAC、归属、来源和已知配置证据；发现变化时不输出变更提案。不能保证瞬时快照后不再发生变化；任何未来写入都要单独复核。
