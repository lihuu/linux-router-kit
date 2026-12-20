# Step 1 设计规格：只读 Netlink 内核状态采集与实时监控引擎（2026-12-16）

## 1. 背景与目标

本规格是《Linux Router Kit 控制面演进（Step 1 → Step 3）》的第一阶段。整体演进路线已定：
- **Step 1（本规格）**：引入纯 Go Netlink 只读状态采集层 `internal/netstate` 与轻量内存时序采样器，升级监控与状态观测能力，**零修改任何转发、防火墙、Netplan、PPPoE 写路径**。
- **Step 2（下一阶段）**：将 `web` + `online` + `lease-check` + Netlink 事件驱动对账合并为单一 `router-kit daemon`（`linux-router-kit.service`），消灭 `lease.path`/`lease.timer`/`lease.service`。
- **Step 3（再下一阶段）**：核心路由与可选组件（DAE / Tailscale / Xray）彻底解耦，净化 DEB 构建并打磨 `bootstrap` 与开机自启。

当前痛点（代码基线 `58e8714`）：
1. `internal/gateway/web.go` 的 `status` 与 `traffic` 接口每次轮询都要启动多个外部子进程（`ip -br address`、`ip -4 route show`、`ip -j neigh`、`nft -j list set`、`nft list chain`、`ip -j -d address show`）并做文本/JSON 解析。
2. 后端没有持续采样与时序缓冲：前端只能靠浏览器开着“每 3 秒自动测速”算两次拉取的差值，刚打开页面看不到实时速率，也没有 10 分钟 / 24 小时带宽趋势。
3. 缺少 `conntrack` 连接跟踪观测：无法查看全机 NAT 活跃会话数/上限占比，也无法按内网终端查看实时 TCP/UDP 活跃连接数。

## 2. 非目标与安全边界

Step 1 严格限定为**纯只读观测升级**，明确不做以下内容：
- **不新增或修改任何 systemd 单元**（不碰 `guard`、`online`、`lease.*`、`web`、`dns`、`pppoe` 单元文件）。
- **不修改任何写入路径**：Netplan 生成、`nft -f -` 规则写入、`sysctl`、`dnsmasq`、`pppd` 行为 100% 保持原样。
- **不引入 CGO 或外部前端 CDN**：所有新依赖均为纯 Go（支持 `GOOS=linux GOARCH=amd64 CGO_ENABLED=0` 静态交叉编译）；前端图表使用原生纯 SVG，严格遵守现有 CSP（`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'`）。
- **不频繁写盘**：时序数据只保存在内存环形缓冲（估算常驻内存 < 2 MB），避免磨损软路由小主机 SSD/eMMC。
- **保持 API 向后兼容**：`action: "status"` 与 `action: "traffic"` 保留全部既有字段，仅增量扩展新字段；在无 `table inet lrk` 或内核未加载 `nf_conntrack` 时平滑降级，不报错阻断主接口。

## 3. 架构设计与模块边界

### 3.1 依赖选型（纯 Go，`CGO_ENABLED=0`）

新增两个成熟、纯 Go 实现的 Linux Netlink 库：
- `github.com/vishvananda/netlink`：读取 Links（含 `LinkStatistics64`）、IPv4/IPv6 Addrs、IPv4 Routes、ARP Neighbors（`NeighList`）以及 IPv4 Conntrack 表（`ConntrackTableList`）。同一库在 Step 2 将直接复用于 `LinkSubscribe` / `AddrSubscribe` / `RouteSubscribe`。
- `github.com/google/nftables`：通过 Netlink 直接读取 `table inet lrk` 的 `client_up` / `client_down` 动态 set 计数器以及 `prerouting_nat` 链规则命中计数。

### 3.2 新增核心包：`internal/netstate`

目录结构与职责划分：

| 文件 | Build Tag | 职责 |
| --- | --- | --- |
| `internal/netstate/types.go` | 全平台 | 核心数据结构：`LinkState`、`RouteState`、`NeighborState`、`CounterPair`、`ConntrackSummary`、`ClientConnCount`、`Snapshot`、`RatePoint`、`MinuteRatePoint`、`Telemetry` |
| `internal/netstate/reader.go` | 全平台 | `Reader` 接口定义与 `NewReader()` 工厂，确保业务逻辑可完全通过 mock 测试 |
| `internal/netstate/reader_linux.go` | `//go:build linux` | Linux Netlink 实现：整合 `vishvananda/netlink` + `google/nftables` + `/sys/class/net/<if>/{speed,duplex}` + `/proc/sys/net/netfilter/nf_conntrack_{count,max}` |
| `internal/netstate/reader_other.go` | `//go:build !linux` | 非 Linux（macOS 开发机）占位实现，返回清晰错误提示，确保跨平台 `go test` 与交叉编译无阻 |
| `internal/netstate/sampler.go` | 全平台 | 后台采样器 `Sampler`：周期采样、单调时间差速率计算、防归零/防溢出保护、两级环形缓冲（2s × 300 与 1m × 1440） |
| `internal/netstate/sampler_test.go` | 全平台 | 单元测试：速率计算、计数器重置/回绕、网卡切换、10m/24h 环形缓冲聚合、并发读写 `-race` 校验 |
| `internal/netstate/nft_parse_test.go` | 全平台 | `google/nftables` 表达式解析纯函数单测（从 `prerouting_nat` 规则与 set 元素中提取协议/端口/IP/计数） |

### 3.3 采样模型与内存缓冲（`Sampler`）

- **采样周期**：默认 **2 秒**（在 `router-kit web` 启动时随 `context` 启动单个后台 goroutine，退出时优雅停止；Step 2 时原封不动迁入 `router-kit daemon`）。
- **追踪目标**：每次采样动态获取当前配置的 `wanL3` 接口（DHCP/Static 时为物理 WAN，PPPoE 时为 `ppp-wan`）与 `lan` 接口（单口或 `br-lan`），确保切换 WAN 模式后曲线自动跟随。
- **速率计算规则**：
  - 使用单调时间戳计算 $\Delta t$；首次采样或 $\Delta t \le 0$ 时速率置 `0`。
  - 若某接口或客户端新值小于旧值（如重启 `nft` 表重建、PPPoE 重拨重建 `ppp-wan`、计数器重置），该周期速率置 `0` 并以新值重新建立基线，**严禁出现负值或 uint64 下溢尖峰**。
- **两级环形缓冲**：
  - **`history_2s`（最近 10 分钟，最多 300 点）**：每 2 秒写入一条 `{ts_ms, wan_rx_bps, wan_tx_bps, lan_rx_bps, lan_tx_bps, conntrack}`。
  - **`history_1m`（最近 24 小时，最多 1440 点）**：按分钟桶聚合同分钟内所有 2 秒样本，记录均值与峰值 `{ts_ms, wan_rx_bps, wan_tx_bps, wan_rx_peak_bps, wan_tx_peak_bps, lan_rx_bps, lan_tx_bps, conntrack_max}`。
- **Conntrack 统计**：
  - 读取 `/proc/sys/net/netfilter/nf_conntrack_count` 与 `nf_conntrack_max` 获取全机计数与上限。
  - 通过 `netlink.ConntrackTableList(ConntrackTable, FAMILY_V4)` 枚举当前 IPv4 会话，按源 IP 落入 LAN 网段（或非本机目标）聚合每个局域网终端的 `{total, tcp, udp}` 活跃连接数。
  - 保护护栏：若内核未加载 `nf_conntrack`、权限不足或出错，置 `conntrack.available = false` 并保留其余指标正常返回，不拖垮采集循环。

## 4. 对现有代码的集成点

### 4.1 Web 后端（`internal/gateway/web.go`）

1. **进程生命周期**：`runWeb()` 启动全局只读 `netstate.Sampler`（2s 周期，首次同步预热一次），并传入一个读当前 `Plan` 的回调函数解析 `wanL3`/`lan`/`lanCIDR`。
2. **`action: "traffic"` 升级**：
   - 从 `Sampler.Telemetry()` 直接读取内存最新快照，不再在请求路径调用 `ip -j neigh` 或 `nft -j list set`。
   - 保留原有响应结构（`ts_ms`、`interfaces`、`clients`、`dae_daily`），增量新增：
     - `wan_iface`、`lan_iface`
     - `interfaces[].rx_bps`、`interfaces[].tx_bps`
     - `clients[].rx_bps`、`clients[].tx_bps`、`clients[].conns`、`clients[].tcp_conns`、`clients[].udp_conns`
     - `conntrack`: `{available, count, max}`
     - `history_2s`、`history_1m`
3. **`action: "status"` 升级**：
   - 复用 `netstate` 快照生成 `ports`（物理口状态/速率/IP/MAC）、`links`（兼容原有精简文本摘要）、`routes_live`（兼容原有路由文本摘要）、`pf_counters`（端口映射计数），并新增 `conntrack` 与 `live_rate`（当前 WAN/LAN 实时上下行速率），减少单次刷新时的外部命令调用。

### 4.2 只读 CLI 命令（`cmd/router-kit/main.go`）

新增 `router-kit netstate [--json]` 只读子命令：
- 默认打印人类可读的实况摘要（WAN/LAN 网口与速率、内核路由数、ARP 邻居数、Conntrack 活跃数/上限、Top 活跃终端）；
- 加 `--json` 输出完整 `Snapshot` JSON，便于 Hyper-V 与实体机 SSH 现场快速回归验证。

### 4.3 Web UI 升级（`internal/gateway/console.html`）

沿用现有石墨深蓝（`#1E293B`）+ 钴蓝（`#1D4ED8`）配色与响应式布局，无外部 JS 依赖：
1. **系统概览（Overview）**：
   - KPI 卡片：实时速率卡首屏即显示后端实时 WAN 上下行速率（无需先等 3 秒）；新增/融合 **活跃连接数（`count / max`）** 展示。
   - 新增一张轻量 **WAN 实时带宽趋势图（纯 SVG 双折线：下载钴蓝、上传翡翠绿）**，支持切换 `10 分钟` / `24 小时` 视图，显示当前速率与窗口峰值。
2. **监控中心（Traffic）**：
   - 顶部放置完整宽度的 **实时带宽趋势图**（支持切换 `WAN` / `LAN` 与 `10 分钟` / `24 小时`）。
   - 终端表格：直接展示后端实时速率（不再仅靠前端勾选 3 秒差值），新增 **活跃连接** 列（展示总数及 `TCP / UDP` 明细），排序下拉框新增 `按活跃连接降序`。

## 5. 验收标准（Step 1 完成定义）

1. **开发机单测与跨平台构建**：
   - `go test -race -count=1 ./... && go vet ./...` 全部通过；
   - `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath ./cmd/router-kit` 编译通过。
2. **真实 Linux 环境实测（Hyper-V 3 节点实验室优先，通过后再平滑升级实体机）**：
   - 执行 `router-kit netstate` 与 `router-kit netstate --json`，验证网口、路由、ARP 邻居、`nft` `client_up`/`client_down` 与 `prerouting_nat` 计数、`conntrack` 会话数均准确返回；
   - 发起下载/测速流量（如 `iperf3` 或大文件拉取），验证 `traffic` API 的 `rx_bps`/`tx_bps`、`history_2s` 曲线与按终端 `conns` 实时反映变化，且重建 `nft` 规则后无负数/溢出尖峰；
   - 浏览器打开 `:8443` 概览与监控中心，确认首屏即有实时速率与 SVG 趋势图、桌面/移动端无溢出、浏览器 Console 零报错、CSP 零违规；
   - 验证原有基础路由功能（转发、防火墙、DHCP、PPPoE、DAE、端口映射、Tailscale）回归无退化。
