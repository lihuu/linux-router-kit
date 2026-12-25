---
name: linux-router-kit-config
description: Guided AI-assisted configuration and troubleshooting for linux-router-kit (Ubuntu Server 26.04 LTS dual-stack soft router). Use when setting up optional components (dae, lrk-mitm, tailscale, xray), choosing between upstream daeuniverse/dae and a custom fork/local binary, drafting or validating /etc/dae/config.dae, running dry-run bootstrap safely with 120s rollback awareness, or troubleshooting PPPoE, DHCPv6-PD, nftables, SSH hardening, and dual-stack routing.
---

# linux-router-kit 配置与排障助手

使用本 Skill 协助用户配置、初始化和排查基于 **Ubuntu Server 26.04 LTS (amd64)** 的 `linux-router-kit` 双栈软路由。所有命令与动作必须严格限定为仓库真实实现，禁止虚构参数或绕过安全护栏。

## 1. 触发条件

在以下场景启用本 Skill：

- 初始化 `linux-router-kit`、选择可选组件（`dae`、`lrk-mitm`、`tailscale`、`xray`）或决定 DAE 安装来源（上游 `daeuniverse/dae`、自定义 fork 如 `lihuu/dae`、离线文件 `--from-file`）。
- 规划或执行 `router-kit bootstrap` / `plan` / `configure` / `confirm`。
- 创建、检查、校验或热重载 `/etc/dae/config.dae`，或维护既有 `subscription-sources.env` / 定时更新任务。
- 排查组件状态、双栈 IPv6（`dhcp6c`）、PPPoE、`nftables`（`table inet lrk`）、SSH 安全审计或连通性问题。

## 2. 强制前置只读检查（Pre-flight）

在提出任何写入或变更命令前，先执行只读命令了解现网状态（离线演练可改用 `-inventory`）：

```sh
# 1. 组件状态（JSON）、路由器接管状态与就绪探针
router-kit components status --json
router-kit status
router-kit ready core
router-kit ready lan

# 2. 服务清单、systemd 覆盖审计与定时器状态（只读）
router-kit services status --json
router-kit services audit --json
router-kit timers list --json

# 3. 网卡与拓扑探测 / 实时网络状态
router-kit discover
router-kit netstate --json

# 4. 若涉及离线配置文件校验
router-kit validate -config <config.json> -inventory <inventory.json>
router-kit preview -config <config.json> -inventory <inventory.json>
```

确认以下事实后再给出方案：
- 路由器是否已被接管（决定 `init` 是只装组件还是衔接 `bootstrap`）。
- 物理网口清单、当前默认路由与活跃 SSH 连接所在网口。
- `/etc/dae/config.dae` 以及 `/etc/dae/subscription-sources.env` 是否已存在。

## 3. 工作流 A：组件选择与 DAE 来源安装

1. 说明核心底座（`nftables` + `dnsmasq` + `pppoe`/`pppd` + Web 管理台 `:8443`）默认独立运行，可选组件按需安装：`dae`、`lrk-mitm`、`tailscale`、`xray`。
2. **安装 DAE 前必须让用户明确选择来源**（不要替用户私自切换 fork）：
   - 上游原版（默认）：
     ```sh
     sudo router-kit components install dae --repo daeuniverse/dae
     ```
   - 自定义 fork（例如 `lihuu/dae`）：
     ```sh
     sudo router-kit components install dae --repo lihuu/dae
     ```
   - 离线本地二进制与 Geo 数据：
     ```sh
     sudo router-kit components install dae --from-file /path/to/dae --assets-dir /path/to/geo-dir
     ```
   > 提示：若需指定版本可加 `--version TAG`；若系统中已检测到 DAE 二进制，仅传 `--repo` 不会覆盖现有文件，需显式使用 `--from-file` 或先备份再处理。
3. 使用 `router-kit init` 进行统一引导（交互式模式内置基于 `huh` 的 TUI 与 DAE 发布源选择器，安装时优先走无配额直链下载）：
   - 交互式向导：`sudo router-kit init`
   - 预览计划（不写入）：
     ```sh
     sudo router-kit init --components dae,tailscale --dae-repo daeuniverse/dae --skip-bootstrap --dry-run
     ```
   - 若已有 `/etc/dae/config.dae` 且不希望被改动，**不要**传 `--dae-sub`、`--dae-node` 或 `--dae-config`，`init` 会默认保留现网配置。
4. 组件启停：
   - `sudo router-kit components enable <dae|lrk-mitm|tailscale|xray>`
   - `sudo router-kit components disable <dae|lrk-mitm|tailscale|xray>`
   - 与 `lrk-mitm` 联动 DAE 规则：`sudo router-kit mitm sync-dae` / `unsync-dae`

## 4. 工作流 B：DAE 初始配置与校验热重载

1. **保护现网文件**：动手前检查是否存在 `/etc/dae/config.dae`、`/etc/dae/subscription-sources.env`、`/etc/dae/update-subscriptions.sh` 及定时任务 `linux-router-kit-dae-sub.timer`、`linux-router-kit-dae-rules.timer`、`linux-router-kit-dae-geo.timer`。若已存在且未获用户明确确认，严禁覆写或删除。
2. **仅输出脱敏摘要**：在回复、示例与日志分析中，所有订阅 URL、节点链接（`vless://`、`ss://` 等）与 Bearer Token 一律脱敏显示为 `<redacted-uri>` 或 `Bearer <redacted>`。
3. **生成骨架 / 导入配置**：
   - 全新安装可先通过 `--dry-run` 预览脱敏后的 starter 配置：
     ```sh
     sudo router-kit init --components dae --skip-bootstrap --dry-run
     ```
   - 用户提供订阅或节点时，提醒避免在公开日志/聊天回显完整地址；或在本地文件准备好后用 `--dae-config /path/to/local.dae` 导入。
   - 若使用 `components install dae`，可选参数为 `--sub-url URL` 或 `--node-url URL`（不可同时传两个在 `init` 中：`--dae-sub` 与 `--dae-node` 互斥）。
4. **先校验，通过后再热重载**：
   ```sh
   # 候选路径依次为 /usr/lib/linux-router-kit/dae、/usr/local/bin/dae、/usr/bin/dae
   sudo <dae-bin> validate -c /etc/dae/config.dae
   sudo systemctl reload linux-router-kit-dae.service
   ```
   Web 管理台已启用时，也可在 DAE 页面或通过已鉴权 API 完成以下操作（后端同样强制先 `dae validate` 校验，通过后再原子写入与热重载，失败自动回滚）：
   - `dae_sources`：脱敏查看/增删 DAE 订阅与单节点（仅展示脱敏域名与摘要）
   - `routing {}` 规则编辑：支持内置预设与自定义规则
   - 扁平 JSON `rule_sets` 配置：存储于 `/etc/linux-router-kit/dae-rules.json`（`dae_rules_profile`），保存时按最后一个逗号拆分出口并编译为 `routing { ... }`
   - `dae_op`（`validate` / `reload`）：单独校验或热重载 `/etc/dae/config.dae`

## 5. 工作流 C：安全 Bootstrap 与 120 秒自动回滚

1. **永远先 `--dry-run`**：
   ```sh
   sudo router-kit bootstrap --dry-run
   # 或显式指定拓扑参数：
   sudo router-kit bootstrap --wan <wan-if> --lan <lan1,lan2> --lan-cidr 192.168.2.1/24 --wan-mode dhcp --dry-run
   ```
   PPPoE 场景下如需非交互传入密码，仅使用 `--pppoe-password-stdin`（必须搭配 `--yes`），严禁将密码放在命令行参数里。
2. **向用户确认风险与回退通道**：
   - 核对 `--wan`、`--lan` 与 `--lan-cidr`，确认不会误断当前管理 SSH。
   - 提醒用户：`bootstrap` 以及 `plan -> configure -> confirm` 事务流程带有 **120 秒超时自动回滚保护**；未在窗口内确认会自动恢复。
   - 只有用户明确确认具备本地控制台/带外管理通道后，才可建议使用 `--confirm-wan-disconnect`（`bootstrap`）或 `--confirm-migration-isolation-console`（`configure`）。
3. **显式确认流程**（手动事务模式）：
   ```sh
   sudo router-kit plan <CONFIG> <links|router|proxy>
   # 核对摘要与 DIGEST 后：
   sudo router-kit configure <CONFIG> <links|router|proxy> <DIGEST> --confirm-migration-isolation-console
   # 验证新管理通路正常后在 120 秒内确认：
   sudo router-kit confirm <TOKEN> --verified-new-management
   ```

## 6. 工作流 D：排障与双栈诊断

按以下只读顺序收集证据，输出前统一对日志做脱敏：

```sh
# 组件、核心就绪度与控制面状态
router-kit components status --json
router-kit ready core
router-kit ready lan
router-kit services status --json
router-kit services audit --json
router-kit timers status --json
router-kit netstate --json

# 服务与定时器日志（services logs 自动脱敏并限定受管清单，输出最近 60 行）
sudo router-kit services logs <unit>
sudo router-kit timers logs <timer-unit> 40   # 若含 URI/Token 需人工脱敏

# SSH 安全审计（先审计，确认公钥登录正常并获授权后才可 harden）
sudo router-kit ssh audit
# 仅在用户明确确认公钥可用时：
# sudo router-kit ssh harden --confirm-keys

# PPPoE / IPv6 DHCPv6-PD 预检与状态
sudo router-kit pppoe preflight
sudo router-kit pppoe status
sudo router-kit dhcp6c preflight
sudo router-kit dhcp6c status

# 防火墙规则核验
sudo nft list table inet lrk

# 关键服务日志（人工/脚本复查时注意隐藏 URI 与 Token）
sudo journalctl --no-pager -n 60 -u linux-router-kit-guard -u linux-router-kit -u linux-router-kit-dae.service -u linux-router-kit-dhcp6c.service
```

> **重要说明**：CLI **没有** `router-kit diag` 子命令。主动连通性与解析诊断（`ping`、`dig`、`ping6`、`dig6`/`dig_aaaa`）位于 Web 管理台 `/diag` 页面，对应已鉴权 Web API 的 `Action: "diag"`（以及 `dhcp6c_logs`、`rules`、`logs`）。

## 7. 硬性安全护栏（不可违反）

- **绝不泄漏凭据**：订阅 URL、节点 URI、PPPoE 密码、私钥、Token 绝不回显、不写入摘要、不提交到仓库。
- **绝不跳过预览与回滚护栏**：所有网络变更必须先 `--dry-run` / `preview` / `plan`，保留 **120 秒自动回滚保护**。
- **绝不擅自改动管理面**：禁止未经明确授权修改 `wan.interface`、`lan.address_cidr` 或移除 `tcp/8443` 管理监听入口（Web API 亦会在后端拒绝此类修改）。
- **绝不擅自破坏现网配置**：未经用户明确确认，禁止覆写或删除 `/etc/dae/config.dae`、`/etc/dae/subscription-sources.env`，禁止执行 `components remove <name> --purge` 或 `uninstall --restore-original`。
- **绝不虚构命令**：不确定参数时先查阅 `router-kit help` 或仓库源码。
