# AI 辅助配置（Agent Skill）设计规范

- **日期**：2026-12-24
- **状态**：Draft（Phase 2 路线图设计）
- **关联路线图**：`README.zh-CN.md` 二期规划项「AI 辅助配置能力」

## 1. 目标与定位

`linux-router-kit` 面向标准 **Ubuntu Server 26.04 LTS (amd64)**，核心设计原则是单二进制轻量交付、零额外常驻开销、与操作系统原生组件（`systemd`、`netplan.io`、`nftables`、`dnsmasq-base`、`ppp`、`dhcpcd-base`）解耦协作。

因此，AI 辅助配置采用 **“可安装的外部 Agent Skill”** 形态，而非将 LLM SDK、推理服务或 API 凭据嵌入 `linux-router-kit.service` 核心守护进程：

- **零额外常驻内存与二进制膨胀**：路由器本体不引入模型运行时、HTTP 客户端重试状态机或额外依赖。
- **复用用户本地已授权的 AI 工具**：由开发者/运维人员本机已配置的 Agent（Claude Code、Codex、OpenCode 等）加载 Skill，通过已有的 SSH 或本地控制台与目标路由器交互。
- **安全边界清晰**：LLM 仅作为受规则约束的“配置副驾驶”，所有实际变更必须经过 `router-kit` 既有的离线/只读校验、预览（`--dry-run` / `preview`）、事务确认与 **120 秒自动回滚保护**；AI 无法绕过 `router-kit` 护栏。
- **事实源唯一**：Skill 中所有命令、参数与 API 动作均严格对齐仓库当前实现（`cmd/router-kit/main.go`、`internal/gateway/*.go`），禁止虚构子命令或参数。

## 2. 核心场景（按优先级）

### P0：交互式组件选择与初始化引导

协助新装或待接管的路由器完成组件选型、预览与安全接管：

1. 先执行只读探测：`router-kit discover`、`router-kit components status --json`、`router-kit status`（以及离线场景下的 `validate -config` / `preview -config`）。
2. 组件选择与 `init` 引导：
   - 可选组件：`dae`、`lrk-mitm`、`tailscale`、`xray`（`home-dns` 在 `components status` 中作为复用系统 `dnsmasq` 的只读组件观测）。
   - 支持 `router-kit init` 交互式向导或非交互参数（`--components`、`--skip-bootstrap`、`--dry-run`、`--yes`）。
3. DAE 来源明确询问用户（不替用户默认切换 fork）：
   - 上游原版：`router-kit components install dae --repo daeuniverse/dae`（默认）
   - 自定义 fork：例如 `router-kit components install dae --repo lihuu/dae`
   - 离线本地包：`router-kit components install dae --from-file /path/to/dae --assets-dir /path/to/geo`
   - 安装时若 Release 提供 `.dgst` 文件会自动校验摘要；若已存在现网二进制，仅传 `--repo` 不会覆盖已有二进制。
4. 网络接管前必须先执行预览：
   - `router-kit bootstrap --dry-run`（可附带 `--wan`、`--lan`、`--lan-cidr`、`--wan-mode dhcp|static|pppoe`、`--dae`、`--tailscale`）
   - 在人类确认物理网口、LAN 网段及当前 SSH 通道后，再执行正式 `bootstrap`，并提醒 120 秒未确认自动回滚机制。

### P1：DAE 订阅、单节点与分流规则辅助配置

1. **脱敏展示**：只输出/记录脱敏摘要（使用 `<redacted-uri>`、`Bearer <redacted>`，与 `internal/gateway/web.go` 的 `redactSecrets()` 策略一致），绝不在对话、文档或日志摘要中回显完整订阅链接、节点 URI、密码或私钥。
2. **先校验后重载**：任何对 `/etc/dae/config.dae` 的修改必须先通过：
   ```sh
   <dae-bin> validate -c /etc/dae/config.dae
   ```
   校验通过后才允许执行 `systemctl reload linux-router-kit-dae.service`（或在 Web API 调用 `dae_op: "validate"` / `dae_op: "reload"`）。
3. **保留既有订阅保护**：
   - 若机器上已存在 `/etc/dae/config.dae` 或旧版订阅体系文件（`/etc/dae/subscription-sources.env`、`/etc/dae/update-subscriptions.sh`、`linux-router-kit-dae-sub.timer`），以及规则/Geo 定时任务（`linux-router-kit-dae-rules.timer`、`linux-router-kit-dae-geo.timer`），**禁止擅自覆写或删除**。
   - 在使用 `router-kit init` 时，不传 `--dae-sub`/`--dae-node`/`--dae-config` 会默认保留现有 `/etc/dae/config.dae`；只有用户明确确认替换后才可导入新配置。
   - 与 `lrk-mitm` 联动时使用 `router-kit mitm sync-dae` / `unsync-dae`。

### P2：故障排查与双栈诊断

按“先只读采集、后定位根因、最后给最小可逆修复建议”的顺序排查：

- **组件与运行态**：`router-kit components status --json`、`router-kit status`、`router-kit netstate --json`
- **SSH 安全审计**：`router-kit ssh audit`（仅在确认公钥登录可用并获用户明确授权后，才建议 `router-kit ssh harden --confirm-keys`）
- **PPPoE 与 IPv6 双栈**：
  - `router-kit pppoe preflight` / `router-kit pppoe status`（日志经 `redactSecrets()` 脱敏）
  - `router-kit dhcp6c preflight` / `router-kit dhcp6c status`
  - `journalctl` 查看 `linux-router-kit-guard`、`linux-router-kit`、`linux-router-kit-dae.service`、`linux-router-kit-dhcp6c.service` 日志时做脱敏处理
- **防火墙与连通性**：
  - `nft list table inet lrk` 核验 IPv4/IPv6 规则与端口映射/Pinhole 计数
  - 注意：**CLI 没有 `router-kit diag` 子命令**。双栈诊断（`ping`、`dig`、`ping6`、`dig6`/`dig_aaaa`）位于 Web 管理台 `/diag` 页面与已鉴权 Web API（`Action: "diag"`，`DiagMode` 限定为上述白名单模式；并配合 `dhcp6c_logs`、`rules`、`logs` action 使用）。

## 3. 安全红线

以下规则为硬性约束，Agent 与 Skill 在任何场景下均不得违背：

1. **零凭据泄漏**：订阅 URL、节点链接（`vless://`、`ss://` 等）、PPPoE 密码、私钥、Token、Web 会话凭据绝不回显、不写入聊天记录摘要、不提交到 Git 仓库。PPPoE 密码变更仅通过 `router-kit pppoe set-secret --stdin` 或 `bootstrap --pppoe-password-stdin` 传入（且不把明文写进命令参数或历史记录）。
2. **先预览后变更，保留 120 秒自动回滚**：
   - 任何拓扑、路由或防火墙变更必须先运行 `--dry-run` 或 `plan` / `preview` 展示影响范围。
   - 正式变更（`bootstrap` 或 `plan -> configure -> confirm`）受 **120 秒未确认自动回滚保护**；禁止跳过护栏或伪造确认。
   - 涉及 `configure ... --confirm-migration-isolation-console`、`confirm TOKEN --verified-new-management` 或 `bootstrap --yes --confirm-wan-disconnect` 时，必须确认当前用户具备本地控制台或独立带外通道并获得显式批准。
3. **保护管理面与核心拓扑字段**：
   - 禁止擅自修改 `wan.interface`、`lan.address_cidr` 或移除 `tcp/8443` Web 管理监听端口（这同样是 `internal/gateway/web.go` 中 Web API 的硬性拦截边界）。
   - 禁止在 `custom_dae` 模式下擅自切换为内置 policy `proxy` 覆盖用户配置。
4. **保护现网 DAE 与订阅文件**：
   - 未经用户明确确认，禁止删除、清空或覆写 `/etc/dae/config.dae`、`/etc/dae/subscription-sources.env`、`/etc/dae/rules-src/remote-rule-sources.conf`。
   - 禁止未经确认执行 `router-kit components remove <name> --purge` 或 `router-kit uninstall --restore-original`。
5. **不虚构命令**：若某项能力尚未在 CLI 提供（如 `diag` 仅存在于 Web API/UI），明确如实告知，不得拼凑不存在的参数。

## 4. 分发与安装方式设计

### 阶段一（当前实现）

在仓库内直接维护标准 Agent Skill 目录：

```text
skills/linux-router-kit-config/SKILL.md
```

支持以下零入侵安装方式：

- **通用 `skills` CLI**（按用户偏好安装到全局或项目级目录）
- **手动拷贝 / 软链**：将 `skills/linux-router-kit-config/` 放入 `~/.agents/skills/linux-router-kit-config/`（或对应 Agent 的 skills 目录）

优点：与 `linux-router-kit` 二进制构建解耦，修改文案与指引无需重新打包 `.deb`，也不污染路由器运行环境。

### 阶段二（后续评估）

待阶段一在实机与多工具环境中验证稳定后，再按需评估两项增强：

1. **便捷安装命令**：`router-kit skill install`（仅拷贝/导出 Skill 文档到指定本机目录，不联网、不注入 API Key、不改变路由器运行时行为）。
2. **只读 MCP Adapter**：面向本机/局域网授权会话暴露只读诊断工具（如封装 `discover`、`components status --json`、`netstate --json`、`pppoe status`、`dhcp6c status`、`ssh audit` 及脱敏日志摘要），仍禁止通过 MCP 直接绕过 `preview -> confirm` 流程改写网络配置。

## 5. 非目标

- 不在路由器 `.deb` 包或守护进程内集成大模型推理、云端 API Key 存储或外网模型调用。
- 不替代 Web 管理台（`:8443`）的 `preview -> apply -> confirm` 与 DAE 订阅管理 UI（见路线图另一规划项）。
- 不授予 AI 对公网暴露管理端口、关闭 SSH 安全护栏或自动修改用户路由器拓扑的无人值守权限。
