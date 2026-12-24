# 复盘：2026-12-24 `libc6` 自动更新触发误判 `fail-closed lockdown` 导致全屋断网

## 1. 事故摘要

| 项目 | 内容 |
| --- | --- |
| 发生时间 | 2026-12-24 14:11:16 – 14:36:47 CST（06:11:16 – 06:36:47 UTC，约 25 分钟） |
| 影响范围 | 主路由 `li-ubuntu-router`（`linux-router-kit 0.4.0~rc1`）触发 `fail-closed lockdown`，WAN 口 `enp1s0` 被拉 `DOWN`，全屋 IPv4/IPv6、DNS、SSH/Web 入口中断；重启后恢复 |
| 直接现象 | DAE 完全退出，手动启动 DAE 也无法常驻，必须重启整机才恢复 |
| 真正根因 | **`linux-router-kit` 代码缺陷**（`internal/gateway/lease.go`）：`reconcile()` 把 `store.Inspect(...)` 回调内发生的**瞬态运行错误**（`no upstream DNS`、`systemctl` 收到 `SIGHUP`）误判为 `journal integrity error`，触发了 `fail-closed lockdown` 并强制关闭 WAN 接口 |
| 导火索 | `apt-daily-upgrade.service` / `unattended-upgrade` 自动升级 `libc6`，触发 `systemd` re-exec 并并发重启 `systemd-resolved`、`systemd-networkd` 与多个 `linux-router-kit-*` 服务 |
| 当前状态 | 故障已随重启恢复；**代码修复与回归单测已合入仓库**；生产机版本升级与 `needrestart` 防护待执行 |

> [!NOTE]
> DAE 二进制、配置与规则全程**没有任何损坏**。上一次启动（`-b -1`）的日志完整保留在持久化 journal 中。

---

## 2. 精确时间线（CST / UTC）

| 北京时间 (CST) | UTC | 关键事件（日志实证） |
| --- | --- | --- |
| 14:10:55 | 06:10:55 | `apt-daily-upgrade.service` 启动，`unattended-upgrade` 开始执行 |
| 14:11:01 – 14:11:07 | 06:11:01 – 06:11:07 | 自动升级 `libc6`、`libc-bin`、`libc-dev-bin`、`libc-gconv-modules-extra`、`libc6-dev`、`locales`（`2.43-2ubuntu2.8` → `2.43-2ubuntu2.9`）；随后 `systemd` 收到 `SIGRTMIN+25` 执行 re-exec |
| 14:11:15 | 06:11:15 | 批量重启系统服务：`chrony`、`cron`、`linux-router-kit-dhcp6c`、`linux-router-kit-dns`、`linux-router-kit-home-dns`、`linux-router-kit-mitm`、`polkit`、`prometheus-node-exporter`、`smartmontools`、`ssh`、`systemd-journald`、`systemd-networkd`、`systemd-resolved`，并连续向 `linux-router-kit.service` cgroup 发送 `SIGHUP`（含子进程 `systemctl`） |
| 14:11:15 | 06:11:15 | DAE 收到正常 `SIGTERM`（`Received termination signal: terminated`），Hooks 正常卸载，进程优雅退出 |
| 14:11:16 | 06:11:16 | **故障爆发点**：`router-kit` 打印：<br>`daemon reconcile (signal:SIGHUP): fail-closed lockdown active (journal integrity error: no upstream DNS` / `systemctl [stop linux-router-kit-dhcp6c.service]: signal: hangup)`<br>同时内核记录 `e1000e enp1s0: NIC Link is Down`（`lockdown` 将 WAN 口设成 `DOWN`） |
| 14:11:16 – 14:35:36 | 06:11:16 – 06:35:36 | `router-kit` 每 60 秒兜底循环反复打印 `forwarding and DHCP suspended: unexpected IPv4 addresses on enp1s0: []` |
| 14:29:49 | 06:29:49 | 人工手动启动 `linux-router-kit-dae.service`：DAE 正常加载（解析 6 个节点、创建 `dae0 <-> dae0peer`、加载 eBPF 成功），随后 `dae0: Link UP` 触发 `router-kit` reconcile → 因 `enp1s0` 仍无 IPv4 地址，**549ms 后被 `systemctl stop` 正常停止** |
| 14:36:38 – 14:36:47 | 06:36:38 – 06:36:47 | 整机重启，`guard` + `online()` 重新拉起 `enp1s0`、拿到 DHCP、恢复转发、DNS 与 DAE |

---

## 3. 根因分析

这次断网是由**三层原因叠加**造成的，其中**决定性根因是我们的代码错误分类**：

### 3.1 导火索（外部触发）：`libc6` 自动安全更新 + 并发重启服务

`unattended-upgrade` 升级 `libc6` 后，系统执行了 `systemd` re-exec 并并发重启包括 `systemd-resolved`、`systemd-networkd` 和多个 `linux-router-kit-*` 单元在内的核心服务，导致数秒内出现：

- `systemd-resolved` 短暂不可用 → `resolvectl dns enp1s0` 返回 `no upstream DNS`
- `linux-router-kit.service` 连续收到 `SIGHUP`，甚至子进程 `systemctl stop linux-router-kit-dhcp6c.service` 被 `signal: hangup` 打断

### 3.2 决定性根因（代码 Bug）：`reconcile()` 错误吞并边界

在修复前的 [lease.go](../../internal/gateway/lease.go) 中：

```go
err := store.Inspect(func(files nettxn.Snapshot, pending bool) error {
    ...
    if e := sysEnable(p); e != nil {
        return e // 瞬态运行错误（如 no upstream DNS）
    }
    ...
})
if err != nil {
    if lockdownReason != "" {
        return failClosedLockdown(lockdownReason, wanHint)
    }
    // ❌ Bug：这里没有区分错误是来自 Inspect 校验阶段，还是来自回调内的运行时操作！
    if hasManagedArtifacts() {
        return failClosedLockdown("journal integrity error: "+err.Error(), wanHint)
    }
}
```

设计原意是：当 `store.Inspect` **本身**检测到 `journal.json` 损坏、手动恢复已停止（`ErrManual`）或 Netplan 被篡改（`ErrConflict`）时，才触发 `failClosedLockdown("journal integrity error: ...")`。

但实际实现把**回调内部返回的任何未设置 `lockdownReason` 的错误**（包括 `sysEnable()` 的 `no upstream DNS`、`sysQuiet()` 被 `SIGHUP` 打断等）都一并送进了 `failClosedLockdown`，把一次几秒钟的瞬态抖动直接升级成了**锁死防火墙 + 拉 `DOWN` WAN 口的永久断网**。

### 3.3 放大效应：为什么手动启动 DAE 看起来像“启动失败”

1. `lockdown` 把 `enp1s0` 设为 `DOWN` 后，常规 `reconcile()` **不会**重新 `ip link set dev enp1s0 up`，因此系统一直停留在 `unexpected IPv4 addresses on enp1s0: []`。
2. 人工执行 `systemctl start linux-router-kit-dae.service` 时，DAE 本身启动成功并创建了 `dae0 <-> dae0peer`。
3. `dae0: Link UP` 触发了 `netstate` 事件 → `ControlLoop` 立即调用 `reconcile()` → `sysLink(p)` 发现 `enp1s0` 没有 IPv4 → `sysQuiet()` 立即执行 `systemctl stop linux-router-kit-dae.service`。
4. 于是 DAE 在 **549ms** 内即显示 `Deactivated successfully`，从现象上极像“DAE 启动不起来 / 自动退出”。

---

## 4. 代码修复与验证

### 4.1 最小修复（[lease.go](../../internal/gateway/lease.go)）

引入 `callbackEntered` 标志区分错误来源：

- `callbackEntered == false`：`store.Inspect` 在进入回调前就失败（`journal.json` 损坏、非法状态、`ErrManual`、Netplan 与日志不一致 `ErrConflict`）→ **继续触发 `failClosedLockdown("journal integrity error: ...")`**，安全底线不退让。
- `callbackEntered == true` 且 `lockdownReason != ""`：配置解码失败或防火墙校验与恢复均失败 → **继续触发 `failClosedLockdown(lockdownReason, wanHint)`**。
- `callbackEntered == true` 且 `lockdownReason == ""`：回调内部的瞬态运行错误（如 `no upstream DNS`、`sysQuiet()` 返回 `signal: hangup`）→ **仅返回错误并记录日志，不再触发 `failClosedLockdown` 或关闭 WAN**；防火墙保持原状，等下一条 Netlink 事件或 60 秒兜底定时器自动重试恢复。

### 4.2 回归测试（[lease_test.go](../../internal/gateway/lease_test.go)）

覆盖 5 条关键路径：

1. `sysEnable` 返回 `no upstream DNS` + `systemctl ... signal: hangup` → **不**触发 `failClosedLockdown`，原错误透传。
2. 防火墙恢复成功后 `sysQuiet` 返回 `signal: hangup` → **不**触发 `failClosedLockdown`。
3. `sysDecode` 失败 → **必须**触发 `failClosedLockdown`（`managed configuration validation failed`）。
4. `sysCheckGuard` 与 `sysGuard` 同时失败 → **必须**触发 `failClosedLockdown`（`runtime firewall check and restore failed`）。
5. Netplan 文件被篡改（`store.Inspect` 在回调前失败）→ **必须**触发 `failClosedLockdown`（`journal integrity error`）。

---

## 5. 后续行动与防复发清单

| 状态 | 事项 | 说明 |
| --- | --- | --- |
| ✅ 已完成 | 修复 `internal/gateway/lease.go` 错误边界 | 阻止瞬态错误误触发 `fail-closed lockdown` |
| ✅ 已完成 | 新增 `internal/gateway/lease_test.go` 回归单测 | 覆盖本次故障场景与 3 类真实完整性失败场景 |
| ⏳ 待执行 | 构建新版本 `.deb` 并升级 `li-ubuntu-router` | 现网仍运行 `0.4.0~rc1`，升级后本修复才在线生效 |
| ⏳ 待执行 | 在生产机配置 `/etc/needrestart/conf.d/` | 当前目录为空；建议避免 `unattended-upgrades` 升级 `libc6` 时自动并发重启 `linux-router-kit*`、`systemd-networkd`、`systemd-resolved`（改为人工确认或错峰重启） |
| ℹ️ 运维备忘 | 不重启机器的现场恢复命令 | 若在升级前再次命中 `enp1s0` 被 `lockdown` 拉 `DOWN`：在本地控制台确认日志为 `unexpected IPv4 addresses on enp1s0: []` 后，执行 `sudo ip link set dev enp1s0 up`，等待 DHCP 恢复后再 `sudo systemctl restart linux-router-kit.service` |
| ℹ️ 运维备忘 | 日志路径提示 | `li-ubuntu-router` 无 `/var/log/dae/`，DAE 日志统一通过 `journalctl -u linux-router-kit-dae.service` 查看（支持 `-b -1` 回看上次启动） |

---

## 6. 经验教训

1. **安全降级（fail-closed）的触发条件必须精确匹配真实威胁**：只有“状态不可信 / 防火墙失护”才配切断物理 WAN；“上游 DNS 瞬时没吐出来”或“子进程被 `SIGHUP` 打断”属于瞬态可用性故障，应保持现有防火墙并重试，绝不能把可自愈的抖动放大成整机失联。
2. **错误处理不能用宽泛兜底文案掩盖来源**：`journal integrity error` 这类高严重度标签必须只挂在真正的完整性检查路径上，否则现场排障会被日志本身误导。
3. **软路由宿主机需要管控 `needrestart` 行为**：路由器上的网络栈服务并非普通无状态 Web 服务，并发重启 `systemd-resolved` + `networkd` + 控制面守护进程极易制造竞态窗口。
