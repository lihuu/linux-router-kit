import { useState } from "react";
import {
  IconActivity,
  IconArrowRight,
  IconDeviceDesktop,
  IconNetwork,
  IconRouter,
  IconServer,
  IconShieldCheck,
  IconWorld,
} from "@tabler/icons-react";
import { BandwidthChart } from "../components/BandwidthChart";
import { Sparkline } from "../components/Sparkline";
import { api } from "../api/client";
import { fmtBytes, fmtRate, fmtUptime } from "../lib/format";
import type { StatusPayload, TabKey, TrafficPayload } from "../types";

export function OverviewPage({
  status,
  traffic,
  onSelectTab,
  onRefresh,
  onNotice,
}: {
  status: StatusPayload;
  traffic: TrafficPayload | null;
  onSelectTab: (tab: TabKey) => void;
  onRefresh: () => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const [bwWin, setBwWin] = useState<"2s" | "1m">("2s");
  const [busy, setBusy] = useState("");

  const { wan, lan } = status.plan.Config;
  const ipv6 = status.ipv6;
  const ipv6On = Boolean(ipv6?.enabled || status.plan.Config.ipv6?.enabled);
  const wanIPv6Primary = ipv6?.wan_addresses?.[0] || "";
  const pdSummary = ipv6?.pd_prefix
    ? `${ipv6.pd_prefix}${ipv6.pd_length && !ipv6.pd_prefix.includes("/") ? `/${ipv6.pd_length}` : ""}`
    : ipv6?.lan_prefixes?.[0] || "";
  const ports = status.ports || [];
  const upCount = ports.filter((p) => p.up).length;
  const ppp = status.pppoe || {};
  const sys = status.system || { uptime_seconds: 0, loadavg: "", mem_total_kb: 0, mem_avail_kb: 0 };
  const lr = traffic?.live_rate || status.live_rate || {};
  const ct = traffic?.conntrack || status.conntrack || { available: false, count: 0, max: 0 };
  const ts = status.tailscale || {};
  const addons = status.addons || [];
  const anyAddonOn = addons.some((a) => a.active);
  const allAddonOn = addons.length > 0 && addons.every((a) => a.active);

  const runAction = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    onNotice("");
    try {
      await fn();
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy("");
    }
  };

  // WAN KPI values
  const wanOnline = wan.mode !== "pppoe" || Boolean(ppp.local_ip);
  const wanModeLabel = wan.mode === "dhcp" ? "DHCP" : wan.mode === "pppoe" ? "PPPoE" : "静态";
  const wanHeadline =
    wan.mode === "pppoe"
      ? ppp.local_ip || (ppp.unit_active ? "拨号中…" : "未连接")
      : wan.mode === "static"
        ? (wan.address_cidr || "").split("/")[0] || "已配置"
        : "DHCP 在线";
  const wanMeta =
    wan.mode === "pppoe"
      ? `${wan.interface} · ${ppp.interface || "ppp-wan"} · MTU ${ppp.mtu || 1492}`
      : `${wan.interface} · ${wanModeLabel}`;

  // Sparkline data from history_2s
  const sparkSlice = (traffic?.history_2s || []).slice(-30);
  const sparkRx = sparkSlice.map((p) => p.wan_rx_bps || 0);
  const sparkTs = sparkSlice.map((p) => p.ts_ms || 0);

  // Conntrack progress
  const ctPct = ct.available && ct.max ? Math.min(100, Math.round((ct.count / ct.max) * 100)) : 0;

  // Memory usage
  const memUsedKB = Math.max(0, (sys.mem_total_kb || 0) - (sys.mem_avail_kb || 0));
  const memPct = sys.mem_total_kb ? Math.min(100, Math.round((memUsedKB / sys.mem_total_kb) * 100)) : 0;
  const memUsedGB = (memUsedKB / 1024 / 1024).toFixed(1);
  const memTotalGB = ((sys.mem_total_kb || 0) / 1024 / 1024).toFixed(1);

  // Top 5 clients by total bytes
  const topClients = [...(traffic?.clients || [])]
    .sort((a, b) => b.rx_bytes + b.tx_bytes - (a.rx_bytes + a.tx_bytes))
    .slice(0, 5);
  const maxClientBytes = Math.max(
    1,
    ...topClients.map((c) => c.rx_bytes + c.tx_bytes),
  );

  const daeMode = status.plan.custom_dae ? "生产配置" : status.plan.Proxy ? "内建策略" : "未启用";

  return (
    <div className="row row-deck row-cards g-3">
      {/* Row 1: 4 Signature Tabler KPI Cards */}
      <div className="col-sm-6 col-lg-3">
        <div className="card">
          <div className="card-body">
            <div className="d-flex align-items-center mb-2 gap-1">
              <div className="subheader">WAN 上行链路</div>
              {ipv6On && (
                <span className="badge bg-azure-lt" style={{ fontSize: "0.65rem" }}>
                  双栈
                </span>
              )}
              {ipv6?.enabled && ipv6.no_pd_warning && (
                <span className="badge bg-warning-lt" style={{ fontSize: "0.65rem" }} title="上游未委派 IPv6 PD 前缀">
                  无 PD
                </span>
              )}
              <span
                className={`ms-auto status status-lite ${wanOnline ? "status-green" : "status-yellow"}`}
              >
                <span className={`status-dot${wanOnline ? " status-dot-animated" : ""}`} />
                {wan.mode === "pppoe"
                  ? ppp.local_ip
                    ? "已拨通"
                    : ppp.unit_active
                      ? "拨号中"
                      : "未连接"
                  : "在线"}
              </span>
            </div>
            <div className="h1 mb-2 font-mono-num text-truncate" title={wanHeadline}>
              {wanHeadline}
            </div>
            <div className="d-flex align-items-center text-secondary small font-mono-num">
              <IconWorld size={14} className="me-1 opacity-75 flex-shrink-0" />
              <span className="text-truncate">{wanMeta}</span>
            </div>
            {ipv6On && (
              <div className="mt-2 pt-2 border-top small font-mono-num">
                <div className="d-flex align-items-center justify-content-between gap-1 text-truncate">
                  <span className="text-secondary flex-shrink-0">IPv6</span>
                  <span className="text-truncate" title={wanIPv6Primary || "等待上游分配"}>
                    {wanIPv6Primary || "等待分配"}
                  </span>
                </div>
                <div className="d-flex align-items-center justify-content-between gap-1 text-truncate mt-1">
                  <span className="text-secondary flex-shrink-0">PD</span>
                  {ipv6?.no_pd_warning ? (
                    <span className="text-warning">未委派（仅本机）</span>
                  ) : (
                    <span className="text-truncate" title={pdSummary || "—"}>
                      {pdSummary || "—"}
                    </span>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="col-sm-6 col-lg-3">
        <div className="card overflow-hidden">
          <div className="card-body pb-1">
            <div className="d-flex align-items-center mb-2">
              <div className="subheader">实时下载吞吐</div>
              <span className="ms-auto badge bg-orange-lt font-mono-num">
                ↑ {typeof lr.wan_tx_bps === "number" ? fmtRate(lr.wan_tx_bps) : "—"}
              </span>
            </div>
            <div className="h1 mb-1 font-mono-num">
              {typeof lr.wan_rx_bps === "number" ? fmtRate(lr.wan_rx_bps) : "采样中…"}
            </div>
          </div>
          <div className="mt-auto">
            <Sparkline values={sparkRx} timestamps={sparkTs} height={48} label="下载" />
          </div>
        </div>
      </div>

      <div className="col-sm-6 col-lg-3">
        <div className="card">
          <div className="card-body">
            <div className="d-flex align-items-center mb-2">
              <div className="subheader">活跃连接 / 终端</div>
              <span className="ms-auto text-secondary small font-mono-num">
                {(status.leases || []).length} 租约
              </span>
            </div>
            <div className="d-flex align-items-baseline gap-2 mb-3">
              <div className="h1 mb-0 font-mono-num">
                {ct.available ? ct.count.toLocaleString() : "—"}
              </div>
              {ct.available && ct.max > 0 && (
                <div className="text-secondary small font-mono-num">
                  / {ct.max.toLocaleString()}
                </div>
              )}
            </div>
            <div className="d-flex mb-2 small">
              <span className="text-secondary">
                {(lan.static_leases || []).length} 静态绑定 · {lan.address_cidr}
              </span>
              {ct.available && ct.max > 0 && (
                <span className="ms-auto font-mono-num fw-semibold">{ctPct}%</span>
              )}
            </div>
            <div className="progress progress-sm">
              <div
                className={`progress-bar ${ctPct >= 80 ? "bg-warning" : "bg-primary"}`}
                style={{ width: `${Math.max(ctPct, ct.available ? 3 : 0)}%` }}
                role="progressbar"
                aria-valuenow={ctPct}
                aria-valuemin={0}
                aria-valuemax={100}
              />
            </div>
          </div>
        </div>
      </div>

      <div className="col-sm-6 col-lg-3">
        <div className="card">
          <div className="card-body">
            <div className="d-flex align-items-center mb-2">
              <div className="subheader">系统内存</div>
              <span className="ms-auto text-secondary small font-mono-num">
                Load {sys.loadavg ? sys.loadavg.split(" ")[0] : "—"}
              </span>
            </div>
            <div className="d-flex align-items-baseline gap-2 mb-3">
              <div className="h1 mb-0 font-mono-num">{memPct}%</div>
              <div className="text-secondary small font-mono-num">
                {sys.mem_total_kb ? `${memUsedGB} / ${memTotalGB} GB` : "—"}
              </div>
            </div>
            <div className="d-flex mb-2 small">
              <span className="text-secondary">
                运行 {sys.uptime_seconds ? fmtUptime(sys.uptime_seconds) : "—"}
              </span>
              <span className={`ms-auto fw-semibold ${status.error ? "text-danger" : "text-green"}`}>
                {status.error ? "异常" : "健康"}
              </span>
            </div>
            <div className="progress progress-sm">
              <div
                className={`progress-bar ${
                  memPct >= 85 ? "bg-danger" : memPct >= 65 ? "bg-warning" : "bg-green"
                }`}
                style={{ width: `${Math.max(memPct, 3)}%` }}
                role="progressbar"
                aria-valuenow={memPct}
                aria-valuemin={0}
                aria-valuemax={100}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Row 2: 8/4 Main Bandwidth Chart + Physical Port Switchboard */}
      <div className="col-lg-8">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconActivity size={18} className="text-primary" />
              实时带宽趋势（WAN）
            </h3>
            <div className="d-flex align-items-center gap-2">
              <div className="nav nav-segmented nav-sm" role="tablist">
                <button
                  type="button"
                  className={`nav-link${bwWin === "2s" ? " active" : ""}`}
                  onClick={() => setBwWin("2s")}
                >
                  10 分钟
                </button>
                <button
                  type="button"
                  className={`nav-link${bwWin === "1m" ? " active" : ""}`}
                  onClick={() => setBwWin("1m")}
                >
                  24 小时
                </button>
              </div>
              <button
                type="button"
                className="btn btn-sm btn-ghost-primary"
                onClick={() => onSelectTab("traffic")}
              >
                详情 <IconArrowRight size={14} className="ms-1" />
              </button>
            </div>
          </div>
          <div className="card-body d-flex flex-column">
            <BandwidthChart data={traffic} winMode={bwWin} ifMode="wan" compact />
          </div>
        </div>
      </div>

      <div className="col-lg-4">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconRouter size={18} className="text-primary" />
              物理网口面板
            </h3>
            {ports.length > 0 && (
              <span className="status status-green status-lite">
                <span className="status-dot" />
                {upCount} / {ports.length} 在线
              </span>
            )}
          </div>
          <div className="card-body">
            {!ports.length ? (
              <div className="empty py-3">
                <div className="empty-title">暂无物理网口数据</div>
              </div>
            ) : (
              <div className="row g-2">
                {ports.map((p) => {
                  const spd = p.up
                    ? p.speed_mbps
                      ? `${p.speed_mbps}M ${p.duplex === "full" ? "Full" : p.duplex || ""}`.trim()
                      : "UP"
                    : "未插线";
                  const ipList = (p.addresses || []).filter((a) => !a.startsWith("fe80:"));
                  return (
                    <div key={p.name} className="col-6">
                      <div
                        className={`lrk-port-tile h-100${p.up ? " is-up" : ""}`}
                        title={`${p.name} · ${p.mac || ""}${ipList.length ? " · " + ipList.join(", ") : ""}`}
                      >
                        <div className="d-flex align-items-center justify-content-between gap-1 mb-1">
                          <span className="d-inline-flex align-items-center gap-1 min-w-0">
                            <span
                              className={`status-dot flex-shrink-0${
                                p.up ? " status-dot-animated bg-green" : " bg-secondary"
                              }`}
                            />
                            <strong className="font-mono-num small text-truncate">{p.name}</strong>
                          </span>
                          <span
                            className={`badge flex-shrink-0 ${
                              p.role === "wan" ? "bg-primary-lt" : "bg-teal-lt"
                            }`}
                            style={{ fontSize: "0.65rem" }}
                          >
                            {p.role === "wan" ? "WAN" : "LAN"}
                          </span>
                        </div>
                        <div className="text-secondary font-mono-num" style={{ fontSize: "0.75rem" }}>
                          {spd}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Row 3: Top Clients with Tabler progressbg + Core Services list-group */}
      <div className="col-lg-6">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconDeviceDesktop size={18} className="text-primary" />
              活跃终端流量 Top 5
            </h3>
            <button
              type="button"
              className="btn btn-sm btn-ghost-primary"
              onClick={() => onSelectTab("traffic")}
            >
              全部终端 <IconArrowRight size={14} className="ms-1" />
            </button>
          </div>
          {!topClients.length ? (
            <div className="card-body">
              <div className="empty py-3">
                <div className="empty-icon">
                  <IconNetwork size={36} stroke={1.4} className="text-secondary" />
                </div>
                <p className="empty-title">暂无终端流量数据</p>
                <p className="empty-subtitle text-secondary small">
                  稍候 2 秒自动采样或前往监控中心刷新查看。
                </p>
              </div>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="table card-table table-vcenter">
                <thead>
                  <tr>
                    <th>终端</th>
                    <th>实时速率</th>
                    <th className="w-50">累计流量占比</th>
                  </tr>
                </thead>
                <tbody>
                  {topClients.map((c) => {
                    const total = c.rx_bytes + c.tx_bytes;
                    const pct = Math.max(4, Math.round((total / maxClientBytes) * 100));
                    const init = (c.name || c.ip).slice(0, 1).toUpperCase();
                    return (
                      <tr key={c.ip}>
                        <td>
                          <div className="d-flex align-items-center gap-2">
                            <span
                              className={`avatar avatar-sm ${
                                c.source === "static" ? "bg-primary-lt" : "bg-teal-lt"
                              }`}
                            >
                              {init}
                            </span>
                            <div className="min-w-0">
                              <div className="fw-medium text-truncate">
                                {c.name || "未命名设备"}
                              </div>
                              <div className="text-secondary small font-mono-num">{c.ip}</div>
                            </div>
                          </div>
                        </td>
                        <td className="font-mono-num small text-nowrap">
                          <div className="text-primary">↓ {fmtRate(c.rx_bps ?? null)}</div>
                          <div className="text-secondary">↑ {fmtRate(c.tx_bps ?? null)}</div>
                        </td>
                        <td>
                          <div className="progressbg">
                            <div
                              className="progress progressbg-progress"
                              role="progressbar"
                              aria-valuenow={pct}
                              aria-valuemin={0}
                              aria-valuemax={100}
                            >
                              <div
                                className="progress-bar bg-primary-lt"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                            <div className="progressbg-text font-mono-num small">
                              {fmtBytes(total)}
                            </div>
                            <div className="progressbg-value font-mono-num small text-secondary">
                              {c.conns ? `${c.conns} conn` : ""}
                            </div>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="col-lg-6">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconServer size={18} className="text-primary" />
              核心服务与远控
            </h3>
            {addons.length > 0 && (
              <div className="btn-list">
                <button
                  type="button"
                  className="btn btn-sm btn-outline-primary"
                  disabled={allAddonOn || busy !== ""}
                  onClick={() =>
                    runAction("addon_on", async () => {
                      await api("addon_op", { addon_action: "enable" });
                      await onRefresh();
                    })
                  }
                >
                  启用附加
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-danger"
                  disabled={!anyAddonOn || busy !== ""}
                  onClick={() =>
                    runAction("addon_off", async () => {
                      await api("addon_op", { addon_action: "disable" });
                      await onRefresh();
                    })
                  }
                >
                  停用附加
                </button>
              </div>
            )}
          </div>
          <div className="list-group list-group-flush">
            <div className="list-group-item d-flex align-items-center justify-content-between gap-2">
              <div>
                <div className="fw-medium">IPv4 内核转发</div>
                <div className="text-secondary small">net.ipv4.ip_forward</div>
              </div>
              <span className={`status status-lite ${status.forwarding ? "status-green" : "status-yellow"}`}>
                <span className="status-dot" />
                {status.forwarding ? "已启用" : "已关闭"}
              </span>
            </div>

            <div className="list-group-item d-flex align-items-center justify-content-between gap-2">
              <div>
                <div className="fw-medium">IPv6 内核转发</div>
                <div className="text-secondary small">
                  net.ipv6.conf.all.forwarding
                  {ipv6On && status.plan.Config.ipv6?.lan?.mode === "disabled" ? " · 仅本机模式" : ""}
                </div>
              </div>
              <span
                className={`status status-lite ${
                  status.forwarding6
                    ? "status-green"
                    : ipv6On && status.plan.Config.ipv6?.lan?.mode === "disabled"
                      ? "status-azure"
                      : ipv6On
                        ? "status-yellow"
                        : "status-secondary"
                }`}
              >
                <span className="status-dot" />
                {status.forwarding6
                  ? "已启用"
                  : ipv6On && status.plan.Config.ipv6?.lan?.mode === "disabled"
                    ? "仅本机"
                    : ipv6On
                      ? "已关闭"
                      : "未启用"}
              </span>
            </div>

            {ipv6On && (
              <div className="list-group-item d-flex align-items-center justify-content-between gap-2">
                <div className="min-w-0">
                  <div className="fw-medium">DHCPv6-PD 客户端 (dhcp6c)</div>
                  <div className="text-secondary small font-mono-num text-truncate">
                    {ipv6?.pd_prefix
                      ? `PD ${pdSummary}${ipv6.last_event ? ` · ${ipv6.last_event}` : ""}`
                      : ipv6?.no_pd_warning
                        ? "上游未委派 PD 前缀"
                        : ipv6?.wan_mode === "static"
                          ? "静态 IPv6 模式（无需 dhcp6c）"
                          : ipv6?.last_event || "linux-router-kit-dhcp6c"}
                  </div>
                </div>
                <span
                  className={`status status-lite flex-shrink-0 ${
                    ipv6?.dhcp6c_active
                      ? ipv6.no_pd_warning
                        ? "status-yellow"
                        : "status-green"
                      : ipv6?.wan_mode === "static"
                        ? "status-secondary"
                        : "status-yellow"
                  }`}
                >
                  <span className="status-dot" />
                  {ipv6?.dhcp6c_active
                    ? ipv6.no_pd_warning
                      ? "无 PD"
                      : "运行中"
                    : ipv6?.wan_mode === "static"
                      ? "静态"
                      : "已停止"}
                </span>
              </div>
            )}

            <div className="list-group-item d-flex align-items-center justify-content-between gap-2">
              <div>
                <div className="fw-medium">DHCP / DNS 服务</div>
                <div className="text-secondary small">dnsmasq · {lan.address_cidr}</div>
              </div>
              <span className={`status status-lite ${status.dns ? "status-green" : "status-yellow"}`}>
                <span className="status-dot" />
                {status.dns ? "运行中" : "已停止"}
              </span>
            </div>

            <div className="list-group-item d-flex align-items-center justify-content-between gap-2">
              <div>
                <div className="fw-medium">DAE 透明代理</div>
                <div className="text-secondary small">{daeMode}</div>
              </div>
              <span
                className={`status status-lite ${
                  status.dae
                    ? "status-green"
                    : status.plan.Proxy || status.plan.custom_dae
                      ? "status-red"
                      : "status-secondary"
                }`}
              >
                <span className="status-dot" />
                {status.dae
                  ? "运行中"
                  : status.plan.Proxy || status.plan.custom_dae
                    ? "异常停止"
                    : "未启用"}
              </span>
            </div>

            {addons.map((a) => (
              <div
                key={a.name}
                className="list-group-item d-flex align-items-center justify-content-between gap-2"
              >
                <div>
                  <div className="fw-medium">
                    {a.name.replace("linux-router-kit-", "").replace(".service", "")}
                  </div>
                  <div className="text-secondary small">
                    {a.enabled ? "开机自启" : "手动启停"}
                  </div>
                </div>
                <span
                  className={`status status-lite ${
                    a.active ? "status-green" : a.enabled ? "status-yellow" : "status-secondary"
                  }`}
                >
                  <span className="status-dot" />
                  {a.active ? "运行中" : "已停止"}
                </span>
              </div>
            ))}

            {/* Tailscale Summary Row */}
            <div className="list-group-item">
              <div className="d-flex align-items-center justify-content-between flex-wrap gap-2">
                <div className="d-flex align-items-center gap-2 min-w-0">
                  <span className="avatar avatar-sm bg-azure-lt">
                    <IconShieldCheck size={17} />
                  </span>
                  <div className="min-w-0">
                    <div className="fw-medium d-flex align-items-center flex-wrap gap-2">
                      <span>Tailscale 异地组网</span>
                      <span
                        className={`status status-lite ${
                          !ts.installed
                            ? "status-secondary"
                            : ts.unit_active
                              ? "status-green"
                              : "status-yellow"
                        }`}
                      >
                        <span className="status-dot" />
                        {!ts.installed
                          ? "未安装"
                          : ts.unit_active
                            ? ts.backend_state || "运行中"
                            : "已停用"}
                      </span>
                      {ts.dual_stack_direct && (
                        <span className="badge bg-azure-lt" style={{ fontSize: "0.68rem" }}>
                          41641 IPv4/IPv6 双栈直连
                        </span>
                      )}
                    </div>
                    <div className="text-secondary small font-mono-num text-truncate">
                      {!ts.installed
                        ? "SSH 执行 sudo router-kit tailscale install"
                        : ts.tailscale_ips?.length
                          ? `${ts.tailscale_ips.join(", ")}${ts.relay ? " · DERP " + ts.relay : " · 直连优先"}${
                              ts.dual_stack_direct
                                ? " · 双栈 41641"
                                : ts.udp_41641_open
                                  ? " · 41641 已放行"
                                  : ""
                            }${
                              typeof ts.direct_peer_count === "number" && ts.direct_peer_count > 0
                                ? ` · 直连 ${ts.direct_peer_count}${
                                    typeof ts.ipv6_peer_count === "number" && ts.ipv6_peer_count > 0
                                      ? ` (IPv6 ${ts.ipv6_peer_count})`
                                      : ""
                                  }`
                                : ""
                            }`
                          : ts.dns_name || "待登录授权"}
                    </div>
                  </div>
                </div>

                {ts.installed && (
                  <div className="btn-list flex-nowrap">
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-primary"
                      disabled={Boolean(ts.config_enabled && ts.unit_active) || busy !== ""}
                      onClick={() =>
                        runAction("ts_on", async () => {
                          await api("tailscale_op", { ts_action: "enable" });
                          await onRefresh();
                        })
                      }
                    >
                      启用
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-danger"
                      disabled={Boolean(!ts.config_enabled && !ts.unit_active) || busy !== ""}
                      onClick={() =>
                        runAction("ts_off", async () => {
                          await api("tailscale_op", { ts_action: "disable" });
                          await onRefresh();
                        })
                      }
                    >
                      停用
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-outline-secondary"
                      disabled={!ts.unit_active || busy !== ""}
                      onClick={() =>
                        runAction("ts_sync", async () => {
                          await api("tailscale_op", { ts_action: "sync" });
                          await onRefresh();
                        })
                      }
                    >
                      同步
                    </button>
                  </div>
                )}
              </div>
              {ts.auth_url && (
                <div className="small mt-2">
                  待授权登录：
                  <a href={ts.auth_url} target="_blank" rel="noopener noreferrer">
                    {ts.auth_url}
                  </a>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
