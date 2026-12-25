import { useMemo, useState } from "react";
import {
  IconActivity,
  IconArrowsLeftRight,
  IconDeviceDesktop,
  IconPin,
  IconRefresh,
  IconSearch,
} from "@tabler/icons-react";
import { BandwidthChart } from "../components/BandwidthChart";
import { fmtBytes, fmtExpiry, fmtRate } from "../lib/format";
import type { ClientTraffic, TrafficPayload } from "../types";

const SRC_LABEL: Record<string, string> = {
  static: "静态绑定",
  dhcp: "动态租约",
  arp: "静态 IP (ARP)",
  traffic: "已转发流量",
};

function clientKey(c: ClientTraffic): string {
  return (c.mac || "").toLowerCase() || c.ip;
}

function clientStackBytes(
  c: ClientTraffic,
  mode: "all" | "v4" | "v6",
): { rx: number; tx: number } {
  const v6Rx = c.ipv6_rx_bytes || 0;
  const v6Tx = c.ipv6_tx_bytes || 0;
  const hasBreakdown =
    typeof c.ipv4_rx_bytes === "number" ||
    typeof c.ipv4_tx_bytes === "number" ||
    typeof c.ipv6_rx_bytes === "number" ||
    typeof c.ipv6_tx_bytes === "number";
  const v4Rx = hasBreakdown ? c.ipv4_rx_bytes || 0 : c.rx_bytes;
  const v4Tx = hasBreakdown ? c.ipv4_tx_bytes || 0 : c.tx_bytes;
  if (mode === "v4") return { rx: v4Rx, tx: v4Tx };
  if (mode === "v6") return { rx: v6Rx, tx: v6Tx };
  return { rx: c.rx_bytes, tx: c.tx_bytes };
}

export function TrafficPage({
  traffic,
  prevTraffic,
  autoRefresh,
  onToggleAuto,
  onRefresh,
  onPrefillLease,
  onPrefillForward,
}: {
  traffic: TrafficPayload | null;
  prevTraffic: TrafficPayload | null;
  autoRefresh: boolean;
  onToggleAuto: (on: boolean) => void;
  onRefresh: () => void;
  onPrefillLease: (c: ClientTraffic) => void;
  onPrefillForward: (c: ClientTraffic) => void;
}) {
  const [bwIf, setBwIf] = useState<"wan" | "lan">("wan");
  const [bwWin, setBwWin] = useState<"2s" | "1m">("2s");
  const [source, setSource] = useState<string>("all");
  const [stackFilter, setStackFilter] = useState<"all" | "v4" | "v6">("all");
  const [query, setQuery] = useState("");
  const [sortMode, setSortMode] = useState<"total" | "rxrate" | "conns" | "ip">("total");

  const dtSec = traffic && prevTraffic ? (traffic.ts_ms - prevTraffic.ts_ms) / 1000 : 0;

  const ifaceRows = useMemo(() => {
    const prevMap = new Map((prevTraffic?.interfaces || []).map((f) => [f.name, f]));
    return (traffic?.interfaces || []).map((f) => {
      let rxRate: number | null = typeof f.rx_bps === "number" ? f.rx_bps : null;
      let txRate: number | null = typeof f.tx_bps === "number" ? f.tx_bps : null;
      const prev = prevMap.get(f.name);
      if (rxRate === null && dtSec > 0.2 && prev) {
        if (f.rx_bytes >= prev.rx_bytes) rxRate = (f.rx_bytes - prev.rx_bytes) / dtSec;
        if (f.tx_bytes >= prev.tx_bytes) txRate = (f.tx_bytes - prev.tx_bytes) / dtSec;
      }
      return { ...f, rxRate, txRate };
    });
  }, [traffic, prevTraffic, dtSec]);

  const hasAnyIPv6 = useMemo(
    () =>
      (traffic?.clients || []).some(
        (c) =>
          (c.ipv6_rx_bytes || 0) + (c.ipv6_tx_bytes || 0) > 0 ||
          (c.ipv6_addrs?.length || 0) > 0,
      ),
    [traffic],
  );

  const clients = useMemo(() => {
    const all = traffic?.clients || [];
    const prevMap = new Map((prevTraffic?.clients || []).map((c) => [clientKey(c), c]));
    const q = query.trim().toLowerCase();
    const list = all
      .filter((c) => {
        if (source !== "all" && c.source !== source) return false;
        if (stackFilter === "v6") {
          const hasV6 =
            (c.ipv6_rx_bytes || 0) + (c.ipv6_tx_bytes || 0) > 0 ||
            (c.ipv6_addrs?.length || 0) > 0;
          if (!hasV6) return false;
        } else if (stackFilter === "v4") {
          const v4 = clientStackBytes(c, "v4");
          if (v4.rx + v4.tx === 0 && c.ip.includes(":")) return false;
        }
        if (!q) return true;
        return (
          (c.name || "").toLowerCase().includes(q) ||
          (c.ip || "").toLowerCase().includes(q) ||
          (c.mac || "").toLowerCase().includes(q) ||
          (c.ipv6_addrs || []).some((addr) => addr.toLowerCase().includes(q))
        );
      })
      .map((c) => {
        let rxRate: number | null = typeof c.rx_bps === "number" ? c.rx_bps : null;
        let txRate: number | null = typeof c.tx_bps === "number" ? c.tx_bps : null;
        const prev = prevMap.get(clientKey(c));
        if (rxRate === null && dtSec > 0.2 && prev) {
          if (c.rx_bytes >= prev.rx_bytes) rxRate = (c.rx_bytes - prev.rx_bytes) / dtSec;
          if (c.tx_bytes >= prev.tx_bytes) txRate = (c.tx_bytes - prev.tx_bytes) / dtSec;
        }
        const shown = clientStackBytes(c, stackFilter);
        return { ...c, rxRate, txRate, shownRx: shown.rx, shownTx: shown.tx };
      });

    if (sortMode === "total") {
      list.sort((a, b) => b.shownRx + b.shownTx - (a.shownRx + a.shownTx));
    } else if (sortMode === "rxrate") {
      list.sort((a, b) => (b.rxRate || 0) - (a.rxRate || 0));
    } else if (sortMode === "conns") {
      list.sort((a, b) => (b.conns || 0) - (a.conns || 0));
    } else if (sortMode === "ip") {
      list.sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
    }
    return list;
  }, [traffic, prevTraffic, dtSec, source, stackFilter, query, sortMode]);

  const maxClientBytes = Math.max(
    1,
    ...clients.map((c) => c.shownRx + c.shownTx),
  );
  const ct = traffic?.conntrack;
  const ctPct = ct?.available && ct?.max ? Math.min(100, Math.round((ct.count / ct.max) * 100)) : 0;
  const totalClients = (traffic?.clients || []).length;
  const totalTcpConns = (traffic?.clients || []).reduce((sum, c) => sum + (c.tcp_conns || 0), 0);
  const totalUdpConns = (traffic?.clients || []).reduce((sum, c) => sum + (c.udp_conns || 0), 0);

  return (
    <div className="row row-deck row-cards g-3">
      {/* 8/4 Top Row: Bandwidth Chart + Conntrack/Interfaces */}
      <div className="col-lg-8">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconActivity size={18} className="text-primary" />
              实时带宽趋势
            </h3>
            <div className="d-flex align-items-center gap-2 flex-wrap">
              <div className="nav nav-segmented nav-sm" role="tablist">
                <button
                  type="button"
                  className={`nav-link${bwIf === "wan" ? " active" : ""}`}
                  onClick={() => setBwIf("wan")}
                >
                  WAN
                </button>
                <button
                  type="button"
                  className={`nav-link${bwIf === "lan" ? " active" : ""}`}
                  onClick={() => setBwIf("lan")}
                >
                  LAN
                </button>
              </div>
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
            </div>
          </div>
          <div className="card-body d-flex flex-column">
            <BandwidthChart data={traffic} winMode={bwWin} ifMode={bwIf} />
          </div>
        </div>
      </div>

      <div className="col-lg-4">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between">
            <h3 className="card-title m-0">连接跟踪与网口</h3>
            <div className="d-flex align-items-center gap-2">
              <span className="badge bg-secondary-lt font-mono-num">
                {ifaceRows.length} 口
              </span>
              <button
                type="button"
                className="btn btn-icon btn-sm btn-ghost-secondary"
                title="立即刷新"
                aria-label="立即刷新"
                onClick={onRefresh}
              >
                <IconRefresh size={16} />
              </button>
            </div>
          </div>
          <div className="card-body pb-3 flex-grow-0">
            <div className="subheader mb-1">Conntrack 活跃连接</div>
            <div className="d-flex align-items-baseline gap-2 mb-2">
              <span className="h1 mb-0 font-mono-num">
                {ct?.available ? ct.count.toLocaleString() : "不可用"}
              </span>
              {ct?.available && ct.max > 0 && (
                <span className="text-secondary small font-mono-num">
                  / {ct.max.toLocaleString()} ({ctPct}%)
                </span>
              )}
            </div>
            <div className="progress progress-sm mb-3">
              <div
                className={`progress-bar ${ctPct >= 80 ? "bg-warning" : "bg-primary"}`}
                style={{ width: `${Math.max(ctPct, ct?.available ? 3 : 0)}%` }}
              />
            </div>

            <div className="row g-2 mb-3">
              <div className="col-6">
                <div className="rounded bg-body-tertiary px-2 py-2">
                  <div className="text-secondary" style={{ fontSize: "0.7rem" }}>
                    TCP / UDP
                  </div>
                  <div className="font-mono-num fw-semibold small">
                    {totalTcpConns} / {totalUdpConns}
                  </div>
                </div>
              </div>
              <div className="col-6">
                <div className="rounded bg-body-tertiary px-2 py-2">
                  <div className="text-secondary" style={{ fontSize: "0.7rem" }}>
                    活跃终端
                  </div>
                  <div className="font-mono-num fw-semibold small">
                    {totalClients} 台
                  </div>
                </div>
              </div>
            </div>

            <label className="form-check form-switch m-0">
              <input
                className="form-check-input"
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => onToggleAuto(e.target.checked)}
              />
              <span className="form-check-label small">每 3 秒自动刷新</span>
            </label>
          </div>

          <div className="list-group list-group-flush border-top lrk-iface-scroll">
            {!ifaceRows.length ? (
              <div className="list-group-item text-secondary small">无接口统计</div>
            ) : (
              ifaceRows.map((f) => (
                <div key={f.name} className="list-group-item py-2">
                  <div className="d-flex align-items-center justify-content-between">
                    <strong className="font-mono-num small">{f.name}</strong>
                    <span className="font-mono-num small">
                      <span className="text-primary">↓ {fmtRate(f.rxRate)}</span>
                      <span className="text-secondary mx-1">/</span>
                      <span className="text-orange">↑ {fmtRate(f.txRate)}</span>
                    </span>
                  </div>
                  <div className="text-secondary font-mono-num" style={{ fontSize: "0.72rem" }}>
                    累计接收 {fmtBytes(f.rx_bytes)} · 发送 {fmtBytes(f.tx_bytes)}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* LAN Clients Table */}
      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconDeviceDesktop size={18} className="text-primary" />
              局域网终端流量
            </h3>
            <span className="badge bg-secondary-lt font-mono-num">
              {clients.length} / {(traffic?.clients || []).length} 台
            </span>
          </div>
          <div className="card-body border-bottom py-2">
            <div className="d-flex flex-wrap gap-2 align-items-center">
              <div className="input-icon" style={{ minWidth: 220, flex: "1 1 240px", maxWidth: 320 }}>
                <span className="input-icon-addon">
                  <IconSearch size={15} />
                </span>
                <input
                  className="form-control form-control-sm"
                  placeholder="搜索设备名、IP 或 MAC…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>

              <div className="nav nav-segmented nav-sm" role="tablist">
                {[
                  { id: "all", label: "全部" },
                  { id: "static", label: "静态绑定" },
                  { id: "dhcp", label: "动态租约" },
                  { id: "arp", label: "仅 ARP" },
                ].map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    className={`nav-link${source === opt.id ? " active" : ""}`}
                    onClick={() => setSource(opt.id)}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              {hasAnyIPv6 && (
                <div className="btn-group btn-group-sm" role="group" aria-label="协议栈筛选">
                  {[
                    { id: "all" as const, label: "全部" },
                    { id: "v4" as const, label: "IPv4" },
                    { id: "v6" as const, label: "IPv6" },
                  ].map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      className={`btn ${
                        stackFilter === opt.id ? "btn-primary" : "btn-outline-secondary"
                      }`}
                      onClick={() => setStackFilter(opt.id)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              )}

              <select
                className="form-select form-select-sm ms-auto"
                style={{ width: "auto" }}
                value={sortMode}
                onChange={(e) => setSortMode(e.target.value as typeof sortMode)}
              >
                <option value="total">按总流量降序</option>
                <option value="rxrate">按实时下载降序</option>
                <option value="conns">按活跃连接降序</option>
                <option value="ip">按 IP 升序</option>
              </select>
            </div>
          </div>

          {!clients.length ? (
            <div className="card-body">
              <div className="empty py-4">
                <p className="empty-title">没有匹配的终端记录</p>
              </div>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="table table-vcenter card-table table-hover">
                <thead>
                  <tr>
                    <th>设备</th>
                    <th>来源 / 状态</th>
                    <th>活跃连接</th>
                    <th>实时速率</th>
                    <th style={{ minWidth: 180 }}>累计流量占比</th>
                    <th className="w-1">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.map((c) => {
                    const total = c.shownRx + c.shownTx;
                    const pct = Math.max(4, Math.round((total / maxClientBytes) * 100));
                    const v4 = clientStackBytes(c, "v4");
                    const v6 = clientStackBytes(c, "v6");
                    const hasV6Bytes = v6.rx + v6.tx > 0;
                    const v6Addrs = c.ipv6_addrs || [];
                    let stTxt = SRC_LABEL[c.source] || c.source;
                    if (c.source === "dhcp" && c.expiry) stTxt += ` · 剩 ${fmtExpiry(c.expiry)}`;
                    else if (c.neigh_state) stTxt += ` · ${c.neigh_state}`;
                    const statusCls =
                      c.neigh_state === "REACHABLE" || c.source === "static"
                        ? "status-green"
                        : c.source === "dhcp"
                          ? "status-yellow"
                          : "status-secondary";
                    const init = (c.name || c.ip).slice(0, 1).toUpperCase();
                    return (
                      <tr key={clientKey(c)}>
                        <td>
                          <div className="d-flex align-items-center gap-2">
                            <span
                              className={`avatar avatar-sm ${
                                c.source === "static" ? "bg-primary-lt" : "bg-teal-lt"
                              }`}
                            >
                              {init}
                            </span>
                            <div>
                              <div className="fw-medium d-flex align-items-center gap-1 flex-wrap">
                                <span>{c.name || "未命名设备"}</span>
                                {v6Addrs.length > 0 && (
                                  <span
                                    className="badge bg-azure-lt font-mono-num"
                                    style={{ fontSize: "0.65rem" }}
                                    title={v6Addrs.join("\n")}
                                  >
                                    IPv6{v6Addrs.length > 1 ? ` ×${v6Addrs.length}` : ""}
                                  </span>
                                )}
                              </div>
                              <div className="text-secondary small font-mono-num">
                                {c.ip} {c.mac ? `· ${c.mac}` : ""}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className={`status status-lite ${statusCls}`}>
                            <span className="status-dot" />
                            {stTxt}
                          </span>
                        </td>
                        <td className="font-mono-num small">
                          {c.conns && c.conns > 0 ? (
                            <div>
                              <div className="fw-semibold">{c.conns}</div>
                              <div className="text-secondary">
                                T:{c.tcp_conns || 0} U:{c.udp_conns || 0}
                              </div>
                            </div>
                          ) : (
                            "0"
                          )}
                        </td>
                        <td className="font-mono-num small text-nowrap">
                          {c.rxRate !== null ? (
                            <>
                              <div className="text-primary">↓ {fmtRate(c.rxRate)}</div>
                              <div className="text-orange">↑ {fmtRate(c.txRate)}</div>
                            </>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td>
                          <div className="progressbg">
                            <div className="progress progressbg-progress">
                              <div
                                className={`progress-bar ${
                                  stackFilter === "v6" ? "bg-azure-lt" : "bg-primary-lt"
                                }`}
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                            <div className="progressbg-text font-mono-num small">
                              ↓ {fmtBytes(c.shownRx)} / ↑ {fmtBytes(c.shownTx)}
                            </div>
                          </div>
                          {stackFilter === "all" && hasV6Bytes && (
                            <div
                              className="text-secondary font-mono-num mt-1"
                              style={{ fontSize: "0.7rem" }}
                            >
                              v4 ↓{fmtBytes(v4.rx)} ↑{fmtBytes(v4.tx)} · v6 ↓{fmtBytes(v6.rx)} ↑{fmtBytes(v6.tx)}
                            </div>
                          )}
                        </td>
                        <td>
                          <div className="btn-list flex-nowrap">
                            {c.source !== "static" && c.mac && (
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-secondary"
                                onClick={() => onPrefillLease(c)}
                              >
                                <IconPin size={13} className="me-1" /> 固定
                              </button>
                            )}
                            {!c.ip.includes(":") && (
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-primary"
                                onClick={() => onPrefillForward(c)}
                              >
                                <IconArrowsLeftRight size={13} className="me-1" /> 映射
                              </button>
                            )}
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
    </div>
  );
}
