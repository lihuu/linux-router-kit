import { useState } from "react";
import {
  IconBug,
  IconCheck,
  IconCopy,
  IconFileText,
  IconNetwork,
  IconRadar2,
  IconRoute,
  IconShieldCheck,
  IconWorldBolt,
} from "@tabler/icons-react";
import { api } from "../api/client";
import { copyText } from "../lib/format";
import type { IPv6NeighborEntry, ServiceStatus } from "../types";

type ActiveTool =
  | "ping"
  | "dig"
  | "ping6"
  | "dig6"
  | "rules"
  | "logs"
  | "dhcp6c_logs"
  | "links"
  | "routes6"
  | "ndp"
  | "capture";

export function DiagPage({
  links,
  routes6Live,
  ipv6Neighbors = [],
  ipv6Enabled = false,
  services = [],
  serviceInventoryWarning,
  onNotice,
}: {
  links?: string;
  routes6Live?: string;
  ipv6Neighbors?: IPv6NeighborEntry[];
  ipv6Enabled?: boolean;
  services?: ServiceStatus[];
  serviceInventoryWarning?: string;
  onNotice: (msg: string) => void;
}) {
  const [host, setHost] = useState("");
  const [output, setOutput] = useState("选择诊断工具或输入目标后查看结果");
  const [activeTool, setActiveTool] = useState<ActiveTool>("rules");
  const [busy, setBusy] = useState(false);
  const [copiedKey, setCopiedKey] = useState("");

  const runDiag = async (mode: "ping" | "dig" | "ping6" | "dig6") => {
    setActiveTool(mode);
    setBusy(true);
    setOutput("诊断执行中，请稍候…");
    onNotice("");
    try {
      const res = await api<unknown>("diag", { diag_mode: mode, diag_host: host.trim() });
      setOutput(typeof res === "string" ? res : JSON.stringify(res, null, 2));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onNotice(msg);
      setOutput(msg);
    } finally {
      setBusy(false);
    }
  };

  const runQuick = async (action: "rules" | "logs" | "capture") => {
    setActiveTool(action);
    setBusy(true);
    setOutput("正在采集，请稍候…");
    onNotice("");
    try {
      const res = await api<unknown>(action);
      setOutput(typeof res === "string" ? res : JSON.stringify(res, null, 2));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onNotice(msg);
      setOutput(msg);
    } finally {
      setBusy(false);
    }
  };

  const runDHCP6CLogs = async () => {
    setActiveTool("dhcp6c_logs");
    setBusy(true);
    setOutput("正在读取 dhcp6c 日志，请稍候…");
    onNotice("");
    try {
      const res = await api<{ logs?: string }>("dhcp6c_logs");
      setOutput(res?.logs?.trim() ? res.logs : "暂无 dhcp6c 服务日志");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onNotice(msg);
      setOutput(msg);
    } finally {
      setBusy(false);
    }
  };

  const runServiceLogs = async (unit: string) => {
    setActiveTool("logs");
    setBusy(true);
    setOutput(`正在读取 ${unit} 脱敏日志，请稍候…`);
    onNotice("");
    try {
      const res = await api<{ logs?: string }>("service_logs", { service_unit: unit });
      setOutput(res?.logs?.trim() ? res.logs : `暂无 ${unit} 服务日志`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onNotice(msg);
      setOutput(msg);
    } finally {
      setBusy(false);
    }
  };

  const serviceBadge = (state?: string) => {
    switch (state) {
      case "active":
      case "healthy":
      case "enabled":
        return "bg-green-lt";
      case "failed":
      case "local-fault":
      case "process-down":
        return "bg-red-lt";
      case "waiting-dependency":
      case "restricted":
      case "degraded-ordinary-only":
      case "upstream-down":
        return "bg-yellow-lt";
      default:
        return "bg-secondary-lt";
    }
  };

  const showLinks = () => {
    setActiveTool("links");
    setOutput(links || "暂无接口信息");
  };

  const showRoutes6 = () => {
    setActiveTool("routes6");
    setOutput(routes6Live?.trim() ? routes6Live : "暂无 IPv6 路由表记录");
  };

  const showNDP = () => {
    setActiveTool("ndp");
  };

  const handleCopySuffix = async (key: string, suffix: string) => {
    const ok = await copyText(suffix);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? "" : prev));
      }, 1800);
    } else {
      onNotice(`复制失败，请手动复制：${suffix}`);
    }
  };

  return (
    <div className="row row-cards g-3">
      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconBug size={18} className="text-primary" />
              连通性与双栈 DNS / FakeIP 诊断
            </h3>
            <span className={`badge ${ipv6Enabled ? "bg-azure-lt" : "bg-secondary-lt"}`}>
              {ipv6Enabled ? "IPv4 / IPv6 双栈模式" : "IPv4 单栈模式"}
            </span>
          </div>
          <div className="card-body">
            <div className="row g-2 align-items-end">
              <div className="col-lg-4">
                <label className="form-label">目标域名或 IPv4 / IPv6 地址</label>
                <input
                  className="form-control font-mono-num"
                  placeholder="accounts.google.com、223.5.5.5 或 2400:3200::1"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </div>
              <div className="col-6 col-lg-2">
                <button
                  type="button"
                  className="btn btn-primary w-100"
                  disabled={busy}
                  onClick={() => runDiag("ping")}
                >
                  Ping (IPv4)
                </button>
              </div>
              <div className="col-6 col-lg-2">
                <button
                  type="button"
                  className="btn btn-outline-primary w-100"
                  disabled={busy}
                  onClick={() => runDiag("dig")}
                >
                  DNS A (dig)
                </button>
              </div>
              <div className="col-6 col-lg-2">
                <button
                  type="button"
                  className="btn btn-azure w-100"
                  disabled={busy}
                  onClick={() => runDiag("ping6")}
                >
                  Ping6 (IPv6)
                </button>
              </div>
              <div className="col-6 col-lg-2">
                <button
                  type="button"
                  className="btn btn-outline-azure w-100"
                  disabled={busy}
                  onClick={() => runDiag("dig6")}
                >
                  DNS AAAA
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title m-0">系统检查与抓包</h3>
            <div className="nav nav-segmented nav-sm flex-wrap" role="tablist">
              <button
                type="button"
                className={`nav-link${activeTool === "rules" ? " active" : ""}`}
                disabled={busy}
                onClick={() => runQuick("rules")}
              >
                <IconShieldCheck size={14} className="me-1" /> nftables 规则
              </button>
              <button
                type="button"
                className={`nav-link${activeTool === "logs" ? " active" : ""}`}
                disabled={busy}
                onClick={() => runQuick("logs")}
              >
                <IconFileText size={14} className="me-1" /> 服务日志
              </button>
              <button
                type="button"
                className={`nav-link${activeTool === "dhcp6c_logs" ? " active" : ""}`}
                disabled={busy}
                onClick={runDHCP6CLogs}
              >
                <IconWorldBolt size={14} className="me-1" /> dhcp6c 日志
              </button>
              <button
                type="button"
                className={`nav-link${activeTool === "links" ? " active" : ""}`}
                onClick={showLinks}
              >
                <IconNetwork size={14} className="me-1" /> 接口地址
              </button>
              <button
                type="button"
                className={`nav-link${activeTool === "routes6" ? " active" : ""}`}
                onClick={showRoutes6}
              >
                <IconRoute size={14} className="me-1" /> IPv6 路由表
              </button>
              <button
                type="button"
                className={`nav-link${activeTool === "ndp" ? " active" : ""}`}
                onClick={showNDP}
              >
                <IconNetwork size={14} className="me-1" /> NDP 邻居表 ({ipv6Neighbors.length})
              </button>
              <button
                type="button"
                className={`nav-link${activeTool === "capture" ? " active" : ""}`}
                disabled={busy}
                onClick={() => runQuick("capture")}
              >
                <IconRadar2 size={14} className="me-1" /> LAN ICMP (4s)
              </button>
            </div>
          </div>

          {activeTool === "ndp" ? (
            !ipv6Neighbors.length ? (
              <div className="card-body">
                <div className="empty py-3">
                  <p className="empty-title">暂无 IPv6 NDP 邻居记录</p>
                  <p className="empty-subtitle text-secondary small">
                    {ipv6Enabled
                      ? "内网设备与路由器产生 IPv6 流量后会在此显示。"
                      : "当前未启用 IPv6 双栈。"}
                  </p>
                </div>
              </div>
            ) : (
              <div className="table-responsive">
                <table className="table table-vcenter card-table table-hover">
                  <thead>
                    <tr>
                      <th>IPv6 地址</th>
                      <th>作用域</th>
                      <th>MAC</th>
                      <th>接口</th>
                      <th>状态</th>
                      <th>接口后缀</th>
                      <th className="w-1">复制</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ipv6Neighbors.map((n, idx) => {
                      const rowKey = `diag-ndp-${n.ip}-${idx}`;
                      const scope = n.is_global
                        ? { cls: "bg-green-lt", label: "公网 GUA" }
                        : n.is_ula
                          ? { cls: "bg-purple-lt", label: "ULA" }
                          : { cls: "bg-secondary-lt", label: "链路本地" };
                      return (
                        <tr key={rowKey}>
                          <td className="font-mono-num small fw-medium">{n.ip}</td>
                          <td>
                            <span className={`badge ${scope.cls}`}>{scope.label}</span>
                          </td>
                          <td className="font-mono-num small text-secondary">{n.mac || "—"}</td>
                          <td className="font-mono-num small text-secondary">{n.dev || "—"}</td>
                          <td>
                            <span className="badge bg-secondary-lt font-mono-num">
                              {n.state || "—"}
                            </span>
                          </td>
                          <td className="font-mono-num small">{n.suffix || "—"}</td>
                          <td>
                            {n.suffix && (
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-secondary"
                                onClick={() => handleCopySuffix(rowKey, n.suffix!)}
                              >
                                {copiedKey === rowKey ? (
                                  <IconCheck size={14} />
                                ) : (
                                  <IconCopy size={14} />
                                )}
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          ) : (
            <div className="card-body">
              <pre className="lrk-pre" style={{ maxHeight: 480 }}>
                {output}
              </pre>
            </div>
          )}
        </div>
      </div>

      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title m-0">服务清单与依赖（只读）</h3>
            <span className="badge bg-secondary-lt">{services.length} 个实例</span>
          </div>
          {serviceInventoryWarning && (
            <div className="card-body py-2 border-bottom">
              <div className="alert alert-warning mb-0 py-2 small">{serviceInventoryWarning}</div>
            </div>
          )}
          {!services.length ? (
            <div className="card-body">
              <div className="text-secondary small">暂无服务清单数据</div>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="table table-vcenter card-table table-hover">
                <thead>
                  <tr>
                    <th>单元</th>
                    <th>归属</th>
                    <th>期望 / 运行 / 功能</th>
                    <th>依赖与使用者</th>
                    <th>影响范围</th>
                    <th className="w-1">日志</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((s) => (
                    <tr key={s.unit}>
                      <td>
                        <div className="font-mono-num small fw-medium">{s.unit}</div>
                        <div className="text-secondary small">{s.kind} · {s.source}</div>
                      </td>
                      <td>
                        <span className={`badge ${s.ownership === "unmanaged" ? "bg-yellow-lt" : "bg-secondary-lt"}`}>
                          {s.ownership}
                        </span>
                      </td>
                      <td>
                        <div className="d-flex flex-wrap gap-1">
                          <span className={`badge ${serviceBadge(s.desired_state)}`}>{s.desired_state}</span>
                          <span className={`badge ${serviceBadge(s.observed_state)}`}>{s.observed_state}</span>
                          <span className={`badge ${serviceBadge(s.health?.state || s.function_state)}`}>
                            {s.health?.state || s.function_state}
                          </span>
                          {s.degraded_mode && s.degraded_mode !== "healthy" && s.degraded_mode !== "none" && (
                            <span className={`badge ${serviceBadge(s.degraded_mode)}`}>{s.degraded_mode}</span>
                          )}
                        </div>
                        {s.last_result && s.last_result !== "success" && (
                          <div className="text-danger small font-mono-num mt-1">
                            result={s.last_result}{s.last_exit_code ? ` (${s.last_exit_code})` : ""}
                          </div>
                        )}
                      </td>
                      <td className="small text-secondary">
                        {s.dependencies && s.dependencies.length > 0 && (
                          <div>依赖: {s.dependencies.join(", ")}</div>
                        )}
                        {s.consumers && s.consumers.length > 0 && (
                          <div>使用: {s.consumers.map((c) => `${c.name}(${c.state})`).join(", ")}</div>
                        )}
                        {!s.dependencies?.length && !s.consumers?.length && "—"}
                      </td>
                      <td className="small text-secondary">
                        <div>{s.impact || "—"}</div>
                        {s.reason && <div className="text-warning">{s.reason}</div>}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-outline-secondary"
                          disabled={busy}
                          onClick={() => runServiceLogs(s.unit)}
                        >
                          日志
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
