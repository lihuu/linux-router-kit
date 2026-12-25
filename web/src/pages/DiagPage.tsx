import { useState } from "react";
import {
  IconBug,
  IconCheck,
  IconCopy,
  IconDownload,
  IconFileText,
  IconNetwork,
  IconRadar2,
  IconRoute,
  IconShieldCheck,
  IconWorldBolt,
} from "@tabler/icons-react";
import { api } from "../api/client";
import { copyText, fmtBytes } from "../lib/format";
import type { IPv6NeighborEntry, PCAPCapturePayload, ServiceStatus } from "../types";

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
  const [pcapIface, setPcapIface] = useState<"lan" | "wan" | "wan_phys">("lan");
  const [pcapProto, setPcapProto] = useState<"all" | "icmp" | "icmp6" | "tcp" | "udp" | "dns">("all");
  const [pcapPort, setPcapPort] = useState("");
  const [pcapDuration, setPcapDuration] = useState("5");
  const [pcapCount, setPcapCount] = useState("200");
  const [pcapBusy, setPcapBusy] = useState(false);
  const [pcapError, setPcapError] = useState("");
  const [pcapResult, setPcapResult] = useState<PCAPCapturePayload | null>(null);

  const pcapPortDisabled = pcapProto === "icmp" || pcapProto === "icmp6" || pcapProto === "dns";

  const runPCAPCapture = async () => {
    setPcapError("");
    setPcapResult(null);
    onNotice("");

    const duration = Number(pcapDuration);
    if (!Number.isInteger(duration) || duration < 1 || duration > 15) {
      setPcapError("抓包时长须为 1–15 秒之间的整数");
      return;
    }
    const count = Number(pcapCount);
    if (!Number.isInteger(count) || count < 1 || count > 2000) {
      setPcapError("最大包数须为 1–2000 之间的整数");
      return;
    }
    let port = 0;
    if (!pcapPortDisabled && pcapPort.trim() !== "") {
      const parsed = Number(pcapPort.trim());
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
        setPcapError("端口须为 1–65535 之间的整数");
        return;
      }
      port = parsed;
    }

    setPcapBusy(true);
    try {
      const res = await api<PCAPCapturePayload>("pcap_capture", {
        capture_iface: pcapIface,
        capture_proto: pcapProto,
        capture_port: port,
        capture_duration: duration,
        capture_count: count,
      });
      const bin = atob(res.data_b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      const blob = new Blob([bytes], { type: "application/vnd.tcpdump.pcap" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = res.filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setPcapResult(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setPcapError(msg);
      onNotice(msg);
    } finally {
      setPcapBusy(false);
    }
  };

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
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconDownload size={18} className="text-primary" />
              非解密抓包导出（<code>.pcap</code>）
            </h3>
            <span className="badge bg-azure-lt">Wireshark 兼容</span>
          </div>
          <div className="card-body">
            <div className="row g-2 align-items-end">
              <div className="col-6 col-md-4 col-lg-3">
                <label className="form-label">抓包接口</label>
                <select
                  className="form-select"
                  value={pcapIface}
                  disabled={pcapBusy}
                  onChange={(e) => setPcapIface(e.target.value as "lan" | "wan" | "wan_phys")}
                >
                  <option value="lan">LAN (br-lan / lan)</option>
                  <option value="wan">WAN (L3)</option>
                  <option value="wan_phys">WAN (物理口)</option>
                </select>
              </div>
              <div className="col-6 col-md-4 col-lg-2">
                <label className="form-label">协议过滤</label>
                <select
                  className="form-select"
                  value={pcapProto}
                  disabled={pcapBusy}
                  onChange={(e) => {
                    const next = e.target.value as "all" | "icmp" | "icmp6" | "tcp" | "udp" | "dns";
                    setPcapProto(next);
                    if (next === "icmp" || next === "icmp6" || next === "dns") {
                      setPcapPort("");
                    }
                  }}
                >
                  <option value="all">全部</option>
                  <option value="icmp">ICMP</option>
                  <option value="icmp6">ICMPv6</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="dns">DNS (53)</option>
                </select>
              </div>
              <div className="col-6 col-md-4 col-lg-3">
                <label className="form-label">端口（可选）</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="form-control font-mono-num"
                  placeholder={pcapProto === "dns" ? "53" : "1–65535"}
                  value={pcapPort}
                  disabled={pcapBusy || pcapPortDisabled}
                  onChange={(e) => setPcapPort(e.target.value)}
                />
              </div>
              <div className="col-3 col-md-6 col-lg-2">
                <label className="form-label">时长（秒）</label>
                <input
                  type="number"
                  min={1}
                  max={15}
                  className="form-control font-mono-num"
                  value={pcapDuration}
                  disabled={pcapBusy}
                  onChange={(e) => setPcapDuration(e.target.value)}
                />
              </div>
              <div className="col-3 col-md-6 col-lg-2">
                <label className="form-label">最大包数</label>
                <input
                  type="number"
                  min={1}
                  max={2000}
                  className="form-control font-mono-num"
                  value={pcapCount}
                  disabled={pcapBusy}
                  onChange={(e) => setPcapCount(e.target.value)}
                />
              </div>
            </div>
            <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mt-3">
              <div className="text-secondary small">
                非解密原始抓包（Wireshark 可直接打开），严格白名单过滤，单次上限 15 秒 / 2000 包 / 4 MB。
              </div>
              <button
                type="button"
                className="btn btn-primary"
                disabled={pcapBusy}
                onClick={runPCAPCapture}
              >
                <IconDownload size={16} className="me-1" />
                {pcapBusy ? "抓包中…" : "开始抓包并下载 .pcap"}
              </button>
            </div>
            {pcapError && (
              <div className="alert alert-danger mt-3 mb-0 py-2 small">{pcapError}</div>
            )}
            {pcapResult && (
              <div className="alert alert-success mt-3 mb-0 py-2 small">
                已导出 <span className="font-mono-num fw-medium">{pcapResult.filename}</span>
                {" · "}接口 <span className="font-mono-num">{pcapResult.iface}</span>
                {" · "}过滤 <span className="font-mono-num">{pcapResult.filter || "全部流量"}</span>
                {" · "}大小 <span className="font-mono-num">{fmtBytes(pcapResult.size)}</span>
              </div>
            )}
          </div>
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
