import { useEffect, useMemo, useState } from "react";
import {
  IconAdjustments,
  IconCertificate,
  IconCopy,
  IconDownload,
  IconEdit,
  IconPlayerPause,
  IconPlayerPlay,
  IconRadar,
  IconRefresh,
  IconSearch,
  IconShieldX,
  IconSparkles,
  IconTrash,
  IconX,
} from "@tabler/icons-react";
import { ConfirmModal } from "../components/ConfirmModal";
import { StructuredConfigPanel } from "../components/StructuredConfigPanel";
import { api } from "../api/client";
import { fmtBytes, splitListInput } from "../lib/format";
import type {
  MITMConfig,
  MITMFlow,
  MITMFlowDetail,
  MITMFlowsPayload,
  MITMStatusPayload,
} from "../types";

type MitmTab = "wizard" | "capture" | "advanced";

export function MitmPage({
  isActive,
  onRefreshStatus,
  onNotice,
}: {
  isActive: boolean;
  onRefreshStatus: () => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const [subTab, setSubTab] = useState<MitmTab>("wizard");
  const [data, setData] = useState<MITMStatusPayload | null>(null);
  const [busy, setBusy] = useState("");

  const [listen, setListen] = useState("127.0.0.1:8888");
  const [inspectListen, setInspectListen] = useState("127.0.0.1:8889");
  const [clientsText, setClientsText] = useState("");
  const [domainsText, setDomainsText] = useState("");
  const [maxBody, setMaxBody] = useState("2097152");
  const [jsTimeout, setJsTimeout] = useState("100");
  const [allowWildcard, setAllowWildcard] = useState(false);

  const [importUrl, setImportUrl] = useState("");
  const [modName, setModName] = useState("");
  const [modContent, setModContent] = useState("");
  const [daeSnippet, setDaeSnippet] = useState("");
  const [devQuery, setDevQuery] = useState("");

  const [flows, setFlows] = useState<MITMFlow[]>([]);
  const [captureEnabled, setCaptureEnabled] = useState(false);
  const [captureCount, setCaptureCount] = useState(0);
  const [captureCap, setCaptureCap] = useState(200);
  const [autoFlows, setAutoFlows] = useState(false);
  const [flowFilter, setFlowFilter] = useState("");
  const [detail, setDetail] = useState<MITMFlowDetail | null>(null);

  const [confirmState, setConfirmState] = useState<{
    title: string;
    message: string;
    confirmLabel: string;
    action: () => Promise<void>;
  } | null>(null);

  const applyStatus = (d: MITMStatusPayload) => {
    setData(d);
    const cfg = d.config;
    if (cfg) {
      setListen(cfg.listen || "127.0.0.1:8888");
      setInspectListen(cfg.inspect_listen || "127.0.0.1:8889");
      setClientsText((cfg.allowed_clients || []).join("\n"));
      setDomainsText((cfg.allowed_domains || []).join("\n"));
      setAllowWildcard(Boolean(cfg.allow_wildcard_mitm));
      setMaxBody(String(cfg.max_body_bytes || 2097152));
      setJsTimeout(String(cfg.js_timeout_ms || 100));
    }
    const cs = d.capture_state;
    const capOn = typeof cs?.enabled === "boolean" ? cs.enabled : Boolean(cfg?.capture_enabled);
    setCaptureEnabled(capOn);
    setCaptureCount(typeof cs?.count === "number" ? cs.count : 0);
    setCaptureCap(typeof cs?.capacity === "number" ? cs.capacity : 200);
    setDaeSnippet(d.dae_snippet || "# 暂无可导出的 DAE 规则");
  };

  const readConfig = (): MITMConfig => ({
    listen: listen.trim() || "127.0.0.1:8888",
    inspect_listen: inspectListen.trim() || data?.config?.inspect_listen || "127.0.0.1:8889",
    capture_enabled: captureEnabled,
    allowed_clients: splitListInput(clientsText),
    allowed_domains: splitListInput(domainsText),
    allow_wildcard_mitm: allowWildcard,
    max_body_bytes: Number(maxBody) || 2097152,
    js_timeout_ms: Number(jsTimeout) || 100,
  });

  const loadStatus = async () => {
    const d = await api<MITMStatusPayload>("mitm_status");
    applyStatus(d);
  };

  const loadFlows = async () => {
    const d = await api<MITMFlowsPayload>("mitm_op", { mitm_action: "flows" });
    setFlows(Array.isArray(d.flows) ? d.flows : []);
    if (d.capture_state) {
      if (typeof d.capture_state.enabled === "boolean") setCaptureEnabled(d.capture_state.enabled);
      if (typeof d.capture_state.count === "number") setCaptureCount(d.capture_state.count);
      if (typeof d.capture_state.capacity === "number") setCaptureCap(d.capture_state.capacity);
    }
  };

  useEffect(() => {
    if (!isActive) return;
    loadStatus().catch((e) => onNotice(e.message));
    loadFlows().catch(() => {});
  }, [isActive]);

  useEffect(() => {
    if (!isActive || !autoFlows) return;
    const timer = window.setInterval(() => {
      loadFlows().catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [isActive, autoFlows]);

  const run = async (key: string, fn: () => Promise<void>) => {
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

  const filteredDevices = useMemo(() => {
    const all = data?.lan_devices || [];
    const q = devQuery.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (dev) =>
        (dev.hostname || "").toLowerCase().includes(q) ||
        (dev.ip || "").toLowerCase().includes(q) ||
        (dev.mac || "").toLowerCase().includes(q),
    );
  }, [data?.lan_devices, devQuery]);

  const filteredFlows = useMemo(() => {
    const q = flowFilter.trim().toLowerCase();
    if (!q) return flows;
    return flows.filter(
      (f) =>
        (f.url || "").toLowerCase().includes(q) ||
        (f.outcome || "").toLowerCase().includes(q) ||
        String(f.status || "").includes(q) ||
        (f.matched_rule || "").toLowerCase().includes(q),
    );
  }, [flows, flowFilter]);

  const handleCaDownload = async () => {
    const res = await api<{ pem?: string; filename?: string }>("mitm_op", {
      mitm_action: "ca_cert",
    });
    const blob = new Blob([res.pem || ""], { type: "application/x-x509-ca-cert" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename || "lrk-mitm-ca.crt";
    document.body.append(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const trustedCount = (data?.lan_devices || []).filter((d) => d.trusted).length;
  const mods = data?.modules || [];
  const svcActive = Boolean(data?.active);
  const caInfo = data?.ca_info || {};
  const ds = data?.dae_sync || {};

  const fmtHeaders = (arr?: [string, string][]) =>
    (arr || []).map((p) => `${p[0]}: ${p[1]}`).join("\n") || "(无)";

  return (
    <div className="row row-cards g-3">
      <div className="col-12">
        <StructuredConfigPanel component="mitm" isActive={isActive} onNotice={onNotice} />
      </div>
      {/* Hero Status Card with Tabler datagrid */}
      <div className="col-12">
        <div className="card">
          <div className={`card-status-top ${svcActive ? "bg-green" : "bg-secondary"}`} />
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconShieldX size={19} className="text-primary" />
              lrk-mitm 去广告引擎
            </h3>
            <div className="btn-list">
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={busy !== ""}
                onClick={() =>
                  run("enable", async () => {
                    const d = await api<MITMStatusPayload>("mitm_op", {
                      mitm_action: "enable",
                      mitm_config: readConfig(),
                    });
                    applyStatus(d);
                    await onRefreshStatus();
                    onNotice(d.dae_sync?.message || "lrk-mitm 服务已启用并联动 DAE");
                  })
                }
              >
                <IconPlayerPlay size={14} className="me-1" /> 保存并启用
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-danger"
                disabled={busy !== ""}
                onClick={() =>
                  run("disable", async () => {
                    const d = await api<MITMStatusPayload>("mitm_op", { mitm_action: "disable" });
                    applyStatus(d);
                    await onRefreshStatus();
                    onNotice(d.dae_sync?.message || "已停用 lrk-mitm 并移除联动规则");
                  })
                }
              >
                停用
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() =>
                  run("restart", async () => {
                    const d = await api<MITMStatusPayload>("mitm_op", { mitm_action: "restart" });
                    applyStatus(d);
                    await onRefreshStatus();
                    onNotice(d.dae_sync?.message || "已重启并同步 DAE");
                  })
                }
              >
                重启
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-primary"
                disabled={busy !== ""}
                onClick={() => run("ca_dl", handleCaDownload)}
              >
                <IconDownload size={14} className="me-1" /> 下载 CA
              </button>
              <button
                type="button"
                className="btn btn-icon btn-sm btn-outline-secondary"
                title="刷新状态"
                aria-label="刷新状态"
                disabled={busy !== ""}
                onClick={() => run("refresh", loadStatus)}
              >
                <IconRefresh size={15} />
              </button>
            </div>
          </div>

          <div className="card-body">
            <div className="datagrid">
              <div className="datagrid-item">
                <div className="datagrid-title">服务状态</div>
                <div className="datagrid-content">
                  <span
                    className={`status status-lite ${
                      svcActive ? "status-green" : data?.enabled ? "status-yellow" : "status-secondary"
                    }`}
                  >
                    <span className={`status-dot${svcActive ? " status-dot-animated" : ""}`} />
                    {svcActive ? "运行中" : data?.enabled ? "已启用未运行" : "已停用"}
                  </span>
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">Root CA</div>
                <div className="datagrid-content">
                  <span className={`badge ${data?.ca_ready ? "bg-blue-lt" : "bg-yellow-lt"}`}>
                    {data?.ca_ready ? `就绪 (${caInfo.key_mode || "0600"})` : "未初始化"}
                  </span>
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">DAE 自动联动</div>
                <div className="datagrid-content">
                  <span className={`status status-lite ${ds.synced ? "status-green" : "status-secondary"}`}>
                    <span className="status-dot" />
                    {ds.synced ? "已同步" : "未联动"}
                  </span>
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">信任设备</div>
                <div className="datagrid-content font-mono-num">{trustedCount} 台</div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">已加载模块</div>
                <div className="datagrid-content font-mono-num">{mods.length} 个</div>
              </div>
            </div>
          </div>

          <div className="card-footer py-2 d-flex align-items-center justify-content-between flex-wrap gap-2">
            <div className="nav nav-segmented nav-sm" role="tablist">
              <button
                type="button"
                className={`nav-link${subTab === "wizard" ? " active" : ""}`}
                onClick={() => setSubTab("wizard")}
              >
                <IconSparkles size={15} className="me-1" /> 快速向导与设备
              </button>
              <button
                type="button"
                className={`nav-link${subTab === "capture" ? " active" : ""}`}
                onClick={() => {
                  setSubTab("capture");
                  loadFlows().catch(() => {});
                }}
              >
                <IconRadar size={15} className="me-1" /> 实时抓包
                <span className="badge bg-secondary-lt ms-1 font-mono-num">{captureCount}</span>
              </button>
              <button
                type="button"
                className={`nav-link${subTab === "advanced" ? " active" : ""}`}
                onClick={() => setSubTab("advanced")}
              >
                <IconAdjustments size={15} className="me-1" /> 高级配置与调试
              </button>
            </div>
            {ds.message && <span className="text-secondary small">{ds.message}</span>}
          </div>
        </div>
      </div>

      {/* TAB 1: Wizard + Trusted Devices + Quick Module Import */}
      {subTab === "wizard" && (
        <>
          <div className="col-12">
            <div className="card">
              <div className="card-body py-3">
                <ul className="steps steps-counter steps-green m-0">
                  <li className={`step-item${!data?.ca_ready ? " active" : ""}`}>
                    下载并信任 Root CA
                  </li>
                  <li className={`step-item${data?.ca_ready && trustedCount === 0 ? " active" : ""}`}>
                    信任局域网设备
                  </li>
                  <li
                    className={`step-item${
                      data?.ca_ready && trustedCount > 0 && !svcActive ? " active" : ""
                    }`}
                  >
                    导入模块并启用
                  </li>
                </ul>
              </div>
            </div>
          </div>

          <div className="col-lg-7">
            <div className="card h-100">
              <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
                <h3 className="card-title m-0">设备信任列表</h3>
                <div className="input-icon" style={{ minWidth: 180, maxWidth: 240 }}>
                  <span className="input-icon-addon">
                    <IconSearch size={14} />
                  </span>
                  <input
                    className="form-control form-control-sm"
                    placeholder="筛选设备 / IP…"
                    value={devQuery}
                    onChange={(e) => setDevQuery(e.target.value)}
                  />
                </div>
              </div>
              {!filteredDevices.length ? (
                <div className="card-body">
                  <div className="empty py-3">
                    <p className="empty-title">暂无在线设备</p>
                  </div>
                </div>
              ) : (
                <div className="table-responsive">
                  <table className="table table-vcenter card-table table-hover">
                    <thead>
                      <tr>
                        <th>设备</th>
                        <th>来源</th>
                        <th>状态</th>
                        <th className="w-1">信任</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredDevices.map((dev) => (
                        <tr key={dev.ip}>
                          <td>
                            <div className="d-flex align-items-center gap-2">
                              <span
                                className={`avatar avatar-sm ${
                                  dev.trusted ? "bg-green-lt" : "bg-secondary-lt"
                                }`}
                              >
                                {(dev.hostname || dev.ip).slice(0, 1).toUpperCase()}
                              </span>
                              <div>
                                <div className="fw-medium d-flex align-items-center gap-1 flex-wrap">
                                  <span>{dev.hostname || "未命名设备"}</span>
                                  {dev.ip.includes(":") && (
                                    <span className="badge bg-azure-lt">IPv6</span>
                                  )}
                                </div>
                                <div className="text-secondary small font-mono-num text-break">
                                  {dev.ip} {dev.mac ? `· ${dev.mac}` : ""}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td>
                            <span className="badge bg-secondary-lt">
                              {dev.static
                                ? "静态"
                                : dev.source === "allowlist"
                                  ? "白名单"
                                  : dev.source === "ndp"
                                    ? "NDP"
                                    : "DHCP"}
                            </span>
                          </td>
                          <td>
                            <span
                              className={`status status-lite ${
                                dev.trusted ? "status-green" : "status-secondary"
                              }`}
                            >
                              <span className="status-dot" />
                              {dev.trusted ? "MITM 生效" : "透传"}
                            </span>
                          </td>
                          <td>
                            <label className="form-check form-switch m-0">
                              <input
                                className="form-check-input"
                                type="checkbox"
                                checked={dev.trusted}
                                disabled={busy !== ""}
                                onChange={() =>
                                  run(`dev_${dev.ip}`, async () => {
                                    const d = await api<MITMStatusPayload>("mitm_op", {
                                      mitm_action: dev.trusted ? "untrust_device" : "trust_device",
                                      mitm_client_ip: dev.ip,
                                    });
                                    applyStatus(d);
                                    onNotice(
                                      `${dev.trusted ? "已取消信任 " : "已信任设备 "}${dev.ip}${
                                        d.dae_sync?.message ? " · " + d.dae_sync.message : ""
                                      }`,
                                    );
                                  })
                                }
                              />
                            </label>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div className="col-lg-5">
            <div className="card h-100">
              <div className="card-header d-flex align-items-center justify-content-between">
                <h3 className="card-title m-0">快捷导入模块</h3>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-primary"
                  disabled={busy !== ""}
                  onClick={() =>
                    run("demo", async () => {
                      const d = await api<MITMStatusPayload>("mitm_op", {
                        mitm_action: "import_example",
                      });
                      applyStatus(d);
                      onNotice("已导入演示样例模块。");
                    })
                  }
                >
                  导入演示
                </button>
              </div>
              <div className="card-body">
                <div className="input-group mb-3">
                  <input
                    className="form-control font-mono-num"
                    placeholder="https://.../module.sgmodule"
                    value={importUrl}
                    onChange={(e) => setImportUrl(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy !== ""}
                    onClick={() =>
                      run("import_url", async () => {
                        const u = importUrl.trim();
                        if (!u) throw new Error("请输入 https:// 开头的模块链接");
                        const d = await api<MITMStatusPayload>("mitm_op", {
                          mitm_action: "import_url",
                          mitm_url: u,
                          mitm_module_name: modName.trim(),
                        });
                        setImportUrl("");
                        applyStatus(d);
                        onNotice(
                          `已导入 ${d.imported_module || ""}（脚本 ${d.imported_scripts || 0} 个）`,
                        );
                      })
                    }
                  >
                    导入
                  </button>
                </div>

                {!mods.length ? (
                  <div className="empty py-3">
                    <p className="empty-title">暂无已加载模块</p>
                  </div>
                ) : (
                  <div className="list-group list-group-flush border rounded">
                    {mods.map((m) => (
                      <div
                        key={m.name}
                        className="list-group-item d-flex align-items-center justify-content-between py-2"
                      >
                        <div className="min-w-0">
                          <div className="font-mono-num small fw-medium text-truncate">
                            {m.name}
                          </div>
                          <div className="text-secondary font-mono-num" style={{ fontSize: "0.72rem" }}>
                            {fmtBytes(m.size)}
                          </div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost-secondary"
                          onClick={() =>
                            run(`read_${m.name}`, async () => {
                              const res = await api<{ name?: string; content?: string }>("mitm_op", {
                                mitm_action: "read_module",
                                mitm_module_name: m.name,
                              });
                              setModName(res.name || m.name);
                              setModContent(res.content || "");
                              setSubTab("advanced");
                            })
                          }
                        >
                          <IconEdit size={14} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div className="card-footer d-flex justify-content-between">
                <button
                  type="button"
                  className="btn btn-sm btn-outline-secondary"
                  disabled={busy !== ""}
                  onClick={() =>
                    run("fetch_scripts", async () => {
                      const d = await api<MITMStatusPayload>("mitm_op", {
                        mitm_action: "fetch_scripts",
                        mitm_module_name: modName.trim(),
                      });
                      applyStatus(d);
                      onNotice(`已拉取远程 JS 脚本 ${d.imported_scripts || 0} 个`);
                    })
                  }
                >
                  补全远程 JS
                </button>
                <span className="text-secondary small">私钥权限 0600</span>
              </div>
            </div>
          </div>
        </>
      )}

      {/* TAB 2: Live Capture */}
      {subTab === "capture" && (
        <div className="col-12">
          <div className="card">
            <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
              <div className="d-flex flex-wrap gap-2 align-items-center">
                <button
                  type="button"
                  className={`btn btn-sm ${captureEnabled ? "btn-danger" : "btn-primary"}`}
                  disabled={busy !== ""}
                  onClick={() =>
                    run("cap_toggle", async () => {
                      const next = !captureEnabled;
                      const d = await api<MITMStatusPayload>("mitm_op", {
                        mitm_action: "toggle_capture",
                        mitm_capture: next,
                      });
                      applyStatus(d);
                      await loadFlows().catch(() => {});
                      onNotice(next ? "已开启内存抓包" : "已暂停抓包");
                    })
                  }
                >
                  {captureEnabled ? (
                    <>
                      <IconPlayerPause size={14} className="me-1" /> 暂停
                    </>
                  ) : (
                    <>
                      <IconPlayerPlay size={14} className="me-1" /> 开启
                    </>
                  )}
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-secondary"
                  onClick={() => loadFlows().catch((e) => onNotice(e.message))}
                >
                  <IconRefresh size={14} />
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-secondary"
                  onClick={() =>
                    run("clear_flows", async () => {
                      await api("mitm_op", { mitm_action: "clear_flows" });
                      setDetail(null);
                      await loadFlows();
                      onNotice("已清空抓包缓冲");
                    })
                  }
                >
                  <IconTrash size={14} />
                </button>
                <label className="form-check form-switch m-0 ms-1">
                  <input
                    className="form-check-input"
                    type="checkbox"
                    checked={autoFlows}
                    onChange={(e) => setAutoFlows(e.target.checked)}
                  />
                  <span className="form-check-label small">自动刷新 (2s)</span>
                </label>
                <span className="badge bg-secondary-lt font-mono-num">
                  {captureCount}/{captureCap}
                </span>
              </div>

              <div className="input-icon" style={{ minWidth: 220, maxWidth: 300 }}>
                <span className="input-icon-addon">
                  <IconSearch size={14} />
                </span>
                <input
                  className="form-control form-control-sm font-mono-num"
                  placeholder="过滤 URL / 状态 / 规则"
                  value={flowFilter}
                  onChange={(e) => setFlowFilter(e.target.value)}
                />
              </div>
            </div>

            {!filteredFlows.length ? (
              <div className="card-body">
                <div className="empty py-4">
                  <p className="empty-title">暂无抓包记录</p>
                  <p className="empty-subtitle text-secondary small">
                    开启抓包并让已信任设备访问 [MITM] 域名后自动显示。
                  </p>
                </div>
              </div>
            ) : (
              <div className="table-responsive" style={{ maxHeight: 460 }}>
                <table className="table table-vcenter card-table table-hover">
                  <thead>
                    <tr>
                      <th>时间</th>
                      <th>方法</th>
                      <th>状态</th>
                      <th>结果</th>
                      <th>URL</th>
                      <th>大小 / 耗时</th>
                      <th className="w-1">详情</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFlows.map((f) => {
                      const hit = f.outcome && f.outcome !== "pass";
                      const st = f.status || 0;
                      const stCls =
                        st >= 500
                          ? "bg-red-lt"
                          : st >= 400
                            ? "bg-orange-lt"
                            : st >= 300
                              ? "bg-blue-lt"
                              : st >= 200
                                ? "bg-green-lt"
                                : "bg-secondary-lt";
                      return (
                        <tr key={f.id}>
                          <td className="font-mono-num small text-secondary">
                            {f.timestamp_ms ? new Date(f.timestamp_ms).toLocaleTimeString() : "—"}
                          </td>
                          <td className="font-mono-num fw-semibold">{f.method || "GET"}</td>
                          <td>
                            <span className={`badge font-mono-num ${stCls}`}>{st}</span>
                          </td>
                          <td>
                            <span className={`badge ${hit ? "bg-teal-lt" : "bg-secondary-lt"}`}>
                              {f.outcome || "pass"}
                              {f.matched_rule ? ` · ${f.matched_rule}` : ""}
                            </span>
                          </td>
                          <td className="font-mono-num small lrk-url-cell" title={f.url || ""}>
                            {f.url || ""}
                          </td>
                          <td className="font-mono-num small text-secondary">
                            {fmtBytes(f.resp_body_size || 0)} / {f.duration_ms || 0}ms
                          </td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-primary"
                              onClick={() =>
                                run(`det_${f.id}`, async () => {
                                  const det = await api<MITMFlowDetail>("mitm_op", {
                                    mitm_action: "flow_detail",
                                    mitm_flow_id: f.id,
                                  });
                                  setDetail(det);
                                })
                              }
                            >
                              查看
                            </button>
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
      )}

      {/* TAB 3: Advanced Config, Module Editor, CA & Logs */}
      {subTab === "advanced" && (
        <>
          <div className="col-12">
            <div className="card">
              <div className="card-header">
                <h3 className="card-title m-0">双白名单与运行参数</h3>
              </div>
              <div className="card-body">
                <div className="row g-3">
                  <div className="col-md-6">
                    <div className="mb-3">
                      <label className="form-label">监听地址（listen）</label>
                      <input
                        className="form-control font-mono-num"
                        value={listen}
                        onChange={(e) => setListen(e.target.value)}
                      />
                    </div>
                    <div className="mb-3">
                      <label className="form-label">授权设备 IP / CIDR（allowed_clients，支持 IPv4 / IPv6）</label>
                      <textarea
                        className="form-control font-mono-num"
                        rows={3}
                        placeholder={"127.0.0.1/32\n192.168.2.10/32\nfd00::10/128"}
                        value={clientsText}
                        onChange={(e) => setClientsText(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="form-label">额外精确域名（allowed_domains）</label>
                      <textarea
                        className="form-control font-mono-num"
                        rows={3}
                        value={domainsText}
                        onChange={(e) => setDomainsText(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="col-md-6">
                    <div className="mb-3">
                      <label className="form-label">抓包回环端口（inspect_listen）</label>
                      <input
                        className="form-control font-mono-num"
                        value={inspectListen}
                        onChange={(e) => setInspectListen(e.target.value)}
                      />
                    </div>
                    <div className="mb-3">
                      <label className="form-label">大包透传阈值（字节）</label>
                      <input
                        type="number"
                        min={65536}
                        max={33554432}
                        step={65536}
                        className="form-control font-mono-num"
                        value={maxBody}
                        onChange={(e) => setMaxBody(e.target.value)}
                      />
                    </div>
                    <div className="mb-3">
                      <label className="form-label">QuickJS 脚本超时（毫秒）</label>
                      <input
                        type="number"
                        min={10}
                        max={5000}
                        step={10}
                        className="form-control font-mono-num"
                        value={jsTimeout}
                        onChange={(e) => setJsTimeout(e.target.value)}
                      />
                    </div>
                    <label className="form-check form-switch">
                      <input
                        className="form-check-input"
                        type="checkbox"
                        checked={allowWildcard}
                        onChange={(e) => setAllowWildcard(e.target.checked)}
                      />
                      <span className="form-check-label small">
                        允许通配符域名（*.example.com，默认关闭）
                      </span>
                    </label>
                  </div>
                </div>
              </div>
              <div className="card-footer text-end">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy !== ""}
                  onClick={() =>
                    run("save_cfg", async () => {
                      const d = await api<MITMStatusPayload>("mitm_op", {
                        mitm_action: "save_config",
                        mitm_config: readConfig(),
                      });
                      applyStatus(d);
                      onNotice(d.dae_sync?.message || "MITM 配置已保存并校验");
                    })
                  }
                >
                  保存并校验配置
                </button>
              </div>
            </div>
          </div>

          <div className="col-lg-6">
            <div className="card h-100">
              <div className="card-header">
                <h3 className="card-title m-0">模块 / JS 编辑器</h3>
              </div>
              <div className="card-body">
                <div className="mb-3">
                  <label className="form-label">文件名</label>
                  <input
                    className="form-control font-mono-num"
                    placeholder="demo-adblock.sgmodule"
                    value={modName}
                    onChange={(e) => setModName(e.target.value)}
                  />
                </div>
                <label className="form-label">内容</label>
                <textarea
                  className="form-control font-mono-num"
                  rows={10}
                  spellCheck={false}
                  value={modContent}
                  onChange={(e) => setModContent(e.target.value)}
                />
              </div>
              <div className="card-footer d-flex justify-content-between">
                <button
                  type="button"
                  className="btn btn-outline-danger"
                  disabled={busy !== "" || !modName.trim()}
                  onClick={() => {
                    const nm = modName.trim();
                    setConfirmState({
                      title: "删除规则模块",
                      message: `确认删除模块「${nm}」吗？`,
                      confirmLabel: "删除模块",
                      action: async () => {
                        const d = await api<MITMStatusPayload>("mitm_op", {
                          mitm_action: "delete_module",
                          mitm_module_name: nm,
                        });
                        setModName("");
                        setModContent("");
                        applyStatus(d);
                        onNotice(`已删除模块：${nm}`);
                      },
                    });
                  }}
                >
                  删除模块
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy !== ""}
                  onClick={() =>
                    run("save_mod", async () => {
                      const nm = modName.trim();
                      if (!nm) throw new Error("请填写模块或脚本文件名");
                      const d = await api<MITMStatusPayload>("mitm_op", {
                        mitm_action: "save_module",
                        mitm_module_name: nm,
                        mitm_module_content: modContent,
                      });
                      applyStatus(d);
                      onNotice(`模块已保存：${nm}`);
                    })
                  }
                >
                  校验并保存
                </button>
              </div>
            </div>
          </div>

          <div className="col-lg-6 d-flex flex-column gap-3">
            <div className="card">
              <div className="card-header">
                <h3 className="card-title d-flex align-items-center gap-2 m-0">
                  <IconCertificate size={18} className="text-primary" />
                  Root CA 生命周期
                </h3>
              </div>
              <div className="card-body">
                <div className="datagrid">
                  <div className="datagrid-item">
                    <div className="datagrid-title">状态</div>
                    <div className="datagrid-content">
                      {data?.ca_ready ? `已就绪 (${caInfo.key_mode || "0600"})` : "未初始化"}
                    </div>
                  </div>
                  {caInfo.not_after && (
                    <div className="datagrid-item">
                      <div className="datagrid-title">有效期至</div>
                      <div className="datagrid-content font-mono-num">{caInfo.not_after}</div>
                    </div>
                  )}
                  {caInfo.sha256_fingerprint && (
                    <div className="datagrid-item">
                      <div className="datagrid-title">SHA-256 指纹</div>
                      <div className="datagrid-content font-mono-num small">
                        {caInfo.sha256_fingerprint}
                      </div>
                    </div>
                  )}
                </div>
              </div>
              <div className="card-footer btn-list">
                <button
                  type="button"
                  className="btn btn-sm btn-outline-warning"
                  disabled={busy !== ""}
                  onClick={() =>
                    setConfirmState({
                      title: "生成 / 重建 Root CA",
                      message: "重建后设备需重新信任新证书。",
                      confirmLabel: "确认重建",
                      action: async () => {
                        const d = await api<MITMStatusPayload>("mitm_op", {
                          mitm_action: "ca_init",
                        });
                        applyStatus(d);
                        onNotice("Root CA 已生成");
                      },
                    })
                  }
                >
                  重建 CA
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-danger"
                  disabled={busy !== ""}
                  onClick={() =>
                    setConfirmState({
                      title: "销毁 Root CA",
                      message: "永久删除私钥与证书并停止服务，不可恢复。",
                      confirmLabel: "确认销毁",
                      action: async () => {
                        const d = await api<MITMStatusPayload>("mitm_op", {
                          mitm_action: "ca_destroy",
                        });
                        applyStatus(d);
                        await onRefreshStatus();
                        onNotice("Root CA 已销毁");
                      },
                    })
                  }
                >
                  销毁 CA
                </button>
              </div>
            </div>

            <div className="card flex-fill">
              <div className="card-header d-flex align-items-center justify-content-between">
                <h3 className="card-title m-0">DAE 联动规则</h3>
                <div className="btn-list">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-primary"
                    disabled={busy !== ""}
                    onClick={() =>
                      run("sync_dae", async () => {
                        const d = await api<MITMStatusPayload>("mitm_op", {
                          mitm_action: "sync_dae",
                        });
                        applyStatus(d);
                        onNotice(d.dae_sync?.message || "已完成同步");
                      })
                    }
                  >
                    同步
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    onClick={async () => {
                      if (navigator.clipboard) {
                        await navigator.clipboard.writeText(daeSnippet);
                        onNotice("已复制规则片段");
                      }
                    }}
                  >
                    <IconCopy size={14} />
                  </button>
                </div>
              </div>
              <div className="card-body">
                <pre className="lrk-pre" style={{ maxHeight: 180 }}>
                  {daeSnippet}
                </pre>
              </div>
            </div>
          </div>

          <div className="col-12">
            <div className="card">
              <div className="card-body py-3">
                <details>
                  <summary className="small fw-medium" style={{ cursor: "pointer" }}>
                    查看最近 lrk-mitm 日志
                  </summary>
                  <pre className="lrk-pre mt-2" style={{ maxHeight: 260 }}>
                    {data?.logs || "暂无日志"}
                  </pre>
                </details>
              </div>
            </div>
          </div>
        </>
      )}

      {/* Offcanvas Flow Detail Drawer */}
      {detail && (
        <>
          <div className="lrk-offcanvas-backdrop" onClick={() => setDetail(null)} />
          <aside
            className="lrk-offcanvas-panel"
            role="dialog"
            aria-modal="true"
            aria-label="抓包详情"
          >
            <div className="d-flex align-items-center justify-content-between px-3 py-3 border-bottom">
              <div className="min-w-0">
                <div className="fw-bold font-mono-num text-truncate">
                  #{detail.id} {detail.method} {detail.status} ({detail.outcome})
                </div>
                <div className="small text-secondary font-mono-num text-truncate" title={detail.url}>
                  {detail.url}
                </div>
              </div>
              <button
                type="button"
                className="btn btn-icon btn-ghost-secondary btn-sm flex-shrink-0 ms-2"
                onClick={() => setDetail(null)}
                aria-label="关闭详情"
              >
                <IconX size={18} />
              </button>
            </div>
            <div className="p-3 overflow-auto flex-fill d-flex flex-column gap-3">
              <div className="small text-secondary font-mono-num">
                Client: {detail.client_ip || "—"} · {detail.duration_ms || 0}ms
              </div>
              <div>
                <div className="fw-semibold small mb-1">Request Headers</div>
                <pre className="lrk-pre" style={{ maxHeight: 160 }}>
                  {fmtHeaders(detail.req_headers)}
                </pre>
              </div>
              <div>
                <div className="fw-semibold small mb-1">
                  Request Body ({detail.req_body_size || 0} B)
                </div>
                <pre className="lrk-pre" style={{ maxHeight: 180 }}>
                  {detail.req_body_preview || "(empty)"}
                </pre>
              </div>
              <div>
                <div className="fw-semibold small mb-1">Response Headers</div>
                <pre className="lrk-pre" style={{ maxHeight: 160 }}>
                  {fmtHeaders(detail.resp_headers)}
                </pre>
              </div>
              <div>
                <div className="fw-semibold small mb-1">
                  Response Body ({detail.resp_body_size || 0} B)
                </div>
                <pre className="lrk-pre" style={{ maxHeight: 240 }}>
                  {detail.resp_body_preview || "(empty)"}
                </pre>
              </div>
            </div>
          </aside>
        </>
      )}

      <ConfirmModal
        open={Boolean(confirmState)}
        title={confirmState?.title || ""}
        message={confirmState?.message || ""}
        confirmLabel={confirmState?.confirmLabel || "确认"}
        onCancel={() => setConfirmState(null)}
        onConfirm={() => {
          const st = confirmState;
          setConfirmState(null);
          if (st) run("confirm_modal", st.action);
        }}
      />
    </div>
  );
}
