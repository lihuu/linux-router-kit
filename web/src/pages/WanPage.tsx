import { useEffect, useState } from "react";
import { IconPlugConnected, IconRefresh, IconSettings, IconWorld } from "@tabler/icons-react";
import { api } from "../api/client";
import type { PPPoEStatus, StatusPayload, WANConfig } from "../types";

export function WanPage({
  status,
  isActive,
  onPreviewWan,
  onNotice,
}: {
  status: StatusPayload;
  isActive: boolean;
  onPreviewWan: (nextWan: WANConfig) => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const wan = status.plan.Config.wan;
  const [mode, setMode] = useState<WANConfig["mode"]>(wan.mode);
  const [address, setAddress] = useState(wan.address_cidr || "");
  const [gateway, setGateway] = useState(wan.gateway || "");
  const [dns, setDns] = useState((wan.dns || []).join(", "));
  const [pppUser, setPppUser] = useState(wan.pppoe?.username || status.pppoe?.username || "");
  const [pppMtu, setPppMtu] = useState(String(wan.pppoe?.mtu || status.pppoe?.mtu || 1492));
  const [pppSecret, setPppSecret] = useState("");
  const [pppStatus, setPppStatus] = useState<PPPoEStatus>(status.pppoe || {});
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setMode(wan.mode);
    setAddress(wan.address_cidr || "");
    setGateway(wan.gateway || "");
    setDns((wan.dns || []).join(", "));
    setPppUser(wan.pppoe?.username || status.pppoe?.username || "");
    setPppMtu(String(wan.pppoe?.mtu || status.pppoe?.mtu || 1492));
    setPppStatus(status.pppoe || {});
  }, [status]);

  useEffect(() => {
    if (!isActive || wan.mode !== "pppoe" || !autoRefresh) return;
    const timer = window.setInterval(async () => {
      try {
        const st = await api<PPPoEStatus>("pppoe_op", { pppoe_action: "status" });
        setPppStatus(st);
      } catch {
        // ignore transient poll error
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isActive, wan.mode, autoRefresh]);

  const handleSaveProfile = async () => {
    onNotice("");
    const username = pppUser.trim();
    if (!username) {
      onNotice("请输入宽带账号（Username）");
      return;
    }
    let mtu = 1492;
    if (pppMtu.trim() !== "") {
      mtu = Number(pppMtu.trim());
      if (!Number.isInteger(mtu) || mtu < 576 || mtu > 1492) {
        onNotice("PPPoE MTU 必须是 576–1492 的整数");
        return;
      }
    }
    setBusy(true);
    try {
      await api("pppoe_op", {
        pppoe_action: "save_profile",
        pppoe_username: username,
        pppoe_mtu: mtu,
        pppoe_password: pppSecret,
      });
      setPppSecret("");
      setPppStatus((prev) => ({ ...prev, secret_configured: true }));
      onNotice(
        "PPPoE 账密已安全保存（0600）。" +
          (wan.mode === "pppoe"
            ? " 如更改了账密，请点击「立即重拨」或预览切换生效。"
            : " 当前上网未中断，准备好后点击「切换并连接 PPPoE」。"),
      );
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePreview = async () => {
    onNotice("");
    setBusy(true);
    try {
      const nextWan: WANConfig = { interface: wan.interface, mode };
      if (mode === "static") {
        nextWan.address_cidr = address.trim();
        nextWan.gateway = gateway.trim();
        nextWan.dns = dns
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean);
      } else if (mode === "pppoe") {
        const rawMtu = pppMtu.trim();
        const pppObj: { username: string; mtu?: number } = { username: pppUser.trim() };
        if (rawMtu !== "") {
          const mtuVal = Number(rawMtu);
          if (!Number.isInteger(mtuVal) || mtuVal < 576 || mtuVal > 1492) {
            throw new Error("PPPoE MTU 必须是 576–1492 的整数");
          }
          pppObj.mtu = mtuVal;
        }
        if (pppSecret) {
          await api("pppoe_op", { pppoe_action: "set_secret", pppoe_password: pppSecret });
          setPppSecret("");
          setPppStatus((prev) => ({ ...prev, secret_configured: true }));
        }
        nextWan.pppoe = pppObj;
      }
      await onPreviewWan(nextWan);
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRedial = async () => {
    setBusy(true);
    onNotice("");
    try {
      const st = await api<PPPoEStatus>("pppoe_op", { pppoe_action: "redial" });
      setPppStatus(st);
      onNotice("已触发 PPPoE 重新拨号。");
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const diagCode = pppStatus.diagnosis_code || (mode === "pppoe" ? "dialing" : "disabled");
  const statusTopColor =
    diagCode === "connected"
      ? "bg-green"
      : diagCode === "auth_failed" || diagCode === "no_secret"
        ? "bg-danger"
        : diagCode === "no_pado" ||
            diagCode === "reconnecting" ||
            diagCode === "dialing" ||
            diagCode === "stopped"
          ? "bg-warning"
          : "bg-secondary";
  const diagAlertClass =
    diagCode === "connected"
      ? "alert-success"
      : diagCode === "auth_failed" || diagCode === "no_secret"
        ? "alert-danger"
        : diagCode === "no_pado" ||
            diagCode === "reconnecting" ||
            diagCode === "dialing" ||
            diagCode === "stopped"
          ? "alert-warning"
          : "alert-secondary";

  const step1Done = Boolean(pppStatus.secret_configured && pppUser.trim());
  const step2Done = wan.mode === "pppoe";
  const step3Done = diagCode === "connected";

  return (
    <div className="row row-cards g-3">
      {/* Main WAN Configuration Card */}
      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between">
            <h3 className="card-title m-0">上网方式</h3>
            <span className="badge bg-secondary-lt font-mono-num">
              物理接口 {wan.interface}
            </span>
          </div>
          <div className="card-body">
            {/* Authentic Tabler SelectGroup Boxes */}
            <div className="row g-2 mb-4">
              {[
                {
                  id: "dhcp" as const,
                  title: "DHCP 自动获取",
                  desc: "上级路由/光猫自动分配 IPv4",
                  icon: <IconWorld size={20} />,
                },
                {
                  id: "static" as const,
                  title: "静态 IPv4",
                  desc: "手动指定地址、网关与 DNS",
                  icon: <IconSettings size={20} />,
                },
                {
                  id: "pppoe" as const,
                  title: "PPPoE 宽带拨号",
                  desc: "光猫改桥接，路由器直拨公网",
                  icon: <IconPlugConnected size={20} />,
                },
              ].map((opt) => (
                <div key={opt.id} className="col-md-4 d-flex">
                  <label className="form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0">
                    <input
                      type="radio"
                      name="wan-mode"
                      className="form-selectgroup-input"
                      checked={mode === opt.id}
                      onChange={() => setMode(opt.id)}
                    />
                    <span className="form-selectgroup-label d-flex align-items-center p-3 text-start h-100 w-100">
                      <span className="me-3 text-primary flex-shrink-0">{opt.icon}</span>
                      <span className="flex-fill min-w-0">
                        <span className="form-selectgroup-title fw-semibold d-block">
                          {opt.title}
                        </span>
                        <span className="text-secondary small">{opt.desc}</span>
                      </span>
                      <span className="form-selectgroup-check ms-2 flex-shrink-0" />
                    </span>
                  </label>
                </div>
              ))}
            </div>

            {mode === "static" && (
              <div className="row g-3">
                <div className="col-md-4">
                  <label className="form-label">WAN 地址与前缀</label>
                  <input
                    className="form-control font-mono-num"
                    placeholder="192.168.1.2/24"
                    value={address}
                    onChange={(e) => setAddress(e.target.value)}
                  />
                </div>
                <div className="col-md-4">
                  <label className="form-label">上游网关</label>
                  <input
                    className="form-control font-mono-num"
                    placeholder="192.168.1.1"
                    value={gateway}
                    onChange={(e) => setGateway(e.target.value)}
                  />
                </div>
                <div className="col-md-4">
                  <label className="form-label">上游 DNS（逗号分隔）</label>
                  <input
                    className="form-control font-mono-num"
                    placeholder="223.5.5.5, 114.114.114.114"
                    value={dns}
                    onChange={(e) => setDns(e.target.value)}
                  />
                </div>
              </div>
            )}

            {mode === "pppoe" && (
              <>
                <ul className="steps steps-counter steps-primary mb-4">
                  <li className={`step-item${!step1Done ? " active" : ""}`}>预存宽带账密</li>
                  <li className={`step-item${step1Done && !step2Done ? " active" : ""}`}>
                    切换并确认
                  </li>
                  <li className={`step-item${step2Done && !step3Done ? " active" : ""}`}>
                    桥接拨号连通
                  </li>
                </ul>

                <div className="row g-3">
                  <div className="col-md-5">
                    <label className="form-label">宽带账号（Username）</label>
                    <input
                      className="form-control font-mono-num"
                      placeholder="例如 051212345678@163.gd"
                      value={pppUser}
                      onChange={(e) => setPppUser(e.target.value)}
                    />
                  </div>
                  <div className="col-md-3">
                    <label className="form-label">MTU (576–1492)</label>
                    <input
                      type="number"
                      min={576}
                      max={1492}
                      className="form-control font-mono-num"
                      placeholder="1492"
                      value={pppMtu}
                      onChange={(e) => setPppMtu(e.target.value)}
                    />
                  </div>
                  <div className="col-md-4">
                    <label className="form-label d-flex align-items-center justify-content-between">
                      <span>宽带密码（0600 隔离）</span>
                      <span
                        className={`badge ${
                          pppStatus.secret_configured ? "bg-green-lt" : "bg-secondary-lt"
                        }`}
                      >
                        {pppStatus.secret_configured ? "已保存" : "未配置"}
                      </span>
                    </label>
                    <input
                      type="password"
                      autoComplete="new-password"
                      className="form-control"
                      placeholder="留空保持不变"
                      value={pppSecret}
                      onChange={(e) => setPppSecret(e.target.value)}
                    />
                  </div>
                </div>
              </>
            )}
          </div>

          <div className="card-footer d-flex align-items-center justify-content-between flex-wrap gap-2">
            <span className="text-secondary small">变更受 120 秒自动回滚保护。</span>
            <div className="btn-list">
              {mode === "pppoe" && (
                <button
                  type="button"
                  className="btn btn-outline-primary"
                  onClick={handleSaveProfile}
                  disabled={busy}
                >
                  预存账密（暂不断网）
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={handlePreview}
                disabled={busy}
              >
                {mode === "pppoe" ? "切换并连接 PPPoE" : "预览 WAN 变更"}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* PPPoE Live Status Card with Authentic Tabler datagrid */}
      <div className="col-12">
        <div className="card">
          <div className={`card-status-top ${statusTopColor}`} />
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title m-0">PPPoE 会话实况</h3>
            <div className="d-flex align-items-center gap-3">
              <label className="form-check form-switch m-0">
                <input
                  className="form-check-input"
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => setAutoRefresh(e.target.checked)}
                />
                <span className="form-check-label small">自动刷新 (3s)</span>
              </label>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={wan.mode !== "pppoe" || busy}
                onClick={handleRedial}
              >
                <IconRefresh size={14} className="me-1" /> 立即重拨
              </button>
            </div>
          </div>
          <div className="card-body">
            <div className={`alert ${diagAlertClass} py-2 px-3 small mb-3`}>
              {pppStatus.diagnosis_text ||
                (mode === "pppoe" ? "正在获取拨号状态…" : "当前未使用 PPPoE 模式")}
            </div>

            <div className="datagrid">
              <div className="datagrid-item">
                <div className="datagrid-title">拨号服务</div>
                <div className="datagrid-content">
                  <span
                    className={`status status-lite ${
                      pppStatus.unit_active
                        ? "status-green"
                        : mode === "pppoe"
                          ? "status-yellow"
                          : "status-secondary"
                    }`}
                  >
                    <span className="status-dot" />
                    {pppStatus.unit_active ? "运行中" : "未运行"}
                  </span>
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">PPP 接口</div>
                <div className="datagrid-content font-mono-num">
                  {pppStatus.interface || "ppp-wan"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">分配 IP / 网关</div>
                <div className="datagrid-content font-mono-num">
                  {pppStatus.local_ip
                    ? `${pppStatus.local_ip}${pppStatus.peer_ip ? " → " + pppStatus.peer_ip : ""}`
                    : "未分配"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">运营商 DNS</div>
                <div className="datagrid-content font-mono-num">
                  {pppStatus.dns?.length ? pppStatus.dns.join(", ") : "无"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">协商 MTU</div>
                <div className="datagrid-content font-mono-num">{pppStatus.mtu || 1492}</div>
              </div>
            </div>

            <details className="mt-3">
              <summary className="small text-secondary" style={{ cursor: "pointer" }}>
                查看原始 PPPoE 日志（已脱敏）
              </summary>
              <pre className="lrk-pre mt-2">{pppStatus.logs || "暂无 PPPoE 拨号日志"}</pre>
            </details>
          </div>
        </div>
      </div>
    </div>
  );
}
