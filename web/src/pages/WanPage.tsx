import { useEffect, useState } from "react";
import {
  IconAlertTriangle,
  IconPlugConnected,
  IconRefresh,
  IconSettings,
  IconWorld,
  IconWorldBolt,
} from "@tabler/icons-react";
import { api } from "../api/client";
import { fmtLifetime, splitListInput } from "../lib/format";
import type {
  IPv6Config,
  IPv6WANConfig,
  PPPoEStatus,
  StatusPayload,
  WANConfig,
} from "../types";

function defaultV6WanMode(wanMode: WANConfig["mode"], raw?: string): "auto" | "static" | "disabled" {
  if (wanMode === "pppoe") return "auto";
  if (wanMode === "static") {
    return raw === "disabled" ? "disabled" : "static";
  }
  if (raw === "static" || raw === "disabled" || raw === "auto") return raw;
  return "auto";
}

export function WanPage({
  status,
  isActive,
  onPreviewWan,
  onPreviewIPv6,
  onNotice,
}: {
  status: StatusPayload;
  isActive: boolean;
  onPreviewWan: (nextWan: WANConfig, nextIPv6?: IPv6Config) => Promise<void>;
  onPreviewIPv6: (nextIPv6?: IPv6Config) => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const wan = status.plan.Config.wan;
  const savedV6 = status.plan.Config.ipv6;
  const liveV6 = status.ipv6;
  const hasLegacyProxy = Boolean(status.plan.Proxy && !status.plan.custom_dae);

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

  // IPv6 dual-stack form state
  const [v6Enabled, setV6Enabled] = useState<boolean>(Boolean(savedV6?.enabled));
  const [v6WanMode, setV6WanMode] = useState<"auto" | "static" | "disabled">(() =>
    defaultV6WanMode(wan.mode, savedV6?.wan?.mode),
  );
  const [v6RequestPD, setV6RequestPD] = useState<boolean>(savedV6?.wan?.request_pd !== false);
  const [v6PDHint, setV6PDHint] = useState<string>(
    savedV6?.wan?.pd_hint_length ? String(savedV6.wan.pd_hint_length) : "60",
  );
  const [v6Address, setV6Address] = useState(savedV6?.wan?.address_cidr || "");
  const [v6Gateway, setV6Gateway] = useState(savedV6?.wan?.gateway || "");
  const [v6Dns, setV6Dns] = useState((savedV6?.wan?.dns || []).join(", "));
  const [v6Dirty, setV6Dirty] = useState(false);

  useEffect(() => {
    setMode(wan.mode);
    setAddress(wan.address_cidr || "");
    setGateway(wan.gateway || "");
    setDns((wan.dns || []).join(", "));
    setPppUser(wan.pppoe?.username || status.pppoe?.username || "");
    setPppMtu(String(wan.pppoe?.mtu || status.pppoe?.mtu || 1492));
    setPppStatus(status.pppoe || {});

    const cfg6 = status.plan.Config.ipv6;
    setV6Enabled(Boolean(cfg6?.enabled));
    setV6WanMode(defaultV6WanMode(wan.mode, cfg6?.wan?.mode));
    setV6RequestPD(cfg6?.wan?.request_pd !== false);
    setV6PDHint(cfg6?.wan?.pd_hint_length ? String(cfg6.wan.pd_hint_length) : "60");
    setV6Address(cfg6?.wan?.address_cidr || "");
    setV6Gateway(cfg6?.wan?.gateway || "");
    setV6Dns((cfg6?.wan?.dns || []).join(", "));
    setV6Dirty(false);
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

  const handleSelectWanMode = (nextMode: WANConfig["mode"]) => {
    setMode(nextMode);
    setV6WanMode((prev) => defaultV6WanMode(nextMode, prev));
  };

  const buildNextWan = async (): Promise<WANConfig> => {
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
    return nextWan;
  };

  const buildNextIPv6 = (targetWanMode: WANConfig["mode"]): IPv6Config | undefined => {
    if (!v6Enabled) {
      if (!savedV6) return undefined;
      return {
        enabled: false,
        wan: structuredClone(savedV6.wan || {}),
        lan: structuredClone(savedV6.lan || {}),
      };
    }
    const effMode = defaultV6WanMode(targetWanMode, v6WanMode);
    const nextLan = savedV6?.lan
      ? structuredClone(savedV6.lan)
      : { mode: "slaac" };
    if (!nextLan.mode) nextLan.mode = "slaac";

    const nextWan6: IPv6WANConfig = { mode: effMode };
    if (effMode === "auto") {
      nextWan6.request_pd = v6RequestPD;
      const hintRaw = v6PDHint.trim();
      if (hintRaw !== "") {
        const hintNum = Number(hintRaw);
        if (!Number.isInteger(hintNum) || hintNum < 48 || hintNum > 64) {
          throw new Error("PD 期望前缀长度必须是 48–64 的整数");
        }
        nextWan6.pd_hint_length = hintNum;
      }
    } else if (effMode === "static") {
      const addr = v6Address.trim();
      const gw = v6Gateway.trim();
      const dnsList = splitListInput(v6Dns);
      if (v6Enabled) {
        if (!addr) throw new Error("静态 IPv6 模式请填写 WAN IPv6 地址与前缀（如 2001:db8:1::2/64）");
        if (!gw) throw new Error("静态 IPv6 模式请填写上游 IPv6 网关");
        if (!dnsList.length) throw new Error("静态 IPv6 模式请填写至少一个上游 IPv6 DNS");
      }
      if (addr) nextWan6.address_cidr = addr;
      if (gw) nextWan6.gateway = gw;
      if (dnsList.length) nextWan6.dns = dnsList;
    }

    return {
      enabled: v6Enabled,
      wan: nextWan6,
      lan: nextLan,
    };
  };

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
      const nextWan = await buildNextWan();
      const shouldSyncV6 =
        v6Dirty || (Boolean(savedV6?.enabled) && mode !== wan.mode);
      const nextV6 = shouldSyncV6 ? buildNextIPv6(mode) : undefined;
      await onPreviewWan(nextWan, nextV6);
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewIPv6 = async () => {
    onNotice("");
    setBusy(true);
    try {
      if (v6Enabled && hasLegacyProxy) {
        throw new Error(
          "当前已启用旧版内建 IPv4 策略代理（Proxy），与 IPv6 双栈不兼容；请先在 DAE 页关闭内建代理或切换为自定义 DAE。",
        );
      }
      const nextV6 = buildNextIPv6(mode);
      if (mode !== wan.mode) {
        const nextWan = await buildNextWan();
        await onPreviewWan(nextWan, nextV6);
      } else {
        await onPreviewIPv6(nextV6);
      }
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

  const effectiveV6Mode = defaultV6WanMode(mode, v6WanMode);
  const v6ModeOptions: {
    id: "auto" | "static" | "disabled";
    title: string;
    desc: string;
    disabled: boolean;
    reason?: string;
  }[] = [
    {
      id: "auto",
      title: "自动获取（RA + DHCPv6-PD）",
      desc:
        mode === "pppoe"
          ? "IPv6CP + RS/RA + DHCPv6-PD 自动委派前缀"
          : "由受管 dhcpcd 申请地址与前缀委派（PD）",
      disabled: mode === "static",
      reason: mode === "static" ? "静态 WAN 不支持自动模式" : undefined,
    },
    {
      id: "static",
      title: "静态 IPv6",
      desc: "手动填写 WAN IPv6 地址、网关与 DNS",
      disabled: mode === "pppoe",
      reason: mode === "pppoe" ? "PPPoE 仅允许自动模式" : undefined,
    },
    {
      id: "disabled",
      title: "关闭 WAN IPv6",
      desc: "不获取公网 WAN IPv6（配合 LAN 静态前缀或 ULA 使用）",
      disabled: mode === "pppoe",
      reason: mode === "pppoe" ? "PPPoE 仅允许自动模式" : undefined,
    },
  ];

  const v6BothDisabled =
    v6Enabled && effectiveV6Mode === "disabled" && savedV6?.lan?.mode === "disabled";

  const v6TopColor = !liveV6?.enabled
    ? "bg-secondary"
    : liveV6.no_pd_warning
      ? "bg-warning"
      : liveV6.wan_addresses?.length || liveV6.pd_prefix || liveV6.lan_prefixes?.length
        ? "bg-green"
        : "bg-azure";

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
                      onChange={() => handleSelectWanMode(opt.id)}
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

      {/* IPv6 Dual-Stack Configuration & Live Status Card */}
      <div className="col-12">
        <div className="card">
          <div className={`card-status-top ${v6TopColor}`} />
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconWorldBolt size={18} className="text-primary" />
              IPv6 双栈
              <span className={`badge ${liveV6?.enabled ? "bg-green-lt" : "bg-secondary-lt"}`}>
                {liveV6?.enabled ? "运行中" : "已关闭"}
              </span>
            </h3>
            <label className="form-check form-switch m-0">
              <input
                className="form-check-input"
                type="checkbox"
                checked={v6Enabled}
                onChange={(e) => {
                  setV6Enabled(e.target.checked);
                  setV6Dirty(true);
                }}
              />
              <span className="form-check-label fw-medium">启用 IPv6 双栈</span>
            </label>
          </div>

          <div className="card-body">
            {hasLegacyProxy && v6Enabled && (
              <div className="alert alert-danger py-2 px-3 small mb-3 d-flex align-items-start gap-2">
                <IconAlertTriangle size={18} className="flex-shrink-0 mt-1" />
                <div>
                  <div className="fw-semibold">内建 IPv4 策略代理与 IPv6 双栈互斥</div>
                  <div>
                    当前正在使用旧版内建策略代理（<code>Plan.Proxy</code>），其防泄漏机制仅覆盖
                    IPv4。开启 IPv6 双栈前请先停用内建代理，或切换为自定义 DAE（
                    <code>/etc/dae/config.dae</code>）。
                  </div>
                </div>
              </div>
            )}

            {liveV6?.enabled && liveV6.no_pd_warning && (
              <div className="alert alert-warning py-2 px-3 small mb-3 d-flex align-items-start gap-2">
                <IconAlertTriangle size={18} className="flex-shrink-0 mt-1" />
                <div>
                  <div className="fw-semibold">上游未委派 IPv6 前缀（无 PD）</div>
                  <div>
                    上游未通过 DHCPv6-PD 分配子网前缀（常见于光猫处于路由模式、仅向 WAN
                    分配单个 <code>/64</code>）。路由器本机 IPv6 仍可工作，LAN 侧 IPv6
                    已优雅降级且不影响 IPv4 业务；如需内网全双栈请将光猫改桥接由本机 PPPoE
                    拨号，或在上级开启前缀委派（PD）。
                  </div>
                </div>
              </div>
            )}

            {v6BothDisabled && (
              <div className="alert alert-warning py-2 px-3 small mb-3">
                当前 LAN IPv6 已设为「仅路由器本机 IPv6（disabled）」，无法同时关闭 WAN IPv6；请先在
                DHCP / LAN 页面开启 LAN IPv6，或直接关闭上方 IPv6 双栈总开关。
              </div>
            )}

            {!v6Enabled ? (
              <div className="text-secondary small">
                当前处于纯 IPv4 单栈模式（默认封堵所有 IPv6 转发与监听）。开启开关后可配置 WAN
                IPv6 获取方式（RA + DHCPv6-PD / 静态）并在 DHCP 页面管理 LAN IPv6 分发。
              </div>
            ) : (
              <>
                <div className="row g-2 mb-3">
                  {v6ModeOptions.map((opt) => (
                    <div key={opt.id} className="col-md-4 d-flex">
                      <label
                        className={`form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0${
                          opt.disabled ? " opacity-50" : ""
                        }`}
                      >
                        <input
                          type="radio"
                          name="ipv6-wan-mode"
                          className="form-selectgroup-input"
                          checked={effectiveV6Mode === opt.id}
                          disabled={opt.disabled}
                          onChange={() => {
                            setV6WanMode(opt.id);
                            setV6Dirty(true);
                          }}
                        />
                        <span className="form-selectgroup-label d-flex align-items-center p-3 text-start h-100 w-100">
                          <span className="flex-fill min-w-0">
                            <span className="form-selectgroup-title fw-semibold d-block">
                              {opt.title}
                            </span>
                            <span className="text-secondary small d-block">
                              {opt.disabled && opt.reason ? opt.reason : opt.desc}
                            </span>
                          </span>
                          <span className="form-selectgroup-check ms-2 flex-shrink-0" />
                        </span>
                      </label>
                    </div>
                  ))}
                </div>

                {effectiveV6Mode === "auto" && (
                  <div className="row g-3 align-items-end mb-3">
                    <div className="col-md-6">
                      <label className="form-check form-switch m-0">
                        <input
                          className="form-check-input"
                          type="checkbox"
                          checked={v6RequestPD}
                          onChange={(e) => {
                            setV6RequestPD(e.target.checked);
                            setV6Dirty(true);
                          }}
                        />
                        <span className="form-check-label fw-medium">
                          申请前缀委派（DHCPv6-PD）
                        </span>
                      </label>
                      <div className="text-secondary small mt-1">
                        向运营商/上级申请公网子网前缀并自动注入 LAN 口通告（推荐开启）。
                      </div>
                    </div>
                    <div className="col-md-6">
                      <label className="form-label">期望 PD 前缀长度（48–64）</label>
                      <input
                        type="number"
                        min={48}
                        max={64}
                        className="form-control font-mono-num"
                        placeholder="60"
                        disabled={!v6RequestPD}
                        value={v6PDHint}
                        onChange={(e) => {
                          setV6PDHint(e.target.value);
                          setV6Dirty(true);
                        }}
                      />
                      <div className="form-hint">
                        默认 <code>60</code>（国内宽带常见 <code>/56</code> 或 <code>/60</code>），具体以运营商实际下发为准。
                      </div>
                    </div>
                  </div>
                )}

                {effectiveV6Mode === "static" && (
                  <div className="row g-3 mb-3">
                    <div className="col-md-4">
                      <label className="form-label">WAN IPv6 地址与前缀</label>
                      <input
                        className="form-control font-mono-num"
                        placeholder="2001:db8:1::2/64"
                        value={v6Address}
                        onChange={(e) => {
                          setV6Address(e.target.value);
                          setV6Dirty(true);
                        }}
                      />
                    </div>
                    <div className="col-md-4">
                      <label className="form-label">上游 IPv6 网关</label>
                      <input
                        className="form-control font-mono-num"
                        placeholder="2001:db8:1::1 或 fe80::1"
                        value={v6Gateway}
                        onChange={(e) => {
                          setV6Gateway(e.target.value);
                          setV6Dirty(true);
                        }}
                      />
                    </div>
                    <div className="col-md-4">
                      <label className="form-label">上游 IPv6 DNS（逗号/换行分隔）</label>
                      <input
                        className="form-control font-mono-num"
                        placeholder="2400:3200::1, 2400:3200:baba::1"
                        value={v6Dns}
                        onChange={(e) => {
                          setV6Dns(e.target.value);
                          setV6Dirty(true);
                        }}
                      />
                    </div>
                  </div>
                )}
              </>
            )}

            {/* Live WAN IPv6 & PD Runtime Status */}
            {liveV6 && (liveV6.enabled || liveV6.dhcp6c_active || liveV6.wan_addresses?.length) && (
              <div className="border-top pt-3 mt-3">
                <div className="d-flex align-items-center justify-content-between mb-2">
                  <span className="subheader">IPv6 实时运行状态</span>
                  {liveV6.updated_at && (
                    <span className="text-secondary small font-mono-num">
                      更新于 {liveV6.updated_at}
                    </span>
                  )}
                </div>
                <div className="datagrid">
                  <div className="datagrid-item">
                    <div className="datagrid-title">dhcp6c 服务</div>
                    <div className="datagrid-content">
                      <span
                        className={`status status-lite ${
                          liveV6.dhcp6c_active
                            ? "status-green"
                            : liveV6.wan_mode === "static"
                              ? "status-secondary"
                              : "status-yellow"
                        }`}
                      >
                        <span className="status-dot" />
                        {liveV6.dhcp6c_active
                          ? "运行中"
                          : liveV6.wan_mode === "static"
                            ? "静态无需"
                            : "未运行"}
                      </span>
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">WAN IPv6 地址</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.wan_addresses?.length ? liveV6.wan_addresses.join(", ") : "暂未获取"}
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">WAN IPv6 网关</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.wan_gateway || "—"}
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">上游 IPv6 DNS</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.wan_dns?.length ? liveV6.wan_dns.join(", ") : "—"}
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">委派前缀（PD）</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.pd_prefix ? (
                        <span>
                          {liveV6.pd_prefix}
                          {liveV6.pd_length && !liveV6.pd_prefix.includes("/")
                            ? `/${liveV6.pd_length}`
                            : ""}
                        </span>
                      ) : liveV6.no_pd_warning ? (
                        <span className="text-warning">未委派（无 PD）</span>
                      ) : (
                        "—"
                      )}
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">PD 租期（首选 / 有效）</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.pd_preferred_lft || liveV6.pd_valid_lft
                        ? `${fmtLifetime(liveV6.pd_preferred_lft)} / ${fmtLifetime(liveV6.pd_valid_lft)}`
                        : "—"}
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">LAN 生效前缀</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.lan_prefixes?.length ? liveV6.lan_prefixes.join(", ") : "—"}
                    </div>
                  </div>
                  <div className="datagrid-item">
                    <div className="datagrid-title">最近事件</div>
                    <div className="datagrid-content font-mono-num">
                      {liveV6.last_event || "—"}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="card-footer d-flex align-items-center justify-content-between flex-wrap gap-2">
            <span className="text-secondary small">
              {mode !== wan.mode
                ? "预览将同时包含上方尚未应用的 WAN 上网方式变更。"
                : "动态 IPv6/PD 获取失败不会触发 IPv4 事务回滚，保障业务不中断。"}
            </span>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || (hasLegacyProxy && v6Enabled) || v6BothDisabled}
              onClick={handlePreviewIPv6}
            >
              预览 IPv6 双栈变更
            </button>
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
