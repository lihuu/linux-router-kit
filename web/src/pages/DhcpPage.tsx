import { useEffect, useMemo, useState } from "react";
import {
  IconAlertTriangle,
  IconArrowRight,
  IconCheck,
  IconCopy,
  IconDice5,
  IconNetwork,
  IconPlus,
  IconServerCog,
  IconTrash,
  IconWorldBolt,
} from "@tabler/icons-react";
import { copyText, generateRandomULAPrefix } from "../lib/format";
import type { IPv6Config, StaticLease, StatusPayload, TabKey } from "../types";

export function DhcpPage({
  status,
  leases,
  prefill,
  onClearPrefill,
  onChangeLeases,
  onPreviewDhcp,
  onPreviewIPv6Lan,
  onSelectTab,
  onQuickPinhole,
  onNotice,
}: {
  status: StatusPayload;
  leases: StaticLease[];
  prefill: StaticLease | null;
  onClearPrefill: () => void;
  onChangeLeases: (next: StaticLease[]) => void;
  onPreviewDhcp: (dhcpStart: string, dhcpEnd: string) => Promise<void>;
  onPreviewIPv6Lan: (nextIPv6: IPv6Config) => Promise<void>;
  onSelectTab: (tab: TabKey) => void;
  onQuickPinhole?: (target: string, mode: "suffix" | "address", name?: string) => void;
  onNotice: (msg: string) => void;
}) {
  const lan = status.plan.Config.lan;
  const savedV6 = status.plan.Config.ipv6;
  const liveV6 = status.ipv6;
  const ipv6GlobalOn = Boolean(savedV6?.enabled);
  const neighbors = status.ipv6_neighbors || [];
  const activeV6RulesCount = (status.plan.Config.ipv6_rules || []).filter((r) => !r.disabled).length;

  const [start, setStart] = useState(lan.dhcp_start || "");
  const [end, setEnd] = useState(lan.dhcp_end || "");
  const [mac, setMac] = useState("");
  const [ip, setIp] = useState("");
  const [name, setName] = useState("");

  // LAN IPv6 draft
  const [lanV6Mode, setLanV6Mode] = useState<"slaac" | "disabled">(
    savedV6?.lan?.mode === "disabled" ? "disabled" : "slaac",
  );
  const [staticPrefix, setStaticPrefix] = useState(savedV6?.lan?.static_prefix || "");
  const [ulaEnabled, setUlaEnabled] = useState(Boolean(savedV6?.lan?.ula_enabled));
  const [ulaPrefix, setUlaPrefix] = useState(savedV6?.lan?.ula_prefix || "");
  const [copiedKey, setCopiedKey] = useState("");

  useEffect(() => {
    setStart(lan.dhcp_start || "");
    setEnd(lan.dhcp_end || "");
  }, [lan.dhcp_start, lan.dhcp_end]);

  useEffect(() => {
    setLanV6Mode(savedV6?.lan?.mode === "disabled" ? "disabled" : "slaac");
    setStaticPrefix(savedV6?.lan?.static_prefix || "");
    setUlaEnabled(Boolean(savedV6?.lan?.ula_enabled));
    setUlaPrefix(savedV6?.lan?.ula_prefix || "");
  }, [status.plan.Config.ipv6]);

  useEffect(() => {
    if (!prefill) return;
    setMac(prefill.mac || "");
    setIp(prefill.ip || "");
    setName(prefill.name && prefill.name !== "未命名设备" ? prefill.name : "");
    onClearPrefill();
  }, [prefill, onClearPrefill]);

  // Map MAC -> hostname for friendly display in NDP table
  const macNameMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const s of leases) {
      if (s.mac && s.name) m.set(s.mac.toLowerCase(), s.name);
    }
    for (const l of status.leases || []) {
      if (l.mac && l.hostname && !m.has(l.mac.toLowerCase())) {
        m.set(l.mac.toLowerCase(), l.hostname);
      }
    }
    return m;
  }, [leases, status.leases]);

  const handleAdd = () => {
    onNotice("");
    const m = mac.trim().toLowerCase();
    const a = ip.trim();
    const n = name.trim();
    if (!m || !a) {
      onNotice("请填写 MAC 地址和固定 IP");
      return;
    }
    if (leases.some((x) => x.mac.toLowerCase() === m || x.ip === a)) {
      onNotice("列表中已存在相同 MAC 或 IP");
      return;
    }
    onChangeLeases([...leases, n ? { mac: m, ip: a, name: n } : { mac: m, ip: a }]);
    setMac("");
    setIp("");
    setName("");
  };

  const handlePreviewIPv6Lan = async () => {
    onNotice("");
    if (!ipv6GlobalOn || !savedV6) {
      onNotice("请先在「上网方式 (WAN)」页面开启 IPv6 双栈开关。");
      return;
    }
    if (lanV6Mode === "disabled") {
      if (savedV6.wan?.mode === "disabled") {
        onNotice("WAN 与 LAN IPv6 不能同时关闭；如需停用 IPv6 请在 WAN 页面关闭双栈总开关。");
        return;
      }
      if (activeV6RulesCount > 0) {
        onNotice(
          `当前存在 ${activeV6RulesCount} 条已启用的 IPv6 入站放行规则，切换为仅路由器本机 IPv6 前请先在「端口转发 / 防火墙」中停用或删除这些规则。`,
        );
        return;
      }
    }
    if (lanV6Mode === "slaac" && ulaEnabled && !ulaPrefix.trim()) {
      onNotice("启用 ULA 时必须填写合法的 fd00::/8 内 /64 前缀（可点击右侧按钮随机生成）。");
      return;
    }

    const nextV6: IPv6Config = {
      enabled: savedV6.enabled,
      wan: structuredClone(savedV6.wan || {}),
      lan:
        lanV6Mode === "disabled"
          ? { mode: "disabled" }
          : {
              mode: "slaac",
              ...(staticPrefix.trim() ? { static_prefix: staticPrefix.trim() } : {}),
              ...(ulaEnabled
                ? { ula_enabled: true, ula_prefix: ulaPrefix.trim() }
                : ulaPrefix.trim()
                  ? { ula_enabled: false, ula_prefix: ulaPrefix.trim() }
                  : {}),
            },
    };
    await onPreviewIPv6Lan(nextV6);
  };

  const handleCopySuffix = async (key: string, suffix: string) => {
    const ok = await copyText(suffix);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? "" : prev));
      }, 1800);
    } else {
      onNotice(`复制失败，请手动复制后缀：${suffix}`);
    }
  };

  const lanPrefixes = liveV6?.lan_prefixes || [];

  return (
    <div className="row row-cards g-3">
      {/* Pool Card */}
      <div className="col-12">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconServerCog size={18} className="text-primary" />
              DHCP 地址池
            </h3>
          </div>
          <div className="card-body">
            <div className="datagrid mb-4">
              <div className="datagrid-item">
                <div className="datagrid-title">LAN 网关与前缀</div>
                <div className="datagrid-content font-mono-num">{lan.address_cidr}</div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">静态绑定数</div>
                <div className="datagrid-content font-mono-num">{leases.length} 条</div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">当前在线租约</div>
                <div className="datagrid-content font-mono-num">
                  {(status.leases || []).length} 条
                </div>
              </div>
            </div>
            <div className="row g-3">
              <div className="col-md-6">
                <label className="form-label">地址池起始 IP</label>
                <input
                  className="form-control font-mono-num"
                  value={start}
                  onChange={(e) => setStart(e.target.value)}
                />
              </div>
              <div className="col-md-6">
                <label className="form-label">地址池结束 IP</label>
                <input
                  className="form-control font-mono-num"
                  value={end}
                  onChange={(e) => setEnd(e.target.value)}
                />
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Static Leases */}
      <div className="col-12">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title m-0">静态 IP 绑定</h3>
          </div>
          <div className="card-body border-bottom">
            <div className="row g-2 align-items-end">
              <div className="col-md-3">
                <label className="form-label">MAC 地址</label>
                <input
                  className="form-control font-mono-num"
                  placeholder="aa:bb:cc:dd:ee:ff"
                  value={mac}
                  onChange={(e) => setMac(e.target.value)}
                />
              </div>
              <div className="col-md-3">
                <label className="form-label">固定 IPv4</label>
                <input
                  className="form-control font-mono-num"
                  placeholder="192.168.2.50"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                />
              </div>
              <div className="col-md-3">
                <label className="form-label">设备名称（可选）</label>
                <input
                  className="form-control"
                  placeholder="nas-server"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="col-md-3">
                <button type="button" className="btn btn-outline-primary w-100" onClick={handleAdd}>
                  <IconPlus size={16} className="me-1" /> 添加绑定
                </button>
              </div>
            </div>
          </div>

          {!leases.length ? (
            <div className="card-body">
              <div className="empty py-3">
                <p className="empty-title">暂无静态绑定</p>
                <p className="empty-subtitle text-secondary small">
                  可在上方添加或从监控中心一键「固定 IP」。
                </p>
              </div>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="table table-vcenter card-table table-hover">
                <thead>
                  <tr>
                    <th>设备</th>
                    <th>固定 IP</th>
                    <th>MAC 地址</th>
                    <th className="w-1">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {leases.map((sl, idx) => (
                    <tr key={`${sl.mac}-${idx}`}>
                      <td>
                        <div className="d-flex align-items-center gap-2">
                          <span className="avatar avatar-sm bg-primary-lt">
                            {(sl.name || sl.ip).slice(0, 1).toUpperCase()}
                          </span>
                          <span className="fw-medium">{sl.name || "未命名设备"}</span>
                        </div>
                      </td>
                      <td className="font-mono-num">{sl.ip}</td>
                      <td className="font-mono-num text-secondary">{sl.mac}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-outline-danger"
                          onClick={() => onChangeLeases(leases.filter((_, i) => i !== idx))}
                        >
                          <IconTrash size={14} className="me-1" /> 删除
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="card-footer d-flex align-items-center justify-content-between">
            <span className="text-secondary small">静态 IP 不得与网关及动态地址池重叠。</span>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onPreviewDhcp(start.trim(), end.trim())}
            >
              预览 DHCP 与绑定变更
            </button>
          </div>
        </div>
      </div>

      {/* LAN IPv6 Distribution Card */}
      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconWorldBolt size={18} className="text-primary" />
              LAN IPv6 分发
            </h3>
            <span
              className={`badge ${
                !ipv6GlobalOn
                  ? "bg-secondary-lt"
                  : lanV6Mode === "disabled"
                    ? "bg-yellow-lt"
                    : "bg-green-lt"
              }`}
            >
              {!ipv6GlobalOn
                ? "IPv6 双栈未开启"
                : lanV6Mode === "disabled"
                  ? "仅路由器本机"
                  : "SLAAC + 无状态 DHCPv6"}
            </span>
          </div>

          <div className="card-body">
            {!ipv6GlobalOn && (
              <div className="alert alert-secondary py-2 px-3 small mb-3 d-flex align-items-center justify-content-between flex-wrap gap-2">
                <span>
                  全局 IPv6 双栈尚未启用。请先在「上网方式 (WAN)」页面开启 IPv6 双栈开关后再配置
                  LAN IPv6 分发。
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-primary"
                  onClick={() => onSelectTab("wan")}
                >
                  前往 WAN 设置 <IconArrowRight size={14} className="ms-1" />
                </button>
              </div>
            )}

            {ipv6GlobalOn && liveV6?.no_pd_warning && lanV6Mode === "slaac" && (
              <div className="alert alert-warning py-2 px-3 small mb-3 d-flex align-items-start gap-2">
                <IconAlertTriangle size={16} className="flex-shrink-0 mt-1" />
                <span>
                  上游暂未委派 PD 前缀，LAN 侧当前无公网 <code>/64</code>{" "}
                  前缀可通告（如需内网稳定 IPv6 互通，可在下方高级设置中配置静态前缀或开启 ULA）。
                </span>
              </div>
            )}

            <div className="datagrid mb-3">
              <div className="datagrid-item">
                <div className="datagrid-title">当前生效 LAN /64 前缀</div>
                <div className="datagrid-content font-mono-num">
                  {lanPrefixes.length ? (
                    <div className="d-flex flex-wrap gap-1">
                      {lanPrefixes.map((p) => (
                        <span key={p} className="badge bg-blue-lt font-mono-num">
                          {p}
                        </span>
                      ))}
                    </div>
                  ) : (
                    "暂无生效前缀"
                  )}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">上游委派 PD 前缀</div>
                <div className="datagrid-content font-mono-num">
                  {liveV6?.pd_prefix
                    ? `${liveV6.pd_prefix}${
                        liveV6.pd_length && !liveV6.pd_prefix.includes("/")
                          ? `/${liveV6.pd_length}`
                          : ""
                      }`
                    : "—"}
                </div>
              </div>
            </div>

            <div className="row g-2 mb-3">
              {[
                {
                  id: "slaac" as const,
                  title: "SLAAC + 无状态 DHCPv6（推荐）",
                  desc: "通过 dnsmasq 自动通告公网 /64（RA + RDNSS + Option6），全终端兼容且动态换前缀无缝收敛",
                },
                {
                  id: "disabled" as const,
                  title: "仅路由器本机 IPv6（关闭 LAN 分发）",
                  desc: "LAN 口保持纯 IPv4，仅路由器本机访问公网 IPv6（同时关闭 IPv6 转发与 Pinhole）",
                },
              ].map((opt) => (
                <div key={opt.id} className="col-md-6 d-flex">
                  <label
                    className={`form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0${
                      !ipv6GlobalOn ? " opacity-50" : ""
                    }`}
                  >
                    <input
                      type="radio"
                      name="ipv6-lan-mode"
                      className="form-selectgroup-input"
                      disabled={!ipv6GlobalOn}
                      checked={lanV6Mode === opt.id}
                      onChange={() => setLanV6Mode(opt.id)}
                    />
                    <span className="form-selectgroup-label d-flex align-items-center p-3 text-start h-100 w-100">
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

            {lanV6Mode === "disabled" && activeV6RulesCount > 0 && (
              <div className="alert alert-warning py-2 px-3 small mb-3">
                检测到 {activeV6RulesCount} 条已启用的 IPv6 入站放行（Pinhole）规则。切换为「关闭
                LAN 分发」前需先在「端口转发 / 防火墙」页停用或删除这些规则。
              </div>
            )}

            <details
              className="border rounded p-3 bg-body-tertiary"
              open={Boolean(staticPrefix || ulaEnabled)}
            >
              <summary className="small fw-semibold text-secondary" style={{ cursor: "pointer" }}>
                高级前缀设置（静态 LAN /64 前缀与内网 ULA）
              </summary>
              <div className="row g-3 mt-1">
                <div className="col-md-6">
                  <label className="form-label">静态 LAN 公网前缀（可选，/64）</label>
                  <input
                    className="form-control font-mono-num"
                    placeholder="例如 2001:db8:2::/64"
                    disabled={!ipv6GlobalOn || lanV6Mode === "disabled"}
                    value={staticPrefix}
                    onChange={(e) => setStaticPrefix(e.target.value)}
                  />
                  <div className="form-hint">
                    用于静态 WAN IPv6 或固定前缀场景，须为规范化公网 <code>/64</code> 前缀。
                  </div>
                </div>
                <div className="col-md-6">
                  <div className="d-flex align-items-center justify-content-between mb-1">
                    <label className="form-label m-0">内网 ULA 前缀（fd00::/8 · /64）</label>
                    <label className="form-check form-switch m-0">
                      <input
                        className="form-check-input"
                        type="checkbox"
                        disabled={!ipv6GlobalOn || lanV6Mode === "disabled"}
                        checked={ulaEnabled}
                        onChange={(e) => {
                          const checked = e.target.checked;
                          setUlaEnabled(checked);
                          if (checked && !ulaPrefix.trim()) {
                            setUlaPrefix(generateRandomULAPrefix());
                          }
                        }}
                      />
                      <span className="form-check-label small">启用 ULA</span>
                    </label>
                  </div>
                  <div className="input-group">
                    <input
                      className="form-control font-mono-num"
                      placeholder="fd12:3456:789a::/64"
                      disabled={!ipv6GlobalOn || lanV6Mode === "disabled" || !ulaEnabled}
                      value={ulaPrefix}
                      onChange={(e) => setUlaPrefix(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-outline-secondary"
                      disabled={!ipv6GlobalOn || lanV6Mode === "disabled"}
                      onClick={() => {
                        setUlaEnabled(true);
                        setUlaPrefix(generateRandomULAPrefix());
                      }}
                      title="按 RFC 4193 一键随机生成 fdxx::/64"
                    >
                      <IconDice5 size={16} className="me-1" /> 随机生成
                    </button>
                  </div>
                  <div className="form-hint">
                    默认关闭；启用后仅用于内网稳定通信，防火墙严格禁止 ULA 泄漏至公网 WAN。
                  </div>
                </div>
              </div>
            </details>
          </div>

          <div className="card-footer d-flex align-items-center justify-content-between flex-wrap gap-2">
            <span className="text-secondary small">
              修改 LAN IPv6 分发后将自动更新 dnsmasq RA、Netplan 与 nftables，并受 120 秒回滚保护。
            </span>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!ipv6GlobalOn}
              onClick={handlePreviewIPv6Lan}
            >
              预览 LAN IPv6 变更
            </button>
          </div>
        </div>
      </div>

      {/* IPv6 NDP Neighbors & Suffixes Card */}
      <div className="col-12">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconNetwork size={18} className="text-primary" />
              IPv6 邻居与设备后缀（NDP）
            </h3>
            <span className="badge bg-secondary-lt font-mono-num">{neighbors.length} 条记录</span>
          </div>

          {!neighbors.length ? (
            <div className="card-body">
              <div className="empty py-3">
                <p className="empty-title">暂无 IPv6 邻居记录</p>
                <p className="empty-subtitle text-secondary small">
                  {ipv6GlobalOn
                    ? "内网终端发起 IPv6 通信后，NDP 邻居与接口后缀将自动显示在此处。"
                    : "开启 IPv6 双栈后可在此查看内网设备的公网地址与接口后缀。"}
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
                    <th>设备 / MAC</th>
                    <th>状态</th>
                    <th>接口后缀（Suffix）</th>
                    <th className="w-1">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {neighbors.map((n, idx) => {
                    const hostName = n.mac ? macNameMap.get(n.mac.toLowerCase()) : undefined;
                    const scopeBadge = n.is_global
                      ? { cls: "bg-green-lt", label: "公网 GUA" }
                      : n.is_ula
                        ? { cls: "bg-purple-lt", label: "ULA" }
                        : { cls: "bg-secondary-lt", label: "链路本地" };
                    const rowKey = `${n.ip}-${idx}`;
                    return (
                      <tr key={rowKey}>
                        <td className="font-mono-num small fw-medium">{n.ip}</td>
                        <td>
                          <span className={`badge ${scopeBadge.cls}`}>{scopeBadge.label}</span>
                        </td>
                        <td>
                          {hostName && <div className="fw-medium small">{hostName}</div>}
                          <div className="font-mono-num text-secondary small">{n.mac || "—"}</div>
                        </td>
                        <td>
                          <span className="badge bg-secondary-lt font-mono-num">
                            {n.state || "—"}
                          </span>
                        </td>
                        <td className="font-mono-num small">
                          {n.suffix || <span className="text-secondary">—</span>}
                        </td>
                        <td>
                          <div className="btn-list flex-nowrap">
                            {n.suffix && (
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-primary"
                                onClick={() => handleCopySuffix(rowKey, n.suffix!)}
                                title="复制接口后缀用于动态前缀免疫的 IPv6 入站放行规则"
                              >
                                {copiedKey === rowKey ? (
                                  <>
                                    <IconCheck size={14} className="me-1" /> 已复制
                                  </>
                                ) : (
                                  <>
                                    <IconCopy size={14} className="me-1" /> 复制后缀
                                  </>
                                )}
                              </button>
                            )}
                            {n.suffix && onQuickPinhole && (
                              <button
                                type="button"
                                className="btn btn-sm btn-outline-secondary"
                                onClick={() => onQuickPinhole(n.suffix!, "suffix", hostName)}
                                title="前往 IPv6 入站放行预填该设备后缀"
                              >
                                放行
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
