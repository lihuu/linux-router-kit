import { useEffect, useMemo, useState } from "react";
import {
  IconAlertTriangle,
  IconArrowRight,
  IconArrowsLeftRight,
  IconEdit,
  IconInfoCircle,
  IconPlus,
  IconShieldCheck,
  IconTrash,
} from "@tabler/icons-react";
import { formatPFHits } from "../lib/format";
import type {
  IPv6FirewallRule,
  IPv6NeighborEntry,
  LeaseEntry,
  PortForward,
  StaticLease,
  StatusPayload,
  TabKey,
} from "../types";

export function ForwardsPage({
  status,
  forwards,
  ipv6Rules,
  counters,
  staticLeases,
  onlineLeases,
  ipv6Neighbors,
  prefill,
  ipv6Prefill,
  onClearPrefill,
  onClearIPv6Prefill,
  onChangeForwards,
  onChangeIPv6Rules,
  onPreviewForwards,
  onSelectTab,
  onNotice,
}: {
  status: StatusPayload;
  forwards: PortForward[];
  ipv6Rules: IPv6FirewallRule[];
  counters: Record<string, [number, number]>;
  staticLeases: StaticLease[];
  onlineLeases: LeaseEntry[];
  ipv6Neighbors: IPv6NeighborEntry[];
  prefill: { ip: string; name?: string } | null;
  ipv6Prefill: { target: string; mode: "suffix" | "address"; name?: string } | null;
  onClearPrefill: () => void;
  onClearIPv6Prefill: () => void;
  onChangeForwards: (next: PortForward[]) => void;
  onChangeIPv6Rules: (next: IPv6FirewallRule[]) => void;
  onPreviewForwards: () => Promise<void>;
  onSelectTab: (tab: TabKey) => void;
  onNotice: (msg: string) => void;
}) {
  const [subTab, setSubTab] = useState<"ipv4" | "ipv6">("ipv4");

  // IPv4 DNAT form state
  const [name, setName] = useState("");
  const [proto, setProto] = useState<PortForward["protocol"]>("tcp");
  const [extPort, setExtPort] = useState("");
  const [ip, setIp] = useState("");
  const [intPort, setIntPort] = useState("");
  const [editIdx, setEditIdx] = useState(-1);

  // IPv6 Pinhole form state
  const [v6Name, setV6Name] = useState("");
  const [v6Proto, setV6Proto] = useState<"tcp" | "udp" | "both">("tcp");
  const [v6MatchMode, setV6MatchMode] = useState<"suffix" | "address">("suffix");
  const [v6Target, setV6Target] = useState("");
  const [v6Port, setV6Port] = useState("");
  const [v6PortEnd, setV6PortEnd] = useState("");
  const [v6EditIdx, setV6EditIdx] = useState(-1);

  const ipv6Enabled = Boolean(status.plan.Config.ipv6?.enabled);
  const lanIPv6Disabled = ipv6Enabled && status.plan.Config.ipv6?.lan?.mode === "disabled";

  useEffect(() => {
    if (!prefill) return;
    setSubTab("ipv4");
    setIp(prefill.ip || "");
    if (prefill.name && prefill.name !== "未命名设备") setName(prefill.name);
    onClearPrefill();
  }, [prefill, onClearPrefill]);

  useEffect(() => {
    if (!ipv6Prefill) return;
    setSubTab("ipv6");
    setV6MatchMode(ipv6Prefill.mode || "suffix");
    setV6Target(ipv6Prefill.target || "");
    if (ipv6Prefill.name && ipv6Prefill.name !== "未命名设备") setV6Name(ipv6Prefill.name);
    onClearIPv6Prefill();
  }, [ipv6Prefill, onClearIPv6Prefill]);

  const macNameMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const s of staticLeases) {
      if (s.mac && s.name) m.set(s.mac.toLowerCase(), s.name);
    }
    for (const l of onlineLeases) {
      if (l.mac && l.hostname && !m.has(l.mac.toLowerCase())) {
        m.set(l.mac.toLowerCase(), l.hostname);
      }
    }
    return m;
  }, [staticLeases, onlineLeases]);

  const deviceOptions = useMemo(() => {
    const seen = new Set<string>();
    const opts: { ip: string; label: string }[] = [];
    for (const s of staticLeases) {
      if (!seen.has(s.ip)) {
        seen.add(s.ip);
        opts.push({ ip: s.ip, label: `${s.ip}（静态绑定${s.name ? "：" + s.name : ""}）` });
      }
    }
    for (const l of onlineLeases) {
      if (!seen.has(l.ip)) {
        seen.add(l.ip);
        opts.push({ ip: l.ip, label: `${l.ip}（在线租约${l.hostname ? "：" + l.hostname : ""}）` });
      }
    }
    return opts;
  }, [staticLeases, onlineLeases]);

  const v6QuickOptions = useMemo(() => {
    const seen = new Set<string>();
    const opts: { value: string; label: string; host?: string }[] = [];
    for (const n of ipv6Neighbors) {
      const host = n.mac ? macNameMap.get(n.mac.toLowerCase()) : undefined;
      if (v6MatchMode === "suffix") {
        if (!n.suffix || seen.has(n.suffix)) continue;
        seen.add(n.suffix);
        const tag = n.is_global ? "GUA" : n.is_ula ? "ULA" : "链路本地";
        const extra = [host, n.mac, tag].filter(Boolean).join(" · ");
        opts.push({
          value: n.suffix,
          label: `${n.suffix}${extra ? `（${extra}）` : ""}`,
          host,
        });
      } else {
        if (!n.is_global || seen.has(n.ip)) continue;
        seen.add(n.ip);
        const extra = [host, n.mac].filter(Boolean).join(" · ");
        opts.push({
          value: n.ip,
          label: `${n.ip}${extra ? `（${extra}）` : ""}`,
          host,
        });
      }
    }
    return opts;
  }, [ipv6Neighbors, v6MatchMode, macNameMap]);

  const previewInfo = useMemo(() => {
    const ext = Number(extPort);
    const intP = Number(intPort) || ext;
    if (!ext && !ip.trim()) return null;
    if (!ext || ext < 1 || ext > 65535) {
      return { err: true, text: "外部端口必须在 1–65535 之间。" };
    }
    if (intP < 1 || intP > 65535) {
      return { err: true, text: "内部目标端口必须在 1–65535 之间。" };
    }
    const pLabel = proto === "both" ? "TCP + UDP" : proto.toUpperCase();
    return {
      err: false,
      text: `WAN ${pLabel}/${ext} → ${ip.trim() || "<内网 IP>"}:${intP}`,
    };
  }, [proto, extPort, ip, intPort]);

  const v6PreviewInfo = useMemo(() => {
    const p = Number(v6Port);
    const pEnd = v6PortEnd.trim() ? Number(v6PortEnd) : 0;
    if (!p && !v6Target.trim()) return null;
    if (!p || p < 1 || p > 65535) {
      return { err: true, text: "端口必须在 1–65535 之间。" };
    }
    if (v6PortEnd.trim() && (!Number.isInteger(pEnd) || pEnd < p || pEnd > 65535)) {
      return { err: true, text: "结束端口必须大于等于起始端口且不超过 65535。" };
    }
    const pLabel = v6Proto === "both" ? "TCP + UDP" : v6Proto.toUpperCase();
    const portDesc = pEnd && pEnd !== p ? `${p}–${pEnd}` : String(p);
    const modeLabel = v6MatchMode === "suffix" ? "接口后缀" : "完整公网地址";
    return {
      err: false,
      text: `放行 WAN→LAN ${pLabel}/${portDesc} → [${modeLabel}] ${v6Target.trim() || "<目标>"}`,
    };
  }, [v6Proto, v6MatchMode, v6Target, v6Port, v6PortEnd]);

  const resetForm = () => {
    setEditIdx(-1);
    setName("");
    setProto("tcp");
    setExtPort("");
    setIp("");
    setIntPort("");
  };

  const resetV6Form = () => {
    setV6EditIdx(-1);
    setV6Name("");
    setV6Proto("tcp");
    setV6MatchMode("suffix");
    setV6Target("");
    setV6Port("");
    setV6PortEnd("");
  };

  const handleSave = () => {
    onNotice("");
    const ext = Number(extPort);
    const targetIp = ip.trim();
    const intRaw = intPort.trim();
    const intP = intRaw ? Number(intRaw) : 0;
    if (!Number.isInteger(ext) || ext < 1 || ext > 65535) {
      onNotice("外部端口必须在 1–65535 之间");
      return;
    }
    if (!targetIp) {
      onNotice("请填写内部目标 IP");
      return;
    }
    if (intRaw && (!Number.isInteger(intP) || intP < 1 || intP > 65535)) {
      onNotice("内部目标端口必须在 1–65535 之间");
      return;
    }
    const conflict = forwards.some(
      (x, i) =>
        i !== editIdx &&
        x.external_port === ext &&
        (x.protocol === proto || x.protocol === "both" || proto === "both"),
    );
    if (conflict) {
      onNotice(`外部端口 ${proto.toUpperCase()}/${ext} 与现有规则冲突`);
      return;
    }
    const prevDisabled = editIdx >= 0 ? Boolean(forwards[editIdx].disabled) : false;
    const item: PortForward = { protocol: proto, external_port: ext, internal_ip: targetIp };
    if (intP && intP !== ext) item.internal_port = intP;
    if (name.trim()) item.name = name.trim();
    if (prevDisabled) item.disabled = true;

    const next = [...forwards];
    if (editIdx >= 0) next[editIdx] = item;
    else next.push(item);
    onChangeForwards(next);
    resetForm();
  };

  const handleSaveV6 = () => {
    onNotice("");
    const portNum = Number(v6Port);
    const endRaw = v6PortEnd.trim();
    const portEndNum = endRaw ? Number(endRaw) : 0;
    const target = v6Target.trim();

    if (!target) {
      onNotice(
        v6MatchMode === "suffix"
          ? "请填写目标设备的 IPv6 接口后缀（如 ::1234:5678:9abc:def0）"
          : "请填写目标设备的完整公网 IPv6 地址（GUA）",
      );
      return;
    }
    if (v6MatchMode === "suffix") {
      if (target === "::" || (!target.startsWith("::") && !/^0+:0+:0+:0+:/.test(target))) {
        onNotice("接口后缀必须为非全零的 64 位接口 ID（高 64 位全 0），例如 ::1234:5678:9abc:def0");
        return;
      }
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onNotice("端口必须在 1–65535 之间");
      return;
    }
    if (endRaw && (!Number.isInteger(portEndNum) || portEndNum < portNum || portEndNum > 65535)) {
      onNotice("结束端口必须为整数且大于等于起始端口（不超过 65535）");
      return;
    }

    const effEnd = portEndNum && portEndNum >= portNum ? portEndNum : portNum;
    const prevDisabled = v6EditIdx >= 0 ? Boolean(ipv6Rules[v6EditIdx].disabled) : false;
    if (!prevDisabled) {
      const overlap = ipv6Rules.some((r, i) => {
        if (i === v6EditIdx || r.disabled) return false;
        const rMode = (r.match_mode || "suffix") === "address" ? "address" : "suffix";
        if (rMode !== v6MatchMode) return false;
        if (r.target.toLowerCase() !== target.toLowerCase()) return false;
        const protoOverlap = r.protocol === v6Proto || r.protocol === "both" || v6Proto === "both";
        if (!protoOverlap) return false;
        const rEnd = r.port_end && r.port_end >= r.port ? r.port_end : r.port;
        return portNum <= rEnd && r.port <= effEnd;
      });
      if (overlap) {
        onNotice("同目标与协议下已存在重叠的端口范围规则");
        return;
      }
    }

    const item: IPv6FirewallRule = {
      protocol: v6Proto,
      match_mode: v6MatchMode,
      target,
      port: portNum,
    };
    if (portEndNum && portEndNum > portNum) item.port_end = portEndNum;
    if (v6Name.trim()) item.name = v6Name.trim();
    if (prevDisabled) item.disabled = true;

    const next = [...ipv6Rules];
    if (v6EditIdx >= 0) next[v6EditIdx] = item;
    else next.push(item);
    onChangeIPv6Rules(next);
    resetV6Form();
  };

  return (
    <div className="card">
      <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
        <div className="nav nav-segmented nav-sm" role="tablist">
          <button
            type="button"
            className={`nav-link${subTab === "ipv4" ? " active" : ""}`}
            onClick={() => setSubTab("ipv4")}
          >
            <IconArrowsLeftRight size={15} className="me-1" />
            IPv4 端口转发 (DNAT)
            <span className="badge bg-secondary-lt ms-2 font-mono-num">{forwards.length}</span>
          </button>
          <button
            type="button"
            className={`nav-link${subTab === "ipv6" ? " active" : ""}`}
            onClick={() => setSubTab("ipv6")}
          >
            <IconShieldCheck size={15} className="me-1" />
            IPv6 入站放行 (Pinhole)
            <span className="badge bg-secondary-lt ms-2 font-mono-num">{ipv6Rules.length}</span>
          </button>
        </div>
        {subTab === "ipv6" && (
          <span className={`badge ${ipv6Enabled && !lanIPv6Disabled ? "bg-green-lt" : "bg-secondary-lt"}`}>
            {!ipv6Enabled
              ? "IPv6 双栈未启用"
              : lanIPv6Disabled
                ? "仅本机模式（LAN IPv6 已关）"
                : "双栈防护生效中"}
          </span>
        )}
      </div>

      {subTab === "ipv4" ? (
        <>
          <div className="card-body border-bottom">
            <div className="row g-3">
              <div className="col-md-4">
                <label className="form-label">规则名称</label>
                <input
                  className="form-control"
                  placeholder="如 NAS Web"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="col-md-2">
                <label className="form-label">协议</label>
                <select
                  className="form-select"
                  value={proto}
                  onChange={(e) => setProto(e.target.value as PortForward["protocol"])}
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="both">TCP+UDP</option>
                </select>
              </div>
              <div className="col-md-2">
                <label className="form-label">外部端口</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="form-control font-mono-num"
                  placeholder="8088"
                  value={extPort}
                  onChange={(e) => setExtPort(e.target.value)}
                />
              </div>
              <div className="col-md-2">
                <label className="form-label">内部 IP</label>
                <input
                  className="form-control font-mono-num"
                  placeholder="192.168.2.50"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                />
              </div>
              <div className="col-md-2">
                <label className="form-label">内部端口</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="form-control font-mono-num"
                  placeholder="同外部"
                  value={intPort}
                  onChange={(e) => setIntPort(e.target.value)}
                />
              </div>

              <div className="col-md-8">
                <select
                  className="form-select"
                  value=""
                  onChange={(e) => {
                    if (e.target.value) setIp(e.target.value);
                  }}
                >
                  <option value="">-- 从静态绑定 / 在线租约快速选择内网 IP --</option>
                  {deviceOptions.map((o) => (
                    <option key={o.ip} value={o.ip}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="col-md-4 d-flex gap-2">
                <button
                  type="button"
                  className="btn btn-outline-primary flex-fill"
                  onClick={handleSave}
                >
                  <IconPlus size={16} className="me-1" />
                  {editIdx >= 0 ? "保存修改" : "添加映射"}
                </button>
                {editIdx >= 0 && (
                  <button type="button" className="btn btn-outline-secondary" onClick={resetForm}>
                    取消
                  </button>
                )}
              </div>
            </div>

            {previewInfo && (
              <div
                className={`alert py-2 px-3 small mt-3 mb-0 ${
                  previewInfo.err ? "alert-danger" : "alert-info"
                }`}
              >
                {previewInfo.text}
              </div>
            )}
          </div>

          {!forwards.length ? (
            <div className="card-body">
              <div className="empty py-4">
                <p className="empty-title">暂未配置 IPv4 端口映射</p>
                <p className="empty-subtitle text-secondary small">
                  未映射的 WAN 端口默认保持丢弃。
                </p>
              </div>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="table table-vcenter card-table table-hover">
                <thead>
                  <tr>
                    <th>状态</th>
                    <th>名称</th>
                    <th>协议</th>
                    <th>外部端口</th>
                    <th>内网目标</th>
                    <th>nft 命中</th>
                    <th className="w-1">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {forwards.map((pf, idx) => (
                    <tr key={`${pf.protocol}-${pf.external_port}-${idx}`}>
                      <td>
                        <span
                          className={`status status-lite ${
                            pf.disabled ? "status-secondary" : "status-green"
                          }`}
                        >
                          <span className="status-dot" />
                          {pf.disabled ? "已停用" : "启用"}
                        </span>
                      </td>
                      <td className="fw-medium">{pf.name || "—"}</td>
                      <td>
                        <span className="badge bg-blue-lt font-mono-num">
                          {pf.protocol === "both" ? "TCP+UDP" : pf.protocol.toUpperCase()}
                        </span>
                      </td>
                      <td className="font-mono-num fw-semibold">{pf.external_port}</td>
                      <td className="font-mono-num">
                        {pf.internal_ip}:{pf.internal_port || pf.external_port}
                      </td>
                      <td className="font-mono-num text-secondary small">
                        {formatPFHits(pf, counters)}
                      </td>
                      <td>
                        <div className="btn-list flex-nowrap">
                          <button
                            type="button"
                            className="btn btn-sm btn-outline-secondary"
                            onClick={() => {
                              setEditIdx(idx);
                              setName(pf.name || "");
                              setProto(pf.protocol || "tcp");
                              setExtPort(String(pf.external_port));
                              setIp(pf.internal_ip || "");
                              setIntPort(pf.internal_port ? String(pf.internal_port) : "");
                            }}
                          >
                            <IconEdit size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-outline-secondary"
                            onClick={() => {
                              const next = [...forwards];
                              next[idx] = { ...pf, disabled: !pf.disabled };
                              onChangeForwards(next);
                            }}
                          >
                            {pf.disabled ? "启用" : "停用"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-outline-danger"
                            onClick={() => {
                              if (editIdx === idx) resetForm();
                              onChangeForwards(forwards.filter((_, i) => i !== idx));
                            }}
                          >
                            <IconTrash size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      ) : (
        <>
          <div className="card-body border-bottom">
            <div className="alert alert-info py-2 px-3 small mb-3 d-flex align-items-start gap-2">
              <IconInfoCircle size={18} className="flex-shrink-0 mt-1" />
              <span>
                IPv6 无 NAT，本规则仅放行 WAN→LAN 的入站连接，无需端口映射；推荐使用「接口后缀（Suffix）」模式，运营商重拨更换前缀后规则持续有效。
              </span>
            </div>

            {!ipv6Enabled && (
              <div className="alert alert-secondary py-2 px-3 small mb-3 d-flex align-items-center justify-content-between flex-wrap gap-2">
                <span>
                  当前尚未启用 IPv6 双栈，此处可预先编排规则，开启 IPv6 双栈后即刻生效。
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-outline-primary"
                  onClick={() => onSelectTab("wan")}
                >
                  前往 WAN 开启 IPv6 <IconArrowRight size={14} className="ms-1" />
                </button>
              </div>
            )}

            {lanIPv6Disabled && (
              <div className="alert alert-warning py-2 px-3 small mb-3 d-flex align-items-start gap-2">
                <IconAlertTriangle size={16} className="flex-shrink-0 mt-1" />
                <span>
                  当前 LAN IPv6 处于「仅路由器本机 IPv6（disabled）」模式，无法应用处于「启用」状态的
                  IPv6 入站放行规则；请先在 DHCP 页面开启 LAN SLAAC 或将规则设为停用。
                </span>
              </div>
            )}

            <div className="row g-3">
              <div className="col-md-3">
                <label className="form-label">规则名称</label>
                <input
                  className="form-control"
                  placeholder="如 NAS HTTPS"
                  value={v6Name}
                  onChange={(e) => setV6Name(e.target.value)}
                />
              </div>
              <div className="col-md-2">
                <label className="form-label">协议</label>
                <select
                  className="form-select"
                  value={v6Proto}
                  onChange={(e) => setV6Proto(e.target.value as "tcp" | "udp" | "both")}
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="both">TCP+UDP</option>
                </select>
              </div>
              <div className="col-md-3">
                <label className="form-label">匹配模式</label>
                <select
                  className="form-select"
                  value={v6MatchMode}
                  onChange={(e) => {
                    setV6MatchMode(e.target.value as "suffix" | "address");
                    setV6Target("");
                  }}
                >
                  <option value="suffix">接口后缀 Suffix（推荐，抗换前缀）</option>
                  <option value="address">完整公网地址 Address（GUA）</option>
                </select>
              </div>
              <div className="col-md-2">
                <label className="form-label">起始端口</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="form-control font-mono-num"
                  placeholder="443"
                  value={v6Port}
                  onChange={(e) => setV6Port(e.target.value)}
                />
              </div>
              <div className="col-md-2">
                <label className="form-label">结束端口（可选）</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="form-control font-mono-num"
                  placeholder="单端口留空"
                  value={v6PortEnd}
                  onChange={(e) => setV6PortEnd(e.target.value)}
                />
              </div>

              <div className="col-md-5">
                <label className="form-label">
                  {v6MatchMode === "suffix" ? "目标接口后缀（::xxxx:xxxx:xxxx:xxxx）" : "目标完整公网 IPv6 地址"}
                </label>
                <input
                  className="form-control font-mono-num"
                  placeholder={
                    v6MatchMode === "suffix" ? "::1234:5678:9abc:def0" : "2001:db8:1::10"
                  }
                  value={v6Target}
                  onChange={(e) => setV6Target(e.target.value)}
                />
              </div>
              <div className="col-md-4">
                <label className="form-label">从 NDP 邻居快速填入</label>
                <select
                  className="form-select font-mono-num"
                  value=""
                  onChange={(e) => {
                    if (!e.target.value) return;
                    setV6Target(e.target.value);
                    const picked = v6QuickOptions.find((o) => o.value === e.target.value);
                    if (picked?.host && !v6Name.trim()) {
                      setV6Name(picked.host);
                    }
                  }}
                >
                  <option value="">
                    {v6QuickOptions.length
                      ? `-- 选择检测到的设备${v6MatchMode === "suffix" ? "后缀" : "公网地址"} (${v6QuickOptions.length}) --`
                      : "-- 暂无可用 NDP 邻居 --"}
                  </option>
                  {v6QuickOptions.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="col-md-3 d-flex align-items-end gap-2">
                <button
                  type="button"
                  className="btn btn-outline-primary flex-fill"
                  onClick={handleSaveV6}
                >
                  <IconPlus size={16} className="me-1" />
                  {v6EditIdx >= 0 ? "保存修改" : "添加放行"}
                </button>
                {v6EditIdx >= 0 && (
                  <button type="button" className="btn btn-outline-secondary" onClick={resetV6Form}>
                    取消
                  </button>
                )}
              </div>
            </div>

            {v6QuickOptions.length > 0 && (
              <div className="d-flex align-items-center flex-wrap gap-1 mt-2">
                <span className="text-secondary small me-1">快捷填充：</span>
                {v6QuickOptions.slice(0, 6).map((o) => (
                  <button
                    key={o.value}
                    type="button"
                    className="btn btn-sm btn-ghost-secondary py-0 px-2 font-mono-num"
                    style={{ fontSize: "0.75rem" }}
                    onClick={() => {
                      setV6Target(o.value);
                      if (o.host && !v6Name.trim()) setV6Name(o.host);
                    }}
                  >
                    {o.host ? `${o.host} ` : ""}
                    {o.value}
                  </button>
                ))}
              </div>
            )}

            {v6PreviewInfo && (
              <div
                className={`alert py-2 px-3 small mt-3 mb-0 ${
                  v6PreviewInfo.err ? "alert-danger" : "alert-info"
                }`}
              >
                {v6PreviewInfo.text}
              </div>
            )}
          </div>

          {!ipv6Rules.length ? (
            <div className="card-body">
              <div className="empty py-4">
                <p className="empty-title">暂未配置 IPv6 入站放行规则</p>
                <p className="empty-subtitle text-secondary small">
                  默认严格丢弃所有来自 WAN 的主动 IPv6 入站新建连接；按需在此添加 Pinhole 放行规则。
                </p>
              </div>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="table table-vcenter card-table table-hover">
                <thead>
                  <tr>
                    <th>状态</th>
                    <th>名称</th>
                    <th>协议</th>
                    <th>匹配模式</th>
                    <th>目标后缀 / 地址</th>
                    <th>端口</th>
                    <th className="w-1">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {ipv6Rules.map((r, idx) => {
                    const mMode = (r.match_mode || "suffix") === "address" ? "address" : "suffix";
                    const portText =
                      r.port_end && r.port_end !== r.port ? `${r.port}–${r.port_end}` : String(r.port);
                    return (
                      <tr key={`${r.protocol}-${mMode}-${r.target}-${r.port}-${idx}`}>
                        <td>
                          <span
                            className={`status status-lite ${
                              r.disabled ? "status-secondary" : "status-green"
                            }`}
                          >
                            <span className="status-dot" />
                            {r.disabled ? "已停用" : "启用"}
                          </span>
                        </td>
                        <td className="fw-medium">{r.name || "—"}</td>
                        <td>
                          <span className="badge bg-blue-lt font-mono-num">
                            {r.protocol === "both" ? "TCP+UDP" : r.protocol.toUpperCase()}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              mMode === "suffix" ? "bg-teal-lt" : "bg-azure-lt"
                            }`}
                          >
                            {mMode === "suffix" ? "接口后缀" : "完整地址"}
                          </span>
                        </td>
                        <td className="font-mono-num small">{r.target}</td>
                        <td className="font-mono-num fw-semibold">{portText}</td>
                        <td>
                          <div className="btn-list flex-nowrap">
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-secondary"
                              onClick={() => {
                                setV6EditIdx(idx);
                                setV6Name(r.name || "");
                                setV6Proto(
                                  r.protocol === "udp" || r.protocol === "both" ? r.protocol : "tcp",
                                );
                                setV6MatchMode(mMode);
                                setV6Target(r.target || "");
                                setV6Port(String(r.port));
                                setV6PortEnd(r.port_end ? String(r.port_end) : "");
                              }}
                            >
                              <IconEdit size={14} />
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-secondary"
                              onClick={() => {
                                const next = [...ipv6Rules];
                                next[idx] = { ...r, disabled: !r.disabled };
                                onChangeIPv6Rules(next);
                              }}
                            >
                              {r.disabled ? "启用" : "停用"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-outline-danger"
                              onClick={() => {
                                if (v6EditIdx === idx) resetV6Form();
                                onChangeIPv6Rules(ipv6Rules.filter((_, i) => i !== idx));
                              }}
                            >
                              <IconTrash size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <div className="card-footer d-flex align-items-center justify-content-between flex-wrap gap-2">
        <span className="text-secondary small">
          {subTab === "ipv4"
            ? "仅放行已启用规则的新连接，变更受 120 秒自动回滚保护。"
            : "接口后缀规则通过位掩码匹配后 64 位，严禁匹配 ULA/链路本地地址。"}
        </span>
        <button type="button" className="btn btn-primary" onClick={onPreviewForwards}>
          {subTab === "ipv4" ? "预览端口映射变更" : "预览 IPv6 放行变更"}
        </button>
      </div>
    </div>
  );
}
