import { useEffect, useState } from "react";
import { IconLock, IconPlus, IconShieldLock, IconTrash } from "@tabler/icons-react";
import { api } from "../api/client";
import type { ServicePort, SSHAudit, StatusPayload } from "../types";

export interface SecurityDraft {
  tsEnabled: boolean;
  tsMgmt: boolean;
  tsWanDirect: boolean;
  tsAdvLAN: boolean;
  tsAdvRoutes: string;
  tsExitNode: boolean;
}

export function SecurityPage({
  status,
  mgmt,
  tsDraft,
  onChangeMgmt,
  onChangeTsDraft,
  onPreviewSecurity,
  onNotice,
}: {
  status: StatusPayload;
  mgmt: ServicePort[];
  tsDraft: SecurityDraft;
  onChangeMgmt: (next: ServicePort[]) => void;
  onChangeTsDraft: (next: SecurityDraft) => void;
  onPreviewSecurity: () => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const [proto, setProto] = useState<"tcp" | "udp">("tcp");
  const [portInput, setPortInput] = useState("");
  const [sshAudit, setSshAudit] = useState<SSHAudit>(status.ssh_audit || {});
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setSshAudit(status.ssh_audit || {});
  }, [status.ssh_audit]);

  const handleAddMgmt = () => {
    onNotice("");
    const port = Number(portInput);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      onNotice("端口必须是 1 到 65535 的整数");
      return;
    }
    if (mgmt.some((x) => x.protocol === proto && Number(x.port) === port)) {
      onNotice("该端口已在白名单中");
      return;
    }
    onChangeMgmt([...mgmt, { protocol: proto, port }]);
    setPortInput("");
  };

  const handleSSH = async (action: "pubkey_only" | "allow_password") => {
    setBusy(true);
    onNotice("");
    try {
      const sa = await api<SSHAudit>("ssh_op", { ssh_action: action });
      setSshAudit(sa);
      onNotice(
        action === "pubkey_only"
          ? "已开启 SSH 仅公钥登录（禁密码与 root）。"
          : "已临时允许普通用户 SSH 密码登录（仍禁 root）。",
      );
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const hasKeys = Boolean(sshAudit.non_root_key_users && sshAudit.non_root_key_users.length > 0);
  const hardened = Boolean(sshAudit.hardened);
  const legacyToken = Boolean(status.web_auth?.legacy_token_active);
  const ts = status.tailscale || {};
  const ipv6Enabled = Boolean(status.plan.Config.ipv6?.enabled || status.ipv6?.enabled);
  const dualStackDirectActive = Boolean(
    ts.dual_stack_direct || (ipv6Enabled && ts.udp_41641_open),
  );

  return (
    <div className="row row-deck row-cards g-3">
      {/* LAN Management Port Whitelist */}
      <div className="col-lg-6">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconShieldLock size={18} className="text-primary" />
              LAN 管理端口白名单
            </h3>
          </div>
          <div className="table-responsive flex-fill">
            <table className="table table-vcenter card-table table-hover">
              <thead>
                <tr>
                  <th>协议</th>
                  <th>端口</th>
                  <th>说明</th>
                  <th className="w-1">操作</th>
                </tr>
              </thead>
              <tbody>
                {!mgmt.length ? (
                  <tr>
                    <td colSpan={4} className="text-secondary">
                      无放行端口
                    </td>
                  </tr>
                ) : (
                  mgmt.map((s, idx) => {
                    const locked = s.protocol === "tcp" && Number(s.port) === 8443;
                    const desc = locked
                      ? "控制台（锁定）"
                      : s.protocol === "tcp" && Number(s.port) === 22
                        ? "SSH 管理"
                        : s.protocol === "tcp" && (Number(s.port) === 80 || Number(s.port) === 443)
                          ? "免端口 Web"
                          : "自定义";
                    return (
                      <tr key={`${s.protocol}-${s.port}-${idx}`}>
                        <td>
                          <span className="badge bg-blue-lt font-mono-num">
                            {s.protocol.toUpperCase()}
                          </span>
                        </td>
                        <td className="font-mono-num fw-semibold">{s.port}</td>
                        <td className="small text-secondary">{desc}</td>
                        <td>
                          <button
                            type="button"
                            className={`btn btn-sm ${
                              locked ? "btn-outline-secondary" : "btn-outline-danger"
                            }`}
                            disabled={locked}
                            onClick={() => onChangeMgmt(mgmt.filter((_, i) => i !== idx))}
                          >
                            {locked ? <IconLock size={14} /> : <IconTrash size={14} />}
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
          <div className="card-footer">
            <div className="row g-2 align-items-center">
              <div className="col-4">
                <select
                  className="form-select form-select-sm"
                  value={proto}
                  onChange={(e) => setProto(e.target.value as "tcp" | "udp")}
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
              <div className="col-5">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="form-control form-control-sm font-mono-num"
                  placeholder="端口号"
                  value={portInput}
                  onChange={(e) => setPortInput(e.target.value)}
                />
              </div>
              <div className="col-3">
                <button
                  type="button"
                  className="btn btn-sm btn-outline-primary w-100"
                  onClick={handleAddMgmt}
                >
                  <IconPlus size={14} /> 放行
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Tailscale Settings (Tabler classic divide-y switch list) */}
      <div className="col-lg-6">
        <div className="card">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title m-0">Tailscale 防火墙联动</h3>
            {dualStackDirectActive ? (
              <span className="badge bg-green-lt">WAN UDP 41641（IPv4/IPv6 双栈直连已放行）</span>
            ) : ts.udp_41641_open ? (
              <span className="badge bg-blue-lt">WAN UDP 41641（IPv4 直连已放行）</span>
            ) : null}
          </div>
          <div className="card-body">
            {ts.installed && (
              <div className="datagrid mb-3 pb-3 border-bottom">
                <div className="datagrid-item">
                  <div className="datagrid-title">直连对端 / IPv6 直连</div>
                  <div className="datagrid-content font-mono-num">
                    {ts.unit_active
                      ? `${ts.direct_peer_count ?? 0} 个直连（IPv6: ${ts.ipv6_peer_count ?? 0}）`
                      : "未运行"}
                  </div>
                </div>
                <div className="datagrid-item">
                  <div className="datagrid-title">DERP 中继状态</div>
                  <div className="datagrid-content">
                    {!ts.unit_active ? (
                      <span className="badge bg-secondary-lt">未运行</span>
                    ) : ts.relay ? (
                      <span className="badge bg-yellow-lt font-mono-num">
                        首选 DERP {ts.relay}
                      </span>
                    ) : (
                      <span className="badge bg-green-lt">无中继（直连优先）</span>
                    )}
                  </div>
                </div>
                <div className="datagrid-item">
                  <div className="datagrid-title">Tailscale 节点 IP</div>
                  <div className="datagrid-content font-mono-num small">
                    {ts.tailscale_ips?.length ? ts.tailscale_ips.join(", ") : "—"}
                  </div>
                </div>
              </div>
            )}
            <div className="divide-y">
              {[
                {
                  title: "启用防火墙联动",
                  desc: "提交后同步 nftables 与 tailscale set 偏好",
                  checked: tsDraft.tsEnabled,
                  onChange: (checked: boolean) =>
                    onChangeTsDraft({
                      ...tsDraft,
                      tsEnabled: checked,
                      tsMgmt: checked ? tsDraft.tsMgmt : false,
                    }),
                },
                {
                  title: "允许管理面访问",
                  desc: "tailscale0 / 100.64.0.0/10 访问左侧端口",
                  checked: tsDraft.tsMgmt,
                  onChange: (checked: boolean) =>
                    onChangeTsDraft({
                      ...tsDraft,
                      tsMgmt: checked,
                      tsEnabled: checked ? true : tsDraft.tsEnabled,
                    }),
                },
                {
                  title:
                    ipv6Enabled || dualStackDirectActive
                      ? "WAN P2P 双栈打洞 (IPv4/IPv6 udp/41641)"
                      : "WAN P2P 打洞 (udp/41641)",
                  desc:
                    ipv6Enabled || dualStackDirectActive
                      ? "在 inet 防火墙同时放行 IPv4 与 IPv6 的 UDP 41641，优先走公网 IPv6 直连打洞，显著减少 DERP 中继"
                      : "提高异地直连成功率，减少 DERP 中继（开启 IPv6 双栈后自动升级为双栈打洞）",
                  checked: tsDraft.tsWanDirect,
                  onChange: (checked: boolean) =>
                    onChangeTsDraft({
                      ...tsDraft,
                      tsWanDirect: checked,
                      tsEnabled: checked ? true : tsDraft.tsEnabled,
                    }),
                },
                {
                  title: "通告本机 LAN 子网",
                  desc: "允许 tailscale0 ↔ LAN 双向互通",
                  checked: tsDraft.tsAdvLAN,
                  onChange: (checked: boolean) =>
                    onChangeTsDraft({
                      ...tsDraft,
                      tsAdvLAN: checked,
                      tsEnabled: checked ? true : tsDraft.tsEnabled,
                    }),
                },
                {
                  title: "作为出口节点 (Exit Node)",
                  desc: "允许 100.64.0.0/10 经 WAN 转发与 NAT",
                  checked: tsDraft.tsExitNode,
                  onChange: (checked: boolean) =>
                    onChangeTsDraft({
                      ...tsDraft,
                      tsExitNode: checked,
                      tsEnabled: checked ? true : tsDraft.tsEnabled,
                    }),
                },
              ].map((row) => (
                <div key={row.title} className="row align-items-center py-2">
                  <div className="col">
                    <div className="fw-medium small">{row.title}</div>
                    <div className="text-secondary" style={{ fontSize: "0.78rem" }}>
                      {row.desc}
                    </div>
                  </div>
                  <div className="col-auto">
                    <label className="form-check form-switch m-0">
                      <input
                        className="form-check-input"
                        type="checkbox"
                        checked={row.checked}
                        onChange={(e) => row.onChange(e.target.checked)}
                      />
                    </label>
                  </div>
                </div>
              ))}
              <div className="pt-3">
                <label className="form-label small mb-1">额外通告网段（逗号分隔 CIDR）</label>
                <input
                  className="form-control form-control-sm font-mono-num"
                  placeholder="192.168.50.0/24"
                  value={tsDraft.tsAdvRoutes}
                  onChange={(e) =>
                    onChangeTsDraft({
                      ...tsDraft,
                      tsAdvRoutes: e.target.value,
                      tsEnabled: e.target.value.trim() ? true : tsDraft.tsEnabled,
                    })
                  }
                />
              </div>
            </div>
          </div>
          <div className="card-footer text-end">
            <button type="button" className="btn btn-primary" onClick={onPreviewSecurity}>
              预览安全与远控变更
            </button>
          </div>
        </div>
      </div>

      {/* SSH Security Audit with card-status-start + datagrid */}
      <div className="col-12">
        <div className="card">
          <div className={`card-status-start ${hardened ? "bg-green" : "bg-warning"}`} />
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title m-0">SSH 与公网安全自检</h3>
            <span className={`status status-lite ${hardened ? "status-green" : "status-yellow"}`}>
              <span className="status-dot" />
              {hardened ? "已收紧（仅公钥）" : "允许密码应急"}
            </span>
          </div>
          <div className="card-body">
            <div className="datagrid">
              <div className="datagrid-item">
                <div className="datagrid-title">WAN 防火墙阻断</div>
                <div className="datagrid-content">
                  <span
                    className={`status status-lite ${
                      sshAudit.wan_firewall_protected ? "status-green" : "status-yellow"
                    }`}
                  >
                    <span className="status-dot" />
                    {sshAudit.wan_firewall_protected ? "policy drop" : "未生效"}
                  </span>
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">PermitRootLogin</div>
                <div className="datagrid-content font-mono-num">
                  {sshAudit.permit_root_login || "未知"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">PasswordAuthentication</div>
                <div className="datagrid-content font-mono-num">
                  {sshAudit.password_authentication || "未知"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">authorized_keys 用户</div>
                <div className="datagrid-content font-mono-num">
                  {hasKeys ? sshAudit.non_root_key_users!.join(", ") : "未检测到"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">ssh.socket</div>
                <div className="datagrid-content">
                  {sshAudit.socket_active ? "运行中 (:22)" : "未启用"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">Web 遗留 Token</div>
                <div className="datagrid-content">
                  <span className={`badge ${legacyToken ? "bg-yellow-lt" : "bg-green-lt"}`}>
                    {legacyToken ? "仍存在" : "无"}
                  </span>
                </div>
              </div>
            </div>
          </div>
          <div className="card-footer d-flex align-items-center justify-content-between flex-wrap gap-2">
            <span className="text-secondary small">
              {hardened
                ? "已禁止 root 与密码登录；如需临时传密钥可点右侧放开。"
                : hasKeys
                  ? `检测到公钥 (${sshAudit.non_root_key_users!.join(", ")})，可安全收紧。`
                  : "未检测到普通用户公钥，已禁止关闭密码登录以免自锁。"}
            </span>
            {!hardened ? (
              <button
                type="button"
                className="btn btn-primary"
                disabled={!hasKeys || busy}
                onClick={() => handleSSH("pubkey_only")}
              >
                开启仅公钥登录
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-outline-warning"
                disabled={busy}
                onClick={() => handleSSH("allow_password")}
              >
                临时允许密码登录
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
