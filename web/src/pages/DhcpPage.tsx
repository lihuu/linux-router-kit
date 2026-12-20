import { useEffect, useState } from "react";
import { IconPlus, IconServerCog, IconTrash } from "@tabler/icons-react";
import type { StaticLease, StatusPayload } from "../types";

export function DhcpPage({
  status,
  leases,
  prefill,
  onClearPrefill,
  onChangeLeases,
  onPreviewDhcp,
  onNotice,
}: {
  status: StatusPayload;
  leases: StaticLease[];
  prefill: StaticLease | null;
  onClearPrefill: () => void;
  onChangeLeases: (next: StaticLease[]) => void;
  onPreviewDhcp: (dhcpStart: string, dhcpEnd: string) => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const lan = status.plan.Config.lan;
  const [start, setStart] = useState(lan.dhcp_start || "");
  const [end, setEnd] = useState(lan.dhcp_end || "");
  const [mac, setMac] = useState("");
  const [ip, setIp] = useState("");
  const [name, setName] = useState("");

  useEffect(() => {
    setStart(lan.dhcp_start || "");
    setEnd(lan.dhcp_end || "");
  }, [lan.dhcp_start, lan.dhcp_end]);

  useEffect(() => {
    if (!prefill) return;
    setMac(prefill.mac || "");
    setIp(prefill.ip || "");
    setName(prefill.name && prefill.name !== "未命名设备" ? prefill.name : "");
    onClearPrefill();
  }, [prefill, onClearPrefill]);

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
    </div>
  );
}
