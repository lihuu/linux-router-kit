import { useMemo, useState } from "react";
import { IconEdit, IconNetwork, IconPlus, IconRoute, IconTrash, IconWorld } from "@tabler/icons-react";
import type { LeaseEntry, StaticLease, StaticRoute, StatusPayload } from "../types";

export function RoutesPage({
  status,
  routes,
  staticLeases,
  onlineLeases,
  onChangeRoutes,
  onPreviewRoutes,
  onNotice,
}: {
  status: StatusPayload;
  routes: StaticRoute[];
  staticLeases: StaticLease[];
  onlineLeases: LeaseEntry[];
  onChangeRoutes: (next: StaticRoute[]) => void;
  onPreviewRoutes: () => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const [scope, setScope] = useState<"lan" | "wan">("lan");
  const [to, setTo] = useState("");
  const [via, setVia] = useState("");
  const [name, setName] = useState("");
  const [editIdx, setEditIdx] = useState(-1);

  const pickOptions = useMemo(() => {
    if (scope === "wan") {
      const wan = status.plan.Config.wan;
      if (wan.mode === "static" && wan.gateway) {
        return [{ ip: wan.gateway, label: `${wan.gateway}（当前静态 WAN 网关）` }];
      }
      return [];
    }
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
  }, [scope, status.plan.Config.wan, staticLeases, onlineLeases]);

  const previewInfo = useMemo(() => {
    const t = to.trim();
    const v = via.trim();
    if (!t && !v) return null;
    if (t === "0.0.0.0/0") {
      return { err: true, text: "不能把 0.0.0.0/0 默认路由添加到静态路由表。" };
    }
    if (t && !t.includes("/")) {
      return {
        err: true,
        text: "目标需为 CIDR 格式（如 192.168.50.0/24）；单 IP 可点「补为 /32」。",
      };
    }
    const side = scope === "lan" ? "LAN 侧下一跳（自动放行双向转发）" : "WAN 侧上游网关";
    return {
      err: false,
      text: `${t || "<目标网段>"} → ${side} ${v || "<下一跳 IP>"}`,
    };
  }, [scope, to, via]);

  const resetForm = () => {
    setEditIdx(-1);
    setTo("");
    setVia("");
    setName("");
  };

  const handleSave = () => {
    onNotice("");
    const t = to.trim();
    const v = via.trim();
    const n = name.trim();
    if (!t || !v) {
      onNotice("请填写目标网段和下一跳网关 IP");
      return;
    }
    if (!t.includes("/")) {
      onNotice("目标网段必须带前缀长度，如 192.168.50.0/24");
      return;
    }
    if (routes.some((x, i) => i !== editIdx && x.to === t)) {
      onNotice(`目标网段 ${t} 已存在`);
      return;
    }
    const item: StaticRoute = { to: t, via: v, scope };
    if (n) item.name = n;
    const next = [...routes];
    if (editIdx >= 0) next[editIdx] = item;
    else next.push(item);
    onChangeRoutes(next);
    resetForm();
  };

  return (
    <div className="row row-cards g-3">
      <div className="col-12">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconRoute size={18} className="text-primary" />
              添加 / 编辑静态路由
            </h3>
          </div>
          <div className="card-body">
            <div className="row g-2 mb-3">
              <div className="col-md-6 d-flex">
                <label className="form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0">
                  <input
                    type="radio"
                    name="route-scope"
                    className="form-selectgroup-input"
                    checked={scope === "lan"}
                    onChange={() => setScope("lan")}
                  />
                  <span className="form-selectgroup-label d-flex align-items-center p-3 text-start h-100 w-100">
                    <span className="me-3 text-primary flex-shrink-0">
                      <IconNetwork size={20} />
                    </span>
                    <span className="flex-fill min-w-0">
                      <span className="form-selectgroup-title fw-semibold d-block">
                        内网 LAN 侧下一跳
                      </span>
                      <span className="text-secondary small">经 LAN 口转发并自动放行防火墙</span>
                    </span>
                    <span className="form-selectgroup-check ms-2 flex-shrink-0" />
                  </span>
                </label>
              </div>
              <div className="col-md-6 d-flex">
                <label className="form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0">
                  <input
                    type="radio"
                    name="route-scope"
                    className="form-selectgroup-input"
                    checked={scope === "wan"}
                    onChange={() => setScope("wan")}
                  />
                  <span className="form-selectgroup-label d-flex align-items-center p-3 text-start h-100 w-100">
                    <span className="me-3 text-warning flex-shrink-0">
                      <IconWorld size={20} />
                    </span>
                    <span className="flex-fill min-w-0">
                      <span className="form-selectgroup-title fw-semibold d-block">
                        上级 WAN 侧上游
                      </span>
                      <span className="text-secondary small">经 WAN 口转交给指定上游地址</span>
                    </span>
                    <span className="form-selectgroup-check ms-2 flex-shrink-0" />
                  </span>
                </label>
              </div>
            </div>

            <div className="row g-3 mb-2">
              <div className="col-md-4">
                <label className="form-label">目标网段 / 主机</label>
                <div className="input-group">
                  <input
                    className="form-control font-mono-num"
                    placeholder="192.168.50.0/24"
                    value={to}
                    onChange={(e) => setTo(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn btn-outline-secondary"
                    onClick={() => {
                      const v = to.trim();
                      if (v && !v.includes("/")) setTo(v + "/32");
                    }}
                  >
                    /32
                  </button>
                </div>
              </div>
              <div className="col-md-4">
                <label className="form-label">下一跳网关 IP</label>
                <input
                  className="form-control font-mono-num"
                  placeholder={scope === "lan" ? "192.168.2.50" : "192.168.31.1"}
                  value={via}
                  onChange={(e) => setVia(e.target.value)}
                />
              </div>
              <div className="col-md-4">
                <label className="form-label">备注名称（可选）</label>
                <input
                  className="form-control"
                  placeholder="如 实验室二级路由"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
            </div>

            <div className="row g-2 align-items-end">
              <div className="col-md-8">
                <label className="form-label">从已知设备选取下一跳</label>
                <select
                  className="form-select"
                  value=""
                  onChange={(e) => {
                    if (e.target.value) setVia(e.target.value);
                  }}
                >
                  <option value="">
                    {scope === "lan" ? "-- 可选：局域网设备 --" : "-- 可选：静态 WAN 网关 --"}
                  </option>
                  {pickOptions.map((o) => (
                    <option key={o.ip} value={o.ip}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="col-md-4 d-flex gap-2">
                <button type="button" className="btn btn-outline-primary flex-fill" onClick={handleSave}>
                  <IconPlus size={16} className="me-1" />
                  {editIdx >= 0 ? "保存修改" : "加入路由表"}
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

          {!routes.length ? (
            <div className="card-body border-top">
              <div className="empty py-3">
                <p className="empty-title">暂未配置静态路由</p>
              </div>
            </div>
          ) : (
            <div className="table-responsive border-top">
              <table className="table table-vcenter card-table table-hover">
                <thead>
                  <tr>
                    <th>方向</th>
                    <th>目标网段</th>
                    <th>下一跳</th>
                    <th>备注</th>
                    <th className="w-1">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {routes.map((rt, idx) => (
                    <tr key={`${rt.to}-${idx}`}>
                      <td>
                        <span
                          className={`badge ${
                            (rt.scope || "lan") === "wan" ? "bg-yellow-lt" : "bg-blue-lt"
                          }`}
                        >
                          {(rt.scope || "lan") === "wan" ? "WAN" : "LAN"}
                        </span>
                      </td>
                      <td className="font-mono-num fw-medium">{rt.to}</td>
                      <td className="font-mono-num">{rt.via}</td>
                      <td>{rt.name || "—"}</td>
                      <td>
                        <div className="btn-list flex-nowrap">
                          <button
                            type="button"
                            className="btn btn-sm btn-outline-secondary"
                            onClick={() => {
                              setEditIdx(idx);
                              setScope(rt.scope || "lan");
                              setTo(rt.to);
                              setVia(rt.via);
                              setName(rt.name || "");
                            }}
                          >
                            <IconEdit size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-outline-danger"
                            onClick={() => {
                              if (editIdx === idx) resetForm();
                              onChangeRoutes(routes.filter((_, i) => i !== idx));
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

          <div className="card-footer d-flex align-items-center justify-content-between">
            <span className="text-secondary small">写入 Netplan 持久化，重启不丢失。</span>
            <button type="button" className="btn btn-primary" onClick={onPreviewRoutes}>
              预览静态路由变更
            </button>
          </div>
        </div>
      </div>

      <div className="col-12">
        <div className="card">
          <div className="card-body py-3">
            <details>
              <summary className="fw-medium small" style={{ cursor: "pointer" }}>
                查看内核实时路由表（<code>ip -4 route show</code>）
              </summary>
              <pre className="lrk-pre mt-2">{status.routes_live || "暂无内核路由信息"}</pre>
            </details>
          </div>
        </div>
      </div>
    </div>
  );
}
