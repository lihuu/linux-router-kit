import { useEffect, useMemo, useState } from "react";
import { IconArrowsLeftRight, IconEdit, IconPlus, IconTrash } from "@tabler/icons-react";
import { formatPFHits } from "../lib/format";
import type { LeaseEntry, PortForward, StaticLease } from "../types";

export function ForwardsPage({
  forwards,
  counters,
  staticLeases,
  onlineLeases,
  prefill,
  onClearPrefill,
  onChangeForwards,
  onPreviewForwards,
  onNotice,
}: {
  forwards: PortForward[];
  counters: Record<string, [number, number]>;
  staticLeases: StaticLease[];
  onlineLeases: LeaseEntry[];
  prefill: { ip: string; name?: string } | null;
  onClearPrefill: () => void;
  onChangeForwards: (next: PortForward[]) => void;
  onPreviewForwards: () => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const [name, setName] = useState("");
  const [proto, setProto] = useState<PortForward["protocol"]>("tcp");
  const [extPort, setExtPort] = useState("");
  const [ip, setIp] = useState("");
  const [intPort, setIntPort] = useState("");
  const [editIdx, setEditIdx] = useState(-1);

  useEffect(() => {
    if (!prefill) return;
    setIp(prefill.ip || "");
    if (prefill.name && prefill.name !== "未命名设备") setName(prefill.name);
    onClearPrefill();
  }, [prefill, onClearPrefill]);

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

  const resetForm = () => {
    setEditIdx(-1);
    setName("");
    setProto("tcp");
    setExtPort("");
    setIp("");
    setIntPort("");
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

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title d-flex align-items-center gap-2 m-0">
          <IconArrowsLeftRight size={18} className="text-primary" />
          端口映射规则（DNAT）
        </h3>
      </div>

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
            <button type="button" className="btn btn-outline-primary flex-fill" onClick={handleSave}>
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
            <p className="empty-title">暂未配置端口映射</p>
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
                    <span className={`status status-lite ${pf.disabled ? "status-secondary" : "status-green"}`}>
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

      <div className="card-footer d-flex align-items-center justify-content-between">
        <span className="text-secondary small">仅放行已启用规则的新连接。</span>
        <button type="button" className="btn btn-primary" onClick={onPreviewForwards}>
          预览端口映射变更
        </button>
      </div>
    </div>
  );
}
