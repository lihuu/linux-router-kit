import { useState } from "react";
import { IconBug, IconFileText, IconNetwork, IconRadar2, IconShieldCheck } from "@tabler/icons-react";
import { api } from "../api/client";

export function DiagPage({
  links,
  onNotice,
}: {
  links?: string;
  onNotice: (msg: string) => void;
}) {
  const [host, setHost] = useState("");
  const [output, setOutput] = useState("选择诊断工具或输入目标后查看结果");
  const [activeTool, setActiveTool] = useState<"ping" | "dig" | "rules" | "logs" | "links" | "capture">("rules");
  const [busy, setBusy] = useState(false);

  const runDiag = async (mode: "ping" | "dig") => {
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

  const showLinks = () => {
    setActiveTool("links");
    setOutput(links || "暂无接口信息");
  };

  return (
    <div className="row row-cards g-3">
      <div className="col-12">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconBug size={18} className="text-primary" />
              连通性与 DNS / FakeIP 诊断
            </h3>
          </div>
          <div className="card-body">
            <div className="row g-2 align-items-end">
              <div className="col-md-6">
                <label className="form-label">目标域名或 IPv4</label>
                <input
                  className="form-control font-mono-num"
                  placeholder="accounts.google.com 或 223.5.5.5"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </div>
              <div className="col-md-3">
                <button
                  type="button"
                  className="btn btn-primary w-100"
                  disabled={busy}
                  onClick={() => runDiag("ping")}
                >
                  Ping 测通（4 包）
                </button>
              </div>
              <div className="col-md-3">
                <button
                  type="button"
                  className="btn btn-outline-primary w-100"
                  disabled={busy}
                  onClick={() => runDiag("dig")}
                >
                  本机 DNS 解析（dig）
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
            <div className="nav nav-segmented nav-sm" role="tablist">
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
                className={`nav-link${activeTool === "links" ? " active" : ""}`}
                onClick={showLinks}
              >
                <IconNetwork size={14} className="me-1" /> 接口地址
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
          <div className="card-body">
            <pre className="lrk-pre" style={{ maxHeight: 480 }}>
              {output}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
