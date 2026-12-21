import { useEffect, useState } from "react";
import { IconActivity, IconCheck, IconInfoCircle, IconRefresh, IconReload } from "@tabler/icons-react";
import { DaeDailyChart } from "../components/DaeDailyChart";
import { api } from "../api/client";
import type { DAEStatusPayload, StatusPayload, TrafficPayload } from "../types";

export function DaePage({
  status,
  traffic,
  isActive,
  onRefreshStatus,
  onPreviewPolicy,
  onNotice,
}: {
  status: StatusPayload;
  traffic: TrafficPayload | null;
  isActive: boolean;
  onRefreshStatus: () => Promise<void>;
  onPreviewPolicy: (proxyOn: boolean, policyText: string) => Promise<void>;
  onNotice: (msg: string) => void;
}) {
  const isCustom = Boolean(status.plan.custom_dae);
  const ipv6Enabled = Boolean(status.plan.Config.ipv6?.enabled);
  const [daeStatus, setDaeStatus] = useState<DAEStatusPayload | null>(null);
  const [daily, setDaily] = useState(traffic?.dae_daily || null);
  const [opOut, setOpOut] = useState("");
  const [busy, setBusy] = useState("");

  const [proxyOn, setProxyOn] = useState(Boolean(status.plan.Proxy));
  const [policyText, setPolicyText] = useState(() =>
    JSON.stringify(
      status.plan.Proxy || {
        direct: [],
        ordinary: [],
        forced: [],
        allow_fallback: false,
        direct_dns: "",
        protected_dns: "",
        direct_domains: [],
      },
      null,
      2,
    ),
  );

  useEffect(() => {
    if (!isCustom) {
      setProxyOn(Boolean(status.plan.Proxy));
      setPolicyText(
        JSON.stringify(
          status.plan.Proxy || {
            direct: [],
            ordinary: [],
            forced: [],
            allow_fallback: false,
            direct_dns: "",
            protected_dns: "",
            direct_domains: [],
          },
          null,
          2,
        ),
      );
    }
  }, [isCustom, status.plan.Proxy]);

  const loadDAE = async () => {
    const [d, tr] = await Promise.all([
      api<DAEStatusPayload>("dae_status"),
      api<TrafficPayload>("traffic").catch(() => null),
    ]);
    setDaeStatus(d);
    if (tr?.dae_daily) setDaily(tr.dae_daily);
  };

  useEffect(() => {
    if (!isActive || !isCustom) return;
    loadDAE().catch((err) => onNotice(err instanceof Error ? err.message : String(err)));
  }, [isActive, isCustom]);

  const runOp = async (op: string) => {
    setBusy(op);
    setOpOut(`正在执行 ${op}，请稍候…`);
    onNotice("");
    try {
      const out = await api<unknown>("dae_op", { dae_action: op });
      setOpOut(typeof out === "string" ? out : JSON.stringify(out, null, 2));
      await loadDAE();
      await onRefreshStatus();
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
      setOpOut(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy("");
    }
  };

  const ipv6AdvisoryCard = ipv6Enabled ? (
    <div className="card">
      <div className="card-status-start bg-azure" />
      <div className="card-body py-3 d-flex align-items-start gap-2">
        <IconInfoCircle size={18} className="text-azure flex-shrink-0 mt-1" />
        <div className="small">
          <div className="fw-semibold mb-1">IPv6 双栈已开启 · DAE 联动提示</div>
          <div className="text-secondary">
            IPv6 双栈已开启：底座已放开 LAN IPv6 与双栈 DNS 转发至 DAE。若代理节点不支持 IPv6
            出站，请在 <code>/etc/dae/config.dae</code> 中为代理域名设置{" "}
            <code>qtype(aaaa) -&gt; reject</code>，或确认已启用 fake-ip /{" "}
            <code>dial_mode: domain</code>。
          </div>
        </div>
      </div>
    </div>
  ) : null;

  if (!isCustom) {
    return (
      <div className="row row-cards g-3">
        {ipv6AdvisoryCard && <div className="col-12">{ipv6AdvisoryCard}</div>}
        <div className="col-12">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title m-0">内建简化 DAE 策略</h3>
            </div>
            <div className="card-body">
              {ipv6Enabled && proxyOn && (
                <div className="alert alert-warning py-2 px-3 small mb-3">
                  内建 IPv4 策略代理（Proxy）不支持与 IPv6 双栈共存；请关闭内建代理，或部署自定义
                  DAE（<code>/etc/dae/config.dae</code>）。
                </div>
              )}
              <div className="row g-2 mb-3">
                {[
                  { on: false, title: "关闭代理（直连）", desc: "全部流量走常规内核转发" },
                  { on: true, title: "启用内建 DAE", desc: "使用下方规则分流并保护未匹配流量" },
                ].map((opt) => (
                  <div key={String(opt.on)} className="col-md-6 d-flex">
                    <label className="form-selectgroup-item form-selectgroup-boxes flex-fill w-100 m-0">
                      <input
                        type="radio"
                        name="proxy-mode"
                        className="form-selectgroup-input"
                        checked={proxyOn === opt.on}
                        onChange={() => setProxyOn(opt.on)}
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
              <label className="form-label">地址与 DNS 规则 JSON</label>
              <textarea
                className="form-control font-mono-num"
                rows={12}
                spellCheck={false}
                value={policyText}
                onChange={(e) => setPolicyText(e.target.value)}
              />
            </div>
            <div className="card-footer text-end">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onPreviewPolicy(proxyOn, policyText)}
              >
                预览代理变更
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="row row-deck row-cards g-3">
      {ipv6AdvisoryCard && <div className="col-12">{ipv6AdvisoryCard}</div>}
      {/* Control Hero Card */}
      <div className="col-12">
        <div className="card">
          <div className={`card-status-top ${daeStatus?.active ? "bg-green" : "bg-warning"}`} />
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title d-flex align-items-center gap-2 m-0">
              <IconActivity size={18} className="text-primary" />
              DAE 核心运维
            </h3>
            <span className={`status status-lite ${daeStatus?.active ? "status-green" : "status-yellow"}`}>
              <span className="status-dot status-dot-animated" />
              {daeStatus ? (daeStatus.active ? "运行中" : "已停止") : "加载中…"}
            </span>
          </div>
          <div className="card-body">
            <div className="datagrid mb-3">
              <div className="datagrid-item">
                <div className="datagrid-title">配置文件</div>
                <div className="datagrid-content font-mono-num">
                  {daeStatus?.custom_dae || status.plan.custom_dae || "/etc/dae/config.dae"}
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">自动任务数</div>
                <div className="datagrid-content font-mono-num">
                  {daeStatus?.timers?.length || 0} 个
                </div>
              </div>
              <div className="datagrid-item">
                <div className="datagrid-title">流量统计保存</div>
                <div className="datagrid-content font-mono-num">
                  {daily?.last_saved || "—"}
                </div>
              </div>
            </div>

            <div className="btn-list">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy !== ""}
                onClick={() => runOp("reload")}
              >
                <IconReload size={15} className="me-1" /> 校验并热重载
              </button>
              <button
                type="button"
                className="btn btn-outline-primary"
                disabled={busy !== ""}
                onClick={() => runOp("validate")}
              >
                <IconCheck size={15} className="me-1" /> 校验配置
              </button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() => runOp("sub_refresh")}
              >
                刷新订阅
              </button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() => runOp("rules_rebuild")}
              >
                重编规则
              </button>
              <button
                type="button"
                className="btn btn-outline-secondary"
                disabled={busy !== ""}
                onClick={() => runOp("geo_update")}
              >
                更新 Geo 库
              </button>
              <button
                type="button"
                className="btn btn-icon btn-outline-secondary ms-auto"
                title="刷新面板"
                aria-label="刷新面板"
                disabled={busy !== ""}
                onClick={() => loadDAE().catch((e) => onNotice(e.message))}
              >
                <IconRefresh size={16} />
              </button>
            </div>

            {opOut && <pre className="lrk-pre mt-3">{opOut}</pre>}
          </div>
        </div>
      </div>

      {/* Timers Table */}
      <div className="col-xl-7">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title m-0">自动任务定时器</h3>
          </div>
          <div className="table-responsive">
            <table className="table table-vcenter card-table">
              <thead>
                <tr>
                  <th>任务</th>
                  <th>脚本</th>
                  <th>上次结果</th>
                  <th>下次触发</th>
                </tr>
              </thead>
              <tbody>
                {!daeStatus?.timers?.length ? (
                  <tr>
                    <td colSpan={4} className="text-secondary">
                      暂无定时器信息
                    </td>
                  </tr>
                ) : (
                  daeStatus.timers.map((t) => (
                    <tr key={t.name}>
                      <td>
                        <div className="font-mono-num small fw-medium">
                          {t.name.replace("linux-router-kit-", "")}
                        </div>
                        <div className="text-secondary" style={{ fontSize: "0.72rem" }}>
                          {t.enabled || "-"} / {t.active || "-"}
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${t.script_ready ? "bg-green-lt" : "bg-secondary-lt"}`}>
                          {t.script_ready ? "就绪" : "缺脚本"}
                        </span>
                      </td>
                      <td>
                        <span
                          className={`status status-lite ${
                            t.last_result === "success"
                              ? "status-green"
                              : t.last_result
                                ? "status-yellow"
                                : "status-secondary"
                          }`}
                        >
                          <span className="status-dot" />
                          {t.last_result || "未运行"}
                        </span>
                      </td>
                      <td className="small text-secondary">{t.next_trigger || "—"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* 7-Day Traffic with ECharts Stacked Bar + breakdown table */}
      <div className="col-xl-5">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title m-0">近 7 天代理流量</h3>
          </div>
          {!daily?.rows?.length ? (
            <div className="card-body">
              <div className="empty py-3">
                <p className="empty-title">暂无流量日报</p>
              </div>
            </div>
          ) : (
            <>
              <div className="card-body pb-2 border-bottom">
                <DaeDailyChart rows={daily.rows} />
              </div>
              <div className="table-responsive">
                <table className="table table-vcenter card-table table-sm">
                  <thead>
                    <tr>
                      <th>日期</th>
                      <th className="text-end">下载</th>
                      <th className="text-end">上传</th>
                      <th className="text-end">合计</th>
                    </tr>
                  </thead>
                  <tbody>
                    {daily.rows.map((r) => {
                      const dl = Number(r.download_gb) || 0;
                      const ul = Number(r.upload_gb) || 0;
                      const tot = Number(r.total_gb) || dl + ul;
                      return (
                        <tr key={r.date}>
                          <td className="font-mono-num small text-secondary">{r.date}</td>
                          <td className="text-end font-mono-num small text-primary text-nowrap">
                            {dl.toFixed(2)} GB
                          </td>
                          <td className="text-end font-mono-num small text-orange text-nowrap">
                            {ul.toFixed(2)} GB
                          </td>
                          <td className="text-end font-mono-num small fw-semibold text-nowrap">
                            {tot.toFixed(2)} GB
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Collapsible Logs */}
      <div className="col-12">
        <div className="card">
          <div className="card-body py-3">
            <details>
              <summary className="small fw-medium" style={{ cursor: "pointer" }}>
                查看最近 DAE 与任务日志（已脱敏）
              </summary>
              <pre className="lrk-pre mt-2">{daeStatus?.logs || "加载中…"}</pre>
            </details>
          </div>
        </div>
      </div>
    </div>
  );
}
