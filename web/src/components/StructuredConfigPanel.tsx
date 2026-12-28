import { useEffect, useState } from "react";
import { api } from "../api/client";
import { summarizeComponentApply } from "../lib/configMeta";
import type {
  ConfigMetaPayload,
  ConfigPreviewPayload,
  ConfigRulesPagePayload,
  StructuredDAERule,
} from "../types";

export function StructuredConfigPanel({
  component,
  isActive,
  onNotice,
}: {
  component: "dae" | "mitm";
  isActive: boolean;
  onNotice: (msg: string) => void;
}) {
  const [meta, setMeta] = useState<ConfigMetaPayload | null>(null);
  const [rulesPage, setRulesPage] = useState<ConfigRulesPagePayload | null>(null);
  const [preview, setPreview] = useState<ConfigPreviewPayload | null>(null);
  const [batchText, setBatchText] = useState("");
  const [replaceAll, setReplaceAll] = useState(false);
  const [busy, setBusy] = useState("");

  const loadMeta = async () => {
    const m = await api<ConfigMetaPayload>("config_meta");
    setMeta(m);
    if (m.db_present && component === "dae") {
      const p = await api<ConfigRulesPagePayload>("config_rules_page", {
        config_page_limit: 50,
      });
      setRulesPage(p);
    }
  };

  useEffect(() => {
    if (!isActive) return;
    loadMeta().catch(() => {});
  }, [isActive, component]);

  const summary = summarizeComponentApply(meta, component);

  const handleLoadNextPage = async () => {
    if (!rulesPage?.next_cursor) return;
    setBusy("page");
    try {
      const next = await api<ConfigRulesPagePayload>("config_rules_page", {
        config_page_limit: 50,
        config_rule_cursor: rulesPage.next_cursor,
      });
      setRulesPage({
        ...next,
        items: [...rulesPage.items, ...next.items],
      });
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handlePreview = async () => {
    setBusy("preview");
    try {
      const res = await api<ConfigPreviewPayload>("config_preview");
      setPreview(res);
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handleExportRedacted = async () => {
    setBusy("export");
    try {
      const res = await api<Record<string, unknown>>("config_export_redacted");
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `router-kit-redacted-${component}.json`;
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotice("已导出脱敏配置（不可直接替代完整 SQLite 备份）");
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handleBatchImport = async () => {
    if (!batchText.trim() || !meta) return;
    setBusy("import");
    try {
      const res = await api<{ revision: number; imported_count: number; skipped?: string[] }>(
        "config_dae_mutate",
        {
          config_dae_mutate: {
            op: "import_rules_text",
            base_revision: meta.current_revision,
            rules_text: batchText,
            replace_all: replaceAll,
          },
        },
      );
      setBatchText("");
      await loadMeta();
      onNotice(`已导入 ${res.imported_count} 条结构化规则（新版本 rev ${res.revision}）`);
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  const handleToggleMitmIntent = async (
    field: "service_enabled" | "dae_https_redirect" | "dae_dns_intercept",
    value: boolean,
  ) => {
    if (!meta?.db_present || !meta.mitm_intents) return;
    setBusy(field);
    try {
      const exp = await api<{ snapshot?: { mitm?: Record<string, unknown> } }>("config_export_redacted");
      const baseCfg = exp?.snapshot?.mitm || {};
      await api("config_mitm_mutate", {
        config_mitm_mutate: {
          op: "save_config",
          base_revision: meta.current_revision,
          config: {
            ...baseCfg,
            ...meta.mitm_intents,
            [field]: value,
          },
        },
      });
      await loadMeta();
      onNotice("已更新 MITM 独立意图开关");
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="card mb-3">
      <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
        <div className="d-flex align-items-center gap-2">
          <span className="fw-semibold">SQLite 结构化配置状态</span>
          <span className={`badge ${summary.isSQLiteManaged ? "bg-green-lt" : "bg-secondary-lt"}`}>
            {summary.modeLabel}
          </span>
        </div>
        <div className="btn-list">
          {meta?.db_present && (
            <>
              <button
                type="button"
                className="btn btn-sm btn-outline-primary"
                disabled={busy !== ""}
                onClick={handlePreview}
              >
                {busy === "preview" ? "生成中…" : "无副作用生成预览"}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={busy !== ""}
                onClick={handleExportRedacted}
              >
                脱敏导出 JSON
              </button>
            </>
          )}
        </div>
      </div>
      <div className="card-body py-3">
        <div className="row g-2 small">
          <div className="col-md-3">
            <span className="text-secondary">期望版本：</span>
            <span className="font-mono-num fw-semibold">rev {summary.desiredRevision}</span>
          </div>
          <div className="col-md-4">
            <span className="text-secondary">目标产物路径：</span>
            <code className="small">{summary.artifactPath}</code>
          </div>
          <div className="col-md-5">
            <span className="text-secondary">最近应用：</span>
            <span>{summary.statusLabel}</span>
          </div>
        </div>
        {summary.lastError && (
          <div className="alert alert-danger py-2 px-3 mt-2 mb-0 small">{summary.lastError}</div>
        )}
        <div className="text-secondary mt-2" style={{ fontSize: "0.78rem" }}>
          {summary.evidenceWarning}
        </div>

        {component === "mitm" && meta?.db_present && meta.mitm_intents && (
          <div className="d-flex flex-wrap gap-3 mt-3 pt-2 border-top">
            <label className="form-check form-switch m-0 small">
              <input
                className="form-check-input"
                type="checkbox"
                checked={meta.mitm_intents.service_enabled}
                disabled={busy !== ""}
                onChange={(e) => handleToggleMitmIntent("service_enabled", e.target.checked)}
              />
              <span className="form-check-label">MITM 服务启用</span>
            </label>
            <label className="form-check form-switch m-0 small">
              <input
                className="form-check-input"
                type="checkbox"
                checked={meta.mitm_intents.dae_https_redirect}
                disabled={busy !== ""}
                onChange={(e) => handleToggleMitmIntent("dae_https_redirect", e.target.checked)}
              />
              <span className="form-check-label">DAE HTTPS 引流</span>
            </label>
            <label className="form-check form-switch m-0 small">
              <input
                className="form-check-input"
                type="checkbox"
                checked={meta.mitm_intents.dae_dns_intercept}
                disabled={busy !== ""}
                onChange={(e) => handleToggleMitmIntent("dae_dns_intercept", e.target.checked)}
              />
              <span className="form-check-label">DAE DNS 拦截</span>
            </label>
          </div>
        )}

        {component === "dae" && meta?.db_present && rulesPage && (
          <div className="mt-3 pt-2 border-top">
            <div className="d-flex align-items-center justify-content-between mb-2">
              <span className="fw-semibold small">
                结构化分流规则（游标分页：{rulesPage.items.length} / {rulesPage.total} 条）
              </span>
              {summary.rawRoutingLocked && (
                <span className="badge bg-yellow-lt">托管模式已禁全文覆盖</span>
              )}
            </div>
            {rulesPage.shadows.length > 0 && (
              <div className="alert alert-warning py-2 px-3 small mb-2">
                检测到 {rulesPage.shadows.length} 条规则被前序规则遮蔽（保留原顺序，未自动改序）：
                {rulesPage.shadows[0].reason}
              </div>
            )}
            <div className="table-responsive" style={{ maxHeight: 220 }}>
              <table className="table table-sm table-vcenter mb-2">
                <thead>
                  <tr>
                    <th>顺序</th>
                    <th>类型</th>
                    <th>匹配值</th>
                    <th>出口</th>
                  </tr>
                </thead>
                <tbody>
                  {rulesPage.items.map((r: StructuredDAERule) => (
                    <tr key={r.id}>
                      <td className="font-mono-num small text-secondary">{r.position}</td>
                      <td className="font-mono-num small">{r.kind}</td>
                      <td className="font-mono-num small">{r.value}</td>
                      <td className="font-mono-num small fw-semibold">{r.outbound}</td>
                    </tr>
                  ))}
                  {rulesPage.items.length === 0 && (
                    <tr>
                      <td colSpan={4} className="text-secondary text-center small">
                        暂无结构化规则
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            {rulesPage.has_more && (
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary mb-2"
                disabled={busy !== ""}
                onClick={handleLoadNextPage}
              >
                加载下一页
              </button>
            )}
            <div className="mt-2">
              <textarea
                className="form-control form-control-sm font-mono-num"
                rows={3}
                placeholder="批量文本导入（每行一条：DOMAIN-SUFFIX,example.test,proxy）"
                value={batchText}
                onChange={(e) => setBatchText(e.target.value)}
              />
              <div className="d-flex align-items-center justify-content-between mt-2">
                <label className="form-check m-0 small">
                  <input
                    className="form-check-input"
                    type="checkbox"
                    checked={replaceAll}
                    onChange={(e) => setReplaceAll(e.target.checked)}
                  />
                  <span className="form-check-label">替换全部手工规则（保留 MITM 派生规则）</span>
                </label>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busy !== "" || !batchText.trim()}
                  onClick={handleBatchImport}
                >
                  {busy === "import" ? "导入中…" : "批量导入至 SQLite"}
                </button>
              </div>
            </div>
          </div>
        )}

        {preview && (
          <div className="mt-3 pt-2 border-top">
            <div className="fw-semibold small mb-1">
              单向生成候选预览（rev {preview.revision} · 已脱敏 · 无系统副作用）
            </div>
            <pre className="lrk-pre" style={{ maxHeight: 240 }}>
              {component === "dae"
                ? preview.dae?.config_text || preview.dae_error || "(DAE disabled or external)"
                : preview.mitm?.toml || preview.mitm_error || "(MITM preview unavailable)"}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
