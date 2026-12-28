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
    if (m.db_present && m.active_mode === "sqlite_managed" && component === "dae") {
      const p = await api<ConfigRulesPagePayload>("config_rules_page", {
        config_page_limit: 50,
      });
      setRulesPage(p);
    } else {
      setRulesPage(null);
    }
  };

  useEffect(() => {
    if (!isActive) return;
    loadMeta().catch(() => {});
  }, [isActive, component]);

  const summary = summarizeComponentApply(meta, component);

  const showErrorBanner = Boolean(summary.lastError);
  const showMitmControls =
    component === "mitm" && Boolean(meta?.db_present && summary.isSQLiteManaged && meta?.mitm_intents);
  const showDaeRules =
    component === "dae" && Boolean(meta?.db_present && summary.isSQLiteManaged && rulesPage);

  // Keep the page clean: do not expose internal storage or debug state when there is nothing actionable.
  if (!showErrorBanner && !showMitmControls && !showDaeRules) {
    return null;
  }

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
      a.download = `router-kit-config-${component}.json`;
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotice("已导出脱敏配置");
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
      onNotice(`已导入 ${res.imported_count} 条分流规则`);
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
      onNotice("已更新联动开关");
    } catch (e) {
      onNotice(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="col-12">
      {showErrorBanner && (
        <div className="alert alert-danger py-2 px-3 mb-3 small">
          <strong>配置应用失败：</strong>
          {summary.lastError}
        </div>
      )}

      {showMitmControls && meta?.mitm_intents && (
        <div className="card mb-3">
          <div className="card-body py-2 d-flex align-items-center justify-content-between flex-wrap gap-3">
            <div className="d-flex flex-wrap align-items-center gap-3">
              <span className="fw-semibold small">联动控制</span>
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
            <div className="btn-list">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={busy !== ""}
                onClick={handlePreview}
              >
                {busy === "preview" ? "生成中…" : "预览配置"}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={busy !== ""}
                onClick={handleExportRedacted}
              >
                导出配置
              </button>
            </div>
          </div>
          {preview && (
            <div className="card-body pt-0">
              <pre className="lrk-pre mb-0" style={{ maxHeight: 240 }}>
                {preview.mitm?.toml || preview.mitm_error || "(暂无预览内容)"}
              </pre>
            </div>
          )}
        </div>
      )}

      {showDaeRules && rulesPage && (
        <div className="card mb-3">
          <div className="card-header d-flex align-items-center justify-content-between flex-wrap gap-2">
            <h3 className="card-title m-0">
              分流规则
              <span className="text-secondary fw-normal small ms-2">
                {rulesPage.items.length} / {rulesPage.total} 条
              </span>
            </h3>
            <div className="btn-list">
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={busy !== ""}
                onClick={handlePreview}
              >
                {busy === "preview" ? "生成中…" : "预览配置"}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                disabled={busy !== ""}
                onClick={handleExportRedacted}
              >
                导出配置
              </button>
            </div>
          </div>
          <div className="card-body py-3">
            {rulesPage.shadows.length > 0 && (
              <div className="alert alert-warning py-2 px-3 small mb-2">
                检测到 {rulesPage.shadows.length} 条规则被前序规则覆盖：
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
                        暂无分流规则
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
                加载更多
              </button>
            )}
            <div className="mt-2">
              <textarea
                className="form-control form-control-sm font-mono-num"
                rows={3}
                placeholder="批量导入规则（每行一条：DOMAIN-SUFFIX,example.test,proxy）"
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
                  <span className="form-check-label">替换全部手工规则</span>
                </label>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busy !== "" || !batchText.trim()}
                  onClick={handleBatchImport}
                >
                  {busy === "import" ? "导入中…" : "批量导入"}
                </button>
              </div>
            </div>
            {preview && (
              <div className="mt-3 pt-2 border-top">
                <pre className="lrk-pre mb-0" style={{ maxHeight: 240 }}>
                  {preview.dae?.config_text || preview.dae_error || "(暂无预览内容)"}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
