import { IconCheck, IconMinus, IconPencil, IconPlus, IconX } from "@tabler/icons-react";
import { buildDiffItems } from "../lib/format";
import type { PreviewResponse } from "../types";

export function DiffDrawer({
  preview,
  applying,
  onApply,
  onCancel,
}: {
  preview: PreviewResponse | null;
  applying: boolean;
  onApply: () => void;
  onCancel: () => void;
}) {
  if (!preview) return null;
  const items = buildDiffItems(preview.before, preview.after);
  const noChanges =
    items.length === 1 && items[0].text.includes("无待变更项");

  return (
    <>
      <div className="lrk-offcanvas-backdrop" onClick={onCancel} />
      <aside className="lrk-offcanvas-panel" role="dialog" aria-modal="true" aria-label="待应用的变更对比">
        <div className="d-flex align-items-center justify-content-between px-3 py-3 border-bottom">
          <div className="d-flex align-items-center gap-2">
            <h3 className="m-0">待应用的变更对比</h3>
            <span className={`badge ${noChanges ? "bg-secondary-lt" : "bg-primary-lt"}`}>
              {noChanges ? "无变更" : `${items.length} 项变更`}
            </span>
          </div>
          <button
            type="button"
            className="btn btn-icon btn-ghost-secondary btn-sm"
            onClick={onCancel}
            aria-label="关闭"
          >
            <IconX size={18} />
          </button>
        </div>

        <div className="p-3 overflow-auto flex-fill">
          <div className="d-flex flex-column gap-2 mb-3">
            {items.map((it, idx) => (
              <div key={idx} className={`lrk-diff-item ${it.kind} d-flex align-items-start gap-2`}>
                <span className="mt-1 flex-shrink-0">
                  {it.kind === "add" ? (
                    <IconPlus size={14} stroke={2.4} />
                  ) : it.kind === "del" ? (
                    <IconMinus size={14} stroke={2.4} />
                  ) : (
                    <IconPencil size={14} stroke={2.2} />
                  )}
                </span>
                <span>{it.text}</span>
              </div>
            ))}
          </div>

          <div className="alert alert-warning py-2 px-3 small mb-3">
            {preview.disable_proxy && (
              <div className="fw-semibold mb-1">关闭代理后，受保护目标和 DNS 将恢复直连。</div>
            )}
            请确认修改不会影响管理访问；应用后需在 <strong>120 秒</strong> 内点击确认，超时将自动回滚。
          </div>

          <details className="border rounded p-2 bg-body-tertiary">
            <summary className="small fw-semibold text-secondary" style={{ cursor: "pointer" }}>
              查看完整配置 JSON（Before / After）
            </summary>
            <pre className="lrk-pre mt-2" style={{ maxHeight: 320 }}>
              {JSON.stringify({ 当前: preview.before, 变更后: preview.after }, null, 2)}
            </pre>
          </details>
        </div>

        <div className="px-3 py-3 border-top d-flex gap-2 justify-content-end">
          <button type="button" className="btn btn-outline-secondary" onClick={onCancel} disabled={applying}>
            放弃修改
          </button>
          <button type="button" className="btn btn-primary" onClick={onApply} disabled={applying || noChanges}>
            <IconCheck size={16} className="me-1" />
            {applying ? "正在应用…" : "应用并启动 120 秒回滚计时"}
          </button>
        </div>
      </aside>
    </>
  );
}
