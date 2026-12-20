import { IconAlertTriangle } from "@tabler/icons-react";

export function ConfirmModal({
  open,
  title,
  message,
  confirmLabel = "确认执行",
  danger = true,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <>
      <div className="modal-backdrop fade show" onClick={onCancel} />
      <div
        className="modal modal-blur fade show d-block"
        role="dialog"
        aria-modal="true"
        tabIndex={-1}
        onClick={(e) => {
          if (e.target === e.currentTarget) onCancel();
        }}
      >
        <div className="modal-dialog modal-sm modal-dialog-centered">
          <div className="modal-content">
            <div className={`modal-status ${danger ? "bg-danger" : "bg-warning"}`} />
            <div className="modal-body text-center py-4">
              <IconAlertTriangle
                size={42}
                stroke={1.6}
                className={`mb-2 ${danger ? "text-danger" : "text-warning"}`}
              />
              <h3 className="mb-2">{title}</h3>
              <div className="text-secondary small">{message}</div>
            </div>
            <div className="modal-footer">
              <div className="w-100">
                <div className="row g-2">
                  <div className="col">
                    <button type="button" className="btn w-100" onClick={onCancel}>
                      取消
                    </button>
                  </div>
                  <div className="col">
                    <button
                      type="button"
                      className={`btn w-100 ${danger ? "btn-danger" : "btn-warning"}`}
                      onClick={onConfirm}
                    >
                      {confirmLabel}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
