import type { ConfigApplyState, ConfigMetaPayload } from "../types";

export interface ComponentApplySummary {
  modeLabel: string;
  isSQLiteManaged: boolean;
  rawRoutingLocked: boolean;
  desiredRevision: number;
  appliedRevision: number;
  statusLabel: string;
  artifactPath: string;
  lastError: string;
  evidenceWarning: string;
}

export function summarizeComponentApply(
  meta: ConfigMetaPayload | null,
  component: "dae" | "mitm",
): ComponentApplySummary {
  const mode = meta?.active_mode || "legacy";
  const isSQLiteManaged = mode === "sqlite_managed";
  const st: ConfigApplyState | undefined = meta?.apply_states?.[component];
  const desired = st?.desired_revision ?? meta?.current_revision ?? 0;
  const applied = st?.applied_revision ?? 0;

  let statusLabel = "未记录应用状态（证据不足）";
  if (st) {
    if (st.status === "applied" && desired === applied && desired > 0) {
      statusLabel = `已应用 rev ${applied}（需结合加载路径与流量核对）`;
    } else if (st.status === "failed") {
      statusLabel = `应用失败（当前生效 rev ${applied}）`;
    } else if (st.status === "rolled_back") {
      statusLabel = `已回滚至 rev ${applied}`;
    } else {
      statusLabel = `待应用（期望 rev ${desired} / 已应用 rev ${applied}）`;
    }
  }

  let modeLabel = "旧版文件模式";
  if (mode === "sqlite_managed") {
    modeLabel = "SQLite 托管单向生成";
  } else if (mode === "external_dae") {
    modeLabel = "外部原生配置模式（只读诊断）";
  } else if (mode === "uninitialized") {
    modeLabel = "SQLite 候选库（未接管）";
  }

  return {
    modeLabel,
    isSQLiteManaged,
    rawRoutingLocked: isSQLiteManaged,
    desiredRevision: desired,
    appliedRevision: applied,
    statusLabel,
    artifactPath: st?.artifact_path || (isSQLiteManaged ? `/run/linux-router-kit/${component === "dae" ? "config.dae" : "mitm.toml"}` : "旧版路径"),
    lastError: st?.last_error || "",
    evidenceWarning:
      meta?.evidence_note ||
      "仅凭服务 active 状态或文件摘要不能证明流量已生效，请核对实际加载路径与流量诊断。",
  };
}
