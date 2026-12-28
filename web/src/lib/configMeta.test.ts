import { describe, expect, it } from "vitest";
import { summarizeComponentApply } from "./configMeta";

describe("summarizeComponentApply", () => {
  it("reports legacy mode and insufficient evidence when db is absent", () => {
    const s = summarizeComponentApply(
      { db_present: false, active_mode: "legacy", current_revision: 0 },
      "dae",
    );
    expect(s.isSQLiteManaged).toBe(false);
    expect(s.rawRoutingLocked).toBe(false);
    expect(s.statusLabel).toContain("证据不足");
  });

  it("locks raw routing overwrite and reports desired vs applied revision in sqlite_managed mode", () => {
    const s = summarizeComponentApply(
      {
        db_present: true,
        active_mode: "sqlite_managed",
        current_revision: 9,
        apply_states: {
          dae: {
            component: "dae",
            desired_revision: 9,
            applied_revision: 8,
            status: "failed",
            artifact_path: "/run/linux-router-kit/config.dae",
            last_error: "dae validate failed",
          },
        },
      },
      "dae",
    );
    expect(s.isSQLiteManaged).toBe(true);
    expect(s.rawRoutingLocked).toBe(true);
    expect(s.desiredRevision).toBe(9);
    expect(s.appliedRevision).toBe(8);
    expect(s.statusLabel).toContain("应用失败");
    expect(s.lastError).toBe("dae validate failed");
  });
});
