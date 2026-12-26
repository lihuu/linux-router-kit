import { useCallback, useEffect, useRef, useState } from "react";
import { AppShell, TAB_TITLES } from "./components/AppShell";
import { DiffDrawer } from "./components/DiffDrawer";
import { AuthPage } from "./pages/AuthPage";
import { DaePage } from "./pages/DaePage";
import { DhcpPage } from "./pages/DhcpPage";
import { DiagPage } from "./pages/DiagPage";
import { ForwardsPage } from "./pages/ForwardsPage";
import { MitmPage } from "./pages/MitmPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RoutesPage } from "./pages/RoutesPage";
import { SecurityPage, type SecurityDraft } from "./pages/SecurityPage";
import { TrafficPage } from "./pages/TrafficPage";
import { WanPage } from "./pages/WanPage";
import { api, clearSession, getSession, setUnauthorizedHandler } from "./api/client";
import { clonePlan } from "./lib/format";
import { navigateTo, parsePath } from "./lib/router";
import { applyTheme, loadTheme, type ThemeState } from "./lib/theme";
import type {
  ClientTraffic,
  IPv6Config,
  IPv6FirewallRule,
  Plan,
  PortForward,
  PreviewResponse,
  ServicePort,
  StaticLease,
  StaticRoute,
  StatusPayload,
  TabKey,
  TrafficPayload,
  WANConfig,
} from "./types";

function initialTab(): TabKey {
  const parsed = parsePath(window.location.pathname);
  if (parsed?.kind === "tab") return parsed.tab;
  const saved = localStorage.getItem("lrk_tab") as TabKey | null;
  return saved && saved in TAB_TITLES ? saved : "overview";
}

function initialAuthView(): "login" | "pw" | null {
  if (!getSession()) return "login";
  const parsed = parsePath(window.location.pathname);
  if (parsed?.kind === "password") return "pw";
  return null;
}

function ConsoleSkeleton() {
  return (
    <div className="row row-deck row-cards g-3 placeholder-glow" aria-busy="true" aria-label="正在加载控制台">
      {[0, 1, 2, 3].map((i) => (
        <div key={i} className="col-sm-6 col-lg-3">
          <div className="card">
            <div className="card-body">
              <div className="placeholder col-5 mb-3" />
              <div className="placeholder placeholder-lg col-8 mb-2" />
              <div className="placeholder col-6" />
            </div>
          </div>
        </div>
      ))}
      <div className="col-lg-8">
        <div className="card">
          <div className="card-body" style={{ minHeight: 300 }}>
            <div className="placeholder col-4 mb-4" />
            <div className="placeholder col-12 mb-3" style={{ height: 180 }} />
            <div className="placeholder col-9" />
          </div>
        </div>
      </div>
      <div className="col-lg-4">
        <div className="card">
          <div className="card-body" style={{ minHeight: 300 }}>
            <div className="placeholder col-5 mb-4" />
            <div className="placeholder col-12 mb-3" style={{ height: 52 }} />
            <div className="placeholder col-12 mb-3" style={{ height: 52 }} />
            <div className="placeholder col-12" style={{ height: 52 }} />
          </div>
        </div>
      </div>
    </div>
  );
}

function draftFromPlan(plan: Plan): SecurityDraft {
  const tsCfg = plan.Config.tailscale || null;
  return {
    tsEnabled: Boolean(plan.Config.lan.tailscale_management || tsCfg?.enabled),
    tsMgmt: Boolean(plan.Config.lan.tailscale_management),
    tsWanDirect: Boolean(tsCfg?.allow_wan_direct),
    tsAdvLAN: Boolean(tsCfg?.advertise_lan),
    tsAdvRoutes: (tsCfg?.advertise_routes || []).join(", "),
    tsExitNode: Boolean(tsCfg?.exit_node),
  };
}

export default function App() {
  const [theme, setTheme] = useState<ThemeState>(() => loadTheme());
  const [authView, setAuthView] = useState<"login" | "pw" | null>(() => initialAuthView());
  const [booting, setBooting] = useState<boolean>(() => Boolean(getSession()));
  const [forcedPw, setForcedPw] = useState(false);

  const [status, setStatus] = useState<StatusPayload | null>(null);
  const [traffic, setTraffic] = useState<TrafficPayload | null>(null);
  const [prevTraffic, setPrevTraffic] = useState<TrafficPayload | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const [activeTab, setActiveTab] = useState<TabKey>(() => initialTab());
  const [notice, setNotice] = useState("");
  const [autoTraffic, setAutoTraffic] = useState(
    () => localStorage.getItem("lrk_auto_traffic") === "1",
  );

  // Editable configuration drafts (shared across tabs, matching console.html semantics)
  const [editLeases, setEditLeases] = useState<StaticLease[]>([]);
  const [editRoutes, setEditRoutes] = useState<StaticRoute[]>([]);
  const [editForwards, setEditForwards] = useState<PortForward[]>([]);
  const [editIPv6Rules, setEditIPv6Rules] = useState<IPv6FirewallRule[]>([]);
  const [editMgmt, setEditMgmt] = useState<ServicePort[]>([]);
  const [tsDraft, setTsDraft] = useState<SecurityDraft>({
    tsEnabled: false,
    tsMgmt: false,
    tsWanDirect: false,
    tsAdvLAN: false,
    tsAdvRoutes: "",
    tsExitNode: false,
  });

  // Quick prefill handoffs from Traffic / DHCP pages
  const [leasePrefill, setLeasePrefill] = useState<StaticLease | null>(null);
  const [forwardPrefill, setForwardPrefill] = useState<{ ip: string; name?: string } | null>(null);
  const [ipv6RulePrefill, setIPv6RulePrefill] = useState<{
    target: string;
    mode: "suffix" | "address";
    name?: string;
  } | null>(null);

  // Preview / Apply / 120s rollback state
  const [proposal, setProposal] = useState<Plan | null>(null);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [pendingPPPoESecret, setPendingPPPoESecret] = useState("");
  const [applying, setApplying] = useState(false);
  const [pendingToken, setPendingToken] = useState("");
  const [pendingDeadline, setPendingDeadline] = useState(0);
  const [pendingSeconds, setPendingSeconds] = useState<number | null>(null);
  const [pendingStopped, setPendingStopped] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const trafficRef = useRef<TrafficPayload | null>(null);
  const returnTabRef = useRef<TabKey | null>(null);

  // Normalize initial URL cleanly without losing an intended tab when unauthenticated.
  useEffect(() => {
    const parsed = parsePath(window.location.pathname);
    if (!getSession()) {
      returnTabRef.current = parsed?.kind === "tab" ? parsed.tab : null;
      navigateTo({ kind: "login" }, true);
      return;
    }
    returnTabRef.current = null;
    if (parsed?.kind === "password") {
      setAuthView("pw");
      return;
    }
    if (parsed?.kind === "tab") {
      setActiveTab(parsed.tab);
      localStorage.setItem("lrk_tab", parsed.tab);
      return;
    }
    navigateTo({ kind: "tab", tab: activeTab }, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleThemeChange = (next: ThemeState) => {
    setTheme(next);
    applyTheme(next);
  };

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setStatus(null);
      setBooting(false);
      setAuthView("login");
      setForcedPw(false);
      navigateTo({ kind: "login" }, true);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  // Browser Back / Forward sync
  useEffect(() => {
    const onPopState = () => {
      const parsed = parsePath(window.location.pathname);
      if (!getSession()) {
        setAuthView("login");
        setForcedPw(false);
        if (parsed?.kind !== "login") {
          navigateTo({ kind: "login" }, true);
        }
        return;
      }
      if (parsed?.kind === "password") {
        setNotice("");
        setForcedPw(false);
        setAuthView("pw");
        return;
      }
      if (parsed?.kind === "tab") {
        setAuthView(null);
        setForcedPw(false);
        setActiveTab(parsed.tab);
        localStorage.setItem("lrk_tab", parsed.tab);
        return;
      }
      setAuthView(null);
      setForcedPw(false);
      navigateTo({ kind: "tab", tab: activeTab }, true);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [activeTab]);

  const loadTraffic = useCallback(async () => {
    const d = await api<TrafficPayload>("traffic");
    setPrevTraffic(trafficRef.current);
    trafficRef.current = d;
    setTraffic(d);
  }, []);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      const d = await api<StatusPayload>("status");
      setStatus(d);
      setEditLeases(structuredClone(d.plan.Config.lan.static_leases || []));
      setEditRoutes(structuredClone(d.plan.Config.routes || []));
      setEditForwards(structuredClone(d.plan.Config.port_forwards || []));
      setEditIPv6Rules(structuredClone(d.plan.Config.ipv6_rules || []));
      setEditMgmt(structuredClone(d.plan.Config.lan.management || []));
      setTsDraft(draftFromPlan(d.plan));
      if (d.pending?.active && d.pending.token) {
        const remSecs = Math.max(0, d.pending.remaining_seconds ?? 0);
        setPendingToken(d.pending.token);
        setPendingDeadline(Date.now() + remSecs * 1000);
        setPendingSeconds(remSecs);
        setPendingStopped(Boolean(d.pending.stopped));
      } else {
        setPendingToken("");
        setPendingDeadline(0);
        setPendingSeconds(null);
        setPendingStopped(false);
      }
      setAuthView((prev) => (prev === "pw" && parsePath(window.location.pathname)?.kind === "password" ? "pw" : null));
      setForcedPw(false);
      setNotice(d.error || "");
      loadTraffic().catch(() => {});
    } finally {
      setRefreshing(false);
      setBooting(false);
    }
  }, [loadTraffic]);

  useEffect(() => {
    if (!getSession()) {
      setBooting(false);
      return;
    }
    refresh().catch(() => {
      setStatus(null);
      setBooting(false);
      setAuthView("login");
      navigateTo({ kind: "login" }, true);
    });
  }, [refresh]);

  useEffect(() => {
    if (authView !== null || !status) return;
    if (activeTab === "overview" || activeTab === "traffic") {
      loadTraffic().catch(() => {});
    }
  }, [activeTab, authView, status, loadTraffic]);

  useEffect(() => {
    localStorage.setItem("lrk_auto_traffic", autoTraffic ? "1" : "0");
    if (!autoTraffic || authView !== null || !status) return;
    loadTraffic().catch(() => {});
    const timer = window.setInterval(() => {
      if (activeTab === "traffic" || activeTab === "overview") {
        loadTraffic().catch(() => {});
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [autoTraffic, activeTab, authView, status, loadTraffic]);

  useEffect(() => {
    if (!pendingToken || !pendingDeadline) {
      setPendingSeconds(null);
      return;
    }
    const tick = () => {
      const left = Math.max(0, Math.ceil((pendingDeadline - Date.now()) / 1000));
      setPendingSeconds(left);
      if (left <= 0 && !pendingStopped) {
        setPendingToken("");
        setPendingDeadline(0);
        setPendingSeconds(null);
      }
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [pendingToken, pendingDeadline, pendingStopped]);

  const handleSelectTab = (tab: TabKey) => {
    setActiveTab(tab);
    localStorage.setItem("lrk_tab", tab);
    navigateTo({ kind: "tab", tab }, false);
  };

  const hideDiff = () => {
    setPreview(null);
    setProposal(null);
    setPendingPPPoESecret("");
  };

  const buildBaseProposal = (): Plan => {
    if (!status) throw new Error("配置尚未加载");
    const p = clonePlan(status.plan);
    const c = p.Config;
    c.lan.static_leases = structuredClone(editLeases);
    c.lan.management = structuredClone(editMgmt);
    c.lan.tailscale_management = tsDraft.tsMgmt;

    const tsRoutes = tsDraft.tsAdvRoutes
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    const tsOn = tsDraft.tsEnabled || c.lan.tailscale_management;
    if (tsOn || tsDraft.tsWanDirect || tsDraft.tsAdvLAN || tsRoutes.length || tsDraft.tsExitNode) {
      const ts: NonNullable<typeof c.tailscale> = { enabled: tsOn };
      if (tsDraft.tsWanDirect) ts.allow_wan_direct = true;
      if (tsDraft.tsAdvLAN) ts.advertise_lan = true;
      if (tsRoutes.length) ts.advertise_routes = tsRoutes;
      if (tsDraft.tsExitNode) ts.exit_node = true;
      c.tailscale = ts;
    } else {
      delete c.tailscale;
    }

    if (editRoutes.length) c.routes = structuredClone(editRoutes);
    else delete c.routes;
    if (editForwards.length) c.port_forwards = structuredClone(editForwards);
    else delete c.port_forwards;
    if (editIPv6Rules.length) c.ipv6_rules = structuredClone(editIPv6Rules);
    else delete c.ipv6_rules;
    return p;
  };

  const runPreview = async (nextProposal: Plan, pppoeSecret = "") => {
    hideDiff();
    const inlineSecret =
      pppoeSecret && nextProposal.Config.wan.mode === "pppoe" ? pppoeSecret : "";
    const payload: Record<string, unknown> = { plan: nextProposal };
    if (inlineSecret) {
      payload.pppoe_password = inlineSecret;
    }
    const res = await api<PreviewResponse>("preview", payload);
    setProposal(nextProposal);
    setPreview(res);
    setPendingPPPoESecret(inlineSecret);
  };

  const handleApply = async () => {
    if (!proposal || !preview) return;
    setApplying(true);
    setNotice("");
    try {
      const payload: Record<string, unknown> = {
        plan: proposal,
        digest: preview.digest,
        disable_proxy: preview.disable_proxy,
      };
      if (pendingPPPoESecret && proposal.Config.wan.mode === "pppoe") {
        payload.pppoe_password = pendingPPPoESecret;
      }
      const r = await api<{ token?: string }>("apply", payload);
      hideDiff();
      if (!r.token) {
        await refresh();
        return;
      }
      setPendingToken(r.token);
      setPendingDeadline(Date.now() + 120000);
      setPendingSeconds(120);
      setPendingStopped(false);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setApplying(false);
    }
  };

  const handleConfirmPending = async () => {
    if (!pendingToken) return;
    setConfirming(true);
    setNotice("");
    try {
      await api("confirm", { token: pendingToken });
      setPendingToken("");
      setPendingDeadline(0);
      setPendingSeconds(null);
      setPendingStopped(false);
      await refresh();
      setNotice("配置已确认并永久保存。");
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setConfirming(false);
    }
  };

  const handleLogout = async () => {
    try {
      if (getSession()) await api("logout");
    } catch {
      // ignore
    }
    clearSession();
    setStatus(null);
    setBooting(false);
    setAuthView("login");
    setForcedPw(false);
    setNotice("");
    navigateTo({ kind: "login" }, false);
  };

  const handlePrefillLease = (c: ClientTraffic) => {
    setLeasePrefill({ mac: c.mac, ip: c.ip, name: c.name });
    handleSelectTab("dhcp");
  };

  const handlePrefillForward = (c: ClientTraffic) => {
    setForwardPrefill({ ip: c.ip, name: c.name });
    handleSelectTab("forwards");
  };

  const handleQuickPinhole = (target: string, mode: "suffix" | "address", name?: string) => {
    setIPv6RulePrefill({ target, mode, name });
    handleSelectTab("forwards");
  };

  const enterConsoleAfterAuth = async () => {
    const targetTab = returnTabRef.current || activeTab;
    returnTabRef.current = null;
    setActiveTab(targetTab);
    localStorage.setItem("lrk_tab", targetTab);
    await refresh();
    setAuthView(null);
    setForcedPw(false);
    navigateTo({ kind: "tab", tab: targetTab }, false);
  };

  if (authView !== null) {
    return (
      <AuthPage
        mode={authView}
        forcedPasswordChange={forcedPw}
        notice={notice}
        theme={theme}
        onChangeTheme={handleThemeChange}
        onNotice={setNotice}
        onAuthenticated={enterConsoleAfterAuth}
        onRequirePasswordChange={() => {
          setForcedPw(true);
          setAuthView("pw");
          navigateTo({ kind: "password" }, false);
        }}
        onCancelPassword={() => {
          setAuthView(null);
          setForcedPw(false);
          setNotice("");
          navigateTo({ kind: "tab", tab: activeTab }, false);
        }}
      />
    );
  }

  return (
    <AppShell
      activeTab={activeTab}
      onSelectTab={handleSelectTab}
      lanCIDR={status?.plan.Config.lan.address_cidr}
      guardError={status?.error || ""}
      uptimeSeconds={status?.system?.uptime_seconds}
      loadAvg={status?.system?.loadavg}
      refreshing={refreshing}
      onRefresh={() => refresh().catch((e) => setNotice(e.message))}
      onOpenPassword={() => {
        setNotice("");
        setForcedPw(false);
        setAuthView("pw");
        navigateTo({ kind: "password" }, false);
      }}
      onLogout={handleLogout}
      notice={notice}
      onClearNotice={() => setNotice("")}
      pendingSeconds={pendingSeconds}
      pendingStopped={pendingStopped}
      confirming={confirming}
      onConfirmPending={handleConfirmPending}
      tlsCert={status?.tls_cert}
      versionInfo={status?.version}
      theme={theme}
      onChangeTheme={handleThemeChange}
    >
      {!status || booting ? (
        <ConsoleSkeleton />
      ) : (
        <div className="lrk-page-enter">
          {activeTab === "overview" && (
        <OverviewPage
          status={status}
          traffic={traffic}
          onSelectTab={handleSelectTab}
          onRefresh={refresh}
          onNotice={setNotice}
        />
      )}

      {activeTab === "traffic" && (
        <TrafficPage
          traffic={traffic}
          prevTraffic={prevTraffic}
          autoRefresh={autoTraffic}
          onToggleAuto={setAutoTraffic}
          onRefresh={() => loadTraffic().catch((e) => setNotice(e.message))}
          onPrefillLease={handlePrefillLease}
          onPrefillForward={handlePrefillForward}
        />
      )}

      {activeTab === "wan" && (
        <WanPage
          status={status}
          isActive={activeTab === "wan"}
          onPreviewWan={async (nextWan: WANConfig, nextIPv6?: IPv6Config, pppoeSecret?: string) => {
            const p = buildBaseProposal();
            p.Config.wan = nextWan;
            if (nextIPv6 !== undefined) {
              p.Config.ipv6 = nextIPv6;
            }
            await runPreview(p, pppoeSecret);
          }}
          onPreviewIPv6={async (nextIPv6?: IPv6Config) => {
            const p = buildBaseProposal();
            if (nextIPv6 === undefined) delete p.Config.ipv6;
            else p.Config.ipv6 = nextIPv6;
            await runPreview(p);
          }}
          onNotice={setNotice}
        />
      )}

      {activeTab === "dhcp" && (
        <DhcpPage
          status={status}
          leases={editLeases}
          prefill={leasePrefill}
          onClearPrefill={() => setLeasePrefill(null)}
          onChangeLeases={(next) => {
            setEditLeases(next);
            hideDiff();
          }}
          onPreviewDhcp={async (dhcpStart, dhcpEnd) => {
            try {
              const p = buildBaseProposal();
              p.Config.lan.dhcp_start = dhcpStart;
              p.Config.lan.dhcp_end = dhcpEnd;
              await runPreview(p);
            } catch (err) {
              setNotice(err instanceof Error ? err.message : String(err));
            }
          }}
          onPreviewIPv6Lan={async (nextIPv6: IPv6Config) => {
            try {
              const p = buildBaseProposal();
              p.Config.ipv6 = nextIPv6;
              await runPreview(p);
            } catch (err) {
              setNotice(err instanceof Error ? err.message : String(err));
            }
          }}
          onSelectTab={handleSelectTab}
          onQuickPinhole={handleQuickPinhole}
          onNotice={setNotice}
        />
      )}

      {activeTab === "routes" && (
        <RoutesPage
          status={status}
          routes={editRoutes}
          staticLeases={editLeases}
          onlineLeases={status.leases || []}
          onChangeRoutes={(next) => {
            setEditRoutes(next);
            hideDiff();
          }}
          onPreviewRoutes={async () => {
            try {
              await runPreview(buildBaseProposal());
            } catch (err) {
              setNotice(err instanceof Error ? err.message : String(err));
            }
          }}
          onNotice={setNotice}
        />
      )}

      {activeTab === "forwards" && (
        <ForwardsPage
          status={status}
          forwards={editForwards}
          ipv6Rules={editIPv6Rules}
          counters={status.pf_counters || {}}
          staticLeases={editLeases}
          onlineLeases={status.leases || []}
          ipv6Neighbors={status.ipv6_neighbors || []}
          prefill={forwardPrefill}
          ipv6Prefill={ipv6RulePrefill}
          onClearPrefill={() => setForwardPrefill(null)}
          onClearIPv6Prefill={() => setIPv6RulePrefill(null)}
          onChangeForwards={(next) => {
            setEditForwards(next);
            hideDiff();
          }}
          onChangeIPv6Rules={(next) => {
            setEditIPv6Rules(next);
            hideDiff();
          }}
          onPreviewForwards={async () => {
            try {
              await runPreview(buildBaseProposal());
            } catch (err) {
              setNotice(err instanceof Error ? err.message : String(err));
            }
          }}
          onSelectTab={handleSelectTab}
          onNotice={setNotice}
        />
      )}

      {activeTab === "security" && (
        <SecurityPage
          status={status}
          mgmt={editMgmt}
          tsDraft={tsDraft}
          onChangeMgmt={(next) => {
            setEditMgmt(next);
            hideDiff();
          }}
          onChangeTsDraft={(next) => {
            setTsDraft(next);
            hideDiff();
          }}
          onPreviewSecurity={async () => {
            try {
              await runPreview(buildBaseProposal());
            } catch (err) {
              setNotice(err instanceof Error ? err.message : String(err));
            }
          }}
          onNotice={setNotice}
        />
      )}

      {activeTab === "dae" && (
        <DaePage
          status={status}
          traffic={traffic}
          isActive={activeTab === "dae"}
          onRefreshStatus={refresh}
          onPreviewPolicy={async (proxyOn, policyText) => {
            try {
              const p = buildBaseProposal();
              if (!p.custom_dae) {
                if (!proxyOn) delete p.Proxy;
                else p.Proxy = JSON.parse(policyText) as Record<string, unknown>;
              }
              await runPreview(p);
            } catch (err) {
              setNotice(err instanceof Error ? err.message : String(err));
            }
          }}
          onNotice={setNotice}
        />
      )}

      {activeTab === "mitm" && (
        <MitmPage
          isActive={activeTab === "mitm"}
          onRefreshStatus={refresh}
          onNotice={setNotice}
        />
      )}

      {activeTab === "diag" && (
        <DiagPage
          links={status.links}
          routes6Live={status.routes6_live}
          ipv6Neighbors={status.ipv6_neighbors || []}
          ipv6Enabled={Boolean(status.plan.Config.ipv6?.enabled)}
          services={status.services || []}
          serviceInventoryWarning={status.service_inventory_warning}
          onNotice={setNotice}
        />
      )}
        </div>
      )}

      <DiffDrawer
        preview={preview}
        applying={applying}
        onApply={handleApply}
        onCancel={hideDiff}
      />
    </AppShell>
  );
}
