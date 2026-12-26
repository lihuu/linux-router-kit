import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  IconActivity,
  IconArrowsLeftRight,
  IconBug,
  IconChartLine,
  IconChevronDown,
  IconDashboard,
  IconKey,
  IconLayoutNavbar,
  IconLayoutSidebar,
  IconLogout,
  IconMoon,
  IconPalette,
  IconRefresh,
  IconRoute,
  IconServerCog,
  IconShieldLock,
  IconShieldX,
  IconSun,
  IconWorld,
  IconX,
} from "@tabler/icons-react";
import { fmtUptime } from "../lib/format";
import {
  BASE_OPTIONS,
  PRIMARY_OPTIONS,
  type ThemeState,
} from "../lib/theme";
import type { TabKey, VersionInfo, WebTLSCertStatus } from "../types";

export const TAB_TITLES: Record<TabKey, string> = {
  overview: "系统概览",
  traffic: "监控中心",
  wan: "WAN 上网",
  dhcp: "DHCP 与静态绑定",
  routes: "静态路由",
  forwards: "端口映射",
  security: "安全与远控",
  dae: "DAE 与代理",
  mitm: "MITM 去广告",
  diag: "诊断与日志",
};

const NET_TABS: { key: TabKey; label: string; icon: ReactNode }[] = [
  { key: "wan", label: "WAN 上网", icon: <IconWorld size={16} stroke={1.8} /> },
  { key: "dhcp", label: "DHCP 与绑定", icon: <IconServerCog size={16} stroke={1.8} /> },
  { key: "routes", label: "静态路由", icon: <IconRoute size={16} stroke={1.8} /> },
  { key: "forwards", label: "端口映射", icon: <IconArrowsLeftRight size={16} stroke={1.8} /> },
];

export function AppShell({
  activeTab,
  onSelectTab,
  lanCIDR,
  guardError,
  uptimeSeconds,
  loadAvg,
  refreshing,
  onRefresh,
  onOpenPassword,
  onLogout,
  notice,
  onClearNotice,
  pendingSeconds,
  pendingStopped,
  confirming,
  onConfirmPending,
  tlsCert,
  versionInfo,
  theme,
  onChangeTheme,
  children,
}: {
  activeTab: TabKey;
  onSelectTab: (tab: TabKey) => void;
  lanCIDR?: string;
  guardError: string;
  uptimeSeconds?: number;
  loadAvg?: string;
  refreshing: boolean;
  onRefresh: () => void;
  onOpenPassword: () => void;
  onLogout: () => void;
  notice: string;
  onClearNotice: () => void;
  pendingSeconds: number | null;
  pendingStopped?: boolean;
  confirming: boolean;
  onConfirmPending: () => void;
  tlsCert?: WebTLSCertStatus;
  versionInfo?: VersionInfo;
  theme: ThemeState;
  onChangeTheme: (next: ThemeState) => void;
  children: ReactNode;
}) {
  const [navOpen, setNavOpen] = useState(false);
  const [netDropOpen, setNetDropOpen] = useState(false);
  const [themeOpen, setThemeOpen] = useState(false);
  const [userOpen, setUserOpen] = useState(false);
  const [lastNetTab, setLastNetTab] = useState<TabKey>("wan");

  const themeRef = useRef<HTMLDivElement>(null);
  const userRef = useRef<HTMLDivElement>(null);
  const netRef = useRef<HTMLLIElement>(null);

  const isNetTab = NET_TABS.some((t) => t.key === activeTab);
  const isSidebar = theme.layout === "sidebar";

  useEffect(() => {
    if (isNetTab) setLastNetTab(activeTab);
  }, [activeTab, isNetTab]);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (themeOpen && themeRef.current && !themeRef.current.contains(target)) {
        setThemeOpen(false);
      }
      if (userOpen && userRef.current && !userRef.current.contains(target)) {
        setUserOpen(false);
      }
      if (netDropOpen && netRef.current && !netRef.current.contains(target)) {
        setNetDropOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [themeOpen, userOpen, netDropOpen]);

  const handleNav = (tab: TabKey) => {
    onSelectTab(tab);
    setNavOpen(false);
    setNetDropOpen(false);
  };

  const navItemClass = (tab: TabKey) =>
    `nav-item${activeTab === tab ? " active" : ""}`;

  const renderBrand = (showGuard: boolean, compactGuard = false) => (
    <div className="navbar-brand pe-0 pe-lg-2 d-flex align-items-center gap-2 flex-shrink-0">
      <a
        href="/overview"
        className="d-flex align-items-center gap-2 text-decoration-none text-reset"
        onClick={(e) => {
          e.preventDefault();
          handleNav("overview");
        }}
      >
        <span className="lrk-brand-icon">
          <IconArrowsLeftRight size={19} stroke={2.2} />
        </span>
        <span className="fw-bold text-nowrap" style={{ fontSize: "1.05rem", letterSpacing: "-0.01em" }}>
          Router Kit
        </span>
      </a>
      {showGuard && (
        compactGuard ? (
          <span
            className={`status-dot status-dot-animated ms-1 flex-shrink-0 ${
              guardError ? "bg-red" : "bg-green"
            }`}
            title={guardError || "防护正常 · table inet lrk"}
            aria-label={guardError ? "防护异常" : "防护正常"}
          />
        ) : (
          <span
            className={`status status-lite d-none d-sm-inline-flex ms-2 ${
              guardError ? "status-red" : "status-green"
            }`}
            title={guardError || "防火墙表 table inet lrk 正常"}
          >
            <span className="status-dot status-dot-animated" />
            {guardError ? "防护异常" : "防护正常"}
          </span>
        )
      )}
    </div>
  );

  const renderUtilityControls = (showUserLabel: boolean, orderClass = "order-md-last") => (
    <div className={`navbar-nav flex-row ${orderClass} align-items-center gap-1 flex-shrink-0`}>
      {/* 1-click Top / Sidebar Layout Switcher */}
      <button
        type="button"
        className="nav-link px-2 border-0 bg-transparent"
        title={isSidebar ? "切换到顶部菜单" : "切换到左侧菜单"}
        aria-label={isSidebar ? "切换到顶部菜单" : "切换到左侧菜单"}
        onClick={() =>
          onChangeTheme({
            ...theme,
            layout: isSidebar ? "top" : "sidebar",
          })
        }
      >
        {isSidebar ? <IconLayoutNavbar size={19} /> : <IconLayoutSidebar size={19} />}
      </button>

      {/* Light / Dark Quick Toggle */}
      <button
        type="button"
        className="nav-link px-2 border-0 bg-transparent"
        title={theme.mode === "dark" ? "切换到浅色模式" : "切换到深色模式"}
        aria-label="切换深浅色"
        onClick={() =>
          onChangeTheme({
            ...theme,
            mode: theme.mode === "dark" ? "light" : "dark",
          })
        }
      >
        {theme.mode === "dark" ? <IconSun size={19} /> : <IconMoon size={19} />}
      </button>

      {/* Theme / Skin Popover */}
      <div className="position-relative" ref={themeRef}>
        <button
          type="button"
          className="nav-link px-2 border-0 bg-transparent"
          title="主题与皮肤"
          aria-label="主题与皮肤"
          onClick={() => {
            setThemeOpen((v) => !v);
            setUserOpen(false);
          }}
        >
          <IconPalette size={19} />
        </button>
        {themeOpen && (
          <div className="lrk-theme-popover">
            <div className="d-flex align-items-center justify-content-between mb-2">
              <span className="fw-semibold small">外观与配色</span>
              <button
                type="button"
                className="btn btn-icon btn-ghost-secondary btn-sm"
                onClick={() => setThemeOpen(false)}
                aria-label="关闭"
              >
                <IconX size={14} />
              </button>
            </div>

            <div className="mb-3">
              <div className="text-secondary small mb-1">导航布局</div>
              <div className="btn-group w-100" role="group">
                <button
                  type="button"
                  className={`btn btn-sm ${!isSidebar ? "btn-primary" : "btn-outline-secondary"}`}
                  onClick={() => onChangeTheme({ ...theme, layout: "top" })}
                >
                  <IconLayoutNavbar size={14} className="me-1" /> 顶部菜单
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${isSidebar ? "btn-primary" : "btn-outline-secondary"}`}
                  onClick={() => onChangeTheme({ ...theme, layout: "sidebar" })}
                >
                  <IconLayoutSidebar size={14} className="me-1" /> 左侧菜单
                </button>
              </div>
            </div>

            <div className="mb-3">
              <div className="text-secondary small mb-1">明暗模式</div>
              <div className="btn-group w-100" role="group">
                <button
                  type="button"
                  className={`btn btn-sm ${theme.mode === "light" ? "btn-primary" : "btn-outline-secondary"}`}
                  onClick={() => onChangeTheme({ ...theme, mode: "light" })}
                >
                  <IconSun size={14} className="me-1" /> 浅色
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${theme.mode === "dark" ? "btn-primary" : "btn-outline-secondary"}`}
                  onClick={() => onChangeTheme({ ...theme, mode: "dark" })}
                >
                  <IconMoon size={14} className="me-1" /> 深色
                </button>
              </div>
            </div>

            <div className="mb-3">
              <div className="text-secondary small mb-2">主题主色</div>
              <div className="lrk-swatch-grid">
                {PRIMARY_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    className={`lrk-swatch${theme.primary === opt.id ? " active" : ""}`}
                    style={{ backgroundColor: opt.hex }}
                    title={opt.label}
                    aria-label={opt.label}
                    onClick={() => onChangeTheme({ ...theme, primary: opt.id })}
                  />
                ))}
              </div>
            </div>

            <div>
              <div className="text-secondary small mb-1">灰度基底</div>
              <div className="btn-group w-100" role="group">
                {BASE_OPTIONS.map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    className={`btn btn-sm px-2 ${theme.base === b.id ? "btn-primary" : "btn-outline-secondary"}`}
                    onClick={() => onChangeTheme({ ...theme, base: b.id })}
                  >
                    {b.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Refresh */}
      <button
        type="button"
        className="nav-link px-2 border-0 bg-transparent"
        title="刷新状态"
        aria-label="刷新状态"
        disabled={refreshing}
        onClick={onRefresh}
      >
        <IconRefresh size={19} />
      </button>

      {/* User Menu */}
      <div className="nav-item dropdown ms-1" ref={userRef}>
        <button
          type="button"
          className="nav-link d-flex lh-1 p-1 border-0 bg-transparent align-items-center gap-2"
          onClick={() => {
            setUserOpen((v) => !v);
            setThemeOpen(false);
          }}
          aria-label="管理员菜单"
        >
          <span className="avatar avatar-sm bg-primary-lt fw-bold">A</span>
          {showUserLabel && (
            <div className="d-none d-md-block text-start">
              <div className="small fw-semibold">admin</div>
              <div className="text-secondary" style={{ fontSize: "0.7rem" }}>
                管理员
              </div>
            </div>
          )}
        </button>
        {userOpen && (
          <div className="dropdown-menu dropdown-menu-end dropdown-menu-arrow show">
            <button
              type="button"
              className="dropdown-item"
              onClick={() => {
                setUserOpen(false);
                onOpenPassword();
              }}
            >
              <IconKey size={16} className="me-2 text-secondary" />
              修改管理密码
            </button>
            <div className="dropdown-divider" />
            <button
              type="button"
              className="dropdown-item text-danger"
              onClick={() => {
                setUserOpen(false);
                onLogout();
              }}
            >
              <IconLogout size={16} className="me-2" />
              退出登录
            </button>
          </div>
        )}
      </div>
    </div>
  );

  const sysSummary = (
    <div className="text-secondary small font-mono-num">
      {uptimeSeconds ? `运行 ${fmtUptime(uptimeSeconds)}` : "—"}
      {loadAvg ? ` · Load ${loadAvg.split(" ")[0]}` : ""}
    </div>
  );

  const renderSidebarNavItem = (tab: TabKey, label: string, icon: ReactNode) => (
    <li key={tab} className={navItemClass(tab)}>
      <a
        className="nav-link"
        href={`/${tab}`}
        onClick={(e) => {
          e.preventDefault();
          handleNav(tab);
        }}
      >
        <span className="nav-link-icon">{icon}</span>
        <span className="nav-link-title">{label}</span>
      </a>
    </li>
  );

  const topNavLink = (tab: TabKey, label: string, icon: ReactNode) => (
    <li key={tab} className={navItemClass(tab)}>
      <a
        className="nav-link text-nowrap"
        href={`/${tab}`}
        onClick={(e) => {
          e.preventDefault();
          handleNav(tab);
        }}
      >
        <span className="nav-link-icon d-lg-none d-xl-inline-block">
          {icon}
        </span>
        <span className="nav-link-title">{label}</span>
      </a>
    </li>
  );

  const pretitleParts = ["Router Kit"];
  if (lanCIDR) pretitleParts.push(lanCIDR);
  if (!isSidebar) {
    if (uptimeSeconds) pretitleParts.push(`运行 ${fmtUptime(uptimeSeconds)}`);
    if (loadAvg) pretitleParts.push(`Load ${loadAvg.split(" ")[0]}`);
  }

  return (
    <div className="page">
      {isSidebar ? (
        <>
          {/* Authentic Tabler Vertical Left Sidebar */}
          <aside className="navbar navbar-vertical navbar-expand-lg d-print-none">
            <div className="container-fluid">
              <button
                className="navbar-toggler"
                type="button"
                aria-label="切换导航"
                onClick={() => setNavOpen((v) => !v)}
              >
                <span className="navbar-toggler-icon" />
              </button>

              {renderBrand(false)}

              <div className="d-lg-none">
                {renderUtilityControls(false)}
              </div>

              <div className={`collapse navbar-collapse${navOpen ? " show" : ""}`}>
                <ul className="navbar-nav pt-lg-2">
                  {renderSidebarNavItem("overview", "概览", <IconDashboard size={18} stroke={1.8} />)}
                  {renderSidebarNavItem("traffic", "监控中心", <IconChartLine size={18} stroke={1.8} />)}

                  <li className="nav-section-title mt-3">网络配置</li>
                  {NET_TABS.map((nt) => renderSidebarNavItem(nt.key, nt.label, nt.icon))}

                  <li className="nav-section-title mt-3">安全与组件</li>
                  {renderSidebarNavItem("security", "安全远控", <IconShieldLock size={18} stroke={1.8} />)}
                  {renderSidebarNavItem("dae", "DAE 代理", <IconActivity size={18} stroke={1.8} />)}
                  {renderSidebarNavItem("mitm", "MITM 去广告", <IconShieldX size={18} stroke={1.8} />)}
                  {renderSidebarNavItem("diag", "诊断日志", <IconBug size={18} stroke={1.8} />)}
                </ul>

                <div className="navbar-side mt-auto p-3 d-none d-lg-block">
                  <div className="d-flex align-items-center justify-content-between rounded border px-2 py-2 small">
                    <span className={`status status-lite ${guardError ? "status-red" : "status-green"}`}>
                      <span className="status-dot status-dot-animated" />
                      {guardError ? "防护异常" : "table inet lrk"}
                    </span>
                    <span className="text-secondary" style={{ fontSize: "0.72rem" }}>
                      {guardError ? "请核查" : "正常"}
                    </span>
                  </div>
                  {versionInfo?.version && (
                    <div
                      className="text-secondary font-mono-num text-center mt-2 opacity-75"
                      style={{ fontSize: "0.7rem" }}
                      title={versionInfo.commit ? `commit ${versionInfo.commit}` : undefined}
                    >
                      v{versionInfo.version.replace(/^v/, "")}
                      {versionInfo.commit ? ` (${versionInfo.commit})` : ""}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </aside>

          {/* Desktop Top Utility Bar */}
          <header className="navbar navbar-expand-md d-none d-lg-flex d-print-none">
            <div className="container-xl">
              <div className="d-flex align-items-center gap-3">
                <span
                  className={`status status-lite ${guardError ? "status-red" : "status-green"}`}
                  title={guardError || "防火墙表 table inet lrk 正常"}
                >
                  <span className="status-dot status-dot-animated" />
                  {guardError ? "防护异常" : "防护正常"}
                </span>
                {sysSummary}
              </div>
              {renderUtilityControls(true)}
            </div>
          </header>
        </>
      ) : (
        /* Unified Single-Row Top Navigation Bar */
        <header className="navbar navbar-expand-lg d-print-none">
          <div className="container-xl">
            <button
              className="navbar-toggler"
              type="button"
              aria-label="切换导航"
              onClick={() => setNavOpen((v) => !v)}
            >
              <span className="navbar-toggler-icon" />
            </button>

            {renderBrand(true, true)}
            {renderUtilityControls(false, "order-lg-last")}

            <div className={`collapse navbar-collapse${navOpen ? " show" : ""}`}>
              <ul className="navbar-nav ms-lg-3">
                {topNavLink("overview", "概览", <IconDashboard size={18} stroke={1.8} />)}
                {topNavLink("traffic", "监控中心", <IconChartLine size={18} stroke={1.8} />)}

                <li className={`nav-item dropdown${isNetTab ? " active" : ""}`} ref={netRef}>
                  <a
                    className="nav-link d-flex align-items-center gap-1 text-nowrap"
                    href={`/${lastNetTab}`}
                    onClick={(e) => {
                      e.preventDefault();
                      setNetDropOpen((v) => !v);
                    }}
                  >
                    <span className="nav-link-icon d-lg-none d-xl-inline-block">
                      <IconWorld size={18} stroke={1.8} />
                    </span>
                    <span className="nav-link-title">网络配置</span>
                    <IconChevronDown size={14} className="ms-1 opacity-75" />
                  </a>
                  {netDropOpen && (
                    <div className="dropdown-menu show">
                      {NET_TABS.map((nt) => (
                        <button
                          key={nt.key}
                          type="button"
                          className={`dropdown-item${activeTab === nt.key ? " active" : ""}`}
                          onClick={() => handleNav(nt.key)}
                        >
                          <span className="me-2 opacity-75 d-inline-flex">{nt.icon}</span>
                          {nt.label}
                        </button>
                      ))}
                    </div>
                  )}
                </li>

                {topNavLink("security", "安全远控", <IconShieldLock size={18} stroke={1.8} />)}
                {topNavLink("dae", "DAE 代理", <IconActivity size={18} stroke={1.8} />)}
                {topNavLink("mitm", "MITM 去广告", <IconShieldX size={18} stroke={1.8} />)}
                {topNavLink("diag", "诊断日志", <IconBug size={18} stroke={1.8} />)}
              </ul>
            </div>
          </div>
        </header>
      )}

      {/* Main Page Wrapper */}
      <div className="page-wrapper">
        {/* Authentic Tabler Page Header */}
        <div className="page-header d-print-none">
          <div className="container-xl">
            <div className="row g-2 align-items-center">
              <div className="col">
                <div className="page-pretitle font-mono-num">
                  {pretitleParts.join(" · ")}
                </div>
                <h2 className="page-title">{TAB_TITLES[activeTab]}</h2>
              </div>

              {isNetTab && (
                <div className="col-auto ms-auto d-print-none">
                  <div className="nav nav-segmented" role="tablist">
                    {NET_TABS.map((nt) => (
                      <button
                        key={nt.key}
                        type="button"
                        className={`nav-link${activeTab === nt.key ? " active" : ""}`}
                        onClick={() => handleNav(nt.key)}
                      >
                        <span className="me-1 d-none d-sm-inline-flex">{nt.icon}</span>
                        {nt.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Page Body */}
        <div className="page-body">
          <div className="container-xl">
            {notice && (
              <div
                className="alert alert-warning alert-dismissible d-flex align-items-center justify-content-between gap-2 mb-3"
                role="status"
              >
                <div className="small fw-medium">{notice}</div>
                <button
                  type="button"
                  className="btn-close"
                  aria-label="关闭提示"
                  onClick={onClearNotice}
                />
              </div>
            )}

            {(tlsCert?.expired || tlsCert?.expiring_soon) && (
              <div className="alert alert-warning d-flex align-items-center justify-content-between flex-wrap gap-2 mb-3 py-2" role="status">
                <div className="small">
                  {tlsCert.expired
                    ? "控制台 TLS 证书已过期，请在路由器终端执行 router-kit web-init 重新签发并重启 Web 服务。"
                    : `控制台 TLS 证书将在 ${Math.max(0, tlsCert.days_remaining ?? 0)} 天内过期，建议在路由器终端执行 router-kit web-init 更新。`}
                </div>
              </div>
            )}

            {pendingSeconds !== null && (
              <div className="alert alert-important alert-warning d-flex align-items-center justify-content-between flex-wrap gap-2 mb-3">
                <div className="fw-semibold">
                  {pendingStopped ? (
                    "自动恢复已停止，请在控制台核对 journal 与 Netplan 状态。"
                  ) : (
                    <>
                      已应用临时配置，请在{" "}
                      <span className="font-mono-num">{pendingSeconds}</span>{" "}
                      秒内通过新连接验证并确认，否则将自动回滚。
                    </>
                  )}
                </div>
                {!pendingStopped && (
                  <button
                    type="button"
                    className="btn btn-sm btn-light text-dark fw-semibold"
                    onClick={onConfirmPending}
                    disabled={confirming}
                  >
                    {confirming ? "确认中…" : "已从新连接验证，确认保存配置"}
                  </button>
                )}
              </div>
            )}

            {children}
          </div>
        </div>
      </div>
    </div>
  );
}
