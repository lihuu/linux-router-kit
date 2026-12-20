import type { TabKey } from "../types";

export const VALID_TABS: readonly TabKey[] = [
  "overview",
  "traffic",
  "wan",
  "dhcp",
  "routes",
  "forwards",
  "security",
  "dae",
  "mitm",
  "diag",
];

export type AppRoute =
  | { kind: "login" }
  | { kind: "password" }
  | { kind: "tab"; tab: TabKey };

export function isValidTab(value: string): value is TabKey {
  return (VALID_TABS as readonly string[]).includes(value);
}

export function parsePath(pathname: string): AppRoute | null {
  const clean = pathname.replace(/\/+$/, "") || "/";
  if (clean === "/login") return { kind: "login" };
  if (clean === "/password") return { kind: "password" };
  if (clean === "/" || clean === "/index.html") return null;
  const seg = clean.startsWith("/") ? clean.slice(1) : clean;
  if (isValidTab(seg)) return { kind: "tab", tab: seg };
  return null;
}

export function routeToPath(route: AppRoute): string {
  if (route.kind === "login") return "/login";
  if (route.kind === "password") return "/password";
  return `/${route.tab}`;
}

export function navigateTo(route: AppRoute, replace = false) {
  const target = routeToPath(route);
  if (window.location.pathname === target) return;
  if (replace) {
    window.history.replaceState(null, "", target);
  } else {
    window.history.pushState(null, "", target);
  }
}
