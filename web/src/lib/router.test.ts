import { afterEach, describe, expect, it, vi } from "vitest";
import { isValidTab, navigateTo, parsePath, routeToPath, VALID_TABS } from "./router";

describe("parsePath", () => {
  it("parses login and password routes with or without trailing slashes", () => {
    expect(parsePath("/login")).toEqual({ kind: "login" });
    expect(parsePath("/login/")).toEqual({ kind: "login" });
    expect(parsePath("/password")).toEqual({ kind: "password" });
    expect(parsePath("/password///")).toEqual({ kind: "password" });
  });

  it("parses every valid tab route", () => {
    for (const tab of VALID_TABS) {
      expect(isValidTab(tab)).toBe(true);
      expect(parsePath(`/${tab}`)).toEqual({ kind: "tab", tab });
      expect(parsePath(`/${tab}/`)).toEqual({ kind: "tab", tab });
      expect(routeToPath({ kind: "tab", tab })).toBe(`/${tab}`);
    }
  });

  it("returns null for root, index.html, and unknown or nested paths", () => {
    expect(parsePath("/")).toBeNull();
    expect(parsePath("/index.html")).toBeNull();
    expect(parsePath("")).toBeNull();
    expect(parsePath("/nonexistent")).toBeNull();
    expect(parsePath("/overview/extra")).toBeNull();
    expect(isValidTab("settings")).toBe(false);
  });
});

describe("routeToPath", () => {
  it("formats login, password, and tab routes", () => {
    expect(routeToPath({ kind: "login" })).toBe("/login");
    expect(routeToPath({ kind: "password" })).toBe("/password");
    expect(routeToPath({ kind: "tab", tab: "diag" })).toBe("/diag");
  });
});

describe("navigateTo", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("calls pushState when navigating to a new route", () => {
    const pushState = vi.fn();
    const replaceState = vi.fn();
    vi.stubGlobal("window", {
      location: { pathname: "/overview" },
      history: { pushState, replaceState },
    });

    navigateTo({ kind: "tab", tab: "wan" });
    expect(pushState).toHaveBeenCalledTimes(1);
    expect(pushState).toHaveBeenCalledWith(null, "", "/wan");
    expect(replaceState).not.toHaveBeenCalled();
  });

  it("calls replaceState when replace=true", () => {
    const pushState = vi.fn();
    const replaceState = vi.fn();
    vi.stubGlobal("window", {
      location: { pathname: "/overview" },
      history: { pushState, replaceState },
    });

    navigateTo({ kind: "login" }, true);
    expect(replaceState).toHaveBeenCalledTimes(1);
    expect(replaceState).toHaveBeenCalledWith(null, "", "/login");
    expect(pushState).not.toHaveBeenCalled();
  });

  it("is a no-op when already on the target path", () => {
    const pushState = vi.fn();
    const replaceState = vi.fn();
    vi.stubGlobal("window", {
      location: { pathname: "/dhcp" },
      history: { pushState, replaceState },
    });

    navigateTo({ kind: "tab", tab: "dhcp" });
    navigateTo({ kind: "tab", tab: "dhcp" }, true);
    expect(pushState).not.toHaveBeenCalled();
    expect(replaceState).not.toHaveBeenCalled();
  });
});
