import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, clearSession, getSession, setSession, setUnauthorizedHandler } from "./client";

function createStorageMock() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => (store.has(key) ? store.get(key)! : null),
    setItem: (key: string, value: string) => {
      store.set(key, String(value));
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
    clear: () => {
      store.clear();
    },
  };
}

describe("api client", () => {
  let storage: ReturnType<typeof createStorageMock>;

  beforeEach(() => {
    storage = createStorageMock();
    vi.stubGlobal("sessionStorage", storage);
    setUnauthorizedHandler(null);
  });

  afterEach(() => {
    setUnauthorizedHandler(null);
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("injects Bearer Authorization header when a session token exists", async () => {
    setSession("tok-123");
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const res = await api<{ ok: boolean }>("status", { full: true });
    expect(res).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api");
    expect(init.method).toBe("POST");
    expect(init.headers).toEqual({
      "Content-Type": "application/json",
      Authorization: "Bearer tok-123",
    });
    expect(JSON.parse(String(init.body))).toEqual({ action: "status", full: true });
  });

  it("omits Authorization header when no session token is set", async () => {
    clearSession();
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await api("ping");
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.headers).toEqual({ "Content-Type": "application/json" });
  });

  it("clears session and invokes unauthorizedHandler on 401 for non-login actions", async () => {
    setSession("expired-token");
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("unauthorized", { status: 401 })));

    await expect(api("status")).rejects.toThrow("登录已失效，请重新登录");
    expect(getSession()).toBe("");
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("clears session without invoking unauthorizedHandler on 401 during login", async () => {
    setSession("stale-token");
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("bad creds", { status: 401 })));

    await expect(api("login", { username: "admin", password: "wrong" })).rejects.toThrow("用户名或密码错误");
    expect(getSession()).toBe("");
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("formats 429 errors using Retry-After header and falls back to 60 seconds", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValueOnce(
        new Response("too many", { status: 429, headers: { "Retry-After": "12" } }),
      ),
    );
    await expect(api("login")).rejects.toThrow("登录失败次数过多，请等待 12 秒后再试");

    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response("too many", { status: 429 })));
    await expect(api("login")).rejects.toThrow("登录失败次数过多，请等待 60 秒后再试");
  });

  it("passes through non-OK error response text and falls back to HTTP status", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response("invalid vlan", { status: 400 })));
    await expect(api("apply")).rejects.toThrow("invalid vlan");

    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response("", { status: 502 })));
    await expect(api("apply")).rejects.toThrow("请求失败 (502)");
  });
});
