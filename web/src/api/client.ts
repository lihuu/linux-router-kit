const SESSION_KEY = "lrk_session";

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null) {
  unauthorizedHandler = fn;
}

export function getSession(): string {
  return sessionStorage.getItem(SESSION_KEY) || "";
}

export function setSession(token: string) {
  if (token) {
    sessionStorage.setItem(SESSION_KEY, token);
  } else {
    sessionStorage.removeItem(SESSION_KEY);
  }
}

export function clearSession() {
  sessionStorage.removeItem(SESSION_KEY);
}

export async function api<T = unknown>(
  action: string,
  more: Record<string, unknown> = {},
): Promise<T> {
  const token = getSession();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (token) {
    headers.Authorization = "Bearer " + token;
  }
  const res = await fetch("/api", {
    method: "POST",
    headers,
    body: JSON.stringify({ action, ...more }),
  });
  if (!res.ok) {
    if (res.status === 401) {
      clearSession();
      if (action !== "login" && unauthorizedHandler) {
        unauthorizedHandler();
      }
      throw new Error(action === "login" ? "用户名或密码错误" : "登录已失效，请重新登录");
    }
    if (res.status === 429) {
      const ra = res.headers.get("Retry-After");
      throw new Error(`登录失败次数过多，请等待 ${ra || "60"} 秒后再试`);
    }
    const text = await res.text();
    throw new Error(text || `请求失败 (${res.status})`);
  }
  return res.json() as Promise<T>;
}
