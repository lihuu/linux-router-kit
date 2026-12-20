import { useEffect, useState, type FormEvent } from "react";
import { IconArrowsLeftRight, IconKey, IconLock, IconMoon, IconSun } from "@tabler/icons-react";
import { api, setSession } from "../api/client";
import type { ThemeState } from "../lib/theme";

export function AuthPage({
  mode,
  forcedPasswordChange,
  notice,
  theme,
  onChangeTheme,
  onNotice,
  onAuthenticated,
  onRequirePasswordChange,
  onCancelPassword,
}: {
  mode: "login" | "pw";
  forcedPasswordChange: boolean;
  notice: string;
  theme: ThemeState;
  onChangeTheme: (next: ThemeState) => void;
  onNotice: (msg: string) => void;
  onAuthenticated: () => Promise<void>;
  onRequirePasswordChange: () => void;
  onCancelPassword: () => void;
}) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [defaultHint, setDefaultHint] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [entering, setEntering] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPw1, setNewPw1] = useState("");
  const [newPw2, setNewPw2] = useState("");

  useEffect(() => {
    if (mode !== "login") return;
    let active = true;
    api<{ default_login: boolean }>("auth_mode")
      .then((res) => {
        if (active && res.default_login) setDefaultHint(true);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [mode]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    onNotice("");
    try {
      const res = await api<{ session: string; must_change: boolean }>("login", {
        username: username.trim(),
        password,
      });
      setSession(res.session);
      setPassword("");
      if (res.must_change) {
        setCurrentPassword("");
        setNewPw1("");
        setNewPw2("");
        onRequirePasswordChange();
      } else {
        setEntering(true);
        await onAuthenticated();
      }
    } catch (err) {
      setEntering(false);
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    onNotice("");
    const a = newPw1.trim();
    const b = newPw2.trim();
    if (!forcedPasswordChange && !currentPassword) {
      onNotice("请输入当前密码");
      return;
    }
    if (a.length < 8) {
      onNotice("新密码至少需要 8 位");
      return;
    }
    if (a === "admin") {
      onNotice("不能继续使用默认密码 admin");
      return;
    }
    if (a !== b) {
      onNotice("两次输入的新密码不一致");
      return;
    }
    setSubmitting(true);
    try {
      await api("change_password", {
        current_password: currentPassword,
        new_password: a,
      });
      setCurrentPassword("");
      setNewPw1("");
      setNewPw2("");
      await onAuthenticated();
      onNotice("密码已更新，其余已登录会话已自动失效。");
    } catch (err) {
      onNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="page page-center min-vh-100 d-flex align-items-center justify-content-center py-4 px-3 position-relative lrk-page-enter">
      <button
        type="button"
        className="btn btn-icon btn-ghost-secondary position-absolute top-0 end-0 m-3"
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

      <div className="container container-tight" style={{ maxWidth: 420 }}>
        <div className="text-center mb-4">
          <div className="d-inline-flex align-items-center gap-2">
            <span className="lrk-brand-icon" style={{ width: 40, height: 40 }}>
              <IconArrowsLeftRight size={22} stroke={2.2} />
            </span>
            <div className="text-start">
              <div className="h2 m-0 fw-bold">Router Kit</div>
              <div className="text-secondary small">家庭主路由控制台</div>
            </div>
          </div>
        </div>

        {notice && (
          <div className="alert alert-warning py-2 px-3 small mb-3" role="status">
            {notice}
          </div>
        )}

        <div className="card card-md">
          <div className="card-status-top bg-primary" />
          <div className="card-body">
            {mode === "login" ? (
              <>
                <h2 className="h2 text-center mb-4 d-flex align-items-center justify-content-center gap-2">
                  <IconLock size={20} className="text-primary" />
                  登录路由器
                </h2>
                <form onSubmit={handleLogin} autoComplete="on">
                  <div className="mb-3">
                    <label className="form-label">用户名</label>
                    <input
                      className="form-control"
                      name="username"
                      autoComplete="username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </div>
                  <div className="mb-3">
                    <label className="form-label">密码</label>
                    <input
                      type="password"
                      className="form-control"
                      name="password"
                      autoComplete="current-password"
                      autoFocus
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  </div>
                  <div className="form-footer mt-4">
                    <button
                      type="submit"
                      className="btn btn-primary w-100 d-inline-flex align-items-center justify-content-center gap-2"
                      disabled={submitting || entering}
                    >
                      {(submitting || entering) && (
                        <span className="spinner-border spinner-border-sm" role="status" aria-hidden="true" />
                      )}
                      {entering ? "正在进入控制台…" : submitting ? "登录中…" : "登录"}
                    </button>
                  </div>
                </form>
                <div className="text-secondary small text-center mt-3">
                  {defaultHint
                    ? "初始用户名 admin，初始密码 admin，登录后需强制修改密码。"
                    : "请输入局域网管理员账号和密码。"}
                </div>
              </>
            ) : (
              <>
                <h2 className="h2 text-center mb-2 d-flex align-items-center justify-content-center gap-2">
                  <IconKey size={20} className="text-primary" />
                  {forcedPasswordChange ? "修改初始密码" : "修改管理密码"}
                </h2>
                <p className="text-secondary small text-center mb-4">
                  {forcedPasswordChange
                    ? "首次登录请立即修改默认密码（至少 8 位，不能为 admin）。"
                    : "请输入当前密码验证身份，再设置新密码（8–128 位）。"}
                </p>
                <form onSubmit={handleChangePassword}>
                  {!forcedPasswordChange && (
                    <div className="mb-3">
                      <label className="form-label">当前密码</label>
                      <input
                        type="password"
                        className="form-control"
                        autoComplete="current-password"
                        value={currentPassword}
                        onChange={(e) => setCurrentPassword(e.target.value)}
                      />
                    </div>
                  )}
                  <div className="mb-3">
                    <label className="form-label">新密码</label>
                    <input
                      type="password"
                      className="form-control"
                      autoComplete="new-password"
                      value={newPw1}
                      onChange={(e) => setNewPw1(e.target.value)}
                    />
                  </div>
                  <div className="mb-3">
                    <label className="form-label">确认新密码</label>
                    <input
                      type="password"
                      className="form-control"
                      autoComplete="new-password"
                      value={newPw2}
                      onChange={(e) => setNewPw2(e.target.value)}
                    />
                  </div>
                  <div className="d-flex gap-2 mt-4">
                    <button type="submit" className="btn btn-primary flex-fill" disabled={submitting}>
                      {submitting ? "保存中…" : "保存新密码"}
                    </button>
                    {!forcedPasswordChange && (
                      <button
                        type="button"
                        className="btn btn-outline-secondary"
                        onClick={onCancelPassword}
                      >
                        返回
                      </button>
                    )}
                  </div>
                </form>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
