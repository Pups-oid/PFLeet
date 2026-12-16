import { useState, type FormEvent } from "react";
import { Api, ApiError, setToken } from "../api";
import { useI18n } from "../i18n";
import type { User } from "../types";
import { Banner } from "../ui";

export function LoginPage({ onLogin }: { onLogin: (user: User) => void }) {
  const { t, lang, setLang } = useI18n();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const data = await Api.login(username, password);
      setToken(data.access_token);
      onLogin(data.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card">
        <div className="login-head">
          <div className="brand-logo">Pf</div>
          <h1 className="page-title">{t("appTitle")}</h1>
          <div className="page-sub">{t("appSubtitle")}</div>
        </div>
        <div style={{ display: "flex", justifyContent: "center", marginBottom: 14 }}>
          <div className="lang-switch">
            <button className={lang === "ru" ? "active" : ""} onClick={() => setLang("ru")}>
              RU
            </button>
            <button className={lang === "en" ? "active" : ""} onClick={() => setLang("en")}>
              EN
            </button>
          </div>
        </div>
        {error && <Banner kind="error">{error}</Banner>}
        <form className="login-form" onSubmit={submit}>
          <div className="field">
            <label>{t("username")}</label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoFocus
              autoComplete="username"
            />
          </div>
          <div className="field">
            <label>{t("password")}</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
            />
          </div>
          <button className="btn btn-primary" disabled={busy || !username || !password}>
            {busy ? t("loading") : t("login")}
          </button>
        </form>
      </div>
    </div>
  );
}
