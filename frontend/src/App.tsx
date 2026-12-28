import { useEffect, useState } from "react";
import { Api, getToken, setToken } from "./api";
import { useI18n } from "./i18n";
import type { User } from "./types";
import { LoginPage } from "./pages/Login";
import { DashboardPage } from "./pages/Dashboard";
import { NodesPage } from "./pages/Nodes";
import { NodeDetailPage } from "./pages/NodeDetail";
import { BackupsPage } from "./pages/Backups";
import { AlertsPage, ChannelsPage } from "./pages/Alerts";
import { AuditPage, SettingsPage, UsersPage } from "./pages/Admin";
import { CentralPage } from "./pages/Central";
import { PackagesPage } from "./pages/Packages";
import { HygienePage } from "./pages/Hygiene";
import { LoggingPage } from "./pages/Logging";
import { NetworkPage } from "./pages/Network";
import { VerificationPage } from "./pages/Verification";
import { ProvisioningPage } from "./pages/Provisioning";

type RouteName =
  | "dashboard"
  | "nodes"
  | "node"
  | "central"
  | "packages"
  | "hygiene"
  | "logging"
  | "network"
  | "verification"
  | "provisioning"
  | "backups"
  | "alerts"
  | "channels"
  | "audit"
  | "users"
  | "settings";

interface Route {
  name: RouteName;
  nodeId?: number;
}

const NAV: { key: RouteName; icon: string; label: string; adminOnly?: boolean }[] = [
  { key: "dashboard", icon: "◉", label: "dashboard" },
  { key: "nodes", icon: "▤", label: "nodes" },
  { key: "central", icon: "❖", label: "central" },
  { key: "packages", icon: "▣", label: "packages" },
  { key: "hygiene", icon: "✓", label: "hygiene" },
  { key: "verification", icon: "✔", label: "verification" },
  { key: "provisioning", icon: "✦", label: "provisioning", adminOnly: true },
  { key: "logging", icon: "⇢", label: "logging" },
  { key: "network", icon: "⇄", label: "networkPage" },
  { key: "backups", icon: "⛁", label: "backups" },
  { key: "alerts", icon: "⚑", label: "alerts" },
  { key: "channels", icon: "✉", label: "channels", adminOnly: true },
  { key: "audit", icon: "☰", label: "audit", adminOnly: true },
  { key: "users", icon: "☺", label: "users", adminOnly: true },
  { key: "settings", icon: "⚙", label: "settings" },
];

export default function App() {
  const { lang, setLang, t } = useI18n();
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(true);
  const [route, setRoute] = useState<Route>({ name: "dashboard" });

  useEffect(() => {
    const onLogout = () => setUser(null);
    window.addEventListener("pfleet-logout", onLogout);
    return () => window.removeEventListener("pfleet-logout", onLogout);
  }, []);

  useEffect(() => {
    let cancelled = false;
    if (!getToken()) {
      setChecking(false);
      return;
    }
    Api.me()
      .then((me) => {
        if (!cancelled) setUser(me);
      })
      .catch(() => {
        if (!cancelled) setUser(null);
      })
      .finally(() => {
        if (!cancelled) setChecking(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (checking) return <div className="empty">…</div>;
  if (!user) {
    return (
      <LoginPage
        onLogin={(nextUser) => {
          setUser(nextUser);
          setRoute({ name: "dashboard" });
        }}
      />
    );
  }

  const isAdmin = user.role === "admin";
  function navigate(name: string, nodeId?: number) {
    setRoute({ name: name as RouteName, nodeId });
  }
  const navItems = NAV.filter((item) => !item.adminOnly || isAdmin);

  let content = null;
  if (route.name === "node" && route.nodeId !== undefined) {
    content = (
      <NodeDetailPage
        key={route.nodeId}
        nodeId={route.nodeId}
        role={user.role}
        onBack={() => setRoute({ name: "nodes" })}
      />
    );
  } else {
    switch (route.name) {
      case "dashboard":
        content = <DashboardPage navigate={navigate} />;
        break;
      case "nodes":
        content = <NodesPage role={user.role} navigate={navigate} />;
        break;
      case "central":
        content = <CentralPage role={user.role} />;
        break;
      case "packages":
        content = <PackagesPage role={user.role} />;
        break;
      case "hygiene":
        content = <HygienePage />;
        break;
      case "logging":
        content = <LoggingPage role={user.role} />;
        break;
      case "network":
        content = <NetworkPage />;
        break;
      case "verification":
        content = <VerificationPage role={user.role} />;
        break;
      case "provisioning":
        content = <ProvisioningPage role={user.role} />;
        break;
      case "backups":
        content = <BackupsPage role={user.role} />;
        break;
      case "alerts":
        content = <AlertsPage role={user.role} />;
        break;
      case "channels":
        content = <ChannelsPage />;
        break;
      case "audit":
        content = <AuditPage />;
        break;
      case "users":
        content = <UsersPage currentUser={user} />;
        break;
      case "settings":
        content = <SettingsPage />;
        break;
      default:
        content = null;
    }
  }

  const currentNav = NAV.find((item) => item.key === route.name);

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo">Pf</div>
          <div>
            <div className="brand-name">Pfleet</div>
            <div className="brand-sub">pfSense fleet manager</div>
          </div>
        </div>
        {navItems.map((item) => (
          <button
            key={item.key}
            className={`nav-item${route.name === item.key ? " active" : ""}`}
            onClick={() => setRoute({ name: item.key })}
          >
            <span className="nav-icon">{item.icon}</span>
            <span className="nav-label">{t(item.label)}</span>
          </button>
        ))}
        <div className="sidebar-footer">
          <div className="user-chip">
            <div className="avatar">{user.username.slice(0, 2).toUpperCase()}</div>
            <div className="user-meta">
              <div>{user.username}</div>
              <div className="small muted">{t(`role_${user.role}`)}</div>
            </div>
          </div>
          <button
            className="btn btn-sm"
            onClick={() => {
              setToken(null);
              setUser(null);
            }}
          >
            {t("logout")}
          </button>
        </div>
      </aside>
      <main className="main">
        <div className="topbar">
          <div>
            <div className="page-title">
              {route.name === "node" ? t("node") : t(currentNav?.label || "dashboard")}
            </div>
          </div>
          <div className="topbar-actions">
            <div className="lang-switch">
              <button className={lang === "ru" ? "active" : ""} onClick={() => setLang("ru")}>
                RU
              </button>
              <button className={lang === "en" ? "active" : ""} onClick={() => setLang("en")}>
                EN
              </button>
            </div>
          </div>
        </div>
        {content}
      </main>
    </div>
  );
}
