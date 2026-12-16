import { Api } from "../api";
import { useI18n } from "../i18n";
import type { DashboardSummary, NodeSummary } from "../types";
import { Banner, Progress, StatusPill, fmtBytes, fmtDate, fmtNum, useAsync } from "../ui";

export function DashboardPage({ navigate }: { navigate: (route: string, nodeId?: number) => void }) {
  const { t, lang } = useI18n();
  const { data, loading, error } = useAsync<DashboardSummary>(() => Api.dashboard(), []);

  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error) return <Banner kind="error">{`${t("loadingError")}: ${error}`}</Banner>;
  if (!data) return null;
  const c = data.counts;
  const cards: { value: number | string; label: string; cls: string }[] = [
    { value: c.nodes_total, label: t("nodesTotal"), cls: "" },
    { value: c.nodes_online, label: t("nodesOnline"), cls: "green" },
    { value: c.nodes_offline, label: t("nodesOffline"), cls: "red" },
    { value: c.active_alerts, label: t("activeAlerts"), cls: "amber" },
    { value: c.critical_alerts, label: t("criticalAlerts"), cls: "red" },
    { value: c.package_updates, label: t("packageUpdates"), cls: "blue" },
    { value: c.backups_total, label: t("backupsTotal"), cls: "" },
    { value: c.backups_last_24h, label: t("backups24h"), cls: "" },
  ];
  return (
    <div>
      <div className="grid-stats">
        {cards.map((card) => (
          <div key={card.label} className={`stat ${card.cls}`}>
            <div className="stat-value">{card.value}</div>
            <div className="stat-label">{card.label}</div>
          </div>
        ))}
      </div>
      <div className="card">
        <div className="card-title">
          <span>{t("nodes")}</span>
          <button className="btn btn-sm" onClick={() => navigate("nodes")}>
            {t("open")}
          </button>
        </div>
        <NodeTable nodes={data.nodes} navigate={navigate} />
      </div>
      <div className="grid-2" style={{ marginTop: 14 }}>
        <div className="card">
          <div className="card-title">
            <span>{t("activeAlerts")}</span>
            <button className="btn btn-sm" onClick={() => navigate("alerts")}>
              {t("open")}
            </button>
          </div>
          {data.active_alerts.length === 0 ? (
            <div className="empty">{t("noActiveAlerts")}</div>
          ) : (
            data.active_alerts.map((a) => (
              <div className="alert-row" key={a.id}>
                <span
                  className={`badge ${
                    a.severity === "critical"
                      ? "badge-red"
                      : a.severity === "warning"
                      ? "badge-amber"
                      : "badge-blue"
                  }`}
                >
                  {t(a.severity)}
                </span>
                <div style={{ minWidth: 0 }}>
                  <div className="alert-title">{a.title}</div>
                  <div className="alert-msg">
                    {a.node_name} · {fmtDate(a.created_at, lang)}
                  </div>
                  <div className="alert-msg">{a.message}</div>
                </div>
              </div>
            ))
          )}
        </div>
        <div className="card">
          <div className="card-title">
            <span>{t("recentBackups")}</span>
            <button className="btn btn-sm" onClick={() => navigate("backups")}>
              {t("open")}
            </button>
          </div>
          {data.recent_backups.length === 0 ? (
            <div className="empty">{t("noData")}</div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>{t("node")}</th>
                  <th>{t("date")}</th>
                  <th>{t("version")}</th>
                  <th>{t("size")}</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_backups.map((b) => (
                  <tr key={b.id}>
                    <td>{b.node_name}</td>
                    <td>{fmtDate(b.created_at, lang)}</td>
                    <td>{b.version || "—"}</td>
                    <td>{fmtBytes(b.size_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

export function NodeTable({
  nodes,
  navigate,
}: {
  nodes: NodeSummary[];
  navigate: (route: string, nodeId?: number) => void;
}) {
  const { t, lang } = useI18n();
  if (!nodes.length) return <div className="empty">{t("noRows")}</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("node")}</th>
            <th>{t("status")}</th>
            <th>{t("version")}</th>
            <th>{t("cpu")}</th>
            <th>{t("memory")}</th>
            <th>{t("uptime")}</th>
            <th>{t("activeAlerts")}</th>
            <th>{t("lastSeen")}</th>
          </tr>
        </thead>
        <tbody>
          {nodes.map((n) => (
            <tr key={n.id}>
              <td>
                <span className="clickable" onClick={() => navigate("node", n.id)}>
                  {n.name}
                </span>
                {n.description && <div className="small muted">{n.description}</div>}
                {n.tags.length > 0 && (
                  <div style={{ display: "flex", gap: 4, marginTop: 3, flexWrap: "wrap" }}>
                    {n.tags.map((tag) => (
                      <span key={tag} className="badge badge-purple">
                        {tag}
                      </span>
                    ))}
                  </div>
                )}
              </td>
              <td>
                <StatusPill status={n.status} />
              </td>
              <td className="mono">{n.pfsense_version || "—"}</td>
              <td>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <Progress value={n.cpu_usage} />
                  <span className="small mono">{fmtNum(n.cpu_usage, 0)}%</span>
                </div>
              </td>
              <td>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <Progress value={n.mem_usage} />
                  <span className="small mono">{fmtNum(n.mem_usage, 0)}%</span>
                </div>
              </td>
              <td className="small">{n.uptime || "—"}</td>
              <td>
                {n.active_alerts > 0 ? (
                  <span className="badge badge-amber">{n.active_alerts}</span>
                ) : (
                  <span className="muted">0</span>
                )}
                {n.package_updates > 0 && (
                  <div className="small muted">{t("updates")}: {n.package_updates}</div>
                )}
              </td>
              <td className="small muted">{n.last_seen ? fmtDate(n.last_seen, lang) : t("never")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
