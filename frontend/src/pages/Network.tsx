import { useState } from "react";
import { Api } from "../api";
import { useI18n } from "../i18n";
import type { NetworkIssue, RouteInventory, VlanInventory } from "../types";
import { Banner, useAsync } from "../ui";

function StatusBadge({ status }: { status: string }) {
  const { t } = useI18n();
  const cls =
    status === "ok" || status === "in_sync"
      ? "badge-green"
      : status === "warning" || status === "drifted"
      ? "badge-amber"
      : status === "critical"
      ? "badge-red"
      : "badge-blue";
  const label = status === "ok" ? t("ok") : t(status);
  return <span className={`badge ${cls}`}>{label}</span>;
}

function IssuesTable({ issues }: { issues: NetworkIssue[] }) {
  const { t } = useI18n();
  if (!issues.length) return <div className="empty">{t("noIssues")}</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("severity")}</th>
            <th>{t("node")}</th>
            <th>{t("object")}</th>
            <th>{t("finding")}</th>
          </tr>
        </thead>
        <tbody>
          {issues.map((issue, idx) => (
            <tr key={`${issue.code}-${idx}`}>
              <td>
                <span
                  className={`badge ${
                    issue.severity === "critical"
                      ? "badge-red"
                      : issue.severity === "warning"
                      ? "badge-amber"
                      : "badge-blue"
                  }`}
                >
                  {t(issue.severity)}
                </span>
              </td>
              <td>{issue.node_name || "—"}</td>
              <td className="mono small">{issue.tag ?? issue.network ?? "—"}</td>
              <td>
                <div className="small">{issue.message}</div>
                <div className="small muted mono">{issue.code}</div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function VlansTab() {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync<VlanInventory>(
    () => Api.networkVlans(),
    []
  );
  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error) return <Banner kind="error">{error}</Banner>;
  if (!data) return null;
  const nodeNames = data.nodes.map((n) => n.node_name);
  return (
    <div>
      <div className="toolbar">
        <div className="small muted">{t("networkReadOnlyHint")}</div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("networkIssues")}</div>
        <IssuesTable issues={data.issues || []} />
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("vlanDrift")}</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("vlanId")}</th>
                <th>{t("expectedDescr")}</th>
                {nodeNames.map((name) => (
                  <th key={name}>{name}</th>
                ))}
                <th>{t("status")}</th>
              </tr>
            </thead>
            <tbody>
              {(data.tags || []).map((tag) => (
                <tr key={tag.tag}>
                  <td className="mono">{tag.tag}</td>
                  <td>{tag.expected_descr || "—"}</td>
                  {tag.nodes.map((node) => (
                    <td key={node.node_id} className="small">
                      {node.present ? (
                        <span className={node.mismatch ? "badge badge-amber" : ""}>
                          {node.descr || "—"} <span className="muted mono">({node.if})</span>
                        </span>
                      ) : (
                        <span className="muted">{t("missing")}</span>
                      )}
                    </td>
                  ))}
                  <td>
                    <StatusBadge status={tag.status} />
                  </td>
                </tr>
              ))}
              {(data.tags || []).length === 0 && (
                <tr>
                  <td colSpan={3 + nodeNames.length}>
                    <div className="empty">{t("noRows")}</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      {data.nodes.map((node) => (
        <div className="card" key={node.node_id} style={{ marginBottom: 14 }}>
          <div className="card-title">
            <span>{node.node_name}</span>
            {!node.ok && <span className="badge badge-red">{t("error")}</span>}
          </div>
          {node.error && <Banner kind="error">{node.error}</Banner>}
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("parentInterface")}</th>
                  <th>{t("vlanId")}</th>
                  <th>{t("vlanInterface")}</th>
                  <th>PCP</th>
                  <th>{t("description")}</th>
                </tr>
              </thead>
              <tbody>
                {(node.vlans || []).map((vlan, idx) => (
                  <tr key={`${vlan.if}-${vlan.tag}-${idx}`}>
                    <td className="mono">{vlan.if}</td>
                    <td className="mono">{vlan.tag}</td>
                    <td className="mono">{vlan.vlanif}</td>
                    <td className="mono small">{vlan.pcp ?? 0}</td>
                    <td>{vlan.descr || "—"}</td>
                  </tr>
                ))}
                {(node.vlans || []).length === 0 && (
                  <tr>
                    <td colSpan={5}><div className="empty">{t("noData")}</div></td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ))}
    </div>
  );
}

function RoutesTab() {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync<RouteInventory>(
    () => Api.networkRoutes(),
    []
  );
  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error) return <Banner kind="error">{error}</Banner>;
  if (!data) return null;
  const nodeNames = data.nodes.map((n) => n.node_name);
  return (
    <div>
      <div className="toolbar">
        <div className="small muted">{t("networkReadOnlyHint")}</div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("networkIssues")}</div>
        <IssuesTable issues={data.issues || []} />
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("routeDrift")}</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("routeNetwork")}</th>
                <th>{t("expectedGateway")}</th>
                {nodeNames.map((name) => (
                  <th key={name}>{name}</th>
                ))}
                <th>{t("status")}</th>
              </tr>
            </thead>
            <tbody>
              {(data.networks || []).map((net) => (
                <tr key={net.network}>
                  <td className="mono">{net.network}</td>
                  <td className="mono">{net.expected_gateway || "—"}</td>
                  {net.nodes.map((node) => (
                    <td key={node.node_id} className="small">
                      {node.present ? (
                        <span className={node.mismatch ? "badge badge-amber" : ""}>
                          {node.gateway || "—"}
                          {node.disabled && <span className="badge badge-gray" style={{ marginLeft: 4 }}>off</span>}
                        </span>
                      ) : (
                        <span className="muted">{t("missing")}</span>
                      )}
                    </td>
                  ))}
                  <td><StatusBadge status={net.status} /></td>
                </tr>
              ))}
              {(data.networks || []).length === 0 && (
                <tr>
                  <td colSpan={3 + nodeNames.length}>
                    <div className="empty">{t("noRows")}</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      {data.nodes.map((node) => (
        <div className="card" key={node.node_id} style={{ marginBottom: 14 }}>
          <div className="card-title">
            <span>{node.node_name}</span>
            {!node.ok && <span className="badge badge-red">{t("error")}</span>}
          </div>
          {node.error && <Banner kind="error">{node.error}</Banner>}
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("routeNetwork")}</th>
                  <th>{t("gateway")}</th>
                  <th>{t("description")}</th>
                  <th>{t("status")}</th>
                </tr>
              </thead>
              <tbody>
                {(node.routes || []).map((route, idx) => (
                  <tr key={`${route.network}-${idx}`}>
                    <td className="mono">{route.network}</td>
                    <td className="mono">{route.gateway}</td>
                    <td>{route.descr || "—"}</td>
                    <td>
                      {route.disabled ? (
                        <span className="badge badge-gray">{t("disabled")}</span>
                      ) : (
                        <span className="badge badge-green">active</span>
                      )}
                    </td>
                  </tr>
                ))}
                {(node.routes || []).length === 0 && (
                  <tr>
                    <td colSpan={4}><div className="empty">{t("noData")}</div></td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      ))}
    </div>
  );
}

export function NetworkPage() {
  const { t } = useI18n();
  const [tab, setTab] = useState<"vlans" | "routes">("vlans");
  return (
    <div>
      <div className="tabs">
        <button
          className={`tab${tab === "vlans" ? " active" : ""}`}
          onClick={() => setTab("vlans")}
        >
          {t("vlans")}
        </button>
        <button
          className={`tab${tab === "routes" ? " active" : ""}`}
          onClick={() => setTab("routes")}
        >
          {t("routes")}
        </button>
      </div>
      {tab === "vlans" ? <VlansTab /> : <RoutesTab />}
    </div>
  );
}
