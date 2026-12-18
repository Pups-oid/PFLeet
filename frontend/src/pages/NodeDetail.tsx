import { useState } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { MetricSample, NodeDetail, PackageInfo, Role, VpnData } from "../types";
import {
  Banner,
  Progress,
  Sparkline,
  StatusPill,
  fmtBytes,
  fmtDate,
  fmtNum,
  useAsync,
  useConfirm,
} from "../ui";
import { NodeFormModal } from "./Nodes";
import { FirewallPanel, TabButtons } from "./Firewall";
import { BackupsPanel } from "./Backups";
import { NodeHygieneTab } from "./Hygiene";

type TabKey = "overview" | "interfaces" | "firewall" | "vpn" | "backups" | "updates" | "hygiene";

export function NodeDetailPage({
  nodeId,
  role,
  onBack,
}: {
  nodeId: number;
  role: Role;
  onBack: () => void;
}) {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync(() => Api.node(nodeId), [nodeId]);
  const [tab, setTab] = useState<TabKey>("overview");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const canWrite = role === "admin" || role === "operator";

  async function quickAction(fn: () => Promise<any>, successText: string) {
    setBusy(true);
    setMessage(null);
    try {
      await fn();
      setMessage({ kind: "success", text: successText });
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error && !data) return <Banner kind="error">{error}</Banner>;
  if (!data) return null;

  return (
    <div>
      <div className="topbar">
        <div>
          <button className="btn btn-sm btn-ghost" onClick={onBack}>
            ← {t("nodes")}
          </button>
          <h1 className="page-title" style={{ marginTop: 4 }}>
            {data.name}{" "}
            <span style={{ verticalAlign: "middle", marginLeft: 8 }}>
              <StatusPill status={data.status} />
            </span>
          </h1>
          <div className="page-sub">
            {data.base_url}
            {data.location ? ` · ${data.location}` : ""}
            {data.description ? ` · ${data.description}` : ""}
          </div>
        </div>
        <div className="topbar-actions">
          {canWrite && (
            <>
              <button
                className="btn"
                disabled={busy}
                onClick={() => quickAction(() => Api.pollNode(nodeId), t("saved"))}
              >
                {t("pollNow")}
              </button>
              <button className="btn" disabled={busy} onClick={() => setEditing(true)}>
                {t("edit")}
              </button>
            </>
          )}
        </div>
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {data.last_error && (
        <Banner kind="error">
          {t("lastError")}: {data.last_error}
        </Banner>
      )}
      <TabButtons
        tabs={[
          { key: "overview", label: t("overview") },
          { key: "interfaces", label: t("interfaces") },
          { key: "firewall", label: t("firewall") },
          { key: "vpn", label: t("vpn") },
          { key: "backups", label: t("backups") },
          { key: "updates", label: t("updates") },
          { key: "hygiene", label: t("hygiene") },
        ]}
        active={tab}
        onChange={setTab}
      />
      {tab === "overview" && <OverviewTab node={data} />}
      {tab === "interfaces" && <InterfacesTab node={data} />}
      {tab === "firewall" && <FirewallPanel nodeId={nodeId} role={role} />}
      {tab === "vpn" && <VpnTab nodeId={nodeId} initial={data.vpn || {}} />}
      {tab === "backups" && <BackupsPanel nodeId={nodeId} canWrite={canWrite} />}
      {tab === "updates" && <UpdatesTab nodeId={nodeId} role={role} />}
      {tab === "hygiene" && <NodeHygieneTab nodeId={nodeId} />}
      {editing && (
        <NodeFormModal
          node={data}
          onClose={() => setEditing(false)}
          onSaved={reload}
        />
      )}
      <div className="small muted" style={{ marginTop: 14 }}>
        {data.platform || ""} {data.pfsense_version || ""} · {t("serial")}: {data.serial || "—"} ·{" "}
        {t("lastSeen")}: {data.last_seen ? fmtDate(data.last_seen, lang) : t("never")}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ overview */

function OverviewTab({ node }: { node: NodeDetail }) {
  const { t, lang } = useI18n();
  const [hours, setHours] = useState(24);
  const { data: metrics } = useAsync<MetricSample[]>(
    () => Api.metrics(node.id, hours),
    [node.id, hours]
  );
  const samples: MetricSample[] = metrics || [];
  const cpu = samples.map((m) => m.cpu_usage ?? 0);
  const mem = samples.map((m) => m.mem_usage ?? 0);

  return (
    <div>
      <div className="grid-3" style={{ marginBottom: 14 }}>
        <div className="card">
          <div className="card-title">{t("cpu")}</div>
          <MetricRow label={t("cpu")} value={node.cpu_usage} />
          <MetricRow label={t("memory")} value={node.mem_usage} />
          <MetricRow label={t("disk")} value={node.disk_usage} />
          <MetricRow label={t("mbuf")} value={node.mbuf_usage} />
          <MetricRow label={t("swap")} value={node.swap_usage} />
          <div className="metric-row">
            <span className="muted">{t("cores")}</span>
            <span>{node.cpu_count ?? "—"}</span>
            <span />
          </div>
          <div className="metric-row">
            <span className="muted">{t("loadAvg")}</span>
            <span className="mono small">{(node.cpu_load_avg || []).join(" / ") || "—"}</span>
            <span />
          </div>
        </div>
        <div className="card">
          <div className="card-title">{t("temperature")}</div>
          <div className="stat-value">{fmtNum(node.temp_c, 1)}°C</div>
          <div className="stat-label">{t("uptime")}: {node.uptime || "—"}</div>
          <div style={{ marginTop: 12 }}>
            <div className="kv">
              <div className="k">{t("platform")}</div>
              <div>{node.platform || "—"}</div>
              <div className="k">{t("version")}</div>
              <div className="mono">{node.pfsense_version || "—"}</div>
              <div className="k">{t("serial")}</div>
              <div className="mono">{node.serial || "—"}</div>
              <div className="k">{t("lastSeen")}</div>
              <div>{node.last_seen ? fmtDate(node.last_seen, lang) : t("never")}</div>
            </div>
          </div>
        </div>
        <div className="card">
          <div className="card-title">
            <span>{t("metrics")}</span>
            <div className="lang-switch">
              <button className={hours === 24 ? "active" : ""} onClick={() => setHours(24)}>
                24h
              </button>
              <button className={hours === 168 ? "active" : ""} onClick={() => setHours(168)}>
                7d
              </button>
            </div>
          </div>
          <div className="small muted">{t("cpu")}</div>
          <Sparkline values={cpu} color="#38bdf8" />
          <div className="small muted">{t("memory")}</div>
          <Sparkline values={mem} color="#a78bfa" />
        </div>
      </div>
      <div className="grid-2">
        <div className="card">
          <div className="card-title">{t("gateways")}</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("gateway")}</th>
                  <th>{t("status")}</th>
                  <th>{t("delay")}</th>
                  <th>{t("loss")}</th>
                </tr>
              </thead>
              <tbody>
                {(node.gateways || []).map((gw) => (
                  <tr key={gw.name}>
                    <td className="mono">{gw.name}</td>
                    <td>
                      <span
                        className={`badge ${
                          gw.status === "online" ? "badge-green" : "badge-red"
                        }`}
                      >
                        {gw.status || "—"}
                      </span>
                    </td>
                    <td className="mono small">{fmtNum(gw.delay, 1)} ms</td>
                    <td className="mono small">{fmtNum(gw.loss, 1)}%</td>
                  </tr>
                ))}
                {(node.gateways || []).length === 0 && (
                  <tr>
                    <td colSpan={4}>
                      <div className="empty">{t("noData")}</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
        <div className="card">
          <div className="card-title">{t("services")}</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("service")}</th>
                  <th>{t("status")}</th>
                </tr>
              </thead>
              <tbody>
                {(node.services || []).map((svc) => (
                  <tr key={svc.name}>
                    <td>
                      {svc.description || svc.name}
                      <div className="small muted mono">{svc.name}</div>
                    </td>
                    <td>
                      {svc.status ? (
                        <span className="badge badge-green">{t("running")}</span>
                      ) : (
                        <span className="badge badge-gray">{t("stopped")}</span>
                      )}
                    </td>
                  </tr>
                ))}
                {(node.services || []).length === 0 && (
                  <tr>
                    <td colSpan={2}>
                      <div className="empty">{t("noData")}</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

function MetricRow({ label, value }: { label: string; value: number | null | undefined }) {
  return (
    <div className="metric-row">
      <span className="muted">{label}</span>
      <Progress value={value} />
      <span className="mono small">{fmtNum(value, 1)}%</span>
    </div>
  );
}

/* ------------------------------------------------------------------ interfaces */

function InterfacesTab({ node }: { node: NodeDetail }) {
  const { t } = useI18n();
  const interfaces = node.interfaces || [];
  if (!interfaces.length) return <div className="empty">{t("noData")}</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("interface")}</th>
            <th>{t("status")}</th>
            <th>{t("address")}</th>
            <th>{t("mac")}</th>
            <th>{t("gateway")}</th>
            <th>{t("inBytes")}</th>
            <th>{t("outBytes")}</th>
          </tr>
        </thead>
        <tbody>
          {interfaces.map((iface) => (
            <tr key={iface.name}>
              <td>
                <span className="mono">{iface.name}</span>
                <div className="small muted">{iface.descr}</div>
              </td>
              <td>
                <span className={`badge ${iface.status === "up" ? "badge-green" : "badge-red"}`}>
                  {iface.status}
                </span>
              </td>
              <td className="mono small">
                {iface.ipaddr ? `${iface.ipaddr}/${iface.subnet}` : "—"}
              </td>
              <td className="mono small">{iface.macaddr}</td>
              <td className="mono small">{iface.gateway || "—"}</td>
              <td className="small">{fmtBytes(iface.inbytes)}</td>
              <td className="small">{fmtBytes(iface.outbytes)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ------------------------------------------------------------------ VPN */

function VpnTab({ nodeId, initial }: { nodeId: number; initial: VpnData }) {
  const { t } = useI18n();
  const [vpn, setVpn] = useState<VpnData>(initial);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      const data = await Api.vpn(nodeId);
      setVpn(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  const ipsec = vpn.ipsec_sas || [];
  const ovpnServers = vpn.openvpn_servers || [];
  const ovpnClients = vpn.openvpn_clients || [];
  const wgTunnels = vpn.wireguard_tunnels || [];
  const wgPeers = vpn.wireguard_peers || [];

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{t("vpn")}</div>
        <button className="btn btn-sm" onClick={refresh} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      {error && <Banner kind="error">{error}</Banner>}
      {vpn.errors && vpn.errors.length > 0 && (
        <Banner kind="info">{vpn.errors.join("; ")}</Banner>
      )}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("ipsec")}</div>
        {ipsec.length === 0 ? (
          <div className="empty">{t("noData")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("state")}</th>
                  <th>{t("localHost")}</th>
                  <th>{t("remoteHost")}</th>
                  <th>IKE</th>
                  <th>Child SAs</th>
                </tr>
              </thead>
              <tbody>
                {ipsec.map((sa, i) => (
                  <tr key={sa.uniqueid ?? i}>
                    <td>
                      <span
                        className={`badge ${
                          String(sa.state).toUpperCase() === "ESTABLISHED"
                            ? "badge-green"
                            : "badge-amber"
                        }`}
                      >
                        {sa.state}
                      </span>
                    </td>
                    <td className="mono small">
                      {sa.local_host} / {sa.local_id}
                    </td>
                    <td className="mono small">
                      {sa.remote_host} / {sa.remote_id}
                    </td>
                    <td className="mono small">v{sa.version}</td>
                    <td className="small">
                      {(sa.child_sas || []).map((child: any, idx: number) => (
                        <div key={idx} className="small">
                          {child.state}: {child.bytes_in} / {child.bytes_out} B
                        </div>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("openvpnServers")}</div>
        {ovpnServers.length === 0 ? (
          <div className="empty">{t("noData")}</div>
        ) : (
          ovpnServers.map((srv, i) => (
            <div key={srv.vpnid ?? i} style={{ marginBottom: 12 }}>
              <div className="small">
                <b>{srv.name}</b> · {srv.mode} · {t("port")} {srv.port} ·{" "}
                {t("connections")}: {(srv.conns || []).length}
              </div>
              {(srv.conns || []).length > 0 && (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>{t("user")}</th>
                        <th>{t("remoteHost")}</th>
                        <th>{t("address")}</th>
                        <th>RX/TX</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(srv.conns || []).map((c: any, idx: number) => (
                        <tr key={idx}>
                          <td className="mono">{c.common_name}</td>
                          <td className="mono small">{c.remote_host}</td>
                          <td className="mono small">{c.virtual_addr}</td>
                          <td className="small">
                            {fmtBytes(c.bytes_recv ?? c.bytes_received)} / {fmtBytes(c.bytes_sent)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ))
        )}
      </div>

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("openvpnClients")}</div>
        {ovpnClients.length === 0 ? (
          <div className="empty">{t("noData")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("name")}</th>
                  <th>{t("state")}</th>
                  <th>{t("remoteHost")}</th>
                  <th>{t("address")}</th>
                </tr>
              </thead>
              <tbody>
                {ovpnClients.map((c, i) => (
                  <tr key={c.vpnid ?? i}>
                    <td>{c.name}</td>
                    <td>
                      <span className={`badge ${c.status === "connected" ? "badge-green" : "badge-amber"}`}>
                        {c.state || c.status}
                      </span>
                    </td>
                    <td className="mono small">
                      {c.remote_host}:{c.remote_port}
                    </td>
                    <td className="mono small">{c.virtual_addr}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("wireguardTunnels")}</div>
        {wgTunnels.length === 0 ? (
          <div className="empty">{t("noData")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("name")}</th>
                  <th>{t("status")}</th>
                  <th>{t("port")}</th>
                  <th>{t("rx")} / {t("tx")}</th>
                  <th>{t("description")}</th>
                </tr>
              </thead>
              <tbody>
                {wgTunnels.map((w, i) => (
                  <tr key={w.name ?? i}>
                    <td className="mono">{w.name}</td>
                    <td>
                      <span className={`badge ${w.status === "up" ? "badge-green" : "badge-gray"}`}>
                        {w.status}
                      </span>
                    </td>
                    <td className="mono">{w.listen_port}</td>
                    <td className="small">
                      {fmtBytes(w.transfer_rx)} / {fmtBytes(w.transfer_tx)}
                    </td>
                    <td>{w.descr}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-title">{t("wireguardPeers")}</div>
        {wgPeers.length === 0 ? (
          <div className="empty">{t("noData")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("interface")}</th>
                  <th>{t("endpoint")}</th>
                  <th>{t("allowedIps")}</th>
                  <th>{t("handshake")}</th>
                  <th>{t("rx")} / {t("tx")}</th>
                  <th>{t("description")}</th>
                </tr>
              </thead>
              <tbody>
                {wgPeers.map((p, i) => (
                  <tr key={i}>
                    <td className="mono">{p.tunnel_device}</td>
                    <td className="mono small">{p.endpoint || "—"}</td>
                    <td className="mono small">{(p.allowed_ips || []).join(", ")}</td>
                    <td className="small">
                      {p.latest_handshake
                        ? new Date(p.latest_handshake * 1000).toLocaleString()
                        : "—"}
                    </td>
                    <td className="small">
                      {fmtBytes(p.transfer_rx)} / {fmtBytes(p.transfer_tx)}
                    </td>
                    <td>{p.descr}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ updates */

function UpdatesTab({ nodeId, role }: { nodeId: number; role: Role }) {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync(() => Api.nodeUpdates(nodeId), [nodeId]);
  const [packageName, setPackageName] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const isAdmin = role === "admin";
  const canRefresh = isAdmin || role === "operator";

  async function run(action: () => Promise<any>, okText: string) {
    setBusy(true);
    setMessage(null);
    try {
      await action();
      setMessage({ kind: "success", text: okText });
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  const packages: PackageInfo[] = data?.packages || [];
  const versionStr = data?.version_str || data?.version?.version || "—";

  return (
    <div>
      <div className="toolbar">
        <div className="small">
          pfSense: <b className="mono">{versionStr}</b>
          {data?.last_updated && (
            <span className="muted"> · {fmtDate(data.last_updated, lang)}</span>
          )}
        </div>
        <div className="row-actions">
          {canRefresh && (
            <button
              className="btn btn-sm"
              disabled={busy}
              onClick={() => run(() => Api.refreshUpdates(nodeId), t("saved"))}
            >
              {t("refresh")}
            </button>
          )}
          {isAdmin && (
            <button
              className="btn btn-sm btn-danger"
              disabled={busy}
              onClick={() =>
                confirm(t("systemUpdateConfirm"), () =>
                  run(() => Api.systemUpdate(nodeId), t("saved")), {
                  title: t("runSystemUpdate"),
                  confirmLabel: t("confirm"),
                  danger: true,
                })
              }
            >
              {t("runSystemUpdate")}
            </button>
          )}
        </div>
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {error && <Banner kind="error">{error}</Banner>}
      {isAdmin && (
        <div className="toolbar">
          <div className="field" style={{ flex: 1, minWidth: 200 }}>
            <input
              value={packageName}
              onChange={(e) => setPackageName(e.target.value)}
              placeholder={t("packageName")}
            />
          </div>
          <button
            className="btn btn-primary"
            disabled={busy || !packageName.trim()}
            onClick={() =>
              run(async () => {
                await Api.installPackage(nodeId, packageName.trim());
                setPackageName("");
              }, t("saved"))
            }
          >
            {t("installPackage")}
          </button>
        </div>
      )}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="card">
          <div className="card-title">{t("installedPackages")}</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("name")}</th>
                  <th>{t("description")}</th>
                  <th>{t("installed")}</th>
                  <th>{t("version")}</th>
                  <th>{t("status")}</th>
                  {isAdmin && <th />}
                </tr>
              </thead>
              <tbody>
                {packages.map((pkg) => (
                  <tr key={pkg.name}>
                    <td className="mono">{pkg.name}</td>
                    <td className="small">{pkg.descr}</td>
                    <td className="mono">{pkg.installed_version}</td>
                    <td className="mono">{pkg.latest_version}</td>
                    <td>
                      {pkg.update_available ? (
                        <span className="badge badge-amber">{t("updateAvailable")}</span>
                      ) : (
                        <span className="badge badge-green">ok</span>
                      )}
                    </td>
                    {isAdmin && (
                      <td>
                        <div className="row-actions">
                          {pkg.update_available && (
                            <button
                              className="btn btn-sm"
                              disabled={busy}
                              onClick={() =>
                                run(() => Api.installPackage(nodeId, pkg.name), t("saved"))
                              }
                            >
                              {t("updateAvailable")}
                            </button>
                          )}
                          <button
                            className="btn btn-sm btn-danger"
                            disabled={busy}
                            onClick={() =>
                              confirm(
                                `${t("remove")} ${pkg.name}?`,
                                () => run(() => Api.removePackage(nodeId, pkg.name), t("saved"))
                              )
                            }
                          >
                            {t("remove")}
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
                {packages.length === 0 && (
                  <tr>
                    <td colSpan={isAdmin ? 6 : 5}>
                      <div className="empty">{t("noData")}</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {confirmElement}
    </div>
  );
}
