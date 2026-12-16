import { useEffect, useState } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { NodeSummary, RemoteLoggingConfig, RemoteLoggingNode, Role } from "../types";
import { Banner, useAsync } from "../ui";
import { NodeSelector } from "./NodeSelector";

const DEFAULT_CONFIG: RemoteLoggingConfig = {
  enabled: true,
  remoteserver: "",
  remoteserver2: "",
  remoteserver3: "",
  ipprotocol: "ipv4",
  sourceip: "",
  logconfigchanges: true,
  logall: false,
  filter: true,
  dhcp: true,
  auth: true,
  portalauth: false,
  vpn: true,
  dpinger: true,
  hostapd: false,
  system: true,
  resolver: true,
  ppp: false,
  routing: false,
  ntpd: true,
};

const CATEGORY_KEYS: { key: keyof RemoteLoggingConfig; label: string }[] = [
  { key: "filter", label: "filterEvents" },
  { key: "auth", label: "authEvents" },
  { key: "vpn", label: "vpnEvents" },
  { key: "system", label: "systemEvents" },
  { key: "dhcp", label: "dhcpEvents" },
  { key: "resolver", label: "resolverEvents" },
  { key: "dpinger", label: "dpingerEvents" },
  { key: "ntpd", label: "ntpdEvents" },
  { key: "routing", label: "routingEvents" },
  { key: "ppp", label: "pppEvents" },
];

export function LoggingPage({ role }: { role: Role }) {
  const { t } = useI18n();
  const isAdmin = role === "admin";
  const nodesQ = useAsync<NodeSummary[]>(() => Api.nodes(), []);
  const currentQ = useAsync<{ nodes: RemoteLoggingNode[] }>(
    () => Api.remoteLogging(),
    []
  );
  const [selected, setSelected] = useState<number[]>([]);
  const [config, setConfig] = useState<RemoteLoggingConfig>({ ...DEFAULT_CONFIG });
  const [message, setMessage] = useState<{ kind: "success" | "error" | "info"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const nodes = nodesQ.data || [];
  const currentNodes = currentQ.data?.nodes || [];

  useEffect(() => {
    if (nodes.length && selected.length === 0) setSelected(nodes.map((n) => n.id));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes.length]);

  useEffect(() => {
    const first = currentNodes.find((n) => n.ok && n.config);
    if (first?.config) setConfig({ ...DEFAULT_CONFIG, ...first.config });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentQ.data]);

  const set = <K extends keyof RemoteLoggingConfig>(key: K, value: RemoteLoggingConfig[K]) =>
    setConfig((c) => ({ ...c, [key]: value }));

  async function apply(dryRun: boolean) {
    setBusy(true);
    setMessage(null);
    try {
      const result = await Api.applyRemoteLogging({
        config,
        node_ids: selected,
        dry_run: dryRun,
      });
      const allOk = result.results.every((r: any) => r.ok);
      setMessage({
        kind: allOk ? "success" : "error",
        text: `${dryRun ? t("dryRunResult") + ": " : ""}${result.results
          .map((r: any) => `${r.node_name}: ${r.ok ? "ok" : r.error}`)
          .join("; ")}`,
      });
      if (!dryRun) currentQ.reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof ApiError ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("remoteLogging")}</div>
        <div className="small muted" style={{ marginBottom: 10 }}>{t("remoteLoggingHint")}</div>
        <NodeSelector nodes={nodes} selected={selected} onChange={setSelected} />
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="form-grid">
          <label className="checkbox">
            <input
              type="checkbox"
              checked={config.enabled}
              disabled={!isAdmin}
              onChange={(e) => set("enabled", e.target.checked)}
            />
            {t("remoteLoggingEnabled")}
          </label>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={config.logconfigchanges}
              disabled={!isAdmin}
              onChange={(e) => set("logconfigchanges", e.target.checked)}
            />
            {t("logConfigChanges")}
          </label>
          <div className="field">
            <label>{t("syslogServer")} *</label>
            <input
              value={config.remoteserver}
              disabled={!isAdmin}
              placeholder="10.0.0.50:514"
              onChange={(e) => set("remoteserver", e.target.value)}
            />
          </div>
          <div className="field">
            <label>{t("syslogServer2")}</label>
            <input
              value={config.remoteserver2}
              disabled={!isAdmin}
              onChange={(e) => set("remoteserver2", e.target.value)}
            />
          </div>
          <div className="field">
            <label>{t("syslogServer3")}</label>
            <input
              value={config.remoteserver3}
              disabled={!isAdmin}
              onChange={(e) => set("remoteserver3", e.target.value)}
            />
          </div>
          <div className="field">
            <label>{t("ipProtocol")}</label>
            <select
              value={config.ipprotocol}
              disabled={!isAdmin}
              onChange={(e) => set("ipprotocol", e.target.value)}
            >
              <option value="ipv4">IPv4</option>
              <option value="ipv6">IPv6</option>
            </select>
          </div>
          <div className="field">
            <label>{t("sourceInterface")}</label>
            <input
              value={config.sourceip}
              disabled={!isAdmin}
              placeholder="lan"
              onChange={(e) => set("sourceip", e.target.value)}
            />
          </div>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={config.logall}
              disabled={!isAdmin}
              onChange={(e) => set("logall", e.target.checked)}
            />
            {t("logAll")}
          </label>
        </div>
        <div style={{ marginTop: 12 }}>
          <div className="small muted" style={{ marginBottom: 6 }}>{t("categories")}</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
            {CATEGORY_KEYS.map((cat) => (
              <label
                key={cat.key}
                className="checkbox"
                style={{ paddingTop: 0 }}
              >
                <input
                  type="checkbox"
                  checked={Boolean(config[cat.key])}
                  disabled={!isAdmin || config.logall}
                  onChange={(e) =>
                    set(cat.key as any, e.target.checked as any)
                  }
                />
                {t(cat.label)}
              </label>
            ))}
          </div>
        </div>
        {isAdmin && (
          <div className="row-actions" style={{ marginTop: 14 }}>
            <button className="btn" disabled={busy || selected.length === 0} onClick={() => apply(true)}>
              {t("dryRun")}
            </button>
            <button
              className="btn btn-primary"
              disabled={busy || selected.length === 0}
              onClick={() => apply(false)}
            >
              {t("applySettings")}
            </button>
          </div>
        )}
      </div>
      <div className="card">
        <div className="card-title">
          <span>{t("currentSettings")}</span>
          <button className="btn btn-sm" onClick={currentQ.reload} disabled={currentQ.loading}>
            {t("refresh")}
          </button>
        </div>
        {currentQ.error && <Banner kind="error">{currentQ.error}</Banner>}
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("node")}</th>
                <th>{t("status")}</th>
                <th>{t("syslogServer")}</th>
                <th>{t("ipProtocol")}</th>
                <th>{t("categories")}</th>
              </tr>
            </thead>
            <tbody>
              {currentNodes.map((n) => (
                <tr key={n.node_id}>
                  <td>{n.node_name}</td>
                  <td>
                    {n.ok ? (
                      <span className={`badge ${n.config?.enabled ? "badge-green" : "badge-gray"}`}>
                        {n.config?.enabled ? t("enabled") : t("disabled")}
                      </span>
                    ) : (
                      <span className="badge badge-red" title={n.error || ""}>{t("error")}</span>
                    )}
                  </td>
                  <td className="mono small">
                    {n.config?.remoteserver || "—"}
                    {n.config?.remoteserver2 ? `, ${n.config.remoteserver2}` : ""}
                    {n.config?.remoteserver3 ? `, ${n.config.remoteserver3}` : ""}
                  </td>
                  <td className="mono small">{n.config?.ipprotocol || "—"}</td>
                  <td className="small">
                    {n.config?.logall
                      ? t("logAll")
                      : CATEGORY_KEYS.filter((c) => Boolean(n.config?.[c.key]))
                          .map((c) => c.key)
                          .join(", ") || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
