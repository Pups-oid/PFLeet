import { useEffect, useState, type FormEvent } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type {
  CentralAlias,
  CentralRule,
  NodeSummary,
  Role,
  SyncResult,
} from "../types";
import { Banner, Modal, fmtBytes, useAsync, useConfirm } from "../ui";
import { PROTOCOL_OPTIONS } from "./Firewall";
import { NodeSelector } from "./NodeSelector";

type CentralTab = "rules" | "aliases" | "stats";
const URL_ALIAS_TYPES = ["urltable", "urltable_ports"];

const ACTION_CLASS: Record<string, string> = {
  created: "badge-green",
  updated: "badge-blue",
  unchanged: "badge-gray",
  would_create: "badge-amber",
  would_update: "badge-amber",
  would_rename: "badge-amber",
  renamed: "badge-blue",
  conflict: "badge-red",
  error: "badge-red",
};

function ResultsTable({ results }: { results: SyncResult[] }) {
  const { t } = useI18n();
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("node")}</th>
            <th>{t("status")}</th>
            <th>{t("error")}</th>
          </tr>
        </thead>
        <tbody>
          {results.map((r) => (
            <tr key={r.node_id}>
              <td>{r.node_name}</td>
              <td>
                <span className={`badge ${r.ok ? ACTION_CLASS[r.action || ""] || "badge-green" : "badge-red"}`}>
                  {r.action ? t(`action_${r.action}`) : r.ok ? "ok" : "error"}
                </span>
              </td>
              <td className="small muted">{r.error || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DriftModal({
  title,
  drift,
  onClose,
}: {
  title: string;
  drift: any[];
  onClose: () => void;
}) {
  const { t } = useI18n();
  return (
    <Modal title={title} onClose={onClose} wide>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("node")}</th>
              <th>{t("status")}</th>
              <th>{t("auditDetails")}</th>
            </tr>
          </thead>
          <tbody>
            {drift.map((d) => (
              <tr key={d.node_id}>
                <td>{d.node_name}</td>
                <td>
                  <span
                    className={`badge ${
                      d.state === "in_sync"
                        ? "badge-green"
                        : d.state === "missing"
                        ? "badge-red"
                        : d.state === "drifted" || d.state === "conflict"
                        ? "badge-amber"
                        : "badge-gray"
                    }`}
                  >
                    {t(`drift_${d.state}`)}
                  </span>
                </td>
                <td className="small">
                  {d.error && <div style={{ color: "var(--red)" }}>{d.error}</div>}
                  {d.diff && Object.keys(d.diff).length > 0 && (
                    <div className="mono small">
                      {Object.entries(d.diff).map(([key, val]: [string, any]) => (
                        <div key={key}>
                          {key}: <span style={{ color: "var(--green)" }}>{JSON.stringify(val.expected)}</span>{" "}
                          → <span style={{ color: "var(--red)" }}>{JSON.stringify(val.actual)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                  {d.state === "in_sync" && <span className="muted">—</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ rule form */

interface RuleForm {
  name: string;
  descr: string;
  type: string;
  interface: string;
  ipprotocol: string;
  protocol: string;
  source: string;
  source_port: string;
  destination: string;
  destination_port: string;
  disabled: boolean;
  log: boolean;
  floating: boolean;
}

function ruleToForm(rule?: CentralRule): RuleForm {
  const spec = rule?.spec || {};
  return {
    name: rule?.name || "",
    descr: spec.descr || "",
    type: spec.type || "pass",
    interface: (spec.interface || ["lan"]).join(","),
    ipprotocol: spec.ipprotocol || "inet",
    protocol: spec.protocol || "any",
    source: spec.source || "any",
    source_port: spec.source_port || "",
    destination: spec.destination || "any",
    destination_port: spec.destination_port || "",
    disabled: Boolean(spec.disabled),
    log: Boolean(spec.log),
    floating: Boolean(spec.floating),
  };
}

function CentralRuleModal({
  rule,
  nodes,
  onClose,
  onSaved,
}: {
  rule?: CentralRule;
  nodes: NodeSummary[];
  onClose: () => void;
  onSaved: (results: SyncResult[]) => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<RuleForm>(() => ruleToForm(rule));
  const [selected, setSelected] = useState<number[]>(() =>
    rule ? rule.targets.map((x) => x.node_id) : nodes.map((n) => n.id)
  );
  const [preview, setPreview] = useState<SyncResult[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [aliasOptions, setAliasOptions] = useState<{ name: string; type: string; descr?: string }[]>([]);
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      const map = new Map<string, { name: string; type: string; descr?: string }>();
      try {
        const central = await Api.centralAliases();
        for (const alias of central as CentralAlias[]) {
          map.set(alias.name.toUpperCase(), {
            name: alias.name,
            type: (alias.spec || {}).type || "",
            descr: (alias.spec || {}).descr || "",
          });
        }
      } catch {
        /* ignore */
      }
      await Promise.all(
        selected.map(async (nodeId) => {
          try {
            const res = await Api.aliases(nodeId);
            for (const alias of (res.aliases || []) as any[]) {
              const key = String(alias.name || "").toUpperCase();
              if (key && !map.has(key)) {
                map.set(key, { name: alias.name, type: alias.type || "", descr: alias.descr || "" });
              }
            }
          } catch {
            /* node may be offline */
          }
        })
      );
      if (!cancelled) setAliasOptions([...map.values()].sort((a, b) => a.name.localeCompare(b.name)));
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [selected]);
  const set = <K extends keyof RuleForm>(key: K, value: RuleForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  function buildSpec(): Record<string, any> {
    const spec: Record<string, any> = {
      type: form.type,
      interface: form.interface
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      ipprotocol: form.ipprotocol,
      protocol: form.protocol,
      source: form.source.trim() || "any",
      destination: form.destination.trim() || "any",
      descr: form.descr,
      disabled: form.disabled,
      log: form.log,
      floating: form.floating,
    };
    if (form.source_port.trim()) spec.source_port = form.source_port.trim();
    if (form.destination_port.trim()) spec.destination_port = form.destination_port.trim();
    return spec;
  }

  async function submit(dryRun: boolean) {
    if (!selected.length) {
      setError(t("selectAtLeastOneNode"));
      return;
    }
    setBusy(true);
    setError(null);
    const spec = buildSpec();
    const name = (form.name || spec.descr || t("newCentralRule")).trim();
    const payload = {
      name,
      spec,
      target_node_ids: selected,
      dry_run: dryRun,
    };
    try {
      const result = rule
        ? await Api.updateCentralRule(rule.id, payload)
        : await Api.createCentralRule(payload);
      if (dryRun) {
        setPreview(result.results);
      } else {
        onSaved(result.results || []);
        onClose();
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={rule ? t("editCentralRule") : t("addCentralRule")}
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn" disabled={busy} onClick={() => submit(true)}>
            {t("dryRun")}
          </button>
          <button className="btn btn-primary" disabled={busy} onClick={() => submit(false)}>
            {rule ? t("saveAndPush") : t("createAndPush")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <datalist id="central-rule-alias-list">
        {aliasOptions.map((alias) => (
          <option key={alias.name} value={alias.name}>
            {alias.type}
            {alias.descr ? ` — ${alias.descr}` : ""}
          </option>
        ))}
      </datalist>
      {preview && (
        <>
          <Banner kind="info">{t("dryRunResult")}</Banner>
          <ResultsTable results={preview} />
          <div style={{ height: 12 }} />
        </>
      )}
      <div className="form-grid">
        <div className="field">
          <label>{t("policyName")}</label>
          <input value={form.name} onChange={(e) => set("name", e.target.value)} required />
        </div>
        <div className="field">
          <label>{t("description")}</label>
          <input value={form.descr} onChange={(e) => set("descr", e.target.value)} />
        </div>
        <div className="field">
          <label>{t("type")}</label>
          <select value={form.type} onChange={(e) => set("type", e.target.value)}>
            <option value="pass">{t("pass")}</option>
            <option value="block">{t("block")}</option>
            <option value="reject">{t("reject")}</option>
          </select>
        </div>
        <div className="field">
          <label>{t("interface")} (lan, wan…)</label>
          <input value={form.interface} onChange={(e) => set("interface", e.target.value)} />
        </div>
        <div className="field">
          <label>IP protocol</label>
          <select value={form.ipprotocol} onChange={(e) => set("ipprotocol", e.target.value)}>
            <option value="inet">inet</option>
            <option value="inet6">inet6</option>
            <option value="inet46">inet46</option>
          </select>
        </div>
        <div className="field">
          <label>{t("protocol")}</label>
          <select value={form.protocol} onChange={(e) => set("protocol", e.target.value)}>
            {PROTOCOL_OPTIONS.map((p) => (
              <option key={p} value={p}>{p}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label>{t("source")}</label>
          <input
            value={form.source}
            onChange={(e) => set("source", e.target.value)}
            list="central-rule-alias-list"
          />
        </div>
        <div className="field">
          <label>{t("sourcePort")}</label>
          <input
            value={form.source_port}
            onChange={(e) => set("source_port", e.target.value)}
            list="central-rule-alias-list"
          />
        </div>
        <div className="field">
          <label>{t("destination")}</label>
          <input
            value={form.destination}
            onChange={(e) => set("destination", e.target.value)}
            list="central-rule-alias-list"
          />
        </div>
        <div className="field">
          <label>{t("destinationPort")}</label>
          <input
            value={form.destination_port}
            onChange={(e) => set("destination_port", e.target.value)}
            list="central-rule-alias-list"
          />
        </div>
        <div className="field full">
          <NodeSelector nodes={nodes} selected={selected} onChange={setSelected} />
        </div>
        <label className="checkbox">
          <input
            type="checkbox"
            checked={form.disabled}
            onChange={(e) => set("disabled", e.target.checked)}
          />
          {t("disabled")}
        </label>
        <label className="checkbox">
          <input type="checkbox" checked={form.log} onChange={(e) => set("log", e.target.checked)} />
          {t("logTraffic")}
        </label>
        <label className="checkbox">
          <input
            type="checkbox"
            checked={form.floating}
            onChange={(e) => set("floating", e.target.checked)}
          />
          {t("floating")}
        </label>
        <div className="field full">
          <div className="hint">{t("aliasAutocompleteHint")}</div>
          <div className="hint">{t("passRuleTopHint")}</div>
        </div>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ alias form */

interface AliasForm {
  name: string;
  type: string;
  descr: string;
  address: string;
  detail: string;
  url: string;
  updatefreq: string;
}

function aliasToForm(alias?: CentralAlias): AliasForm {
  const spec = alias?.spec || {};
  const isUrl = URL_ALIAS_TYPES.includes(spec.type || "");
  return {
    name: alias?.name || "",
    type: spec.type || "host",
    descr: spec.descr || "",
    address: (spec.address || []).join("\n"),
    detail: (spec.detail || []).join("\n"),
    url: spec.url || (isUrl ? (spec.address || [])[0] || "" : ""),
    updatefreq: String(spec.updatefreq ?? "7"),
  };
}

function CentralAliasModal({
  alias,
  nodes,
  onClose,
  onSaved,
}: {
  alias?: CentralAlias;
  nodes: NodeSummary[];
  onClose: () => void;
  onSaved: (results: SyncResult[]) => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<AliasForm>(() => aliasToForm(alias));
  const [selected, setSelected] = useState<number[]>(() =>
    alias ? alias.targets.map((x) => x.node_id) : nodes.map((n) => n.id)
  );
  const [preview, setPreview] = useState<SyncResult[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof AliasForm>(key: K, value: AliasForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  async function submit(dryRun: boolean) {
    if (!selected.length) {
      setError(t("selectAtLeastOneNode"));
      return;
    }
    setBusy(true);
    setError(null);
    const spec: Record<string, any> = {
      name: form.name.trim(),
      type: form.type,
      descr: form.descr,
    };
    if (URL_ALIAS_TYPES.includes(form.type)) {
      spec.url = form.url.trim();
      spec.updatefreq = Number(form.updatefreq || 7);
    } else {
      const address = form.address.split("\n").map((s) => s.trim()).filter(Boolean);
      const detail = form.detail.split("\n").map((s) => s.trim()).filter(Boolean);
      spec.address = address;
      spec.detail = detail.slice(0, address.length);
    }
    const payload = {
      name: form.name.trim(),
      spec,
      target_node_ids: selected,
      dry_run: dryRun,
    };
    try {
      const result = alias
        ? await Api.updateCentralAlias(alias.id, payload)
        : await Api.createCentralAlias(payload);
      if (dryRun) setPreview(result.results);
      else {
        onSaved(result.results || []);
        onClose();
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={alias ? t("editCentralAlias") : t("addCentralAlias")}
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn" onClick={onClose}>{t("cancel")}</button>
          <button className="btn" disabled={busy} onClick={() => submit(true)}>
            {t("dryRun")}
          </button>
          <button className="btn btn-primary" disabled={busy} onClick={() => submit(false)}>
            {alias ? t("saveAndPush") : t("createAndPush")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      {preview && (
        <>
          <Banner kind="info">{t("dryRunResult")}</Banner>
          <ResultsTable results={preview} />
          <div style={{ height: 12 }} />
        </>
      )}
      <div className="form-grid">
        <div className="field">
          <label>{t("aliasName")}</label>
          <input value={form.name} onChange={(e) => set("name", e.target.value)} required />
        </div>
        <div className="field">
          <label>{t("aliasType")}</label>
          <select value={form.type} onChange={(e) => set("type", e.target.value)}>
            <option value="host">{t("host")}</option>
            <option value="network">{t("network")}</option>
            <option value="port">{t("port")}</option>
            <option value="urltable">{t("aliasTypeUrl")}</option>
            <option value="urltable_ports">{t("aliasTypeUrlPorts")}</option>
          </select>
        </div>
        <div className="field full">
          <label>{t("description")}</label>
          <input value={form.descr} onChange={(e) => set("descr", e.target.value)} />
        </div>
        {URL_ALIAS_TYPES.includes(form.type) ? (
          <>
            <div className="field full">
              <label>{t("aliasUrl")} *</label>
              <input
                value={form.url}
                onChange={(e) => set("url", e.target.value)}
                placeholder="https://example.com/subnets.txt"
                required
              />
              <div className="hint">{t("aliasUrlHint")}</div>
            </div>
            <div className="field">
              <label>{t("aliasUpdateFreq")}</label>
              <input
                type="number"
                min={1}
                max={365}
                value={form.updatefreq}
                onChange={(e) => set("updatefreq", e.target.value)}
              />
              <div className="hint">{t("aliasUpdateFreqHint")}</div>
            </div>
          </>
        ) : (
          <>
            <div className="field full">
              <label>{t("aliasAddresses")}</label>
              <textarea value={form.address} onChange={(e) => set("address", e.target.value)} />
            </div>
            <div className="field full">
              <label>{t("description")} ({t("perLine")})</label>
              <textarea value={form.detail} onChange={(e) => set("detail", e.target.value)} />
            </div>
          </>
        )}
        <div className="field full">
          <NodeSelector nodes={nodes} selected={selected} onChange={setSelected} />
        </div>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ stats */

function StatsTab() {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync<any>(() => Api.ruleStatsOverview(), []);
  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error) return <Banner kind="error">{error}</Banner>;
  if (!data) return null;
  const centralRules: CentralRule[] = data.central_rules || [];
  const nodes: any[] = data.nodes || [];
  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{t("ruleStatsHint")}</div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("centralRulesStats")}</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>UID</th>
                <th>{t("policyName")}</th>
                <th>{t("tracker")}</th>
                <th>{t("hits")}</th>
                <th>{t("traffic")}</th>
                <th>{t("perNode")}</th>
              </tr>
            </thead>
            <tbody>
              {centralRules.map((rule) => (
                <tr key={rule.id}>
                  <td className="mono">{rule.uid}</td>
                  <td>{rule.name}</td>
                  <td className="mono">{rule.tracker}</td>
                  <td className="mono">{rule.stats?.total_hits ?? 0}</td>
                  <td>{fmtBytes(rule.stats?.total_bytes ?? 0)}</td>
                  <td className="small">
                    {(rule.stats?.by_node || []).map((n) => (
                      <div key={n.node_id}>
                        <b>{n.node_name}</b>: {n.hits} / {fmtBytes(n.bytes)}
                        {n.last_seen && (
                          <span className="muted"> · {new Date(n.last_seen).toLocaleString(lang === "ru" ? "ru-RU" : "en-US")}</span>
                        )}
                      </div>
                    ))}
                  </td>
                </tr>
              ))}
              {centralRules.length === 0 && (
                <tr>
                  <td colSpan={6}><div className="empty">{t("noRows")}</div></td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      <div className="card">
        <div className="card-title">{t("nodeRules")}</div>
        {nodes.map((node) => (
          <div key={node.node_id} style={{ marginBottom: 14 }}>
            <div className="small" style={{ marginBottom: 6 }}><b>{node.node_name}</b></div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("tracker")}</th>
                    <th>{t("description")}</th>
                    <th>{t("hits")}</th>
                    <th>{t("traffic")}</th>
                    <th>{t("lastSeen")}</th>
                  </tr>
                </thead>
                <tbody>
                  {node.rules.map((r: any) => (
                    <tr key={r.tracker}>
                      <td className="mono">{r.tracker}</td>
                      <td>{r.descr || "—"}</td>
                      <td className="mono">{r.hits}</td>
                      <td>{fmtBytes(r.bytes)}</td>
                      <td className="small muted">
                        {r.last_seen
                          ? new Date(r.last_seen).toLocaleString(lang === "ru" ? "ru-RU" : "en-US")
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))}
        {nodes.length === 0 && <div className="empty">{t("noRows")}</div>}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ page */

export function CentralPage({ role }: { role: Role }) {
  const { t } = useI18n();
  const [tab, setTab] = useState<CentralTab>("rules");
  const canWrite = role === "admin" || role === "operator";
  const nodesQ = useAsync<NodeSummary[]>(() => Api.nodes(), []);
  const rulesQ = useAsync<CentralRule[]>(() => Api.centralRules(), []);
  const aliasesQ = useAsync<CentralAlias[]>(() => Api.centralAliases(), []);
  const [ruleModal, setRuleModal] = useState<{ rule?: CentralRule } | null>(null);
  const [aliasModal, setAliasModal] = useState<{ alias?: CentralAlias } | null>(null);
  const [driftModal, setDriftModal] = useState<{ title: string; items: any[] } | null>(null);
  const [message, setMessage] = useState<{ kind: "success" | "error" | "info"; text: string } | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const nodes = nodesQ.data || [];
  const rules = rulesQ.data || [];
  const aliases = aliasesQ.data || [];

  function summarize(results: SyncResult[]): string {
    return results
      .map((r) => `${r.node_name}: ${r.ok ? (r.action ? t(`action_${r.action}`) : "ok") : r.error || "error"}`)
      .join("; ");
  }

  async function syncRule(rule: CentralRule, dryRun: boolean) {
    setBusyId(rule.id);
    setMessage(null);
    try {
      const result = await Api.syncCentralRule(rule.id, { dry_run: dryRun });
      setMessage({
        kind: result.results.every((r: SyncResult) => r.ok) ? "success" : "error",
        text: `${rule.uid}: ${summarize(result.results)}`,
      });
      if (!dryRun) rulesQ.reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function syncAlias(alias: CentralAlias, dryRun: boolean) {
    setBusyId(alias.id);
    setMessage(null);
    try {
      const result = await Api.syncCentralAlias(alias.id, { dry_run: dryRun });
      setMessage({
        kind: result.results.every((r: SyncResult) => r.ok) ? "success" : "error",
        text: `${alias.name}: ${summarize(result.results)}`,
      });
      if (!dryRun) aliasesQ.reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function driftRule(rule: CentralRule) {
    setMessage(null);
    try {
      const result = await Api.centralRuleDrift(rule.id);
      setDriftModal({ title: `${t("drift")} — ${rule.uid} ${rule.name}`, items: result.drift });
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  async function driftAlias(alias: CentralAlias) {
    setMessage(null);
    try {
      const result = await Api.centralAliasDrift(alias.id);
      setDriftModal({ title: `${t("drift")} — ${alias.uid} ${alias.name}`, items: result.drift });
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  async function removeRule(rule: CentralRule) {
    try {
      const result = await Api.deleteCentralRule(rule.id);
      setMessage({
        kind: result.ok ? "success" : "error",
        text: `${rule.uid}: ${summarize(result.results)}`,
      });
      rulesQ.reload();
      aliasesQ.reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  async function removeAlias(alias: CentralAlias) {
    try {
      const result = await Api.deleteCentralAlias(alias.id);
      setMessage({
        kind: result.ok ? "success" : "error",
        text: `${alias.name}: ${summarize(result.results)}`,
      });
      aliasesQ.reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  async function applyAll() {
    try {
      const result = await Api.applyCentralFirewall("all");
      setMessage({
        kind: result.results.every((r: any) => r.ok) ? "success" : "error",
        text: `${t("apply")}: ${result.results
          .map((r: any) => `${r.node_name}:${r.ok ? "ok" : r.error}`)
          .join("; ")}`,
      });
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  return (
    <div>
      <div className="tabs">
        {(["rules", "aliases", "stats"] as CentralTab[]).map((key) => (
          <button
            key={key}
            className={`tab${tab === key ? " active" : ""}`}
            onClick={() => setTab(key)}
          >
            {key === "rules"
              ? t("centralRules")
              : key === "aliases"
              ? t("centralAliases")
              : t("ruleStats")}
          </button>
        ))}
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {tab === "rules" && (
        <>
          <div className="toolbar">
            <div className="muted small">{t("centralRulesHint")}</div>
            <div className="row-actions">
              <button className="btn btn-sm" onClick={rulesQ.reload} disabled={rulesQ.loading}>
                {t("refresh")}
              </button>
              {canWrite && (
                <>
                  <button
                    className="btn btn-sm"
                    onClick={() =>
                      confirm(t("centralApplyConfirm"), () => applyAll(), {
                        title: t("apply"),
                        confirmLabel: t("apply"),
                        danger: false,
                      })
                    }
                  >
                    {t("apply")}
                  </button>
                  <button className="btn btn-sm btn-primary" onClick={() => setRuleModal({})}>
                    + {t("addCentralRule")}
                  </button>
                </>
              )}
            </div>
          </div>
          {rulesQ.error && <Banner kind="error">{rulesQ.error}</Banner>}
          <div className="card">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>UID</th>
                    <th>{t("policyName")}</th>
                    <th>{t("tracker")}</th>
                    <th>{t("rules")}</th>
                    <th>{t("targets")}</th>
                    {canWrite && <th>{t("actions")}</th>}
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => {
                    const spec = rule.spec || {};
                    return (
                      <tr key={rule.id}>
                        <td className="mono">{rule.uid}</td>
                        <td>
                          <b>{rule.name}</b>
                          <div className="small muted mono">
                            {spec.type} {spec.protocol || "any"} {spec.source} → {spec.destination}
                            {spec.destination_port ? `:${spec.destination_port}` : ""}
                          </div>
                        </td>
                        <td className="mono">{rule.tracker}</td>
                        <td className="small">{(spec.interface || []).join(",")}</td>
                        <td>
                          {rule.targets.map((tg) => (
                            <span
                              key={tg.node_id}
                              className={`badge ${
                                tg.sync_status === "synced" ? "badge-green" : "badge-red"
                              }`}
                              style={{ marginRight: 4, marginBottom: 3 }}
                              title={tg.last_error || ""}
                            >
                              {tg.node_name}
                            </span>
                          ))}
                        </td>
                        {canWrite && (
                          <td>
                            <div className="row-actions">
                              <button className="btn btn-sm" onClick={() => setRuleModal({ rule })}>
                                {t("edit")}
                              </button>
                              <button
                                className="btn btn-sm"
                                disabled={busyId === rule.id}
                                onClick={() => driftRule(rule)}
                              >
                                {t("checkDrift")}
                              </button>
                              <button
                                className="btn btn-sm"
                                disabled={busyId === rule.id}
                                onClick={() => syncRule(rule, false)}
                              >
                                {t("sync")}
                              </button>
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={() =>
                                  confirm(
                                    `${t("deleteCentralRuleConfirm")} ${rule.uid}?`,
                                    () => removeRule(rule)
                                  )
                                }
                              >
                                {t("delete")}
                              </button>
                            </div>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                  {rules.length === 0 && (
                    <tr>
                      <td colSpan={canWrite ? 6 : 5}>
                        <div className="empty">{t("noRows")}</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
      {tab === "aliases" && (
        <>
          <div className="toolbar">
            <div className="muted small">{t("centralAliasesHint")}</div>
            <div className="row-actions">
              <button className="btn btn-sm" onClick={aliasesQ.reload} disabled={aliasesQ.loading}>
                {t("refresh")}
              </button>
              {canWrite && (
                <>
                  <button
                    className="btn btn-sm"
                    onClick={() =>
                      confirm(t("centralApplyConfirm"), () => applyAll(), {
                        title: t("apply"),
                        confirmLabel: t("apply"),
                        danger: false,
                      })
                    }
                  >
                    {t("apply")}
                  </button>
                  <button className="btn btn-sm btn-primary" onClick={() => setAliasModal({})}>
                    + {t("addCentralAlias")}
                  </button>
                </>
              )}
            </div>
          </div>
          {aliasesQ.error && <Banner kind="error">{aliasesQ.error}</Banner>}
          <div className="card">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>UID</th>
                    <th>{t("aliasName")}</th>
                    <th>{t("aliasType")}</th>
                    <th>{t("aliasAddresses")}</th>
                    <th>{t("targets")}</th>
                    {canWrite && <th>{t("actions")}</th>}
                  </tr>
                </thead>
                <tbody>
                  {aliases.map((alias) => {
                    const spec = alias.spec || {};
                    return (
                      <tr key={alias.id}>
                        <td className="mono">{alias.uid}</td>
                        <td className="mono">
                          <b>{alias.name}</b>
                          <div className="small muted">{spec.descr}</div>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              URL_ALIAS_TYPES.includes(spec.type) ? "badge-blue" : "badge-purple"
                            }`}
                          >
                            {spec.type}
                          </span>
                        </td>
                        <td className="mono small">
                          {URL_ALIAS_TYPES.includes(spec.type)
                            ? `${spec.url || (spec.address || [])[0] || ""} (${spec.updatefreq ?? 7} дн.)`
                            : (spec.address || []).join(", ")}
                        </td>
                        <td>
                          {alias.targets.map((tg) => (
                            <span
                              key={tg.node_id}
                              className={`badge ${
                                tg.sync_status === "synced" ? "badge-green" : "badge-red"
                              }`}
                              style={{ marginRight: 4, marginBottom: 3 }}
                              title={tg.last_error || ""}
                            >
                              {tg.node_name}
                            </span>
                          ))}
                        </td>
                        {canWrite && (
                          <td>
                            <div className="row-actions">
                              <button className="btn btn-sm" onClick={() => setAliasModal({ alias })}>
                                {t("edit")}
                              </button>
                              <button
                                className="btn btn-sm"
                                disabled={busyId === alias.id}
                                onClick={() => driftAlias(alias)}
                              >
                                {t("checkDrift")}
                              </button>
                              <button
                                className="btn btn-sm"
                                disabled={busyId === alias.id}
                                onClick={() => syncAlias(alias, false)}
                              >
                                {t("sync")}
                              </button>
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={() =>
                                  confirm(
                                    `${t("deleteCentralAliasConfirm")} ${alias.name}?`,
                                    () => removeAlias(alias)
                                  )
                                }
                              >
                                {t("delete")}
                              </button>
                            </div>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                  {aliases.length === 0 && (
                    <tr>
                      <td colSpan={canWrite ? 6 : 5}>
                        <div className="empty">{t("noRows")}</div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
      {tab === "stats" && <StatsTab />}
      {ruleModal && (
        <CentralRuleModal
          rule={ruleModal.rule}
          nodes={nodes}
          onClose={() => setRuleModal(null)}
          onSaved={(results) => {
            setMessage({
              kind: results.every((r) => r.ok) ? "success" : "error",
              text: summarize(results),
            });
            rulesQ.reload();
          }}
        />
      )}
      {aliasModal && (
        <CentralAliasModal
          alias={aliasModal.alias}
          nodes={nodes}
          onClose={() => setAliasModal(null)}
          onSaved={(results) => {
            setMessage({
              kind: results.every((r) => r.ok) ? "success" : "error",
              text: summarize(results),
            });
            aliasesQ.reload();
          }}
        />
      )}
      {driftModal && (
        <DriftModal
          title={driftModal.title}
          drift={driftModal.items}
          onClose={() => setDriftModal(null)}
        />
      )}
      {confirmElement}
    </div>
  );
}
