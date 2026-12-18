import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { AliasInfo, PortForwardInfo, Role, RuleInfo, RuleStatRow } from "../types";
import { Banner, Modal, fmtBytes, useAsync, useConfirm } from "../ui";

export const PROTOCOL_OPTIONS = [
  "any",
  "tcp",
  "udp",
  "tcp/udp",
  "icmp",
  "ipv6",
  "esp",
  "ah",
  "gre",
  "igmp",
  "pim",
  "ospf",
  "carp",
  "pfsync",
];

/* ------------------------------------------------------------------ shells */

export function TabButtons<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: { key: T; label: string }[];
  active: T;
  onChange: (key: T) => void;
}) {
  return (
    <div className="tabs">
      {tabs.map((tab) => (
        <button
          key={tab.key}
          className={`tab${active === tab.key ? " active" : ""}`}
          onClick={() => onChange(tab.key)}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ rules */

interface RuleForm {
  type: string;
  interface: string;
  ipprotocol: string;
  protocol: string;
  source: string;
  source_port: string;
  destination: string;
  destination_port: string;
  descr: string;
  disabled: boolean;
  log: boolean;
  floating: boolean;
}

function ruleToForm(rule?: RuleInfo): RuleForm {
  return {
    type: rule?.type || "pass",
    interface: (rule?.interface || ["lan"]).join(","),
    ipprotocol: rule?.ipprotocol || "inet",
    protocol: rule?.protocol || "any",
    source: rule?.source || "any",
    source_port: rule?.source_port || "",
    destination: rule?.destination || "any",
    destination_port: rule?.destination_port || "",
    descr: rule?.descr || "",
    disabled: Boolean(rule?.disabled),
    log: Boolean(rule?.log),
    floating: Boolean(rule?.floating),
  };
}

function RuleModal({
  nodeId,
  rule,
  onClose,
  onSaved,
}: {
  nodeId: number;
  rule?: RuleInfo;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<RuleForm>(() => ruleToForm(rule));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [aliasOptions, setAliasOptions] = useState<AliasInfo[]>([]);
  useEffect(() => {
    let cancelled = false;
    Api.aliases(nodeId)
      .then((res) => {
        if (!cancelled) setAliasOptions(res.aliases || []);
      })
      .catch(() => {
        if (!cancelled) setAliasOptions([]);
      });
    return () => {
      cancelled = true;
    };
  }, [nodeId]);
  const set = <K extends keyof RuleForm>(key: K, value: RuleForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload: Record<string, any> = {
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
      if (form.source_port.trim()) payload.source_port = form.source_port.trim();
      if (form.destination_port.trim()) payload.destination_port = form.destination_port.trim();
      if (rule) await Api.updateRule(nodeId, rule.id, payload);
      else await Api.createRule(nodeId, payload);
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={rule ? t("editRule") : t("addRule")}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" form="rule-form" disabled={busy}>
            {t("save")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <datalist id="rule-alias-list">
        {aliasOptions.map((alias) => (
          <option key={String(alias.id)} value={alias.name}>
            {alias.type}
            {alias.descr ? ` — ${alias.descr}` : ""}
          </option>
        ))}
      </datalist>
      <form id="rule-form" onSubmit={submit}>
        <div className="form-grid">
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
              <option value="inet">inet (IPv4)</option>
              <option value="inet6">inet6 (IPv6)</option>
              <option value="inet46">inet46 (IPv4+IPv6)</option>
            </select>
          </div>
          <div className="field">
            <label>{t("protocol")}</label>
            <select value={form.protocol} onChange={(e) => set("protocol", e.target.value)}>
              {PROTOCOL_OPTIONS.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label>{t("source")}</label>
            <input
              value={form.source}
              onChange={(e) => set("source", e.target.value)}
              list="rule-alias-list"
              placeholder="any | lan | 10.0.0.0/8 | ALIAS"
            />
          </div>
          <div className="field">
            <label>{t("sourcePort")}</label>
            <input
              value={form.source_port}
              onChange={(e) => set("source_port", e.target.value)}
              list="rule-alias-list"
              placeholder="any"
            />
          </div>
          <div className="field">
            <label>{t("destination")}</label>
            <input
              value={form.destination}
              onChange={(e) => set("destination", e.target.value)}
              list="rule-alias-list"
              placeholder="any | ALIAS | 10.0.0.10"
            />
          </div>
          <div className="field">
            <label>{t("destinationPort")}</label>
            <input
              value={form.destination_port}
              onChange={(e) => set("destination_port", e.target.value)}
              list="rule-alias-list"
              placeholder="any | 443 | 8000-8100"
            />
          </div>
          <div className="field full">
            <label>{t("description")}</label>
            <input value={form.descr} onChange={(e) => set("descr", e.target.value)} />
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
      </form>
    </Modal>
  );
}

export function RulesTab({
  nodeId,
  canWrite,
  onChanged,
}: {
  nodeId: number;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync<{ rules: RuleInfo[] }>(
    () => Api.rules(nodeId),
    [nodeId]
  );
  const statsQ = useAsync<{ rules: RuleStatRow[] }>(
    () => Api.nodeRuleStats(nodeId),
    [nodeId]
  );
  const statsByTracker = new Map<number, RuleStatRow>(
    (statsQ.data?.rules || []).map((s) => [s.tracker, s])
  );
  const [modal, setModal] = useState<{ rule?: RuleInfo } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const rules = data?.rules || [];
  const reloadAll = () => {
    reload();
    statsQ.reload();
  };

  async function remove(rule: RuleInfo) {
    try {
      await Api.deleteRule(nodeId, rule.id);
      reloadAll();
      onChanged();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{rules.length}</div>
        <div className="row-actions">
          <button className="btn btn-sm" onClick={reloadAll} disabled={loading}>
            {t("refresh")}
          </button>
          {canWrite && (
            <button className="btn btn-sm btn-primary" onClick={() => setModal({})}>
              + {t("addRule")}
            </button>
          )}
        </div>
      </div>
      {(error || actionError) && <Banner kind="error">{error || actionError}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>{t("type")}</th>
                <th>{t("interface")}</th>
                <th>{t("protocol")}</th>
                <th>{t("source")}</th>
                <th>{t("destination")}</th>
                <th>{t("description")}</th>
                <th>{t("hits")}</th>
                <th>{t("traffic")}</th>
                <th>{t("status")}</th>
                {canWrite && <th />}
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td className="mono muted">{rule.id}</td>
                  <td>
                    <span
                      className={`badge ${
                        rule.type === "pass"
                          ? "badge-green"
                          : rule.type === "block"
                          ? "badge-red"
                          : "badge-amber"
                      }`}
                    >
                      {rule.type}
                    </span>
                  </td>
                  <td className="mono">{(rule.interface || []).join(", ")}</td>
                  <td className="mono">{rule.protocol || "any"}</td>
                  <td className="mono">
                    {rule.source}
                    {rule.source_port ? `:${rule.source_port}` : ""}
                  </td>
                  <td className="mono">
                    {rule.destination}
                    {rule.destination_port ? `:${rule.destination_port}` : ""}
                  </td>
                  <td>
                    {rule.descr}
                    {rule.log && <span className="badge badge-blue" style={{ marginLeft: 6 }}>log</span>}
                    {rule.floating && (
                      <span className="badge badge-purple" style={{ marginLeft: 6 }}>floating</span>
                    )}
                  </td>
                  <td className="mono">
                    {rule.tracker !== undefined
                      ? statsByTracker.get(Number(rule.tracker))?.hits ?? 0
                      : "—"}
                  </td>
                  <td className="small">
                    {rule.tracker !== undefined
                      ? fmtBytes(statsByTracker.get(Number(rule.tracker))?.bytes ?? 0)
                      : "—"}
                  </td>
                  <td>
                    {rule.disabled ? (
                      <span className="badge badge-gray">{t("disabled")}</span>
                    ) : (
                      <span className="badge badge-green">active</span>
                    )}
                  </td>
                  {canWrite && (
                    <td>
                      <div className="row-actions">
                        <button className="btn btn-sm" onClick={() => setModal({ rule })}>
                          {t("edit")}
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={() => confirm(t("deleteRuleConfirm"), () => remove(rule))}
                        >
                          {t("delete")}
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={canWrite ? 11 : 10}>
                    <div className="empty">{t("noRows")}</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      {modal && (
        <RuleModal
          nodeId={nodeId}
          rule={modal.rule}
          onClose={() => setModal(null)}
          onSaved={() => {
            reloadAll();
            onChanged();
          }}
        />
      )}
      {confirmElement}
    </div>
  );
}

/* ------------------------------------------------------------------ aliases */

interface AliasForm {
  name: string;
  type: string;
  descr: string;
  address: string;
  detail: string;
  url: string;
  updatefreq: string;
}

const URL_ALIAS_TYPES = ["urltable", "urltable_ports"];

function aliasToForm(alias?: AliasInfo): AliasForm {
  const isUrl = URL_ALIAS_TYPES.includes(alias?.type || "");
  return {
    name: alias?.name || "",
    type: alias?.type || "host",
    descr: alias?.descr || "",
    address: (alias?.address || []).join("\n"),
    detail: (alias?.detail || []).join("\n"),
    url: alias?.url || (isUrl ? (alias?.address || [])[0] || "" : ""),
    updatefreq: String(alias?.updatefreq ?? "7"),
  };
}

function AliasModal({
  nodeId,
  alias,
  onClose,
  onSaved,
}: {
  nodeId: number;
  alias?: AliasInfo;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<AliasForm>(() => aliasToForm(alias));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof AliasForm>(key: K, value: AliasForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload: Record<string, any> = {
        name: form.name.trim(),
        type: form.type,
        descr: form.descr,
      };
      if (URL_ALIAS_TYPES.includes(form.type)) {
        payload.url = form.url.trim();
        payload.updatefreq = Number(form.updatefreq || 7);
      } else {
        const address = form.address
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
        const detail = form.detail
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
        payload.address = address;
        payload.detail = detail.slice(0, address.length);
      }
      if (alias) await Api.updateAlias(nodeId, alias.id, payload);
      else await Api.createAlias(nodeId, payload);
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={alias ? t("editAlias") : t("addAlias")}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" form="alias-form" disabled={busy}>
            {t("save")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <form id="alias-form" onSubmit={submit}>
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
        </div>
      </form>
    </Modal>
  );
}

export function AliasesTab({
  nodeId,
  canWrite,
  onChanged,
}: {
  nodeId: number;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync(() => Api.aliases(nodeId), [nodeId]);
  const [modal, setModal] = useState<{ alias?: AliasInfo } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const aliases: AliasInfo[] = data?.aliases || [];

  async function remove(alias: AliasInfo) {
    try {
      await Api.deleteAlias(nodeId, alias.id);
      reload();
      onChanged();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{aliases.length}</div>
        <div className="row-actions">
          <button className="btn btn-sm" onClick={reload} disabled={loading}>
            {t("refresh")}
          </button>
          {canWrite && (
            <button className="btn btn-sm btn-primary" onClick={() => setModal({})}>
              + {t("addAlias")}
            </button>
          )}
        </div>
      </div>
      {(error || actionError) && <Banner kind="error">{error || actionError}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>{t("aliasName")}</th>
                <th>{t("aliasType")}</th>
                <th>{t("aliasAddresses")}</th>
                <th>{t("description")}</th>
                {canWrite && <th />}
              </tr>
            </thead>
            <tbody>
              {aliases.map((alias) => (
                <tr key={String(alias.id)}>
                  <td className="mono muted">{alias.id}</td>
                  <td className="mono">{alias.name}</td>
                  <td>
                    <span className={`badge ${URL_ALIAS_TYPES.includes(alias.type) ? "badge-blue" : "badge-purple"}`}>
                      {alias.type}
                    </span>
                  </td>
                  <td className="mono small">
                    {URL_ALIAS_TYPES.includes(alias.type)
                      ? `${alias.url || (alias.address || [])[0] || ""} (${alias.updatefreq ?? 7} дн.)`
                      : (alias.address || []).join(", ")}
                  </td>
                  <td>{alias.descr}</td>
                  {canWrite && (
                    <td>
                      <div className="row-actions">
                        <button className="btn btn-sm" onClick={() => setModal({ alias })}>
                          {t("edit")}
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={() => confirm(t("deleteAliasConfirm"), () => remove(alias))}
                        >
                          {t("delete")}
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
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
      )}
      {modal && (
        <AliasModal
          nodeId={nodeId}
          alias={modal.alias}
          onClose={() => setModal(null)}
          onSaved={() => {
            reload();
            onChanged();
          }}
        />
      )}
      {confirmElement}
    </div>
  );
}

/* ------------------------------------------------------------------ NAT */

interface NatForm {
  interface: string;
  protocol: string;
  source: string;
  source_port: string;
  destination: string;
  destination_port: string;
  target: string;
  local_port: string;
  descr: string;
  disabled: boolean;
}

function natToForm(pf?: PortForwardInfo): NatForm {
  return {
    interface: pf?.interface || "wan",
    protocol: pf?.protocol || "tcp",
    source: pf?.source || "any",
    source_port: pf?.source_port || "",
    destination: pf?.destination || "wanip",
    destination_port: pf?.destination_port || "",
    target: pf?.target || "",
    local_port: pf?.local_port || "",
    descr: pf?.descr || "",
    disabled: Boolean(pf?.disabled),
  };
}

function NatModal({
  nodeId,
  pf,
  onClose,
  onSaved,
}: {
  nodeId: number;
  pf?: PortForwardInfo;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<NatForm>(() => natToForm(pf));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof NatForm>(key: K, value: NatForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload: Record<string, any> = {
        interface: form.interface,
        protocol: form.protocol,
        source: form.source.trim() || "any",
        destination: form.destination.trim() || "wanip",
        target: form.target.trim(),
        local_port: form.local_port.trim(),
        descr: form.descr,
        disabled: form.disabled,
      };
      if (form.source_port.trim()) payload.source_port = form.source_port.trim();
      if (form.destination_port.trim()) payload.destination_port = form.destination_port.trim();
      if (pf) await Api.updatePortForward(nodeId, pf.id, payload);
      else await Api.createPortForward(nodeId, payload);
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={pf ? t("editPortForward") : t("addPortForward")}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" form="nat-form" disabled={busy}>
            {t("save")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <form id="nat-form" onSubmit={submit}>
        <div className="form-grid">
          <div className="field">
            <label>{t("interface")}</label>
            <input value={form.interface} onChange={(e) => set("interface", e.target.value)} />
          </div>
          <div className="field">
            <label>{t("protocol")}</label>
            <select value={form.protocol} onChange={(e) => set("protocol", e.target.value)}>
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
              <option value="tcp/udp">tcp/udp</option>
            </select>
          </div>
          <div className="field">
            <label>{t("source")}</label>
            <input value={form.source} onChange={(e) => set("source", e.target.value)} />
          </div>
          <div className="field">
            <label>{t("sourcePort")}</label>
            <input value={form.source_port} onChange={(e) => set("source_port", e.target.value)} />
          </div>
          <div className="field">
            <label>{t("destination")} (wanip / IP / alias)</label>
            <input value={form.destination} onChange={(e) => set("destination", e.target.value)} />
          </div>
          <div className="field">
            <label>{t("destinationPort")}</label>
            <input
              value={form.destination_port}
              onChange={(e) => set("destination_port", e.target.value)}
              placeholder="443"
            />
          </div>
          <div className="field">
            <label>{t("target")}</label>
            <input
              value={form.target}
              onChange={(e) => set("target", e.target.value)}
              placeholder="10.20.0.10"
              required
            />
          </div>
          <div className="field">
            <label>{t("localPort")}</label>
            <input
              value={form.local_port}
              onChange={(e) => set("local_port", e.target.value)}
              placeholder="443"
              required
            />
          </div>
          <div className="field full">
            <label>{t("description")}</label>
            <input value={form.descr} onChange={(e) => set("descr", e.target.value)} />
          </div>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={form.disabled}
              onChange={(e) => set("disabled", e.target.checked)}
            />
            {t("disabled")}
          </label>
        </div>
      </form>
    </Modal>
  );
}

export function NatTab({
  nodeId,
  canWrite,
  onChanged,
}: {
  nodeId: number;
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync(() => Api.portForwards(nodeId), [nodeId]);
  const [modal, setModal] = useState<{ pf?: PortForwardInfo } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const items: PortForwardInfo[] = data?.port_forwards || [];

  async function remove(pf: PortForwardInfo) {
    try {
      await Api.deletePortForward(nodeId, pf.id);
      reload();
      onChanged();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{items.length}</div>
        <div className="row-actions">
          <button className="btn btn-sm" onClick={reload} disabled={loading}>
            {t("refresh")}
          </button>
          {canWrite && (
            <button className="btn btn-sm btn-primary" onClick={() => setModal({})}>
              + {t("addPortForward")}
            </button>
          )}
        </div>
      </div>
      {(error || actionError) && <Banner kind="error">{error || actionError}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>{t("interface")}</th>
                <th>{t("protocol")}</th>
                <th>{t("source")}</th>
                <th>{t("destination")}</th>
                <th>→ {t("target")}:{t("localPort")}</th>
                <th>{t("description")}</th>
                <th>{t("status")}</th>
                {canWrite && <th />}
              </tr>
            </thead>
            <tbody>
              {items.map((pf) => (
                <tr key={pf.id}>
                  <td className="mono muted">{pf.id}</td>
                  <td className="mono">{pf.interface}</td>
                  <td className="mono">{pf.protocol}</td>
                  <td className="mono">
                    {pf.source || "any"}
                    {pf.source_port ? `:${pf.source_port}` : ""}
                  </td>
                  <td className="mono">
                    {pf.destination}
                    {pf.destination_port ? `:${pf.destination_port}` : ""}
                  </td>
                  <td className="mono">
                    {pf.target}:{pf.local_port}
                  </td>
                  <td>{pf.descr}</td>
                  <td>
                    {pf.disabled ? (
                      <span className="badge badge-gray">{t("disabled")}</span>
                    ) : (
                      <span className="badge badge-green">active</span>
                    )}
                  </td>
                  {canWrite && (
                    <td>
                      <div className="row-actions">
                        <button className="btn btn-sm" onClick={() => setModal({ pf })}>
                          {t("edit")}
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={() => confirm(t("deletePortForwardConfirm"), () => remove(pf))}
                        >
                          {t("delete")}
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={canWrite ? 9 : 8}>
                    <div className="empty">{t("noRows")}</div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      {modal && (
        <NatModal
          nodeId={nodeId}
          pf={modal.pf}
          onClose={() => setModal(null)}
          onSaved={() => {
            reload();
            onChanged();
          }}
        />
      )}
      {confirmElement}
    </div>
  );
}

/* ------------------------------------------------------------------ panel */

export function FirewallPanel({ nodeId, role }: { nodeId: number; role: Role }) {
  const { t } = useI18n();
  const [tab, setTab] = useState<"rules" | "aliases" | "nat">("rules");
  const { data: applyData, loading: applyLoading, error: applyError, reload: reloadApply } = useAsync(
    () => Api.applyStatus(nodeId),
    [nodeId]
  );
  const [applying, setApplying] = useState(false);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const canWrite = role === "admin" || role === "operator";
  // Do not show a green "applied" state when the status request failed or has
  // not completed yet; in that case allow the operator to apply explicitly.
  const applied: boolean | null = applyData ? applyData.applied !== false : null;

  async function applyChanges() {
    setApplying(true);
    setMessage(null);
    try {
      await Api.applyFirewall(nodeId);
      setMessage({ kind: "success", text: t("rulesAppliedOk") });
      reloadApply();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setApplying(false);
    }
  }

  const shared = { nodeId, canWrite, onChanged: reloadApply };
  let content: ReactNode = null;
  if (tab === "rules") content = <RulesTab {...shared} />;
  if (tab === "aliases") content = <AliasesTab {...shared} />;
  if (tab === "nat") content = <NatTab {...shared} />;

  return (
    <div>
      <div
        className="toolbar"
        style={{
          background:
            applied === true
              ? "rgba(52,211,153,0.08)"
              : applied === false
              ? "rgba(251,191,36,0.1)"
              : "rgba(148,163,184,0.08)",
          border: "1px solid",
          borderColor:
            applied === true
              ? "rgba(52,211,153,0.3)"
              : applied === false
              ? "rgba(251,191,36,0.35)"
              : "rgba(148,163,184,0.3)",
          borderRadius: 8,
          padding: "8px 12px",
          marginBottom: 14,
        }}
      >
        <span className="small">
          {applied === true ? (
            <>✅ {t("applied")}</>
          ) : applied === false ? (
            <>
              ⚠️ {t("applyPending")}
              {applyData?.pending_subsystems?.length > 0 && (
                <span className="muted">: {applyData.pending_subsystems.join(", ")}</span>
              )}
            </>
          ) : applyLoading ? (
            <>{t("loading")}</>
          ) : (
            <>{t("applyStatusUnknown")}{applyError ? `: ${applyError}` : ""}</>
          )}
        </span>
        {canWrite && (
          <button
            className="btn btn-primary btn-sm"
            onClick={applyChanges}
            disabled={applying || applied === true}
          >
            {applying ? t("loading") : t("apply")}
          </button>
        )}
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      <TabButtons
        tabs={[
          { key: "rules", label: t("rules") },
          { key: "aliases", label: t("aliases") },
          { key: "nat", label: t("nat") },
        ]}
        active={tab}
        onChange={setTab}
      />
      {content}
    </div>
  );
}
