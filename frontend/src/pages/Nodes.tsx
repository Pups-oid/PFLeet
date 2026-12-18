import { useState, type FormEvent } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { NodeSummary, Role } from "../types";
import { Banner, Modal, StatusPill, fmtBytes, fmtDate, useAsync, useConfirm } from "../ui";

interface FormState {
  name: string;
  base_url: string;
  api_key: string;
  description: string;
  location: string;
  tags: string;
  verify_tls: boolean;
  enabled: boolean;
  backup_interval_hours: string;
  backup_retention: string;
  backup_transport: string;
  ssh_host: string;
  ssh_port: string;
  ssh_username: string;
  ssh_password: string;
  ssh_private_key: string;
  clear_ssh_credentials: boolean;
}

function emptyForm(): FormState {
  return {
    name: "",
    base_url: "https://",
    api_key: "",
    description: "",
    location: "",
    tags: "",
    verify_tls: true,
    enabled: true,
    backup_interval_hours: "",
    backup_retention: "",
    backup_transport: "auto",
    ssh_host: "",
    ssh_port: "22",
    ssh_username: "",
    ssh_password: "",
    ssh_private_key: "",
    clear_ssh_credentials: false,
  };
}

export function NodeFormModal({
  node,
  onClose,
  onSaved,
}: {
  node?: NodeSummary | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<FormState>(() => {
    if (node) {
      return {
        name: node.name,
        base_url: node.base_url,
        api_key: "",
        description: node.description || "",
        location: node.location || "",
        tags: (node.tags || []).join(", "),
        verify_tls: node.verify_tls,
        enabled: node.enabled,
        backup_interval_hours:
          node.backup_interval_hours === null || node.backup_interval_hours === undefined
            ? ""
            : String(node.backup_interval_hours),
        backup_retention:
          node.backup_retention === null || node.backup_retention === undefined
            ? ""
            : String(node.backup_retention),
        backup_transport: node.backup_transport || "auto",
        ssh_host: node.ssh_host || "",
        ssh_port: String(node.ssh_port || 22),
        ssh_username: node.ssh_username || "",
        ssh_password: "",
        ssh_private_key: "",
        clear_ssh_credentials: false,
      };
    }
    return emptyForm();
  });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const set = <K extends keyof FormState>(key: K, value: FormState[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  function buildPayload(): Record<string, any> {
    const payload: Record<string, any> = {
      name: form.name.trim(),
      base_url: form.base_url.trim(),
      description: form.description || null,
      location: form.location || null,
      tags: form.tags
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      verify_tls: form.verify_tls,
      enabled: form.enabled,
      backup_interval_hours:
        form.backup_interval_hours === "" ? null : Number(form.backup_interval_hours),
      backup_retention: form.backup_retention === "" ? null : Number(form.backup_retention),
      backup_transport: form.backup_transport,
      ssh_host: form.ssh_host || null,
      ssh_port: Number(form.ssh_port || 22),
      ssh_username: form.ssh_username || null,
    };
    if (form.api_key) payload.api_key = form.api_key;
    if (form.ssh_password) payload.ssh_password = form.ssh_password;
    if (form.ssh_private_key) payload.ssh_private_key = form.ssh_private_key;
    if (form.clear_ssh_credentials && node) {
      payload.ssh_password = "";
      payload.ssh_private_key = "";
    }
    return payload;
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = buildPayload();
      if (node) await Api.updateNode(node.id, payload);
      else await Api.createNode(payload);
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
      title={node ? t("editNode") : t("addNode")}
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" form="node-form" disabled={busy}>
            {t("save")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <form id="node-form" onSubmit={submit}>
        <div className="form-grid">
          <div className="field">
            <label>{t("name")}</label>
            <input value={form.name} onChange={(e) => set("name", e.target.value)} required />
          </div>
          <div className="field">
            <label>{t("baseUrl")}</label>
            <input
              value={form.base_url}
              onChange={(e) => set("base_url", e.target.value)}
              placeholder="https://pfsense.example.com"
              required
            />
          </div>
          <div className="field">
            <label>{t("apiKey")}</label>
            <input
              type="password"
              value={form.api_key}
              onChange={(e) => set("api_key", e.target.value)}
              required={!node}
              autoComplete="off"
              placeholder={node ? "••••••••" : ""}
            />
            {node && <div className="hint">{t("apiKeyHint")}</div>}
          </div>
          <div className="field">
            <label>{t("location")}</label>
            <input value={form.location} onChange={(e) => set("location", e.target.value)} />
          </div>
          <div className="field full">
            <label>{t("description")}</label>
            <input
              value={form.description}
              onChange={(e) => set("description", e.target.value)}
            />
          </div>
          <div className="field full">
            <label>{t("tags")}</label>
            <input value={form.tags} onChange={(e) => set("tags", e.target.value)} />
          </div>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={form.verify_tls}
              onChange={(e) => set("verify_tls", e.target.checked)}
            />
            {t("verifyTls")}
          </label>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => set("enabled", e.target.checked)}
            />
            {t("enabled")}
          </label>
        </div>

        <h3 style={{ margin: "18px 0 10px", fontSize: 13.5 }}>{t("backupSettings")}</h3>
        <div className="form-grid">
          <div className="field">
            <label>{t("backupInterval")}</label>
            <input
              type="number"
              min={0}
              value={form.backup_interval_hours}
              onChange={(e) => set("backup_interval_hours", e.target.value)}
              placeholder="24"
            />
          </div>
          <div className="field">
            <label>{t("backupRetention")}</label>
            <input
              type="number"
              min={0}
              value={form.backup_retention}
              onChange={(e) => set("backup_retention", e.target.value)}
              placeholder="30"
            />
          </div>
          <div className="field">
            <label>{t("backupTransport")}</label>
            <select
              value={form.backup_transport}
              onChange={(e) => set("backup_transport", e.target.value)}
            >
              <option value="auto">{t("transportAuto")}</option>
              <option value="api">{t("transportApi")}</option>
              <option value="ssh">{t("transportSsh")}</option>
            </select>
          </div>
          <div className="field">
            <label>{t("sshHost")}</label>
            <input
              value={form.ssh_host}
              onChange={(e) => set("ssh_host", e.target.value)}
              placeholder="pfsense.example.com"
            />
          </div>
          <div className="field">
            <label>{t("sshPort")}</label>
            <input
              type="number"
              min={1}
              max={65535}
              value={form.ssh_port}
              onChange={(e) => set("ssh_port", e.target.value)}
            />
          </div>
          <div className="field">
            <label>{t("sshUsername")}</label>
            <input
              value={form.ssh_username}
              onChange={(e) => set("ssh_username", e.target.value)}
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label>{t("sshPassword")}</label>
            <input
              type="password"
              value={form.ssh_password}
              onChange={(e) => set("ssh_password", e.target.value)}
              autoComplete="new-password"
            />
          </div>
          <div className="field">
            <label>{t("sshPrivateKey")}</label>
            <textarea
              value={form.ssh_private_key}
              onChange={(e) => set("ssh_private_key", e.target.value)}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            />
            <div className="hint">{t("sshHint")}</div>
          </div>
          {node?.ssh_configured && (
            <label className="checkbox" style={{ gridColumn: "1 / -1" }}>
              <input
                type="checkbox"
                checked={form.clear_ssh_credentials}
                onChange={(e) => set("clear_ssh_credentials", e.target.checked)}
              />
              {t("clearSshCredentials")}
            </label>
          )}
        </div>
      </form>
    </Modal>
  );
}

export function NodesPage({
  role,
  navigate,
}: {
  role: Role;
  navigate: (route: string, nodeId?: number) => void;
}) {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync<NodeSummary[]>(() => Api.nodes(), []);
  const [modal, setModal] = useState<{ node?: NodeSummary | null } | null>(null);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const canWrite = role === "admin" || role === "operator";
  const isAdmin = role === "admin";

  async function testNode(node: NodeSummary) {
    setBusyId(node.id);
    setMessage(null);
    try {
      const result = await Api.testNode(node.id);
      setMessage(
        result.ok
          ? { kind: "success", text: `${node.name}: ${result.platform} ${result.version}` }
          : { kind: "error", text: `${node.name}: ${result.error}` }
      );
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function pollNode(node: NodeSummary) {
    setBusyId(node.id);
    setMessage(null);
    try {
      const result = await Api.pollNode(node.id);
      setMessage({
        kind: result.status === "online" ? "success" : "error",
        text:
          result.status === "online"
            ? `${node.name}: ${t("online")}`
            : `${node.name}: ${result.last_error || t("offline")}`,
      });
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function remove(node: NodeSummary) {
    try {
      await Api.deleteNode(node.id);
      setMessage({ kind: "success", text: t("deleted") });
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">
          {data ? `${data.length} ${t("nodes").toLowerCase()}` : ""}
        </div>
        <div className="row-actions">
          <button className="btn" onClick={reload} disabled={loading}>
            {t("refresh")}
          </button>
          {canWrite && (
            <button className="btn btn-primary" onClick={() => setModal({})}>
              + {t("addNode")}
            </button>
          )}
        </div>
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {error && <Banner kind="error">{error}</Banner>}
      {loading && !data && <div className="empty">{t("loading")}</div>}
      {data && (
        <>
          <div className="card">
            <div className="card-title">{t("nodes")}</div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("node")}</th>
                    <th>URL</th>
                    <th>{t("status")}</th>
                    <th>{t("lastError")}</th>
                    <th>{t("lastSeen")}</th>
                    <th>{t("backups")}</th>
                    <th>{t("actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.map((n) => (
                    <tr key={n.id}>
                      <td>
                        <span className="clickable" onClick={() => navigate("node", n.id)}>
                          {n.name}
                        </span>
                        {!n.enabled && (
                          <span className="badge badge-gray" style={{ marginLeft: 6 }}>
                            off
                          </span>
                        )}
                      </td>
                      <td className="mono small">{n.base_url}</td>
                      <td>
                        <StatusPill status={n.status} />
                      </td>
                      <td className="small muted" style={{ maxWidth: 240, wordBreak: "break-word" }}>
                        {n.last_error || "—"}
                      </td>
                      <td className="small muted">
                        {n.last_seen ? fmtDate(n.last_seen, lang) : t("never")}
                      </td>
                      <td className="small muted">
                        {n.last_backup_at ? fmtDate(n.last_backup_at, lang) : "—"}
                      </td>
                      <td>
                        <div className="row-actions">
                          {canWrite && (
                            <>
                              <button
                                className="btn btn-sm"
                                disabled={busyId === n.id}
                                onClick={() => testNode(n)}
                              >
                                {t("testConnection")}
                              </button>
                              <button
                                className="btn btn-sm"
                                disabled={busyId === n.id}
                                onClick={() => pollNode(n)}
                              >
                                {t("pollNow")}
                              </button>
                              <button className="btn btn-sm" onClick={() => setModal({ node: n })}>
                                {t("edit")}
                              </button>
                            </>
                          )}
                          {isAdmin && (
                            <button
                              className="btn btn-sm btn-danger"
                              onClick={() =>
                                confirm(`${t("deleteNodeConfirm")} (${n.name})`, () => remove(n))
                              }
                            >
                              {t("delete")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
      {modal && (
        <NodeFormModal node={modal.node} onClose={() => setModal(null)} onSaved={reload} />
      )}
      {confirmElement}
    </div>
  );
}
