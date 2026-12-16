import { useState, type FormEvent } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { AlertInfo, ChannelInfo, Role } from "../types";
import { Banner, Modal, fmtDate, useAsync, useConfirm } from "../ui";

/* ------------------------------------------------------------------ alerts */

export function AlertsPage({ role }: { role: Role }) {
  const { t, lang } = useI18n();
  const [status, setStatus] = useState<"active" | "resolved" | "all">("active");
  const { data, loading, error, reload } = useAsync<AlertInfo[]>(
    () => Api.alerts(status === "all" ? "" : `status=${status}`),
    [status]
  );
  const [actionError, setActionError] = useState<string | null>(null);
  const canWrite = role === "admin" || role === "operator";

  async function resolve(id: number) {
    setActionError(null);
    try {
      await Api.resolveAlert(id);
      reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  const alerts: AlertInfo[] = data || [];
  return (
    <div>
      <div className="toolbar">
        <div className="lang-switch">
          {(["active", "resolved", "all"] as const).map((key) => (
            <button
              key={key}
              className={status === key ? "active" : ""}
              onClick={() => setStatus(key)}
            >
              {t(key)}
            </button>
          ))}
        </div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      {(error || actionError) && <Banner kind="error">{error || actionError}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("severity")}</th>
                  <th>{t("alertType")}</th>
                  <th>{t("node")}</th>
                  <th>{t("description")}</th>
                  <th>{t("createdAt")}</th>
                  <th>{t("status")}</th>
                  <th>{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td>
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
                    </td>
                    <td className="mono small">{a.type}</td>
                    <td>{a.node_name}</td>
                    <td style={{ maxWidth: 420 }}>
                      <div className="alert-title">{a.title}</div>
                      <div className="alert-msg">{a.message}</div>
                      {a.notification_error && (
                        <div className="alert-msg" style={{ color: "var(--red)" }}>
                          {a.notification_error}
                        </div>
                      )}
                    </td>
                    <td className="small muted">{fmtDate(a.created_at, lang)}</td>
                    <td>
                      {a.status === "active" ? (
                        <span className="badge badge-amber">{t("active")}</span>
                      ) : (
                        <span className="badge badge-gray">{t("resolved")}</span>
                      )}
                    </td>
                    <td>
                      {canWrite && a.status === "active" && (
                        <button className="btn btn-sm" onClick={() => resolve(a.id)}>
                          {t("resolve")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
                {alerts.length === 0 && (
                  <tr>
                    <td colSpan={7}>
                      <div className="empty">{t("noRows")}</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ channels */

interface ChannelForm {
  name: string;
  type: string;
  enabled: boolean;
  events: string[];
  url: string;
  headers: string;
  bot_token: string;
  chat_id: string;
  host: string;
  port: string;
  username: string;
  password: string;
  from_addr: string;
  to_addrs: string;
  use_tls: boolean;
  use_ssl: boolean;
}

function channelToForm(channel?: ChannelInfo): ChannelForm {
  const cfg = channel?.config || {};
  return {
    name: channel?.name || "",
    type: channel?.type || "webhook",
    enabled: channel?.enabled ?? true,
    events: channel?.events || ["alert.created", "alert.resolved"],
    url: cfg.url || "",
    headers: cfg.headers ? JSON.stringify(cfg.headers, null, 2) : "",
    bot_token: "",
    chat_id: cfg.chat_id || "",
    host: cfg.host || "",
    port: cfg.port ? String(cfg.port) : "25",
    username: cfg.username || "",
    password: "",
    from_addr: cfg.from_addr || "",
    to_addrs: Array.isArray(cfg.to_addrs) ? cfg.to_addrs.join(", ") : "",
    use_tls: cfg.use_tls ?? true,
    use_ssl: cfg.use_ssl ?? false,
  };
}

function ChannelModal({
  channel,
  onClose,
  onSaved,
}: {
  channel?: ChannelInfo;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<ChannelForm>(() => channelToForm(channel));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof ChannelForm>(key: K, value: ChannelForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  function toggleEvent(event: string) {
    setForm((f) => ({
      ...f,
      events: f.events.includes(event)
        ? f.events.filter((e) => e !== event)
        : [...f.events, event],
    }));
  }

  function buildConfig(): Record<string, any> {
    if (form.type === "webhook") {
      const cfg: Record<string, any> = { url: form.url.trim() };
      if (form.headers.trim()) {
        try {
          cfg.headers = JSON.parse(form.headers);
        } catch {
          throw new Error("Headers: некорректный JSON");
        }
      }
      return cfg;
    }
    if (form.type === "telegram") {
      const cfg: Record<string, any> = { chat_id: form.chat_id.trim() };
      if (form.bot_token.trim()) cfg.bot_token = form.bot_token.trim();
      return cfg;
    }
    const cfg: Record<string, any> = {
      host: form.host.trim(),
      port: Number(form.port || 25),
      username: form.username,
      from_addr: form.from_addr.trim(),
      to_addrs: form.to_addrs
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      use_tls: form.use_tls,
      use_ssl: form.use_ssl,
    };
    if (form.password) cfg.password = form.password;
    return cfg;
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      let config: Record<string, any>;
      try {
        config = buildConfig();
      } catch (err) {
        throw new Error(err instanceof Error ? err.message : String(err));
      }
      const payload: Record<string, any> = {
        name: form.name.trim(),
        type: form.type,
        enabled: form.enabled,
        events: form.events,
        config,
      };
      if (channel) await Api.updateChannel(channel.id, payload);
      else await Api.createChannel(payload);
      onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError || err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={channel ? t("editChannel") : t("addChannel")}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" form="channel-form" disabled={busy}>
            {t("save")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      {channel && <Banner kind="info">{t("channelSecretsHint")}</Banner>}
      <form id="channel-form" onSubmit={submit}>
        <div className="form-grid">
          <div className="field">
            <label>{t("channelName")}</label>
            <input value={form.name} onChange={(e) => set("name", e.target.value)} required />
          </div>
          <div className="field">
            <label>{t("channelType")}</label>
            <select
              value={form.type}
              onChange={(e) => set("type", e.target.value)}
              disabled={Boolean(channel)}
            >
              <option value="webhook">webhook</option>
              <option value="telegram">telegram</option>
              <option value="email">email</option>
            </select>
          </div>
          <div className="field full">
            <label>{t("events")}</label>
            <label className="checkbox" style={{ paddingTop: 4 }}>
              <input
                type="checkbox"
                checked={form.events.includes("alert.created")}
                onChange={() => toggleEvent("alert.created")}
              />
              {t("eventAlertCreated")}
            </label>
            <label className="checkbox" style={{ paddingTop: 4 }}>
              <input
                type="checkbox"
                checked={form.events.includes("alert.resolved")}
                onChange={() => toggleEvent("alert.resolved")}
              />
              {t("eventAlertResolved")}
            </label>
          </div>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => set("enabled", e.target.checked)}
            />
            {t("enabled")}
          </label>
        </div>
        <div className="form-grid" style={{ marginTop: 12 }}>
          {form.type === "webhook" && (
            <>
              <div className="field full">
                <label>{t("webhookUrl")}</label>
                <input
                  value={form.url}
                  onChange={(e) => set("url", e.target.value)}
                  placeholder="https://hooks.example.com/pfleet"
                  required
                />
              </div>
              <div className="field full">
                <label>{t("webhookHeaders")}</label>
                <textarea value={form.headers} onChange={(e) => set("headers", e.target.value)} />
              </div>
            </>
          )}
          {form.type === "telegram" && (
            <>
              <div className="field">
                <label>{t("botToken")}</label>
                <input
                  type="password"
                  value={form.bot_token}
                  onChange={(e) => set("bot_token", e.target.value)}
                  required={!channel}
                  placeholder={channel ? "••••••••" : ""}
                />
              </div>
              <div className="field">
                <label>{t("chatId")}</label>
                <input
                  value={form.chat_id}
                  onChange={(e) => set("chat_id", e.target.value)}
                  required
                />
              </div>
            </>
          )}
          {form.type === "email" && (
            <>
              <div className="field">
                <label>{t("smtpHost")}</label>
                <input
                  value={form.host}
                  onChange={(e) => set("host", e.target.value)}
                  required
                />
              </div>
              <div className="field">
                <label>{t("smtpPort")}</label>
                <input
                  type="number"
                  value={form.port}
                  onChange={(e) => set("port", e.target.value)}
                />
              </div>
              <div className="field">
                <label>{t("smtpUser")}</label>
                <input value={form.username} onChange={(e) => set("username", e.target.value)} />
              </div>
              <div className="field">
                <label>{t("smtpPassword")}</label>
                <input
                  type="password"
                  value={form.password}
                  onChange={(e) => set("password", e.target.value)}
                  placeholder={channel ? "••••••••" : ""}
                />
              </div>
              <div className="field">
                <label>{t("fromAddr")}</label>
                <input
                  value={form.from_addr}
                  onChange={(e) => set("from_addr", e.target.value)}
                />
              </div>
              <div className="field">
                <label>{t("toAddrs")}</label>
                <input
                  value={form.to_addrs}
                  onChange={(e) => set("to_addrs", e.target.value)}
                  required
                />
              </div>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={form.use_tls}
                  onChange={(e) => set("use_tls", e.target.checked)}
                />
                STARTTLS
              </label>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={form.use_ssl}
                  onChange={(e) => set("use_ssl", e.target.checked)}
                />
                SMTPS (SSL)
              </label>
            </>
          )}
        </div>
      </form>
    </Modal>
  );
}

export function ChannelsPage() {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync<ChannelInfo[]>(() => Api.channels(), []);
  const [modal, setModal] = useState<{ channel?: ChannelInfo } | null>(null);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const channels: ChannelInfo[] = data || [];

  async function remove(channel: ChannelInfo) {
    try {
      await Api.deleteChannel(channel.id);
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  async function test(channel: ChannelInfo) {
    setMessage(null);
    try {
      const result = await Api.testChannel(channel.id);
      setMessage(
        result.ok
          ? { kind: "success", text: `${t("testSent")} (${channel.name})` }
          : { kind: "error", text: `${t("testFailed")}: ${result.error}` }
      );
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{channels.length}</div>
        <div className="row-actions">
          <button className="btn btn-sm" onClick={reload} disabled={loading}>
            {t("refresh")}
          </button>
          <button className="btn btn-sm btn-primary" onClick={() => setModal({})}>
            + {t("addChannel")}
          </button>
        </div>
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {error && <Banner kind="error">{error}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("channelName")}</th>
                  <th>{t("channelType")}</th>
                  <th>{t("events")}</th>
                  <th>{t("status")}</th>
                  <th>{t("createdAt")}</th>
                  <th>{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {channels.map((c) => (
                  <tr key={c.id}>
                    <td>{c.name}</td>
                    <td>
                      <span className="badge badge-blue">{c.type}</span>
                    </td>
                    <td className="small mono">{c.events.join(", ")}</td>
                    <td>
                      {c.enabled ? (
                        <span className="badge badge-green">{t("enabled")}</span>
                      ) : (
                        <span className="badge badge-gray">{t("disabled")}</span>
                      )}
                    </td>
                    <td className="small muted">{fmtDate(c.created_at, lang)}</td>
                    <td>
                      <div className="row-actions">
                        <button className="btn btn-sm" onClick={() => test(c)}>
                          {t("testChannel")}
                        </button>
                        <button className="btn btn-sm" onClick={() => setModal({ channel: c })}>
                          {t("edit")}
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={() => confirm(t("deleteChannelConfirm"), () => remove(c))}
                        >
                          {t("delete")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {channels.length === 0 && (
                  <tr>
                    <td colSpan={6}>
                      <div className="empty">{t("noRows")}</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {modal && (
        <ChannelModal
          channel={modal.channel}
          onClose={() => setModal(null)}
          onSaved={reload}
        />
      )}
      {confirmElement}
    </div>
  );
}
