import { useState, type FormEvent } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { AuditEntry, Role, User } from "../types";
import { Banner, Modal, fmtDate, useAsync, useConfirm } from "../ui";

/* ------------------------------------------------------------------ audit */

export function AuditPage() {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync<AuditEntry[]>(
    () => Api.audit("?limit=300"),
    []
  );
  const entries: AuditEntry[] = data || [];
  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{entries.length}</div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      {error && <Banner kind="error">{error}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("date")}</th>
                  <th>{t("user")}</th>
                  <th>{t("auditAction")}</th>
                  <th>{t("node")}</th>
                  <th>{t("auditDetails")}</th>
                  <th>{t("ipAddress")}</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.id}>
                    <td className="small muted" style={{ whiteSpace: "nowrap" }}>
                      {fmtDate(e.created_at, lang)}
                    </td>
                    <td>{e.username}</td>
                    <td>
                      <span className="badge badge-blue mono">{e.action}</span>
                    </td>
                    <td className="mono muted">{e.node_id ?? "—"}</td>
                    <td className="small" style={{ maxWidth: 480, wordBreak: "break-word" }}>
                      {e.details || "—"}
                    </td>
                    <td className="mono small muted">{e.ip_address || "—"}</td>
                  </tr>
                ))}
                {entries.length === 0 && (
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
    </div>
  );
}

/* ------------------------------------------------------------------ users */

interface UserForm {
  username: string;
  password: string;
  email: string;
  role: Role;
  is_active: boolean;
}

function UserModal({
  user,
  onClose,
  onSaved,
}: {
  user?: User;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const [form, setForm] = useState<UserForm>(() => ({
    username: user?.username || "",
    password: "",
    email: user?.email || "",
    role: (user?.role as Role) || "viewer",
    is_active: user?.is_active ?? true,
  }));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof UserForm>(key: K, value: UserForm[K]) =>
    setForm((f) => ({ ...f, [key]: value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (user) {
        const payload: Record<string, any> = {
          email: form.email || null,
          role: form.role,
          is_active: form.is_active,
        };
        if (form.password) payload.password = form.password;
        await Api.updateUser(user.id, payload);
      } else {
        await Api.createUser({
          username: form.username.trim(),
          password: form.password,
          email: form.email || null,
          role: form.role,
          is_active: form.is_active,
        });
      }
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
      title={user ? t("editUser") : t("addUser")}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" form="user-form" disabled={busy}>
            {t("save")}
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <form id="user-form" onSubmit={submit}>
        <div className="form-grid">
          <div className="field">
            <label>{t("username")}</label>
            <input
              value={form.username}
              onChange={(e) => set("username", e.target.value)}
              disabled={Boolean(user)}
              required
            />
          </div>
          <div className="field">
            <label>{t("password")}</label>
            <input
              type="password"
              value={form.password}
              onChange={(e) => set("password", e.target.value)}
              required={!user}
              minLength={8}
              autoComplete="new-password"
            />
          </div>
          <div className="field">
            <label>{t("email")}</label>
            <input value={form.email} onChange={(e) => set("email", e.target.value)} />
          </div>
          <div className="field">
            <label>{t("role")}</label>
            <select
              value={form.role}
              onChange={(e) => set("role", e.target.value as Role)}
            >
              <option value="admin">{t("role_admin")}</option>
              <option value="operator">{t("role_operator")}</option>
              <option value="viewer">{t("role_viewer")}</option>
            </select>
          </div>
          <label className="checkbox" style={{ gridColumn: "1 / -1" }}>
            <input
              type="checkbox"
              checked={form.is_active}
              onChange={(e) => set("is_active", e.target.checked)}
            />
            {t("activeUser")}
          </label>
        </div>
      </form>
    </Modal>
  );
}

export function UsersPage({ currentUser }: { currentUser: User }) {
  const { t, lang } = useI18n();
  const { data, loading, error, reload } = useAsync<User[]>(() => Api.users(), []);
  const [modal, setModal] = useState<{ user?: User } | null>(null);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const { confirm, confirmElement } = useConfirm();
  const users: User[] = data || [];

  async function remove(user: User) {
    try {
      await Api.deleteUser(user.id);
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{users.length}</div>
        <div className="row-actions">
          <button className="btn btn-sm" onClick={reload} disabled={loading}>
            {t("refresh")}
          </button>
          <button className="btn btn-sm btn-primary" onClick={() => setModal({})}>
            + {t("addUser")}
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
                  <th>{t("username")}</th>
                  <th>{t("email")}</th>
                  <th>{t("role")}</th>
                  <th>{t("status")}</th>
                  <th>{t("createdAt")}</th>
                  <th>{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <b>{u.username}</b>
                      {u.id === currentUser.id && (
                        <span className="badge badge-blue" style={{ marginLeft: 6 }}>
                          me
                        </span>
                      )}
                    </td>
                    <td className="small muted">{u.email || "—"}</td>
                    <td>
                      <span
                        className={`badge ${
                          u.role === "admin"
                            ? "badge-purple"
                            : u.role === "operator"
                            ? "badge-blue"
                            : "badge-gray"
                        }`}
                      >
                        {t(`role_${u.role}`)}
                      </span>
                    </td>
                    <td>
                      {u.is_active ? (
                        <span className="badge badge-green">{t("activeUser")}</span>
                      ) : (
                        <span className="badge badge-gray">{t("disabled")}</span>
                      )}
                    </td>
                    <td className="small muted">{fmtDate(u.created_at, lang)}</td>
                    <td>
                      <div className="row-actions">
                        <button className="btn btn-sm" onClick={() => setModal({ user: u })}>
                          {t("edit")}
                        </button>
                        {u.id !== currentUser.id && (
                          <button
                            className="btn btn-sm btn-danger"
                            onClick={() => confirm(t("deleteUserConfirm"), () => remove(u))}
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
      )}
      {modal && (
        <UserModal user={modal.user} onClose={() => setModal(null)} onSaved={reload} />
      )}
      {confirmElement}
    </div>
  );
}

/* ------------------------------------------------------------------ settings */

export function SettingsPage() {
  const { t } = useI18n();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      await Api.changePassword(currentPassword, newPassword);
      setMessage({ kind: "success", text: t("passwordChanged") });
      setCurrentPassword("");
      setNewPassword("");
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ maxWidth: 420 }}>
      <div className="card">
        <div className="card-title">{t("changePassword")}</div>
        {message && <Banner kind={message.kind}>{message.text}</Banner>}
        <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="field">
            <label>{t("currentPassword")}</label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
              autoComplete="current-password"
            />
          </div>
          <div className="field">
            <label>{t("newPassword")}</label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              minLength={8}
              required
              autoComplete="new-password"
            />
          </div>
          <button className="btn btn-primary" disabled={busy}>
            {t("save")}
          </button>
        </form>
      </div>
    </div>
  );
}
