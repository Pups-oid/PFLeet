import { useState } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { BackupInfo, Role } from "../types";
import { Banner, DiffView, Modal, fmtBytes, fmtDate, useAsync, useConfirm } from "../ui";

function downloadText(filename: string, content: string) {
  const blob = new Blob([content], { type: "application/xml" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function BackupDiffModal({
  backup,
  backups,
  onClose,
}: {
  backup: BackupInfo;
  backups: BackupInfo[];
  onClose: () => void;
}) {
  const { t, lang } = useI18n();
  const [against, setAgainst] = useState<number | null>(backup.previous_id ?? null);
  const { data, loading, error } = useAsync(
    () => Api.backupDiff(backup.id, against),
    [backup.id, against]
  );
  const options = backups.filter((b) => b.id !== backup.id && b.node_id === backup.node_id);
  return (
    <Modal title={`${t("diffTitle")} — ${backup.node_name || ""} #${backup.id}`} onClose={onClose} wide>
      <div className="toolbar">
        <div className="small muted">
          {t("against")}:{" "}
          <select
            value={against ?? ""}
            onChange={(e) => setAgainst(e.target.value ? Number(e.target.value) : null)}
            style={{
              background: "var(--bg-2)",
              border: "1px solid var(--border)",
              borderRadius: 6,
              padding: "4px 8px",
              color: "var(--text)",
            }}
          >
            <option value="">{t("previous")}</option>
            {options.map((b) => (
              <option key={b.id} value={b.id}>
                #{b.id} — {fmtDate(b.created_at, lang)}
              </option>
            ))}
          </select>
        </div>
        {data && !data.identical && (
          <div className="small">
            <span className="badge badge-green">
              +{data.added} {t("addedLines")}
            </span>{" "}
            <span className="badge badge-red">
              -{data.removed} {t("removedLines")}
            </span>
          </div>
        )}
      </div>
      {error && <Banner kind="error">{error}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : data ? (
        <>
          {data.identical ? (
            <Banner kind="info">{t("noDiff")}</Banner>
          ) : null}
          <DiffView unified={data.unified} />
        </>
      ) : null}
    </Modal>
  );
}

export function BackupsTable({
  backups,
  canWrite,
  onChanged,
}: {
  backups: BackupInfo[];
  canWrite: boolean;
  onChanged: () => void;
}) {
  const { t, lang } = useI18n();
  const [diffFor, setDiffFor] = useState<BackupInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { confirm, confirmElement } = useConfirm();

  async function download(backup: BackupInfo) {
    try {
      const text = await Api.backupContent(backup.id);
      const name = `config-${(backup.node_name || `node-${backup.node_id}`).replace(/\s+/g, "-")}-${backup.id}.xml`;
      downloadText(name, text);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    }
  }

  async function remove(backup: BackupInfo) {
    try {
      await Api.deleteBackup(backup.id);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    }
  }

  if (!backups.length) return <div className="empty">{t("noRows")}</div>;
  return (
    <>
      {error && <Banner kind="error">{error}</Banner>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>{t("node")}</th>
              <th>{t("date")}</th>
              <th>{t("version")}</th>
              <th>{t("size")}</th>
              <th>{t("backupSource")}</th>
              <th>SHA-256</th>
              <th>{t("actions")}</th>
            </tr>
          </thead>
          <tbody>
            {backups.map((b) => (
              <tr key={b.id}>
                <td className="mono muted">{b.id}</td>
                <td>{b.node_name}</td>
                <td>{fmtDate(b.created_at, lang)}</td>
                <td className="mono">{b.version || "—"}</td>
                <td>{fmtBytes(b.size_bytes)}</td>
                <td>
                  <span className="badge badge-blue">{b.source}</span>
                </td>
                <td className="mono small muted" title={b.sha256}>
                  {b.sha256.slice(0, 12)}…
                </td>
                <td>
                  <div className="row-actions">
                    {canWrite && (
                      <>
                        <button className="btn btn-sm" onClick={() => setDiffFor(b)}>
                          {t("viewDiff")}
                        </button>
                        <button className="btn btn-sm" onClick={() => download(b)}>
                          {t("download")}
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={() => confirm(`${t("delete")} #${b.id}?`, () => remove(b))}
                        >
                          {t("delete")}
                        </button>
                      </>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {diffFor && (
        <BackupDiffModal backup={diffFor} backups={backups} onClose={() => setDiffFor(null)} />
      )}
      {confirmElement}
    </>
  );
}

export function BackupsPanel({ nodeId, canWrite }: { nodeId: number; canWrite: boolean }) {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync(() => Api.nodeBackups(nodeId), [nodeId]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "success" | "error" | "info"; text: string } | null>(
    null
  );

  async function createBackup() {
    setBusy(true);
    setMessage(null);
    try {
      const result = await Api.createBackup(nodeId);
      setMessage({
        kind: result.created ? "success" : "info",
        text: result.created ? t("backupCreated") : t("backupUnchanged"),
      });
      reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{data ? `${data.length} ${t("backups").toLowerCase()}` : ""}</div>
        <div className="row-actions">
          <button className="btn btn-sm" onClick={reload} disabled={loading}>
            {t("refresh")}
          </button>
          {canWrite && (
            <button className="btn btn-sm btn-primary" onClick={createBackup} disabled={busy}>
              {busy ? t("loading") : t("createBackupNow")}
            </button>
          )}
        </div>
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {error && <Banner kind="error">{error}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <BackupsTable backups={data || []} canWrite={canWrite} onChanged={reload} />
      )}
    </div>
  );
}

export function BackupsPage({ role }: { role: Role }) {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync(() => Api.backups(), []);
  const canWrite = role === "admin" || role === "operator";
  return (
    <div>
      <div className="toolbar">
        <div className="muted small">{data ? `${data.length} ${t("backups").toLowerCase()}` : ""}</div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      {error && <Banner kind="error">{error}</Banner>}
      {loading && !data ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <BackupsTable backups={data || []} canWrite={canWrite} onChanged={reload} />
      )}
    </div>
  );
}
