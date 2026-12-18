import { useState } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type { Role } from "../types";
import { Banner, fmtBytes, fmtDate, useAsync } from "../ui";

const STATUS_KEYS = [
  "verified",
  "pending_apply",
  "drifted",
  "missing",
  "still_present",
  "error",
  "stale",
];

const STATUS_CLASS: Record<string, string> = {
  verified: "badge-green",
  pending_apply: "badge-amber",
  drifted: "badge-amber",
  missing: "badge-red",
  still_present: "badge-red",
  error: "badge-red",
  stale: "badge-gray",
};

const OBJECT_TYPES = ["central_rule", "central_alias", "local_rule", "local_alias"];

export function VerificationPage({ role }: { role: Role }) {
  const { t, lang } = useI18n();
  const canWrite = role === "admin" || role === "operator";
  const [statusFilter, setStatusFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);

  const summaryQ = useAsync<any>(() => Api.verificationSummary(), []);
  const query = [
    statusFilter ? `status=${encodeURIComponent(statusFilter)}` : "",
    typeFilter ? `object_type=${encodeURIComponent(typeFilter)}` : "",
  ]
    .filter(Boolean)
    .join("&");
  const resultsQ = useAsync<any[]>(() => Api.verificationResults(query), [statusFilter, typeFilter]);

  async function run(nodeId?: number) {
    if (!canWrite) return;
    setBusy(nodeId ? `node-${nodeId}` : "all");
    setMessage(null);
    try {
      const result = await Api.runVerification(nodeId ? { node_id: nodeId } : {});
      setMessage({
        kind: result.ok ? "success" : "error",
        text: `${t("verificationCompleted")}: ${t("checked")} ${result.checked}, ${t("errors")} ${result.errors}`,
      });
      summaryQ.reload();
      resultsQ.reload();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof ApiError ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  }

  const summary = summaryQ.data;
  const results: any[] = resultsQ.data || [];
  const statuses: Record<string, number> = summary?.statuses || {};
  const runtime = summary?.runtime || {};
  const latency = summary?.sync_to_verified_ms || {};

  return (
    <div>
      <div className="toolbar">
        <div className="small muted">{t("verificationHint")}</div>
        <div className="row-actions">
          <button
            className="btn btn-sm"
            onClick={() => {
              summaryQ.reload();
              resultsQ.reload();
            }}
            disabled={summaryQ.loading || resultsQ.loading}
          >
            {t("refresh")}
          </button>
          {canWrite && (
            <button className="btn btn-sm btn-primary" onClick={() => run()} disabled={busy !== null}>
              {busy === "all" ? t("loading") : t("runVerification")}
            </button>
          )}
        </div>
      </div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      {(summaryQ.error || resultsQ.error) && (
        <Banner kind="error">{summaryQ.error || resultsQ.error}</Banner>
      )}
      {!summary ? (
        <div className="empty">{t("loading")}</div>
      ) : (
        <>
          <div className="grid-stats">
            <div className="stat blue">
              <div className="stat-value">{summary.checked_coverage_percent}%</div>
              <div className="stat-label">{t("checkedCoverage")}</div>
            </div>
            <div className="stat green">
              <div className="stat-value">{summary.success_rate_percent}%</div>
              <div className="stat-label">{t("verificationSuccessRate")}</div>
            </div>
            <div className="stat green">
              <div className="stat-value">{statuses.verified ?? 0}</div>
              <div className="stat-label">{t("status_verified")}</div>
            </div>
            <div className="stat amber">
              <div className="stat-value">{statuses.pending_apply ?? 0}</div>
              <div className="stat-label">{t("status_pending_apply")}</div>
            </div>
            <div className="stat amber">
              <div className="stat-value">{statuses.drifted ?? 0}</div>
              <div className="stat-label">{t("status_drifted")}</div>
            </div>
            <div className="stat red">
              <div className="stat-value">{statuses.missing ?? 0}</div>
              <div className="stat-label">{t("status_missing")}</div>
            </div>
            <div className="stat red">
              <div className="stat-value">{statuses.error ?? 0}</div>
              <div className="stat-label">{t("status_error")}</div>
            </div>
            <div className="stat">
              <div className="stat-value">{statuses.stale ?? 0}</div>
              <div className="stat-label">{t("status_stale")}</div>
            </div>
          </div>
          <div className="grid-3" style={{ marginTop: 14 }}>
            <div className="card">
              <div className="card-title">{t("verificationTotals")}</div>
              <div className="kv">
                <div className="k">{t("totalPolicies")}</div>
                <div>{summary.total}</div>
                <div className="k">{t("checked")}</div>
                <div>{summary.fresh_checked}</div>
                <div className="k">{t("driftEvents24h")}</div>
                <div>{summary.drift_events_24h}</div>
                <div className="k">{t("manualRuns24h")}</div>
                <div>{summary.manual_runs_24h}</div>
                <div className="k">{t("staleAfter")}</div>
                <div>{summary.stale_after_seconds} {t("secondsShort")}</div>
              </div>
            </div>
            <div className="card">
              <div className="card-title">{t("syncToVerified")}</div>
              <div className="kv">
                <div className="k">p50</div>
                <div>{latency.p50 !== null && latency.p50 !== undefined ? `${latency.p50} ms` : "—"}</div>
                <div className="k">p95</div>
                <div>{latency.p95 !== null && latency.p95 !== undefined ? `${latency.p95} ms` : "—"}</div>
                <div className="k">{t("samples")}</div>
                <div>{latency.samples ?? 0}</div>
              </div>
            </div>
            <div className="card">
              <div className="card-title">{t("runtimeEvidence")}</div>
              <div className="kv">
                <div className="k">{t("loggedTrackers")}</div>
                <div>{runtime.logged_trackers ?? 0}</div>
                <div className="k">{t("withHits")}</div>
                <div>{runtime.with_hits ?? 0}</div>
                <div className="k">{t("totalHits")}</div>
                <div>{runtime.total_hits ?? 0}</div>
                <div className="k">{t("totalTraffic")}</div>
                <div>{fmtBytes(runtime.total_bytes ?? 0)}</div>
              </div>
            </div>
          </div>
          <div className="card" style={{ marginTop: 14 }}>
            <div className="card-title">{t("nodesVerification")}</div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("node")}</th>
                    <th>{t("totalPolicies")}</th>
                    <th>{t("status_verified")}</th>
                    <th>{t("status_pending_apply")}</th>
                    <th>{t("status_drifted")}</th>
                    <th>{t("status_missing")}</th>
                    <th>{t("status_error")}</th>
                    <th>{t("status_stale")}</th>
                    <th>{t("verifiedPercent")}</th>
                    <th>{t("lastChecked")}</th>
                    {canWrite && <th />}
                  </tr>
                </thead>
                <tbody>
                  {(summary.nodes || []).map((n: any) => (
                    <tr key={n.node_id}>
                      <td>{n.node_name}</td>
                      <td>{n.total}</td>
                      <td className="mono">{n.verified}</td>
                      <td className="mono">{n.pending_apply}</td>
                      <td className="mono">{n.drifted}</td>
                      <td className="mono">{n.missing}</td>
                      <td className="mono">{n.error}</td>
                      <td className="mono">{n.stale}</td>
                      <td>{n.verified_percent}%</td>
                      <td className="small muted">{n.last_checked_at ? fmtDate(n.last_checked_at, lang) : "—"}</td>
                      {canWrite && (
                        <td>
                          <button
                            className="btn btn-sm"
                            onClick={() => run(n.node_id)}
                            disabled={busy !== null}
                          >
                            {busy === `node-${n.node_id}` ? t("loading") : t("checkNow")}
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
      <div className="card" style={{ marginTop: 14 }}>
        <div className="card-title">
          <span>{t("policyObjects")}</span>
          <div className="row-actions">
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              style={{ background: "var(--bg-2)", color: "var(--text)", border: "1px solid var(--border)", borderRadius: 6, padding: "4px 8px" }}
            >
              <option value="">{t("allTypes")}</option>
              {OBJECT_TYPES.map((type) => (
                <option key={type} value={type}>{t(`type_${type}`)}</option>
              ))}
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              style={{ background: "var(--bg-2)", color: "var(--text)", border: "1px solid var(--border)", borderRadius: 6, padding: "4px 8px" }}
            >
              <option value="">{t("allStatuses")}</option>
              {STATUS_KEYS.map((status) => (
                <option key={status} value={status}>{t(`status_${status}`)}</option>
              ))}
            </select>
          </div>
        </div>
        {resultsQ.loading && !resultsQ.data ? (
          <div className="empty">{t("loading")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("node")}</th>
                  <th>{t("objectType")}</th>
                  <th>{t("name")}</th>
                  <th>{t("status")}</th>
                  <th>{t("appliedLabel")}</th>
                  <th>{t("lastChecked")}</th>
                  <th>{t("auditDetails")}</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r: any) => (
                  <tr key={r.id}>
                    <td>{r.node_name}</td>
                    <td className="small">{t(`type_${r.object_type}`)}</td>
                    <td>
                      <b>{r.name}</b>
                      <div className="small muted mono">{r.object_key}</div>
                    </td>
                    <td>
                      <span className={`badge ${STATUS_CLASS[r.status] || "badge-gray"}`}>
                        {t(`status_${r.status}`)}
                      </span>
                    </td>
                    <td>{r.applied === true ? "✓" : r.applied === false ? "—" : "?"}</td>
                    <td className="small muted">{r.checked_at ? fmtDate(r.checked_at, lang) : "—"}</td>
                    <td className="small" style={{ maxWidth: 420, wordBreak: "break-word" }}>
                      {r.error && <div style={{ color: "var(--red)" }}>{r.error}</div>}
                      {r.diff && Object.keys(r.diff).length > 0 && (
                        <div className="mono small">
                          {Object.entries(r.diff).map(([key, value]: [string, any]) => (
                            <div key={key}>
                              {key}: {JSON.stringify(value.expected)} → {JSON.stringify(value.actual)}
                            </div>
                          ))}
                        </div>
                      )}
                      {!r.error && (!r.diff || Object.keys(r.diff).length === 0) && "—"}
                    </td>
                  </tr>
                ))}
                {results.length === 0 && (
                  <tr>
                    <td colSpan={7}><div className="empty">{t("noRows")}</div></td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
