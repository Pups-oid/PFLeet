import { Api } from "../api";
import { useI18n } from "../i18n";
import type { HygieneFinding, HygieneReport } from "../types";
import { Banner, useAsync } from "../ui";

export function FindingsTable({ findings }: { findings: HygieneFinding[] }) {
  const { t } = useI18n();
  if (!findings.length) return <div className="empty">{t("noFindings")}</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("severity")}</th>
            <th>{t("object")}</th>
            <th>{t("finding")}</th>
            <th>{t("recommendation")}</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f, i) => (
            <tr key={`${f.code}-${f.object_id ?? i}-${i}`}>
              <td>
                <span
                  className={`badge ${
                    f.severity === "critical"
                      ? "badge-red"
                      : f.severity === "warning"
                      ? "badge-amber"
                      : "badge-blue"
                  }`}
                >
                  {t(f.severity)}
                </span>
              </td>
              <td className="small">
                <span className="badge badge-gray">{f.object_type}</span>
                {f.object_id !== null && f.object_id !== undefined && (
                  <span className="mono muted"> #{f.object_id}</span>
                )}
                {f.object_name && <div className="muted">{f.object_name}</div>}
              </td>
              <td style={{ maxWidth: 380 }}>
                <div className="alert-title">{f.title}</div>
                <div className="alert-msg">{f.message}</div>
                <div className="small muted mono">{f.code}</div>
              </td>
              <td className="small" style={{ maxWidth: 360 }}>{f.recommendation}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function NodeHygieneTab({ nodeId }: { nodeId: number }) {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync<HygieneReport>(
    () => Api.hygieneNode(nodeId),
    [nodeId]
  );
  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error) return <Banner kind="error">{error}</Banner>;
  if (!data) return null;
  return (
    <div>
      <div className="toolbar">
        <div className="small">
          <span className="badge badge-red">critical: {data.counts.critical}</span>{" "}
          <span className="badge badge-amber">warning: {data.counts.warning}</span>{" "}
          <span className="badge badge-blue">info: {data.counts.info}</span>
        </div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      <div className="card">
        <FindingsTable findings={data.findings || []} />
      </div>
    </div>
  );
}

export function HygienePage() {
  const { t } = useI18n();
  const { data, loading, error, reload } = useAsync<any>(() => Api.hygieneSummary(), []);
  if (loading && !data) return <div className="empty">{t("loading")}</div>;
  if (error) return <Banner kind="error">{error}</Banner>;
  if (!data) return null;
  const nodes: HygieneReport[] = data.nodes || [];
  return (
    <div>
      <div className="grid-stats">
        <div className="stat blue">
          <div className="stat-value">{data.score}</div>
          <div className="stat-label">{t("hygieneScore")}</div>
        </div>
        <div className="stat red">
          <div className="stat-value">{data.totals?.critical ?? 0}</div>
          <div className="stat-label">{t("critical")}</div>
        </div>
        <div className="stat amber">
          <div className="stat-value">{data.totals?.warning ?? 0}</div>
          <div className="stat-label">{t("warning")}</div>
        </div>
        <div className="stat">
          <div className="stat-value">{data.totals?.info ?? 0}</div>
          <div className="stat-label">{t("info")}</div>
        </div>
      </div>
      <div className="toolbar">
        <div className="small muted">{t("hygieneHint")}</div>
        <button className="btn btn-sm" onClick={reload} disabled={loading}>
          {t("refresh")}
        </button>
      </div>
      {nodes.map((node) => (
        <div className="card" key={node.node_id} style={{ marginBottom: 14 }}>
          <div className="card-title">
            <span>{node.node_name}</span>
            <span className="small">
              <span className="badge badge-red">{node.counts.critical}</span>{" "}
              <span className="badge badge-amber">{node.counts.warning}</span>{" "}
              <span className="badge badge-blue">{node.counts.info}</span>
            </span>
          </div>
          {node.error && <Banner kind="info">{node.error}</Banner>}
          <FindingsTable findings={node.findings || []} />
        </div>
      ))}
      {nodes.length === 0 && <div className="empty">{t("noRows")}</div>}
    </div>
  );
}
