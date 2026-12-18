import { useEffect, useState } from "react";
import { Api, ApiError } from "../api";
import { useI18n } from "../i18n";
import type {
  NodeSummary,
  PackageDeployment,
  PackageProfile,
  Role,
  SyncResult,
} from "../types";
import { Banner, fmtDate, useAsync, useConfirm } from "../ui";
import { NodeSelector } from "./NodeSelector";

function resultText(results: SyncResult[]): string {
  return results
    .map((r) => `${r.node_name}: ${r.ok ? (r.action ? r.action : "ok") : r.error || "error"}`)
    .join("; ");
}

function ProfileCard({
  profile,
  nodes,
  selected,
  isAdmin,
  onDone,
}: {
  profile: PackageProfile;
  nodes: NodeSummary[];
  selected: number[];
  isAdmin: boolean;
  onDone: () => void;
}) {
  const { t, lang } = useI18n();
  const [values, setValues] = useState<Record<string, any>>(() => {
    const init: Record<string, any> = {};
    for (const field of profile.fields) init[field.key] = field.default;
    return init;
  });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "success" | "error"; text: string } | null>(null);
  const label = (field: any) => (lang === "en" ? field.label_en : field.label_ru);
  const optLabel = (opt: any) => (lang === "en" ? opt.label_en : opt.label_ru);

  async function apply(ensureInstalled: boolean) {
    if (!isAdmin || selected.length === 0) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await Api.configurePackages({
        profile_id: profile.id,
        config: values,
        node_ids: selected,
        ensure_installed: ensureInstalled,
      });
      const allOk = result.results.every((r: SyncResult) => r.ok);
      setMessage({
        kind: allOk ? "success" : "error",
        text: resultText(result.results),
      });
      onDone();
    } catch (err) {
      setMessage({
        kind: "error",
        text: err instanceof ApiError ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="card-title">
        <span>{profile.title}</span>
        <span className="small muted">{profile.package_patterns.join(", ")}</span>
      </div>
      <div className="small muted" style={{ marginBottom: 10 }}>{profile.description}</div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      <div className="form-grid">
        {profile.fields.map((field) => (
          <div className="field" key={field.key}>
            <label>
              {label(field)}
              {field.required && " *"}
            </label>
            {field.type === "boolean" ? (
              <label className="checkbox" style={{ paddingTop: 4 }}>
                <input
                  type="checkbox"
                  checked={Boolean(values[field.key])}
                  onChange={(e) => setValues((v) => ({ ...v, [field.key]: e.target.checked }))}
                />
                {label(field)}
              </label>
            ) : field.type === "select" ? (
              <select
                value={String(values[field.key] ?? "")}
                onChange={(e) => setValues((v) => ({ ...v, [field.key]: e.target.value }))}
              >
                {(field.options || []).map((opt) => (
                  <option key={opt.value} value={opt.value}>{optLabel(opt)}</option>
                ))}
              </select>
            ) : (
              <input
                type={field.type === "number" ? "number" : "text"}
                value={String(values[field.key] ?? "")}
                placeholder={field.placeholder || ""}
                onChange={(e) =>
                  setValues((v) => ({
                    ...v,
                    [field.key]:
                      field.type === "number" ? Number(e.target.value) : e.target.value,
                  }))
                }
              />
            )}
          </div>
        ))}
      </div>
      {isAdmin && (
        <div className="row-actions" style={{ marginTop: 12 }}>
          <button className="btn btn-primary" disabled={busy || selected.length === 0} onClick={() => apply(true)}>
            {t("installAndConfigure")}
          </button>
          <button className="btn" disabled={busy || selected.length === 0} onClick={() => apply(false)}>
            {t("configureOnly")}
          </button>
        </div>
      )}
    </div>
  );
}

export function PackagesPage({ role }: { role: Role }) {
  const { t, lang } = useI18n();
  const isAdmin = role === "admin";
  const nodesQ = useAsync<NodeSummary[]>(() => Api.nodes(), []);
  const profilesQ = useAsync<{ profiles: PackageProfile[] }>(() => Api.packageProfiles(), []);
  const catalogQ = useAsync<any>(() => Api.packageCatalog(), []);
  const deploymentsQ = useAsync<PackageDeployment[]>(() => Api.packageDeployments(), []);
  const [selected, setSelected] = useState<number[]>([]);
  const [packageName, setPackageName] = useState("");
  const [message, setMessage] = useState<{ kind: "success" | "error" | "info"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const { confirm, confirmElement } = useConfirm();

  const nodes = nodesQ.data || [];
  useEffect(() => {
    if (nodes.length && selected.length === 0) setSelected(nodes.map((n) => n.id));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes.length]);

  function reloadAll() {
    catalogQ.reload();
    deploymentsQ.reload();
    nodesQ.reload();
  }

  async function changePackage(remove: boolean) {
    if (!packageName.trim() || selected.length === 0) return;
    setBusy(true);
    setMessage(null);
    try {
      const data = { package_name: packageName.trim(), node_ids: selected };
      const result = remove
        ? await Api.removePackages(data)
        : await Api.installPackages(data);
      const allOk = result.results.every((r: SyncResult) => r.ok);
      setMessage({
        kind: allOk ? "success" : "error",
        text: result.results
          .map((r: any) => `${r.node_name}: ${r.ok ? r.package : r.error}`)
          .join("; "),
      });
      if (allOk) setPackageName("");
      reloadAll();
    } catch (err) {
      setMessage({ kind: "error", text: err instanceof ApiError ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  const catalog = catalogQ.data;
  const catalogNodes: { node_id: number; node_name: string; error: string | null }[] = catalog?.nodes || [];
  const packages: any[] = catalog?.packages || [];
  const profiles = profilesQ.data?.profiles || [];
  const deployments = deploymentsQ.data || [];

  return (
    <div>
      {message && <Banner kind={message.kind}>{message.text}</Banner>}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">{t("selectNodes")}</div>
        <NodeSelector nodes={nodes} selected={selected} onChange={setSelected} />
      </div>
      {isAdmin && (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="card-title">{t("packageActions")}</div>
          <div className="toolbar" style={{ marginBottom: 0 }}>
            <div className="field" style={{ flex: 1, minWidth: 240 }}>
              <input
                value={packageName}
                onChange={(e) => setPackageName(e.target.value)}
                placeholder="pfSense-pkg-..."
              />
            </div>
            <div className="row-actions">
              <button
                className="btn btn-primary"
                disabled={busy || !packageName.trim() || selected.length === 0}
                onClick={() => changePackage(false)}
              >
                {t("installPackage")}
              </button>
              <button
                className="btn btn-danger"
                disabled={busy || !packageName.trim() || selected.length === 0}
                onClick={() =>
                  confirm(
                    `${t("removePackageConfirm")} ${packageName.trim()} (${selected.length})?`,
                    () => changePackage(true)
                  )
                }
              >
                {t("remove")}
              </button>
            </div>
          </div>
        </div>
      )}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-title">
          <span>{t("packageCatalogHint")}</span>
          <button className="btn btn-sm" onClick={reloadAll} disabled={catalogQ.loading}>
            {t("refresh")}
          </button>
        </div>
        {catalogQ.error && <Banner kind="error">{catalogQ.error}</Banner>}
        {catalogQ.loading && !catalog ? (
          <div className="empty">{t("loading")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("packageName")}</th>
                  <th>{t("description")}</th>
                  {catalogNodes.map((n) => (
                    <th key={n.node_id}>{n.node_name}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {packages.map((pkg) => (
                  <tr key={pkg.name}>
                    <td className="mono small">{pkg.name}</td>
                    <td className="small">{pkg.descr}</td>
                    {catalogNodes.map((cn) => {
                      const st = pkg.nodes?.[String(cn.node_id)];
                      return (
                        <td key={cn.node_id} className="small">
                          {!st ? (
                            <span className="muted">{cn.error ? "—" : "—"}</span>
                          ) : st.installed ? (
                            <span className={`badge ${st.update_available ? "badge-amber" : "badge-green"}`}>
                              {st.installed_version || "installed"}
                              {st.update_available ? ` → ${st.latest_version}` : ""}
                            </span>
                          ) : st.available ? (
                            <span className="badge badge-gray">{t("notInstalled")}</span>
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                      );
                    })}
                  </tr>
                ))}
                {packages.length === 0 && (
                  <tr>
                    <td colSpan={2 + catalogNodes.length}>
                      <div className="empty">{t("noRows")}</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <h2 style={{ fontSize: 15, margin: "18px 0 10px" }}>{t("packageProfiles")}</h2>
      {profiles.map((profile) => (
        <ProfileCard
          key={profile.id}
          profile={profile}
          nodes={nodes}
          selected={selected}
          isAdmin={isAdmin}
          onDone={reloadAll}
        />
      ))}

      <div className="card">
        <div className="card-title">{t("deployments")}</div>
        {deployments.length === 0 ? (
          <div className="empty">{t("noRows")}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("node")}</th>
                  <th>{t("profile")}</th>
                  <th>{t("package")}</th>
                  <th>{t("status")}</th>
                  <th>{t("config")}</th>
                  <th>{t("appliedAt")}</th>
                </tr>
              </thead>
              <tbody>
                {deployments.map((d) => (
                  <tr key={d.id}>
                    <td>{d.node_name}</td>
                    <td className="mono small">{d.profile_id}</td>
                    <td className="mono small">{d.package_name || "—"}</td>
                    <td>
                      <span className={`badge ${d.status === "applied" ? "badge-green" : "badge-red"}`}>
                        {d.status}
                      </span>
                      {d.last_error && <div className="small" style={{ color: "var(--red)" }}>{d.last_error}</div>}
                    </td>
                    <td className="mono small">{JSON.stringify(d.config)}</td>
                    <td className="small muted">
                      {d.applied_at ? fmtDate(d.applied_at, lang) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {confirmElement}
    </div>
  );
}
