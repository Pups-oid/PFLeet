import { useI18n } from "../i18n";
import type { NodeSummary } from "../types";

export function NodeSelector({
  nodes,
  selected,
  onChange,
}: {
  nodes: NodeSummary[];
  selected: number[];
  onChange: (selected: number[]) => void;
}) {
  const { t } = useI18n();
  const allSelected = nodes.length > 0 && selected.length === nodes.length;

  function toggleAll() {
    onChange(allSelected ? [] : nodes.map((n) => n.id));
  }

  function toggle(id: number) {
    onChange(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  }

  return (
    <div className="field">
      <label>{t("selectNodes")}</label>
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: 8,
          border: "1px solid var(--border)",
          borderRadius: 8,
          padding: "8px 10px",
          background: "var(--bg-2)",
        }}
      >
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
          <input type="checkbox" checked={allSelected} onChange={toggleAll} />
          <b>{t("allNodes")}</b>
        </label>
        {nodes.map((node) => (
          <label
            key={node.id}
            style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5 }}
          >
            <input
              type="checkbox"
              checked={selected.includes(node.id)}
              onChange={() => toggle(node.id)}
            />
            {node.name}
          </label>
        ))}
        {nodes.length === 0 && <span className="small muted">{t("noRows")}</span>}
      </div>
    </div>
  );
}
