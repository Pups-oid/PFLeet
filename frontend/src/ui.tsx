import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { useI18n } from "./i18n";

export function fmtDate(iso: string | null | undefined, lang = "ru"): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(lang === "ru" ? "ru-RU" : "en-US", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function fmtBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = n / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(1)} ${units[idx]}`;
}

export function fmtNum(n: number | null | undefined, digits = 0): string {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  return n.toFixed(digits);
}

export function useAsync<T>(
  loader: () => Promise<T>,
  deps: unknown[]
): { data: T | null; loading: boolean; error: string | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    loaderRef
      .current()
      .then((result) => {
        if (!cancelled) setData(result);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((v) => v + 1), []);
  return { data, loading, error, reload };
}

export function Modal({
  title,
  onClose,
  children,
  footer,
  wide,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal${wide ? " wide" : ""}`}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button className="btn btn-sm btn-ghost" onClick={onClose}>
            ✕
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function useConfirm() {
  const { t } = useI18n();
  const [state, setState] = useState<{
    title?: string;
    message: string;
    onConfirm: () => void;
    confirmLabel: string;
    danger: boolean;
  } | null>(null);
  const confirm = (
    message: string,
    onConfirm: () => void,
    options?: string | { title?: string; confirmLabel?: string; danger?: boolean }
  ) => {
    const opts = typeof options === "string" ? { title: options } : options || {};
    setState({
      title: opts.title,
      message,
      onConfirm,
      confirmLabel: opts.confirmLabel || t("yesDelete"),
      danger: opts.danger !== undefined ? opts.danger : true,
    });
  };
  const element = state ? (
    <Modal
      title={state.title || t("confirmTitle")}
      onClose={() => setState(null)}
      footer={
        <>
          <button className="btn" onClick={() => setState(null)}>
            {t("cancel")}
          </button>
          <button
            className={`btn ${state.danger ? "btn-danger" : "btn-primary"}`}
            onClick={() => {
              const action = state.onConfirm;
              setState(null);
              action();
            }}
          >
            {state.confirmLabel}
          </button>
        </>
      }
    >
      <p style={{ margin: 0 }}>{state.message}</p>
    </Modal>
  ) : null;
  return { confirm, confirmElement: element };
}

export function Banner({
  kind = "info",
  children,
}: {
  kind?: "info" | "success" | "error";
  children: ReactNode;
}) {
  return <div className={`banner banner-${kind}`}>{children}</div>;
}

export function StatusPill({ status }: { status: string }) {
  const { t } = useI18n();
  const cls = status === "online" ? "badge-green" : status === "offline" ? "badge-red" : "badge-gray";
  return (
    <span className={`badge ${cls}`}>
      <span className={`dot ${status}`} />
      {t(status)}
    </span>
  );
}

export function Progress({ value }: { value: number | null | undefined }) {
  const v = Math.max(0, Math.min(100, value ?? 0));
  const cls = v >= 90 ? "danger" : v >= 75 ? "warn" : "";
  return (
    <div className="progress">
      <div className={`progress-bar ${cls}`} style={{ width: `${v}%` }} />
    </div>
  );
}

export function Sparkline({
  values,
  color = "#38bdf8",
  max = 100,
}: {
  values: number[];
  color?: string;
  max?: number;
}) {
  if (!values.length) return <div className="empty">—</div>;
  const w = 400;
  const h = 80;
  const step = values.length > 1 ? w / (values.length - 1) : w;
  const points = values
    .map((v, i) => {
      const x = i * step;
      const y = h - (Math.max(0, Math.min(max, v)) / max) * (h - 8) - 4;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <svg className="sparkline" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none">
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="2"
        vectorEffect="non-scaling-stroke"
        points={points}
      />
    </svg>
  );
}

export function DiffView({ unified }: { unified: string }) {
  const { t } = useI18n();
  if (!unified || !unified.trim()) {
    return <div className="empty">{t("noDiff")}</div>;
  }
  return (
    <div className="diff">
      {unified.split("\n").map((line, i) => {
        let cls = "";
        if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")) cls = "meta";
        else if (line.startsWith("@@")) cls = "hunk";
        else if (line.startsWith("+")) cls = "add";
        else if (line.startsWith("-")) cls = "del";
        return (
          <div key={i} className={cls}>
            {line || " "}
          </div>
        );
      })}
    </div>
  );
}
