import { useEffect, useRef, useState } from "react";
import { Api, ApiError } from "../api";
import type { Role } from "../types";
import { Banner, fmtDate } from "../ui";

type Msg = { kind: "success" | "error" | "info"; text: string } | null;

const STEP_LABELS: Record<string, string> = {
  pending: "ожидает",
  running: "выполняется",
  ok: "готово",
  error: "ошибка",
  skipped: "пропущено",
  rolled_back: "откачено",
};

const STEP_COLORS: Record<string, string> = {
  pending: "badge-gray",
  running: "badge-blue",
  ok: "badge-green",
  error: "badge-red",
  skipped: "badge-gray",
  rolled_back: "badge-amber",
};

const CHECK_COLORS: Record<string, string> = {
  pass: "badge-green",
  fail: "badge-red",
  warn: "badge-amber",
};

const SESSION_COLORS: Record<string, string> = {
  created: "badge-gray",
  discovered: "badge-blue",
  running: "badge-blue",
  awaiting_confirm: "badge-amber",
  completed: "badge-green",
  acceptance_failed: "badge-red",
  rolled_back: "badge-amber",
  rollback_failed: "badge-red",
  failed: "badge-red",
};

function slugHostname(name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
  return (slug || "pfsense").slice(0, 63);
}

function nextMgmtInterface(interfaces: any[]): string {
  const existing = new Set(interfaces.map((c) => String(c.if)));
  for (let i = 1; i < 100; i += 1) {
    if (!existing.has(`opt${i}`)) return `opt${i}`;
  }
  return "opt1";
}

function defaultConfig(
  session: any,
  options: any
): any {
  const d = session.discovery || {};
  const discovered: any[] = d.interfaces || [];
  const interfaces = discovered.map((c) => {
    let type = "none";
    let ip_cidr = "";
    if (c.typev4 === "static" && c.ipaddr) {
      type = "static";
      ip_cidr = `${c.ipaddr}/${c.subnet || 24}`;
    } else if (c.typev4 === "dhcp" || c.enable) {
      type = c.enable ? (c.typev4 === "dhcp" ? "dhcp" : c.ipaddr ? "static" : "none") : "none";
    }
    return {
      interface: c.if,
      type,
      ip_cidr,
      gateway: c.gateway || "",
      descr: c.descr || "",
      ifname: c.ifname || c.if,
      link: c.status || "",
    };
  });
  const free = discovered.find((c) => !c.enable && String(c.if).startsWith("opt")) ||
    discovered[discovered.length - 1] || discovered[0];
  const mgmtIf = nextMgmtInterface(discovered);
  const firstDhcp = (d.dhcp_servers || [])[0] || {};
  const sd = d.system_dns || {};
  const dr = d.dns_resolver || {};
  const builtin: Record<string, boolean> = {};
  for (const item of options?.builtin_rules || []) builtin[item.key] = !!item.default;
  return {
    pfsense_hostname: slugHostname(session.node_name),
    domain: d.domain || "home.arpa",
    interfaces,
    mgmt_vlan: {
      enabled: true,
      parent_if: free?.ifname || free?.if || "",
      tag: 30,
      ip_cidr: "10.99.30.1/24",
      gateway: "",
      descr: "MGMT VLAN 30",
    },
    mgmt_interface_preview: mgmtIf,
    dhcp: {
      enabled: true,
      interface: firstDhcp.interface || "lan",
      range_from: firstDhcp.range_from || "192.168.1.100",
      range_to: firstDhcp.range_to || "192.168.1.200",
      gateway: firstDhcp.gateway || "192.168.1.1",
      domain: firstDhcp.domain || d.domain || "home.arpa",
      dnsserver: (firstDhcp.dnsserver || []).join(", "),
      defaultleasetime: firstDhcp.defaultleasetime || 86400,
      maxleasetime: firstDhcp.maxleasetime || 86400,
    },
    baseline_rules: builtin,
    system_dns: {
      dnsserver: (sd.dnsserver || []).join(", "),
      dnsallowoverride: sd.dnsallowoverride !== false,
      dnslocalhost: sd.dnslocalhost || "auto",
    },
    dns_resolver: {
      enable: dr.enable !== false,
      dnssec: dr.dnssec !== false,
      forwarding: !!dr.forwarding,
    },
    central_rule_ids: (options?.central_rules || []).filter((r: any) => r.default).map((r: any) => r.id),
    central_alias_ids: (options?.central_aliases || []).filter((a: any) => a.default).map((a: any) => a.id),
    rollback_seconds: session.rollback_seconds || 300,
  };
}

export function ProvisioningPage({ role }: { role: Role }) {
  const [options, setOptions] = useState<any | null>(null);
  const [sessions, setSessions] = useState<any[]>([]);
  const [session, setSession] = useState<any | null>(null);
  const [config, setConfig] = useState<any | null>(null);
  const [showForm, setShowForm] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<Msg>(null);
  const [now, setNow] = useState(Date.now());
  const pollRef = useRef<number | null>(null);

  // create form
  const [mode, setMode] = useState<"mock" | "real">("mock");
  const [nodeName, setNodeName] = useState("");
  const [host, setHost] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshUser, setSshUser] = useState("admin");
  const [sshPassword, setSshPassword] = useState("");
  const [pfrestUrl, setPfrestUrl] = useState("");
  const [verifyTls, setVerifyTls] = useState(false);
  const [rollbackSeconds, setRollbackSeconds] = useState("300");

  const isAdmin = role === "admin";

  async function refreshSessions() {
    try {
      const list = await Api.provisioningSessions();
      setSessions(list);
    } catch (err) {
      setMsg({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    }
  }

  useEffect(() => {
    if (!isAdmin) return;
    Api.provisioningOptions().then(setOptions).catch((err) => {
      setMsg({ kind: "error", text: err instanceof ApiError ? err.message : String(err) });
    });
    refreshSessions();
  }, [isAdmin]);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  // Poll active session status (timer rollback happens server-side).
  useEffect(() => {
    if (!session || !["running", "awaiting_confirm"].includes(session.status)) {
      if (pollRef.current) window.clearTimeout(pollRef.current);
      return;
    }
    pollRef.current = window.setTimeout(async () => {
      try {
        const fresh = await Api.provisioningSession(session.id);
        setSession(fresh);
        if (fresh.status !== session.status) refreshSessions();
      } catch {
        /* ignore transient poll errors */
      }
    }, 1500);
    return () => {
      if (pollRef.current) window.clearTimeout(pollRef.current);
    };
  }, [session, now, isAdmin]);

  const deadlineMs = session?.rollback_deadline ? new Date(session.rollback_deadline).getTime() : null;
  const remaining = deadlineMs ? Math.max(0, Math.floor((deadlineMs - now) / 1000)) : null;

  if (!isAdmin) {
    return (
      <div>
        <Banner kind="error">Инициализация узлов доступна только администратору.</Banner>
      </div>
    );
  }

  function selectSession(s: any) {
    setSession(s);
    setConfig(s.status === "discovered" ? defaultConfig(s, options) : null);
    setShowForm(false);
    setMsg(null);
  }

  async function createAndDiscover() {
    setMsg(null);
    if (!nodeName.trim()) {
      setMsg({ kind: "error", text: "Обязательно укажите имя узла" });
      return;
    }
    setBusy("create");
    try {
      const body: any = {
        mode,
        node_name: nodeName.trim(),
        rollback_seconds: Number(rollbackSeconds) || 300,
      };
      if (mode === "real") {
        body.host = host.trim();
        body.ssh_port = Number(sshPort) || 22;
        body.ssh_username = sshUser.trim() || "admin";
        body.ssh_password = sshPassword;
        body.pfrest_url = pfrestUrl.trim() || undefined;
        body.verify_tls = verifyTls;
      }
      const created = await Api.createProvisioningSession(body);
      const discovered = await Api.discoverProvisioningSession(created.id);
      setSession(discovered);
      setConfig(defaultConfig(discovered, options));
      setShowForm(false);
      setMsg({
        kind: "success",
        text: `Узел найден: pfSense ${discovered.discovery?.version || "?"}, интерфейсов: ${(discovered.discovery?.interfaces || []).length}. Проверьте параметры и запустите инициализацию.`,
      });
      refreshSessions();
    } catch (err) {
      setMsg({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  }

  async function reloadSession(id: number) {
    try {
      const fresh = await Api.provisioningSession(id);
      setSession(fresh);
      if (fresh.status === "discovered" && !config) setConfig(defaultConfig(fresh, options));
    } catch {
      /* ignore */
    }
  }

  async function execute() {
    if (!session || !config) return;
    setBusy("execute");
    setMsg(null);
    try {
      const payload = {
        ...config,
        interfaces: config.interfaces
          .filter((i: any) => i.type !== "none")
          .map((i: any) => ({
            interface: i.interface,
            type: i.type,
            ip_cidr: i.type === "static" ? i.ip_cidr : null,
            gateway: i.gateway || null,
            descr: i.descr || null,
          })),
        dhcp: {
          ...config.dhcp,
          dnsserver: String(config.dhcp.dnsserver || "")
            .split(",")
            .map((x: string) => x.trim())
            .filter(Boolean),
        },
        system_dns: {
          ...config.system_dns,
          dnsserver: String(config.system_dns?.dnsserver || "")
            .split(",")
            .map((x: string) => x.trim())
            .filter(Boolean),
        },
      };
      const updated = await Api.executeProvisioningSession(session.id, payload);
      setSession(updated);
      setMsg({
        kind: updated.status === "awaiting_confirm" ? "info" : "success",
        text:
          updated.status === "awaiting_confirm"
            ? "Сетевые настройки применены. Подтвердите, что узел доступен по новым адресам — иначе сработает таймер отката."
            : `Статус: ${updated.status}`,
      });
      refreshSessions();
    } catch (err) {
      setMsg({ kind: "error", text: err instanceof Error ? err.message : String(err) });
      await reloadSession(session.id);
      refreshSessions();
    } finally {
      setBusy(null);
    }
  }

  async function confirm() {
    if (!session) return;
    setBusy("confirm");
    setMsg(null);
    try {
      const updated = await Api.confirmProvisioningSession(session.id);
      setSession(updated);
      setMsg({
        kind: updated.status === "completed" ? "success" : "info",
        text: `Статус: ${updated.status}. Итог приёмки: ${updated.report?.overall || "—"}`,
      });
      refreshSessions();
    } catch (err) {
      setMsg({ kind: "error", text: err instanceof Error ? err.message : String(err) });
      await reloadSession(session.id);
      refreshSessions();
    } finally {
      setBusy(null);
    }
  }

  async function rollback() {
    if (!session) return;
    setBusy("rollback");
    setMsg(null);
    try {
      const updated = await Api.rollbackProvisioningSession(session.id);
      setSession(updated);
      setMsg({
        kind: updated.status === "rolled_back" ? "success" : "error",
        text:
          updated.status === "rolled_back"
            ? "Откат выполнен: узел удалён из Pfleet, конфигурация восстановлена из снимка."
            : `Откат: ${updated.status}${updated.last_error ? " — " + updated.last_error : ""}`,
      });
      refreshSessions();
    } catch (err) {
      setMsg({ kind: "error", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  }

  const setIface = (idx: number, patch: any) => {
    setConfig((c: any) => ({
      ...c,
      interfaces: c.interfaces.map((it: any, i: number) => (i === idx ? { ...it, ...patch } : it)),
    }));
  };
  const setVlan = (patch: any) => setConfig((c: any) => ({ ...c, mgmt_vlan: { ...c.mgmt_vlan, ...patch } }));
  const setDhcp = (patch: any) => setConfig((c: any) => ({ ...c, dhcp: { ...c.dhcp, ...patch } }));
  const setSystemDns = (patch: any) => setConfig((c: any) => ({ ...c, system_dns: { ...c.system_dns, ...patch } }));
  const setResolver = (patch: any) => setConfig((c: any) => ({ ...c, dns_resolver: { ...c.dns_resolver, ...patch } }));
  const toggleBaseline = (key: string) =>
    setConfig((c: any) => ({
      ...c,
      baseline_rules: { ...c.baseline_rules, [key]: !c.baseline_rules[key] },
    }));
  const toggleId = (field: "central_rule_ids" | "central_alias_ids", id: number) =>
    setConfig((c: any) => {
      const list: number[] = c[field] || [];
      return {
        ...c,
        [field]: list.includes(id) ? list.filter((x) => x !== id) : [...list, id],
      };
    });

  const totalSteps = session?.steps?.length || 0;
  const doneSteps = (session?.steps || []).filter((s: any) => ["ok", "skipped"].includes(s.status)).length;
  const credentials = session?.credentials || {};
  const report = session?.report;

  return (
    <div>
      {msg && (
        <div style={{ marginBottom: 12 }}>
          <Banner kind={msg.kind}>{msg.text}</Banner>
        </div>
      )}

      <div className="card" style={{ marginBottom: 14 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
          <div>
            <div className="card-title">Инициализация «голого» pfSense</div>
            <div className="small muted">
              Установка pfREST → API-ключ → смена пароля → имя узла → IP/VLAN → DHCP → правила → приёмка. Только администратор.
            </div>
          </div>
          <button
            className="btn btn-sm"
            onClick={() => {
              setShowForm(true);
              setSession(null);
              setConfig(null);
              setMsg(null);
            }}
          >
            + Новая сессия
          </button>
        </div>
      </div>

      {sessions.length > 0 && (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="card-title small">Сессии инициализации</div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Узел</th>
                  <th>Режим</th>
                  <th>Статус</th>
                  <th>Приёмка</th>
                  <th>Обновлена</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.id} className="clickable" onClick={() => selectSession(s)}>
                    <td>{s.id}</td>
                    <td>{s.node_name}</td>
                    <td>{s.mode === "mock" ? "mock (демо)" : "реальный"}</td>
                    <td>
                      <span className={`badge ${SESSION_COLORS[s.status] || "badge-gray"}`}>{s.status}</span>
                    </td>
                    <td>{s.report?.overall || "—"}</td>
                    <td>{fmtDate(s.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {showForm && !session && (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="card-title">1. Подключение и имя нового узла</div>
          <div className="form-grid">
            <div className="field">
              <label>Режим</label>
              <select value={mode} onChange={(e) => setMode(e.target.value as "mock" | "real")}>
                <option value="mock">Демо-стенд: «голый» виртуальный pfSense (mock)</option>
                <option value="real">Реальный pfSense по SSH (bootstrap)</option>
              </select>
              <div className="hint">
                Для реального узла заранее включите SSH в pfSense (System → Advanced → Admin Access) и используйте bootstrap-пользователя admin с временным паролем.
              </div>
            </div>
            <div className="field">
              <label>Имя узла в Pfleet *</label>
              <input
                value={nodeName}
                onChange={(e) => setNodeName(e.target.value)}
                placeholder="Например: Офис Москва / fw-office"
              />
              <div className="hint">Обязательное поле; должно быть уникальным.</div>
            </div>
            {mode === "real" && (
              <>
                <div className="field">
                  <label>SSH / IP адрес</label>
                  <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.1" />
                </div>
                <div className="field">
                  <label>SSH порт</label>
                  <input value={sshPort} onChange={(e) => setSshPort(e.target.value)} />
                </div>
                <div className="field">
                  <label>SSH пользователь</label>
                  <input value={sshUser} onChange={(e) => setSshUser(e.target.value)} placeholder="admin" />
                </div>
                <div className="field">
                  <label>Bootstrap-пароль (SSH и Basic API)</label>
                  <input type="password" value={sshPassword} onChange={(e) => setSshPassword(e.target.value)} />
                </div>
                <div className="field">
                  <label>URL pfREST (необязательно)</label>
                  <input value={pfrestUrl} onChange={(e) => setPfrestUrl(e.target.value)} placeholder="https://192.168.1.1" />
                </div>
                <label className="checkbox">
                  <input type="checkbox" checked={verifyTls} onChange={(e) => setVerifyTls(e.target.checked)} /> Проверять TLS-сертификат pfSense
                </label>
              </>
            )}
            <div className="field">
              <label>Таймер отката после сетевых изменений, сек</label>
              <input value={rollbackSeconds} onChange={(e) => setRollbackSeconds(e.target.value)} />
              <div className="hint">После применения IP/VLAN/DHCP администратор должен подтвердить доступность узла до истечения таймера.</div>
            </div>
          </div>
          <div style={{ marginTop: 12 }}>
            <button className="btn btn-primary" disabled={busy !== null} onClick={createAndDiscover}>
              {busy === "create" ? "Подключение…" : "Подключиться и обнаружить"}
            </button>
          </div>
        </div>
      )}

      {session && (
        <>
          <div className="card" style={{ marginBottom: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
              <div>
                <div className="card-title">
                  Сессия #{session.id}: {session.node_name}
                </div>
                <div className="small muted">
                  Режим: {session.mode === "mock" ? "mock (демо)" : "реальный pfSense"} · создана {fmtDate(session.created_at)} · автор {session.created_by || "—"}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <span className={`badge ${SESSION_COLORS[session.status] || "badge-gray"}`}>{session.status}</span>
                <span className="badge badge-gray">{doneSteps}/{totalSteps} шагов</span>
              </div>
            </div>
            {session.last_error && (
              <div style={{ marginTop: 10 }}>
                <Banner kind="error">{session.last_error}</Banner>
              </div>
            )}
          </div>

          <div className="card" style={{ marginBottom: 14 }}>
            <div className="card-title">Шаги инициализации</div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Шаг</th>
                    <th>Статус</th>
                    <th>Результат</th>
                  </tr>
                </thead>
                <tbody>
                  {(session.steps || []).map((s: any, idx: number) => (
                    <tr key={s.key}>
                      <td>{idx + 1}</td>
                      <td>{s.title || s.key}</td>
                      <td>
                        <span className={`badge ${STEP_COLORS[s.status] || "badge-gray"}`}>{STEP_LABELS[s.status] || s.status}</span>
                      </td>
                      <td className="small">{s.message || "—"}</td>
                    </tr>
                  ))}
                  {session.status === "awaiting_confirm" && (
                    <tr>
                      <td>{totalSteps + 1}</td>
                      <td>Подтверждение доступности (таймер отката)</td>
                      <td>
                        <span className="badge badge-amber">ожидает подтверждения</span>
                      </td>
                      <td>
                        Осталось: <b>{remaining ?? 0} с</b> из {session.rollback_seconds} с
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {session.status === "awaiting_confirm" && (
            <div className="card" style={{ marginBottom: 14, border: "1px solid rgba(245, 158, 11, 0.5)" }}>
              <div className="card-title">Сетевые настройки применены — подтвердите доступность</div>
              <div style={{ marginBottom: 12 }}>
                IP на интерфейсах, management VLAN и DHCP применены. Проверьте доступность pfSense по новым адресам (ping/WebGUI/SSH).
                После подтверждения будут раскатаны правила, создан бэкап, выполнена приёмка и узел станет активным в Pfleet.
              </div>
              <div style={{ marginBottom: 12 }}>
                <span className={`badge ${remaining && remaining > 30 ? "badge-amber" : "badge-red"}`}>
                  До автоматического отката: {remaining ?? 0} с
                </span>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button className="btn btn-primary" disabled={busy !== null} onClick={confirm}>
                  {busy === "confirm" ? "Применение правил и приёмка…" : "Узел доступен — подтвердить и продолжить"}
                </button>
                <button className="btn btn-danger" disabled={busy !== null} onClick={rollback}>
                  {busy === "rollback" ? "Откат…" : "Откатить сейчас"}
                </button>
              </div>
            </div>
          )}

          {session.status === "rolled_back" && (
            <div className="card" style={{ marginBottom: 14 }}>
              <Banner kind="info">
                Сессия откачена. Узел удалён из Pfleet, конфигурация mock-узла восстановлена из снимка. Сессию можно закрыть и начать новую.
              </Banner>
            </div>
          )}

          {session.status === "discovered" && config && (
            <>
              <div className="card" style={{ marginBottom: 14 }}>
                <div className="card-title">2. Имя pfSense и домен</div>
                <div className="form-grid">
                  <div className="field">
                    <label>Имя узла в Pfleet</label>
                    <input value={session.node_name} disabled />
                  </div>
                  <div className="field">
                    <label>Hostname pfSense</label>
                    <input
                      value={config.pfsense_hostname}
                      onChange={(e) => setConfig((c: any) => ({ ...c, pfsense_hostname: e.target.value }))}
                    />
                  </div>
                  <div className="field">
                    <label>Домен</label>
                    <input value={config.domain} onChange={(e) => setConfig((c: any) => ({ ...c, domain: e.target.value }))} />
                  </div>
                </div>
                <div className="small muted" style={{ marginTop: 8 }}>
                  Обнаружено: {session.discovery?.platform} {session.discovery?.version}, serial {session.discovery?.serial || "—"}, интерфейсов {(session.discovery?.interfaces || []).length}
                </div>
              </div>

              <div className="card" style={{ marginBottom: 14 }}>
                <div className="card-title">3. DNS самого pfSense</div>
                <div className="small muted" style={{ marginBottom: 8 }}>
                  Системные DNS-серверы (System → General Setup → DNS Servers) и параметры DNS Resolver (Unbound), который отвечает на запросы LAN/DHCP-клиентов.
                </div>
                <div className="form-grid">
                  <div className="field">
                    <label>DNS-серверы pfSense (через запятую)</label>
                    <input
                      value={config.system_dns.dnsserver}
                      onChange={(e) => setSystemDns({ dnsserver: e.target.value })}
                      placeholder="например: 1.1.1.1, 8.8.8.8"
                    />
                    <div className="hint">IPv4/IPv6. Можно оставить пустым, если резолвер работает как recursive и не требуется forwarding.</div>
                  </div>
                  <div className="field">
                    <label>Поведение разрешения DNS</label>
                    <select value={config.system_dns.dnslocalhost} onChange={(e) => setSystemDns({ dnslocalhost: e.target.value })}>
                      <option value="auto">Авто: локальный резолвер основным, удалённые DNS — резервными</option>
                      <option value="local">Только локальный резолвер (игнорировать удалённые DNS)</option>
                      <option value="remote">Только удалённые DNS-серверы (игнорировать локальный резолвер)</option>
                    </select>
                  </div>
                  <label className="checkbox">
                    <input type="checkbox" checked={config.system_dns.dnsallowoverride} onChange={(e) => setSystemDns({ dnsallowoverride: e.target.checked })} />
                    Разрешить переопределять DNS-серверы настройками DHCP от провайдера (WAN)
                  </label>
                </div>
                <div className="alert-title" style={{ margin: "12px 0 6px" }}>DNS Resolver (Unbound)</div>
                <div style={{ display: "flex", gap: 18, flexWrap: "wrap" }}>
                  <label className="checkbox" style={{ display: "inline-flex" }}>
                    <input type="checkbox" checked={config.dns_resolver.enable} onChange={(e) => setResolver({ enable: e.target.checked })} />
                    Включить DNS Resolver
                  </label>
                  <label className="checkbox" style={{ display: "inline-flex" }}>
                    <input type="checkbox" checked={config.dns_resolver.dnssec} onChange={(e) => setResolver({ dnssec: e.target.checked })} />
                    DNSSEC validation
                  </label>
                  <label className="checkbox" style={{ display: "inline-flex" }}>
                    <input type="checkbox" checked={config.dns_resolver.forwarding} onChange={(e) => setResolver({ forwarding: e.target.checked })} />
                    Forwarding mode (пересылать запросы на DNS-серверы pfSense выше)
                  </label>
                </div>
                <div className="hint" style={{ marginTop: 6 }}>
                  Режим «только удалённые DNS» и forwarding без указанных DNS-серверов будет отклонён валидацией. DHCP-клиенты получат DNS-серверы из раздела ниже.
                </div>
              </div>

              <div className="card" style={{ marginBottom: 14 }}>
                <div className="card-title">4. IP-адресация интерфейсов</div>
                <div className="small muted" style={{ marginBottom: 8 }}>
                  Для каждого интерфейса выберите: не менять / статический IP (CIDR) / DHCP. Пустые «не менять» останутся как были.
                </div>
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Интерфейс</th>
                        <th>Порт</th>
                        <th>Режим IPv4</th>
                        <th>IP / CIDR</th>
                        <th>Шлюз</th>
                        <th>Описание</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(config.interfaces || []).map((it: any, idx: number) => (
                        <tr key={it.interface}>
                          <td><b>{it.interface}</b></td>
                          <td>{it.ifname}</td>
                          <td>
                            <select value={it.type} onChange={(e) => setIface(idx, { type: e.target.value })}>
                              <option value="none">не менять</option>
                              <option value="static">статический IP</option>
                              <option value="dhcp">DHCP</option>
                            </select>
                          </td>
                          <td>
                            {it.type === "static" ? (
                              <input
                                value={it.ip_cidr}
                                onChange={(e) => setIface(idx, { ip_cidr: e.target.value })}
                                placeholder="192.168.1.1/24"
                              />
                            ) : (
                              <span className="muted">—</span>
                            )}
                          </td>
                          <td>
                            {it.type === "static" ? (
                              <input value={it.gateway} onChange={(e) => setIface(idx, { gateway: e.target.value })} placeholder="необязательно" />
                            ) : (
                              <span className="muted">—</span>
                            )}
                          </td>
                          <td>
                            <input value={it.descr} onChange={(e) => setIface(idx, { descr: e.target.value })} placeholder="описание" />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="card" style={{ marginBottom: 14 }}>
                <div className="card-title">5. Management VLAN</div>
                <div className="form-grid">
                  <label className="checkbox">
                    <input type="checkbox" checked={config.mgmt_vlan.enabled} onChange={(e) => setVlan({ enabled: e.target.checked })} />
                    Создать management VLAN
                  </label>
                  {config.mgmt_vlan.enabled && (
                    <>
                      <div className="field">
                        <label>На каком интерфейсе создать VLAN (parent) *</label>
                        <select value={config.mgmt_vlan.parent_if} onChange={(e) => setVlan({ parent_if: e.target.value })}>
                          <option value="">— выберите физический интерфейс —</option>
                          {(config.interfaces || []).map((it: any) => (
                            <option key={it.interface} value={it.ifname}>
                              {it.ifname} ({it.interface}{it.descr ? ", " + it.descr : ""})
                            </option>
                          ))}
                        </select>
                        <div className="hint">VLAN будет создан на выбранном физическом порту как igbX.tag и назначен свободному opt-интерфейсу (в mock — {config.mgmt_interface_preview}).</div>
                      </div>
                      <div className="field">
                        <label>VLAN tag (1–4094)</label>
                        <input
                          value={config.mgmt_vlan.tag}
                          onChange={(e) => setVlan({ tag: e.target.value })}
                        />
                      </div>
                      <div className="field">
                        <label>IP / CIDR management VLAN</label>
                        <input value={config.mgmt_vlan.ip_cidr} onChange={(e) => setVlan({ ip_cidr: e.target.value })} placeholder="10.99.30.1/24" />
                      </div>
                      <div className="field">
                        <label>Шлюз (необязательно)</label>
                        <input value={config.mgmt_vlan.gateway} onChange={(e) => setVlan({ gateway: e.target.value })} />
                      </div>
                      <div className="field">
                        <label>Описание VLAN</label>
                        <input value={config.mgmt_vlan.descr} onChange={(e) => setVlan({ descr: e.target.value })} />
                      </div>
                    </>
                  )}
                </div>
              </div>

              <div className="card" style={{ marginBottom: 14 }}>
                <div className="card-title">6. DHCP-сервер</div>
                <div className="form-grid">
                  <label className="checkbox">
                    <input type="checkbox" checked={config.dhcp.enabled} onChange={(e) => setDhcp({ enabled: e.target.checked })} />
                    Настроить и применить DHCP-сервер
                  </label>
                  {config.dhcp.enabled && (
                    <>
                      <div className="field">
                        <label>Интерфейс DHCP</label>
                        <input value={config.dhcp.interface} onChange={(e) => setDhcp({ interface: e.target.value })} placeholder="lan или opt3" />
                        <div className="hint">Для нового management VLAN укажите назначенный opt-интерфейс (в mock — {config.mgmt_interface_preview}).</div>
                      </div>
                      <div className="field">
                        <label>Начало диапазона</label>
                        <input value={config.dhcp.range_from} onChange={(e) => setDhcp({ range_from: e.target.value })} />
                      </div>
                      <div className="field">
                        <label>Конец диапазона</label>
                        <input value={config.dhcp.range_to} onChange={(e) => setDhcp({ range_to: e.target.value })} />
                      </div>
                      <div className="field">
                        <label>Шлюз по умолчанию</label>
                        <input value={config.dhcp.gateway} onChange={(e) => setDhcp({ gateway: e.target.value })} />
                      </div>
                      <div className="field">
                        <label>Домен DHCP</label>
                        <input value={config.dhcp.domain} onChange={(e) => setDhcp({ domain: e.target.value })} />
                      </div>
                      <div className="field">
                        <label>DNS-серверы (через запятую)</label>
                        <input value={config.dhcp.dnsserver} onChange={(e) => setDhcp({ dnsserver: e.target.value })} placeholder="10.99.30.1" />
                      </div>
                      <div className="field">
                        <label>Lease time по умолчанию, сек</label>
                        <input value={config.dhcp.defaultleasetime} onChange={(e) => setDhcp({ defaultleasetime: Number(e.target.value) || 86400 })} />
                      </div>
                      <div className="field">
                        <label>Max lease time, сек</label>
                        <input value={config.dhcp.maxleasetime} onChange={(e) => setDhcp({ maxleasetime: Number(e.target.value) || 86400 })} />
                      </div>
                    </>
                  )}
                </div>
              </div>

              <div className="card" style={{ marginBottom: 14 }}>
                <div className="card-title">7. Правила и алиасы для нового узла</div>
                <div className="small muted" style={{ marginBottom: 10 }}>
                  Стандартный набор базовых правил отмечен по умолчанию; вы можете снять/добавить любые правила и алиасы. Все выбранные применяются одним шагом после подтверждения связи.
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "minmax(280px, 1fr) minmax(280px, 1fr)", gap: 16 }}>
                  <div>
                    <div className="alert-title" style={{ marginBottom: 6 }}>Базовые правила (стандартные)</div>
                    {(options?.builtin_rules || []).map((item: any) => (
                      <label className="checkbox" key={item.key} style={{ display: "flex", marginBottom: 6 }}>
                        <input type="checkbox" checked={!!config.baseline_rules[item.key]} onChange={() => toggleBaseline(item.key)} />
                        <span>{item.title}</span>
                      </label>
                    ))}
                  </div>
                  <div>
                    <div className="alert-title" style={{ marginBottom: 6 }}>Центральные правила Pfleet</div>
                    {(options?.central_rules || []).length === 0 && <div className="small muted">Центральных правил пока нет.</div>}
                    {(options?.central_rules || []).map((r: any) => (
                      <label className="checkbox" key={r.id} style={{ display: "flex", marginBottom: 6 }}>
                        <input type="checkbox" checked={config.central_rule_ids.includes(r.id)} onChange={() => toggleId("central_rule_ids", r.id)} />
                        <span><code>{r.uid}</code> {r.name} ({r.type})</span>
                      </label>
                    ))}
                  </div>
                </div>
                <div style={{ marginTop: 12 }}>
                  <div className="alert-title" style={{ marginBottom: 6 }}>Центральные алиасы Pfleet</div>
                  {(options?.central_aliases || []).length === 0 && <div className="small muted">Центральных алиасов пока нет.</div>}
                  <div style={{ display: "flex", gap: 14, flexWrap: "wrap" }}>
                    {(options?.central_aliases || []).map((a: any) => (
                      <label className="checkbox" key={a.id} style={{ display: "inline-flex" }}>
                        <input type="checkbox" checked={config.central_alias_ids.includes(a.id)} onChange={() => toggleId("central_alias_ids", a.id)} />
                        <span>{a.name} ({a.type})</span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>

              <div className="card" style={{ marginBottom: 14 }}>
                <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                  <button className="btn btn-primary" disabled={busy !== null} onClick={execute}>
                    {busy === "execute" ? "Инициализация…" : "Запустить инициализацию"}
                  </button>
                  <span className="small muted">
                    Будут выполнены: установка pfREST, создание {options?.service_username || "pfleet-automation"} и API-ключа, смена пароля admin, hostname, IP, VLAN, DHCP. Затем таймер подтверждения {session.rollback_seconds} с.
                  </span>
                </div>
              </div>
            </>
          )}

          {report && (
            <div className="card" style={{ marginBottom: 14 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <div className="card-title">Приёмка узла — отчёт</div>
                <div style={{ display: "flex", gap: 8 }}>
                  <span className={`badge ${report.overall === "passed" ? "badge-green" : "badge-red"}`}>
                    {report.overall === "passed" ? "УЗЕЛ ПРИНЯТ" : "ТРЕБУЕТ ВНИМАНИЯ"}
                  </span>
                  <span className="badge badge-green">PASS: {report.passed}</span>
                  <span className="badge badge-red">FAIL: {report.failed}</span>
                  <span className="badge badge-amber">WARN: {report.warnings}</span>
                </div>
              </div>
              <div className="small muted" style={{ margin: "6px 0 10px" }}>
                Узел: {report.node_name} (id {report.node_id}) · {fmtDate(report.generated_at)} · версия {report.version || "—"}
              </div>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Проверка</th>
                      <th>Статус</th>
                      <th>Детали</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(report.checks || []).map((c: any) => (
                      <tr key={c.key}>
                        <td>{c.title}</td>
                        <td>
                          <span className={`badge ${CHECK_COLORS[c.status] || "badge-gray"}`}>{c.status.toUpperCase()}</span>
                        </td>
                        <td className="small">{c.details || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {Object.keys(credentials).length > 0 && (
            <div className="card" style={{ marginBottom: 14 }}>
              <div className="card-title">Сгенерированные учётные данные</div>
              <div className="small muted" style={{ marginBottom: 8 }}>
                Хранятся в Pfleet в зашифрованном виде и показываются только администратору. Сохраните администраторский пароль в менеджере паролей.
              </div>
              <div className="kv">
                {credentials.admin_password && (
                  <>
                    <div className="k">admin (pfSense WebGUI)</div>
                    <div><code>{credentials.admin_password}</code></div>
                  </>
                )}
                {credentials.pfrest_api_key && (
                  <>
                    <div className="k">API-ключ pfREST ({options?.service_username || "pfleet-automation"})</div>
                    <div><code style={{ wordBreak: "break-all" }}>{credentials.pfrest_api_key}</code></div>
                  </>
                )}
                {credentials.service_password && (
                  <>
                    <div className="k">Пароль {options?.service_username || "pfleet-automation"}</div>
                    <div><code>{credentials.service_password}</code></div>
                  </>
                )}
              </div>
            </div>
          )}

          {(session.events || []).length > 0 && (
            <div className="card" style={{ marginBottom: 14 }}>
              <div className="card-title">Журнал сессии</div>
              <div style={{ maxHeight: 220, overflow: "auto", fontFamily: "monospace", fontSize: 12 }}>
                {(session.events || []).slice().reverse().map((e: any, i: number) => (
                  <div key={i} style={{ padding: "3px 0", color: e.level === "error" ? "#f87171" : e.level === "warning" ? "#fbbf24" : undefined }}>
                    [{fmtDate(e.at)}] {e.message}
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
