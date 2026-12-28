const TOKEN_KEY = "pfleet_token";
const LANG_KEY = "pfleet_lang";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export function getStoredLang(): string {
  return localStorage.getItem(LANG_KEY) || "ru";
}

export function storeLang(lang: string): void {
  localStorage.setItem(LANG_KEY, lang);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T = any>(
  path: string,
  options: {
    method?: string;
    body?: any;
    raw?: boolean;
    signal?: AbortSignal;
  } = {}
): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  let body: any;
  if (options.body !== undefined && options.body !== null) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  const response = await fetch(`/api${path}`, {
    method: options.method || "GET",
    headers,
    body,
    signal: options.signal,
  });
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const data = await response.json();
      if (typeof data?.detail === "string") message = data.detail;
      else if (data?.detail) message = JSON.stringify(data.detail);
      else if (data?.message) message = data.message;
    } catch {
      /* ignore */
    }
    if (response.status === 401 && !path.startsWith("/auth/login")) {
      setToken(null);
      window.dispatchEvent(new Event("pfleet-logout"));
    }
    throw new ApiError(response.status, message);
  }
  if (options.raw) return (await response.text()) as T;
  return (await response.json()) as T;
}

export const Api = {
  login: (username: string, password: string) =>
    api("/auth/login", { method: "POST", body: { username, password } }),
  me: () => api("/auth/me"),
  changePassword: (current_password: string, new_password: string) =>
    api("/auth/change-password", { method: "POST", body: { current_password, new_password } }),
  dashboard: () => api("/dashboard/summary"),
  nodes: () => api("/nodes"),
  node: (id: number) => api(`/nodes/${id}`),
  createNode: (data: any) => api("/nodes", { method: "POST", body: data }),
  updateNode: (id: number, data: any) => api(`/nodes/${id}`, { method: "PATCH", body: data }),
  deleteNode: (id: number) => api(`/nodes/${id}`, { method: "DELETE" }),
  testNode: (id: number) => api(`/nodes/${id}/test`, { method: "POST" }),
  pollNode: (id: number) => api(`/nodes/${id}/poll`, { method: "POST" }),
  metrics: (id: number, hours = 24) => api(`/nodes/${id}/metrics?hours=${hours}&limit=20000`),
  nodeBackups: (id: number) => api(`/nodes/${id}/backups`),
  createBackup: (id: number, note?: string) =>
    api(`/nodes/${id}/backups`, { method: "POST", body: note ? { note } : {} }),
  nodeUpdates: (id: number) => api(`/nodes/${id}/updates`),
  refreshUpdates: (id: number) => api(`/nodes/${id}/updates/refresh`, { method: "POST" }),
  installPackage: (id: number, name: string) =>
    api(`/nodes/${id}/updates/packages`, { method: "POST", body: { name } }),
  removePackage: (id: number, name: string) =>
    api(`/nodes/${id}/updates/packages/${encodeURIComponent(name)}`, { method: "DELETE" }),
  systemUpdate: (id: number) =>
    api(`/nodes/${id}/updates/system`, { method: "POST", body: { confirm: true } }),
  vpn: (id: number) => api(`/nodes/${id}/vpn`),

  rules: (id: number) => api(`/nodes/${id}/firewall/rules`),
  createRule: (id: number, data: any) =>
    api(`/nodes/${id}/firewall/rules`, { method: "POST", body: data }),
  updateRule: (id: number, ruleId: number, data: any) =>
    api(`/nodes/${id}/firewall/rules/${ruleId}`, { method: "PATCH", body: data }),
  deleteRule: (id: number, ruleId: number) =>
    api(`/nodes/${id}/firewall/rules/${ruleId}`, { method: "DELETE" }),
  applyFirewall: (id: number) => api(`/nodes/${id}/firewall/apply`, { method: "POST" }),
  applyStatus: (id: number) => api(`/nodes/${id}/firewall/apply`),
  aliases: (id: number) => api(`/nodes/${id}/firewall/aliases`),
  createAlias: (id: number, data: any) =>
    api(`/nodes/${id}/firewall/aliases`, { method: "POST", body: data }),
  updateAlias: (id: number, aliasId: number | string, data: any) =>
    api(`/nodes/${id}/firewall/aliases/${encodeURIComponent(String(aliasId))}`, {
      method: "PATCH",
      body: data,
    }),
  deleteAlias: (id: number, aliasId: number | string) =>
    api(`/nodes/${id}/firewall/aliases/${encodeURIComponent(String(aliasId))}`, {
      method: "DELETE",
    }),
  portForwards: (id: number) => api(`/nodes/${id}/firewall/nat/port_forwards`),
  createPortForward: (id: number, data: any) =>
    api(`/nodes/${id}/firewall/nat/port_forwards`, { method: "POST", body: data }),
  updatePortForward: (id: number, pfId: number, data: any) =>
    api(`/nodes/${id}/firewall/nat/port_forwards/${pfId}`, { method: "PATCH", body: data }),
  deletePortForward: (id: number, pfId: number) =>
    api(`/nodes/${id}/firewall/nat/port_forwards/${pfId}`, { method: "DELETE" }),

  backups: (nodeId?: number) =>
    api(`/backups${nodeId ? `?node_id=${nodeId}` : ""}`),
  backupDiff: (backupId: number, against?: number | null) =>
    api(`/backups/${backupId}/diff${against ? `?against=${against}` : ""}`),
  backupContent: (backupId: number) => api(`/backups/${backupId}/content`, { raw: true }),
  deleteBackup: (backupId: number) => api(`/backups/${backupId}`, { method: "DELETE" }),

  alerts: (query = "") => api(`/alerts${query ? `?${query}` : ""}`),
  resolveAlert: (id: number) => api(`/alerts/${id}/resolve`, { method: "POST" }),

  channels: () => api("/channels"),
  createChannel: (data: any) => api("/channels", { method: "POST", body: data }),
  updateChannel: (id: number, data: any) => api(`/channels/${id}`, { method: "PATCH", body: data }),
  deleteChannel: (id: number) => api(`/channels/${id}`, { method: "DELETE" }),
  testChannel: (id: number) => api(`/channels/${id}/test`, { method: "POST" }),

  audit: (query = "") => api(`/audit${query ? `?${query}` : ""}`),

  users: () => api("/users"),
  createUser: (data: any) => api("/users", { method: "POST", body: data }),
  updateUser: (id: number, data: any) => api(`/users/${id}`, { method: "PATCH", body: data }),
  deleteUser: (id: number) => api(`/users/${id}`, { method: "DELETE" }),

  nodeRuleStats: (id: number) => api(`/nodes/${id}/rule-stats`),

  centralRules: () => api("/central/rules"),
  createCentralRule: (data: any) => api("/central/rules", { method: "POST", body: data }),
  updateCentralRule: (id: number, data: any) =>
    api(`/central/rules/${id}`, { method: "PATCH", body: data }),
  deleteCentralRule: (id: number) => api(`/central/rules/${id}`, { method: "DELETE" }),
  syncCentralRule: (id: number, data: any = {}) =>
    api(`/central/rules/${id}/sync`, { method: "POST", body: data }),
  centralRuleDrift: (id: number) => api(`/central/rules/${id}/drift`),
  centralAliases: () => api("/central/aliases"),
  createCentralAlias: (data: any) => api("/central/aliases", { method: "POST", body: data }),
  updateCentralAlias: (id: number, data: any) =>
    api(`/central/aliases/${id}`, { method: "PATCH", body: data }),
  deleteCentralAlias: (id: number) => api(`/central/aliases/${id}`, { method: "DELETE" }),
  syncCentralAlias: (id: number, data: any = {}) =>
    api(`/central/aliases/${id}/sync`, { method: "POST", body: data }),
  centralAliasDrift: (id: number) => api(`/central/aliases/${id}/drift`),
  applyCentralFirewall: (nodeIds: number[] | "all") =>
    api("/central/firewall/apply", { method: "POST", body: { node_ids: nodeIds } }),
  ruleStatsOverview: () => api("/stats/rules"),

  verificationSummary: () => api("/verification/summary"),
  verificationResults: (query = "") =>
    api(`/verification/results${query ? `?${query}` : ""}`),
  verificationHistory: (query = "") =>
    api(`/verification/history${query ? `?${query}` : ""}`),
  runVerification: (data: any = {}) =>
    api("/verification/run", { method: "POST", body: data }),

  packageProfiles: () => api("/packages/profiles"),
  packageCatalog: () => api("/packages/catalog"),
  packageDeployments: () => api("/packages/deployments"),
  installPackages: (data: any) => api("/packages/install", { method: "POST", body: data }),
  removePackages: (data: any) => api("/packages/remove", { method: "POST", body: data }),
  configurePackages: (data: any) => api("/packages/configure", { method: "POST", body: data }),

  hygieneSummary: () => api("/hygiene/summary"),
  hygieneNode: (id: number) => api(`/hygiene/nodes/${id}`),

  remoteLogging: (nodeIds?: number[]) =>
    api(`/central/remote-logging${nodeIds && nodeIds.length ? `?node_ids=${nodeIds.join(",")}` : ""}`),
  applyRemoteLogging: (data: any) =>
    api("/central/remote-logging", { method: "POST", body: data }),

  networkVlans: () => api("/network/vlans"),
  networkRoutes: () => api("/network/routes"),

  provisioningOptions: () => api("/provisioning/options"),
  provisioningSessions: () => api("/provisioning/sessions"),
  provisioningSession: (id: number) => api(`/provisioning/sessions/${id}`),
  createProvisioningSession: (data: any) =>
    api("/provisioning/sessions", { method: "POST", body: data }),
  discoverProvisioningSession: (id: number) =>
    api(`/provisioning/sessions/${id}/discover`, { method: "POST" }),
  executeProvisioningSession: (id: number, data: any) =>
    api(`/provisioning/sessions/${id}/execute`, { method: "POST", body: data }),
  confirmProvisioningSession: (id: number) =>
    api(`/provisioning/sessions/${id}/confirm`, { method: "POST" }),
  rollbackProvisioningSession: (id: number) =>
    api(`/provisioning/sessions/${id}/rollback`, { method: "POST" }),
};
