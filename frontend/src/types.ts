export type Role = "admin" | "operator" | "viewer";

export interface User {
  id: number;
  username: string;
  email?: string | null;
  role: Role;
  is_active: boolean;
  created_at?: string;
}

export interface NodeSummary {
  id: number;
  name: string;
  base_url: string;
  description?: string | null;
  location?: string | null;
  tags: string[];
  enabled: boolean;
  verify_tls: boolean;
  has_api_key: boolean;
  status: "online" | "offline" | "unknown";
  last_seen: string | null;
  last_error: string | null;
  pfsense_version: string | null;
  platform: string | null;
  serial: string | null;
  uptime: string | null;
  cpu_usage: number | null;
  mem_usage: number | null;
  disk_usage: number | null;
  mbuf_usage: number | null;
  swap_usage: number | null;
  temp_c: number | null;
  cpu_count: number | null;
  cpu_load_avg: number[];
  backup_interval_hours: number | null;
  backup_retention: number | null;
  backup_transport: string;
  ssh_host: string | null;
  ssh_port: number;
  ssh_username: string | null;
  ssh_configured: boolean;
  last_backup_at: string | null;
  active_alerts: number;
  package_updates: number;
}

export interface InterfaceStat {
  name: string;
  descr: string;
  hwif: string;
  macaddr: string;
  mtu: string;
  enable: boolean;
  status: string;
  ipaddr: string;
  subnet: string;
  inbytes: number;
  outbytes: number;
  inpkts: number;
  outpkts: number;
  media: string;
  gateway: string;
}

export interface GatewayStatus {
  name: string;
  srcip?: string;
  monitorip?: string;
  delay?: number;
  stddev?: number;
  loss?: number;
  status?: string;
  substatus?: string;
}

export interface ServiceStatus {
  name: string;
  action?: string;
  description?: string;
  enabled?: boolean;
  status?: boolean;
}

export interface VpnData {
  ipsec_sas?: any[];
  openvpn_servers?: any[];
  openvpn_clients?: any[];
  wireguard_tunnels?: any[];
  wireguard_peers?: any[];
  errors?: string[];
}

export interface PackageInfo {
  name: string;
  shortname?: string;
  descr?: string;
  installed_version?: string;
  latest_version?: string;
  update_available?: boolean;
}

export interface NodeDetail extends NodeSummary {
  system_status: Record<string, any>;
  version_info: Record<string, any>;
  interfaces: InterfaceStat[];
  gateways: GatewayStatus[];
  services: ServiceStatus[];
  carp: Record<string, any>;
  vpn: VpnData;
  packages: PackageInfo[];
  last_packages_at: string | null;
  last_vpn_at: string | null;
}

export interface MetricSample {
  timestamp: string;
  cpu_usage: number | null;
  mem_usage: number | null;
  disk_usage: number | null;
  temp_c: number | null;
}

export interface BackupInfo {
  id: number;
  node_id: number;
  node_name?: string | null;
  created_at: string;
  version: string | null;
  size_bytes: number;
  sha256: string;
  source: string;
  note: string | null;
  previous_id: number | null;
}

export interface BackupDiff {
  backup: BackupInfo;
  against: BackupInfo | null;
  unified: string;
  added: number;
  removed: number;
  identical: boolean;
}

export interface AlertInfo {
  id: number;
  node_id: number;
  node_name?: string | null;
  type: string;
  severity: "critical" | "warning" | "info";
  title: string;
  message: string;
  status: string;
  created_at: string;
  resolved_at: string | null;
  notified_at: string | null;
  notification_error: string | null;
}

export interface ChannelInfo {
  id: number;
  name: string;
  type: "webhook" | "telegram" | "email";
  enabled: boolean;
  events: string[];
  config: Record<string, any>;
  secrets_configured: string[];
  created_at: string;
}

export interface AuditEntry {
  id: number;
  created_at: string;
  username: string;
  action: string;
  node_id: number | null;
  details: string | null;
  ip_address: string | null;
}

export interface DashboardSummary {
  counts: {
    nodes_total: number;
    nodes_online: number;
    nodes_offline: number;
    nodes_unknown: number;
    active_alerts: number;
    critical_alerts: number;
    package_updates: number;
    backups_total: number;
    backups_last_24h: number;
  };
  nodes: NodeSummary[];
  active_alerts: AlertInfo[];
  recent_backups: BackupInfo[];
}

export interface RuleInfo {
  id: number;
  type: string;
  interface: string[];
  ipprotocol: string;
  protocol: string;
  source: string;
  source_port?: string | null;
  destination: string;
  destination_port?: string | null;
  descr?: string;
  disabled?: boolean;
  log?: boolean;
  floating?: boolean;
  direction?: string;
  tracker?: number;
}

export interface AliasInfo {
  id: number | string;
  name: string;
  type: string;
  descr?: string;
  address: string[];
  detail: string[];
  url?: string;
  updatefreq?: string | number;
}

export interface PortForwardInfo {
  id: number;
  interface: string;
  ipprotocol?: string;
  protocol: string;
  source?: string;
  source_port?: string | null;
  destination: string;
  destination_port?: string | null;
  target: string;
  local_port: string;
  descr?: string;
  disabled?: boolean;
}

export interface CentralTarget {
  node_id: number;
  node_name: string;
  node_rule_id?: number | null;
  node_alias_id?: number | null;
  tracker?: number | null;
  sync_status: string;
  last_action?: string | null;
  last_error?: string | null;
  last_synced_at?: string | null;
}

export interface CentralStats {
  total_hits: number;
  total_bytes: number;
  by_node: {
    node_id: number;
    node_name: string;
    tracker: number;
    hits: number;
    bytes: number;
    last_seen: string | null;
  }[];
}

export interface CentralRule {
  id: number;
  uid: string;
  name: string;
  spec: Record<string, any>;
  tracker: number;
  revision: number;
  targets: CentralTarget[];
  stats?: CentralStats;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface CentralAlias {
  id: number;
  uid: string;
  name: string;
  spec: Record<string, any>;
  revision: number;
  targets: CentralTarget[];
  created_at?: string | null;
  updated_at?: string | null;
}

export interface SyncResult {
  node_id: number;
  node_name: string;
  ok: boolean;
  action?: string;
  node_rule_id?: number | null;
  node_alias_id?: number | null;
  tracker?: number | null;
  error?: string | null;
}

export interface RuleStatRow {
  id?: number;
  tracker: number;
  descr: string;
  type?: string;
  interface?: string[];
  protocol?: string;
  source?: string;
  destination?: string;
  destination_port?: string | null;
  disabled?: boolean;
  log?: boolean;
  hits: number;
  bytes: number;
  last_seen?: string | null;
}

export interface PackageProfileField {
  key: string;
  type: "string" | "number" | "boolean" | "select";
  default: any;
  required: boolean;
  label_ru: string;
  label_en: string;
  placeholder?: string;
  options?: { value: string; label_ru: string; label_en: string }[];
  min?: number | null;
  max?: number | null;
}

export interface PackageProfile {
  id: string;
  title: string;
  description: string;
  fields: PackageProfileField[];
  package_patterns: string[];
}

export interface PackageDeployment {
  id: number;
  node_id: number;
  node_name: string;
  profile_id: string;
  package_name: string;
  config: Record<string, any>;
  status: string;
  last_error: string | null;
  applied_at: string | null;
  updated_at: string | null;
}

export interface HygieneFinding {
  code: string;
  severity: "critical" | "warning" | "info";
  title: string;
  message: string;
  recommendation: string;
  object_type: string;
  object_id: number | string | null;
  object_name: string | null;
}

export interface HygieneReport {
  node_id: number;
  node_name: string;
  status: string;
  error: string | null;
  counts: { critical: number; warning: number; info: number };
  findings: HygieneFinding[];
}

export interface RemoteLoggingConfig {
  enabled: boolean;
  remoteserver: string;
  remoteserver2: string;
  remoteserver3: string;
  ipprotocol: string;
  sourceip: string;
  logconfigchanges: boolean;
  logall: boolean;
  filter: boolean;
  dhcp: boolean;
  auth: boolean;
  portalauth: boolean;
  vpn: boolean;
  dpinger: boolean;
  hostapd: boolean;
  system: boolean;
  resolver: boolean;
  ppp: boolean;
  routing: boolean;
  ntpd: boolean;
}

export interface RemoteLoggingNode {
  node_id: number;
  node_name: string;
  ok: boolean;
  config: RemoteLoggingConfig | null;
  error: string | null;
}

export interface NetworkIssue {
  code: string;
  severity: "critical" | "warning" | "info";
  message: string;
  node_id?: number | null;
  node_name?: string | null;
  tag?: number | string | null;
  network?: string | null;
}

export interface VlanInventory {
  nodes: {
    node_id: number;
    node_name: string;
    ok: boolean;
    error: string | null;
    vlans: { if: string; tag: number; vlanif: string; pcp?: number; descr?: string }[];
    issues: NetworkIssue[];
  }[];
  tags: {
    tag: number;
    expected_descr: string;
    nodes: {
      node_id: number;
      node_name: string;
      present: boolean;
      if?: string;
      vlanif?: string;
      descr?: string;
      mismatch?: boolean;
    }[];
    missing_nodes: string[];
    mismatched_nodes: string[];
    status: string;
  }[];
  issues: NetworkIssue[];
}

export interface RouteInventory {
  nodes: {
    node_id: number;
    node_name: string;
    ok: boolean;
    error: string | null;
    routes: { network: string; gateway: string; descr?: string; disabled?: boolean }[];
    issues: NetworkIssue[];
  }[];
  networks: {
    network: string;
    expected_gateway: string;
    nodes: {
      node_id: number;
      node_name: string;
      present: boolean;
      gateway?: string;
      descr?: string;
      disabled?: boolean;
      mismatch?: boolean;
    }[];
    missing_nodes: string[];
    mismatched_nodes: string[];
    status: string;
  }[];
  issues: NetworkIssue[];
}
