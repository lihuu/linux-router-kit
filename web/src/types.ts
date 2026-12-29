export type TabKey =
  | "overview"
  | "traffic"
  | "wan"
  | "dhcp"
  | "routes"
  | "forwards"
  | "security"
  | "dae"
  | "mitm"
  | "diag";

export interface ServicePort {
  protocol: "tcp" | "udp";
  port: number;
}

export interface StaticLease {
  mac: string;
  ip: string;
  name?: string;
}

export interface StaticRoute {
  to: string;
  via: string;
  scope?: "lan" | "wan";
  name?: string;
}

export interface PortForward {
  name?: string;
  protocol: "tcp" | "udp" | "both";
  external_port: number;
  internal_ip: string;
  internal_port?: number;
  disabled?: boolean;
}

export interface IPv6WANConfig {
  mode?: "auto" | "static" | "disabled" | string;
  request_pd?: boolean;
  pd_hint_length?: number;
  address_cidr?: string;
  gateway?: string;
  dns?: string[];
}

export interface IPv6LANConfig {
  mode?: "slaac" | "disabled" | string;
  static_prefix?: string;
  ula_enabled?: boolean;
  ula_prefix?: string;
}

export interface IPv6Config {
  enabled: boolean;
  wan: IPv6WANConfig;
  lan: IPv6LANConfig;
}

export interface IPv6FirewallRule {
  name?: string;
  protocol: "tcp" | "udp" | "both" | string;
  match_mode?: "suffix" | "address" | string;
  target: string;
  port: number;
  port_end?: number;
  disabled?: boolean;
}

export interface TailscaleConfig {
  enabled?: boolean;
  allow_wan_direct?: boolean;
  advertise_lan?: boolean;
  advertise_routes?: string[];
  exit_node?: boolean;
}

export interface PPPoEConfig {
  username: string;
  mtu?: number;
}

export interface WANConfig {
  interface: string;
  mode: "dhcp" | "static" | "pppoe";
  address_cidr?: string;
  gateway?: string;
  dns?: string[];
  pppoe?: PPPoEConfig;
}

export interface LANConfig {
  interfaces?: string[];
  address_cidr: string;
  dhcp_start?: string;
  dhcp_end?: string;
  static_leases?: StaticLease[];
  management?: ServicePort[];
  tailscale_management?: boolean;
}

export interface RouterConfig {
  wan: WANConfig;
  lan: LANConfig;
  ipv6?: IPv6Config;
  routes?: StaticRoute[];
  port_forwards?: PortForward[];
  ipv6_rules?: IPv6FirewallRule[];
  tailscale?: TailscaleConfig;
}

export interface Plan {
  Config: RouterConfig;
  Proxy?: Record<string, unknown> | null;
  custom_dae?: string;
  link_only?: boolean;
}

export interface PortInfo {
  name: string;
  role: string;
  up: boolean;
  oper_state: string;
  speed_mbps?: number;
  duplex?: string;
  addresses?: string[];
  mac?: string;
}

export interface SystemInfo {
  uptime_seconds: number;
  loadavg: string;
  mem_total_kb: number;
  mem_avail_kb: number;
}

export interface UnitStatus {
  name: string;
  enabled: boolean;
  active: boolean;
}

export interface ServiceConsumer {
  name: string;
  state: string;
}

export interface ServiceHealthDiagnosis {
  state: string;
  cause: string;
  should_restart: boolean;
  detail?: string;
}

export interface ServiceStatus {
  unit: string;
  kind: string;
  source: string;
  ownership: string;
  consumers?: ServiceConsumer[];
  dependencies?: string[];
  desired_state: string;
  desired_source?: string;
  observed_state: string;
  function_state: string;
  load_state?: string;
  unit_file_state?: string;
  active_state?: string;
  last_result?: string;
  last_exit_code?: string;
  impact?: string;
  degraded_mode?: string;
  reason?: string;
  health?: ServiceHealthDiagnosis;
  fragment_path?: string;
  drop_in_paths?: string;
}

export interface LeaseEntry {
  expiry: number;
  mac: string;
  ip: string;
  hostname: string;
  static: boolean;
}

export interface LiveRate {
  wan_if?: string;
  lan_if?: string;
  wan_rx_bps?: number;
  wan_tx_bps?: number;
  lan_rx_bps?: number;
  lan_tx_bps?: number;
}

export interface ConntrackSummary {
  available: boolean;
  count: number;
  max: number;
}

export interface RatePoint {
  ts_ms: number;
  wan_rx_bps: number;
  wan_tx_bps: number;
  lan_rx_bps: number;
  lan_tx_bps: number;
}

export interface TailscaleStatus {
  installed?: boolean;
  unit_installed?: boolean;
  unit_enabled?: boolean;
  unit_active?: boolean;
  config_enabled?: boolean;
  backend_state?: string;
  tailscale_ips?: string[];
  dns_name?: string;
  relay?: string;
  auth_url?: string;
  udp_41641_open?: boolean;
  dual_stack_direct?: boolean;
  direct_peer_count?: number;
  ipv6_peer_count?: number;
  advertise_routes?: string[];
  exit_node?: boolean;
  config_exit_node?: boolean;
}

export interface IPv6Status {
  enabled: boolean;
  wan_mode?: string;
  lan_mode?: string;
  wan_addresses?: string[];
  wan_gateway?: string;
  wan_dns?: string[];
  pd_prefix?: string;
  pd_length?: number;
  pd_preferred_lft?: number;
  pd_valid_lft?: number;
  lan_prefixes?: string[];
  no_pd_warning: boolean;
  dhcp6c_active: boolean;
  last_event?: string;
  updated_at?: string;
}

export interface IPv6NeighborEntry {
  ip: string;
  mac?: string;
  dev?: string;
  state?: string;
  suffix?: string;
  is_global: boolean;
  is_ula?: boolean;
}

export interface PPPoEStatus {
  enabled?: boolean;
  unit_active?: boolean;
  interface?: string;
  username?: string;
  mtu?: number;
  local_ip?: string;
  peer_ip?: string;
  dns?: string[];
  secret_configured?: boolean;
  diagnosis_code?: string;
  diagnosis_text?: string;
  logs?: string;
}

export interface SSHAudit {
  wan_firewall_protected?: boolean;
  permit_root_login?: string;
  password_authentication?: string;
  kbd_interactive_authentication?: string;
  non_root_key_users?: string[];
  socket_active?: boolean;
  hardened?: boolean;
}

export interface WebAuthInfo {
  legacy_token_active?: boolean;
}

export interface PendingTransactionStatus {
  active: boolean;
  token?: string;
  deadline_unix?: number;
  remaining_seconds?: number;
  stopped?: boolean;
}

export interface WebTLSCertStatus {
  present?: boolean;
  not_after?: string;
  days_remaining?: number;
  expiring_soon?: boolean;
  expired?: boolean;
  san_ips?: string[];
}

export interface VersionInfo {
  version: string;
  commit?: string;
  date?: string;
}

export interface StatusPayload {
  plan: Plan;
  links: string;
  ports: PortInfo[];
  routes_live: string;
  routes6_live?: string;
  ipv6_neighbors?: IPv6NeighborEntry[];
  ipv6?: IPv6Status;
  pf_counters: Record<string, [number, number]>;
  live_rate: LiveRate;
  conntrack: ConntrackSummary;
  forwarding: boolean;
  forwarding6?: boolean;
  dns: boolean;
  dae: boolean;
  error: string;
  system: SystemInfo;
  addons: UnitStatus[];
  services?: ServiceStatus[];
  service_inventory_warning?: string;
  tailscale: TailscaleStatus;
  pppoe: PPPoEStatus;
  ssh_audit: SSHAudit;
  web_auth: WebAuthInfo;
  leases: LeaseEntry[];
  pending?: PendingTransactionStatus | null;
  tls_cert?: WebTLSCertStatus;
  version?: VersionInfo;
}

export interface IfaceTraffic {
  name: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_packets: number;
  tx_packets: number;
  rx_bps?: number;
  tx_bps?: number;
}

export interface ClientTraffic {
  ip: string;
  mac: string;
  name: string;
  source: string;
  neigh_state?: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_packets: number;
  tx_packets: number;
  rx_bps?: number;
  tx_bps?: number;
  ipv4_rx_bytes?: number;
  ipv4_tx_bytes?: number;
  ipv6_rx_bytes?: number;
  ipv6_tx_bytes?: number;
  ipv6_addrs?: string[];
  conns?: number;
  tcp_conns?: number;
  udp_conns?: number;
  expiry: number;
}

export interface DAEDailyStat {
  date: string;
  upload_gb: string;
  download_gb: string;
  total_gb: string;
}

export interface DAEStatsReport {
  last_saved?: string;
  rows: DAEDailyStat[];
}

export interface TrafficPayload {
  ts_ms: number;
  wan_iface: string;
  lan_iface: string;
  interfaces: IfaceTraffic[];
  clients: ClientTraffic[];
  live_rate?: LiveRate;
  conntrack: ConntrackSummary;
  history_2s: RatePoint[];
  history_1m: RatePoint[];
  dae_daily: DAEStatsReport;
}

export interface DAETimerStatus {
  name: string;
  service: string;
  script_ready: boolean;
  enabled: string;
  active: string;
  next_trigger: string;
  last_trigger: string;
  last_result: string;
  last_exit_code: string;
  condition_met: string;
}

export interface DAEStatusPayload {
  custom_dae: string;
  active: boolean;
  timers: DAETimerStatus[];
  logs: string;
}

export interface DAESourceEntry {
  kind: "subscription" | "node";
  name: string;
  scheme: string;
  host: string;
  masked_url: string;
  in_proxy_group: boolean;
}

export interface DAERulesProfile {
  rules: string[];
  rule_sets: string[];
  fallback: string;
}

export interface DAESourcesPayload {
  config_path: string;
  editable: boolean;
  read_only_reason?: string;
  legacy_sub_script: boolean;
  legacy_rules_script?: boolean;
  dae_installed: boolean;
  dae_active: boolean;
  routing_mode?: "direct_skeleton" | "smart_split" | "custom" | string;
  routing_body?: string;
  routing_editable?: boolean;
  routing_read_only_reason?: string;
  rules_profile?: DAERulesProfile;
  rules_profile_path?: string;
  entries: DAESourceEntry[];
  message?: string;
}

export interface MITMConfig {
  listen: string;
  inspect_listen: string;
  capture_enabled: boolean;
  ca_dir?: string;
  allowed_clients: string[];
  allowed_domains: string[];
  allow_wildcard_mitm: boolean;
  max_body_bytes: number;
  js_timeout_ms: number;
  modules?: string[];
  store_path?: string;
}

export interface MITMModuleEntry {
  name: string;
  size: number;
}

export interface MITMLANDevice {
  ip: string;
  cidr: string;
  mac?: string;
  hostname: string;
  static: boolean;
  trusted: boolean;
  source: string;
}

export interface MITMDAESync {
  mode?: string;
  synced?: boolean;
  message?: string;
}

export interface MITMCAInfo {
  key_mode?: string;
  sha256_fingerprint?: string;
  not_after?: string;
}

export interface MITMCaptureState {
  enabled?: boolean;
  count?: number;
  capacity?: number;
}

export interface MITMFlow {
  id: number;
  timestamp_ms?: number;
  method?: string;
  status?: number;
  outcome?: string;
  matched_rule?: string;
  url?: string;
  resp_body_size?: number;
  duration_ms?: number;
}

export interface MITMFlowDetail extends MITMFlow {
  client_ip?: string;
  req_headers?: [string, string][];
  req_body_size?: number;
  req_body_truncated?: boolean;
  req_body_preview?: string;
  resp_headers?: [string, string][];
  resp_body_truncated?: boolean;
  resp_body_preview?: string;
}

export interface MITMStatusPayload {
  installed?: boolean;
  binary?: string;
  enabled?: boolean;
  active?: boolean;
  ca_ready?: boolean;
  ca_info?: MITMCAInfo;
  dae_sync?: MITMDAESync;
  config?: MITMConfig;
  lan_devices?: MITMLANDevice[];
  capture_state?: MITMCaptureState;
  modules?: MITMModuleEntry[];
  dae_snippet?: string;
  logs?: string;
  imported_module?: string;
  imported_scripts?: number;
}

export interface MITMFlowsPayload {
  active?: boolean;
  capture_state?: MITMCaptureState;
  flows?: MITMFlow[];
}

export interface PreviewResponse {
  digest: string;
  before: Plan;
  after: Plan;
  disable_proxy: boolean;
}

export interface DiffItem {
  kind: "add" | "mod" | "del";
  text: string;
}

export interface PCAPCapturePayload {
  filename: string;
  iface: string;
  filter: string;
  size: number;
  data_b64: string;
}

export interface ConfigApplyState {
  component: string;
  desired_revision: number;
  applied_revision: number;
  status: string;
  artifact_path?: string;
  artifact_digest?: string;
  last_error?: string;
  updated_at?: string;
}

export interface ConfigMetaPayload {
  db_present: boolean;
  db_path?: string;
  schema_version?: number;
  active_mode: string;
  current_revision: number;
  updated_at?: string;
  dae_mode?: string;
  mitm_intents?: {
    service_enabled: boolean;
    dae_https_redirect: boolean;
    dae_dns_intercept: boolean;
  };
  apply_states?: Record<string, ConfigApplyState>;
  activation_stage?: string;
  evidence_note?: string;
}

export interface StructuredDAERule {
  id: number;
  position: number;
  enabled: boolean;
  kind: string;
  value: string;
  outbound: string;
  outbound_group_id?: number;
  raw_expr?: string;
  comment?: string;
}

export interface RuleShadowWarning {
  earlier_id: number;
  earlier_position: number;
  earlier_kind: string;
  earlier_value: string;
  shadowed_id: number;
  shadowed_position: number;
  shadowed_kind: string;
  shadowed_value: string;
  reason: string;
}

export interface ConfigRulesPagePayload {
  db_present: boolean;
  current_revision?: number;
  active_mode?: string;
  items: StructuredDAERule[];
  total: number;
  has_more: boolean;
  next_cursor?: { position: number; id: number } | null;
  shadows: RuleShadowWarning[];
}

export interface ConfigPreviewPayload {
  revision: number;
  active_mode: string;
  redacted: boolean;
  dae?: {
    mode: string;
    target_path?: string;
    config_text?: string;
    sha256?: string;
    rule_count: number;
    mitm_routing_count: number;
    mitm_dns_count: number;
    warnings?: string[];
  };
  mitm?: {
    enabled: boolean;
    modules_dir: string;
    toml: string;
    descriptor?: {
      schema_version: number;
      exact_domains: string[];
      wildcard_suffixes: string[];
      excluded_domains: string[];
      skipped_wildcards: string[];
      dns_reject_domains: string[];
      dns_reject_suffixes: string[];
      dns_reject_keywords: string[];
      unsupported_items: string[];
    };
  };
  dae_error?: string;
  mitm_error?: string;
}


export interface StructuredDNSUpstream {
  name: string;
  url: string;
}

export interface StructuredDNSConfig {
  bind_addr: string;
  direct_dns?: string;
  protected_dns?: string;
  direct_domains: string[];
  upstreams: StructuredDNSUpstream[];
  fallback_upstream: string;
  home_dns_enabled: boolean;
  extra_options?: string[];
  fakeip_enabled?: boolean;
  fakeip_inet4_range?: string;
  fakeip_ttl?: number;
  fakeip_store?: string;
  fakeip_direct_upstream?: string;
  fixed_domain_ttl?: Record<string, number>;
}

export interface StructuredDNSRule {
  id?: number;
  position: number;
  enabled: boolean;
  kind: string;
  value: string;
  target: string;
}

export interface StructuredDAEConfig {
  mode: string;
  custom_path?: string;
  lan_interface?: string;
  dial_mode: string;
  log_level: string;
  auto_config_kernel_parameter: boolean;
  disable_waiting_network: boolean;
  fallback_outbound: string;
  extra_global_lines?: string[];
}

export interface StructuredDAESubscription {
  id: number;
  name: string;
  masked_url?: string;
  enabled: boolean;
  position: number;
  updated_at?: string;
}

export interface StructuredDAENode {
  id: number;
  name: string;
  masked_uri?: string;
  enabled: boolean;
  position: number;
  updated_at?: string;
}

export interface StructuredDAEGroupMember {
  member_kind: "subscription" | "node";
  subscription_id?: number;
  node_id?: number;
  position: number;
}

export interface StructuredDAEGroup {
  id?: number;
  name: string;
  policy: string;
  extra_filters: string[];
  extra_options?: string[];
  position: number;
  members: StructuredDAEGroupMember[];
}

export interface StructuredDAERuleset {
  id?: number;
  position: number;
  name: string;
  masked_source_url?: string;
  default_outbound: string;
  proto?: string;
  enabled: boolean;
  active_generation?: number;
  entry_count?: number;
  last_error?: string;
  updated_at?: string;
}

export interface ConfigDAEOverviewPayload {
  db_present: boolean;
  active_mode: string;
  current_revision: number;
  dae_installed: boolean;
  dae_active: boolean;
  dae?: StructuredDAEConfig;
  dns?: StructuredDNSConfig;
  dns_rules?: StructuredDNSRule[];
  subscriptions?: StructuredDAESubscription[];
  nodes?: StructuredDAENode[];
  groups?: StructuredDAEGroup[];
  rulesets?: StructuredDAERuleset[];
  rules_total?: number;
}
