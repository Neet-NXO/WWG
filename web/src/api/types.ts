// NetBird 0.86.0 管理接口里网页用到的类型，以及 WWG 自己的类型（见 web/API.md）。
// 字段名与公开的 OpenAPI 一致，test/contract.mjs 会逐字段核对。

export type Id = string;
/** RFC 3339 时间。 */
export type Time = string;

export interface ApiErrorBody {
  message: string;
  code: number;
  totp_required?: boolean;
}

export interface InstanceStatus {
  setup_required: boolean;
  /** 与 setup_required 相同：建立管理员总要填建立码。 */
  setup_code_required?: boolean;
}

export interface InstanceVersion {
  management_current_version: string;
  dashboard_available_version?: string;
  management_available_version?: string;
  management_update_available: boolean;
}

export type Op = 'read' | 'create' | 'update' | 'delete';
export interface Permissions {
  is_restricted: boolean;
  modules: Record<string, Partial<Record<Op, boolean>>>;
  /** 普通用户只看得到自己的设备。 */
  view_blocked?: boolean;
  /** 服务端实现了哪些可选功能，名字见 session.tsx。没写的不显示入口。 */
  features?: string[];
}

export type Role = 'owner' | 'admin' | 'user' | 'billing_admin' | 'auditor' | 'network_admin';

export interface User {
  id: Id;
  email: string;
  name: string;
  role: string;
  status: 'active' | 'invited' | 'blocked';
  last_login?: Time;
  auto_groups: Id[];
  is_current?: boolean;
  is_service_user?: boolean;
  is_blocked: boolean;
  pending_approval: boolean;
  issued?: string;
  idp_id?: string;
  permissions?: Permissions;
}

export interface UserInvite {
  id: Id;
  email: string;
  name: string;
  role: string;
  auto_groups: Id[];
  expires_at: Time;
  created_at: Time;
  expired: boolean;
  invite_token?: string;
}

export interface UserInviteInfo {
  email: string;
  name: string;
  expires_at: Time;
  valid: boolean;
  invited_by: string;
}

export interface PersonalAccessToken {
  id: Id;
  name: string;
  expiration_date: Time;
  created_by: Id;
  created_at: Time;
  last_used?: Time;
}

export interface GroupMinimum {
  id: Id;
  name: string;
  peers_count: number;
  resources_count: number;
  issued?: 'api' | 'jwt';
}

export interface Resource {
  id: Id;
  type: 'host' | 'subnet' | 'domain' | 'peer' | 'exit_node';
}

export interface Group extends GroupMinimum {
  peers: { id: Id; name: string }[] | null;
  resources: Resource[] | null;
}

export interface PeerLocalFlags {
  remote_jobs_allowed?: boolean;
  server_vnc_allowed?: boolean;
  disable_client_routes?: boolean;
  disable_server_routes?: boolean;
  disable_dns?: boolean;
  disable_firewall?: boolean;
  block_lan_access?: boolean;
  block_inbound?: boolean;
  lazy_connection_enabled?: boolean;
  pq_mlkem_enabled?: boolean;
  pq_mlkem_strict?: boolean;
  rosenpass_enabled?: boolean;
  rosenpass_permissive?: boolean;
}

export interface Peer {
  id: Id;
  name: string;
  created_at: Time;
  ip: string;
  ipv6?: string;
  network_addresses?: { net_ip: string; mac: string }[];
  connection_ip: string;
  connected: boolean;
  last_seen: Time;
  os: string;
  kernel_version: string;
  geoname_id: number;
  version: string;
  groups: GroupMinimum[];
  ssh_enabled: boolean;
  user_id: Id;
  hostname: string;
  ui_version: string;
  dns_label: string;
  login_expiration_enabled: boolean;
  login_expired: boolean;
  last_login: Time;
  inactivity_expiration_enabled: boolean;
  approval_required: boolean;
  country_code: string;
  city_name: string;
  serial_number: string;
  extra_dns_labels: string[];
  ephemeral: boolean;
  local_flags?: PeerLocalFlags;
  accessible_peers_count?: number;
}

export interface AccessiblePeer {
  id: Id;
  name: string;
  ip: string;
  ipv6?: string;
  dns_label: string;
  user_id: Id;
  os: string;
  country_code: string;
  city_name: string;
  geoname_id: number;
  connected: boolean;
  last_seen: Time;
}

export interface SetupKey {
  id: Id;
  key: string;
  name: string;
  expires: Time;
  type: string;
  valid: boolean;
  revoked: boolean;
  used_times: number;
  last_used: Time;
  state: string;
  auto_groups: Id[];
  updated_at: Time;
  usage_limit: number;
  ephemeral: boolean;
  allow_extra_dns_labels: boolean;
}

export type Protocol = 'all' | 'tcp' | 'udp' | 'icmp';

interface PolicyRuleBase {
  id?: Id;
  name: string;
  description?: string;
  enabled: boolean;
  action: 'accept' | 'drop';
  bidirectional: boolean;
  protocol: Protocol;
  ports?: string[];
  port_ranges?: { start: number; end: number }[];
  sourceResource?: Resource;
  destinationResource?: Resource;
}

export interface PolicyRule extends PolicyRuleBase {
  sources?: GroupMinimum[] | null;
  destinations?: GroupMinimum[] | null;
}

export interface PolicyRuleUpdate extends PolicyRuleBase {
  sources?: Id[];
  destinations?: Id[];
}

export interface Policy {
  id?: Id;
  name: string;
  description?: string;
  enabled: boolean;
  source_posture_checks: Id[];
  rules: PolicyRule[];
}

export interface PolicyUpdate {
  name: string;
  description?: string;
  enabled: boolean;
  source_posture_checks?: Id[];
  rules: PolicyRuleUpdate[];
}

export interface RouteRequest {
  description: string;
  network_id: string;
  enabled: boolean;
  peer?: Id;
  peer_groups?: Id[];
  network?: string;
  domains?: string[];
  metric: number;
  masquerade: boolean;
  groups: Id[];
  keep_route: boolean;
  access_control_groups?: Id[];
  skip_auto_apply?: boolean;
}

export interface Route extends RouteRequest {
  id: Id;
  network_type: string;
}

export interface Network {
  id: Id;
  name: string;
  description?: string;
  routers: Id[];
  routing_peers_count: number;
  resources: Id[];
  policies: Id[];
}

export interface NetworkResource {
  id: Id;
  type: 'host' | 'subnet' | 'domain';
  name: string;
  description?: string;
  address: string;
  enabled: boolean;
  groups: GroupMinimum[];
}

export interface NetworkRouter {
  id: Id;
  peer?: Id;
  peer_groups?: Id[];
  metric: number;
  masquerade: boolean;
  enabled: boolean;
}

export interface ExitNodePeer {
  peer_id: Id;
  metric: number;
  enabled: boolean;
}

export interface ExitNode {
  id: Id;
  name: string;
  description?: string;
  enabled: boolean;
  auto_apply?: boolean;
  peers: ExitNodePeer[];
}

export interface ExitRoute {
  id: Id;
  name: string;
  enabled: boolean;
  networks: string[];
  /** 出口编号，或 "direct"。 */
  via: Id | 'direct';
  groups: Id[];
}

export interface NameserverGroup {
  id: Id;
  name: string;
  description: string;
  nameservers: { ip: string; ns_type: 'udp'; port: number }[];
  enabled: boolean;
  groups: Id[];
  primary: boolean;
  domains: string[];
  search_domains_enabled: boolean;
}

export interface DnsSettings {
  disabled_management_groups: Id[];
}

export interface DnsRecord {
  id: Id;
  name: string;
  type: 'A' | 'AAAA' | 'CNAME';
  content: string;
  ttl: number;
}

export interface Zone {
  id: Id;
  name: string;
  domain: string;
  enabled?: boolean;
  enable_search_domain: boolean;
  distribution_groups: Id[];
  records: DnsRecord[];
}

export interface AuditEvent {
  id: Id;
  timestamp: Time;
  activity: string;
  activity_code: string;
  initiator_id: Id;
  initiator_name: string;
  initiator_email: string;
  target_id: Id;
  meta: Record<string, string>;
}

export interface Checks {
  nb_version_check?: { min_version: string };
  os_version_check?: {
    android?: { min_version: string };
    darwin?: { min_version: string };
    ios?: { min_version: string };
    linux?: { min_kernel_version: string };
    windows?: { min_kernel_version: string };
  };
  geo_location_check?: {
    locations: { country_code: string; city_name?: string }[];
    action: 'allow' | 'deny';
  };
  peer_network_range_check?: { ranges: string[]; action: 'allow' | 'deny' };
  process_check?: {
    processes: { linux_path?: string; mac_path?: string; windows_path?: string }[];
  };
  certificate_check?: { ca_certificates: string[] };
}

export interface PostureCheck {
  id: Id;
  name: string;
  description?: string;
  checks: Checks;
}

export type IdpType = 'oidc' | 'zitadel' | 'pocketid' | 'adfs';

export interface IdentityProvider {
  id?: Id;
  type: IdpType;
  name: string;
  issuer: string;
  client_id: string;
}

export interface AccountSettings {
  peer_login_expiration_enabled: boolean;
  peer_login_expiration: number;
  peer_inactivity_expiration_enabled: boolean;
  peer_inactivity_expiration: number;
  regular_users_view_blocked: boolean;
  groups_propagation_enabled?: boolean;
  jwt_groups_enabled?: boolean;
  jwt_groups_claim_name?: string;
  jwt_allow_groups?: string[];
  routing_peer_dns_resolution_enabled?: boolean;
  dns_domain?: string;
  network_range?: string;
  network_range_v6?: string;
  extra?: {
    peer_approval_enabled: boolean;
    user_approval_required: boolean;
    network_traffic_logs_enabled: boolean;
    network_traffic_logs_groups: Id[];
    network_traffic_packet_counter_enabled: boolean;
    user_email_mapping_enabled?: boolean;
  };
  lazy_connection_enabled?: boolean;
  auto_update_version?: string;
  auto_update_always?: boolean;
  metrics_push_enabled?: boolean;
  peer_login_select_account_enabled?: boolean;
  peer_hostname_collision_rejected?: boolean;
  pq_mlkem_mode?: 'off' | 'permissive' | 'strict';
  embedded_idp_enabled?: boolean;
  local_auth_disabled?: boolean;
  local_mfa_enabled?: boolean;
  ipv6_enabled_groups?: Id[];
}

export interface Account {
  id: Id;
  settings: AccountSettings;
  domain: string;
  domain_category: string;
  created_at: Time;
  created_by: Id;
  onboarding: { signup_form_pending: boolean; onboarding_flow_pending: boolean };
}

export interface Job {
  id: Id;
  created_at: Time;
  completed_at?: Time;
  triggered_by: Id;
  status: 'pending' | 'succeeded' | 'failed';
  failed_reason?: string;
  workload: {
    type: 'bundle';
    parameters: BundleParameters;
    result: { upload_key?: string };
  };
}

export interface BundleParameters {
  bundle_for: boolean;
  bundle_for_time: number;
  log_file_count: number;
  anonymize: boolean;
  anonymize_level?: 'default' | 'strict';
}

// ---- WWG 自己的接口 ----

export type CarrierKind = 'udp' | 'tcp' | 'tls' | 'raw';

export interface LinkPath {
  kind: CarrierKind;
  relay: string | null;
  mtu: number;
  active: boolean;
  dead: boolean;
  rtt_ms: number | null;
  min_ms: number | null;
  mbps: number | null;
}

export interface Link {
  peer: Id;
  up: boolean;
  tx_bps: number | null;
  rx_bps: number | null;
  wire_bps: number | null;
  loss: number | null;
  tx_loss: number | null;
  after_fec: number | null;
  tx_after_fec: number | null;
  residual: number | null;
  tx_residual: number | null;
  redundancy: number | null;
  fec: boolean | null;
  rtt_ms: number | null;
  min_rtt_ms: number | null;
  mtu: number | null;
  kind: CarrierKind | null;
  carriers: number | null;
  relayed: boolean | null;
  relay: string | null;
  capacity_mbps: number | null;
  cipher: string | null;
  tx_total: number | null;
  rx_total: number | null;
  paths?: LinkPath[];
}

export interface Pair extends Link {
  from: Id;
}

export interface PeerTick {
  t: number;
  links: Link[] | null;
}

export interface NetTick {
  t: number;
  bps: number | null;
  wire_bps: number | null;
  loss: number | null;
  residual: number | null;
  links_up: number | null;
  links_relayed: number | null;
  busiest: Pair[];
  lossy: Pair[];
  peers?: Record<Id, [number, number]>;
}

export interface DelayStats {
  min: number;
  mean: number;
  p99: number;
  jitter: number;
}

export interface SpeedResult {
  rate: number;
  loss: number;
  after_fec: number;
  residual: number;
  repair: number;
  rtx: number;
  dropped: number;
  delay: DelayStats | null;
}

export interface SpeedSample {
  phase: 'idle' | 'up' | 'down';
  t: number;
  mbps: number | null;
  rtt_ms: number | null;
  loss: number | null;
  residual: number | null;
}

export type SpeedDirection = 'both' | 'up' | 'down';

export interface SpeedTest {
  id: Id;
  from: Id;
  to: Id;
  direction: SpeedDirection;
  seconds: number;
  status: 'running' | 'done' | 'failed' | 'canceled';
  error: string | null;
  started_at: Time;
  finished_at: Time | null;
  started_by: Id;
  kind: CarrierKind | null;
  carriers: number | null;
  relayed: boolean | null;
  idle: DelayStats | null;
  up: SpeedResult | null;
  down: SpeedResult | null;
  samples?: SpeedSample[];
}

export interface WwgSettings {
  /** 网络的名字。 */
  name: string;
  fec: 'auto' | 'off';
  carriers: { kinds: CarrierKind[] };
  /** 例如 udp://203.0.113.10:4433。 */
  addrs: string[];
  rotate_days: number;
  last_rotated: Time | null;
  version: string;
}

export interface TotpStatus {
  enabled: boolean;
  required: boolean;
}

/** 由服务端分页的列表。 */
export interface Paged<T> {
  data: T[];
  page: number;
  page_size: number;
  total_records: number;
  total_pages: number;
}

/** 地区数据库的情况，见 API.md。 */
export interface GeoStatus {
  installed: boolean;
  type: string;
  cities: boolean;
  built_at: string;
  size: number;
  credit: { text: string; url: string } | null;
  busy: boolean;
  received: number;
  total: number | null;
  error: string;
}

// ---- 流量记录 ----

export interface TrafficEndpoint {
  id: Id;
  /** PEER、HOST_RESOURCE 等，不认识的是 UNKNOWN。 */
  type: string;
  name: string;
  geo_location: { city_name: string; country_code: string };
  os: string | null;
  /** 地址，TCP 和 UDP 带端口。 */
  address: string;
  dns_label: string | null;
}

/** 一段时间内同一来源到同一目标的流量，由其中一台设备报上来。 */
export interface TrafficFlow {
  flow_id: string;
  reporter_id: Id;
  source: TrafficEndpoint;
  destination: TrafficEndpoint;
  user: { id: Id; email: string; name: string };
  policy: { id: Id; name: string };
  icmp: { type: number; code: number };
  protocol: number;
  direction: 'INGRESS' | 'EGRESS' | 'DIRECTION_UNKNOWN';
  rx_bytes: number;
  rx_packets: number;
  tx_bytes: number;
  tx_packets: number;
  num_of_starts: number;
  num_of_ends: number;
  num_of_drops: number;
  window_start: string;
  window_end: string;
  events: { type: 'TYPE_START' | 'TYPE_END' | 'TYPE_DROP' | 'TYPE_UNKNOWN'; timestamp: string }[];
}

// ---- 对接别的系统 ----

export interface NotifyChannel {
  id: Id;
  type: 'email' | 'webhook';
  target?: { emails: string[] } | { url: string; headers?: Record<string, string> };
  event_types: string[];
  enabled: boolean;
  /** 最近一次没有送到的原因，送到以后就没有了。 */
  last_error?: string;
}

/** 控制器用来发邮件的服务器。host 为空表示没有设置。 */
export interface MailServer {
  host: string;
  port: number;
  security: 'tls' | 'starttls' | 'none';
  username: string;
  password_set: boolean;
  from: string;
}

export interface EventStream {
  id?: number;
  enabled?: boolean;
  platform?: string;
  created_at?: string;
  /** 请求头的值是 ****。 */
  config?: Record<string, string>;
  /** 最近一次没有送到的原因，送到以后就没有了。 */
  last_error?: string;
}
