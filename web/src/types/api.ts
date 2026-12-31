// NanoWAF Console API TypeScript types — 1:1 aligned with Rust backend structs

export type GuardMode = 'deceive' | 'block' | 'monitor';
export type ModuleMode = 'strict' | 'default' | 'monitor' | 'disable';
export type EventScope =
  | 'all'
  | 'attack'
  | 'acl'
  | 'cc'
  | 'waiting_room'
  | 'tamper'
  | 'captcha'
  | 'auth';
export type CcAction = 'challenge' | 'block' | 'tarpit' | 'quarantine';
export type SchemaEnforcementMode = 'off' | 'shadow' | 'enforce';
export type ActionType = 'allow' | 'monitor' | 'challenge' | 'tarpit' | 'deceive' | 'block';
export type LayerType = 'l0_protocol' | 'l1_web_semantic' | 'l2_anti_agent' | 'l3_response_guard';
export type SeverityType = 'low' | 'medium' | 'high' | 'critical';

export interface AuthMeResponse {
  authenticated: boolean;
  auth_disabled: boolean;
  username: string;
  role?: string;
  brand_name?: string;
  login_subtitle?: string;
  accent_color?: string;
  login_captcha_enabled?: boolean;
  oidc_enabled?: boolean;
  cas_enabled?: boolean;
  version: string;
}

export interface TelemetrySnapshot {
  total_requests: number;
  allowed_requests: number;
  blocked_requests: number;
  deceived_requests: number;
  monitored_alerts: number;
  l0_hits: number;
  l1_web_hits: number;
  l2_agent_hits: number;
  l3_response_hits: number;
  p50_latency_us: number;
  p95_latency_us: number;
  p99_latency_us: number;
  avg_latency_us: number;
}

export interface SeriesPoint {
  label: string;
  requests: number;
  blocked: number;
  deceived: number;
}

export interface QpsPoint {
  label: string;
  value: number;
}

export interface RankedItem {
  name: string;
  count: number;
}

export interface SiteTrafficCounter {
  access: number;
  blocked: number;
  deceived: number;
  status_4xx: number;
  status_5xx: number;
}

export interface DashboardAnalytics {
  access_total: number;
  visitor_ips: number;
  blocked_total: number;
  deceived_total: number;
  attack_ips: number;
  error_4xx_rate: number;
  error_5xx_rate: number;
  current_qps: number;
  qps_series: QpsPoint[];
  traffic_series: SeriesPoint[];
  status_breakdown: RankedItem[];
  client_os: RankedItem[];
  client_browsers: RankedItem[];
  top_attack_ips: RankedItem[];
  top_attack_categories: RankedItem[];
  top_sites: RankedItem[];
  top_paths: RankedItem[];
  top_referers: RankedItem[];
  site_stats: Record<string, SiteTrafficCounter>;
}

export interface RuleBundleSummary {
  version: number;
  source_dir: string | null;
  web_rules_count: number;
  agent_ua_signatures_count: number;
  ai_crawler_signatures_count?: number;
  honeypot_lures_count: number;
  honeypot_traps_count: number;
  fingerprint_chaos_enabled: boolean;
}

export interface SchemaRegistrySummary {
  version: number;
  source_dir: string | null;
  endpoints_count: number;
  operations_count: number;
  discovered_endpoints_count: number;
}

export interface ModelSummary {
  version: string;
  trees_count: number;
  trained_samples: number;
  ood_holdout_tpr: number;
  ood_holdout_fpr: number;
  block_threshold: number;
  source_path: string | null;
}

export interface DashboardResponse {
  mode: GuardMode;
  sites_count: number;
  enabled_sites_count: number;
  certs_count: number;
  quarantined_clients: number;
  learned_param_profiles: number;
  custom_rules_count: number;
  telemetry: TelemetrySnapshot;
  analytics: DashboardAnalytics;
  rule_bundle: RuleBundleSummary;
  schema_summary: SchemaRegistrySummary;
  model_summary: ModelSummary;
}

// --- Sites & SSL Certs ---

export interface SiteCaptchaConfig {
  enabled: boolean;
  mode?: 'pow' | 'slide' | 'strict' | string;
  difficulty: number;
  ttl_secs: number;
  paths: string[];
  verify_browser_telemetry?: boolean;
  require_browser_telemetry?: boolean;
}

export interface SiteAuthUser {
  username: string;
  password_hash: string;
}

export interface SiteAuthConfig {
  enabled: boolean;
  title: string;
  users: SiteAuthUser[];
  ttl_secs: number;
  exclude_paths: string[];
}

export type DynamicStrength = 'light' | 'standard' | 'aggressive' | 'extreme';
export type HtmlProtectMode = 'entity' | 'shell';

export interface SiteDynamicConfig {
  enabled: boolean;
  protect_html: boolean;
  protect_js: boolean;
  html_mode?: HtmlProtectMode;
  strength?: DynamicStrength;
  anti_debug?: boolean;
  watermark_enabled?: boolean;
  watermark_text?: string;
  paths: string[];
  exclude_paths?: string[];
  max_body_bytes?: number;
}

export interface SiteCcConfig {
  enabled: boolean;
  window_secs: number;
  max_requests: number;
  action: CcAction;
  ban_secs: number;
}

export interface SiteWaitingRoomConfig {
  enabled: boolean;
  max_concurrent: number;
  session_timeout_secs: number;
  paths: string[];
}

export interface TamperBaseline {
  path: string;
  sha256: string;
  content_type: string;
  snapshot_body: string;
  updated_at: string;
}

export interface SiteTamperConfig {
  enabled: boolean;
  auto_restore: boolean;
  alert_only: boolean;
  check_interval_secs?: number;
  paths: string[];
  baselines: TamperBaseline[];
}

export interface SiteHeaderRule {
  id: string;
  enabled: boolean;
  phase: 'request' | 'response';
  action: 'set' | 'add' | 'remove';
  name: string;
  value: string;
}

export interface RoutePolicy {
  block_threshold: number | null;
  allow_html_fields: string[];
  allow_code_fields: string[];
  disabled_rules: string[];
}

export interface ListenerStatus {
  listen_addr: string;
  port: number;
  is_default: boolean;
  active: boolean;
  site_names: string[];
  error?: string | null;
}

export type SiteType = 'reverse_proxy' | 'static' | 'redirect';
export type LoadBalanceStrategy = 'round_robin' | 'active_standby' | 'ip_hash' | 'least_conn';

export interface UpstreamTarget {
  url: string;
  weight: number;
  backup: boolean;
  enabled: boolean;
}

export interface HealthCheckConfig {
  enabled: boolean;
  path: string;
  interval_secs: number;
  timeout_secs: number;
  rise: number;
  fall: number;
  expected_statuses: number[];
}

export interface UpstreamHealthStatus {
  site_id: string;
  site_name: string;
  url: string;
  weight: number;
  backup: boolean;
  enabled: boolean;
  healthy: boolean;
  active_conns: number;
  last_status?: number | null;
  last_latency_ms?: number | null;
  last_error?: string | null;
  last_checked_at?: string | null;
}

export interface SiteGroup {
  id: string;
  name: string;
  comment: string;
  sort_order: number;
}

export interface StreamRouteConfig {
  id: string;
  name: string;
  enabled: boolean;
  listen_port: number;
  upstreams: string[];
  lb_strategy: LoadBalanceStrategy;
  proxy_protocol: boolean;
  connect_timeout_secs: number;
  comment: string;
}

export interface StreamListenerStatus {
  id: string;
  name: string;
  listen_addr: string;
  port: number;
  active: boolean;
  active_conns: number;
  error?: string | null;
}

export interface RouteConfig {
  id: string;
  name: string;
  enabled: boolean;
  comment: string;
  site_type?: SiteType;
  group_id?: string | null;
  hosts: string[];
  listen_ports?: number[];
  path_prefix: string;
  upstream: string;
  upstreams: string[];
  upstream_targets?: UpstreamTarget[];
  lb_strategy?: LoadBalanceStrategy;
  health_check?: HealthCheckConfig;
  dynamic_resolve?: boolean;
  static_root?: string;
  index_files?: string[];
  spa_fallback?: boolean;
  redirect_url?: string;
  redirect_code?: number;
  preserve_host: boolean;
  force_https?: boolean;
  https_port?: number | null;
  hsts_enabled?: boolean;
  hsts_max_age?: number;
  hsts_include_subdomains?: boolean;
  http2_enabled?: boolean;
  upstream_http2?: boolean;
  websocket_enabled?: boolean;
  gzip_enabled?: boolean;
  brotli_enabled?: boolean;
  compress_min_bytes?: number;
  proxy_protocol?: boolean;
  ssl_protocols?: string[];
  mode: GuardMode | null;
  cert_id: string | null;
  deceive_enabled: boolean;
  schema_enabled: boolean | null;
  maintenance_mode?: boolean;
  sso_enabled?: boolean;
  policy: RoutePolicy;
  captcha: SiteCaptchaConfig;
  auth: SiteAuthConfig;
  dynamic_protect: SiteDynamicConfig;
  cc: SiteCcConfig;
  waiting_room?: SiteWaitingRoomConfig;
  tamper?: SiteTamperConfig;
  header_rules?: SiteHeaderRule[];
}

export interface SitesListResponse {
  sites: RouteConfig[];
  site_stats: Record<string, SiteTrafficCounter>;
  listeners?: ListenerStatus[];
  site_groups?: SiteGroup[];
  upstream_health?: UpstreamHealthStatus[];
}

export interface DnsProviderConfig {
  id: string;
  name: string;
  provider: 'cloudflare' | 'aliyun' | 'dnspod' | string;
  api_token: string;
  access_key_id: string;
  access_key_secret: string;
  comment: string;
  created_at: string;
}

export interface SslCertConfig {
  id: string;
  name: string;
  domains: string[];
  cert_path: string;
  key_path: string;
  self_signed: boolean;
  source?: 'upload' | 'self_signed' | 'acme' | string;
  key_algorithm?: string;
  issuer?: string;
  fingerprint_sha256?: string;
  acme_directory?: string | null;
  acme_email?: string | null;
  challenge_type?: string | null;
  dns_provider_id?: string | null;
  auto_renew?: boolean;
  last_renew_error?: string | null;
  created_at: string;
  expires_at: string | null;
}

export interface CertsListResponse {
  certs: SslCertConfig[];
  related_sites?: Record<string, string[]>;
  tls_active: boolean;
}

// --- Events & Quarantine ---

export interface Finding {
  layer: LayerType;
  category: string;
  rule_id: string;
  severity: SeverityType;
  score: number;
  location: string;
  matched_sample: string;
  explanation: string;
  token_trace?: string;
}

export interface SecurityEvent {
  timestamp: string;
  request_id: string;
  client_ip: string;
  client_id: string;
  method: string;
  path: string;
  route_name: string;
  action: ActionType;
  status_code: number;
  total_score: number;
  agent_risk_score: number;
  latency_us: number;
  reason: string;
  findings: Finding[];
  host: string;
  query: string;
  user_agent: string;
  referer: string;
  req_headers: [string, string][];
  req_body_preview: string;
  ja4?: string | null;
  nanoscore?: number | null;
  nanoscore_top: [string, number][];
  country?: string | null;
  province?: string | null;
  city?: string | null;
  asn?: number | null;
  asn_org?: string | null;
}

export interface PagedEventsResponse {
  total: number;
  page: number;
  page_size: number;
  items: SecurityEvent[];
}

export interface EventGroupSummary {
  client_ip: string;
  route_name: string;
  host: string;
  count: number;
  blocked_count: number;
  deceived_count: number;
  max_score: number;
  top_category: string;
  first_seen: string;
  last_seen: string;
  duration_secs: number;
  latest_request_id: string;
  latest_path: string;
  latest_action: ActionType;
}

export interface PagedEventGroupsResponse {
  total: number;
  page: number;
  page_size: number;
  items: EventGroupSummary[];
}

export interface QuarantinedClientInfo {
  client_id: string;
  client_ip?: string;
  ban_kind?: 'sinkhole' | 'ai_quarantine' | string;
  remaining_secs: number;
  agent_risk_score: number;
  mutation_events: number;
  reason: string;
}

export interface UnifiedBanEntry {
  id: string;
  source: 'sinkhole' | 'ai_quarantine' | 'cc_rate_limit' | string;
  client_id: string;
  client_ip: string;
  reason: string;
  remaining_secs: number;
  agent_risk_score: number;
  mutation_events: number;
}

export interface AutoBanPolicySnapshot {
  auto_ban_enabled: boolean;
  ban_scope?: 'ip_and_session' | 'session_only' | string;
  sinkhole_enabled: boolean;
  sinkhole_duration_secs: number;
  quarantine_secs: number;
  exempt_loopback_auto_ban: boolean;
  l2_enabled: boolean;
  anti_ai_scanner_mode: ModuleMode;
}

export interface UnifiedBansResponse {
  policy: AutoBanPolicySnapshot;
  total: number;
  bans: UnifiedBanEntry[];
}

// --- Protections ---

export interface PolicyModulesConfig {
  sqli: ModuleMode;
  xss: ModuleMode;
  rce: ModuleMode;
  code_injection?: ModuleMode;
  path_traversal: ModuleMode;
  file_include?: ModuleMode;
  file_upload?: ModuleMode;
  ssti: ModuleMode;
  ssrf: ModuleMode;
  xxe: ModuleMode;
  deserialization: ModuleMode;
  dotnet_deser?: ModuleMode;
  graphql: ModuleMode;
  protocol: ModuleMode;
  csrf?: ModuleMode;
  response_dlp: ModuleMode;
  anti_ai_scanner: ModuleMode;
}

export interface RuleCondition {
  key: string;
  op: string;
  value: string;
  header_name?: string | null;
}

export interface CustomRule {
  id: string;
  name: string;
  enabled: boolean;
  priority?: number;
  author?: string;
  phase?: 'request' | 'response' | string;
  target: string;
  header_name?: string | null;
  match_type: string;
  pattern: string;
  conditions: RuleCondition[];
  match_mode: string;
  action: string;
  score: number;
  comment: string;
  hits_today?: number;
  hits_total?: number;
}

export interface IpListEntry {
  id: string;
  cidr: string;
  list_type: 'allow' | 'deny';
  comment: string;
  enabled: boolean;
  created_at: string;
}

export interface CcRule {
  id: string;
  name: string;
  enabled: boolean;
  site_id: string | null;
  path_prefix: string;
  rule_type?: 'rate' | 'error_rate' | string;
  error_status_codes?: number[];
  count_by?: 'ip' | 'session_cookie' | 'session_header' | 'session_query' | string;
  session_key?: string;
  block_scope?: 'site' | 'matched_url' | string;
  user_agent_contains?: string;
  ip_group_id?: string | null;
  exempt_ip_groups?: string[];
  window_secs: number;
  max_requests: number;
  action: CcAction;
  ban_secs: number;
  comment: string;
}

// --- Rule Bundle & Deception ---

export interface DeclarativeRuleCondition {
  target: string;
  header_name?: string | null;
  match_type: string;
  pattern: string;
  negate?: boolean;
}

export interface DeclarativeRule {
  id: string;
  name: string;
  category: string;
  severity: SeverityType;
  score: number;
  action: string;
  enabled: boolean;
  match_logic: string;
  conditions: DeclarativeRuleCondition[];
}

export interface AgentUaSigDef {
  pattern: string;
  score: number;
  label: string;
}

export interface LureDef {
  id: string;
  enabled: boolean;
  trigger: string;
  place: string;
  header_name?: string | null;
  content: string;
}

export interface HeaderKV {
  name: string;
  value: string;
}

export interface TrapDef {
  id: string;
  enabled: boolean;
  name: string;
  method?: string | null;
  path?: string | null;
  path_prefix?: string | null;
  path_regex?: string | null;
  query_regex?: string | null;
  body_regex?: string | null;
  header_name?: string | null;
  header_regex?: string | null;
  status: number;
  content_type: string;
  headers: HeaderKV[];
  tarpit_ms: number;
  action: string;
  scanner_only?: boolean;
  body: string;
}

export interface HeaderKV {
  name: string;
  value: string;
}

export interface FingerprintConfig {
  enabled: boolean;
  strip_headers: string[];
  poison_mode: 'off' | 'scanners_and_suspects' | 'all_4xx' | string;
  chaos_mode: boolean;
  chaos_html_on_scanner_4xx: boolean;
  chaos_html_snippet: string;
  fake_favicon_enabled: boolean;
  fake_favicon_path?: string | null;
  rotate_favicon: boolean;
  chaos_headers: HeaderKV[];
}

export interface SinkholeConfig {
  enabled: boolean;
  duration_secs: number;
  tarpit_ms: number;
  context_drain_entries: number;
  canary_prefix: string;
  realistic_sinkhole: boolean;
  custom_body?: string | null;
}

export interface RuleBundleDetail {
  summary: RuleBundleSummary;
  writable_dir?: string | null;
  plugin_sources?: Record<string, string>;
  web_rules: DeclarativeRule[];
  agent_ua_signatures: AgentUaSigDef[];
  ai_crawler_signatures?: AgentUaSigDef[];
  honeypot_lures: LureDef[];
  honeypot_traps: TrapDef[];
  fingerprint?: FingerprintConfig;
  sinkhole?: SinkholeConfig;
}

// --- Simulation / Playground ---

export interface NanoScoreResult {
  global_score: number;
  sqli_score: number;
  xss_score: number;
  rce_score: number;
  evasion_score: number;
  raw_probability: number;
  model_version: string;
  top_contributors: [string, number][];
}

export interface DeceptionResponse {
  trap_id: string;
  trap_action: string;
  status: number;
  content_type: string;
  headers: [string, string][];
  body: number[];
  tarpit_ms: number;
  matched_summary: string;
}

export interface InspectionDecision {
  request_id: string;
  action: ActionType;
  total_score: number;
  tarpit_ms: number;
  status_code: number;
  reason: string;
  latency_us: number;
  findings: Finding[];
  client_id: string;
  agent_risk_score: number;
  is_scanner_or_suspect: boolean;
  canary_token?: string | null;
  deception_response?: DeceptionResponse | null;
  nanoscore?: NanoScoreResult | null;
}

// --- System Settings ---

export interface ServerSettings {
  proxy_listen: string;
  admin_listen: string;
  mode: GuardMode;
  src_ip_mode: 'trusted_proxy' | 'socket_ip' | 'header' | string;
  src_ip_header: string;
  trusted_proxies: string[];
  strict_path_forwarding: boolean;
  opaque_block_responses: boolean;
  custom_block_title: string;
  custom_block_message: string;
  max_body_bytes: number;
  max_headers: number;
  max_header_bytes: number;
  max_json_depth: number;
  audit_log_path: string | null;
  rules_dir: string | null;
  certs_dir: string;
  ssl_protocols?: string[];
  ssl_cipher_profile?: string;
  proxy_protocol_enabled?: boolean;
  admin_no_auth: boolean;
}

export interface SchemaConfig {
  enabled: boolean;
  schemas_dir: string | null;
  mode: SchemaEnforcementMode;
  block_undocumented_paths: boolean;
  strict_unknown_params: boolean;
  auto_discovery: boolean;
}

export interface NanoScoreConfig {
  enabled: boolean;
  model_path: string | null;
  block_threshold: number;
  shadow_only: boolean;
}

export interface ResponseGuardConfig {
  enabled: boolean;
  block_sensitive_leaks: boolean;
  detect_error_oracles: boolean;
  sanitize_5xx_errors: boolean;
}

export interface L1WebConfig {
  enabled: boolean;
  block_threshold: number;
  sqli: boolean;
  xss: boolean;
  rce: boolean;
  path_traversal: boolean;
  ssti: boolean;
  ssrf: boolean;
  graphql_max_depth: number;
  graphql_max_aliases: number;
  graphql_block_introspection: boolean;
}

export interface L2AgentConfig {
  enabled: boolean;
  auto_ban_enabled?: boolean;
  ban_scope?: 'ip_and_session' | 'session_only' | string;
  sinkhole_enabled?: boolean;
  sinkhole_duration_secs?: number;
  exempt_loopback_auto_ban?: boolean;
  window_secs: number;
  mutation_loop_threshold: number;
  break_feedback_loop: boolean;
  tarpit_base_ms: number;
  tarpit_max_ms: number;
  max_concurrent_tarpits: number;
  idor_distinct_id_threshold: number;
  probe_error_threshold: number;
  rpm_limit: number;
  quarantine_secs: number;
  detect_automation_headers: boolean;
  max_tracked_clients: number;
  profiler_quorum_clients: number;
  profiler_min_samples: number;
  profiler_anomaly_score: number;
  ai_crawler_action?: 'deceive' | 'block' | 'challenge' | 'monitor' | 'allow' | string;
  detect_scraper_behavior?: boolean;
  scraper_page_threshold?: number;
  scraper_cadence_min_samples?: number;
  honeypot_paths: string[];
}

export interface StealthAntiAiConfig {
  enabled: boolean;
  silent_business_null: boolean;
  mirror_sinkhole: boolean;
  stealth_canary: boolean;
  chaos_scanners_only: boolean;
  detect_differential_probes: boolean;
  edge_path_prefix: string;
  cookie_prefix: string;
}

export interface SiteMirrorStatus {
  site: string;
  clean_samples: number;
  routes_learned: number;
  has_404_template: boolean;
  has_400_template: boolean;
  has_401_template: boolean;
  has_json_envelope: boolean;
  median_latency_ms: number;
  request_id_header?: string | null;
}

export interface UpstreamMirrorSummary {
  sites_learned: number;
  routes_learned: number;
  templates_404: number;
  templates_400: number;
  envelopes_learned: number;
  sites: SiteMirrorStatus[];
}

export interface StealthPolicyResponse {
  stealth: StealthAntiAiConfig;
  mirror: UpstreamMirrorSummary;
}

export interface SystemSettingsResponse {
  server: ServerSettings;
  listeners?: ListenerStatus[];
  schema: SchemaConfig;
  nanoscore: NanoScoreConfig;
  response_guard: ResponseGuardConfig;
  l1_web: L1WebConfig;
  l2_agent: L2AgentConfig;
  stealth?: StealthAntiAiConfig;
}

// --- SafeLine VIP-Parity Types (100% Free in NanoWAF) ---

export interface PostureSeriesPoint {
  label: string;
  attack: number;
  acl: number;
  cc: number;
  waiting_room: number;
  captcha: number;
  auth: number;
  tamper: number;
}

export interface SecurityPosture {
  attack_count: number;
  acl_count: number;
  cc_count: number;
  waiting_room_count: number;
  captcha_count: number;
  auth_count: number;
  tamper_count: number;
  series: PostureSeriesPoint[];
  web_attack_distribution: RankedItem[];
  acl_rule_distribution: RankedItem[];
  top_attack_pages: RankedItem[];
  top_attack_domains: RankedItem[];
  top_attack_ips: RankedItem[];
  top_captcha_ips: RankedItem[];
  top_cc_ips: RankedItem[];
  realtime_events: SecurityEvent[];
}

export interface WaitingRoomSiteStatus {
  site_id: string;
  site_name: string;
  enabled: boolean;
  max_concurrent: number;
  session_timeout_secs: number;
  active_count: number;
  queued_count: number;
}

export interface DashboardPostureResponse {
  posture: SecurityPosture;
  current_qps: number;
  qps_series: QpsPoint[];
  access_total: number;
  blocked_total: number;
  deceived_total: number;
  visitor_ips: number;
  attack_ips: number;
  top_sites: RankedItem[];
  waiting_room: WaitingRoomSiteStatus[];
}

export interface SavedReport {
  id: string;
  name: string;
  site_filter: string | null;
  window_mins: number;
  created_at: string;
  total_requests: number;
  blocked_total: number;
  deceived_total: number;
  visitor_ips: number;
  attack_ips: number;
  error_4xx_rate: number;
  error_5xx_rate: number;
  attack_count: number;
  acl_count: number;
  cc_count: number;
  waiting_room_count: number;
  captcha_count: number;
  auth_count: number;
  tamper_count: number;
  top_attack_ips: RankedItem[];
  top_attack_categories: RankedItem[];
  top_attack_pages: RankedItem[];
  top_attack_domains: RankedItem[];
  top_sites: RankedItem[];
}

export interface GlobalSsoConfig {
  enabled: boolean;
  title: string;
  ttl_secs: number;
  users: SiteAuthUser[];
}

export interface AlertChannel {
  id: string;
  name: string;
  kind: 'dingtalk' | 'feishu' | 'wecom' | 'webhook' | 'syslog' | 'email' | 'telegram' | 'discord';
  enabled: boolean;
  endpoint: string;
  secret?: string | null;
  site_ids?: string[];
  categories?: string[];
  smtp_username?: string;
  smtp_from?: string;
  smtp_to?: string[];
  smtp_use_tls?: boolean;
  telegram_chat_id?: string;
}

export interface AlertConfig {
  enabled: boolean;
  cooldown_secs: number;
  on_high_attack: boolean;
  on_tamper: boolean;
  on_cc_ban: boolean;
  on_honeypot: boolean;
  on_bot?: boolean;
  on_auth?: boolean;
  on_waiting_room?: boolean;
  on_report?: boolean;
  on_system?: boolean;
  channels: AlertChannel[];
}

export interface CustomErrorPagesConfig {
  accent_color: string;
  block_403_html: string;
  rate_limit_429_html: string;
  maintenance_503_html: string;
  captcha_468_html: string;
  waiting_room_465_html: string;
  auth_467_html: string;
}

export interface Ja4BlacklistEntry {
  id: string;
  ja4: string;
  label: string;
  action: 'block' | 'challenge' | 'deceive' | 'monitor';
  enabled: boolean;
  created_at: string;
}

export interface IpFeedGroup {
  id: string;
  name: string;
  list_type: 'deny' | 'allow';
  source_url?: string | null;
  enabled: boolean;
  updated_at: string;
  comment: string;
  cidrs: string[];
}

export interface ApiTokenItem {
  id: string;
  name: string;
  prefix: string;
  enabled: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface ConsoleSecurityConfig {
  brand_name: string;
  login_subtitle?: string;
  accent_color?: string;
  logo_light_data_url?: string;
  logo_dark_data_url?: string;
  favicon_data_url?: string;
  login_captcha_enabled?: boolean;
  max_login_failures: number;
  lockout_secs: number;
  session_ttl_hours: number;
  allow_ips: string[];
  oidc_enabled?: boolean;
  oidc_auth_url?: string;
  oidc_token_url?: string;
  oidc_userinfo_url?: string;
  oidc_client_id?: string;
  oidc_client_secret?: string;
  oidc_redirect_uri?: string;
  oidc_default_role?: string;
  cas_enabled?: boolean;
  cas_server_url?: string;
  cas_service_url?: string;
  cas_default_role?: string;
}

// --- Phase 2-6 Types (Storage, Logs, Schedules, GeoIP, Subscriptions, RBAC, Cluster, AI/MCP) ---

export interface StorageConfig {
  enabled: boolean;
  db_path: string;
  retention_days: number;
  access_log_retention_days: number;
  access_log_enabled: boolean;
  max_db_mb: number;
}

export interface StorageStats {
  backend: string;
  db_path: string;
  file_size_bytes: number;
  security_events_count: number;
  access_logs_count: number;
  challenge_logs_count: number;
  audit_logs_count: number;
  reports_count: number;
  minute_metrics_count: number;
  dropped_writes: number;
}

export interface ReportSchedule {
  id: string;
  name: string;
  enabled: boolean;
  frequency: 'daily' | 'weekly' | 'monthly' | string;
  hour_utc: number;
  site_filter: string | null;
  notify_alerts: boolean;
  last_run_at: string | null;
}

export interface AccessLogEntry {
  id: number;
  timestamp: string;
  request_id: string;
  client_ip: string;
  country?: string | null;
  asn?: number | null;
  method: string;
  host: string;
  path: string;
  query: string;
  route_name: string;
  status_code: number;
  is_waf_response: boolean;
  bytes_sent: number;
  latency_ms: number;
  user_agent: string;
  protocol: string;
}

export interface ChallengeLogEntry {
  id: number;
  timestamp: string;
  request_id: string;
  kind: 'captcha' | 'auth' | 'waiting_room' | string;
  client_ip: string;
  route_name: string;
  host: string;
  path: string;
  username: string;
  outcome: string;
  detail: string;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  actor: string;
  actor_role: string;
  client_ip: string;
  action: string;
  resource: string;
  detail: string;
  status: string;
}

export interface GeoInfo {
  continent_code?: string | null;
  country_code?: string | null;
  country_name?: string | null;
  province?: string | null;
  city?: string | null;
  asn?: number | null;
  asn_org?: string | null;
}

export interface GeoDbStatus {
  city_db_loaded: boolean;
  city_db_path?: string | null;
  asn_db_loaded: boolean;
  asn_db_path?: string | null;
}

export interface RuleSubscription {
  id: string;
  name: string;
  kind: 'ip_group' | 'ja4' | 'web_rules' | string;
  url: string;
  enabled: boolean;
  interval_mins: number;
  last_sync_at?: string | null;
  last_error?: string | null;
  item_count: number;
}

export interface ConsoleUserItem {
  id: string;
  username: string;
  role: 'super_admin' | 'admin' | 'operator' | 'auditor' | 'read_only' | string;
  enabled: boolean;
  totp_enabled: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface ClusterConfig {
  role: 'standalone' | 'master' | 'slave' | string;
  node_id: string;
  node_name: string;
  master_url: string;
  pairing_token: string;
  sync_interval_secs: number;
  sync_sites: boolean;
  sync_certs: boolean;
  sync_rules: boolean;
  last_sync_at?: string | null;
  last_sync_error?: string | null;
  last_snapshot_hash?: string | null;
}

export interface SlaveNodeStatus {
  node_id: string;
  node_name: string;
  version: string;
  remote_ip: string;
  last_seen_at: string;
  last_sync_ok: boolean;
  last_sync_error?: string | null;
  snapshot_hash: string;
}

export interface AiConfig {
  enabled: boolean;
  api_base_url: string;
  api_key: string;
  model: string;
  mcp_enabled: boolean;
}

export interface AiEventAnalysis {
  provider: string;
  risk_level: string;
  summary: string;
  attack_vector: string;
  false_positive_assessment: string;
  recommended_actions: string[];
}

export interface VersionCheckInfo {
  current_version: string;
  latest_version: string;
  latest_tag: string;
  has_update: boolean;
  release_name: string;
  release_notes: string;
  release_url: string;
  published_at: string;
  target: string;
  asset_name?: string | null;
  asset_url?: string | null;
  asset_size: number;
  checksums_url?: string | null;
  deployment_mode: 'docker' | 'binary' | string;
  can_self_update: boolean;
  self_update_note: string;
  checked_at: string;
}

export interface UpgradeProgress {
  state:
    | 'idle'
    | 'checking'
    | 'downloading'
    | 'verifying'
    | 'extracting'
    | 'smoke_testing'
    | 'installing'
    | 'restarting'
    | 'completed'
    | 'failed'
    | string;
  target_version?: string | null;
  downloaded_bytes: number;
  total_bytes: number;
  message: string;
  error?: string | null;
  started_at?: string | null;
  updated_at: string;
}

// --- Vulnerability Patch & Deception Plugin Repository ---

export interface PluginCatalogView {
  id: string;
  name: string;
  version: string;
  recommended: boolean;
  author: string;
  vendor: string;
  category: string;
  tags: string[];
  cves: string[];
  description: string;
  rules_count: number;
  enabled_rules_count: number;
  traps_count: number;
  lures_count: number;
  ua_sigs_count: number;
  source_registry: string;
  download_url?: string | null;
  installed: boolean;
  installed_version?: string | null;
  has_update?: boolean;
  installed_at?: string | null;
}

export interface PluginPack {
  id: string;
  name: string;
  version: string;
  recommended?: boolean;
  author: string;
  vendor: string;
  category: string;
  tags: string[];
  cves: string[];
  description: string;
  rules: DeclarativeRule[];
  ua_signatures: AgentUaSigDef[];
  lures: LureDef[];
  traps: TrapDef[];
}

export interface PluginRegistryConfig {
  id: string;
  name: string;
  index_url: string;
  enabled: boolean;
  last_sync_at?: string | null;
  last_error?: string | null;
  plugin_count: number;
}

export interface PluginListResponse {
  plugins: PluginCatalogView[];
  registries: PluginRegistryConfig[];
  writable_dir?: string | null;
  repository_url?: string;
  plugins_repo_url?: string;
  submit_pr_url?: string;
  official_index_url?: string;
}

export interface PluginDetailResponse {
  ok: boolean;
  pack: PluginPack;
  yaml: string;
  installed: boolean;
  source_registry?: string;
}
