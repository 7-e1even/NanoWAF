import type {
  AccessLogEntry,
  AgentUaSigDef,
  AiConfig,
  AiEventAnalysis,
  AlertChannel,
  AlertConfig,
  ApiTokenItem,
  AuditLogEntry,
  AuthMeResponse,
  AutoBanPolicySnapshot,
  CcRule,
  CertsListResponse,
  ChallengeLogEntry,
  ClusterConfig,
  ConsoleSecurityConfig,
  ConsoleUserItem,
  CustomErrorPagesConfig,
  CustomRule,
  DashboardPostureResponse,
  DashboardResponse,
  DeclarativeRule,
  DnsProviderConfig,
  EventScope,
  FingerprintConfig,
  GeoDbStatus,
  GeoInfo,
  GlobalSsoConfig,
  GuardMode,
  InspectionDecision,
  IpFeedGroup,
  IpListEntry,
  Ja4BlacklistEntry,
  ListenerStatus,
  LureDef,
  ModelSummary,
  PagedEventGroupsResponse,
  PagedEventsResponse,
  PluginDetailResponse,
  PluginListResponse,
  PluginPack,
  PluginRegistryConfig,
  PolicyModulesConfig,
  QuarantinedClientInfo,
  ReportSchedule,
  RouteConfig,
  RuleBundleDetail,
  RuleBundleSummary,
  RuleSubscription,
  SavedReport,
  SchemaRegistrySummary,
  SecurityEvent,
  SinkholeConfig,
  SiteGroup,
  SitesListResponse,
  SlaveNodeStatus,
  SslCertConfig,
  StealthAntiAiConfig,
  StealthPolicyResponse,
  StorageConfig,
  StorageStats,
  StreamListenerStatus,
  StreamRouteConfig,
  SystemSettingsResponse,
  TrapDef,
  UnifiedBansResponse,
  UpgradeProgress,
  UpstreamHealthStatus,
  VersionCheckInfo,
  WaitingRoomSiteStatus,
} from '@/types/api'
import { tr } from './i18n'

type UnauthorizedListener = () => void
let onUnauthorized: UnauthorizedListener | null = null

export function setUnauthorizedListener(fn: UnauthorizedListener | null) {
  onUnauthorized = fn
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  suppressAuthRedirect = false
): Promise<T> {
  const headers = new Headers(options.headers)
  if (
    options.body !== undefined &&
    typeof options.body === 'string' &&
    !headers.has('Content-Type')
  ) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers,
  })

  if (res.status === 401 && !suppressAuthRedirect) {
    onUnauthorized?.()
  }

  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }

  if (!res.ok) {
    const errMsg =
      typeof data === 'object' && data !== null && 'error' in data
        ? String((data as { error: unknown }).error)
        : typeof data === 'object' && data !== null && 'message' in data
          ? String((data as { message: unknown }).message)
          : tr(`Request failed (${res.status})`, `请求失败 (${res.status})`)
    throw new ApiError(errMsg, res.status)
  }

  return data as T
}

function unwrapArray<T>(data: unknown, ...keys: string[]): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === 'object') {
    for (const k of keys) {
      const val = (data as Record<string, unknown>)[k]
      if (Array.isArray(val)) return val as T[]
    }
  }
  return []
}

export const api = {
  // --- Auth ---
  authMe: () => request<AuthMeResponse>('/api/auth/me', {}, true),
  getLoginCaptcha: () =>
    request<{ ok: boolean; captcha_id: string; svg: string }>(
      '/api/auth/captcha',
      {},
      true
    ),
  login: (
    password: string,
    opts?: {
      username?: string
      totp_code?: string
      captcha_id?: string
      captcha_code?: string
    }
  ) =>
    request<{
      ok: boolean
      username?: string
      role?: string
      require_totp?: boolean
      require_captcha?: boolean
      error?: string
    }>(
      '/api/auth/login',
      {
        method: 'POST',
        body: JSON.stringify({
          username: opts?.username || 'admin',
          password,
          ...(opts?.totp_code ? { totp_code: opts.totp_code } : {}),
          ...(opts?.captcha_id ? { captcha_id: opts.captcha_id } : {}),
          ...(opts?.captcha_code ? { captcha_code: opts.captcha_code } : {}),
        }),
      },
      true
    ),
  logout: () =>
    request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }, true),
  changePassword: (current_password: string, new_password: string) =>
    request<{ ok: boolean }>('/api/auth/password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    }),

  // --- Dashboard & Mode ---
  getDashboard: (windowMins = 60) =>
    request<DashboardResponse>(
      `/api/dashboard/analytics?window_mins=${windowMins}`
    ),
  setMode: (mode: GuardMode) =>
    request<{ ok: boolean; mode: GuardMode }>('/api/mode', {
      method: 'POST',
      body: JSON.stringify({ mode }),
    }),

  // --- Sites & Listeners ---
  getListeners: () =>
    request<{
      proxy_listen: string
      admin_listen: string
      listeners: ListenerStatus[]
    }>('/api/listeners'),
  getSites: () => request<SitesListResponse>('/api/sites'),
  createSite: (site: RouteConfig) =>
    request<{ ok: boolean; site: RouteConfig; listeners?: ListenerStatus[] }>(
      '/api/sites',
      {
        method: 'POST',
        body: JSON.stringify(site),
      }
    ),
  updateSite: (id: string, site: RouteConfig) =>
    request<{ ok: boolean; site: RouteConfig; listeners?: ListenerStatus[] }>(
      `/api/sites/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(site),
      }
    ),
  deleteSite: (id: string) =>
    request<{ ok: boolean; deleted: boolean; id: string }>(
      `/api/sites/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  getSiteNginx: (id: string) =>
    request<{ ok: boolean; site_id: string; snippet: string }>(
      `/api/sites/${encodeURIComponent(id)}/nginx`
    ),
  testUpstream: (upstream: string) =>
    request<{
      ok: boolean
      reachable: boolean
      status_code?: number | null
      latency_ms: number
      error?: string | null
    }>('/api/sites/test-upstream', {
      method: 'POST',
      body: JSON.stringify({ upstream }),
    }),
  getSitesHealth: () =>
    request<{ items: UpstreamHealthStatus[] }>('/api/sites/health'),
  probeSiteHealth: (id: string) =>
    request<{ ok: boolean; items: UpstreamHealthStatus[] }>(
      `/api/sites/${encodeURIComponent(id)}/health/probe`,
      { method: 'POST' }
    ),

  // --- Site Groups ---
  getSiteGroups: () => request<{ groups: SiteGroup[] }>('/api/site-groups'),
  upsertSiteGroup: (group: SiteGroup) =>
    request<{ ok: boolean; group: SiteGroup }>(
      group.id ? `/api/site-groups/${encodeURIComponent(group.id)}` : '/api/site-groups',
      {
        method: group.id ? 'PUT' : 'POST',
        body: JSON.stringify(group),
      }
    ),
  deleteSiteGroup: (id: string) =>
    request<{ ok: boolean; deleted: boolean; id: string }>(
      `/api/site-groups/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  // --- L4 TCP Stream Proxy Routes ---
  getStreamRoutes: () =>
    request<{ routes: StreamRouteConfig[]; statuses: StreamListenerStatus[] }>(
      '/api/stream-routes'
    ),
  upsertStreamRoute: (route: StreamRouteConfig, isEdit = false) =>
    request<{
      ok: boolean
      route: StreamRouteConfig
      statuses: StreamListenerStatus[]
    }>(
      isEdit && route.id
        ? `/api/stream-routes/${encodeURIComponent(route.id)}`
        : '/api/stream-routes',
      {
        method: isEdit && route.id ? 'PUT' : 'POST',
        body: JSON.stringify(route),
      }
    ),
  deleteStreamRoute: (id: string) =>
    request<{
      ok: boolean
      deleted: boolean
      id: string
      statuses: StreamListenerStatus[]
    }>(`/api/stream-routes/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // --- SSL Certs ---
  getCerts: () => request<CertsListResponse>('/api/certs'),
  uploadCert: (payload: {
    name: string
    domains: string[]
    cert_pem: string
    key_pem: string
  }) =>
    request<{ ok: boolean; cert: SslCertConfig }>('/api/certs/upload', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  generateSelfSignedCert: (payload: {
    name: string
    domains: string[]
    key_algorithm?: string
  }) =>
    request<{ ok: boolean; cert: SslCertConfig }>('/api/certs/self-signed', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  issueAcmeCert: (payload: {
    name: string
    domains: string[]
    email: string
    challenge_type: 'http-01' | 'dns-01'
    dns_provider_id?: string | null
    key_algorithm?: 'ECDSA' | 'RSA'
    directory_url?: string | null
    auto_renew?: boolean
  }) =>
    request<{ ok: boolean; cert: SslCertConfig }>('/api/certs/acme', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  renewAcmeCert: (id: string) =>
    request<{ ok: boolean; cert: SslCertConfig }>(
      `/api/certs/${encodeURIComponent(id)}/renew`,
      { method: 'POST' }
    ),
  getDnsProviders: () =>
    request<{ providers: DnsProviderConfig[] }>('/api/dns-providers'),
  upsertDnsProvider: (prov: DnsProviderConfig) =>
    request<{ ok: boolean; provider: DnsProviderConfig }>(
      prov.id ? `/api/dns-providers/${encodeURIComponent(prov.id)}` : '/api/dns-providers',
      { method: prov.id ? 'PUT' : 'POST', body: JSON.stringify(prov) }
    ),
  deleteDnsProvider: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/dns-providers/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  deleteCert: (id: string) =>
    request<{ ok: boolean; deleted: boolean; id: string }>(
      `/api/certs/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  // --- Events & Quarantine ---
  getEvents: (params: {
    page?: number
    page_size?: number
    ip?: string
    path?: string
    site?: string
    action?: string
    category?: string
    scope?: EventScope
  }) => {
    const sp = new URLSearchParams()
    if (params.page) sp.set('page', String(params.page))
    if (params.page_size) sp.set('page_size', String(params.page_size))
    if (params.ip) sp.set('ip', params.ip)
    if (params.path) sp.set('path', params.path)
    if (params.site) sp.set('site', params.site)
    if (params.action && params.action !== 'all') sp.set('action', params.action)
    if (params.category) sp.set('category', params.category)
    if (params.scope && params.scope !== 'all') sp.set('scope', params.scope)
    return request<PagedEventsResponse>(`/api/events?${sp.toString()}`)
  },
  getEventGroups: (params: {
    page?: number
    page_size?: number
    ip?: string
    site?: string
    scope?: EventScope
  }) => {
    const sp = new URLSearchParams()
    if (params.page) sp.set('page', String(params.page))
    if (params.page_size) sp.set('page_size', String(params.page_size))
    if (params.ip) sp.set('ip', params.ip)
    if (params.site) sp.set('site', params.site)
    if (params.scope && params.scope !== 'all') sp.set('scope', params.scope)
    return request<PagedEventGroupsResponse>(`/api/events/groups?${sp.toString()}`)
  },
  getEventDetail: (id: string) =>
    request<SecurityEvent>(`/api/events/${encodeURIComponent(id)}`),
  whitelistEvent: (id: string, scope: 'path_and_rule' | 'path' | 'ip') =>
    request<{ ok: boolean; message: string }>(
      `/api/events/${encodeURIComponent(id)}/whitelist`,
      { method: 'POST', body: JSON.stringify({ scope }) }
    ),
  getQuarantine: async () =>
    unwrapArray<QuarantinedClientInfo>(
      await request<unknown>('/api/quarantine'),
      'items',
      'clients'
    ),
  unquarantine: (clientId: string) =>
    request<{ unquarantined: boolean; client_id: string }>(
      `/api/quarantine/${encodeURIComponent(clientId)}`,
      { method: 'DELETE' }
    ),
  clearAllQuarantines: () =>
    request<{ ok: boolean; cleared_quarantines: number; cleared_cc_bans: number }>(
      '/api/quarantine/clear',
      { method: 'POST' }
    ),

  // --- Unified Active IP Bans & Auto-Ban Policy ---
  getBans: () => request<UnifiedBansResponse>('/api/bans'),
  updateBanPolicy: (patch: {
    auto_ban_enabled?: boolean
    ban_scope?: 'ip_and_session' | 'session_only'
    sinkhole_enabled?: boolean
    sinkhole_duration_secs?: number
    quarantine_secs?: number
    exempt_loopback_auto_ban?: boolean
  }) =>
    request<{ ok: boolean; policy: AutoBanPolicySnapshot }>('/api/bans/policy', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),
  unbanEntry: (id: string) =>
    request<{ ok: boolean; unbanned: boolean; id: string }>(
      `/api/bans/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  unbanAndAllow: (payload: {
    client_ip: string
    client_id?: string
    comment?: string
  }) =>
    request<{
      ok: boolean
      cidr: string
      released_agent: number
      released_cc: number
    }>('/api/bans/unban-and-allow', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  clearAllBans: () =>
    request<{ ok: boolean; cleared_quarantines: number; cleared_cc_bans: number }>(
      '/api/bans/clear',
      { method: 'POST' }
    ),

  // --- Stealth Anti-AI Pentest Policy & Passive Upstream Mirror ---
  getStealthPolicy: () => request<StealthPolicyResponse>('/api/stealth/policy'),
  updateStealthPolicy: (patch: Partial<StealthAntiAiConfig>) =>
    request<{
      ok: boolean
      stealth: StealthAntiAiConfig
      mirror: StealthPolicyResponse['mirror']
    }>('/api/stealth/policy', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),
  resetStealthMirror: () =>
    request<{ ok: boolean; mirror: StealthPolicyResponse['mirror'] }>(
      '/api/stealth/mirror/reset',
      { method: 'POST' }
    ),

  // --- Protections ---
  getPolicyModules: () => request<PolicyModulesConfig>('/api/policy/modules'),
  updatePolicyModules: (modules: PolicyModulesConfig) =>
    request<{ ok: boolean; modules: PolicyModulesConfig }>(
      '/api/policy/modules',
      {
        method: 'PUT',
        body: JSON.stringify(modules),
      }
    ),

  getRules: async () =>
    unwrapArray<CustomRule>(
      await request<unknown>('/api/rules'),
      'rules',
      'items'
    ),
  createRule: (rule: CustomRule) =>
    request<{ ok: boolean; id: string }>('/api/rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),
  updateRule: (id: string, rule: CustomRule) =>
    request<{ ok: boolean }>(`/api/rules/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(rule),
    }),
  toggleRule: (id: string, enabled: boolean) =>
    request<{ ok: boolean }>(`/api/rules/${encodeURIComponent(id)}/toggle`, {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    }),
  deleteRule: (id: string) =>
    request<{ deleted: boolean; id: string }>(
      `/api/rules/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getIpLists: async () =>
    unwrapArray<IpListEntry>(
      await request<unknown>('/api/ip-lists'),
      'entries',
      'items',
      'ip_lists'
    ),
  upsertIpEntry: (entry: IpListEntry) =>
    request<{ ok: boolean }>('/api/ip-lists', {
      method: 'POST',
      body: JSON.stringify(entry),
    }),
  deleteIpEntry: (id: string) =>
    request<{ ok?: boolean; deleted?: boolean; id: string }>(
      `/api/ip-lists/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getCcRules: async () =>
    unwrapArray<CcRule>(
      await request<unknown>('/api/cc-rules'),
      'rules',
      'items',
      'cc_rules'
    ),
  upsertCcRule: (rule: CcRule) =>
    request<{ ok: boolean }>('/api/cc-rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),
  deleteCcRule: (id: string) =>
    request<{ ok?: boolean; deleted?: boolean; id: string }>(
      `/api/cc-rules/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  // --- Deception & AI Engines ---
  getRuleBundle: () => request<RuleBundleDetail>('/api/rules/bundle'),
  reloadRules: () =>
    request<{ ok: boolean; summary: RuleBundleSummary }>('/api/rules/reload', {
      method: 'POST',
    }),
  saveBundleWebRule: (rule: DeclarativeRule, isEdit: boolean) =>
    request<{ ok: boolean; rule: DeclarativeRule; summary: RuleBundleSummary }>(
      isEdit
        ? `/api/rules/bundle/web/${encodeURIComponent(rule.id)}`
        : '/api/rules/bundle/web',
      {
        method: isEdit ? 'PUT' : 'POST',
        body: JSON.stringify(rule),
      }
    ),
  toggleBundleWebRule: (id: string, enabled: boolean) =>
    request<{ ok: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/web/${encodeURIComponent(id)}/toggle`,
      {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      }
    ),
  deleteBundleWebRule: (id: string) =>
    request<{ ok: boolean; deleted: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/web/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  saveBundleAgentSig: (payload: {
    original_pattern?: string
    pattern: string
    score: number
    label: string
  }) =>
    request<{
      ok: boolean
      signature: AgentUaSigDef
      summary: RuleBundleSummary
    }>('/api/rules/bundle/agent-sigs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteBundleAgentSig: (pattern: string) =>
    request<{ ok: boolean; deleted: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/agent-sigs?pattern=${encodeURIComponent(pattern)}`,
      { method: 'DELETE' }
    ),
  saveBundleLure: (lure: LureDef, isEdit: boolean) =>
    request<{ ok: boolean; lure: LureDef; summary: RuleBundleSummary }>(
      isEdit
        ? `/api/rules/bundle/lures/${encodeURIComponent(lure.id)}`
        : '/api/rules/bundle/lures',
      {
        method: isEdit ? 'PUT' : 'POST',
        body: JSON.stringify(lure),
      }
    ),
  toggleBundleLure: (id: string, enabled: boolean) =>
    request<{ ok: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/lures/${encodeURIComponent(id)}/toggle`,
      {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      }
    ),
  deleteBundleLure: (id: string) =>
    request<{ ok: boolean; deleted: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/lures/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  saveBundleTrap: (trap: TrapDef, isEdit: boolean) =>
    request<{ ok: boolean; trap: TrapDef; summary: RuleBundleSummary }>(
      isEdit
        ? `/api/rules/bundle/traps/${encodeURIComponent(trap.id)}`
        : '/api/rules/bundle/traps',
      {
        method: isEdit ? 'PUT' : 'POST',
        body: JSON.stringify(trap),
      }
    ),
  toggleBundleTrap: (id: string, enabled: boolean) =>
    request<{ ok: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/traps/${encodeURIComponent(id)}/toggle`,
      {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      }
    ),
  updateBundleFingerprint: (fingerprint: FingerprintConfig) =>
    request<{
      ok: boolean
      fingerprint: FingerprintConfig
      summary: RuleBundleSummary
    }>('/api/rules/bundle/fingerprint', {
      method: 'PUT',
      body: JSON.stringify(fingerprint),
    }),
  updateBundleSinkhole: (sinkhole: SinkholeConfig) =>
    request<{
      ok: boolean
      sinkhole: SinkholeConfig
      summary: RuleBundleSummary
    }>('/api/rules/bundle/sinkhole', {
      method: 'PUT',
      body: JSON.stringify(sinkhole),
    }),
  deleteBundleTrap: (id: string) =>
    request<{ ok: boolean; deleted: boolean; summary: RuleBundleSummary }>(
      `/api/rules/bundle/traps/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getSchemaSummary: () => request<SchemaRegistrySummary>('/api/schemas/summary'),
  uploadOpenApi: (rawJson: string) =>
    request<{ ok: boolean; summary: SchemaRegistrySummary }>(
      '/api/schemas/openapi',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawJson,
      }
    ),
  reloadSchemas: () =>
    request<{ ok: boolean; summary: SchemaRegistrySummary }>(
      '/api/schemas/reload',
      { method: 'POST' }
    ),
  exportOpenApi: () => request<Record<string, unknown>>('/api/schemas/export'),

  getModelSummary: () => request<ModelSummary>('/api/model/summary'),
  reloadModel: () =>
    request<{ ok: boolean; summary: ModelSummary }>('/api/model/reload', {
      method: 'POST',
    }),

  // --- Playground & System ---
  simulate: (payload: {
    method: string
    path: string
    query: string
    client_ip: string
    headers?: Record<string, string>
    body: string
  }) =>
    request<InspectionDecision>('/api/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getSystemSettings: () =>
    request<SystemSettingsResponse>('/api/system/settings'),
  updateSystemSettings: (patch: Record<string, unknown>) =>
    request<{ ok: boolean; listeners?: ListenerStatus[] }>('/api/system/settings', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),

  // --- SafeLine VIP-Parity Endpoints (Free in NanoWAF) ---
  getPosture: (windowMins = 60) =>
    request<DashboardPostureResponse>(
      `/api/dashboard/posture?window_mins=${windowMins}`
    ),

  getReports: () => request<{ reports: SavedReport[] }>('/api/reports'),
  generateReport: (payload: {
    name?: string
    site_filter?: string | null
    window_mins?: number
  }) =>
    request<{ ok: boolean; report: SavedReport }>('/api/reports/generate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteReport: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/reports/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  reportExportUrl: (id: string, format: 'html' | 'md' | 'json') =>
    `/api/reports/${encodeURIComponent(id)}/export?format=${format}`,

  getWaitingRoomStatus: () =>
    request<{ sites: WaitingRoomSiteStatus[] }>('/api/waiting-room/status'),
  clearWaitingRoom: (siteId?: string) =>
    request<{ ok: boolean }>('/api/waiting-room/clear', {
      method: 'POST',
      body: JSON.stringify(siteId ? { site_id: siteId } : {}),
    }),

  captureTamperBaseline: (siteId: string, path: string) =>
    request<{
      ok: boolean
      baseline: {
        path: string
        sha256: string
        content_type: string
        size_bytes: number
        updated_at: string
      }
    }>(`/api/sites/${encodeURIComponent(siteId)}/tamper/capture`, {
      method: 'POST',
      body: JSON.stringify({ path }),
    }),
  deleteTamperBaseline: (siteId: string, path: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/sites/${encodeURIComponent(siteId)}/tamper/baselines?path=${encodeURIComponent(path)}`,
      { method: 'DELETE' }
    ),

  getSso: () => request<GlobalSsoConfig>('/api/sso'),
  updateSso: (sso: GlobalSsoConfig) =>
    request<{ ok: boolean; sso: GlobalSsoConfig }>('/api/sso', {
      method: 'PUT',
      body: JSON.stringify(sso),
    }),

  getAlerts: () => request<AlertConfig>('/api/alerts'),
  updateAlerts: (alerts: AlertConfig) =>
    request<{ ok: boolean; alerts: AlertConfig }>('/api/alerts', {
      method: 'PUT',
      body: JSON.stringify(alerts),
    }),
  testAlert: (channel: AlertChannel) =>
    request<{ ok: boolean; message?: string; error?: string }>(
      '/api/alerts/test',
      {
        method: 'POST',
        body: JSON.stringify(channel),
      }
    ),

  getErrorPages: () => request<CustomErrorPagesConfig>('/api/error-pages'),
  updateErrorPages: (pages: CustomErrorPagesConfig) =>
    request<{ ok: boolean; error_pages: CustomErrorPagesConfig }>(
      '/api/error-pages',
      {
        method: 'PUT',
        body: JSON.stringify(pages),
      }
    ),

  getJa4Rules: () => request<{ rules: Ja4BlacklistEntry[] }>('/api/ja4-rules'),
  upsertJa4Rule: (entry: Ja4BlacklistEntry) =>
    request<{ ok: boolean; rule: Ja4BlacklistEntry }>('/api/ja4-rules', {
      method: 'POST',
      body: JSON.stringify(entry),
    }),
  toggleJa4Rule: (id: string, enabled: boolean) =>
    request<{ ok: boolean }>(
      `/api/ja4-rules/${encodeURIComponent(id)}/toggle`,
      {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      }
    ),
  deleteJa4Rule: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/ja4-rules/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getIpGroups: () => request<{ groups: IpFeedGroup[] }>('/api/ip-groups'),
  upsertIpGroup: (group: IpFeedGroup) =>
    request<{ ok: boolean; group: IpFeedGroup }>('/api/ip-groups', {
      method: 'POST',
      body: JSON.stringify(group),
    }),
  syncIpGroup: (id: string) =>
    request<{ ok: boolean; synced_count: number; group: IpFeedGroup }>(
      `/api/ip-groups/${encodeURIComponent(id)}/sync`,
      { method: 'POST' }
    ),
  deleteIpGroup: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/ip-groups/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getApiTokens: () => request<{ tokens: ApiTokenItem[] }>('/api/console/tokens'),
  createApiToken: (name: string) =>
    request<{ ok: boolean; token: string; item: ApiTokenItem }>(
      '/api/console/tokens',
      {
        method: 'POST',
        body: JSON.stringify({ name }),
      }
    ),
  deleteApiToken: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/console/tokens/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getConsoleSecurity: () =>
    request<ConsoleSecurityConfig>('/api/console/security'),
  updateConsoleSecurity: (sec: ConsoleSecurityConfig) =>
    request<{ ok: boolean; console_security: ConsoleSecurityConfig }>(
      '/api/console/security',
      {
        method: 'PUT',
        body: JSON.stringify(sec),
      }
    ),

  // --- Phase 2-6: Logs, Export, Storage, Schedules, GeoIP, Subscriptions, Replay, AI, RBAC, Cluster ---
  eventsExportUrl: (format: 'csv' | 'jsonl', scope?: string) =>
    `/api/events/export?format=${format}${scope && scope !== 'all' ? `&scope=${encodeURIComponent(scope)}` : ''}`,
  getAccessLogs: (params: { page?: number; page_size?: number; ip?: string; path?: string; site?: string } = {}) => {
    const sp = new URLSearchParams()
    if (params.page) sp.set('page', String(params.page))
    if (params.page_size) sp.set('page_size', String(params.page_size))
    if (params.ip) sp.set('ip', params.ip)
    if (params.path) sp.set('path', params.path)
    if (params.site) sp.set('site', params.site)
    return request<{ total: number; page: number; page_size: number; items: AccessLogEntry[] }>(
      `/api/logs/access?${sp.toString()}`
    )
  },
  getChallengeLogs: (params: { page?: number; page_size?: number; kind?: string; ip?: string } = {}) => {
    const sp = new URLSearchParams()
    if (params.page) sp.set('page', String(params.page))
    if (params.page_size) sp.set('page_size', String(params.page_size))
    if (params.kind) sp.set('kind', params.kind)
    if (params.ip) sp.set('ip', params.ip)
    return request<{ total: number; page: number; page_size: number; items: ChallengeLogEntry[] }>(
      `/api/logs/challenges?${sp.toString()}`
    )
  },
  getAuditLogs: (params: { page?: number; page_size?: number; actor?: string } = {}) => {
    const sp = new URLSearchParams()
    if (params.page) sp.set('page', String(params.page))
    if (params.page_size) sp.set('page_size', String(params.page_size))
    if (params.actor) sp.set('actor', params.actor)
    return request<{ total: number; page: number; page_size: number; items: AuditLogEntry[] }>(
      `/api/logs/audit?${sp.toString()}`
    )
  },
  getStorage: () =>
    request<{ config: StorageConfig; stats: StorageStats }>('/api/system/storage'),
  updateStorage: (cfg: StorageConfig) =>
    request<{ ok: boolean; config: StorageConfig }>('/api/system/storage', {
      method: 'PUT',
      body: JSON.stringify(cfg),
    }),
  cleanupStorage: () =>
    request<{ ok: boolean; deleted_events: number; deleted_access_logs: number; stats: StorageStats }>(
      '/api/system/storage/cleanup',
      { method: 'POST' }
    ),
  getReportSchedules: () =>
    request<{ schedules: ReportSchedule[] }>('/api/reports/schedules'),
  upsertReportSchedule: (sched: ReportSchedule) =>
    request<{ ok: boolean; schedule: ReportSchedule }>(
      sched.id ? `/api/reports/schedules/${encodeURIComponent(sched.id)}` : '/api/reports/schedules',
      { method: sched.id ? 'PUT' : 'POST', body: JSON.stringify(sched) }
    ),
  deleteReportSchedule: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/reports/schedules/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  reorderRules: (ids: string[]) =>
    request<{ ok: boolean; rules: CustomRule[] }>('/api/rules/reorder', {
      method: 'PUT',
      body: JSON.stringify({ ids }),
    }),
  rulesExportUrl: () => '/api/rules/export',
  importRules: (rules: CustomRule[], replace = false) =>
    request<{ ok: boolean; imported: number; total: number }>('/api/rules/import', {
      method: 'POST',
      body: JSON.stringify({ rules, replace }),
    }),

  getGeoStatus: () =>
    request<{ status: GeoDbStatus; config: { city_db_path?: string | null; asn_db_path?: string | null } }>(
      '/api/geo/status'
    ),
  lookupGeo: (ip: string) =>
    request<{ ok: boolean; ip: string; geo: GeoInfo }>('/api/geo/lookup', {
      method: 'POST',
      body: JSON.stringify({ ip }),
    }),
  uploadGeoDb: (payload: {
    kind?: 'city' | 'asn'
    data_base64?: string
    city_db_path?: string
    asn_db_path?: string
  }) =>
    request<{ ok: boolean; status: GeoDbStatus }>('/api/geo/upload', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getRuleSubscriptions: () =>
    request<{ subscriptions: RuleSubscription[] }>('/api/rule-subscriptions'),
  upsertRuleSubscription: (sub: RuleSubscription) =>
    request<{ ok: boolean; subscription: RuleSubscription }>(
      sub.id ? `/api/rule-subscriptions/${encodeURIComponent(sub.id)}` : '/api/rule-subscriptions',
      { method: sub.id ? 'PUT' : 'POST', body: JSON.stringify(sub) }
    ),
  syncRuleSubscription: (id: string) =>
    request<{ ok: boolean; subscription: RuleSubscription }>(
      `/api/rule-subscriptions/${encodeURIComponent(id)}/sync`,
      { method: 'POST' }
    ),
  deleteRuleSubscription: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/rule-subscriptions/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  replayEvent: (id: string) =>
    request<{
      ok: boolean
      original_request_id: string
      original_action: string
      original_score: number
      replay: InspectionDecision
    }>(`/api/events/${encodeURIComponent(id)}/replay`, { method: 'POST' }),
  aiAnalyzeEvent: (id: string) =>
    request<{ ok: boolean; request_id: string; analysis: AiEventAnalysis }>(
      `/api/events/${encodeURIComponent(id)}/ai-analyze`,
      { method: 'POST' }
    ),
  getTamperDiff: (siteId: string, path = '/', live = false) =>
    request<{
      ok: boolean
      path: string
      tampered: boolean
      expected_sha256: string
      actual_sha256: string
      diff: { kind: string; line_no: number; text: string }[]
    }>(
      `/api/sites/${encodeURIComponent(siteId)}/tamper/diff?path=${encodeURIComponent(path)}&live=${live}`
    ),

  getConsoleUsers: () =>
    request<{ users: ConsoleUserItem[]; roles: string[] }>('/api/console/users'),
  createConsoleUser: (payload: {
    username: string
    password: string
    role: string
    enabled?: boolean
  }) =>
    request<{ ok: boolean; user: ConsoleUserItem }>('/api/console/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateConsoleUser: (
    id: string,
    payload: { role?: string; enabled?: boolean; password?: string; totp_enabled?: boolean }
  ) =>
    request<{ ok: boolean; user: ConsoleUserItem }>(
      `/api/console/users/${encodeURIComponent(id)}`,
      { method: 'PUT', body: JSON.stringify(payload) }
    ),
  deleteConsoleUser: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/console/users/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  setupUserTotp: (id: string) =>
    request<{ ok: boolean; secret: string; otpauth_uri: string }>(
      `/api/console/users/${encodeURIComponent(id)}/totp/setup`,
      { method: 'POST' }
    ),
  verifyUserTotp: (id: string, code: string) =>
    request<{ ok: boolean; totp_enabled: boolean; user: ConsoleUserItem }>(
      `/api/console/users/${encodeURIComponent(id)}/totp/verify`,
      { method: 'POST', body: JSON.stringify({ code }) }
    ),

  getCluster: () =>
    request<{ config: ClusterConfig; slaves: SlaveNodeStatus[]; version: string }>(
      '/api/cluster'
    ),
  updateCluster: (cfg: ClusterConfig) =>
    request<{ ok: boolean; config: ClusterConfig }>('/api/cluster', {
      method: 'PUT',
      body: JSON.stringify(cfg),
    }),
  regenerateClusterToken: () =>
    request<{ ok: boolean; pairing_token: string }>('/api/cluster/pairing-token', {
      method: 'POST',
    }),
  syncClusterNow: () =>
    request<{ ok: boolean; applied: boolean; config: ClusterConfig }>(
      '/api/cluster/sync-now',
      { method: 'POST' }
    ),
  deleteClusterSlave: (id: string) =>
    request<{ ok: boolean; deleted: boolean }>(
      `/api/cluster/slaves/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),

  getAiConfig: () => request<AiConfig>('/api/ai'),
  updateAiConfig: (ai: AiConfig) =>
    request<{ ok: boolean; ai: AiConfig }>('/api/ai', {
      method: 'PUT',
      body: JSON.stringify(ai),
    }),

  // --- Self-Upgrade (GitHub Releases + SHA-256) ---
  checkVersionUpdate: (force = false, tag?: string) => {
    const params = new URLSearchParams()
    if (force) params.set('force', 'true')
    if (tag) params.set('tag', tag)
    const qs = params.toString()
    return request<{ ok: boolean; info: VersionCheckInfo }>(
      `/api/system/version/check${qs ? `?${qs}` : ''}`
    )
  },
  triggerUpgrade: (payload?: { tag?: string; force?: boolean }) =>
    request<{ ok: boolean; progress: UpgradeProgress }>(
      '/api/system/version/upgrade',
      {
        method: 'POST',
        body: JSON.stringify(payload ?? {}),
      }
    ),
  getUpgradeStatus: () =>
    request<UpgradeProgress>('/api/system/version/upgrade/status'),

  // --- Plugin Repository ---
  listPlugins: () => request<PluginListResponse>('/api/plugins'),
  getPluginDetail: (id: string) =>
    request<PluginDetailResponse>(`/api/plugins/${encodeURIComponent(id)}`),
  installPlugin: (id: string) =>
    request<{ ok: boolean; plugin: PluginPack; summary: RuleBundleSummary }>(
      '/api/plugins/install',
      {
        method: 'POST',
        body: JSON.stringify({ id }),
      }
    ),
  installRecommendedPlugins: () =>
    request<{
      ok: boolean
      installed: string[]
      errors: string[]
      summary: RuleBundleSummary
    }>('/api/plugins/install-recommended', {
      method: 'POST',
      body: '{}',
    }),
  importPluginYaml: (yaml: string, source?: string) =>
    request<{ ok: boolean; plugin: PluginPack; summary: RuleBundleSummary }>(
      '/api/plugins/import',
      {
        method: 'POST',
        body: JSON.stringify({ yaml, source }),
      }
    ),
  uninstallPlugin: (id: string) =>
    request<{ ok: boolean; removed: boolean; id: string; summary: RuleBundleSummary }>(
      `/api/plugins/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  addPluginRegistry: (reg: { name: string; index_url: string; enabled?: boolean }) =>
    request<{ ok: boolean; registry: PluginRegistryConfig }>(
      '/api/plugins/registries',
      {
        method: 'POST',
        body: JSON.stringify({
          id: '',
          name: reg.name,
          index_url: reg.index_url,
          enabled: reg.enabled ?? true,
          last_sync_at: null,
          last_error: null,
          plugin_count: 0,
        }),
      }
    ),
  deletePluginRegistry: (id: string) =>
    request<{ ok: boolean; deleted: boolean; id: string }>(
      `/api/plugins/registries/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  syncPluginRegistry: (id: string) =>
    request<{ ok: boolean; registry: PluginRegistryConfig; plugin_count: number }>(
      `/api/plugins/registries/${encodeURIComponent(id)}/sync`,
      { method: 'POST' }
    ),
}
