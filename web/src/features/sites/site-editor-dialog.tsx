import { useEffect, useState } from 'react'
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  Plus,
  Trash2,
  Wifi,
  X,
  XCircle,
} from 'lucide-react'
import type {
  GuardMode,
  HealthCheckConfig,
  LoadBalanceStrategy,
  RouteConfig,
  SiteGroup,
  SiteType,
  SslCertConfig,
  UpstreamTarget,
} from '@/types/api'
import { api } from '@/lib/api'
import { makeId } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'

interface SiteEditorDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialSite: RouteConfig | null
  certs: SslCertConfig[]
  groups?: SiteGroup[]
  defaultPort?: number
  onSave: (site: RouteConfig, isEdit: boolean) => Promise<void>
}

interface PortRow {
  port: string
  proto: 'http' | 'https'
}

const defaultHealthCheck = (): HealthCheckConfig => ({
  enabled: false,
  path: '/',
  interval_secs: 30,
  timeout_secs: 5,
  rise: 1,
  fall: 3,
  expected_statuses: [],
})

function createEmptySite(): RouteConfig {
  return {
    id: makeId('site'),
    name: '',
    enabled: true,
    comment: '',
    site_type: 'reverse_proxy',
    group_id: null,
    hosts: ['*'],
    listen_ports: [],
    path_prefix: '/',
    upstream: 'http://127.0.0.1:3000',
    upstreams: ['http://127.0.0.1:3000'],
    upstream_targets: [
      { url: 'http://127.0.0.1:3000', weight: 1, backup: false, enabled: true },
    ],
    lb_strategy: 'round_robin',
    health_check: defaultHealthCheck(),
    dynamic_resolve: false,
    static_root: '',
    index_files: ['index.html', 'index.htm'],
    spa_fallback: false,
    redirect_url: '',
    redirect_code: 301,
    preserve_host: true,
    force_https: false,
    https_port: null,
    hsts_enabled: false,
    hsts_max_age: 31536000,
    hsts_include_subdomains: false,
    http2_enabled: true,
    upstream_http2: false,
    websocket_enabled: true,
    gzip_enabled: false,
    brotli_enabled: false,
    compress_min_bytes: 1024,
    proxy_protocol: false,
    mode: null,
    cert_id: null,
    policy: {
      block_threshold: null,
      allow_html_fields: [],
      allow_code_fields: [],
      disabled_rules: [],
    },
    captcha: {
      enabled: false,
      difficulty: 12,
      ttl_secs: 3600,
      paths: [],
    },
    auth: {
      enabled: false,
      title: 'Protected Area — Identity Verification',
      users: [],
      ttl_secs: 86400,
      exclude_paths: [],
    },
    dynamic_protect: {
      enabled: false,
      protect_html: true,
      protect_js: false,
      html_mode: 'entity',
      strength: 'standard',
      anti_debug: false,
      paths: [],
      exclude_paths: [],
      max_body_bytes: 2 * 1024 * 1024,
    },
    cc: {
      enabled: false,
      window_secs: 60,
      max_requests: 120,
      action: 'challenge',
      ban_secs: 600,
    },
    deceive_enabled: true,
    schema_enabled: null,
  }
}

const parseList = (raw: string): string[] =>
  raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)

type UpstreamProbeState =
  | null
  | { loading: true }
  | {
      loading: false
      reachable: boolean
      statusCode?: number | null
      latencyMs: number
      error?: string | null
    }

export function SiteEditorDialog({
  open,
  onOpenChange,
  initialSite,
  certs,
  groups = [],
  defaultPort = 8080,
  onSave,
}: SiteEditorDialogProps) {
  const { t } = useI18n()
  const isEdit = Boolean(initialSite)
  const [site, setSite] = useState<RouteConfig>(createEmptySite())
  const [hosts, setHosts] = useState<string[]>(['*'])
  const [hostInput, setHostInput] = useState('')
  const [portRows, setPortRows] = useState<PortRow[]>([])
  const [targetRows, setTargetRows] = useState<UpstreamTarget[]>([
    { url: 'http://127.0.0.1:3000', weight: 1, backup: false, enabled: true },
  ])
  const [indexFilesText, setIndexFilesText] = useState('index.html, index.htm')
  const [probes, setProbes] = useState<Record<number, UpstreamProbeState>>({})
  const [htmlFieldsText, setHtmlFieldsText] = useState('')
  const [codeFieldsText, setCodeFieldsText] = useState('')
  const [disabledRulesText, setDisabledRulesText] = useState('')
  const [networkOpen, setNetworkOpen] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    setProbes({})
    setNetworkOpen(false)
    setAdvancedOpen(false)
    setHostInput('')
    const base: RouteConfig = initialSite
      ? {
          ...createEmptySite(),
          ...JSON.parse(JSON.stringify(initialSite)),
          health_check: {
            ...defaultHealthCheck(),
            ...(initialSite.health_check || {}),
          },
        }
      : createEmptySite()
    setSite(base)
    setHosts(base.hosts && base.hosts.length > 0 ? base.hosts : ['*'])
    const initPorts = Array.isArray(base.listen_ports)
      ? base.listen_ports.filter(
          (p) => Number.isInteger(p) && p >= 1 && p <= 65535
        )
      : []
    setPortRows(
      initPorts.length > 0
        ? initPorts.map((p) => ({
            port: String(p),
            proto: p === 443 || p === 8443 || Boolean(base.cert_id) ? 'https' : 'http',
          }))
        : [{ port: String(defaultPort), proto: base.cert_id ? 'https' : 'http' }]
    )
    const initTargets: UpstreamTarget[] =
      base.upstream_targets && base.upstream_targets.length > 0
        ? base.upstream_targets
        : (base.upstreams && base.upstreams.length > 0
            ? base.upstreams
            : base.upstream
              ? [base.upstream]
              : ['http://127.0.0.1:3000']
          ).map((url) => ({ url, weight: 1, backup: false, enabled: true }))
    setTargetRows(initTargets)
    setIndexFilesText((base.index_files || ['index.html', 'index.htm']).join(', '))
    setHtmlFieldsText((base.policy.allow_html_fields || []).join(', '))
    setCodeFieldsText((base.policy.allow_code_fields || []).join(', '))
    setDisabledRulesText((base.policy.disabled_rules || []).join(', '))
  }, [open, initialSite, defaultPort])

  const addHostChip = () => {
    const items = parseList(hostInput)
    if (items.length === 0) return
    setHosts((prev) =>
      Array.from(new Set([...prev.filter((h) => h !== '*'), ...items]))
    )
    setHostInput('')
  }

  const addPortRow = () => {
    const existing = new Set(portRows.map((r) => Number(r.port)))
    let nextPort = 8081
    let nextProto: 'http' | 'https' = 'http'
    if (existing.has(80) && !existing.has(443)) {
      nextPort = 443
      nextProto = 'https'
    } else if (!existing.has(443) && existing.has(8080) && !existing.has(8081)) {
      nextPort = 8081
    } else {
      while (existing.has(nextPort)) nextPort++
    }
    setPortRows((prev) => [
      ...prev,
      { port: String(nextPort), proto: nextProto },
    ])
  }

  const updatePortRow = (idx: number, patch: Partial<PortRow>) => {
    setPortRows((prev) =>
      prev.map((row, i) => {
        if (i !== idx) return row
        const next = { ...row, ...patch }
        if (patch.proto === 'https' && row.port === '80') next.port = '443'
        if (patch.proto === 'http' && row.port === '443') next.port = '80'
        return next
      })
    )
  }

  const removePortRow = (idx: number) => {
    setPortRows((prev) => prev.filter((_, i) => i !== idx))
  }

  const updateTargetRow = (idx: number, patch: Partial<UpstreamTarget>) => {
    setTargetRows((rows) =>
      rows.map((r, i) => (i === idx ? { ...r, ...patch } : r))
    )
    if (patch.url !== undefined) setProbes((p) => ({ ...p, [idx]: null }))
  }

  const addTargetRow = () => {
    setTargetRows((rows) => [
      ...rows,
      { url: 'http://127.0.0.1:3001', weight: 1, backup: false, enabled: true },
    ])
  }

  const removeTargetRow = (idx: number) => {
    if (targetRows.length <= 1) return
    setTargetRows((rows) => rows.filter((_, i) => i !== idx))
    setProbes({})
  }

  const handleTestUpstream = async (idx: number) => {
    const target = targetRows[idx]?.url?.trim()
    if (!target) {
      setError(
        t(
          'Enter an upstream URL first, e.g. http://127.0.0.1:3000',
          '请先填写上游服务地址，例如 http://127.0.0.1:3000'
        )
      )
      return
    }
    setError(null)
    setProbes((p) => ({ ...p, [idx]: { loading: true } }))
    try {
      const res = await api.testUpstream(target)
      setProbes((p) => ({
        ...p,
        [idx]: {
          loading: false,
          reachable: res.reachable,
          statusCode: res.status_code,
          latencyMs: res.latency_ms,
          error: res.error,
        },
      }))
    } catch (err) {
      setProbes((p) => ({
        ...p,
        [idx]: {
          loading: false,
          reachable: false,
          latencyMs: 0,
          error:
            err instanceof Error
              ? err.message
              : t('Connectivity test failed', '连通测试失败'),
        },
      }))
    }
  }

  const hasHttpsRow = portRows.some((r) => r.proto === 'https')

  const handleSubmit = async () => {
    const mergedHosts = Array.from(
      new Set([...hosts, ...parseList(hostInput)])
    ).filter((h) => h !== '*')

    const parsedPorts: number[] = []
    for (const row of portRows) {
      const trimmed = row.port.trim()
      if (!trimmed) continue
      const num = Number(trimmed)
      if (!Number.isInteger(num) || num < 1 || num > 65535) {
        setError(
          t(
            `Invalid port "${trimmed}" (must be 1–65535)`,
            `无效端口「${trimmed}」，请输入 1–65535 之间的整数`
          )
        )
        return
      }
      if (!parsedPorts.includes(num)) parsedPorts.push(num)
    }
    parsedPorts.sort((a, b) => a - b)

    // If the user left only the single default proxy port untouched on an existing default-inherited site,
    // keeping explicit or empty both work; keep explicit ports whenever specified so behavior is 100% predictable.
    const finalListenPorts =
      parsedPorts.length === 1 &&
      parsedPorts[0] === defaultPort &&
      (!initialSite || (initialSite.listen_ports?.length ?? 0) === 0)
        ? []
        : parsedPorts

    const siteType: SiteType = site.site_type ?? 'reverse_proxy'
    const cleanedTargets = targetRows
      .map((r) => ({
        ...r,
        url: r.url.trim(),
        weight: Math.max(1, Number(r.weight) || 1),
      }))
      .filter((r) => Boolean(r.url))
    const upstreams = cleanedTargets.map((r) => r.url)

    if (siteType === 'reverse_proxy' && upstreams.length === 0) {
      setError(t('Add at least one upstream URL', '请至少填写一个上游服务地址'))
      return
    }
    if (siteType === 'static' && !(site.static_root || '').trim()) {
      setError(t('Enter a static root directory', '请填写静态站点根目录路径'))
      return
    }
    if (siteType === 'redirect' && !(site.redirect_url || '').trim()) {
      setError(t('Enter a target redirect URL', '请填写重定向目标地址'))
      return
    }

    const derivedName =
      site.name.trim() ||
      mergedHosts[0] ||
      (siteType === 'static'
        ? (site.static_root || '').split('/').filter(Boolean).pop()
        : siteType === 'redirect'
          ? (site.redirect_url || '').replace(/^https?:\/\//, '').split('/')[0]
          : upstreams[0]?.replace(/^https?:\/\//, '').split('/')[0]) ||
      'site'

    const payload: RouteConfig = {
      ...site,
      name: derivedName,
      site_type: siteType,
      hosts: mergedHosts,
      listen_ports: finalListenPorts,
      path_prefix: site.path_prefix.trim() || '/',
      upstream: upstreams[0] || '',
      upstreams,
      upstream_targets: cleanedTargets,
      index_files: parseList(indexFilesText),
      policy: {
        ...site.policy,
        allow_html_fields: parseList(htmlFieldsText),
        allow_code_fields: parseList(codeFieldsText),
        disabled_rules: parseList(disabledRulesText),
      },
    }

    setSaving(true)
    setError(null)
    try {
      await onSave(payload, isEdit)
      onOpenChange(false)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : t('Failed to save site', '保存失败')
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='max-h-[90vh] overflow-y-auto p-6 sm:max-w-[560px]'>
        <DialogHeader>
          <DialogTitle className='text-base font-semibold'>
            {isEdit
              ? t(
                  `Edit Site · ${initialSite?.name}`,
                  `编辑应用 · ${initialSite?.name}`
                )
              : t('Add Site', '添加应用')}
          </DialogTitle>
        </DialogHeader>

        <div className='space-y-4 pt-1'>
          {/* 0. Site Type + Optional Group */}
          <div className='grid gap-3 sm:grid-cols-2'>
            <div className='space-y-1.5'>
              <Label className='text-xs text-muted-foreground'>
                {t('Site Type', '应用类型')}
              </Label>
              <Select
                value={site.site_type ?? 'reverse_proxy'}
                onValueChange={(v) =>
                  setSite({ ...site, site_type: v as SiteType })
                }
              >
                <SelectTrigger className='h-9 w-full text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='reverse_proxy'>
                    {t('Reverse Proxy', '反向代理')}
                  </SelectItem>
                  <SelectItem value='static'>
                    {t('Static Files', '静态文件站点')}
                  </SelectItem>
                  <SelectItem value='redirect'>
                    {t('URL Redirect', 'URL 重定向')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            {groups.length > 0 && (
              <div className='space-y-1.5'>
                <Label className='text-xs text-muted-foreground'>
                  {t('Site Group', '所属分组')}
                </Label>
                <Select
                  value={site.group_id ?? '__none__'}
                  onValueChange={(v) =>
                    setSite({ ...site, group_id: v === '__none__' ? null : v })
                  }
                >
                  <SelectTrigger className='h-9 w-full text-xs'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='__none__'>
                      {t('Ungrouped', '未分组')}
                    </SelectItem>
                    {groups.map((g) => (
                      <SelectItem key={g.id} value={g.id}>
                        {g.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>

          {/* 1. Domains — SafeLine-style inline chip box */}
          <div className='space-y-1.5'>
            <Label className='text-xs text-muted-foreground'>
              {t('Domains', '域名')}
            </Label>
            <div className='flex min-h-10 flex-wrap items-center gap-1.5 rounded-lg border border-input bg-background px-2.5 py-1.5 focus-within:ring-2 focus-within:ring-ring/40'>
              {hosts.map((h) => (
                <Badge
                  key={h}
                  variant='secondary'
                  className='h-6 gap-1 rounded px-2 font-mono text-xs font-normal'
                >
                  {h}
                  <button
                    type='button'
                    onClick={() =>
                      setHosts((prev) => prev.filter((x) => x !== h))
                    }
                    className='rounded-full p-0.5 hover:bg-muted-foreground/20'
                    aria-label={t(`Remove ${h}`, `移除 ${h}`)}
                  >
                    <X className='size-3' />
                  </button>
                </Badge>
              ))}
              <input
                value={hostInput}
                onChange={(e) => setHostInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ',') {
                    e.preventDefault()
                    addHostChip()
                  } else if (
                    e.key === 'Backspace' &&
                    !hostInput &&
                    hosts.length > 0
                  ) {
                    setHosts((prev) => prev.slice(0, -1))
                  }
                }}
                onBlur={addHostChip}
                placeholder={t(
                  'www.example.com, supports wildcard *',
                  'www.example.com，支持通配符 *，回车添加'
                )}
                className='min-w-[160px] flex-1 bg-transparent font-mono text-xs outline-none placeholder:text-muted-foreground/70'
              />
            </div>
          </div>

          {/* 2. Listen Port Rows — SafeLine-style Port + [HTTP | HTTPS] + Add Button */}
          <div className='space-y-2'>
            <Label className='text-xs text-muted-foreground'>
              {t('Listen Ports (hot-bound immediately)', '监听端口（保存后立即热绑定）')}
            </Label>
            <div className='space-y-2'>
              {portRows.map((row, idx) => (
                <div key={idx} className='flex items-center gap-2'>
                  <Input
                    type='number'
                    min={1}
                    max={65535}
                    value={row.port}
                    onChange={(e) =>
                      updatePortRow(idx, { port: e.target.value })
                    }
                    placeholder={String(defaultPort)}
                    className='h-9 flex-1 font-mono text-xs'
                  />
                  <div className='inline-flex shrink-0 items-center rounded-lg border border-input bg-muted/40 p-0.5 text-xs'>
                    <button
                      type='button'
                      onClick={() => updatePortRow(idx, { proto: 'http' })}
                      className={`h-7 rounded-md px-3 font-mono text-xs transition-colors ${
                        row.proto === 'http'
                          ? 'bg-primary font-medium text-primary-foreground shadow-2xs'
                          : 'text-muted-foreground hover:text-foreground'
                      }`}
                    >
                      HTTP
                    </button>
                    <button
                      type='button'
                      onClick={() => updatePortRow(idx, { proto: 'https' })}
                      className={`h-7 rounded-md px-3 font-mono text-xs transition-colors ${
                        row.proto === 'https'
                          ? 'bg-primary font-medium text-primary-foreground shadow-2xs'
                          : 'text-muted-foreground hover:text-foreground'
                      }`}
                    >
                      HTTPS
                    </button>
                  </div>
                  <Button
                    type='button'
                    variant='ghost'
                    size='icon'
                    className='size-9 shrink-0 text-muted-foreground hover:text-destructive'
                    onClick={() => removePortRow(idx)}
                    title={t('Remove port', '删除端口')}
                  >
                    <Trash2 className='size-3.5' />
                  </Button>
                </div>
              ))}
              <Button
                type='button'
                variant='outline'
                size='sm'
                onClick={addPortRow}
                className='h-9 w-full border-dashed text-xs font-normal text-muted-foreground hover:text-foreground'
              >
                <Plus className='size-3.5' />
                {t('Add a Listen Port', '添加一个监听端口')}
              </Button>
            </div>
          </div>

          {/* 3. SSL Certificate (always clean, highlighted if HTTPS port selected) */}
          {(hasHttpsRow || certs.length > 0 || site.cert_id) && (
            <div className='space-y-1.5'>
              <Label className='text-xs text-muted-foreground'>
                {t('SSL Certificate', 'SSL 证书')}
              </Label>
              <Select
                value={site.cert_id ?? '__none__'}
                onValueChange={(v) =>
                  setSite({ ...site, cert_id: v === '__none__' ? null : v })
                }
              >
                <SelectTrigger className='h-9 w-full text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='__none__'>
                    {t('None (HTTP or Auto SNI)', '不指定（纯 HTTP 或自动 SNI 匹配）')}
                  </SelectItem>
                  {certs.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.name} ({c.domains.join(', ') || t('Any', '通用')})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}

          {/* 4. Delivery Target: Reverse Proxy Upstreams / Static Root / Redirect */}
          {(site.site_type ?? 'reverse_proxy') === 'reverse_proxy' && (
            <div className='space-y-2.5'>
              <div className='flex items-center justify-between'>
                <Label className='text-xs text-muted-foreground'>
                  {t('Upstream Servers & Load Balancing *', '上游服务器与负载均衡 *')}
                </Label>
                <Select
                  value={site.lb_strategy ?? 'round_robin'}
                  onValueChange={(v) =>
                    setSite({ ...site, lb_strategy: v as LoadBalanceStrategy })
                  }
                >
                  <SelectTrigger className='h-7 w-[148px] text-[11px]'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='round_robin'>
                      {t('Weighted RR', '加权轮询')}
                    </SelectItem>
                    <SelectItem value='active_standby'>
                      {t('Active-Standby', '主备模式')}
                    </SelectItem>
                    <SelectItem value='ip_hash'>
                      {t('IP Hash', 'IP 哈希')}
                    </SelectItem>
                    <SelectItem value='least_conn'>
                      {t('Least Conn', '最少连接')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className='space-y-2'>
                {targetRows.map((row, idx) => {
                  const probe = probes[idx]
                  return (
                    <div key={idx} className='space-y-1.5'>
                      <div className='flex items-center gap-1.5'>
                        <Input
                          value={row.url}
                          onChange={(e) =>
                            updateTargetRow(idx, { url: e.target.value })
                          }
                          placeholder='http://127.0.0.1:3000'
                          className='h-9 flex-1 font-mono text-xs'
                        />
                        {targetRows.length > 1 && (
                          <>
                            <Input
                              type='number'
                              min={1}
                              max={100}
                              value={row.weight}
                              onChange={(e) =>
                                updateTargetRow(idx, {
                                  weight: Math.max(1, Number(e.target.value) || 1),
                                })
                              }
                              title={t('Weight', '权重')}
                              className='h-9 w-14 font-mono text-xs text-center'
                            />
                            <Button
                              type='button'
                              variant={row.backup ? 'secondary' : 'outline'}
                              size='sm'
                              className='h-9 shrink-0 px-2 text-[11px]'
                              onClick={() =>
                                updateTargetRow(idx, { backup: !row.backup })
                              }
                              title={t('Mark as standby backup node', '标记为备用节点')}
                            >
                              {row.backup ? t('Backup', '备') : t('Main', '主')}
                            </Button>
                          </>
                        )}
                        <Button
                          type='button'
                          variant='outline'
                          size='sm'
                          className='h-9 shrink-0 gap-1 text-xs'
                          disabled={probe?.loading}
                          onClick={() => handleTestUpstream(idx)}
                        >
                          {probe?.loading ? (
                            <Loader2 className='size-3.5 animate-spin' />
                          ) : (
                            <Wifi className='size-3.5' />
                          )}
                          {t('Test', '测试')}
                        </Button>
                        {targetRows.length > 1 && (
                          <Button
                            type='button'
                            variant='ghost'
                            size='icon'
                            className='size-9 shrink-0 text-muted-foreground hover:text-destructive'
                            onClick={() => removeTargetRow(idx)}
                            title={t('Remove upstream', '移除此上游')}
                          >
                            <Trash2 className='size-3.5' />
                          </Button>
                        )}
                      </div>

                      {probe && !probe.loading && (
                        <div
                          className={`flex items-center gap-2 rounded-md border px-3 py-1.5 text-xs ${
                            probe.reachable
                              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                              : 'border-destructive/40 bg-destructive/10 text-destructive'
                          }`}
                        >
                          {probe.reachable ? (
                            <>
                              <CheckCircle2 className='size-3.5 shrink-0' />
                              <span className='font-mono'>
                                {t('Reachable', '连通正常')}
                                {probe.statusCode
                                  ? ` · HTTP ${probe.statusCode}`
                                  : ''}{' '}
                                · {probe.latencyMs}ms
                              </span>
                            </>
                          ) : (
                            <>
                              <XCircle className='size-3.5 shrink-0' />
                              <span className='truncate'>
                                {t('Unreachable:', '不可达：')}{' '}
                                {probe.error ||
                                  t('Connection refused or timed out', '连接超时或被拒绝')}
                              </span>
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  )
                })}

                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  onClick={addTargetRow}
                  className='h-9 w-full border-dashed text-xs font-normal text-muted-foreground hover:text-foreground'
                >
                  <Plus className='size-3.5' />
                  {t('Add Upstream Server', '添加上游服务器')}
                </Button>
              </div>
            </div>
          )}

          {site.site_type === 'static' && (
            <div className='space-y-2.5 rounded-lg border bg-muted/20 p-3'>
              <div className='space-y-1.5'>
                <Label className='text-xs'>
                  {t('Static Root Directory *', '静态文件根目录 *')}
                </Label>
                <Input
                  value={site.static_root ?? ''}
                  onChange={(e) =>
                    setSite({ ...site, static_root: e.target.value })
                  }
                  placeholder='/var/www/html'
                  className='h-9 font-mono text-xs'
                />
              </div>
              <div className='grid gap-3 sm:grid-cols-2'>
                <div className='space-y-1.5'>
                  <Label className='text-xs'>
                    {t('Index Files', '默认索引文件')}
                  </Label>
                  <Input
                    value={indexFilesText}
                    onChange={(e) => setIndexFilesText(e.target.value)}
                    placeholder='index.html, index.htm'
                    className='h-8 font-mono text-xs'
                  />
                </div>
                <div className='flex items-center justify-between rounded-lg border bg-background px-3 py-2 self-end h-8'>
                  <span className='text-xs'>
                    {t('SPA Fallback (404 → index)', 'SPA 回退')}
                  </span>
                  <Switch
                    checked={Boolean(site.spa_fallback)}
                    onCheckedChange={(v) => setSite({ ...site, spa_fallback: v })}
                  />
                </div>
              </div>
            </div>
          )}

          {site.site_type === 'redirect' && (
            <div className='grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-3'>
              <div className='space-y-1.5 sm:col-span-2'>
                <Label className='text-xs'>
                  {t('Target URL * (supports $request_uri)', '目标跳转地址 *（支持 $request_uri）')}
                </Label>
                <Input
                  value={site.redirect_url ?? ''}
                  onChange={(e) =>
                    setSite({ ...site, redirect_url: e.target.value })
                  }
                  placeholder='https://new.example.com$request_uri'
                  className='h-9 font-mono text-xs'
                />
              </div>
              <div className='space-y-1.5'>
                <Label className='text-xs'>
                  {t('HTTP Code', '状态码')}
                </Label>
                <Select
                  value={String(site.redirect_code ?? 301)}
                  onValueChange={(v) =>
                    setSite({ ...site, redirect_code: Number(v) })
                  }
                >
                  <SelectTrigger className='h-9 text-xs font-mono'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='301'>301 Moved Permanently</SelectItem>
                    <SelectItem value='302'>302 Found</SelectItem>
                    <SelectItem value='307'>307 Temporary</SelectItem>
                    <SelectItem value='308'>308 Permanent</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          )}

          {/* 5. Site Name + Path Prefix */}
          <div className='grid gap-3 sm:grid-cols-3'>
            <div className='space-y-1.5 sm:col-span-2'>
              <Label className='text-xs text-muted-foreground'>
                {t('Site Name', '应用名称')}
              </Label>
              <Input
                value={site.name}
                onChange={(e) => setSite({ ...site, name: e.target.value })}
                placeholder={t(
                  'Optional (auto-filled from domain or upstream)',
                  '应用名称（留空则自动按域名/上游生成）'
                )}
                className='h-9 text-xs'
              />
            </div>
            <div className='space-y-1.5'>
              <Label className='text-xs text-muted-foreground'>
                {t('Path Prefix', '路径前缀')}
              </Label>
              <Input
                value={site.path_prefix}
                onChange={(e) =>
                  setSite({ ...site, path_prefix: e.target.value })
                }
                placeholder='/'
                className='h-9 font-mono text-xs'
              />
            </div>
          </div>

          {/* 6. Notes */}
          <div className='space-y-1.5'>
            <Label className='text-xs text-muted-foreground'>
              {t('Description', '应用描述')}
            </Label>
            <Textarea
              rows={2}
              value={site.comment}
              onChange={(e) => setSite({ ...site, comment: e.target.value })}
              placeholder={t('Optional notes', '可选备注说明')}
              className='resize-none text-xs'
            />
          </div>

          {/* 6.5 Collapsible Protocol, Health Check & Edge Optimization */}
          <div className='rounded-lg border border-border/70'>
            <button
              type='button'
              onClick={() => setNetworkOpen((v) => !v)}
              className='flex w-full items-center justify-between px-3.5 py-2.5 text-left text-xs font-medium text-muted-foreground hover:text-foreground'
            >
              <span>
                {t(
                  'Protocols, Health Check, HTTPS & Compression',
                  '协议栈、健康检查、HTTPS 跳转与压缩'
                )}
              </span>
              {networkOpen ? (
                <ChevronDown className='size-4' />
              ) : (
                <ChevronRight className='size-4' />
              )}
            </button>
            {networkOpen && (
              <div className='space-y-3 border-t p-3.5'>
                <div className='grid gap-2 sm:grid-cols-2'>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('WebSocket Tunnel', 'WebSocket 透传')}</span>
                    <Switch
                      checked={site.websocket_enabled ?? true}
                      onCheckedChange={(v) =>
                        setSite({ ...site, websocket_enabled: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('HTTP/2 (TLS ALPN)', 'HTTP/2 支持')}</span>
                    <Switch
                      checked={site.http2_enabled ?? true}
                      onCheckedChange={(v) =>
                        setSite({ ...site, http2_enabled: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('Force HTTPS (308)', 'HTTP 自动跳 HTTPS')}</span>
                    <Switch
                      checked={Boolean(site.force_https)}
                      onCheckedChange={(v) =>
                        setSite({ ...site, force_https: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('HSTS Header', '开启 HSTS')}</span>
                    <Switch
                      checked={Boolean(site.hsts_enabled)}
                      onCheckedChange={(v) =>
                        setSite({ ...site, hsts_enabled: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('Gzip Compression', 'Gzip 响应压缩')}</span>
                    <Switch
                      checked={Boolean(site.gzip_enabled)}
                      onCheckedChange={(v) =>
                        setSite({ ...site, gzip_enabled: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('Brotli Compression', 'Brotli 响应压缩')}</span>
                    <Switch
                      checked={Boolean(site.brotli_enabled)}
                      onCheckedChange={(v) =>
                        setSite({ ...site, brotli_enabled: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('Dynamic DNS Resolve', '上游域名动态解析')}</span>
                    <Switch
                      checked={Boolean(site.dynamic_resolve)}
                      onCheckedChange={(v) =>
                        setSite({ ...site, dynamic_resolve: v })
                      }
                    />
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs'>{t('PROXY Protocol v1/v2', 'PROXY 协议解析')}</span>
                    <Switch
                      checked={Boolean(site.proxy_protocol)}
                      onCheckedChange={(v) =>
                        setSite({ ...site, proxy_protocol: v })
                      }
                    />
                  </div>
                </div>

                {site.force_https && (
                  <div className='grid gap-2 sm:grid-cols-2'>
                    <div className='space-y-1'>
                      <Label className='text-[11px] text-muted-foreground'>
                        {t('HTTPS Redirect Port (blank = 443)', 'HTTPS 目标端口（留空为 443）')}
                      </Label>
                      <Input
                        type='number'
                        value={site.https_port ?? ''}
                        onChange={(e) =>
                          setSite({
                            ...site,
                            https_port: e.target.value ? Number(e.target.value) : null,
                          })
                        }
                        placeholder='443'
                        className='h-8 font-mono text-xs'
                      />
                    </div>
                  </div>
                )}

                {(site.site_type ?? 'reverse_proxy') === 'reverse_proxy' && (
                  <div className='space-y-2 rounded-lg border bg-muted/20 p-3'>
                    <div className='flex items-center justify-between'>
                      <span className='text-xs font-medium'>
                        {t('Active Upstream Health Check', '上游主动健康检查')}
                      </span>
                      <Switch
                        checked={Boolean(site.health_check?.enabled)}
                        onCheckedChange={(v) =>
                          setSite({
                            ...site,
                            health_check: {
                              ...(site.health_check || defaultHealthCheck()),
                              enabled: v,
                            },
                          })
                        }
                      />
                    </div>
                    {site.health_check?.enabled && (
                      <div className='grid gap-2 sm:grid-cols-4'>
                        <div className='space-y-1 sm:col-span-2'>
                          <Label className='text-[11px] text-muted-foreground'>
                            {t('Check Path', '探测路径')}
                          </Label>
                          <Input
                            value={site.health_check.path}
                            onChange={(e) =>
                              setSite({
                                ...site,
                                health_check: {
                                  ...site.health_check!,
                                  path: e.target.value,
                                },
                              })
                            }
                            placeholder='/healthz'
                            className='h-8 font-mono text-xs'
                          />
                        </div>
                        <div className='space-y-1'>
                          <Label className='text-[11px] text-muted-foreground'>
                            {t('Interval (s)', '周期 (秒)')}
                          </Label>
                          <Input
                            type='number'
                            min={5}
                            max={3600}
                            value={site.health_check.interval_secs}
                            onChange={(e) =>
                              setSite({
                                ...site,
                                health_check: {
                                  ...site.health_check!,
                                  interval_secs: Number(e.target.value) || 30,
                                },
                              })
                            }
                            className='h-8 font-mono text-xs'
                          />
                        </div>
                        <div className='space-y-1'>
                          <Label className='text-[11px] text-muted-foreground'>
                            {t('Fall / Rise', '失败摘除')}
                          </Label>
                          <Input
                            type='number'
                            min={1}
                            max={20}
                            value={site.health_check.fall}
                            onChange={(e) =>
                              setSite({
                                ...site,
                                health_check: {
                                  ...site.health_check!,
                                  fall: Number(e.target.value) || 3,
                                },
                              })
                            }
                            className='h-8 font-mono text-xs'
                          />
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* 7. Collapsible Advanced Policy */}
          <div className='rounded-lg border border-border/70'>
            <button
              type='button'
              onClick={() => setAdvancedOpen((v) => !v)}
              className='flex w-full items-center justify-between px-3.5 py-2.5 text-left text-xs font-medium text-muted-foreground hover:text-foreground'
            >
              <span>
                {t(
                  'Advanced Routing & WAF Policy',
                  '高级转发与语义防护策略'
                )}
              </span>
              {advancedOpen ? (
                <ChevronDown className='size-4' />
              ) : (
                <ChevronRight className='size-4' />
              )}
            </button>
            {advancedOpen && (
              <div className='space-y-3 border-t p-3.5'>
                <div className='grid gap-3 sm:grid-cols-2'>
                  <div className='space-y-1.5'>
                    <Label className='text-xs'>
                      {t('Guard Mode', '防护模式')}
                    </Label>
                    <Select
                      value={site.mode ?? 'inherit'}
                      onValueChange={(v) =>
                        setSite({
                          ...site,
                          mode: v === 'inherit' ? null : (v as GuardMode),
                        })
                      }
                    >
                      <SelectTrigger className='h-8 w-full text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='inherit'>
                          {t('Inherit Global', '继承全局')}
                        </SelectItem>
                        <SelectItem value='deceive'>
                          {t('Deceive', '反AI欺骗')}
                        </SelectItem>
                        <SelectItem value='block'>
                          {t('Block', '硬阻断')}
                        </SelectItem>
                        <SelectItem value='monitor'>
                          {t('Monitor', '观察模式')}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className='flex items-center justify-between rounded-lg border px-3 py-2'>
                    <span className='text-xs font-medium'>
                      {t('Preserve Host Header', '保留原始 Host 头')}
                    </span>
                    <Switch
                      checked={site.preserve_host}
                      onCheckedChange={(v) =>
                        setSite({ ...site, preserve_host: v })
                      }
                    />
                  </div>
                </div>

                <div className='grid gap-3 sm:grid-cols-2'>
                  <div className='space-y-1.5'>
                    <Label className='text-xs'>
                      {t('Block Threshold (blank = inherit)', '拦截阈值（留空继承）')}
                    </Label>
                    <Input
                      type='number'
                      min={10}
                      max={200}
                      value={site.policy.block_threshold ?? ''}
                      onChange={(e) =>
                        setSite({
                          ...site,
                          policy: {
                            ...site.policy,
                            block_threshold: e.target.value
                              ? Number(e.target.value)
                              : null,
                          },
                        })
                      }
                      placeholder={t('Default 60', '默认 60')}
                      className='h-8 font-mono text-xs'
                    />
                  </div>
                  <div className='space-y-1.5'>
                    <Label className='text-xs'>
                      {t('OpenAPI Schema Validation', 'OpenAPI 正向校验')}
                    </Label>
                    <Select
                      value={
                        site.schema_enabled === null
                          ? 'inherit'
                          : site.schema_enabled
                            ? 'on'
                            : 'off'
                      }
                      onValueChange={(v) =>
                        setSite({
                          ...site,
                          schema_enabled: v === 'inherit' ? null : v === 'on',
                        })
                      }
                    >
                      <SelectTrigger className='h-8 w-full text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='inherit'>
                          {t('Inherit Global', '继承全局')}
                        </SelectItem>
                        <SelectItem value='on'>
                          {t('Force Enabled', '强制启用')}
                        </SelectItem>
                        <SelectItem value='off'>
                          {t('Disabled', '关闭')}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className='space-y-1.5'>
                  <Label className='text-xs'>
                    {t('Allowlisted Rich-Text Fields', '富文本白名单字段')}
                  </Label>
                  <Input
                    value={htmlFieldsText}
                    onChange={(e) => setHtmlFieldsText(e.target.value)}
                    placeholder='content, article_html'
                    className='h-8 font-mono text-xs'
                  />
                </div>
                <div className='space-y-1.5'>
                  <Label className='text-xs'>
                    {t('Allowlisted Code Fields', '代码/Markdown 白名单字段')}
                  </Label>
                  <Input
                    value={codeFieldsText}
                    onChange={(e) => setCodeFieldsText(e.target.value)}
                    placeholder='code_snippet, markdown_body'
                    className='h-8 font-mono text-xs'
                  />
                </div>
                <div className='space-y-1.5'>
                  <Label className='text-xs'>
                    {t('Disabled Rule IDs', '禁用规则 ID')}
                  </Label>
                  <Input
                    value={disabledRulesText}
                    onChange={(e) => setDisabledRulesText(e.target.value)}
                    placeholder='L1-SQLI-FUNC, L1-XSS-TAG-EVENT'
                    className='h-8 font-mono text-xs'
                  />
                </div>
              </div>
            )}
          </div>
        </div>

        <DialogFooter className='pt-2 sm:justify-between'>
          <span className='self-center text-xs text-destructive'>{error}</span>
          <div className='flex items-center gap-2'>
            <Button
              variant='outline'
              size='sm'
              onClick={() => onOpenChange(false)}
            >
              {t('Cancel', '取消')}
            </Button>
            <Button size='sm' onClick={handleSubmit} disabled={saving}>
              {saving
                ? t('Saving...', '提交中...')
                : isEdit
                  ? t('Save Changes', '保存修改')
                  : t('Submit', '提交')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
