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
import type { GuardMode, RouteConfig, SslCertConfig } from '@/types/api'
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
  defaultPort?: number
  onSave: (site: RouteConfig, isEdit: boolean) => Promise<void>
}

interface PortRow {
  port: string
  proto: 'http' | 'https'
}

function createEmptySite(): RouteConfig {
  return {
    id: makeId('site'),
    name: '',
    enabled: true,
    comment: '',
    hosts: ['*'],
    listen_ports: [],
    path_prefix: '/',
    upstream: 'http://127.0.0.1:3000',
    upstreams: ['http://127.0.0.1:3000'],
    preserve_host: true,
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
  defaultPort = 8080,
  onSave,
}: SiteEditorDialogProps) {
  const { t } = useI18n()
  const isEdit = Boolean(initialSite)
  const [site, setSite] = useState<RouteConfig>(createEmptySite())
  const [hosts, setHosts] = useState<string[]>(['*'])
  const [hostInput, setHostInput] = useState('')
  const [portRows, setPortRows] = useState<PortRow[]>([])
  const [upstreamRows, setUpstreamRows] = useState<string[]>([
    'http://127.0.0.1:3000',
  ])
  const [probes, setProbes] = useState<Record<number, UpstreamProbeState>>({})
  const [htmlFieldsText, setHtmlFieldsText] = useState('')
  const [codeFieldsText, setCodeFieldsText] = useState('')
  const [disabledRulesText, setDisabledRulesText] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    setProbes({})
    setAdvancedOpen(false)
    setHostInput('')
    const base: RouteConfig = initialSite
      ? JSON.parse(JSON.stringify(initialSite))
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
    const ups =
      base.upstreams && base.upstreams.length > 0
        ? base.upstreams
        : base.upstream
          ? [base.upstream]
          : ['http://127.0.0.1:3000']
    setUpstreamRows(ups)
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

  const updateUpstreamRow = (idx: number, val: string) => {
    setUpstreamRows((rows) => rows.map((r, i) => (i === idx ? val : r)))
    setProbes((p) => ({ ...p, [idx]: null }))
  }

  const addUpstreamRow = () => {
    setUpstreamRows((rows) => [...rows, 'http://127.0.0.1:3001'])
  }

  const removeUpstreamRow = (idx: number) => {
    if (upstreamRows.length <= 1) return
    setUpstreamRows((rows) => rows.filter((_, i) => i !== idx))
    setProbes({})
  }

  const handleTestUpstream = async (idx: number) => {
    const target = upstreamRows[idx]?.trim()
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

    const upstreams = upstreamRows.map((u) => u.trim()).filter(Boolean)
    if (upstreams.length === 0) {
      setError(t('Add at least one upstream URL', '请至少填写一个上游服务地址'))
      return
    }

    const derivedName =
      site.name.trim() ||
      mergedHosts[0] ||
      upstreams[0].replace(/^https?:\/\//, '').split('/')[0] ||
      'site'

    const payload: RouteConfig = {
      ...site,
      name: derivedName,
      hosts: mergedHosts,
      listen_ports: finalListenPorts,
      path_prefix: site.path_prefix.trim() || '/',
      upstream: upstreams[0],
      upstreams,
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

          {/* 4. Upstream Servers */}
          <div className='space-y-2'>
            <Label className='text-xs text-muted-foreground'>
              {t('Upstream Server *', '上游服务器 *')}
            </Label>
            <div className='space-y-2'>
              {upstreamRows.map((row, idx) => {
                const probe = probes[idx]
                return (
                  <div key={idx} className='space-y-1.5'>
                    <div className='flex items-center gap-2'>
                      <Input
                        value={row}
                        onChange={(e) => updateUpstreamRow(idx, e.target.value)}
                        placeholder='http://127.0.0.1:3000'
                        className='h-9 flex-1 font-mono text-xs'
                      />
                      <Button
                        type='button'
                        variant='outline'
                        size='sm'
                        className='h-9 shrink-0 gap-1.5 text-xs'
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
                      {upstreamRows.length > 1 && (
                        <Button
                          type='button'
                          variant='ghost'
                          size='icon'
                          className='size-9 shrink-0 text-muted-foreground hover:text-destructive'
                          onClick={() => removeUpstreamRow(idx)}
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
                onClick={addUpstreamRow}
                className='h-9 w-full border-dashed text-xs font-normal text-muted-foreground hover:text-foreground'
              >
                <Plus className='size-3.5' />
                {t('Add Upstream Server (Round-Robin)', '添加上游服务（多条自动轮询负载均衡）')}
              </Button>
            </div>
          </div>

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
