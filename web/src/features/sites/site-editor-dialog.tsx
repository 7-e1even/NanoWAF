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
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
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

interface SiteEditorDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialSite: RouteConfig | null
  certs: SslCertConfig[]
  onSave: (site: RouteConfig, isEdit: boolean) => Promise<void>
}

function createEmptySite(): RouteConfig {
  return {
    id: makeId('site'),
    name: '',
    enabled: true,
    comment: '',
    hosts: ['*'],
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
      paths: [],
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
  onSave,
}: SiteEditorDialogProps) {
  const isEdit = Boolean(initialSite)
  const [site, setSite] = useState<RouteConfig>(createEmptySite())
  const [hosts, setHosts] = useState<string[]>(['*'])
  const [hostInput, setHostInput] = useState('')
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
  }, [open, initialSite])

  const applyPreset = (kind: 'web' | 'api' | 'admin') => {
    const base = createEmptySite()
    if (kind === 'web') {
      base.name = '官网站点'
      base.path_prefix = '/'
      base.preserve_host = true
      base.mode = null
      base.deceive_enabled = true
      setHosts(['www.example.com'])
      setUpstreamRows(['http://127.0.0.1:3000'])
    } else if (kind === 'api') {
      base.name = '业务 API 网关'
      base.path_prefix = '/api'
      base.preserve_host = true
      base.mode = 'deceive'
      base.schema_enabled = true
      base.cc.enabled = true
      base.cc.max_requests = 200
      setHosts(['api.example.com'])
      setUpstreamRows(['http://127.0.0.1:8000'])
    } else {
      base.name = '内部管理后台'
      base.path_prefix = '/admin'
      base.preserve_host = true
      base.mode = 'block'
      base.captcha.enabled = true
      base.cc.enabled = true
      base.cc.max_requests = 60
      setHosts(['admin.example.com'])
      setUpstreamRows(['http://127.0.0.1:9000'])
    }
    setSite(base)
    setProbes({})
  }

  const addHostChip = () => {
    const items = parseList(hostInput)
    if (items.length === 0) return
    setHosts((prev) =>
      Array.from(
        new Set([...prev.filter((h) => h !== '*'), ...items])
      )
    )
    setHostInput('')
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
      setError('请先填写上游服务地址，例如 http://127.0.0.1:3000')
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
          error: err instanceof Error ? err.message : '连通测试失败',
        },
      }))
    }
  }

  const handleSubmit = async () => {
    const mergedHosts = Array.from(
      new Set([...hosts, ...parseList(hostInput)])
    ).filter((h) => h !== '*')
    const upstreams = upstreamRows.map((u) => u.trim()).filter(Boolean)
    if (!site.name.trim()) {
      setError('请填写应用名称')
      return
    }
    if (upstreams.length === 0) {
      setError('请至少填写一个上游服务地址')
      return
    }

    const payload: RouteConfig = {
      ...site,
      name: site.name.trim(),
      hosts: mergedHosts,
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
      setError(err instanceof Error ? err.message : '保存失败')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='max-h-[90vh] overflow-y-auto sm:max-w-2xl'>
        <DialogHeader>
          <DialogTitle>
            {isEdit ? `编辑应用 · ${initialSite?.name}` : '添加防护应用'}
          </DialogTitle>
          <DialogDescription>
            配置域名、路径前缀与上游服务；人机验证、身份认证与限频可在应用卡片中一键调节
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          {!isEdit && (
            <div className='flex flex-wrap items-center gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-xs'>
              <span className='text-muted-foreground'>快速模板：</span>
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-7 text-xs'
                onClick={() => applyPreset('web')}
              >
                普通网站
              </Button>
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-7 text-xs'
                onClick={() => applyPreset('api')}
              >
                API 接口
              </Button>
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-7 text-xs'
                onClick={() => applyPreset('admin')}
              >
                敏感后台
              </Button>
            </div>
          )}

          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-1.5'>
              <Label>应用名称 *</Label>
              <Input
                value={site.name}
                onChange={(e) => setSite({ ...site, name: e.target.value })}
                placeholder='例如：业务主站'
              />
            </div>
            <div className='grid gap-1.5'>
              <Label>路径前缀</Label>
              <Input
                value={site.path_prefix}
                onChange={(e) =>
                  setSite({ ...site, path_prefix: e.target.value })
                }
                placeholder='/'
                className='font-mono'
              />
            </div>
          </div>

          {/* Domain Chips */}
          <div className='grid gap-1.5'>
            <Label>绑定域名（支持通配符 *.example.com，* 表示全局默认）</Label>
            <div className='flex gap-2'>
              <Input
                value={hostInput}
                onChange={(e) => setHostInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ',') {
                    e.preventDefault()
                    addHostChip()
                  }
                }}
                placeholder='输入域名如 app.example.com 后回车添加'
                className='font-mono text-xs'
              />
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='shrink-0'
                onClick={addHostChip}
              >
                <Plus className='size-3.5' />
                添加
              </Button>
            </div>
            {hosts.length > 0 && (
              <div className='flex flex-wrap gap-1.5 pt-1'>
                {hosts.map((h) => (
                  <Badge
                    key={h}
                    variant='secondary'
                    className='gap-1 pe-1 font-mono text-xs'
                  >
                    {h === '*' ? '* (全局默认)' : h}
                    <button
                      type='button'
                      onClick={() =>
                        setHosts((prev) => prev.filter((x) => x !== h))
                      }
                      className='rounded-full p-0.5 hover:bg-muted-foreground/20'
                      aria-label={`移除 ${h}`}
                    >
                      <X className='size-3' />
                    </button>
                  </Badge>
                ))}
              </div>
            )}
          </div>

          {/* Dynamic Single-Line Upstream Rows + Inline Connectivity Probe */}
          <div className='space-y-2'>
            <div className='flex items-center justify-between'>
              <Label>上游服务地址（多条自动轮询负载均衡）*</Label>
              <Button
                type='button'
                variant='ghost'
                size='sm'
                className='h-7 gap-1 px-2 text-xs'
                onClick={addUpstreamRow}
              >
                <Plus className='size-3.5' />
                添加上游服务
              </Button>
            </div>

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
                        className='flex-1 font-mono text-xs'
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
                        测试连通
                      </Button>
                      {upstreamRows.length > 1 && (
                        <Button
                          type='button'
                          variant='ghost'
                          size='icon'
                          className='size-9 shrink-0 text-muted-foreground hover:text-destructive'
                          onClick={() => removeUpstreamRow(idx)}
                          title='移除该上游'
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
                              上游可达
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
                              无法连接：{probe.error || '连接超时或被拒绝'}
                            </span>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-1.5'>
              <Label>绑定 SSL 证书</Label>
              <Select
                value={site.cert_id ?? '__none__'}
                onValueChange={(v) =>
                  setSite({ ...site, cert_id: v === '__none__' ? null : v })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='__none__'>不绑定证书</SelectItem>
                  {certs.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.name} ({c.domains.join(', ') || '通用'})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className='grid gap-1.5'>
              <Label>应用防护模式</Label>
              <Select
                value={site.mode ?? 'inherit'}
                onValueChange={(v) =>
                  setSite({
                    ...site,
                    mode: v === 'inherit' ? null : (v as GuardMode),
                  })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='inherit'>继承全局模式</SelectItem>
                  <SelectItem value='deceive'>反AI欺骗</SelectItem>
                  <SelectItem value='block'>硬阻断</SelectItem>
                  <SelectItem value='monitor'>观察模式</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='flex items-center justify-between rounded-lg border px-3 py-2.5'>
              <div>
                <div className='text-sm font-medium'>透传原始 Host</div>
                <div className='text-xs text-muted-foreground'>
                  保留客户端原始 Host 与 X-Forwarded-*
                </div>
              </div>
              <Switch
                checked={site.preserve_host}
                onCheckedChange={(v) => setSite({ ...site, preserve_host: v })}
              />
            </div>

            <div className='grid gap-1.5'>
              <Label>备注</Label>
              <Input
                value={site.comment}
                onChange={(e) => setSite({ ...site, comment: e.target.value })}
                placeholder='可选备注'
              />
            </div>
          </div>

          {/* Collapsible Advanced Policy */}
          <div className='rounded-lg border'>
            <button
              type='button'
              onClick={() => setAdvancedOpen((v) => !v)}
              className='flex w-full items-center justify-between px-3.5 py-2.5 text-left text-xs font-medium text-muted-foreground hover:text-foreground'
            >
              <span>高级防误报与 Schema 策略</span>
              {advancedOpen ? (
                <ChevronDown className='size-4' />
              ) : (
                <ChevronRight className='size-4' />
              )}
            </button>
            {advancedOpen && (
              <div className='space-y-3 border-t p-3.5'>
                <div className='grid gap-3 sm:grid-cols-2'>
                  <div className='grid gap-1.5'>
                    <Label className='text-xs'>拦截阈值（留空继承全局）</Label>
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
                      placeholder='默认 60'
                    />
                  </div>
                  <div className='grid gap-1.5'>
                    <Label className='text-xs'>OpenAPI 契约校验</Label>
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
                      <SelectTrigger className='w-full'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='inherit'>继承全局设置</SelectItem>
                        <SelectItem value='on'>强制开启</SelectItem>
                        <SelectItem value='off'>关闭</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>富文本白名单字段（逗号分隔）</Label>
                  <Input
                    value={htmlFieldsText}
                    onChange={(e) => setHtmlFieldsText(e.target.value)}
                    placeholder='content, article_html'
                    className='font-mono text-xs'
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>代码块白名单字段（逗号分隔）</Label>
                  <Input
                    value={codeFieldsText}
                    onChange={(e) => setCodeFieldsText(e.target.value)}
                    placeholder='code_snippet, markdown_body'
                    className='font-mono text-xs'
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>禁用规则 ID（逗号分隔）</Label>
                  <Input
                    value={disabledRulesText}
                    onChange={(e) => setDisabledRulesText(e.target.value)}
                    placeholder='L1-SQLI-FUNC, L1-XSS-TAG-EVENT'
                    className='font-mono text-xs'
                  />
                </div>
              </div>
            )}
          </div>
        </div>

        <DialogFooter className='sm:justify-between'>
          <span className='self-center text-xs text-destructive'>{error}</span>
          <div className='flex items-center gap-2'>
            <Button variant='outline' onClick={() => onOpenChange(false)}>
              取消
            </Button>
            <Button onClick={handleSubmit} disabled={saving}>
              {saving ? '保存中...' : isEdit ? '保存更改' : '创建应用'}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
