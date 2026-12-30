import { useEffect, useState } from 'react'
import { Fingerprint, Plus, Save, ShieldAlert, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type {
  FingerprintConfig,
  HeaderKV,
  RuleBundleSummary,
  SinkholeConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'

interface FingerprintPanelProps {
  fingerprint?: FingerprintConfig
  sinkhole?: SinkholeConfig
  onUpdated: (summary: RuleBundleSummary) => void
}

const POISON_MODES = [
  {
    value: 'off',
    labelEn: 'Silent Hide Only (off)',
    labelZh: '仅静默隐藏 (off)',
    descEn: 'Strip real headers, sanitize 4xx/5xx & perturb favicon without emitting decoy stack headers',
    descZh: '仅剥离真实头、洗白 4xx/5xx 并微扰图标，不投放多栈假指纹头',
  },
  {
    value: 'scanners_and_suspects',
    labelEn: 'Scanners & Suspects (Recommended)',
    labelZh: '扫描器与可疑探测（推荐）',
    descEn: 'Emit multi-stack Chaos headers, cookies & chaos 404 to detected scanners and suspicious probes',
    descZh: '对扫描器与可疑探测投放多技术栈 Chaos 假头、诱饵 Cookie 与混沌 404',
  },
  {
    value: 'all_4xx',
    labelEn: 'Scanners + All 4xx',
    labelZh: '扫描器 + 所有 4xx 页面',
    descEn: 'Also poison every 4xx response with contradictory Chaos headers (unless restricted by Stealth)',
    descZh: '在所有 4xx 响应上同步投放多栈 Chaos 假头（受 Stealth 限制时除外）',
  },
] as const

export function FingerprintPanel({
  fingerprint,
  sinkhole,
  onUpdated,
}: FingerprintPanelProps) {
  const { t } = useI18n()

  const [fp, setFp] = useState<FingerprintConfig | null>(fingerprint ?? null)
  const [stripText, setStripText] = useState(
    (fingerprint?.strip_headers ?? []).join(', ')
  )
  const [savingFp, setSavingFp] = useState(false)

  const [sh, setSh] = useState<SinkholeConfig | null>(sinkhole ?? null)
  const [savingSh, setSavingSh] = useState(false)

  useEffect(() => {
    if (fingerprint) {
      setFp(fingerprint)
      setStripText((fingerprint.strip_headers ?? []).join(', '))
    }
  }, [fingerprint])

  useEffect(() => {
    if (sinkhole) {
      setSh(sinkhole)
    }
  }, [sinkhole])

  const handleSaveFingerprint = async () => {
    if (!fp) return
    setSavingFp(true)
    try {
      const strip_headers = stripText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      const payload: FingerprintConfig = {
        ...fp,
        strip_headers,
        chaos_headers: fp.chaos_headers
          .map((kv) => ({ name: kv.name.trim(), value: kv.value.trim() }))
          .filter((kv) => kv.name.length > 0),
      }
      const res = await api.updateBundleFingerprint(payload)
      setFp(res.fingerprint)
      setStripText(res.fingerprint.strip_headers.join(', '))
      onUpdated(res.summary)
      toast.success(
        t(
          'Fingerprint hiding & chaos policy saved and hot-reloaded',
          '指纹隐身与混沌策略已保存并热生效'
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save fingerprint config', '保存指纹配置失败')
      )
    } finally {
      setSavingFp(false)
    }
  }

  const handleSaveSinkhole = async () => {
    if (!sh) return
    setSavingSh(true)
    try {
      const res = await api.updateBundleSinkhole(sh)
      setSh(res.sinkhole)
      onUpdated(res.summary)
      toast.success(
        t(
          'Sinkhole & canary policy saved and hot-reloaded',
          '静默黑洞与诱饵追踪策略已保存并热生效'
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save sinkhole config', '保存黑洞配置失败')
      )
    } finally {
      setSavingSh(false)
    }
  }

  const updateChaosHeader = (idx: number, patch: Partial<HeaderKV>) => {
    if (!fp) return
    const next = fp.chaos_headers.map((item, i) =>
      i === idx ? { ...item, ...patch } : item
    )
    setFp({ ...fp, chaos_headers: next })
  }

  const addChaosHeader = () => {
    if (!fp) return
    setFp({
      ...fp,
      chaos_headers: [...fp.chaos_headers, { name: '', value: '' }],
    })
  }

  const removeChaosHeader = (idx: number) => {
    if (!fp) return
    setFp({
      ...fp,
      chaos_headers: fp.chaos_headers.filter((_, i) => i !== idx),
    })
  }

  if (!fp) {
    return (
      <div className='rounded-xl border border-border/70 bg-card p-8 text-center text-sm text-muted-foreground'>
        {t(
          'Fingerprint policy API is unavailable on this backend version.',
          '当前后端版本暂不支持在线配置指纹策略。'
        )}
      </div>
    )
  }

  return (
    <div className='space-y-5'>
      {/* Card 1: Fingerprint Hiding & Chaos Poisoning */}
      <div className='rounded-xl border border-border/70 bg-card p-5 shadow-2xs space-y-5'>
        <div className='flex flex-wrap items-start justify-between gap-3 border-b border-border/60 pb-4'>
          <div className='flex items-start gap-2.5'>
            <div
              className={`mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border ${
                fp.enabled
                  ? 'border-primary/30 bg-primary/10 text-primary'
                  : 'border-border bg-muted/50 text-muted-foreground'
              }`}
            >
              <Fingerprint className='size-4' />
            </div>
            <div className='space-y-0.5'>
              <div className='flex flex-wrap items-center gap-2'>
                <span className='text-sm font-semibold'>
                  {t(
                    'Fingerprint Hiding & Chaos Poisoning',
                    '指纹隐身与混沌扰乱策略'
                  )}
                </span>
                <Badge
                  variant={fp.enabled ? 'default' : 'secondary'}
                  className='h-5 rounded-full px-2 text-[11px] font-normal'
                >
                  {fp.enabled ? t('Active', '已启用') : t('Off', '已关闭')}
                </Badge>
              </div>
              <p className='text-xs text-muted-foreground'>
                {t(
                  'Globally strips real backend headers, Apache/Nginx ETags, and default 4xx/5xx error banners; perturbs /favicon.ico hashes for all clients; and injects multi-stack Chaos decoys against scanners. Hot-reloads immediately into rules/honeypots.toml.',
                  '全局剥离真实后端响应头、Apache/Nginx 特征 ETag 与默认 4xx/5xx 报错页，对所有客户端透明微扰 /favicon.ico 哈希，并向扫描器投放多栈混沌假指纹。保存后实时热生效并写入 rules/honeypots.toml。'
                )}
              </p>
            </div>
          </div>

          <div className='flex items-center gap-3'>
            <div className='flex items-center gap-2'>
              <span className='text-xs text-muted-foreground'>
                {fp.enabled ? t('Enabled', '已开启') : t('Disabled', '已关闭')}
              </span>
              <Switch
                checked={fp.enabled}
                onCheckedChange={(v) => setFp({ ...fp, enabled: v })}
              />
            </div>
            <Button
              size='sm'
              className='h-8 px-3 text-xs'
              disabled={savingFp}
              onClick={handleSaveFingerprint}
            >
              <Save className='size-3.5' />
              {savingFp
                ? t('Saving...', '保存中...')
                : t('Save & Hot Reload', '保存并热生效')}
            </Button>
          </div>
        </div>

        {/* Core Switches */}
        <div
          className={`grid gap-3 sm:grid-cols-2 lg:grid-cols-4 ${
            fp.enabled ? '' : 'opacity-60'
          }`}
        >
          {(
            [
              {
                key: 'chaos_mode' as const,
                title: t('Multi-Stack Chaos Headers', '多栈 Chaos 假头与 Cookie'),
                desc: t(
                  'Emit contradictory WebLogic / IIS / Jenkins / Shiro headers & cookies together',
                  '同时下发 WebLogic/IIS/Jenkins/Shiro 等互相冲突的假头与诱饵 Cookie'
                ),
              },
              {
                key: 'chaos_html_on_scanner_4xx' as const,
                title: t('Chaos 404 HTML Page', '扫描器 404 混沌页面'),
                desc: t(
                  'Replace scanner 404 responses with multi-framework HTML markers',
                  '将扫描器触发的 404 替换为含多款 CMS/OA/中间件特征的混沌 HTML'
                ),
              },
              {
                key: 'fake_favicon_enabled' as const,
                title: t('Favicon Hash Perturbation', '全量 Favicon 哈希微扰'),
                desc: t(
                  'Perturb real ICO/PNG/SVG hashes for all clients & serve synthetic ICO to scanners',
                  '对所有客户端像素无感微扰真实图标哈希（防 FOFA/EHole），扫描器返合成假图标'
                ),
              },
              {
                key: 'rotate_favicon' as const,
                title: t('Per-Request Icon Rotation', '每次请求轮换图标哈希'),
                desc: t(
                  'Rotate favicon salt on every request so icon_hash never stabilizes',
                  '每次请求使用不同随机盐，彻底阻断空间测绘 icon_hash 稳定聚类'
                ),
              },
            ] as const
          ).map((item) => (
            <div
              key={item.key}
              className='flex items-start justify-between gap-2 rounded-lg border border-border/60 bg-muted/20 p-3'
            >
              <div className='min-w-0 space-y-0.5'>
                <div className='text-xs font-medium'>{item.title}</div>
                <div className='text-[11px] leading-snug text-muted-foreground'>
                  {item.desc}
                </div>
              </div>
              <Switch
                checked={fp[item.key]}
                onCheckedChange={(v) => setFp({ ...fp, [item.key]: v })}
              />
            </div>
          ))}
        </div>

        {/* Poison Mode Selector */}
        <div className='space-y-2'>
          <Label className='text-xs font-medium'>
            {t('Chaos Poisoning Scope (poison_mode)', '假指纹投放范围 (poison_mode)')}
          </Label>
          <div className='grid gap-2.5 sm:grid-cols-3'>
            {POISON_MODES.map((m) => {
              const active = fp.poison_mode === m.value
              return (
                <button
                  key={m.value}
                  type='button'
                  onClick={() => setFp({ ...fp, poison_mode: m.value })}
                  className={`rounded-lg border p-3 text-left transition-colors ${
                    active
                      ? 'border-primary bg-primary/5'
                      : 'border-border/60 bg-muted/10 hover:border-border'
                  }`}
                >
                  <div className='text-xs font-medium'>
                    {t(m.labelEn, m.labelZh)}
                  </div>
                  <div className='mt-0.5 text-[11px] leading-snug text-muted-foreground'>
                    {t(m.descEn, m.descZh)}
                  </div>
                </button>
              )
            })}
          </div>
        </div>

        {/* Strip Headers */}
        <div className='space-y-1.5'>
          <Label className='text-xs font-medium'>
            {t(
              'Real Backend Headers to Strip Globally (comma-separated)',
              '全局剥离的真实后端响应头（逗号分隔）'
            )}
          </Label>
          <Input
            value={stripText}
            onChange={(e) => setStripText(e.target.value)}
            placeholder='server, x-powered-by, x-aspnet-version, x-aspnetmvc-version, x-generator, via'
            className='h-9 font-mono text-xs'
          />
          <p className='text-[11px] text-muted-foreground'>
            {t(
              'Stripped unconditionally across normal responses, Chaos responses (prevents duplicate headers), and Stealth Mirror learning. Apache/Nginx signature ETags and default error banners are sanitized automatically.',
              '在所有正常响应、Chaos 响应（避免真假双份头）及 Stealth 镜像学习前强制剥离；Apache/Nginx 静态 ETag 与默认 4xx/5xx 报错页将自动联动洗白。'
            )}
          </p>
        </div>

        {/* Chaos Headers KV Editor */}
        <div className='space-y-2'>
          <div className='flex items-center justify-between gap-2'>
            <div>
              <Label className='text-xs font-medium'>
                {t(
                  `Chaos Decoy Headers & Cookies (${fp.chaos_headers.length})`,
                  `Chaos 混淆响应头与诱饵 Cookie (${fp.chaos_headers.length})`
                )}
              </Label>
              <p className='text-[11px] text-muted-foreground'>
                {t(
                  'Supports {{token}} placeholder for signed cross-IP canary tracking.',
                  '值中支持 {{token}} 占位符，自动签发跨 IP 追踪诱饵令牌。'
                )}
              </p>
            </div>
            <Button
              type='button'
              variant='outline'
              size='sm'
              className='h-7 px-2.5 text-xs'
              onClick={addChaosHeader}
            >
              <Plus className='size-3.5' />
              {t('Add Header', '添加响应头')}
            </Button>
          </div>
          <div className='max-h-72 space-y-2 overflow-y-auto rounded-lg border border-border/60 bg-muted/10 p-3'>
            {fp.chaos_headers.length === 0 ? (
              <div className='py-4 text-center text-xs text-muted-foreground'>
                {t('No chaos headers configured', '暂未配置 Chaos 混淆响应头')}
              </div>
            ) : (
              fp.chaos_headers.map((kv, idx) => (
                <div key={idx} className='flex items-center gap-2'>
                  <Input
                    value={kv.name}
                    onChange={(e) =>
                      updateChaosHeader(idx, { name: e.target.value })
                    }
                    placeholder='Server / Set-Cookie'
                    className='h-8 w-44 shrink-0 bg-card font-mono text-xs'
                  />
                  <Input
                    value={kv.value}
                    onChange={(e) =>
                      updateChaosHeader(idx, { value: e.target.value })
                    }
                    placeholder='Header value (supports {{token}})'
                    className='h-8 flex-1 bg-card font-mono text-xs'
                  />
                  <Button
                    type='button'
                    variant='ghost'
                    size='icon'
                    className='size-8 shrink-0 text-muted-foreground hover:text-destructive'
                    onClick={() => removeChaosHeader(idx)}
                  >
                    <Trash2 className='size-3.5' />
                  </Button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Chaos 404 HTML Snippet */}
        <div className='space-y-1.5'>
          <Label className='text-xs font-medium'>
            {t('Chaos 404 HTML Template', '混沌 404 HTML 模板')}
          </Label>
          <Textarea
            value={fp.chaos_html_snippet}
            onChange={(e) =>
              setFp({ ...fp, chaos_html_snippet: e.target.value })
            }
            rows={4}
            className='font-mono text-xs'
          />
        </div>
      </div>

      {/* Card 2: Sinkhole & Canary Token Settings */}
      {sh && (
        <div className='rounded-xl border border-border/70 bg-card p-5 shadow-2xs space-y-4'>
          <div className='flex flex-wrap items-start justify-between gap-3 border-b border-border/60 pb-4'>
            <div className='flex items-start gap-2.5'>
              <div
                className={`mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border ${
                  sh.enabled
                    ? 'border-primary/30 bg-primary/10 text-primary'
                    : 'border-border bg-muted/50 text-muted-foreground'
                }`}
              >
                <ShieldAlert className='size-4' />
              </div>
              <div className='space-y-0.5'>
                <div className='flex items-center gap-2'>
                  <span className='text-sm font-semibold'>
                    {t(
                      'Silent Sinkhole & Canary Token Policy',
                      '静默黑洞与诱饵令牌策略'
                    )}
                  </span>
                  <Badge
                    variant={sh.enabled ? 'default' : 'secondary'}
                    className='h-5 rounded-full px-2 text-[11px] font-normal'
                  >
                    {sh.enabled ? t('Active', '已启用') : t('Off', '已关闭')}
                  </Badge>
                </div>
                <p className='text-xs text-muted-foreground'>
                  {t(
                    'Controls how trapped scanners and AI agents are isolated into synthetic responses without touching upstream.',
                    '控制命中陷阱或回放诱饵令牌的扫描器/AI 进入静默黑洞后的隔离时长、延迟与拟真响应行为。'
                  )}
                </p>
              </div>
            </div>

            <div className='flex items-center gap-3'>
              <div className='flex items-center gap-2'>
                <span className='text-xs text-muted-foreground'>
                  {sh.enabled ? t('Enabled', '已开启') : t('Disabled', '已关闭')}
                </span>
                <Switch
                  checked={sh.enabled}
                  onCheckedChange={(v) => setSh({ ...sh, enabled: v })}
                />
              </div>
              <Button
                size='sm'
                className='h-8 px-3 text-xs'
                disabled={savingSh}
                onClick={handleSaveSinkhole}
              >
                <Save className='size-3.5' />
                {savingSh
                  ? t('Saving...', '保存中...')
                  : t('Save Sinkhole', '保存黑洞策略')}
              </Button>
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
            <div className='space-y-1.5'>
              <Label className='text-xs'>
                {t('Sinkhole Duration (sec)', '黑洞隔离时长（秒）')}
              </Label>
              <Input
                type='number'
                min={30}
                max={86400}
                value={sh.duration_secs}
                onChange={(e) =>
                  setSh({
                    ...sh,
                    duration_secs: Number(e.target.value) || 900,
                  })
                }
                className='h-9 font-mono text-xs'
              />
            </div>
            <div className='space-y-1.5'>
              <Label className='text-xs'>
                {t('Tarpit Delay (ms)', '黑洞拖延延迟（毫秒）')}
              </Label>
              <Input
                type='number'
                min={0}
                max={10000}
                value={sh.tarpit_ms}
                onChange={(e) =>
                  setSh({ ...sh, tarpit_ms: Number(e.target.value) || 0 })
                }
                className='h-9 font-mono text-xs'
              />
            </div>
            <div className='space-y-1.5'>
              <Label className='text-xs'>
                {t('Context-Drain Entries', '上下文消耗条目数')}
              </Label>
              <Input
                type='number'
                min={2}
                max={64}
                value={sh.context_drain_entries}
                onChange={(e) =>
                  setSh({
                    ...sh,
                    context_drain_entries: Number(e.target.value) || 12,
                  })
                }
                className='h-9 font-mono text-xs'
              />
            </div>
            <div className='space-y-1.5'>
              <Label className='text-xs'>
                {t('Canary Token Prefix', '诱饵令牌前缀')}
              </Label>
              <Input
                value={sh.canary_prefix}
                onChange={(e) => setSh({ ...sh, canary_prefix: e.target.value })}
                placeholder='nw_'
                className='h-9 font-mono text-xs'
              />
            </div>
          </div>

          <div className='flex items-center justify-between rounded-lg border border-border/60 bg-muted/20 p-3'>
            <div className='space-y-0.5'>
              <div className='text-xs font-medium'>
                {t(
                  'Context-Aware Realistic Sinkhole JSON',
                  '按路径语义拟真合成黑洞 JSON'
                )}
              </div>
              <div className='text-[11px] text-muted-foreground'>
                {t(
                  'Tailors synthetic JSON responses to endpoint semantics (auth, orders, GraphQL, async writes) to drain LLM pentest agent budgets.',
                  '根据请求路径与 HTTP 方法（登录、订单、GraphQL、写操作等）动态合成拟真 JSON 与分页游标，持续消耗 AI 代理推理预算。'
                )}
              </div>
            </div>
            <Switch
              checked={sh.realistic_sinkhole}
              onCheckedChange={(v) => setSh({ ...sh, realistic_sinkhole: v })}
            />
          </div>
        </div>
      )}
    </div>
  )
}
