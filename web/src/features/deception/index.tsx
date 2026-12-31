import { useCallback, useEffect, useState } from 'react'
import { Link, useSearch } from '@tanstack/react-router'
import {
  Bot,
  Crosshair,
  EyeOff,
  Fingerprint,
  FlaskConical,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Store,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  AgentUaSigDef,
  LureDef,
  RuleBundleDetail,
  StealthAntiAiConfig,
  TrapDef,
  UpstreamMirrorSummary,
} from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ActionBadge } from '@/components/waf-badges'
import { AttackQuarantinePage } from '@/features/attack/quarantine-page'
import { PlaygroundFeature } from '@/features/playground'
import { AgentSigDialog, LureDialog, TrapDialog } from './bundle-dialogs'
import { FingerprintPanel } from './fingerprint-panel'

type HoneypotTab =
  | 'fingerprint'
  | 'traps'
  | 'lures'
  | 'scanners'
  | 'quarantine'
  | 'test'

function formatLureTrigger(trigger: string, isZh: boolean): string {
  if (trigger === '4xx') {
    return isZh ? '访问 404/报错页时' : 'On 4xx / error responses'
  }
  if (trigger === 'scanner') {
    return isZh ? '识别到扫描器时' : 'When scanner detected'
  }
  if (trigger === 'suspect') {
    return isZh ? '可疑探测时' : 'On suspicious probes'
  }
  if (trigger === 'always') {
    return isZh ? '所有响应' : 'All responses'
  }
  if (trigger.startsWith('path_prefix:')) {
    const prefix = trigger.slice('path_prefix:'.length)
    return isZh ? `访问 ${prefix} 时` : `On ${prefix}`
  }
  return trigger
}

function formatLurePlace(
  place: string,
  isZh: boolean,
  headerName?: string | null
): string {
  const base =
    place === 'header'
      ? isZh
        ? 'HTTP 响应头'
        : 'HTTP Header'
      : place === 'html_comment'
        ? isZh
          ? '网页注释'
          : 'HTML Comment'
        : place === 'html_script'
          ? isZh
            ? '网页脚本'
            : 'HTML Script'
          : place === 'robots'
            ? 'robots.txt'
            : place
  return headerName ? `${base} (${headerName})` : base
}

type DeleteTarget =
  | { kind: 'trap'; id: string; label: string }
  | { kind: 'lure'; id: string; label: string }
  | { kind: 'sig'; pattern: string; label: string }

export function DeceptionHubPage() {
  const { t, isZh } = useI18n()
  const search = useSearch({ from: '/_authenticated/deception/' })
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)
  const quarantinedCount = useWafStore((s) => s.quarantinedCount)

  const [tab, setTab] = useState<HoneypotTab>(search.tab ?? 'traps')
  const [bundle, setBundle] = useState<RuleBundleDetail | null>(null)
  const [stealth, setStealth] = useState<StealthAntiAiConfig | null>(null)
  const [mirror, setMirror] = useState<UpstreamMirrorSummary | null>(null)
  const [savingStealth, setSavingStealth] = useState(false)
  const [resettingMirror, setResettingMirror] = useState(false)
  const [query, setQuery] = useState('')
  const [reloading, setReloading] = useState(false)

  // Dialogs
  const [trapDialogOpen, setTrapDialogOpen] = useState(false)
  const [editingTrap, setEditingTrap] = useState<TrapDef | null>(null)

  const [lureDialogOpen, setLureDialogOpen] = useState(false)
  const [editingLure, setEditingLure] = useState<LureDef | null>(null)

  const [sigDialogOpen, setSigDialogOpen] = useState(false)
  const [editingSig, setEditingSig] = useState<AgentUaSigDef | null>(null)

  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null)
  const [deleting, setDeleting] = useState(false)

  useEffect(() => {
    if (search.tab) setTab(search.tab)
  }, [search.tab])

  const loadBundle = useCallback(async () => {
    try {
      const data = await api.getRuleBundle()
      setBundle(data)
      if (data.summary) setRuleBundle(data.summary)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr(
              'Failed to load honeypot and scanner configuration',
              '加载蜜罐与扫描器配置失败'
            )
      )
    }
  }, [setRuleBundle])

  const loadStealth = useCallback(async () => {
    try {
      const res = await api.getStealthPolicy()
      setStealth(res.stealth)
      setMirror(res.mirror)
    } catch {
      // Non-fatal if older backend version
    }
  }, [])

  useEffect(() => {
    loadBundle()
    loadStealth()
  }, [loadBundle, loadStealth])

  const handlePatchStealth = async (
    patch: Partial<StealthAntiAiConfig>,
    successMsg: string
  ) => {
    const prev = stealth
    if (prev) setStealth({ ...prev, ...patch })
    setSavingStealth(true)
    try {
      const res = await api.updateStealthPolicy(patch)
      setStealth(res.stealth)
      setMirror(res.mirror)
      toast.success(successMsg)
    } catch (err) {
      if (prev) setStealth(prev)
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update stealth settings', '更新隐身反制配置失败')
      )
    } finally {
      setSavingStealth(false)
    }
  }

  const handleResetMirror = async () => {
    setResettingMirror(true)
    try {
      const res = await api.resetStealthMirror()
      setMirror(res.mirror)
      toast.success(
        t(
          'Cleared learned upstream mirror templates',
          '已重置被动学习的上游响应画像'
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to reset mirror', '重置上游画像失败')
      )
    } finally {
      setResettingMirror(false)
    }
  }

  const handleReload = async () => {
    setReloading(true)
    try {
      const res = await api.reloadRules()
      if (res.summary) setRuleBundle(res.summary)
      await loadBundle()
      toast.success(
        t(
          'Honeypot and scanner configuration hot reloaded',
          '蜜罐与扫描器配置已热重载'
        )
      )
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to reload', '重载失败'))
    } finally {
      setReloading(false)
    }
  }

  const handleSaveTrap = async (trap: TrapDef, isEdit: boolean) => {
    const res = await api.saveBundleTrap(trap, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit
        ? t(`Trap "${trap.id}" updated`, `蜜罐陷阱「${trap.id}」已更新`)
        : t(`Created trap "${trap.id}"`, `已新建蜜罐陷阱「${trap.id}」`)
    )
    await loadBundle()
  }

  const handleToggleTrap = async (trap: TrapDef) => {
    const next = !trap.enabled
    setBundle((prev) =>
      prev
        ? {
            ...prev,
            honeypot_traps: prev.honeypot_traps.map((item) =>
              item.id === trap.id ? { ...item, enabled: next } : item
            ),
          }
        : prev
    )
    try {
      const res = await api.toggleBundleTrap(trap.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Trap "${trap.id}" ${next ? 'enabled' : 'disabled'}`,
          `蜜罐陷阱「${trap.id}」已${next ? '启用' : '停用'}`
        )
      )
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to toggle status', '切换失败')
      )
    }
  }

  const handleSaveLure = async (lure: LureDef, isEdit: boolean) => {
    const res = await api.saveBundleLure(lure, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit
        ? t(`Lure "${lure.id}" updated`, `诱饵「${lure.id}」已更新`)
        : t(`Created lure "${lure.id}"`, `已新建诱饵「${lure.id}」`)
    )
    await loadBundle()
  }

  const handleToggleLure = async (lure: LureDef) => {
    const next = !lure.enabled
    setBundle((prev) =>
      prev
        ? {
            ...prev,
            honeypot_lures: prev.honeypot_lures.map((l) =>
              l.id === lure.id ? { ...l, enabled: next } : l
            ),
          }
        : prev
    )
    try {
      const res = await api.toggleBundleLure(lure.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Lure "${lure.id}" ${next ? 'enabled' : 'disabled'}`,
          `诱饵「${lure.id}」已${next ? '启用' : '停用'}`
        )
      )
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to toggle status', '切换失败')
      )
    }
  }

  const handleSaveSig = async (payload: {
    original_pattern?: string
    pattern: string
    score: number
    label: string
  }) => {
    const res = await api.saveBundleAgentSig(payload)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      payload.original_pattern
        ? t(
            `Scanner signature "${payload.pattern}" updated`,
            `扫描器特征「${payload.pattern}」已更新`
          )
        : t(
            `Added scanner signature "${payload.pattern}"`,
            `已新增扫描器特征「${payload.pattern}」`
          )
    )
    await loadBundle()
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      if (deleteTarget.kind === 'trap') {
        const res = await api.deleteBundleTrap(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      } else if (deleteTarget.kind === 'lure') {
        const res = await api.deleteBundleLure(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      } else {
        const res = await api.deleteBundleAgentSig(deleteTarget.pattern)
        if (res.summary) setRuleBundle(res.summary)
      }
      toast.success(
        t(`Deleted "${deleteTarget.label}"`, `已删除「${deleteTarget.label}」`)
      )
      setDeleteTarget(null)
      await loadBundle()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to delete', '删除失败'))
    } finally {
      setDeleting(false)
    }
  }

  const q = query.trim().toLowerCase()
  const allTraps = bundle?.honeypot_traps ?? []
  const allLures = bundle?.honeypot_lures ?? []
  const allSigs = bundle?.agent_ua_signatures ?? []
  const pluginSources = bundle?.plugin_sources ?? {}

  const filteredTraps = allTraps.filter(
    (t) =>
      !q ||
      t.id.toLowerCase().includes(q) ||
      t.name.toLowerCase().includes(q) ||
      (t.path || '').toLowerCase().includes(q) ||
      (t.path_prefix || '').toLowerCase().includes(q) ||
      (t.path_regex || '').toLowerCase().includes(q)
  )
  const filteredLures = allLures.filter(
    (l) =>
      !q ||
      l.id.toLowerCase().includes(q) ||
      l.trigger.toLowerCase().includes(q) ||
      l.content.toLowerCase().includes(q)
  )
  const filteredSigs = allSigs.filter(
    (s) =>
      !q ||
      s.pattern.toLowerCase().includes(q) ||
      s.label.toLowerCase().includes(q)
  )

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title={t('Deception', '蜜罐反制')}
          badge={
            <div className='flex flex-wrap items-center gap-1.5'>
              <Badge
                variant={stealth?.enabled ? 'default' : 'secondary'}
                className='rounded-full px-2.5 py-0.5 text-xs font-normal'
              >
                {t('AI Stealth', 'AI 无感隐身')}{' '}
                {stealth?.enabled ? t('On', '已开启') : t('Off', '已关闭')}
              </Badge>
              <Badge
                variant={
                  bundle?.summary.fingerprint_chaos_enabled
                    ? 'outline'
                    : 'secondary'
                }
                className='cursor-pointer rounded-full px-2.5 py-0.5 text-xs font-normal'
                onClick={() => setTab('fingerprint')}
              >
                {t('Fingerprint Poisoning', '指纹伪装')}{' '}
                {bundle?.summary.fingerprint_chaos_enabled
                  ? t('On', '已开启')
                  : t('Off', '已关闭')}
              </Badge>
            </div>
          }
          description={t(
            'Detect vulnerability scanners and AI agents, deploy decoy traps and lures, and divert attackers into a sinkhole.',
            '识别漏洞扫描器与 AI 自动化工具，埋设虚假路径陷阱与诱饵并将其拖入黑洞消耗'
          )}
          actions={
            (tab === 'traps' || tab === 'lures' || tab === 'scanners') && (
              <>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-9 bg-card text-xs'
                  asChild
                >
                  <Link to='/patches' search={{ category: 'honeypot' }}>
                    <Store className='size-3.5' />
                    {t('Honeypot Plugins', '去插件市场装蜜罐')}
                  </Link>
                </Button>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-9 bg-card text-xs'
                  onClick={handleReload}
                  disabled={reloading}
                >
                  <RefreshCw
                    className={`size-3.5 ${reloading ? 'animate-spin' : ''}`}
                  />
                  {t('Hot Reload', '热重载')}
                </Button>
                <Button
                  size='sm'
                  className='h-9 px-3.5 text-xs'
                  onClick={() => {
                    if (tab === 'traps') {
                      setEditingTrap(null)
                      setTrapDialogOpen(true)
                    } else if (tab === 'lures') {
                      setEditingLure(null)
                      setLureDialogOpen(true)
                    } else {
                      setEditingSig(null)
                      setSigDialogOpen(true)
                    }
                  }}
                >
                  <Plus className='size-4' />
                  {tab === 'traps'
                    ? t('New Trap', '新建蜜罐陷阱')
                    : tab === 'lures'
                      ? t('New Lure', '新建诱饵')
                      : t('New Scanner Signature', '新建扫描器特征')}
                </Button>
              </>
            )
          }
        />

        {stealth && (
          <div className='rounded-xl border border-border/70 bg-card p-4 shadow-xs space-y-3.5'>
            <div className='flex flex-wrap items-center justify-between gap-3'>
              <div className='flex items-start gap-2.5'>
                <div
                  className={`mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border ${
                    stealth.enabled
                      ? 'border-primary/30 bg-primary/10 text-primary'
                      : 'border-border bg-muted/50 text-muted-foreground'
                  }`}
                >
                  <EyeOff className='size-4' />
                </div>
                <div className='space-y-0.5'>
                  <div className='flex flex-wrap items-center gap-2'>
                    <span className='text-sm font-semibold'>
                      {t('Stealth Anti-AI Pentest Mode', 'AI 无感反渗透模式')}
                    </span>
                    <Badge
                      variant={stealth.enabled ? 'default' : 'secondary'}
                      className='h-5 rounded-full px-2 text-[11px] font-normal'
                    >
                      {stealth.enabled
                        ? t('Stealth Active', '隐身生效中')
                        : t('Standard Mode', '标准模式')}
                    </Badge>
                    {mirror && (
                      <span className='inline-flex items-center gap-1 rounded-full border border-border/70 bg-muted/40 px-2 py-0.5 text-[11px] text-muted-foreground'>
                        {mirror.sites_learned > 0
                          ? t(
                              `Upstream mirror: ${mirror.sites_learned} site(s) · ${mirror.routes_learned} route(s) · ${mirror.templates_404} 404 tpl`,
                              `已学习上游画像: ${mirror.sites_learned} 站点 · ${mirror.routes_learned} 路由 · ${mirror.templates_404} 套 404`
                            )
                          : t(
                              'Upstream mirror: passively learns on normal traffic',
                              '上游画像: 正常流量经过后自动被动学习'
                            )}
                      </span>
                    )}
                    {mirror && mirror.sites_learned > 0 && (
                      <Button
                        variant='ghost'
                        size='sm'
                        className='h-6 px-1.5 text-[11px] text-muted-foreground hover:text-foreground'
                        disabled={resettingMirror}
                        onClick={handleResetMirror}
                        title={t(
                          'Reset learned upstream templates',
                          '清空已学习的上游响应画像'
                        )}
                      >
                        <RotateCcw
                          className={`size-3 ${resettingMirror ? 'animate-spin' : ''}`}
                        />
                        {t('Reset', '重置')}
                      </Button>
                    )}
                  </div>
                  <p className='text-xs text-muted-foreground'>
                    {t(
                      'Eliminates WAF headers, 403/429 feedback oracles, nw_ token giveaways, and multi-stack honeypot tells so frontier LLM pentest agents cannot detect WAF intervention.',
                      '抹除 WAF 响应头、403/429 拦截预言机、nw_ 追踪痕迹与多技术栈蜜罐破绽，让强 AI 自动化渗透难以察觉 WAF 介入。'
                    )}
                  </p>
                </div>
              </div>

              <div className='flex items-center gap-2.5'>
                <span className='text-xs font-medium text-muted-foreground'>
                  {stealth.enabled
                    ? t('Enabled', '已开启')
                    : t('Disabled', '已关闭')}
                </span>
                <Switch
                  checked={stealth.enabled}
                  disabled={savingStealth}
                  onCheckedChange={(v) =>
                    handlePatchStealth(
                      { enabled: v },
                      v
                        ? t(
                            'Stealth Anti-AI Pentest mode enabled',
                            '已开启 AI 无感反渗透模式'
                          )
                        : t(
                            'Stealth Anti-AI Pentest mode disabled',
                            '已关闭 AI 无感反渗透模式'
                          )
                    )
                  }
                />
              </div>
            </div>

            <div
              className={`grid gap-2.5 pt-1 sm:grid-cols-2 lg:grid-cols-5 ${
                stealth.enabled ? '' : 'opacity-65'
              }`}
            >
              {(
                [
                  {
                    key: 'silent_business_null' as const,
                    title: t('Silent Business-Null', '假阴性静默拦截'),
                    desc: t(
                      'Return upstream-mirrored empty 200 / 400 + jitter instead of 403/429',
                      '注入/越权返上游同构空结果或 400 + 自然抖动，消除 403 反馈'
                    ),
                  },
                  {
                    key: 'mirror_sinkhole' as const,
                    title: t('Isomorphic Sinkhole', '同构黑洞 & 真 404'),
                    desc: t(
                      'Unknown probe paths return real 404; known routes return stateful JSON',
                      '未知随机探针路径返上游真 404，已知路由返同构微状态 JSON'
                    ),
                  },
                  {
                    key: 'stealth_canary' as const,
                    title: t('Zero-Tell UUID & ETag', '无痕金丝雀 & ETag'),
                    desc: t(
                      'Salted encrypted UUID v4 & passive ETag tracking without nw_ prefix',
                      '加盐加密 UUID v4 与被动 ETag 跨 IP 追踪，告别 nw_ 前缀'
                    ),
                  },
                  {
                    key: 'chaos_scanners_only' as const,
                    title: t('Chaos Scanners Only', 'Chaos 仅限传统扫描器'),
                    desc: t(
                      'Multi-stack headers & cross-stack traps fire only for Nuclei/EHole/etc.',
                      '多栈混乱头与跨栈陷阱只针对 Nuclei/EHole 等扫描器下发'
                    ),
                  },
                  {
                    key: 'detect_differential_probes' as const,
                    title: t('Differential Probe Trap', '低频差分探针捕获'),
                    desc: t(
                      'Catch paired quote/boolean/encoding probes and isolate silently',
                      '静默识别同参数引号/布尔对/编码试探并无感转入隔离'
                    ),
                  },
                ] as const
              ).map((item) => (
                <div
                  key={item.key}
                  className='flex items-start justify-between gap-2 rounded-lg border border-border/60 bg-muted/20 p-2.5'
                >
                  <div className='min-w-0 space-y-0.5'>
                    <div className='truncate text-xs font-medium'>
                      {item.title}
                    </div>
                    <div className='text-[11px] leading-snug text-muted-foreground'>
                      {item.desc}
                    </div>
                  </div>
                  <Switch
                    checked={stealth[item.key]}
                    disabled={savingStealth}
                    onCheckedChange={(v) =>
                      handlePatchStealth(
                        { [item.key]: v },
                        `${item.title} ${v ? t('enabled', '已开启') : t('disabled', '已关闭')}`
                      )
                    }
                  />
                </div>
              ))}
            </div>
          </div>
        )}

        <Tabs
          value={tab}
          onValueChange={(v) => {
            setTab(v as HoneypotTab)
            setQuery('')
          }}
          className='space-y-5'
        >
          <div className='flex flex-wrap items-center justify-between gap-3'>
            <TabsList className='h-9 border border-border/70 bg-card p-1'>
              <TabsTrigger
                value='fingerprint'
                className='h-7 gap-1.5 px-3.5 text-xs'
              >
                <Fingerprint className='size-3.5' />
                {t('Fingerprint & Sinkhole', '指纹隐身与混沌')}
              </TabsTrigger>
              <TabsTrigger value='traps' className='h-7 gap-1.5 px-3.5 text-xs'>
                <Crosshair className='size-3.5' />
                {t(`Traps (${allTraps.length})`, `蜜罐陷阱 (${allTraps.length})`)}
              </TabsTrigger>
              <TabsTrigger value='lures' className='h-7 gap-1.5 px-3.5 text-xs'>
                <Sparkles className='size-3.5' />
                {t(`Lures (${allLures.length})`, `诱饵投放 (${allLures.length})`)}
              </TabsTrigger>
              <TabsTrigger
                value='scanners'
                className='h-7 gap-1.5 px-3.5 text-xs'
              >
                <Radar className='size-3.5' />
                {t(
                  `Scanners (${allSigs.length})`,
                  `扫描器识别 (${allSigs.length})`
                )}
              </TabsTrigger>
              <TabsTrigger
                value='quarantine'
                className='h-7 gap-1.5 px-3.5 text-xs'
              >
                <Bot className='size-3.5' />
                {t('Quarantine', '黑洞隔离')}
                {quarantinedCount > 0 && (
                  <Badge
                    variant='destructive'
                    className='ms-0.5 rounded-full px-1.5 py-0 font-mono text-[10px]'
                  >
                    {quarantinedCount}
                  </Badge>
                )}
              </TabsTrigger>
              <TabsTrigger value='test' className='h-7 gap-1.5 px-3.5 text-xs'>
                <FlaskConical className='size-3.5' />
                {t('Live Test', '在线测试')}
              </TabsTrigger>
            </TabsList>

            {(tab === 'traps' || tab === 'lures' || tab === 'scanners') && (
              <div className='relative w-full sm:w-64'>
                <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t(
                    'Search keyword, path, or signature...',
                    '搜索关键字、路径或特征...'
                  )}
                  className='h-9 bg-card ps-8 text-xs'
                />
              </div>
            )}
          </div>

          {/* Tab 0: Fingerprint Hiding, Chaos & Sinkhole */}
          <TabsContent value='fingerprint'>
            <FingerprintPanel
              fingerprint={bundle?.fingerprint}
              sinkhole={bundle?.sinkhole}
              onUpdated={(summary) => {
                setRuleBundle(summary)
                loadBundle()
              }}
            />
          </TabsContent>

          {/* Tab 1: Traps */}
          <TabsContent value='traps' className='space-y-3'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='border-b border-border/60 bg-muted/20 px-5 py-3 text-xs text-muted-foreground'>
                {isZh ? (
                  <>
                    当扫描器或 AI 探测访问以下虚假路径（如 <code>/.env</code>、
                    <code>/.git/config</code>
                    ）时，不触达真实业务，直接返回逼真假数据并将其拖入黑洞。
                  </>
                ) : (
                  <>
                    When scanners or AI probes request decoy paths (such as{' '}
                    <code>/.env</code> or <code>/.git/config</code>), intercept
                    them before reaching upstream, return realistic fake data,
                    and divert them into a sinkhole.
                  </>
                )}
              </div>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-16 ps-5'>
                      {t('Enabled', '启用')}
                    </TableHead>
                    <TableHead>{t('Trap Name', '陷阱名称')}</TableHead>
                    <TableHead>
                      {t('Trap Path / Pattern', '诱捕路径 / 匹配特征')}
                    </TableHead>
                    <TableHead>{t('Action', '处置动作')}</TableHead>
                    <TableHead>
                      {t('Response Status / Delay', '假响应状态 / 延迟')}
                    </TableHead>
                    <TableHead>
                      {t('Decoy Body Preview', '伪造内容预览')}
                    </TableHead>
                    <TableHead className='pe-5 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredTraps.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={7}
                        className='py-12 text-center text-sm text-muted-foreground'
                      >
                        {t('No matching traps', '暂无匹配的蜜罐陷阱')}
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredTraps.map((trap) => {
                      const pluginId = pluginSources[trap.id]
                      return (
                      <TableRow
                        key={trap.id}
                        className={!trap.enabled ? 'opacity-60' : undefined}
                      >
                        <TableCell className='ps-5'>
                          <Switch
                            checked={trap.enabled}
                            onCheckedChange={() => handleToggleTrap(trap)}
                          />
                        </TableCell>
                        <TableCell className='max-w-[220px] whitespace-normal'>
                          <div className='flex flex-wrap items-center gap-1.5 text-sm font-medium'>
                            <span>{trap.name || trap.id}</span>
                            {trap.scanner_only && (
                              <Badge
                                variant='outline'
                                className='h-4 rounded px-1 text-[10px] font-normal text-muted-foreground'
                              >
                                {t('Scanners Only', '仅扫描器')}
                              </Badge>
                            )}
                          </div>
                          <div className='mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-xs text-muted-foreground'>
                            <span>{trap.id}</span>
                            {pluginId && (
                              <Link
                                to='/patches'
                                search={{ category: 'honeypot' }}
                                className='inline-flex items-center gap-1 rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.2 font-sans text-[10px] font-medium text-indigo-700 hover:bg-indigo-500/15 dark:text-indigo-300'
                              >
                                <Store className='size-2.5' />
                                {pluginId}
                              </Link>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className='max-w-[220px]'>
                          <div
                            className='truncate font-mono text-xs'
                            title={
                              (trap.method ? `[${trap.method}] ` : '') +
                              (trap.path ||
                                trap.path_prefix ||
                                trap.path_regex ||
                                trap.query_regex ||
                                trap.body_regex ||
                                (trap.header_name
                                  ? `${trap.header_name}: ${trap.header_regex}`
                                  : '*'))
                            }
                          >
                            {trap.method ? `[${trap.method}] ` : ''}
                            {trap.path ||
                              trap.path_prefix ||
                              trap.path_regex ||
                              trap.query_regex ||
                              trap.body_regex ||
                              (trap.header_name
                                ? `${trap.header_name}: ${trap.header_regex}`
                                : '*')}
                          </div>
                        </TableCell>
                        <TableCell>
                          <ActionBadge action={trap.action} />
                        </TableCell>
                        <TableCell className='text-xs text-muted-foreground whitespace-nowrap tabular-nums'>
                          {t(`HTTP ${trap.status}`, `返回 ${trap.status}`)} ·{' '}
                          {trap.tarpit_ms > 0
                            ? t(
                                `${trap.tarpit_ms}ms tarpit`,
                                `拖慢 ${trap.tarpit_ms}ms`
                              )
                            : t('No delay', '无延迟')}
                        </TableCell>
                        <TableCell className='max-w-[240px]'>
                          <div
                            className='truncate font-mono text-xs text-muted-foreground'
                            title={trap.body}
                          >
                            {trap.body}
                          </div>
                        </TableCell>
                        <TableCell className='pe-5 text-right whitespace-nowrap'>
                          {pluginId ? (
                            <Button
                              variant='ghost'
                              size='sm'
                              className='h-8 px-2 text-xs text-muted-foreground hover:text-foreground'
                              asChild
                            >
                              <Link to='/patches' search={{ category: 'honeypot' }}>
                                <Store className='size-3.5' />
                                {t('Plugin', '插件管理')}
                              </Link>
                            </Button>
                          ) : (
                          <div className='inline-flex items-center gap-1'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8'
                              title={t('Edit trap', '编辑陷阱')}
                              onClick={() => {
                                setEditingTrap(trap)
                                setTrapDialogOpen(true)
                              }}
                            >
                              <Pencil className='size-3.5' />
                            </Button>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8 text-muted-foreground hover:text-destructive'
                              title={t('Delete trap', '删除陷阱')}
                              onClick={() =>
                                setDeleteTarget({
                                  kind: 'trap',
                                  id: trap.id,
                                  label: `${trap.id} (${trap.name})`,
                                })
                              }
                            >
                              <Trash2 className='size-3.5' />
                            </Button>
                          </div>
                          )}
                        </TableCell>
                      </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          {/* Tab 2: Lures */}
          <TabsContent value='lures' className='space-y-3'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='border-b border-border/60 bg-muted/20 px-5 py-3 text-xs text-muted-foreground'>
                {t(
                  'Inject fake endpoint clues with stateless tracking tokens into 404 headers or robots.txt to lure scanners and AI agents into traps without affecting legitimate users.',
                  '在 404 响应头或 robots.txt 中暗藏虚假接口线索（带无状态追踪令牌），引诱自动化扫描器和 AI 顺藤摸瓜踩进蜜罐，不影响正常用户页面。'
                )}
              </div>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-16 ps-5'>
                      {t('Enabled', '启用')}
                    </TableHead>
                    <TableHead>{t('Lure ID', '诱饵 ID')}</TableHead>
                    <TableHead>{t('Trigger', '投放时机')}</TableHead>
                    <TableHead>{t('Placement', '投放位置')}</TableHead>
                    <TableHead>{t('Clue Content', '线索内容')}</TableHead>
                    <TableHead className='pe-5 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredLures.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={6}
                        className='py-12 text-center text-sm text-muted-foreground'
                      >
                        {t('No matching lures', '暂无匹配的诱饵配置')}
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredLures.map((l) => {
                      const pluginId = pluginSources[l.id]
                      return (
                      <TableRow
                        key={l.id}
                        className={!l.enabled ? 'opacity-60' : undefined}
                      >
                        <TableCell className='ps-5'>
                          <Switch
                            checked={l.enabled}
                            onCheckedChange={() => handleToggleLure(l)}
                          />
                        </TableCell>
                        <TableCell className='font-mono text-xs font-medium whitespace-nowrap'>
                          <div className='flex items-center gap-1.5'>
                            <span>{l.id}</span>
                            {pluginId && (
                              <Link
                                to='/patches'
                                search={{ category: 'honeypot' }}
                                className='inline-flex items-center gap-1 rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.2 font-sans text-[10px] font-medium text-indigo-700 hover:bg-indigo-500/15 dark:text-indigo-300'
                              >
                                <Store className='size-2.5' />
                                {pluginId}
                              </Link>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className='text-xs whitespace-nowrap'>
                          {formatLureTrigger(l.trigger, isZh)}
                        </TableCell>
                        <TableCell className='whitespace-nowrap'>
                          <Badge variant='outline' className='font-normal'>
                            {formatLurePlace(l.place, isZh, l.header_name)}
                          </Badge>
                        </TableCell>
                        <TableCell className='max-w-[320px]'>
                          <div
                            className='truncate font-mono text-xs text-muted-foreground'
                            title={l.content}
                          >
                            {l.content}
                          </div>
                        </TableCell>
                        <TableCell className='pe-5 text-right whitespace-nowrap'>
                          {pluginId ? (
                            <Button
                              variant='ghost'
                              size='sm'
                              className='h-8 px-2 text-xs text-muted-foreground hover:text-foreground'
                              asChild
                            >
                              <Link to='/patches' search={{ category: 'honeypot' }}>
                                <Store className='size-3.5' />
                                {t('Plugin', '插件管理')}
                              </Link>
                            </Button>
                          ) : (
                          <div className='inline-flex items-center gap-1'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8'
                              title={t('Edit lure', '编辑诱饵')}
                              onClick={() => {
                                setEditingLure(l)
                                setLureDialogOpen(true)
                              }}
                            >
                              <Pencil className='size-3.5' />
                            </Button>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8 text-muted-foreground hover:text-destructive'
                              title={t('Delete lure', '删除诱饵')}
                              onClick={() =>
                                setDeleteTarget({
                                  kind: 'lure',
                                  id: l.id,
                                  label: l.id,
                                })
                              }
                            >
                              <Trash2 className='size-3.5' />
                            </Button>
                          </div>
                          )}
                        </TableCell>
                      </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          {/* Tab 3: Scanners */}
          <TabsContent value='scanners' className='space-y-3'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='border-b border-border/60 bg-muted/20 px-5 py-3 text-xs text-muted-foreground'>
                {t(
                  'Identify vulnerability scanners and AI browser agents (sqlmap, nuclei, nikto, Playwright, Browser-Use, etc.) in milliseconds by User-Agent keywords (case-insensitive).',
                  '按 User-Agent 关键字毫秒级识别 sqlmap、nuclei、nikto、Playwright、Browser-Use 等漏洞扫描器与 AI 自动化浏览器（不区分大小写）。'
                )}
              </div>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='ps-5'>
                      {t('User-Agent Keyword', 'User-Agent 关键字')}
                    </TableHead>
                    <TableHead>{t('Score Boost', '风险加分')}</TableHead>
                    <TableHead>{t('Description', '工具说明')}</TableHead>
                    <TableHead className='pe-5 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredSigs.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={4}
                        className='py-12 text-center text-sm text-muted-foreground'
                      >
                        {t('No matching scanner signatures', '暂无匹配的扫描器特征')}
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredSigs.map((s) => {
                      const pluginId = pluginSources[`ua:${s.pattern.toLowerCase()}`]
                      return (
                      <TableRow key={s.pattern}>
                        <TableCell className='ps-5 font-mono text-xs font-medium whitespace-nowrap'>
                          <div className='flex items-center gap-1.5'>
                            <span>{s.pattern}</span>
                            {pluginId && (
                              <Link
                                to='/patches'
                                search={{ category: 'ai_defense' }}
                                className='inline-flex items-center gap-1 rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.2 font-sans text-[10px] font-medium text-indigo-700 hover:bg-indigo-500/15 dark:text-indigo-300'
                              >
                                <Store className='size-2.5' />
                                {pluginId}
                              </Link>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className='whitespace-nowrap'>
                          <Badge
                            variant={
                              s.score >= 85 ? 'destructive' : 'secondary'
                            }
                            className='font-mono tabular-nums'
                          >
                            +{s.score}
                          </Badge>
                        </TableCell>
                        <TableCell className='whitespace-normal text-sm text-muted-foreground'>
                          {s.label}
                        </TableCell>
                        <TableCell className='pe-5 text-right whitespace-nowrap'>
                          {pluginId ? (
                            <Button
                              variant='ghost'
                              size='sm'
                              className='h-8 px-2 text-xs text-muted-foreground hover:text-foreground'
                              asChild
                            >
                              <Link to='/patches' search={{ category: 'ai_defense' }}>
                                <Store className='size-3.5' />
                                {t('Plugin', '插件管理')}
                              </Link>
                            </Button>
                          ) : (
                          <div className='inline-flex items-center gap-1'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8'
                              title={t('Edit signature', '编辑特征')}
                              onClick={() => {
                                setEditingSig(s)
                                setSigDialogOpen(true)
                              }}
                            >
                              <Pencil className='size-3.5' />
                            </Button>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8 text-muted-foreground hover:text-destructive'
                              title={t('Delete signature', '删除特征')}
                              onClick={() =>
                                setDeleteTarget({
                                  kind: 'sig',
                                  pattern: s.pattern,
                                  label: s.pattern,
                                })
                              }
                            >
                              <Trash2 className='size-3.5' />
                            </Button>
                          </div>
                          )}
                        </TableCell>
                      </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          {/* Tab 4: Quarantine */}
          <TabsContent value='quarantine'>
            <AttackQuarantinePage embedded />
          </TabsContent>

          {/* Tab 5: Live Test */}
          <TabsContent value='test'>
            <PlaygroundFeature embedded />
          </TabsContent>
        </Tabs>

        <TrapDialog
          open={trapDialogOpen}
          onOpenChange={setTrapDialogOpen}
          initialTrap={editingTrap}
          onSave={handleSaveTrap}
        />
        <LureDialog
          open={lureDialogOpen}
          onOpenChange={setLureDialogOpen}
          initialLure={editingLure}
          onSave={handleSaveLure}
        />
        <AgentSigDialog
          open={sigDialogOpen}
          onOpenChange={setSigDialogOpen}
          initialSig={editingSig}
          onSave={handleSaveSig}
        />

        <ConfirmDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(o) => !o && setDeleteTarget(null)}
          title={t('Confirm Delete', '确认删除')}
          desc={t(
            `Permanently delete "${deleteTarget?.label ?? ''}"? This change hot reloads immediately.`,
            `确定永久删除「${deleteTarget?.label ?? ''}」吗？删除后立即热生效。`
          )}
          confirmText={
            deleting ? t('Deleting...', '删除中...') : t('Delete', '确认删除')
          }
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDelete}
        />
      </Main>
    </>
  )
}
