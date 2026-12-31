import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearch } from '@tanstack/react-router'
import {
  ArrowUpCircle,
  CheckCircle2,
  CloudDownload,
  ExternalLink,
  GitPullRequest,
  Globe,
  ListChecks,
  Loader2,
  Package,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  DeclarativeRule,
  LureDef,
  PluginCatalogView,
  PluginDetailResponse,
  PluginRegistryConfig,
  RuleBundleSummary,
  TrapDef,
} from '@/types/api'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import {
  ImportPluginDialog,
  PluginDetailDialog,
  PluginRegistriesDialog,
} from './plugin-dialogs'

const PACK_CATEGORY_LABELS: Record<string, [string, string]> = {
  protection: ['Protection Rules', '漏洞防护'],
  honeypot: ['Honeypot Traps', '蜜罐陷阱'],
  ai_defense: ['AI & Scanner Defense', 'AI 反制'],
  java_framework: ['Java & Frameworks', 'Java 与框架'],
  enterprise_oa: ['Enterprise OA & Portals', '政企 OA 与门户'],
  cloud_middleware: ['Cloud Middleware', '云原生中间件'],
  php_cms: ['PHP & CMS', 'PHP 与 CMS'],
  honeypot_deception: ['Honeypot & Deception', '蜜罐与反制'],
  custom_patch: ['Custom Plugin', '自定义插件'],
}

export function PatchesPage() {
  const { t, isZh } = useI18n()
  const searchParams = useSearch({ from: '/_authenticated/patches/' })
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)

  const [plugins, setPlugins] = useState<PluginCatalogView[]>([])
  const [registries, setRegistries] = useState<PluginRegistryConfig[]>([])
  const [writableDir, setWritableDir] = useState<string | null>(null)
  const [pluginsRepoUrl, setPluginsRepoUrl] = useState<string>(
    'https://github.com/7-e1even/NanoWAF-Plugins/tree/main/packs'
  )
  const [submitPrUrl, setSubmitPrUrl] = useState<string>(
    'https://github.com/7-e1even/NanoWAF-Plugins#如何贡献插件pr'
  )
  const [loading, setLoading] = useState(true)
  const [syncingAll, setSyncingAll] = useState(false)
  const [installingRec, setInstallingRec] = useState(false)
  const [search, setSearch] = useState('')
  const [categoryFilter, setCategoryFilter] = useState<string>(
    searchParams.category || 'all'
  )
  const [onlyInstalled, setOnlyInstalled] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)

  useEffect(() => {
    if (searchParams.category) {
      setCategoryFilter(searchParams.category)
    }
  }, [searchParams.category])

  const [detailOpen, setDetailOpen] = useState(false)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailData, setDetailData] = useState<PluginDetailResponse | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [editInitialYaml, setEditInitialYaml] = useState<string | undefined>(
    undefined
  )
  const [registryOpen, setRegistryOpen] = useState(false)
  const [uninstallTarget, setUninstallTarget] =
    useState<PluginCatalogView | null>(null)
  const [uninstalling, setUninstalling] = useState(false)

  const labelOfCategory = (cat: string) =>
    PACK_CATEGORY_LABELS[cat]
      ? isZh
        ? PACK_CATEGORY_LABELS[cat][1]
        : PACK_CATEGORY_LABELS[cat][0]
      : cat

  const loadCatalog = useCallback(async () => {
    setLoading(true)
    try {
      const [res, bundle] = await Promise.all([
        api.listPlugins(),
        api.getRuleBundle().catch(() => null),
      ])
      setPlugins(res.plugins || [])
      setRegistries(res.registries || [])
      setWritableDir(res.writable_dir ?? null)
      if (res.plugins_repo_url) setPluginsRepoUrl(res.plugins_repo_url)
      if (res.submit_pr_url) setSubmitPrUrl(res.submit_pr_url)
      if (bundle?.summary) setRuleBundle(bundle.summary)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to load Rule Hub', '加载规则仓库失败')
      )
    } finally {
      setLoading(false)
    }
  }, [t, setRuleBundle])

  useEffect(() => {
    loadCatalog()
  }, [loadCatalog])

  const openDetail = useCallback(
    async (id: string) => {
      setDetailOpen(true)
      setDetailLoading(true)
      setDetailData(null)
      try {
        setDetailData(await api.getPluginDetail(id))
      } catch (err) {
        toast.error(
          err instanceof Error
            ? err.message
            : t('Failed to load rule pack details', '加载规则包详情失败')
        )
        setDetailOpen(false)
      } finally {
        setDetailLoading(false)
      }
    },
    [t]
  )

  const handleTogglePackRule = async (
    rule: DeclarativeRule,
    nextEnabled: boolean
  ) => {
    try {
      const res = await api.toggleBundleWebRule(rule.id, nextEnabled)
      if (res.summary) setRuleBundle(res.summary)
      setDetailData((prev) =>
        prev
          ? {
              ...prev,
              pack: {
                ...prev.pack,
                rules: prev.pack.rules.map((r) =>
                  r.id === rule.id ? { ...r, enabled: nextEnabled } : r
                ),
              },
            }
          : null
      )
      toast.success(
        t(
          `Rule "${rule.id}" ${nextEnabled ? 'enabled' : 'disabled'}`,
          `规则「${rule.id}」已${nextEnabled ? '启用' : '停用'}`
        )
      )
      await loadCatalog()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to toggle rule', '切换规则失败')
      )
    }
  }

  const handleTogglePackTrap = async (trap: TrapDef, nextEnabled: boolean) => {
    try {
      const res = await api.toggleBundleTrap(trap.id, nextEnabled)
      if (res.summary) setRuleBundle(res.summary)
      setDetailData((prev) =>
        prev
          ? {
              ...prev,
              pack: {
                ...prev.pack,
                traps: prev.pack.traps.map((item) =>
                  item.id === trap.id ? { ...item, enabled: nextEnabled } : item
                ),
              },
            }
          : null
      )
      toast.success(
        t(
          `Trap "${trap.id}" ${nextEnabled ? 'enabled' : 'disabled'}`,
          `蜜罐「${trap.id}」已${nextEnabled ? '启用' : '停用'}`
        )
      )
      await loadCatalog()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to toggle trap', '切换蜜罐失败')
      )
    }
  }

  const handleTogglePackLure = async (lure: LureDef, nextEnabled: boolean) => {
    try {
      const res = await api.toggleBundleLure(lure.id, nextEnabled)
      if (res.summary) setRuleBundle(res.summary)
      setDetailData((prev) =>
        prev
          ? {
              ...prev,
              pack: {
                ...prev.pack,
                lures: prev.pack.lures.map((item) =>
                  item.id === lure.id ? { ...item, enabled: nextEnabled } : item
                ),
              },
            }
          : null
      )
      toast.success(
        t(
          `Lure "${lure.id}" ${nextEnabled ? 'enabled' : 'disabled'}`,
          `诱饵「${lure.id}」已${nextEnabled ? '启用' : '停用'}`
        )
      )
      await loadCatalog()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to toggle lure', '切换诱饵失败')
      )
    }
  }

  const handleInstall = async (plugin: PluginCatalogView) => {
    setBusyId(plugin.id)
    try {
      const res = await api.installPlugin(plugin.id)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Installed "${plugin.name}" — rules are live immediately`,
          `已安装规则包「${plugin.name}」，立即热生效`
        )
      )
      await loadCatalog()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to install rule pack', '安装规则包失败')
      )
    } finally {
      setBusyId(null)
    }
  }

  const handleInstallRecommended = async () => {
    setInstallingRec(true)
    try {
      const res = await api.installRecommendedPlugins()
      if (res.summary) setRuleBundle(res.summary)
      if (res.installed.length > 0) {
        toast.success(
          t(
            `Installed ${res.installed.length} essential rule pack(s)`,
            `已一键安装 ${res.installed.length} 个推荐必装规则包并热生效`
          )
        )
      } else {
        toast.info(
          t('All recommended rule packs are already installed', '所有推荐必装规则包均已安装')
        )
      }
      await loadCatalog()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to install recommended packs', '拉取推荐规则包失败')
      )
      await loadCatalog()
    } finally {
      setInstallingRec(false)
    }
  }

  const handleConfirmUninstall = async () => {
    if (!uninstallTarget) return
    setUninstalling(true)
    try {
      const res = await api.uninstallPlugin(uninstallTarget.id)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Uninstalled "${uninstallTarget.name}"`,
          `已卸载规则包「${uninstallTarget.name}」，关联规则已移除`
        )
      )
      setUninstallTarget(null)
      await loadCatalog()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to uninstall pack', '卸载规则包失败')
      )
    } finally {
      setUninstalling(false)
    }
  }

  const handleSyncAllRegistries = async () => {
    const enabledRegs = registries.filter((r) => r.enabled)
    if (enabledRegs.length === 0) {
      setRegistryOpen(true)
      toast.info(t('Add a GitHub/HTTP registry first', '请先添加至少一个规则仓库源'))
      return
    }
    setSyncingAll(true)
    let okCount = 0
    let totalPlugins = 0
    const errors: string[] = []
    try {
      for (const reg of enabledRegs) {
        try {
          const res = await api.syncPluginRegistry(reg.id)
          okCount += 1
          totalPlugins += res.plugin_count
        } catch (err) {
          errors.push(
            `${reg.name}: ${err instanceof Error ? err.message : 'sync failed'}`
          )
        }
      }
      await loadCatalog()
      if (okCount > 0 && errors.length === 0) {
        toast.success(
          t(
            `Synced ${totalPlugins} rule packs from GitHub`,
            `已同步最新规则仓库索引，共发现 ${totalPlugins} 个规则包`
          )
        )
      } else if (okCount > 0) {
        toast.warning(
          t(
            `Partially synced (${okCount}/${enabledRegs.length}): ${errors.join('; ')}`,
            `部分仓库同步成功（${okCount}/${enabledRegs.length}），失败项：${errors.join('；')}`
          )
        )
      } else {
        toast.error(
          t(
            `Sync failed: ${errors.join('; ')}`,
            `同步 GitHub 仓库失败（请确认已推送 plugins/index.json 到远端，或点击「导入 / 新建 YAML」本地导入）：${errors.join('；')}`
          )
        )
      }
    } finally {
      setSyncingAll(false)
    }
  }

  const handleImported = async (summary?: RuleBundleSummary) => {
    if (summary) setRuleBundle(summary)
    await loadCatalog()
  }

  const categories = useMemo(() => {
    const counts = new Map<string, number>()
    for (const p of plugins) {
      counts.set(p.category, (counts.get(p.category) ?? 0) + 1)
    }
    return Array.from(counts.entries())
  }, [plugins])

  const installedPacks = useMemo(
    () => plugins.filter((p) => p.installed),
    [plugins]
  )
  const activeRulesCount = useMemo(
    () =>
      installedPacks.reduce((acc, p) => acc + (p.enabled_rules_count ?? p.rules_count), 0),
    [installedPacks]
  )
  const activeTrapsCount = useMemo(
    () => installedPacks.reduce((acc, p) => acc + p.traps_count, 0),
    [installedPacks]
  )
  const uninstalledRecommendedCount = useMemo(
    () => plugins.filter((p) => p.recommended && !p.installed).length,
    [plugins]
  )

  const q = search.trim().toLowerCase()
  const filtered = useMemo(
    () =>
      plugins.filter((p) => {
        if (onlyInstalled && !p.installed) return false
        if (categoryFilter !== 'all' && p.category !== categoryFilter) return false
        if (!q) return true
        return (
          p.id.toLowerCase().includes(q) ||
          p.name.toLowerCase().includes(q) ||
          p.vendor.toLowerCase().includes(q) ||
          p.description.toLowerCase().includes(q) ||
          p.cves.some((c) => c.toLowerCase().includes(q)) ||
          p.tags.some((tg) => tg.toLowerCase().includes(q))
        )
      }),
    [plugins, onlyInstalled, categoryFilter, q]
  )

  return (
    <>
      <WafHeader breadcrumbs={[{ label: t('Plugin Market', '插件市场') }]} />

      <Main className='space-y-5'>
        <PageHeader
          title={t('Plugin Market', '插件市场')}
          badge={
            <Badge
              variant='secondary'
              className='rounded-full px-2.5 py-0.5 text-xs font-normal tabular-nums'
            >
              {t(
                `${installedPacks.length} installed · ${activeRulesCount} rules · ${activeTrapsCount} traps`,
                `已装 ${installedPacks.length} 个插件 · ${activeRulesCount} 条防护规则 · ${activeTrapsCount} 个蜜罐`
              )}
            </Badge>
          }
          description={t(
            'Open-source ecosystem for vulnerability rules, honeypot traps, decoy lures, and AI scanner signatures — zero hardcoded bloat in NanoWAF core.',
            'NanoWAF 开放插件生态：统一管理组件防护规则、蜜罐陷阱、语义诱饵与 AI 反制扩展，内核不再内置臃肿规则，首次启动自动拉取推荐必装插件。'
          )}
          actions={
            <>
              {(plugins.length === 0 || uninstalledRecommendedCount > 0) && (
                <Button
                  variant='outline'
                  size='sm'
                  className='h-9 bg-card text-xs'
                  onClick={handleInstallRecommended}
                  disabled={installingRec}
                >
                  {installingRec ? (
                    <Loader2 className='size-3.5 animate-spin' />
                  ) : (
                    <Sparkles className='size-3.5 text-amber-500' />
                  )}
                  {installingRec
                    ? t('Installing...', '安装中...')
                    : t('Install Essential Packs', '一键安装推荐必装包')}
                </Button>
              )}
              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                onClick={handleSyncAllRegistries}
                disabled={syncingAll}
              >
                <RefreshCw
                  className={`size-3.5 ${syncingAll ? 'animate-spin' : ''}`}
                />
                {syncingAll
                  ? t('Syncing...', '同步中...')
                  : t('Sync GitHub', '从 GitHub 同步')}
              </Button>
              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                onClick={() => setRegistryOpen(true)}
              >
                <Globe className='size-3.5' />
                {t('Registries', '仓库源')}
                {registries.length > 0 && (
                  <span className='rounded bg-muted px-1.5 font-mono text-[10px]'>
                    {registries.length}
                  </span>
                )}
              </Button>
              <Button
                size='sm'
                className='h-9 px-3.5 text-xs'
                onClick={() => {
                  setEditInitialYaml(undefined)
                  setImportOpen(true)
                }}
              >
                <Upload className='size-3.5' />
                {t('Import / New YAML', '导入 / 新建 YAML')}
              </Button>
            </>
          }
        />

        {/* Unified Filter Bar + Row-by-Row Table */}
        <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
          <div className='flex flex-col justify-between gap-3 px-5 py-3.5 lg:flex-row lg:items-center'>
            <div className='flex flex-wrap items-center gap-1.5'>
              <button
                type='button'
                onClick={() => setCategoryFilter('all')}
                className={`h-7 rounded-md border px-2.5 text-xs transition-colors ${
                  categoryFilter === 'all'
                    ? 'border-foreground/30 bg-background font-medium text-foreground shadow-2xs'
                    : 'border-transparent text-muted-foreground hover:bg-muted/50 hover:text-foreground'
                }`}
              >
                {t('All', '全部')} ({plugins.length})
              </button>
              {categories.map(([cat, count]) => (
                <button
                  key={cat}
                  type='button'
                  onClick={() => setCategoryFilter(cat)}
                  className={`h-7 rounded-md border px-2.5 text-xs transition-colors ${
                    categoryFilter === cat
                      ? 'border-foreground/30 bg-background font-medium text-foreground shadow-2xs'
                      : 'border-transparent text-muted-foreground hover:bg-muted/50 hover:text-foreground'
                  }`}
                >
                  {labelOfCategory(cat)} ({count})
                </button>
              ))}
              <button
                type='button'
                onClick={() => setOnlyInstalled((v) => !v)}
                className={`ms-1 h-7 rounded-md border px-2.5 text-xs transition-colors ${
                  onlyInstalled
                    ? 'border-emerald-500/40 bg-emerald-500/10 font-medium text-emerald-700 dark:text-emerald-300'
                    : 'border-border/70 text-muted-foreground hover:bg-muted/50 hover:text-foreground'
                }`}
              >
                {t(
                  `Installed (${installedPacks.length})`,
                  `仅看已安装 (${installedPacks.length})`
                )}
              </button>
            </div>

            <div className='relative w-full shrink-0 lg:w-64'>
              <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(
                  'Search ID, CVE, vendor, or name...',
                  '搜索插件 ID、CVE 或名称...'
                )}
                className='h-8 bg-background ps-8 text-xs'
              />
            </div>
          </div>

          <div className='flex flex-wrap items-center justify-between gap-2 border-y border-border/60 bg-muted/20 px-5 py-2 text-xs text-muted-foreground'>
            <div className='flex flex-wrap items-center gap-2'>
              <span>
                {t(
                  'Standalone GitHub plugin repository (auto jsDelivr CDN fallback):',
                  '独立开源插件仓库（自动支持 GitHub Raw + jsDelivr CDN 兜底）：'
                )}
              </span>
              <a
                href={pluginsRepoUrl}
                target='_blank'
                rel='noreferrer'
                className='inline-flex items-center gap-1 font-medium text-foreground underline-offset-4 hover:underline'
              >
                7-e1even/NanoWAF-Plugins
                <ExternalLink className='size-3' />
              </a>
            </div>
            <div className='flex items-center gap-3'>
              <a
                href={submitPrUrl}
                target='_blank'
                rel='noreferrer'
                className='inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline'
              >
                <GitPullRequest className='size-3.5' />
                {t('Contribute Plugin PR', '去 GitHub 提交插件 PR')}
              </a>
              {writableDir && (
                <span className='hidden font-mono text-[11px] opacity-80 xl:inline'>
                  {t('Dir:', '落盘目录:')} {writableDir}
                </span>
              )}
            </div>
          </div>

          {loading && plugins.length === 0 ? (
            <div className='flex h-52 items-center justify-center text-sm text-muted-foreground'>
              <Loader2 className='me-2 size-4 animate-spin' />
              {t('Loading Plugin Market...', '正在加载插件市场...')}
            </div>
          ) : filtered.length === 0 ? (
            <div className='flex flex-col items-center justify-center gap-3 px-6 py-16 text-center'>
              <Package className='size-8 text-muted-foreground/50' />
              <div className='space-y-1'>
                <p className='text-sm font-medium'>
                  {plugins.length === 0
                    ? t('No plugins synced or installed yet', '尚未同步远程仓库或安装任何插件')
                    : t('No matching plugins found', '没有找到符合条件的插件')}
                </p>
                <p className='max-w-md text-xs text-muted-foreground'>
                  {plugins.length === 0
                    ? t(
                        'Sync the open-source GitHub repository to install recommended essential packs, or import a custom YAML pack directly.',
                        'NanoWAF 内核零内置规则。你可以一键从 GitHub 同步并安装推荐必装插件，或直接导入自定义 YAML 文件。'
                      )
                    : t('Try clearing your search or category filters.', '可尝试清空关键词或分类筛选条件。')}
                </p>
              </div>
              {plugins.length === 0 ? (
                <div className='mt-1 flex flex-wrap items-center justify-center gap-2'>
                  <Button
                    size='sm'
                    className='h-8 text-xs'
                    onClick={handleInstallRecommended}
                    disabled={installingRec}
                  >
                    {installingRec ? (
                      <Loader2 className='size-3.5 animate-spin' />
                    ) : (
                      <Sparkles className='size-3.5' />
                    )}
                    {t('Sync & Install Essential Packs', '同步并安装推荐必装包')}
                  </Button>
                  <Button
                    variant='outline'
                    size='sm'
                    className='h-8 text-xs'
                    onClick={() => {
                      setEditInitialYaml(undefined)
                      setImportOpen(true)
                    }}
                  >
                    <Upload className='size-3.5' />
                    {t('Import / New YAML', '导入 / 新建 YAML')}
                  </Button>
                </div>
              ) : (
                <Button
                  variant='outline'
                  size='sm'
                  onClick={() => {
                    setSearch('')
                    setCategoryFilter('all')
                    setOnlyInstalled(false)
                  }}
                >
                  {t('Clear Filters', '清空筛选')}
                </Button>
              )}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className='bg-muted/30 hover:bg-muted/30'>
                  <TableHead className='w-32 ps-5'>{t('Status', '状态')}</TableHead>
                  <TableHead className='w-56'>{t('Plugin ID', '插件 ID')}</TableHead>
                  <TableHead>{t('Name & Description', '名称与说明')}</TableHead>
                  <TableHead className='w-52'>{t('Category & Tags', '分类与标签')}</TableHead>
                  <TableHead className='w-44'>{t('Contents', '包含内容')}</TableHead>
                  <TableHead className='w-48 pe-5 text-right'>{t('Actions', '操作')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((p) => {
                  const isBusy = busyId === p.id
                  return (
                    <TableRow key={p.id} className='hover:bg-muted/25'>
                      <TableCell className='ps-5 whitespace-nowrap'>
                        <div className='flex flex-wrap items-center gap-1'>
                          {p.installed ? (
                            <Badge className='gap-1 border-emerald-500/30 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300'>
                              <CheckCircle2 className='size-3' />
                              {t('Installed', '已安装')}
                            </Badge>
                          ) : (
                            <Badge variant='outline' className='font-normal text-muted-foreground'>
                              {t('Available', '未安装')}
                            </Badge>
                          )}
                          {p.recommended && (
                            <Badge
                              variant='outline'
                              className='border-amber-500/40 bg-amber-500/10 px-1.5 text-[10px] text-amber-800 dark:text-amber-300'
                            >
                              {t('Core', '推荐')}
                            </Badge>
                          )}
                        </div>
                      </TableCell>

                      <TableCell className='whitespace-nowrap'>
                        <button
                          type='button'
                          onClick={() => openDetail(p.id)}
                          className='block text-left font-mono text-xs font-medium text-foreground underline-offset-4 hover:text-primary hover:underline'
                        >
                          {p.id}
                        </button>
                        <div className='mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground'>
                          <span className='font-mono'>v{p.version}</span>
                          <span>·</span>
                          <span className='max-w-[140px] truncate' title={p.source_registry}>
                            {p.source_registry}
                          </span>
                        </div>
                      </TableCell>

                      <TableCell className='max-w-[380px] whitespace-normal'>
                        <button
                          type='button'
                          onClick={() => openDetail(p.id)}
                          className='text-left text-sm font-medium leading-snug hover:text-primary hover:underline underline-offset-4'
                        >
                          {p.name}
                        </button>
                        <p
                          className='mt-0.5 line-clamp-2 text-xs leading-relaxed text-muted-foreground'
                          title={p.description}
                        >
                          {p.description || t('No description provided', '暂无说明')}
                        </p>
                      </TableCell>

                      <TableCell className='whitespace-normal'>
                        <div className='flex flex-wrap gap-1'>
                          <Badge variant='secondary' className='text-[10px] font-normal'>
                            {labelOfCategory(p.category)}
                          </Badge>
                          {p.cves.slice(0, 2).map((cve) => (
                            <span
                              key={cve}
                              className='rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-800 dark:text-amber-300'
                            >
                              {cve}
                            </span>
                          ))}
                          {p.tags.slice(0, 2).map((tag) => (
                            <span
                              key={tag}
                              className='rounded border border-border/60 bg-muted/40 px-1.5 py-0.5 text-[10px] text-muted-foreground'
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      </TableCell>

                      <TableCell className='whitespace-normal'>
                        <div className='flex flex-wrap gap-1 text-[11px] text-muted-foreground'>
                          {p.rules_count > 0 && (
                            <span className='inline-flex items-center gap-1 rounded bg-primary/8 px-1.5 py-0.5 font-medium text-primary'>
                              <ShieldCheck className='size-3' />
                              {p.installed && p.enabled_rules_count < p.rules_count
                                ? `${p.enabled_rules_count}/${p.rules_count} 条规则`
                                : `${p.rules_count} 条规则`}
                            </span>
                          )}
                          {p.traps_count > 0 && (
                            <span className='rounded bg-muted px-1.5 py-0.5'>
                              {p.traps_count} 个蜜罐
                            </span>
                          )}
                          {p.lures_count > 0 && (
                            <span className='rounded bg-muted px-1.5 py-0.5'>
                              {p.lures_count} 条诱饵
                            </span>
                          )}
                          {p.ua_sigs_count > 0 && (
                            <span className='rounded bg-muted px-1.5 py-0.5'>
                              {p.ua_sigs_count} 条特征
                            </span>
                          )}
                        </div>
                      </TableCell>

                      <TableCell className='pe-5 text-right whitespace-nowrap'>
                        <div className='inline-flex items-center justify-end gap-1.5'>
                          <Button
                            variant='ghost'
                            size='sm'
                            className='h-8 px-2 text-xs text-muted-foreground hover:text-foreground'
                            onClick={() => openDetail(p.id)}
                          >
                            <ListChecks className='size-3.5' />
                            {t('Details', '明细')}
                          </Button>

                          {p.installed ? (
                            <>
                              {p.has_update && (
                                <Button
                                  size='sm'
                                  className='h-8 px-2.5 text-xs'
                                  onClick={() => handleInstall(p)}
                                  disabled={isBusy}
                                >
                                  {isBusy ? (
                                    <Loader2 className='size-3.5 animate-spin' />
                                  ) : (
                                    <ArrowUpCircle className='size-3.5' />
                                  )}
                                  {t('Update', '更新')}
                                </Button>
                              )}
                              <Button
                                variant='outline'
                                size='sm'
                                className='h-8 border-destructive/30 px-2.5 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive'
                                onClick={() => setUninstallTarget(p)}
                                disabled={isBusy}
                              >
                                <Trash2 className='size-3.5' />
                                {t('Uninstall', '卸载')}
                              </Button>
                            </>
                          ) : (
                            <Button
                              size='sm'
                              className='h-8 px-3 text-xs'
                              onClick={() => handleInstall(p)}
                              disabled={isBusy}
                            >
                              {isBusy ? (
                                <Loader2 className='size-3.5 animate-spin' />
                              ) : (
                                <CloudDownload className='size-3.5' />
                              )}
                              {isBusy ? t('Installing...', '安装中') : t('Install', '安装')}
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </div>

        <PluginDetailDialog
          open={detailOpen}
          onOpenChange={setDetailOpen}
          loading={detailLoading}
          detail={detailData}
          onToggleRule={handleTogglePackRule}
          onToggleTrap={handleTogglePackTrap}
          onToggleLure={handleTogglePackLure}
          onEditYaml={(yaml) => {
            setEditInitialYaml(yaml)
            setImportOpen(true)
          }}
        />

        <ImportPluginDialog
          open={importOpen}
          onOpenChange={setImportOpen}
          initialYaml={editInitialYaml}
          onImported={handleImported}
        />

        <PluginRegistriesDialog
          open={registryOpen}
          onOpenChange={setRegistryOpen}
          registries={registries}
          onChanged={loadCatalog}
        />

        <ConfirmDialog
          open={Boolean(uninstallTarget)}
          onOpenChange={(o) => !o && setUninstallTarget(null)}
          title={t('Uninstall Rule Pack', '确认卸载规则包')}
          desc={t(
            `Uninstall "${uninstallTarget?.name ?? ''}" (${uninstallTarget?.id ?? ''})? All rules and traps from this pack will stop immediately.`,
            `确定卸载规则包「${uninstallTarget?.name ?? ''}」(${uninstallTarget?.id ?? ''}) 吗？该规则包内的防护规则将立即停用移除。`
          )}
          confirmText={
            uninstalling ? t('Uninstalling...', '卸载中...') : t('Uninstall', '确认卸载')
          }
          destructive
          isLoading={uninstalling}
          handleConfirm={handleConfirmUninstall}
        />
      </Main>
    </>
  )
}
