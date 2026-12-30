import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  Activity,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  FolderTree,
  Globe,
  Layers,
  LayoutGrid,
  List,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Terminal,
  Trash2,
  Workflow,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  DashboardResponse,
  GuardMode,
  ListenerStatus,
  RouteConfig,
  SecurityEvent,
  SiteGroup,
  SiteTrafficCounter,
  SslCertConfig,
  UpstreamHealthStatus,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatNumber } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'
import { TrafficTopology } from '@/components/traffic-topology'
import { GateQuickDialog, type GateKind } from './gate-quick-dialog'
import { NginxDialog } from './nginx-dialog'
import { SiteControlsInline } from './site-controls-popover'
import { SiteEditorDialog } from './site-editor-dialog'
import { SiteVipDialog, type SiteVipTab } from './site-vip-dialog'
import { SiteGroupsDialog, StreamRoutesPanel } from './stream-routes-panel'

type SitesViewMode = 'table' | 'cards'
type StatusFilter = 'all' | 'active' | 'disabled' | 'maintenance'

const VIEW_STORAGE_KEY = 'nanowaf_sites_view'
const TOPO_STORAGE_KEY = 'nanowaf_sites_topology'

function readStoredView(): SitesViewMode {
  if (typeof window === 'undefined') return 'table'
  try {
    const v = window.localStorage.getItem(VIEW_STORAGE_KEY)
    if (v === 'cards' || v === 'table') return v
  } catch {
    // ignore
  }
  return 'table'
}

function readStoredTopology(): boolean {
  if (typeof window === 'undefined') return false
  try {
    return window.localStorage.getItem(TOPO_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

export function SitesListPage() {
  const { t } = useI18n()
  const [sites, setSites] = useState<RouteConfig[]>([])
  const [siteStats, setSiteStats] = useState<Record<string, SiteTrafficCounter>>(
    {}
  )
  const [certs, setCerts] = useState<SslCertConfig[]>([])
  const [tlsActive, setTlsActive] = useState(false)
  const [dashboard, setDashboard] = useState<DashboardResponse | null>(null)
  const [recentEvents, setRecentEvents] = useState<SecurityEvent[]>([])
  const [proxyListen, setProxyListen] = useState<string | undefined>(undefined)
  const [listeners, setListeners] = useState<ListenerStatus[]>([])
  const [siteGroups, setSiteGroups] = useState<SiteGroup[]>([])
  const [upstreamHealth, setUpstreamHealth] = useState<UpstreamHealthStatus[]>([])
  const [groupFilter, setGroupFilter] = useState<string | null>(null)
  const [groupsDialogOpen, setGroupsDialogOpen] = useState(false)
  const [showStreams, setShowStreams] = useState(false)

  // Layout, filtering & pagination state
  const [viewMode, setViewMode] = useState<SitesViewMode>(readStoredView)
  const [showTopology, setShowTopology] = useState<boolean>(readStoredTopology)
  const [selectedSiteId, setSelectedSiteId] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [portFilter, setPortFilter] = useState<number | null>(null)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)

  const [loading, setLoading] = useState(true)
  const [busyKey, setBusyKey] = useState<string | null>(null)

  const [editorOpen, setEditorOpen] = useState(false)
  const [editingSite, setEditingSite] = useState<RouteConfig | null>(null)
  const [nginxSite, setNginxSite] = useState<{ id: string; name: string } | null>(
    null
  )
  const [gateModal, setGateModal] = useState<{
    site: RouteConfig
    gate: GateKind
  } | null>(null)
  const [vipModal, setVipModal] = useState<{
    site: RouteConfig
    tab: SiteVipTab
  } | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RouteConfig | null>(null)
  const [deleting, setDeleting] = useState(false)

  const setViewPersisted = (next: SitesViewMode) => {
    setViewMode(next)
    try {
      window.localStorage.setItem(VIEW_STORAGE_KEY, next)
    } catch {
      // ignore
    }
  }

  const toggleTopologyPersisted = () => {
    setShowTopology((prev) => {
      const next = !prev
      try {
        window.localStorage.setItem(TOPO_STORAGE_KEY, next ? '1' : '0')
      } catch {
        // ignore
      }
      return next
    })
  }

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const [sRes, cRes, dashRes, evsRes] = await Promise.all([
        api.getSites(),
        api.getCerts(),
        api.getDashboard(60).catch(() => null),
        api.getEvents({ page: 1, page_size: 6 }).catch(() => ({ items: [] })),
      ])
      setSites(sRes.sites || [])
      if (sRes.listeners) setListeners(sRes.listeners)
      if (sRes.site_groups) setSiteGroups(sRes.site_groups)
      if (sRes.upstream_health) setUpstreamHealth(sRes.upstream_health)
      setSiteStats({
        ...(sRes.site_stats || {}),
        ...(dashRes?.analytics?.site_stats || {}),
      })
      setCerts(cRes.certs || [])
      setTlsActive(Boolean(cRes.tls_active))
      if (dashRes) setDashboard(dashRes)
      setRecentEvents(evsRes.items || [])
    } catch (err) {
      if (!silent) {
        toast.error(
          err instanceof Error
            ? err.message
            : tr('Failed to load sites', '加载防护应用失败')
        )
      }
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData(false)
    api
      .getSystemSettings()
      .then((sys) => {
        if (sys?.server?.proxy_listen) setProxyListen(sys.server.proxy_listen)
        if (sys?.listeners) setListeners(sys.listeners)
      })
      .catch(() => {})
  }, [loadData])

  useEffect(() => {
    if (!showTopology) return
    const timer = window.setInterval(() => loadData(true), 5000)
    return () => window.clearInterval(timer)
  }, [showTopology, loadData])

  const defaultPort = useMemo(
    () => Number(proxyListen?.split(':').pop()) || 8080,
    [proxyListen]
  )

  const getSitePorts = useCallback(
    (site: RouteConfig) =>
      site.listen_ports && site.listen_ports.length > 0
        ? site.listen_ports
        : [defaultPort],
    [defaultPort]
  )

  const statusCounts = useMemo(() => {
    let active = 0
    let disabled = 0
    let maintenance = 0
    for (const s of sites) {
      if (!s.enabled) disabled++
      else if (s.maintenance_mode) maintenance++
      else active++
    }
    return { all: sites.length, active, disabled, maintenance }
  }, [sites])

  const allPorts = useMemo(() => {
    const set = new Set<number>()
    for (const l of listeners) set.add(l.port)
    for (const s of sites) {
      for (const p of getSitePorts(s)) set.add(p)
    }
    return Array.from(set).sort((a, b) => a - b)
  }, [listeners, sites, getSitePorts])

  const filteredSites = useMemo(() => {
    const q = search.trim().toLowerCase()
    return sites.filter((s) => {
      if (statusFilter === 'active' && (!s.enabled || s.maintenance_mode)) {
        return false
      }
      if (statusFilter === 'disabled' && s.enabled) return false
      if (statusFilter === 'maintenance' && (!s.enabled || !s.maintenance_mode)) {
        return false
      }
      if (portFilter !== null && !getSitePorts(s).includes(portFilter)) {
        return false
      }
      if (groupFilter !== null && (s.group_id ?? '') !== groupFilter) {
        return false
      }
      if (!q) return true
      const portsText = getSitePorts(s)
        .map((p) => `:${p}`)
        .join(' ')
      return (
        s.name.toLowerCase().includes(q) ||
        s.upstream.toLowerCase().includes(q) ||
        (s.upstreams || []).some((u) => u.toLowerCase().includes(q)) ||
        s.path_prefix.toLowerCase().includes(q) ||
        s.comment.toLowerCase().includes(q) ||
        portsText.includes(q) ||
        (s.hosts || []).some((h) => h.toLowerCase().includes(q))
      )
    })
  }, [sites, statusFilter, portFilter, groupFilter, search, getSitePorts])

  const totalPages = Math.max(1, Math.ceil(filteredSites.length / pageSize))
  const safePage = Math.min(page, totalPages)
  const pagedSites = useMemo(() => {
    const start = (safePage - 1) * pageSize
    return filteredSites.slice(start, start + pageSize)
  }, [filteredSites, safePage, pageSize])

  const patchSiteOptimistic = async (
    site: RouteConfig,
    updated: RouteConfig,
    key: string,
    successMsg: string
  ) => {
    if (busyKey === key) return
    setBusyKey(key)
    setSites((prev) => prev.map((s) => (s.id === site.id ? updated : s)))
    try {
      const res = await api.updateSite(site.id, updated)
      if (res.listeners) setListeners(res.listeners)
      toast.success(successMsg)
    } catch (err) {
      setSites((prev) => prev.map((s) => (s.id === site.id ? site : s)))
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update site', '更新失败')
      )
    } finally {
      setBusyKey(null)
    }
  }

  const handleSaveSite = async (site: RouteConfig, isEdit: boolean) => {
    const res = isEdit
      ? await api.updateSite(site.id, site)
      : await api.createSite(site)
    toast.success(
      isEdit
        ? t(`Site "${site.name}" updated`, `应用「${site.name}」已更新`)
        : t(`Site "${site.name}" created`, `应用「${site.name}」已创建`)
    )
    if (res.listeners) {
      setListeners(res.listeners)
      const failed = res.listeners.filter(
        (l) => !l.active && l.error && l.site_names.includes(site.name)
      )
      for (const f of failed) {
        toast.warning(
          t(
            `Port ${f.port} failed to bind: ${f.error}`,
            `端口 :${f.port} 绑定失败：${f.error}`
          )
        )
      }
    }
    await loadData()
  }

  const handleSaveGate = async (updated: RouteConfig, gateLabel: string) => {
    await api.updateSite(updated.id, updated)
    toast.success(
      t(
        `${updated.name} · ${gateLabel} saved`,
        `${updated.name} · ${gateLabel}已保存`
      )
    )
    await loadData()
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteSite(deleteTarget.id)
      toast.success(
        t(
          `Site "${deleteTarget.name}" deleted`,
          `应用「${deleteTarget.name}」已删除`
        )
      )
      setDeleteTarget(null)
      await loadData()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to delete site', '删除应用失败')
      )
    } finally {
      setDeleting(false)
    }
  }

  const renderPortBadges = (site: RouteConfig, maxVisible = 3) => {
    const ports = getSitePorts(site)
    const shown = ports.slice(0, maxVisible)
    const extra = ports.length - shown.length
    return (
      <span className='inline-flex flex-wrap items-center gap-1'>
        {shown.map((p) => {
          const st = listeners.find((l) => l.port === p)
          const ok = st ? st.active : true
          return (
            <Tooltip key={p}>
              <TooltipTrigger asChild>
                <Badge
                  variant='outline'
                  className={`h-5 gap-1 px-1.5 font-mono text-[11px] font-normal ${
                    ok
                      ? 'border-emerald-500/35 bg-emerald-500/5 text-foreground'
                      : 'border-destructive/50 bg-destructive/10 text-destructive'
                  }`}
                >
                  <span
                    className={`size-1.5 rounded-full ${
                      ok ? 'bg-emerald-500' : 'bg-destructive'
                    }`}
                  />
                  :{p}
                </Badge>
              </TooltipTrigger>
              <TooltipContent>
                {ok
                  ? t(
                      `Listening on ${st?.listen_addr ?? `:${p}`}`,
                      `正在监听 ${st?.listen_addr ?? `:${p}`}`
                    )
                  : t(
                      `Bind failed: ${st?.error ?? 'unknown error'}`,
                      `端口绑定失败：${st?.error ?? '未知错误'}`
                    )}
              </TooltipContent>
            </Tooltip>
          )
        })}
        {extra > 0 && (
          <Tooltip>
            <TooltipTrigger asChild>
              <Badge
                variant='secondary'
                className='h-5 px-1.5 font-mono text-[10px]'
              >
                +{extra}
              </Badge>
            </TooltipTrigger>
            <TooltipContent>
              {ports.map((p) => `:${p}`).join(', ')}
            </TooltipContent>
          </Tooltip>
        )}
      </span>
    )
  }

  const renderModeSelect = (site: RouteConfig) => (
    <Select
      value={site.mode ?? 'inherit'}
      disabled={busyKey === `${site.id}:mode`}
      onValueChange={(v) => {
        const nextMode = v === 'inherit' ? null : (v as GuardMode)
        const labelMap: Record<string, string> = {
          inherit: t('Inherit', '继承全局'),
          deceive: t('Deceive', '反AI欺骗'),
          block: t('Block', '硬阻断'),
          monitor: t('Monitor', '观察模式'),
        }
        patchSiteOptimistic(
          site,
          { ...site, mode: nextMode },
          `${site.id}:mode`,
          t(
            `${site.name} guard mode set to ${labelMap[v]}`,
            `${site.name} 防护模式已设为「${labelMap[v]}」`
          )
        )
      }}
    >
      <SelectTrigger size='sm' className='h-7 w-[104px] text-xs'>
        <SelectValue />
      </SelectTrigger>
      <SelectContent align='end'>
        <SelectItem value='inherit'>{t('Inherit', '继承全局')}</SelectItem>
        <SelectItem value='deceive'>{t('Deceive', '反AI欺骗')}</SelectItem>
        <SelectItem value='block'>{t('Block', '硬阻断')}</SelectItem>
        <SelectItem value='monitor'>{t('Monitor', '观察模式')}</SelectItem>
      </SelectContent>
    </Select>
  )

  const renderActiveControlsCell = (site: RouteConfig) => {
    const handlers = {
      onOpenGate: (gate: GateKind) => setGateModal({ site, gate }),
      onOpenVip: (tab: SiteVipTab) => setVipModal({ site, tab }),
      onToggleDeceive: () =>
        patchSiteOptimistic(
          site,
          { ...site, deceive_enabled: !site.deceive_enabled },
          `${site.id}:deceive`,
          t(
            `${site.name} · Deception ${!site.deceive_enabled ? 'enabled' : 'disabled'}`,
            `${site.name} · 反AI欺骗已${!site.deceive_enabled ? '开启' : '关闭'}`
          )
        ),
      onToggleSso: () =>
        patchSiteOptimistic(
          site,
          { ...site, sso_enabled: !site.sso_enabled },
          `${site.id}:sso`,
          t(
            `${site.name} · ${!site.sso_enabled ? 'Enrolled in' : 'Removed from'} Unified SSO`,
            `${site.name} · 已${!site.sso_enabled ? '加入' : '退出'}统一认证 (SSO)`
          )
        ),
      onToggleMaintenance: () =>
        patchSiteOptimistic(
          site,
          { ...site, maintenance_mode: !site.maintenance_mode },
          `${site.id}:maint`,
          t(
            `${site.name} · Maintenance mode ${!site.maintenance_mode ? 'enabled (503)' : 'disabled'}`,
            `${site.name} · 维护模式已${!site.maintenance_mode ? '开启 (返回503)' : '关闭'}`
          )
        ),
    }

    return <SiteControlsInline site={site} busyKey={busyKey} {...handlers} />
  }

  return (
    <>
      <WafHeader />

      <Main className='space-y-4'>
        {/* Single SafeLine-style Top White Bar: count + search + filters + view switcher + actions */}
        <div className='flex flex-col gap-3 rounded-xl border border-border/60 bg-card px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.03)] xl:flex-row xl:items-center xl:justify-between'>
          <div className='flex flex-wrap items-center gap-2.5'>
            <span className='text-xs font-medium text-muted-foreground tabular-nums'>
              {t(
                `${sites.length} ${sites.length === 1 ? 'site' : 'sites'}`,
                `共 ${sites.length} 个应用`
              )}
            </span>

            {/* Search */}
            <div className='relative w-full sm:w-64'>
              <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
              <Input
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value)
                  setPage(1)
                }}
                placeholder={t(
                  'Search name, domain, :port, upstream...',
                  '支持搜索应用名、端口、域名、上游'
                )}
                className='h-8 bg-background ps-8 text-xs'
              />
            </div>

            {/* Status Filter Pills */}
            <div className='inline-flex items-center rounded-lg bg-muted p-0.5 text-xs'>
              {(
                [
                  {
                    id: 'all' as const,
                    label: t('All', '全部'),
                    count: statusCounts.all,
                  },
                  {
                    id: 'active' as const,
                    label: t('Active', '运行中'),
                    count: statusCounts.active,
                  },
                  {
                    id: 'disabled' as const,
                    label: t('Disabled', '已停用'),
                    count: statusCounts.disabled,
                  },
                  ...(statusCounts.maintenance > 0
                    ? [
                        {
                          id: 'maintenance' as const,
                          label: t('Maintenance', '维护中'),
                          count: statusCounts.maintenance,
                        },
                      ]
                    : []),
                ] as { id: StatusFilter; label: string; count: number }[]
              ).map((pill) => (
                <button
                  key={pill.id}
                  type='button'
                  onClick={() => {
                    setStatusFilter(pill.id)
                    setPage(1)
                  }}
                  className={`h-7 rounded-md px-2.5 transition-colors ${
                    statusFilter === pill.id
                      ? 'bg-background font-medium text-foreground shadow-xs'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {pill.label}{' '}
                  <span className='font-mono text-[11px] opacity-75'>
                    {pill.count}
                  </span>
                </button>
              ))}
            </div>

            {/* Port Filter Chips */}
            {allPorts.length > 0 && (
              <div className='flex flex-wrap items-center gap-1'>
                {allPorts.length > 1 && (
                  <button
                    type='button'
                    onClick={() => {
                      setPortFilter(null)
                      setPage(1)
                    }}
                    className={`h-7 rounded-md border px-2 text-[11px] transition-colors ${
                      portFilter === null
                        ? 'border-foreground/30 bg-muted font-medium text-foreground'
                        : 'border-transparent text-muted-foreground hover:bg-muted/50 hover:text-foreground'
                    }`}
                  >
                    {t('All Ports', '全部端口')}
                  </button>
                )}
                {allPorts.map((p) => {
                  const st = listeners.find((l) => l.port === p)
                  const ok = st ? st.active : true
                  const active = portFilter === p
                  return (
                    <Tooltip key={p}>
                      <TooltipTrigger asChild>
                        <button
                          type='button'
                          onClick={() => {
                            if (allPorts.length === 1) return
                            setPortFilter(active ? null : p)
                            setPage(1)
                          }}
                          className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2 font-mono text-[11px] transition-colors ${
                            active
                              ? 'border-foreground/40 bg-muted font-medium text-foreground'
                              : !ok
                                ? 'border-destructive/40 bg-destructive/10 text-destructive'
                                : 'border-border/70 bg-background text-muted-foreground hover:text-foreground'
                          } ${allPorts.length === 1 ? 'cursor-default' : ''}`}
                        >
                          <span
                            className={`size-1.5 rounded-full ${
                              ok ? 'bg-emerald-500' : 'bg-destructive'
                            }`}
                          />
                          :{p}
                        </button>
                      </TooltipTrigger>
                      <TooltipContent>
                        {ok
                          ? t(
                              `Listening on ${st?.listen_addr ?? `:${p}`}`,
                              `正在监听 ${st?.listen_addr ?? `:${p}`}`
                            )
                          : t(
                              `Bind failed: ${st?.error ?? 'unknown error'}`,
                              `端口绑定失败：${st?.error ?? '未知错误'}`
                            )}
                      </TooltipContent>
                    </Tooltip>
                  )
                })}
              </div>
            )}
          </div>

          {/* Right Actions: View switcher + Topology + Advanced + Add Site */}
          <div className='flex flex-wrap items-center justify-end gap-2'>
            <div className='inline-flex items-center rounded-lg bg-muted p-0.5 text-xs'>
              <button
                type='button'
                onClick={() => setViewPersisted('table')}
                className={`inline-flex h-7 items-center gap-1 rounded-md px-2 transition-colors ${
                  viewMode === 'table'
                    ? 'bg-background font-medium text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
                title={t('Table view', '列表视图')}
              >
                <List className='size-3.5' />
                <span className='hidden sm:inline'>{t('Table', '列表')}</span>
              </button>
              <button
                type='button'
                onClick={() => setViewPersisted('cards')}
                className={`inline-flex h-7 items-center gap-1 rounded-md px-2 transition-colors ${
                  viewMode === 'cards'
                    ? 'bg-background font-medium text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
                title={t('Card view', '卡片视图')}
              >
                <LayoutGrid className='size-3.5' />
                <span className='hidden sm:inline'>{t('Cards', '卡片')}</span>
              </button>
            </div>

            {/* Group Filter Select (when groups exist) */}
            {siteGroups.length > 0 && (
              <Select
                value={groupFilter ?? '__all__'}
                onValueChange={(v) => {
                  setGroupFilter(v === '__all__' ? null : v)
                  setPage(1)
                }}
              >
                <SelectTrigger size='sm' className='h-8 w-[124px] text-xs'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='__all__'>
                    {t('All Groups', '全部分组')}
                  </SelectItem>
                  {siteGroups.map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      {g.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            <Button
              variant='outline'
              size='sm'
              className='h-8 gap-1.5 text-xs'
              onClick={() => setGroupsDialogOpen(true)}
            >
              <FolderTree className='size-3.5' />
              <span className='hidden sm:inline'>{t('Groups', '分组')}</span>
            </Button>

            <Button
              variant={showStreams ? 'secondary' : 'outline'}
              size='sm'
              className='h-8 gap-1.5 text-xs'
              onClick={() => setShowStreams((v) => !v)}
            >
              <Layers className='size-3.5' />
              {t('L4 Stream', '四层转发')}
            </Button>

            <Button
              variant={showTopology ? 'secondary' : 'outline'}
              size='sm'
              className='h-8 gap-1.5 text-xs'
              onClick={toggleTopologyPersisted}
            >
              <Workflow className='size-3.5' />
              {showTopology
                ? t('Hide Topology', '收起拓扑')
                : t('Topology', '拓扑')}
            </Button>

            <Button
              variant='outline'
              size='sm'
              className='h-8 text-xs'
              asChild
            >
              <Link to='/settings' search={{ tab: 'network' }}>
                <Network className='size-3.5' />
                {t('Advanced', '高级配置')}
              </Link>
            </Button>

            <Button
              variant='outline'
              size='icon'
              className='size-8'
              onClick={() => loadData(false)}
              disabled={loading}
              title={t('Refresh sites', '刷新应用列表')}
            >
              <RefreshCw
                className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
              />
            </Button>

            <Button
              size='sm'
              className='h-8 px-3 text-xs'
              onClick={() => {
                setEditingSite(null)
                setEditorOpen(true)
              }}
            >
              <Plus className='size-3.5' />
              {t('Add Site', '添加应用')}
            </Button>
          </div>
        </div>

        {/* Optional L4 TCP Stream Forwarding Panel */}
        {showStreams && <StreamRoutesPanel />}

        {/* Optional Live Topology (collapsed by default) */}
        {showTopology && (
          <TrafficTopology
            sites={filteredSites}
            siteStats={siteStats}
            certs={certs}
            tlsActive={tlsActive}
            dashboard={dashboard}
            recentEvents={recentEvents}
            proxyListen={proxyListen}
            selectedSiteName={
              selectedSiteId
                ? (sites.find((s) => s.id === selectedSiteId)?.name ?? null)
                : null
            }
            onSelectSite={(s) => setSelectedSiteId(s?.id ?? null)}
            onEditSite={(s) => {
              setEditingSite(s)
              setEditorOpen(true)
            }}
            onAddSite={() => {
              setEditingSite(null)
              setEditorOpen(true)
            }}
          />
        )}

        {/* Empty State */}
        {filteredSites.length === 0 ? (
          <div className='flex flex-col items-center justify-center gap-3 rounded-xl border border-border/70 bg-card py-16 text-center shadow-2xs'>
            <div className='flex size-12 items-center justify-center rounded-xl border bg-muted/50 text-muted-foreground'>
              <Globe className='size-6' />
            </div>
            <div className='space-y-1'>
              <p className='text-sm font-medium text-foreground'>
                {sites.length === 0
                  ? t('No sites configured', '尚未接入任何防护应用')
                  : t('No matching sites', '未找到匹配的应用')}
              </p>
              <p className='text-xs text-muted-foreground'>
                {sites.length === 0
                  ? t(
                      'Add your first web app or API gateway to enable semantic inspection, deception, and access gates.',
                      '添加首个 Web 应用或 API 网关，即可启用语义分析、反 AI 欺骗与安全门禁'
                    )
                  : t(
                      'Try adjusting your search query or clearing active filters.',
                      '请尝试修改搜索关键词或重置筛选条件'
                    )}
              </p>
            </div>
            {sites.length === 0 ? (
              <Button
                size='sm'
                className='mt-1'
                onClick={() => {
                  setEditingSite(null)
                  setEditorOpen(true)
                }}
              >
                <Plus className='size-4' />
                {t('Add First Site', '添加首个应用')}
              </Button>
            ) : (
              <Button
                variant='outline'
                size='sm'
                onClick={() => {
                  setSearch('')
                  setStatusFilter('all')
                  setPortFilter(null)
                  setPage(1)
                }}
              >
                {t('Reset Filters', '重置筛选')}
              </Button>
            )}
          </div>
        ) : viewMode === 'table' ? (
          /* COMPACT TABLE VIEW — scales effortlessly to 100+ sites */
          <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
            <div className='overflow-x-auto'>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-14 ps-4'>
                      {t('On', '启用')}
                    </TableHead>
                    <TableHead className='min-w-[160px]'>
                      {t('Site', '应用名称')}
                    </TableHead>
                    <TableHead className='min-w-[200px]'>
                      {t('Ports & Domains', '监听端口与域名')}
                    </TableHead>
                    <TableHead className='min-w-[180px]'>
                      {t('Upstream', '上游服务')}
                    </TableHead>
                    <TableHead className='w-[120px]'>
                      {t('Mode', '防护模式')}
                    </TableHead>
                    <TableHead className='min-w-[340px]'>
                      {t('Security Controls', '安全能力（直达开关 / 配置）')}
                    </TableHead>
                    <TableHead className='w-[130px] text-right'>
                      {t('Traffic', '访问 / 拦截')}
                    </TableHead>
                    <TableHead className='w-[96px] pe-4 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pagedSites.map((site) => {
                    const stats = siteStats[site.name] || {
                      access: 0,
                      blocked: 0,
                      deceived: 0,
                      status_4xx: 0,
                      status_5xx: 0,
                    }
                    const upstreams =
                      site.upstreams && site.upstreams.length > 0
                        ? site.upstreams
                        : [site.upstream]
                    const certObj = certs.find((c) => c.id === site.cert_id)
                    const isHttps = Boolean(certObj || tlsActive)
                    const hostsList =
                      site.hosts && site.hosts.length > 0 ? site.hosts : ['*']

                    return (
                      <TableRow
                        key={site.id}
                        className={`${
                          selectedSiteId === site.id ? 'bg-orange-500/5' : ''
                        } ${!site.enabled ? 'opacity-60' : ''}`}
                      >
                        <TableCell className='ps-4'>
                          <Switch
                            checked={site.enabled}
                            disabled={busyKey === `${site.id}:enabled`}
                            onCheckedChange={(checked) =>
                              patchSiteOptimistic(
                                site,
                                { ...site, enabled: checked },
                                `${site.id}:enabled`,
                                t(
                                  `Site "${site.name}" ${checked ? 'enabled' : 'disabled'}`,
                                  `应用「${site.name}」已${checked ? '启用' : '停用'}`
                                )
                              )
                            }
                            aria-label={t(
                              `Toggle ${site.name}`,
                              `切换 ${site.name} 启用状态`
                            )}
                          />
                        </TableCell>

                        <TableCell>
                          <div className='flex items-center gap-1.5'>
                            <button
                              type='button'
                              onClick={() => {
                                setEditingSite(site)
                                setEditorOpen(true)
                              }}
                              className='truncate text-left text-sm font-medium text-foreground hover:underline'
                            >
                              {site.name}
                            </button>
                            <Badge
                              variant={isHttps ? 'outline' : 'secondary'}
                              className='h-4 px-1 font-mono text-[10px] font-normal'
                            >
                              {site.site_type === 'static'
                                ? 'STATIC'
                                : site.site_type === 'redirect'
                                  ? `REDIR ${site.redirect_code ?? 301}`
                                  : certObj
                                    ? 'SNI'
                                    : isHttps
                                      ? 'HTTPS'
                                      : 'HTTP'}
                            </Badge>
                          </div>
                          {site.comment && (
                            <div
                              className='max-w-[200px] truncate text-[11px] text-muted-foreground'
                              title={site.comment}
                            >
                              {site.comment}
                            </div>
                          )}
                        </TableCell>

                        <TableCell>
                          <div className='space-y-1'>
                            {renderPortBadges(site, 3)}
                            <div className='flex items-center gap-1 font-mono text-xs text-foreground/85'>
                              <span
                                className='max-w-[180px] truncate'
                                title={hostsList.join(', ')}
                              >
                                {hostsList[0] === '*'
                                  ? t('* (Default)', '* (默认)')
                                  : hostsList[0]}
                              </span>
                              {hostsList.length > 1 && (
                                <Badge
                                  variant='secondary'
                                  className='h-4 px-1 font-mono text-[10px]'
                                >
                                  +{hostsList.length - 1}
                                </Badge>
                              )}
                              <span className='text-muted-foreground'>
                                {site.path_prefix || '/'}
                              </span>
                            </div>
                          </div>
                        </TableCell>

                        <TableCell>
                          {site.site_type === 'static' ? (
                            <span className='font-mono text-xs text-muted-foreground'>
                              {site.static_root || '(static)'}
                            </span>
                          ) : site.site_type === 'redirect' ? (
                            <span className='font-mono text-xs text-muted-foreground'>
                              → {site.redirect_url}
                            </span>
                          ) : (
                            <div className='flex items-center gap-1.5 font-mono text-xs text-muted-foreground'>
                              {(() => {
                                const hItems = upstreamHealth.filter(
                                  (h) => h.site_id === site.id
                                )
                                const unhealthy = hItems.filter(
                                  (h) => !h.healthy
                                ).length
                                const dotColor =
                                  unhealthy > 0
                                    ? 'bg-destructive'
                                    : 'bg-emerald-500'
                                return (
                                  <span
                                    className={`size-2 shrink-0 rounded-full ${dotColor}`}
                                    title={
                                      unhealthy > 0
                                        ? t(
                                            `${unhealthy} upstream unhealthy`,
                                            `${unhealthy} 个上游异常`
                                          )
                                        : t('Upstream healthy', '上游健康')
                                    }
                                  />
                                )
                              })()}
                              <span
                                className='max-w-[180px] truncate text-foreground/85'
                                title={upstreams.join('\n')}
                              >
                                {upstreams[0]}
                              </span>
                              {upstreams.length > 1 && (
                                <Tooltip>
                                  <TooltipTrigger asChild>
                                    <Badge
                                      variant='secondary'
                                      className='h-4 px-1 font-mono text-[10px]'
                                    >
                                      +{upstreams.length - 1}
                                    </Badge>
                                  </TooltipTrigger>
                                  <TooltipContent>
                                    {upstreams.join(', ')}
                                  </TooltipContent>
                                </Tooltip>
                              )}
                            </div>
                          )}
                        </TableCell>

                        <TableCell>{renderModeSelect(site)}</TableCell>

                        <TableCell>
                          {renderActiveControlsCell(site)}
                        </TableCell>

                        <TableCell className='text-right whitespace-nowrap'>
                          <Link
                            to='/attack'
                            search={{ site: site.name }}
                            title={t(
                              `View attack logs for ${site.name}`,
                              `查看应用「${site.name}」的攻击日志`
                            )}
                            className='inline-flex items-center gap-1.5 rounded-md border border-transparent px-2 py-1 font-mono text-xs tabular-nums transition-colors hover:border-border hover:bg-muted/60'
                          >
                            <span className='text-foreground'>
                              {formatNumber(stats.access)}
                            </span>
                            <span className='text-muted-foreground/50'>/</span>
                            <span
                              className={
                                stats.blocked + stats.deceived > 0
                                  ? 'font-medium text-destructive'
                                  : 'text-muted-foreground'
                              }
                            >
                              {formatNumber(stats.blocked + stats.deceived)}
                            </span>
                          </Link>
                        </TableCell>

                        <TableCell className='pe-4 text-right whitespace-nowrap'>
                          <div className='inline-flex items-center gap-0.5'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-7'
                              title={t('Edit site', '编辑应用')}
                              onClick={() => {
                                setEditingSite(site)
                                setEditorOpen(true)
                              }}
                            >
                              <Pencil className='size-3.5' />
                            </Button>
                            <DropdownMenu>
                              <DropdownMenuTrigger asChild>
                                <Button
                                  variant='ghost'
                                  size='icon'
                                  className='size-7'
                                  title={t('More actions', '更多操作')}
                                >
                                  <MoreHorizontal className='size-4' />
                                </Button>
                              </DropdownMenuTrigger>
                              <DropdownMenuContent align='end' className='w-44'>
                                <DropdownMenuItem
                                  onClick={() => {
                                    setEditingSite(site)
                                    setEditorOpen(true)
                                  }}
                                >
                                  <Pencil className='size-3.5' />
                                  {t('Edit Site & Ports', '编辑站点与端口')}
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={async () => {
                                    try {
                                      await api.probeSiteHealth(site.id)
                                      toast.success(
                                        t(
                                          `Health check completed for ${site.name}`,
                                          `已完成「${site.name}」上游健康探测`
                                        )
                                      )
                                      await loadData(true)
                                    } catch (err) {
                                      toast.error(
                                        err instanceof Error
                                          ? err.message
                                          : t('Health probe failed', '健康探测失败')
                                      )
                                    }
                                  }}
                                >
                                  <Activity className='size-3.5' />
                                  {t('Probe Health Now', '立即健康探测')}
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() =>
                                    setNginxSite({
                                      id: site.id,
                                      name: site.name,
                                    })
                                  }
                                >
                                  <Terminal className='size-3.5' />
                                  {t('Nginx Snippet', '生成 Nginx 配置')}
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem
                                  className='text-destructive focus:text-destructive'
                                  onClick={() => setDeleteTarget(site)}
                                >
                                  <Trash2 className='size-3.5' />
                                  {t('Delete Site', '删除应用')}
                                </DropdownMenuItem>
                              </DropdownMenuContent>
                            </DropdownMenu>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          </div>
        ) : (
          /* COMPACT 2-COLUMN CARD GRID — clean, scannable, zero 10-button bloat */
          <div className='grid gap-3.5 xl:grid-cols-2'>
            {pagedSites.map((site) => {
              const stats = siteStats[site.name] || {
                access: 0,
                blocked: 0,
                deceived: 0,
                status_4xx: 0,
                status_5xx: 0,
              }
              const upstreams =
                site.upstreams && site.upstreams.length > 0
                  ? site.upstreams
                  : [site.upstream]
              const certObj = certs.find((c) => c.id === site.cert_id)
              const isHttps = Boolean(certObj || tlsActive)

              return (
                <div
                  key={site.id}
                  className={`flex flex-col justify-between gap-3 rounded-xl border bg-card p-4 shadow-2xs transition-colors hover:border-border ${
                    selectedSiteId === site.id
                      ? 'border-orange-500/60 ring-2 ring-orange-500/15'
                      : 'border-border/70'
                  } ${!site.enabled ? 'opacity-65' : ''}`}
                >
                  {/* Top Header */}
                  <div className='flex items-start justify-between gap-3'>
                    <div className='flex min-w-0 items-start gap-3'>
                      <div className='pt-0.5'>
                        <Switch
                          checked={site.enabled}
                          disabled={busyKey === `${site.id}:enabled`}
                          onCheckedChange={(checked) =>
                            patchSiteOptimistic(
                              site,
                              { ...site, enabled: checked },
                              `${site.id}:enabled`,
                              t(
                                `Site "${site.name}" ${checked ? 'enabled' : 'disabled'}`,
                                `应用「${site.name}」已${checked ? '启用' : '停用'}`
                              )
                            )
                          }
                          aria-label={t(
                            `Toggle ${site.name}`,
                            `切换 ${site.name} 启用状态`
                          )}
                        />
                      </div>

                      <div className='min-w-0 space-y-1'>
                        <div className='flex flex-wrap items-center gap-1.5'>
                          <h3 className='truncate text-sm font-semibold tracking-tight text-foreground'>
                            {site.name}
                          </h3>
                          <Badge
                            variant={isHttps ? 'outline' : 'secondary'}
                            className='h-5 px-1.5 font-mono text-[10px]'
                          >
                            {certObj ? 'HTTPS SNI' : isHttps ? 'HTTPS' : 'HTTP'}
                          </Badge>
                          {renderPortBadges(site, 3)}
                        </div>
                        {site.comment && (
                          <p className='truncate text-xs text-muted-foreground'>
                            {site.comment}
                          </p>
                        )}
                      </div>
                    </div>

                    <div className='flex shrink-0 items-center gap-1.5'>
                      {renderModeSelect(site)}
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-7'
                        title={t('Edit site', '编辑应用')}
                        onClick={() => {
                          setEditingSite(site)
                          setEditorOpen(true)
                        }}
                      >
                        <Pencil className='size-3.5' />
                      </Button>
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button
                            variant='ghost'
                            size='icon'
                            className='size-7'
                            title={t('More actions', '更多操作')}
                          >
                            <MoreHorizontal className='size-4' />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align='end' className='w-44'>
                          <DropdownMenuItem
                            onClick={() => {
                              setEditingSite(site)
                              setEditorOpen(true)
                            }}
                          >
                            <Pencil className='size-3.5' />
                            {t('Edit Site & Ports', '编辑站点与端口')}
                          </DropdownMenuItem>
                          <DropdownMenuItem
                            onClick={() =>
                              setNginxSite({ id: site.id, name: site.name })
                            }
                          >
                            <Terminal className='size-3.5' />
                            {t('Nginx Snippet', '生成 Nginx 配置')}
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem
                            className='text-destructive focus:text-destructive'
                            onClick={() => setDeleteTarget(site)}
                          >
                            <Trash2 className='size-3.5' />
                            {t('Delete Site', '删除应用')}
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </div>
                  </div>

                  {/* Route -> Upstream Compact Line */}
                  <div className='flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg bg-muted/35 px-3 py-2 font-mono text-xs text-muted-foreground'>
                    <span className='inline-flex min-w-0 items-center gap-1 text-foreground/85'>
                      <Globe className='size-3.5 shrink-0 text-muted-foreground' />
                      <span className='truncate'>
                        {site.hosts && site.hosts.length > 0
                          ? site.hosts.join(', ')
                          : t('* (Default)', '* (默认)')}
                      </span>
                      <span className='text-muted-foreground'>
                        {site.path_prefix || '/'}
                      </span>
                    </span>
                    <ArrowRight className='size-3 shrink-0 text-muted-foreground/60' />
                    <span className='inline-flex min-w-0 items-center gap-1'>
                      <Server className='size-3.5 shrink-0 text-muted-foreground' />
                      <span className='truncate'>{upstreams.join(', ')}</span>
                    </span>
                  </div>

                  {/* Security Controls Direct Bar */}
                  <div className='space-y-2 border-t border-border/50 pt-2.5'>
                    {renderActiveControlsCell(site)}

                    <div className='flex items-center justify-end'>
                      <Link
                        to='/attack'
                        search={{ site: site.name }}
                        title={t(
                          `View attack logs for ${site.name}`,
                          `查看应用「${site.name}」的攻击日志`
                        )}
                        className='inline-flex shrink-0 items-center gap-2 rounded-md border border-border/60 bg-muted/30 px-2.5 py-1 font-mono text-[11px] tabular-nums transition-colors hover:bg-muted/70'
                      >
                      <span>
                        <span className='text-muted-foreground'>
                          {t('Req ', '访问 ')}
                        </span>
                        <span className='font-semibold text-foreground'>
                          {formatNumber(stats.access)}
                        </span>
                      </span>
                      <span className='h-3 w-px bg-border' />
                      <span>
                        <span className='text-muted-foreground'>
                          {t('Blk ', '拦截 ')}
                        </span>
                        <span
                          className={`font-semibold ${
                            stats.blocked + stats.deceived > 0
                              ? 'text-destructive'
                              : 'text-foreground'
                          }`}
                        >
                          {formatNumber(stats.blocked + stats.deceived)}
                        </span>
                      </span>
                    </Link>
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        )}

        {/* Pagination Bar (shown when there are > 10 sites) */}
        {filteredSites.length > 10 && (
          <div className='flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/70 bg-card px-4 py-2.5 text-xs text-muted-foreground shadow-2xs'>
            <div>
              {t(
                `Showing ${(safePage - 1) * pageSize + 1}–${Math.min(safePage * pageSize, filteredSites.length)} of ${filteredSites.length} sites`,
                `当前显示第 ${(safePage - 1) * pageSize + 1}–${Math.min(safePage * pageSize, filteredSites.length)} 条，共 ${filteredSites.length} 个应用`
              )}
            </div>
            <div className='flex items-center gap-3'>
              <div className='flex items-center gap-1.5'>
                <span>{t('Per page', '每页')}</span>
                <Select
                  value={String(pageSize)}
                  onValueChange={(v) => {
                    setPageSize(Number(v))
                    setPage(1)
                  }}
                >
                  <SelectTrigger size='sm' className='h-7 w-[68px] text-xs'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent align='end'>
                    <SelectItem value='10'>10</SelectItem>
                    <SelectItem value='20'>20</SelectItem>
                    <SelectItem value='50'>50</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className='flex items-center gap-1'>
                <Button
                  variant='outline'
                  size='icon'
                  className='size-7'
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className='size-3.5' />
                </Button>
                <span className='px-2 font-mono text-xs tabular-nums'>
                  {safePage} / {totalPages}
                </span>
                <Button
                  variant='outline'
                  size='icon'
                  className='size-7'
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  <ChevronRight className='size-3.5' />
                </Button>
              </div>
            </div>
          </div>
        )}

        <SiteEditorDialog
          open={editorOpen}
          onOpenChange={setEditorOpen}
          initialSite={editingSite}
          certs={certs}
          groups={siteGroups}
          defaultPort={defaultPort}
          onSave={handleSaveSite}
        />
        <SiteGroupsDialog
          open={groupsDialogOpen}
          onOpenChange={setGroupsDialogOpen}
          groups={siteGroups}
          onChanged={() => loadData(true)}
        />
        <GateQuickDialog
          site={gateModal?.site ?? null}
          gate={gateModal?.gate ?? null}
          onClose={() => setGateModal(null)}
          onSave={handleSaveGate}
        />
        <SiteVipDialog
          site={vipModal?.site ?? null}
          tab={vipModal?.tab ?? null}
          onClose={() => setVipModal(null)}
          onSave={(u) =>
            handleSaveGate(u, t('Advanced settings', '高级防护配置'))
          }
          onRefreshSites={loadData}
        />
        <NginxDialog
          siteId={nginxSite?.id ?? null}
          siteName={nginxSite?.name ?? ''}
          onClose={() => setNginxSite(null)}
        />
        <ConfirmDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(o) => !o && setDeleteTarget(null)}
          title={t('Delete Site', '删除防护应用')}
          desc={t(
            `Delete site "${deleteTarget?.name ?? ''}"? This action cannot be undone.`,
            `确定删除应用「${deleteTarget?.name ?? ''}」吗？此操作不可撤销。`
          )}
          confirmText={t('Delete Site', '删除应用')}
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDelete}
        />
      </Main>
    </>
  )
}
