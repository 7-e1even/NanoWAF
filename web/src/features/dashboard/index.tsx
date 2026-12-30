import { useCallback, useEffect, useState } from 'react'
import { Link, useSearch } from '@tanstack/react-router'
import {
  Activity,
  ArrowRight,
  Gauge,
  MonitorPlay,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  Users,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { toast } from 'sonner'
import type {
  DashboardResponse,
  RankedItem,
  RouteConfig,
  SecurityEvent,
  SiteTrafficCounter,
  SslCertConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatLatencyUs, formatNumber, formatTimeShort } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { TrafficTopology } from '@/components/traffic-topology'
import { ActionBadge } from '@/components/waf-badges'
import { SecurityPostureView } from './posture-view'
import { ReportsView } from './reports-view'
import { SecurityWallboardOverlay } from './wallboard-view'

const DONUT_COLORS = [
  'var(--chart-1)',
  'var(--chart-2)',
  'var(--chart-3)',
  'var(--chart-4)',
  'var(--chart-5)',
  'var(--muted-foreground)',
]

function SimpleBarList({
  items,
  barClass = 'bg-primary',
  emptyText,
  linkKind,
}: {
  items: RankedItem[]
  barClass?: string
  emptyText?: string
  linkKind?: 'ip' | 'site'
}) {
  const { t } = useI18n()
  const resolvedEmptyText = emptyText ?? t('No data', '暂无数据')
  if (items.length === 0) {
    return (
      <div className='py-10 text-center text-sm text-muted-foreground'>
        {resolvedEmptyText}
      </div>
    )
  }
  const max = Math.max(...items.map((i) => i.count), 1)
  return (
    <ul className='space-y-3.5'>
      {items.map((item) => {
        const width = `${Math.max(4, Math.round((item.count / max) * 100))}%`
        const inner = (
          <>
            <div className='min-w-0 flex-1'>
              <div
                className='mb-1.5 truncate font-mono text-xs text-muted-foreground group-hover:text-foreground'
                title={item.name}
              >
                {item.name}
              </div>
              <div className='h-2 w-full rounded-full bg-muted'>
                <div
                  className={`h-2 rounded-full ${barClass}`}
                  style={{ width }}
                />
              </div>
            </div>
            <div className='ps-2 font-mono text-xs font-medium tabular-nums'>
              {formatNumber(item.count)}
            </div>
          </>
        )
        return (
          <li key={item.name}>
            {linkKind ? (
              <Link
                to='/attack'
                search={
                  linkKind === 'ip' ? { ip: item.name } : { site: item.name }
                }
                className='group -mx-2 flex items-center justify-between gap-3 rounded-lg px-2 py-1 transition-colors hover:bg-muted/50'
              >
                {inner}
              </Link>
            ) : (
              <div className='flex items-center justify-between gap-3'>
                {inner}
              </div>
            )}
          </li>
        )
      })}
    </ul>
  )
}

function DonutCard({
  title,
  description,
  items,
}: {
  title: string
  description: string
  items: RankedItem[]
}) {
  const { t } = useI18n()
  const total = items.reduce((sum, i) => sum + i.count, 0)
  return (
    <Card className='rounded-xl border-border/70 shadow-2xs'>
      <CardHeader className='pb-3'>
        <CardTitle className='text-base'>{title}</CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent>
        {items.length === 0 || total === 0 ? (
          <div className='flex h-44 items-center justify-center text-sm text-muted-foreground'>
            {t('No distribution data', '暂无分布数据')}
          </div>
        ) : (
          <div className='flex flex-col items-center gap-4 xl:flex-row'>
            <div className='relative h-32 w-32 shrink-0'>
              <ResponsiveContainer width='100%' height='100%'>
                <PieChart>
                  <Pie
                    data={items}
                    dataKey='count'
                    nameKey='name'
                    cx='50%'
                    cy='50%'
                    innerRadius={36}
                    outerRadius={54}
                    paddingAngle={2}
                    stroke='none'
                    isAnimationActive={false}
                  >
                    {items.map((_, idx) => (
                      <Cell
                        key={idx}
                        fill={DONUT_COLORS[idx % DONUT_COLORS.length]}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--popover)',
                      borderColor: 'var(--border)',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: 'var(--popover-foreground)',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className='pointer-events-none absolute inset-0 flex flex-col items-center justify-center'>
                <span className='text-base font-bold tabular-nums'>
                  {formatNumber(total)}
                </span>
                <span className='text-[11px] text-muted-foreground'>
                  {t('Total', '总计')}
                </span>
              </div>
            </div>
            <div className='w-full min-w-0 flex-1 space-y-2'>
              {items.slice(0, 6).map((item, idx) => {
                const pct = ((item.count / total) * 100).toFixed(1)
                return (
                  <div
                    key={item.name}
                    className='flex items-center justify-between gap-2 text-xs'
                  >
                    <div className='flex min-w-0 items-center gap-2'>
                      <span
                        className='size-2 shrink-0 rounded-full'
                        style={{
                          backgroundColor:
                            DONUT_COLORS[idx % DONUT_COLORS.length],
                        }}
                      />
                      <span className='truncate' title={item.name}>
                        {item.name}
                      </span>
                    </div>
                    <div className='flex shrink-0 items-center gap-2 tabular-nums'>
                      <span className='font-mono font-medium'>
                        {formatNumber(item.count)}
                      </span>
                      <span className='w-10 text-right text-muted-foreground'>
                        {pct}%
                      </span>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

export function Dashboard() {
  const { t } = useI18n()
  const search = useSearch({ from: '/_authenticated/' })
  const syncFromDashboard = useWafStore((s) => s.syncFromDashboard)
  const [activeTab, setActiveTab] = useState<string>(search.tab ?? 'overview')
  const [windowMins, setWindowMins] = useState('60')
  const [selectedSite, setSelectedSite] = useState('__all__')
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [data, setData] = useState<DashboardResponse | null>(null)
  const [recentEvents, setRecentEvents] = useState<SecurityEvent[]>([])
  const [sites, setSites] = useState<RouteConfig[]>([])
  const [siteStatsMap, setSiteStatsMap] = useState<
    Record<string, SiteTrafficCounter>
  >({})
  const [certs, setCerts] = useState<SslCertConfig[]>([])
  const [tlsActive, setTlsActive] = useState(false)
  const [proxyListen, setProxyListen] = useState<string | undefined>(undefined)
  const [siteNames, setSiteNames] = useState<string[]>([])
  const [refreshing, setRefreshing] = useState(false)
  const [wallboardOpen, setWallboardOpen] = useState(false)

  useEffect(() => {
    if (search.tab) setActiveTab(search.tab)
  }, [search.tab])

  useEffect(() => {
    Promise.all([
      api.getCerts().catch(() => ({ certs: [], tls_active: false })),
      api.getSystemSettings().catch(() => null),
    ]).then(([cRes, sys]) => {
      setCerts(cRes.certs || [])
      setTlsActive(Boolean(cRes.tls_active))
      if (sys?.server?.proxy_listen) {
        setProxyListen(sys.server.proxy_listen)
      }
    })
  }, [])

  const loadData = useCallback(
    async (silent = false) => {
      if (!silent) setRefreshing(true)
      try {
        const [dash, evs, sitesRes] = await Promise.all([
          api.getDashboard(Number(windowMins) || 60),
          api.getEvents({
            page: 1,
            page_size: 6,
            site: selectedSite === '__all__' ? undefined : selectedSite,
          }),
          api.getSites().catch(() => ({ sites: [], site_stats: {} })),
        ])
        setData(dash)
        setRecentEvents(evs.items || [])
        setSites(sitesRes.sites || [])
        setSiteStatsMap({
          ...(sitesRes.site_stats || {}),
          ...(dash.analytics?.site_stats || {}),
        })
        const names = Array.from(
          new Set([
            ...(sitesRes.sites || []).map((s) => s.name),
            ...Object.keys(dash.analytics?.site_stats || {}),
          ])
        )
        setSiteNames(names)
        syncFromDashboard(dash)
      } catch (err) {
        if (!silent) {
          toast.error(
            err instanceof Error
              ? err.message
              : tr('Failed to load analytics', '加载统计数据失败')
          )
        }
      } finally {
        setRefreshing(false)
      }
    },
    [windowMins, selectedSite, syncFromDashboard]
  )

  useEffect(() => {
    loadData(false)
  }, [loadData])

  useEffect(() => {
    if (!autoRefresh) return
    const id = window.setInterval(() => loadData(true), 4000)
    return () => window.clearInterval(id)
  }, [autoRefresh, loadData])

  const analytics = data?.analytics
  const telemetry = data?.telemetry
  const activeSiteCounter =
    selectedSite !== '__all__' ? analytics?.site_stats?.[selectedSite] : null

  const displayedRequests = activeSiteCounter
    ? activeSiteCounter.access
    : (analytics?.access_total ?? 0)
  const displayedBlocked = activeSiteCounter
    ? activeSiteCounter.blocked
    : (analytics?.blocked_total ?? 0)
  const displayedDeceived = activeSiteCounter
    ? activeSiteCounter.deceived
    : (analytics?.deceived_total ?? 0)
  const displayed4xxRate = activeSiteCounter
    ? activeSiteCounter.access > 0
      ? Number(
          (
            (activeSiteCounter.status_4xx / activeSiteCounter.access) *
            100
          ).toFixed(1)
        )
      : 0
    : (analytics?.error_4xx_rate ?? 0)
  const displayed5xxRate = activeSiteCounter
    ? activeSiteCounter.access > 0
      ? Number(
          (
            (activeSiteCounter.status_5xx / activeSiteCounter.access) *
            100
          ).toFixed(1)
        )
      : 0
    : (analytics?.error_5xx_rate ?? 0)

  const layerItems: RankedItem[] = [
    {
      name: t('L0 Protocol & Anti-Smuggling', 'L0 协议与反走私'),
      count: telemetry?.l0_hits ?? 0,
    },
    {
      name: t('L1 Semantic AST & OpenAPI', 'L1 AST 语义与 OpenAPI'),
      count: telemetry?.l1_web_hits ?? 0,
    },
    {
      name: t('L2 Anti-AI & Deception', 'L2 反AI行为与蜜罐'),
      count: telemetry?.l2_agent_hits ?? 0,
    },
    {
      name: t('L3 Response Guard (DLP)', 'L3 响应防泄漏 DLP'),
      count: telemetry?.l3_response_hits ?? 0,
    },
  ]

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title={t('Dashboard', '统计报表')}
          description={t(
            'Real-time gateway traffic, threat trends, security posture, and attack breakdown',
            '实时监控网关流量、攻击拦截趋势、安全态势与威胁分布'
          )}
          actions={
            <>
              <Select value={selectedSite} onValueChange={setSelectedSite}>
                <SelectTrigger
                  size='sm'
                  className='h-9 w-[148px] bg-card text-xs'
                  aria-label={t('Filter site', '筛选防护应用')}
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent align='end'>
                  <SelectItem value='__all__'>
                    {t('All Sites', '全部防护应用')}
                  </SelectItem>
                  {siteNames.map((name) => (
                    <SelectItem key={name} value={name}>
                      {name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <Select value={windowMins} onValueChange={setWindowMins}>
                <SelectTrigger
                  size='sm'
                  className='h-9 w-[128px] bg-card text-xs'
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent align='end'>
                  <SelectItem value='15'>
                    {t('Last 15 min', '近 15 分钟')}
                  </SelectItem>
                  <SelectItem value='60'>
                    {t('Last 1 hour', '近 1 小时')}
                  </SelectItem>
                  <SelectItem value='360'>
                    {t('Last 6 hours', '近 6 小时')}
                  </SelectItem>
                  <SelectItem value='1440'>
                    {t('Last 24 hours', '近 24 小时')}
                  </SelectItem>
                </SelectContent>
              </Select>

              <Button
                variant='outline'
                size='sm'
                onClick={() => setAutoRefresh((v) => !v)}
                className='h-9 gap-1.5 bg-card text-xs'
              >
                <span
                  className={`size-2 rounded-full ${
                    autoRefresh ? 'bg-emerald-500' : 'bg-muted-foreground/40'
                  }`}
                />
                {t('Auto-Refresh', '自动刷新')}
              </Button>

              <Button
                variant='outline'
                size='sm'
                onClick={() => loadData(false)}
                disabled={refreshing}
                className='h-9 gap-1.5 bg-card text-xs'
              >
                <RefreshCw
                  className={`size-3.5 ${refreshing ? 'animate-spin' : ''}`}
                />
                {t('Refresh', '刷新')}
              </Button>

              <Button
                size='sm'
                onClick={() => setWallboardOpen(true)}
                className='h-9 gap-1.5 px-3.5 text-xs'
              >
                <MonitorPlay className='size-3.5' />
                {t('Wallboard', '防护大屏')}
              </Button>
            </>
          }
        />

        <Tabs
          value={activeTab}
          onValueChange={setActiveTab}
          className='space-y-5'
        >
          <TabsList className='h-9 border border-border/70 bg-card p-1'>
            <TabsTrigger value='overview' className='h-7 px-3.5 text-xs'>
              {t('Traffic', '流量分析')}
            </TabsTrigger>
            <TabsTrigger value='topology' className='h-7 px-3.5 text-xs'>
              {t('Topology', '实时拓扑')}
            </TabsTrigger>
            <TabsTrigger value='posture' className='h-7 px-3.5 text-xs'>
              {t('Posture', '安全态势')}
            </TabsTrigger>
            <TabsTrigger value='reports' className='h-7 px-3.5 text-xs'>
              {t('Reports', '防护报告')}
            </TabsTrigger>
            <TabsTrigger value='distribution' className='h-7 px-3.5 text-xs'>
              {t('Clients & Breakdown', '终端与分布')}
            </TabsTrigger>
          </TabsList>

          <TabsContent value='overview' className='space-y-5'>
            {/* Spacious 6-Card 2-Row KPI Strip */}
            <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-3'>
              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                  <CardTitle className='text-sm font-medium text-muted-foreground'>
                    {selectedSite === '__all__'
                      ? t('Total Requests', '总请求数')
                      : t(`${selectedSite} Requests`, `${selectedSite} 请求数`)}
                  </CardTitle>
                  <Activity className='size-4 text-muted-foreground' />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatNumber(displayedRequests)}
                  </div>
                  <p className='mt-1 text-xs text-muted-foreground tabular-nums'>
                    {t('Live QPS', '实时 QPS')} {analytics?.current_qps ?? 0} ·{' '}
                    {t('Allowed', '正常放行')}{' '}
                    {formatNumber(telemetry?.allowed_requests)}
                  </p>
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                  <CardTitle className='text-sm font-medium text-muted-foreground'>
                    {t('Unique Visitor IPs', '独立访客 IP')}
                  </CardTitle>
                  <Users className='size-4 text-muted-foreground' />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatNumber(analytics?.visitor_ips)}
                  </div>
                  <p className='mt-1 text-xs text-muted-foreground tabular-nums'>
                    {t('Active sites', '在线防护应用')}{' '}
                    {data?.enabled_sites_count ?? 0} / {data?.sites_count ?? 0}
                  </p>
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                  <CardTitle className='text-sm font-medium text-muted-foreground'>
                    {t('Blocked Requests', '硬拦截数')}
                  </CardTitle>
                  <ShieldBan className='size-4 text-muted-foreground' />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatNumber(displayedBlocked)}
                  </div>
                  <p className='mt-1 text-xs text-muted-foreground tabular-nums'>
                    {t(
                      `${data?.custom_rules_count ?? 0} custom rules · ${data?.certs_count ?? 0} SSL certs`,
                      `自定义规则 ${data?.custom_rules_count ?? 0} 条 · SSL 证书 ${data?.certs_count ?? 0} 张`
                    )}
                  </p>
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                  <CardTitle className='text-sm font-medium text-muted-foreground'>
                    {t('Anti-AI Deceived', '反 AI 欺骗')}
                  </CardTitle>
                  <Radar className='size-4 text-muted-foreground' />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatNumber(displayedDeceived)}
                  </div>
                  <p className='mt-1 text-xs text-muted-foreground tabular-nums'>
                    {t(
                      `${data?.quarantined_clients ?? 0} quarantined · ${data?.rule_bundle?.honeypot_traps_count ?? 0} traps`,
                      `隔离会话 ${data?.quarantined_clients ?? 0} · 蜜罐陷阱 ${data?.rule_bundle?.honeypot_traps_count ?? 0} 个`
                    )}
                  </p>
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                  <CardTitle className='text-sm font-medium text-muted-foreground'>
                    {t('Attack Source IPs', '攻击 IP 数')}
                  </CardTitle>
                  <ShieldAlert className='size-4 text-muted-foreground' />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatNumber(analytics?.attack_ips)}
                  </div>
                  <p className='mt-1 text-xs text-muted-foreground tabular-nums'>
                    {t(
                      `${data?.learned_param_profiles ?? 0} learned baselines`,
                      `自学习参数基线 ${data?.learned_param_profiles ?? 0} 项`
                    )}
                  </p>
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                  <CardTitle className='text-sm font-medium text-muted-foreground'>
                    {t('4xx / 5xx & P99 Latency', '4xx / 5xx 与 P99 延迟')}
                  </CardTitle>
                  <Gauge className='size-4 text-muted-foreground' />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatLatencyUs(telemetry?.p99_latency_us)}
                  </div>
                  <p className='mt-1 text-xs text-muted-foreground tabular-nums'>
                    4xx {displayed4xxRate}% · 5xx {displayed5xxRate}% · P50{' '}
                    {formatLatencyUs(telemetry?.p50_latency_us)}
                  </p>
                </CardContent>
              </Card>
            </div>

            {/* Live Dynamic Site -> NanoWAF -> Real Origin Topology */}
            <TrafficTopology
              sites={sites}
              siteStats={siteStatsMap}
              certs={certs}
              tlsActive={tlsActive}
              dashboard={data}
              recentEvents={recentEvents}
              proxyListen={proxyListen}
              selectedSiteName={selectedSite}
              onSelectSite={(site) =>
                setSelectedSite(site ? site.name : '__all__')
              }
              compact
            />

            {/* Side-by-side Live QPS + Access/Block Trend */}
            <div className='grid grid-cols-1 gap-5 lg:grid-cols-12'>
              <Card className='rounded-xl border-border/70 shadow-2xs lg:col-span-5'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Live QPS (Last 60s)', '实时 QPS（近 60 秒）')}
                  </CardTitle>
                  <CardDescription className='tabular-nums'>
                    {t('Current', '当前')} {analytics?.current_qps ?? 0} req/s ·
                    P95 {formatLatencyUs(telemetry?.p95_latency_us)}
                  </CardDescription>
                </CardHeader>
                <CardContent className='ps-2'>
                  <div className='h-[260px] w-full'>
                    <ResponsiveContainer width='100%' height='100%'>
                      <BarChart
                        data={analytics?.qps_series ?? []}
                        margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                      >
                        <CartesianGrid
                          vertical={false}
                          stroke='var(--border)'
                          strokeOpacity={0.6}
                        />
                        <XAxis
                          dataKey='label'
                          stroke='var(--muted-foreground)'
                          fontSize={11}
                          tickLine={false}
                          axisLine={false}
                          interval={11}
                        />
                        <YAxis
                          stroke='var(--muted-foreground)'
                          fontSize={11}
                          tickLine={false}
                          axisLine={false}
                          allowDecimals={false}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: 'var(--popover)',
                            borderColor: 'var(--border)',
                            borderRadius: '8px',
                            fontSize: '12px',
                            color: 'var(--popover-foreground)',
                          }}
                        />
                        <Bar
                          dataKey='value'
                          name='QPS'
                          fill='currentColor'
                          radius={[3, 3, 0, 0]}
                          className='fill-primary'
                          isAnimationActive={false}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs lg:col-span-7'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Traffic & Mitigations', '访问与拦截趋势')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Per-minute requests, hard blocks, and anti-AI deceptions',
                      '统计窗口内每分钟请求量、硬拦截与反 AI 欺骗趋势'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className='ps-2'>
                  <div className='h-[260px] w-full'>
                    <ResponsiveContainer width='100%' height='100%'>
                      <AreaChart
                        data={analytics?.traffic_series ?? []}
                        margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                      >
                        <CartesianGrid
                          vertical={false}
                          stroke='var(--border)'
                          strokeOpacity={0.6}
                        />
                        <XAxis
                          dataKey='label'
                          stroke='var(--muted-foreground)'
                          fontSize={11}
                          tickLine={false}
                          axisLine={false}
                          minTickGap={24}
                        />
                        <YAxis
                          stroke='var(--muted-foreground)'
                          fontSize={11}
                          tickLine={false}
                          axisLine={false}
                          allowDecimals={false}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: 'var(--popover)',
                            borderColor: 'var(--border)',
                            borderRadius: '8px',
                            fontSize: '12px',
                            color: 'var(--popover-foreground)',
                          }}
                        />
                        <Area
                          type='monotone'
                          dataKey='requests'
                          name={t('Requests', '总请求')}
                          stroke='var(--chart-2)'
                          fill='var(--chart-2)'
                          fillOpacity={0.14}
                          strokeWidth={2}
                          isAnimationActive={false}
                        />
                        <Area
                          type='monotone'
                          dataKey='blocked'
                          name={t('Blocked', '硬拦截')}
                          stroke='var(--destructive)'
                          fill='var(--destructive)'
                          fillOpacity={0.12}
                          strokeWidth={2}
                          isAnimationActive={false}
                        />
                        <Area
                          type='monotone'
                          dataKey='deceived'
                          name={t('Deceived', '反AI欺骗')}
                          stroke='var(--chart-1)'
                          fill='var(--chart-1)'
                          fillOpacity={0.12}
                          strokeWidth={2}
                          isAnimationActive={false}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Bottom Row: Recent Security Events + Layer Hits + Top Attack IPs */}
            <div className='grid grid-cols-1 gap-5 lg:grid-cols-12'>
              <Card className='rounded-xl border-border/70 shadow-2xs lg:col-span-5'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0'>
                  <div>
                    <CardTitle className='text-base'>
                      {t('Recent Security Events', '近期安全事件')}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'Click any entry to inspect attack logs',
                        '点击任意记录直接进入攻击日志剖析'
                      )}
                    </CardDescription>
                  </div>
                  <Button
                    variant='ghost'
                    size='sm'
                    asChild
                    className='h-7 text-xs'
                  >
                    <Link to='/attack'>
                      {t('View All', '全部')} <ArrowRight className='ms-1 size-3' />
                    </Link>
                  </Button>
                </CardHeader>
                <CardContent>
                  {recentEvents.length === 0 ? (
                    <div className='py-10 text-center text-sm text-muted-foreground'>
                      {t('No security events recorded', '暂无安全事件记录')}
                    </div>
                  ) : (
                    <div className='space-y-3'>
                      {recentEvents.map((ev) => (
                        <Link
                          key={ev.request_id}
                          to='/attack'
                          search={{ ip: ev.client_ip }}
                          className='flex items-start justify-between gap-3 rounded-lg px-2 py-1.5 transition-colors hover:bg-muted/50'
                        >
                          <div className='min-w-0 flex-1 space-y-0.5'>
                            <div className='flex items-center gap-2'>
                              <ActionBadge action={ev.action} />
                              <span className='truncate font-mono text-xs font-medium'>
                                {ev.method} {ev.path}
                              </span>
                            </div>
                            <p className='truncate text-xs text-muted-foreground'>
                              {ev.client_ip} · {ev.reason}
                            </p>
                          </div>
                          <div className='shrink-0 text-right tabular-nums'>
                            <div className='font-mono text-xs font-semibold'>
                              {t(`${ev.total_score} pts`, `${ev.total_score} 分`)}
                            </div>
                            <div className='text-[11px] text-muted-foreground'>
                              {formatTimeShort(ev.timestamp)}
                            </div>
                          </div>
                        </Link>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs lg:col-span-3'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('L0–L3 Engine Hits', 'L0–L3 引擎命中')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Cumulative hits across all four layers',
                      '四层语义与反 AI 累计'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <SimpleBarList items={layerItems} barClass='bg-primary' />
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs lg:col-span-4'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Top Attack IPs', '高频攻击源 IP')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Click an IP to filter related attack logs',
                      '点击 IP 过滤相关攻击日志'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <SimpleBarList
                    items={analytics?.top_attack_ips ?? []}
                    barClass='bg-destructive/80'
                    emptyText={t('No attack source IPs', '暂无攻击源 IP')}
                    linkKind='ip'
                  />
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          <TabsContent value='distribution' className='space-y-5'>
            <div className='grid grid-cols-1 gap-5 lg:grid-cols-3'>
              <DonutCard
                title={t('Client OS', '客户端系统')}
                description={t('Operating system distribution', '终端操作系统占比')}
                items={analytics?.client_os ?? []}
              />
              <DonutCard
                title={t('Browsers & Scanners', '浏览器与扫描器')}
                description={t(
                  'Browsers and automated clients',
                  '正常浏览器与自动化工具识别'
                )}
                items={analytics?.client_browsers ?? []}
              />
              <DonutCard
                title={t('HTTP Status Codes', 'HTTP 状态码分布')}
                description={`4xx ${analytics?.error_4xx_rate ?? 0}% · 5xx ${analytics?.error_5xx_rate ?? 0}%`}
                items={analytics?.status_breakdown ?? []}
              />
            </div>

            <div className='grid grid-cols-1 gap-5 lg:grid-cols-2'>
              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Top Sites', '热门防护应用')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Click a site to view its attack logs',
                      '点击应用名称查看对应攻击记录'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <SimpleBarList
                    items={analytics?.top_sites ?? []}
                    barClass='bg-primary'
                    linkKind='site'
                  />
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Top Paths', '热门路径')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Most frequently accessed endpoints and pages',
                      '高频访问接口与页面路径'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <SimpleBarList
                    items={analytics?.top_paths ?? []}
                    barClass='bg-primary'
                  />
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Top Attack Categories', '攻击类型排行')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'L1 semantic engine and anti-AI detections',
                      'AST 语义引擎与反 AI 分类统计'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <SimpleBarList
                    items={analytics?.top_attack_categories ?? []}
                    barClass='bg-muted-foreground'
                    emptyText={t('No attack categories', '暂无攻击分类')}
                  />
                </CardContent>
              </Card>

              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Top Referers', '来源 Referer')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'External and internal traffic referers',
                      '外部与站内引流来源统计'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <SimpleBarList
                    items={analytics?.top_referers ?? []}
                    barClass='bg-muted-foreground'
                    emptyText={t('No referer data', '暂无 Referer 记录')}
                  />
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          <TabsContent value='topology' className='space-y-5'>
            <TrafficTopology
              sites={sites}
              siteStats={siteStatsMap}
              certs={certs}
              tlsActive={tlsActive}
              dashboard={data}
              recentEvents={recentEvents}
              proxyListen={proxyListen}
              selectedSiteName={selectedSite}
              onSelectSite={(site) =>
                setSelectedSite(site ? site.name : '__all__')
              }
            />
          </TabsContent>

          <TabsContent value='posture' className='space-y-5'>
            <SecurityPostureView
              windowMins={Number(windowMins) || 60}
              autoRefresh={autoRefresh}
            />
          </TabsContent>

          <TabsContent value='reports' className='space-y-5'>
            <ReportsView siteNames={siteNames} />
          </TabsContent>
        </Tabs>
      </Main>

      <SecurityWallboardOverlay
        open={wallboardOpen}
        onClose={() => setWallboardOpen(false)}
      />
    </>
  )
}
