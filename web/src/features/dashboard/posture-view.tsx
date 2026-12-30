import { useCallback, useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  Bot,
  FileWarning,
  Gauge,
  Hourglass,
  KeyRound,
  ShieldAlert,
  ShieldBan,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { toast } from 'sonner'
import type { DashboardPostureResponse, RankedItem } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, formatNumber } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { ActionBadge } from '@/components/waf-badges'

function RankCard({
  title,
  description,
  items,
  emptyText,
  mono = true,
}: {
  title: string
  description: string
  items: RankedItem[]
  emptyText?: string
  mono?: boolean
}) {
  const { t } = useI18n()
  const resolvedEmptyText = emptyText ?? t('No records', '暂无记录')
  const max = Math.max(1, ...items.map((x) => x.count))
  return (
    <Card className='rounded-xl border-border/70 shadow-2xs'>
      <CardHeader className='pb-3'>
        <CardTitle className='text-sm font-semibold'>{title}</CardTitle>
        <CardDescription className='text-xs'>{description}</CardDescription>
      </CardHeader>
      <CardContent>
        {items.length === 0 ? (
          <div className='py-10 text-center text-xs text-muted-foreground'>
            {resolvedEmptyText}
          </div>
        ) : (
          <div className='space-y-3'>
            {items.slice(0, 8).map((item) => {
              const pct = Math.max(4, Math.round((item.count / max) * 100))
              return (
                <div key={item.name} className='space-y-1'>
                  <div className='flex items-center justify-between gap-2 text-xs'>
                    <span
                      className={`truncate ${mono ? 'font-mono' : ''}`}
                      title={item.name}
                    >
                      {item.name}
                    </span>
                    <span className='shrink-0 font-mono font-medium tabular-nums'>
                      {formatNumber(item.count)}
                    </span>
                  </div>
                  <div className='h-1.5 w-full overflow-hidden rounded-full bg-muted'>
                    <div
                      className='h-full rounded-full bg-primary/80 transition-all'
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

export function SecurityPostureView({
  windowMins,
  autoRefresh,
}: {
  windowMins: number
  autoRefresh: boolean
}) {
  const { t } = useI18n()
  const [data, setData] = useState<DashboardPostureResponse | null>(null)

  const load = useCallback(async () => {
    try {
      setData(await api.getPosture(windowMins))
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load security posture', '加载安全态势失败')
      )
    }
  }, [windowMins])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (!autoRefresh) return
    const timer = window.setInterval(load, 5000)
    return () => window.clearInterval(timer)
  }, [autoRefresh, load])

  const p = data?.posture

  const dims = [
    {
      label: t('Attack Protection', '攻击防护'),
      value: p?.attack_count ?? 0,
      icon: ShieldAlert,
      to: '/attack' as const,
      color: 'text-red-500',
    },
    {
      label: t('Access Control / JA4', '黑白名单 / JA4'),
      value: p?.acl_count ?? 0,
      icon: ShieldBan,
      to: '/acl' as const,
      color: 'text-orange-500',
    },
    {
      label: t('Rate Limiting', 'CC 频率限制'),
      value: p?.cc_count ?? 0,
      icon: Gauge,
      to: '/cc' as const,
      color: 'text-amber-500',
    },
    {
      label: t('Waiting Room', '等候室排队'),
      value: p?.waiting_room_count ?? 0,
      icon: Hourglass,
      to: '/cc' as const,
      color: 'text-sky-500',
    },
    {
      label: t('CAPTCHA', '人机验证'),
      value: p?.captcha_count ?? 0,
      icon: Bot,
      to: '/captcha' as const,
      color: 'text-indigo-500',
    },
    {
      label: t('Authentication', '身份认证'),
      value: p?.auth_count ?? 0,
      icon: KeyRound,
      to: '/auth-guard' as const,
      color: 'text-violet-500',
    },
    {
      label: t('Anti-Tamper', '网页防篡改'),
      value: p?.tamper_count ?? 0,
      icon: FileWarning,
      to: '/sites' as const,
      color: 'text-rose-500',
    },
  ]

  const series = p?.series ?? []

  return (
    <div className='space-y-5'>
      {/* 7-Dimension Defense Strip (All commercial dimensions unlocked free) */}
      <div className='grid gap-3 sm:grid-cols-2 md:grid-cols-4 xl:grid-cols-7'>
        {dims.map((d) => {
          const Icon = d.icon
          return (
            <Link key={d.label} to={d.to}>
              <Card className='rounded-xl border-border/70 shadow-2xs transition-colors hover:border-foreground/30'>
                <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-1.5'>
                  <CardTitle className='text-xs font-medium text-muted-foreground'>
                    {d.label}
                  </CardTitle>
                  <Icon className={`size-4 ${d.color}`} />
                </CardHeader>
                <CardContent>
                  <div className='text-2xl font-bold tabular-nums'>
                    {formatNumber(d.value)}
                  </div>
                </CardContent>
              </Card>
            </Link>
          )
        })}
      </div>

      {/* Multi-Dimension Security Trends */}
      <div className='grid grid-cols-1 gap-5 lg:grid-cols-2'>
        <Card className='rounded-xl border-border/70 shadow-2xs'>
          <CardHeader className='pb-2'>
            <CardTitle className='text-sm font-semibold'>
              {t(
                'Attack Protection & Access Control Trends',
                '攻击防护 & 黑白名单趋势'
              )}
            </CardTitle>
            <CardDescription className='text-xs'>
              {t(
                'Semantic attack blocks, ACL rules, and JA4 fingerprint hits',
                '语义攻击拦截与黑白名单 / JA4 指纹命中走势'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className='h-64 pt-2'>
            <ResponsiveContainer width='100%' height='100%'>
              <AreaChart data={series}>
                <CartesianGrid
                  strokeDasharray='3 3'
                  vertical={false}
                  className='stroke-border/60'
                />
                <XAxis
                  dataKey='label'
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={24}
                />
                <YAxis fontSize={11} tickLine={false} axisLine={false} width={32} />
                <Tooltip />
                <Area
                  type='monotone'
                  dataKey='attack'
                  name={t('Semantic Attacks', '语义攻击')}
                  stroke='#ef4444'
                  fill='#ef4444'
                  fillOpacity={0.14}
                  strokeWidth={2}
                />
                <Area
                  type='monotone'
                  dataKey='acl'
                  name={t('ACL / JA4', '黑白名单/JA4')}
                  stroke='#f97316'
                  fill='#f97316'
                  fillOpacity={0.12}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className='rounded-xl border-border/70 shadow-2xs'>
          <CardHeader className='pb-2'>
            <CardTitle className='text-sm font-semibold'>
              {t(
                'Rate Limit, CAPTCHA, Waiting Room, Auth & Anti-Tamper Trends',
                'CC 限频 / 人机验证 / 等候室 / 认证 & 防篡改趋势'
              )}
            </CardTitle>
            <CardDescription className='text-xs'>
              {t(
                'Trigger volume across edge defense modules',
                '全维度边缘防线触发曲线'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className='h-64 pt-2'>
            <ResponsiveContainer width='100%' height='100%'>
              <AreaChart data={series}>
                <CartesianGrid
                  strokeDasharray='3 3'
                  vertical={false}
                  className='stroke-border/60'
                />
                <XAxis
                  dataKey='label'
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={24}
                />
                <YAxis fontSize={11} tickLine={false} axisLine={false} width={32} />
                <Tooltip />
                <Area
                  type='monotone'
                  dataKey='cc'
                  name={t('Rate Limiting', 'CC 限频')}
                  stroke='#eab308'
                  fill='#eab308'
                  fillOpacity={0.12}
                  strokeWidth={2}
                />
                <Area
                  type='monotone'
                  dataKey='captcha'
                  name={t('CAPTCHA', '人机验证')}
                  stroke='#6366f1'
                  fill='#6366f1'
                  fillOpacity={0.12}
                  strokeWidth={2}
                />
                <Area
                  type='monotone'
                  dataKey='waiting_room'
                  name={t('Waiting Room', '等候室')}
                  stroke='#0ea5e9'
                  fill='#0ea5e9'
                  fillOpacity={0.12}
                  strokeWidth={2}
                />
                <Area
                  type='monotone'
                  dataKey='auth'
                  name={t('Authentication', '身份认证')}
                  stroke='#8b5cf6'
                  fill='#8b5cf6'
                  fillOpacity={0.1}
                  strokeWidth={1.8}
                />
                <Area
                  type='monotone'
                  dataKey='tamper'
                  name={t('Anti-Tamper', '防篡改')}
                  stroke='#f43f5e'
                  fill='#f43f5e'
                  fillOpacity={0.12}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      {/* Attack Distributions & Top Targets */}
      <div className='grid grid-cols-1 gap-5 md:grid-cols-2 xl:grid-cols-4'>
        <RankCard
          title={t('Web Attack Distribution', 'Web 攻击分布')}
          description={t(
            'Breakdown by semantic engine and virtual patches',
            '按语义引擎与虚拟补丁命中分类'
          )}
          items={p?.web_attack_distribution ?? []}
          mono={false}
        />
        <RankCard
          title={t('ACL & Fingerprint Hits', '黑白名单与指纹命中')}
          description={t(
            'Custom rules, IP blocklists, and JA4 fingerprints',
            '自定义规则、IP 黑名单与 JA4 指纹'
          )}
          items={p?.acl_rule_distribution ?? []}
        />
        <RankCard
          title={t('Top Targeted Paths', '受攻击页面 Top')}
          description={t(
            'Most frequently probed and attacked URL paths',
            '最常被探测与攻击的 URL 路径'
          )}
          items={p?.top_attack_pages ?? []}
        />
        <RankCard
          title={t('Top Targeted Sites', '受攻击域名 / 应用 Top')}
          description={t(
            'Attack concentration by host and site',
            '按 Host 与应用统计攻击集中度'
          )}
          items={p?.top_attack_domains ?? []}
        />
      </div>

      {/* Realtime Events Feed + Attack Source IPs */}
      <div className='grid grid-cols-1 gap-5 lg:grid-cols-12'>
        <Card className='rounded-xl border-border/70 shadow-2xs lg:col-span-8'>
          <CardHeader className='flex flex-row items-center justify-between pb-3'>
            <div>
              <CardTitle className='text-sm font-semibold'>
                {t('Real-Time Security Events', '实时安全事件')}
              </CardTitle>
              <CardDescription className='text-xs'>
                {t(
                  'Live stream of blocks, challenges, deceptions, and anti-tamper hits',
                  '最新拦截、挑战、欺骗与防篡改处置流'
                )}
              </CardDescription>
            </div>
            <Link
              to='/attack'
              className='text-xs text-muted-foreground hover:text-foreground'
            >
              {t('View full logs →', '查看完整日志 →')}
            </Link>
          </CardHeader>
          <CardContent>
            {(p?.realtime_events ?? []).length === 0 ? (
              <div className='py-12 text-center text-xs text-muted-foreground'>
                {t('No security events recorded', '暂无安全拦截事件')}
              </div>
            ) : (
              <div className='divide-y divide-border/60'>
                {(p?.realtime_events ?? []).slice(0, 10).map((ev) => (
                  <div
                    key={ev.request_id}
                    className='flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs'
                  >
                    <div className='flex min-w-0 items-center gap-2'>
                      <ActionBadge action={ev.action} />
                      <span className='font-mono font-medium'>
                        {ev.client_ip}
                      </span>
                      <Badge variant='outline' className='font-mono text-[11px]'>
                        {ev.method}
                      </Badge>
                      <span
                        className='max-w-md truncate font-mono text-muted-foreground'
                        title={ev.path}
                      >
                        {ev.path}
                      </span>
                    </div>
                    <div className='flex items-center gap-2 text-muted-foreground'>
                      <span className='max-w-[200px] truncate font-mono text-[11px]'>
                        {ev.reason}
                      </span>
                      <span className='font-mono text-[11px] tabular-nums'>
                        {formatDateTimeFull(ev.timestamp)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <div className='lg:col-span-4'>
          <RankCard
            title={t('Top Attack Source IPs', '攻击源 IP 排行')}
            description={t(
              'Ranked by total attack and block hits',
              '按攻击与拦截总次数排序'
            )}
            items={p?.top_attack_ips ?? []}
          />
        </div>
      </div>
    </div>
  )
}
