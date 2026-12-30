import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  Maximize2,
  Minimize2,
  Moon,
  ShieldAlert,
  Sun,
  X,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { DashboardPostureResponse } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, formatNumber } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { LanguageSwitch } from '@/components/language-switch'
import { NanoWafLogo } from '@/components/nanowaf-logo'
import { ActionBadge } from '@/components/waf-badges'

export function SecurityWallboardOverlay({
  open,
  onClose,
  defaultTitle,
}: {
  open: boolean
  onClose: () => void
  defaultTitle?: string
}) {
  const { locale, t } = useI18n()
  const [customTitle, setCustomTitle] = useState<string | null>(
    defaultTitle ?? null
  )
  const title =
    customTitle ??
    t('NanoWAF Live Security Wallboard', 'NanoWAF 实时安全防护大屏')
  const [editingTitle, setEditingTitle] = useState(false)
  const [dark, setDark] = useState(true)
  const [isFullscreen, setIsFullscreen] = useState(false)
  const [data, setData] = useState<DashboardPostureResponse | null>(null)
  const [nowText, setNowText] = useState(() =>
    new Date().toLocaleString(locale === 'zh' ? 'zh-CN' : 'en-US')
  )

  const load = useCallback(async () => {
    try {
      setData(await api.getPosture(60))
    } catch {
      // Keep previous frame cleanly on transient poll errors
    }
  }, [])

  useEffect(() => {
    if (!open) return
    load()
    const poll = window.setInterval(load, 2000)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !document.fullscreenElement) onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearInterval(poll)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, load, onClose])

  useEffect(() => {
    if (!open) return
    const intlLocale = locale === 'zh' ? 'zh-CN' : 'en-US'
    setNowText(new Date().toLocaleString(intlLocale))
    const clock = window.setInterval(
      () => setNowText(new Date().toLocaleString(intlLocale)),
      1000
    )
    return () => window.clearInterval(clock)
  }, [open, locale])

  if (!open) return null

  const toggleFullscreen = async () => {
    try {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen()
        setIsFullscreen(true)
      } else {
        await document.exitFullscreen()
        setIsFullscreen(false)
      }
    } catch {
      // Ignore if fullscreen blocked
    }
  }

  const p = data?.posture
  const shellClass = dark
    ? 'bg-zinc-950 text-zinc-50'
    : 'bg-zinc-50 text-zinc-950'
  const cardClass = dark
    ? 'rounded-xl border border-zinc-800 bg-zinc-900/75 p-4'
    : 'rounded-xl border border-zinc-200 bg-white p-4 shadow-2xs'
  const mutedClass = dark ? 'text-zinc-400' : 'text-zinc-500'

  const dims = [
    { label: t('Attack Protection', '攻击防护'), val: p?.attack_count ?? 0 },
    { label: t('ACL / JA4', '黑白名单/JA4'), val: p?.acl_count ?? 0 },
    { label: t('Rate Limiting', 'CC 限频'), val: p?.cc_count ?? 0 },
    { label: t('Waiting Room', '等候室'), val: p?.waiting_room_count ?? 0 },
    { label: t('CAPTCHA', '人机验证'), val: p?.captcha_count ?? 0 },
    { label: t('Authentication', '身份认证'), val: p?.auth_count ?? 0 },
    { label: t('Anti-Tamper', '防篡改'), val: p?.tamper_count ?? 0 },
  ]

  return (
    <div
      className={`fixed inset-0 z-50 flex flex-col overflow-auto p-5 ${shellClass}`}
    >
      {/* Wallboard Top Bar */}
      <div className='mb-5 flex flex-wrap items-center justify-between gap-3 border-b border-current/10 pb-4'>
        <div className='flex items-center gap-3'>
          <NanoWafLogo className='size-8' />
          {editingTitle ? (
            <Input
              value={title}
              autoFocus
              onChange={(e) => setCustomTitle(e.target.value)}
              onBlur={() => setEditingTitle(false)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') setEditingTitle(false)
              }}
              className='h-8 w-80 bg-transparent text-lg font-bold'
            />
          ) : (
            <button
              type='button'
              onClick={() => setEditingTitle(true)}
              title={t('Click to customize wallboard title', '点击自定义大屏标题')}
              className='text-left text-xl font-bold tracking-tight hover:opacity-80'
            >
              {title}
            </button>
          )}
          <Badge className='bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/20'>
            LIVE · 2s
          </Badge>
        </div>

        <div className='flex items-center gap-2'>
          <span className={`font-mono text-xs tabular-nums ${mutedClass}`}>
            {nowText}
          </span>
          <LanguageSwitch className='border border-current/15 bg-transparent text-current opacity-85 hover:bg-current/10 hover:text-current hover:opacity-100' />
          <Button
            variant='outline'
            size='icon'
            className='size-8 bg-transparent'
            onClick={() => setDark((d) => !d)}
            title={t(
              'Toggle dark / light wallboard theme',
              '切换深色 / 浅色大屏主题'
            )}
          >
            {dark ? <Sun className='size-4' /> : <Moon className='size-4' />}
          </Button>
          <Button
            variant='outline'
            size='icon'
            className='size-8 bg-transparent'
            onClick={toggleFullscreen}
            title={t('Toggle fullscreen', '全屏展示')}
          >
            {isFullscreen ? (
              <Minimize2 className='size-4' />
            ) : (
              <Maximize2 className='size-4' />
            )}
          </Button>
          <Button
            variant='outline'
            size='sm'
            className='h-8 gap-1 bg-transparent text-xs'
            onClick={() => {
              if (document.fullscreenElement) {
                void document.exitFullscreen()
              }
              onClose()
            }}
          >
            <X className='size-3.5' />
            {t('Exit Wallboard', '退出大屏')}
          </Button>
        </div>
      </div>

      {/* Top KPI Row */}
      <div className='mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5'>
        <div className={cardClass}>
          <div className={`text-xs ${mutedClass}`}>{t('Live QPS', '实时 QPS')}</div>
          <div className='mt-1 flex items-baseline gap-2 text-3xl font-bold text-orange-500 tabular-nums'>
            {formatNumber(data?.current_qps ?? 0)}
            <span className={`text-xs font-normal ${mutedClass}`}>req/s</span>
          </div>
        </div>
        <div className={cardClass}>
          <div className={`text-xs ${mutedClass}`}>
            {t('Total Requests', '总访问请求')}
          </div>
          <div className='mt-1 text-3xl font-bold tabular-nums'>
            {formatNumber(data?.access_total ?? 0)}
          </div>
        </div>
        <div className={cardClass}>
          <div className={`text-xs ${mutedClass}`}>
            {t('Total Blocked', '总拦截次数')}
          </div>
          <div className='mt-1 text-3xl font-bold text-red-500 tabular-nums'>
            {formatNumber(data?.blocked_total ?? 0)}
          </div>
        </div>
        <div className={cardClass}>
          <div className={`text-xs ${mutedClass}`}>
            {t('Deceived & Traps', '反 AI 欺骗与蜜罐')}
          </div>
          <div className='mt-1 text-3xl font-bold text-amber-500 tabular-nums'>
            {formatNumber(data?.deceived_total ?? 0)}
          </div>
        </div>
        <div className={cardClass}>
          <div className={`text-xs ${mutedClass}`}>
            {t('Visitors / Attack IPs', '独立访客 / 攻击 IP')}
          </div>
          <div className='mt-1 text-3xl font-bold tabular-nums'>
            {formatNumber(data?.visitor_ips ?? 0)}{' '}
            <span className='text-lg text-red-500'>
              / {formatNumber(data?.attack_ips ?? 0)}
            </span>
          </div>
        </div>
      </div>

      {/* 7-Dim Strip */}
      <div className='mb-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-7'>
        {dims.map((d) => (
          <div key={d.label} className={`${cardClass} py-3 text-center`}>
            <div className={`text-[11px] ${mutedClass}`}>{d.label}</div>
            <div className='mt-1 text-xl font-bold tabular-nums'>
              {formatNumber(d.val)}
            </div>
          </div>
        ))}
      </div>

      {/* Main Charts & Live Stream */}
      <div className='grid flex-1 grid-cols-1 gap-4 lg:grid-cols-12'>
        <div className={`${cardClass} flex flex-col lg:col-span-5`}>
          <div className='mb-2 flex items-center gap-2 text-sm font-semibold'>
            <Activity className='size-4 text-orange-500' />
            {t('Live QPS Pulse (60s)', '实时 QPS 脉搏（60s）')}
          </div>
          <div className='min-h-[220px] flex-1'>
            <ResponsiveContainer width='100%' height='100%'>
              <AreaChart data={data?.qps_series ?? []}>
                <XAxis
                  dataKey='label'
                  fontSize={10}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={20}
                />
                <YAxis fontSize={10} tickLine={false} axisLine={false} width={28} />
                <Tooltip />
                <Area
                  type='monotone'
                  dataKey='value'
                  name='QPS'
                  stroke='#ea580c'
                  fill='#ea580c'
                  fillOpacity={0.22}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className={`${cardClass} flex flex-col lg:col-span-4`}>
          <div className='mb-3 flex items-center gap-2 text-sm font-semibold'>
            <ShieldAlert className='size-4 text-red-500' />
            {t('Live Mitigation Feed', '实时拦截事件流')}
          </div>
          <div className='flex-1 space-y-2 overflow-y-auto pr-1'>
            {(p?.realtime_events ?? []).length === 0 ? (
              <div className={`py-10 text-center text-xs ${mutedClass}`}>
                {t(
                  'All clear — no active attack events',
                  '当前安全运行中，暂无攻击事件'
                )}
              </div>
            ) : (
              (p?.realtime_events ?? []).slice(0, 12).map((ev) => (
                <div
                  key={ev.request_id}
                  className='flex items-center justify-between gap-2 rounded-lg border border-current/10 px-2.5 py-2 text-xs'
                >
                  <div className='min-w-0 flex-1'>
                    <div className='flex items-center gap-1.5'>
                      <ActionBadge action={ev.action} />
                      <span className='font-mono font-medium'>
                        {ev.client_ip}
                      </span>
                      <span className={`truncate font-mono ${mutedClass}`}>
                        {ev.path}
                      </span>
                    </div>
                    <div className={`mt-0.5 truncate font-mono text-[11px] ${mutedClass}`}>
                      {ev.reason}
                    </div>
                  </div>
                  <span className={`shrink-0 font-mono text-[10px] ${mutedClass}`}>
                    {formatDateTimeFull(ev.timestamp).slice(11)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className={`${cardClass} flex flex-col gap-4 lg:col-span-3`}>
          <div>
            <div className='mb-2 text-sm font-semibold'>
              {t('Top Attack IPs', 'Top 攻击源 IP')}
            </div>
            <div className='space-y-1.5 text-xs'>
              {(p?.top_attack_ips ?? []).slice(0, 6).map((ip, idx) => (
                <div key={ip.name} className='flex items-center justify-between'>
                  <span className='font-mono'>
                    <span className={`me-1.5 ${mutedClass}`}>#{idx + 1}</span>
                    {ip.name}
                  </span>
                  <span className='font-mono font-semibold text-red-500 tabular-nums'>
                    {formatNumber(ip.count)}
                  </span>
                </div>
              ))}
              {(p?.top_attack_ips ?? []).length === 0 && (
                <div className={`text-xs ${mutedClass}`}>
                  {t('No attack sources', '暂无攻击源')}
                </div>
              )}
            </div>
          </div>

          <div className='border-t border-current/10 pt-3'>
            <div className='mb-2 text-sm font-semibold'>
              {t('Top Attack Types', 'Top 攻击类型')}
            </div>
            <div className='space-y-1.5 text-xs'>
              {(p?.web_attack_distribution ?? []).slice(0, 6).map((c) => (
                <div key={c.name} className='flex items-center justify-between'>
                  <span className='truncate'>{c.name}</span>
                  <span className='font-mono font-semibold tabular-nums'>
                    {formatNumber(c.count)}
                  </span>
                </div>
              ))}
              {(p?.web_attack_distribution ?? []).length === 0 && (
                <div className={`text-xs ${mutedClass}`}>
                  {t('No records', '暂无记录')}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
