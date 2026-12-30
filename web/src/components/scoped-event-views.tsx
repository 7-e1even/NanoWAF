import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import {
  ArrowUpRight,
  Ban,
  ChevronLeft,
  ChevronRight,
  Clock,
  Eye,
  Filter,
  Fingerprint,
  Layers,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from 'lucide-react'
import { toast } from 'sonner'
import type { EventGroupSummary, EventScope, SecurityEvent } from '@/types/api'
import { api } from '@/lib/api'
import { formatLatencyUs, formatTimeShort, makeId } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ActionBadge } from '@/components/waf-badges'
import { EventInspectorSheet } from '@/features/events/event-inspector-sheet'

function formatDuration(secs: number, isZh: boolean): string {
  if (!secs || secs <= 0) return isZh ? '< 1 秒' : '< 1s'
  if (secs < 60) return isZh ? `${secs} 秒` : `${secs}s`
  const mins = Math.floor(secs / 60)
  const rem = secs % 60
  if (mins < 60) {
    if (isZh) return rem > 0 ? `${mins} 分 ${rem} 秒` : `${mins} 分钟`
    return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`
  }
  const hrs = Math.floor(mins / 60)
  const remMins = mins % 60
  if (isZh) return remMins > 0 ? `${hrs} 小时 ${remMins} 分` : `${hrs} 小时`
  return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`
}

interface ScopedEventsPanelProps {
  scope: EventScope
  defaultView?: 'events' | 'logs'
  eventTabLabel?: string
  logTabLabel?: string
  initialSite?: string
  initialIp?: string
  showActionPills?: boolean
  toolbarRight?: ReactNode
  emptyEventsText?: string
  emptyLogsText?: string
  emptyAction?: ReactNode
  refreshNonce?: number
}

export function ScopedEventsPanel({
  scope,
  defaultView = 'events',
  eventTabLabel,
  logTabLabel,
  initialSite,
  initialIp,
  showActionPills = true,
  toolbarRight,
  emptyEventsText,
  emptyLogsText,
  emptyAction,
  refreshNonce = 0,
}: ScopedEventsPanelProps) {
  const { isZh, t } = useI18n()
  const resolvedEventTabLabel = eventTabLabel ?? t('Attack Events', '攻击事件')
  const resolvedLogTabLabel = logTabLabel ?? t('Attack Logs', '攻击日志')
  const resolvedEmptyEventsText =
    emptyEventsText ??
    t('No aggregated events in the current window', '当前时间窗口内暂无聚合事件')
  const resolvedEmptyLogsText =
    emptyLogsText ??
    t('No logs matching the current filters', '当前筛选条件下暂无日志记录')

  const actionPills = [
    { value: 'all', label: t('All Actions', '全部动作') },
    { value: 'block', label: t('Blocked', '硬拦截') },
    { value: 'deceive', label: t('Deceived', '反AI欺骗') },
    { value: 'challenge', label: t('Challenged', '人机验证') },
    { value: 'monitor', label: t('Monitored', '仅观察') },
  ]

  const [view, setView] = useState<'events' | 'logs'>(
    initialSite || initialIp ? 'logs' : defaultView
  )

  // Immediate draft inputs -> debounced applied filters (zero-flicker typing)
  const [draft, setDraft] = useState({
    ip: initialIp || '',
    path: '',
    site: initialSite || '',
    category: '',
  })
  const [action, setAction] = useState('all')
  const [applied, setApplied] = useState(draft)

  const pageSize = 20

  // Aggregated Event Groups state
  const [groupPage, setGroupPage] = useState(1)
  const [groupTotal, setGroupTotal] = useState(0)
  const [groups, setGroups] = useState<EventGroupSummary[]>([])
  const [fetchingGroups, setFetchingGroups] = useState(false)
  const [groupsLoadedOnce, setGroupsLoadedOnce] = useState(false)

  // Detailed Logs state
  const [logPage, setLogPage] = useState(1)
  const [logTotal, setLogTotal] = useState(0)
  const [logs, setLogs] = useState<SecurityEvent[]>([])
  const [fetchingLogs, setFetchingLogs] = useState(false)
  const [logsLoadedOnce, setLogsLoadedOnce] = useState(false)

  // Sync URL query params if parent route changes
  useEffect(() => {
    if (initialSite !== undefined || initialIp !== undefined) {
      const next = {
        ip: initialIp || '',
        path: '',
        site: initialSite || '',
        category: '',
      }
      setDraft(next)
      setApplied(next)
      setView('logs')
      setLogPage(1)
      setGroupPage(1)
    }
  }, [initialSite, initialIp])

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setApplied((prev) => {
        if (
          prev.ip === draft.ip &&
          prev.path === draft.path &&
          prev.site === draft.site &&
          prev.category === draft.category
        ) {
          return prev
        }
        setLogPage(1)
        setGroupPage(1)
        return draft
      })
    }, 280)
    return () => window.clearTimeout(timer)
  }, [draft])

  // Continuous Inspector Sheet state
  const [selectedIdx, setSelectedIdx] = useState<number>(-1)
  const [detailedEvent, setDetailedEvent] = useState<SecurityEvent | null>(null)

  // Quick IP block confirm dialog
  const [blockIpTarget, setBlockIpTarget] = useState<{
    ip: string
    path?: string
  } | null>(null)
  const [blockingIp, setBlockingIp] = useState(false)

  const loadGroups = useCallback(async () => {
    setFetchingGroups(true)
    try {
      const res = await api.getEventGroups({
        page: groupPage,
        page_size: pageSize,
        ip: applied.ip.trim() || undefined,
        site: applied.site.trim() || undefined,
        scope,
      })
      setGroups(res.items || [])
      setGroupTotal(res.total || 0)
      setGroupsLoadedOnce(true)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load event groups', '加载事件聚合失败')
      )
    } finally {
      setFetchingGroups(false)
    }
  }, [groupPage, applied.ip, applied.site, scope])

  const loadLogs = useCallback(async () => {
    setFetchingLogs(true)
    try {
      const res = await api.getEvents({
        page: logPage,
        page_size: pageSize,
        ip: applied.ip.trim() || undefined,
        path: applied.path.trim() || undefined,
        site: applied.site.trim() || undefined,
        action,
        category: applied.category.trim() || undefined,
        scope,
      })
      setLogs(res.items || [])
      setLogTotal(res.total || 0)
      setLogsLoadedOnce(true)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load logs', '加载日志失败')
      )
    } finally {
      setFetchingLogs(false)
    }
  }, [logPage, applied, action, scope])

  useEffect(() => {
    if (view === 'events') {
      loadGroups()
    } else {
      loadLogs()
    }
  }, [view, loadGroups, loadLogs, refreshNonce])

  const openLogIndex = useCallback(
    async (idx: number) => {
      if (idx < 0 || idx >= logs.length) return
      const row = logs[idx]
      setSelectedIdx(idx)
      setDetailedEvent(row)
      try {
        const fresh = await api.getEventDetail(row.request_id)
        setDetailedEvent((cur) =>
          cur?.request_id === row.request_id ? fresh : cur
        )
      } catch {
        // keep row data
      }
    },
    [logs]
  )

  const handleDrillIntoGroup = (g: EventGroupSummary) => {
    const next = {
      ip: g.client_ip,
      path: '',
      site: g.route_name && g.route_name !== 'default' ? g.route_name : '',
      category: '',
    }
    setDraft(next)
    setApplied(next)
    setAction('all')
    setLogPage(1)
    setView('logs')
  }

  const handleConfirmBlockIp = async () => {
    if (!blockIpTarget) return
    setBlockingIp(true)
    try {
      const ip = blockIpTarget.ip
      const cidr = ip.includes('/')
        ? ip
        : ip.includes(':')
          ? `${ip}/128`
          : `${ip}/32`
      await api.upsertIpEntry({
        id: makeId('deny'),
        cidr,
        list_type: 'deny',
        comment: blockIpTarget.path
          ? t(
              `Blocked from log (${blockIpTarget.path})`,
              `拉黑自日志 (${blockIpTarget.path})`
            )
          : t('Blocked from events list', '拉黑自事件列表'),
        enabled: true,
        created_at: new Date().toISOString(),
      })
      toast.success(
        t(`Added ${cidr} to IP blocklist`, `已将 ${cidr} 加入 IP 黑名单`)
      )
      setBlockIpTarget(null)
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to block IP', '拉黑失败')
      )
    } finally {
      setBlockingIp(false)
    }
  }

  const handleQuickAllowIp = async (ip: string) => {
    try {
      const res = await api.unbanAndAllow({
        client_ip: ip,
        comment: t('Allowlisted from events table', '从事件列表快捷加白'),
      })
      toast.success(
        t(`Added ${res.cidr} to IP allowlist`, `已将 ${res.cidr} 加入白名单并解除封禁`)
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to allowlist IP', '加入白名单失败')
      )
    }
  }

  const handleQuickUnbanIp = async (ip: string) => {
    try {
      await api.unbanEntry(ip)
      toast.success(t(`Released any active bans for ${ip}`, `已解除 ${ip} 的封禁/隔离状态`))
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to unban IP', '解封失败')
      )
    }
  }

  const renderIpContextCell = (ip: string, path?: string) => (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type='button'
          onClick={(e) => e.stopPropagation()}
          className='text-left font-mono text-xs font-medium text-foreground underline-offset-4 hover:text-teal-600 hover:underline dark:hover:text-teal-400'
          title={t('Click for quick IP actions', '点击快捷操作此 IP')}
        >
          {ip}
        </button>
      </PopoverTrigger>
      <PopoverContent
        align='start'
        className='w-44 p-1.5'
        onClick={(e) => e.stopPropagation()}
      >
        <div className='border-b border-border/50 px-2 py-1 font-mono text-[11px] text-muted-foreground'>
          {ip}
        </div>
        <div className='mt-1 space-y-0.5'>
          <button
            type='button'
            onClick={() => setBlockIpTarget({ ip, path })}
            className='flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-destructive hover:bg-destructive/10'
          >
            <Ban className='size-3.5' />
            {t('Add to Blocklist', '加入 IP 黑名单')}
          </button>
          <button
            type='button'
            onClick={() => handleQuickAllowIp(ip)}
            className='flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-emerald-700 hover:bg-emerald-500/10 dark:text-emerald-400'
          >
            <ShieldCheck className='size-3.5' />
            {t('Add to Allowlist', '加入 IP 白名单')}
          </button>
          <button
            type='button'
            onClick={() => handleQuickUnbanIp(ip)}
            className='flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-foreground hover:bg-muted'
          >
            <Unlock className='size-3.5' />
            {t('Unban / Release', '解除封禁 / 隔离')}
          </button>
          <button
            type='button'
            onClick={() => {
              const next = { ip, path: '', site: '', category: '' }
              setDraft(next)
              setApplied(next)
              setView('logs')
              setLogPage(1)
            }}
            className='flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-foreground hover:bg-muted'
          >
            <Filter className='size-3.5' />
            {t('Filter IP Logs', '仅看该 IP 日志')}
          </button>
        </div>
      </PopoverContent>
    </Popover>
  )

  const hasFilters = Boolean(
    draft.ip ||
      draft.path ||
      draft.site ||
      draft.category ||
      action !== 'all'
  )

  const resetFilters = () => {
    const empty = { ip: '', path: '', site: '', category: '' }
    setDraft(empty)
    setApplied(empty)
    setAction('all')
    setLogPage(1)
    setGroupPage(1)
  }

  const isFetching = view === 'events' ? fetchingGroups : fetchingLogs
  const totalPages = Math.max(
    1,
    Math.ceil((view === 'events' ? groupTotal : logTotal) / pageSize)
  )
  const currentPage = view === 'events' ? groupPage : logPage
  const currentTotal = view === 'events' ? groupTotal : logTotal

  return (
    <div className='rounded-xl border border-border/70 bg-card shadow-2xs'>
      {/* Card Top Toolbar: View Switcher + Right Config Actions */}
      <div className='flex flex-wrap items-center justify-between gap-3 border-b border-border/60 px-5 py-4'>
        <div className='inline-flex items-center rounded-lg bg-muted p-1 text-sm'>
          <button
            type='button'
            onClick={() => setView('events')}
            className={`inline-flex h-8 items-center gap-1.5 rounded-md px-3.5 text-xs font-medium transition-all ${
              view === 'events'
                ? 'bg-background text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            <Layers className='size-3.5' />
            {resolvedEventTabLabel}
            {groupsLoadedOnce && (
              <span className='ms-0.5 font-mono text-[11px] text-muted-foreground tabular-nums'>
                {groupTotal}
              </span>
            )}
          </button>
          <button
            type='button'
            onClick={() => setView('logs')}
            className={`inline-flex h-8 items-center gap-1.5 rounded-md px-3.5 text-xs font-medium transition-all ${
              view === 'logs'
                ? 'bg-background text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            <ShieldAlert className='size-3.5' />
            {resolvedLogTabLabel}
            {logsLoadedOnce && (
              <span className='ms-0.5 font-mono text-[11px] text-muted-foreground tabular-nums'>
                {logTotal}
              </span>
            )}
          </button>
        </div>

        <div className='flex flex-wrap items-center gap-2'>
          {toolbarRight}
          <Button
            variant='outline'
            size='sm'
            className='h-8 gap-1.5 text-xs'
            onClick={() => (view === 'events' ? loadGroups() : loadLogs())}
            disabled={isFetching}
          >
            <RefreshCw
              className={`size-3.5 ${isFetching ? 'animate-spin' : ''}`}
            />
            {t('Refresh', '刷新')}
          </Button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className='space-y-3 border-b border-border/50 bg-muted/20 px-5 py-3.5'>
        {view === 'logs' && showActionPills && (
          <div className='flex flex-wrap items-center gap-1.5'>
            {actionPills.map((pill) => {
              const active = action === pill.value
              return (
                <button
                  key={pill.value}
                  type='button'
                  onClick={() => {
                    setAction(pill.value)
                    setLogPage(1)
                  }}
                  className={`h-7 rounded-md border px-2.5 text-xs transition-colors ${
                    active
                      ? 'border-foreground/30 bg-background font-medium text-foreground shadow-2xs'
                      : 'border-transparent bg-transparent text-muted-foreground hover:bg-background/70 hover:text-foreground'
                  }`}
                >
                  {pill.label}
                </button>
              )
            })}
            {hasFilters && (
              <Button
                variant='ghost'
                size='sm'
                onClick={resetFilters}
                className='ms-auto h-7 gap-1 px-2 text-xs text-muted-foreground'
              >
                <RotateCcw className='size-3' />
                {t('Reset Filters', '重置筛选')}
              </Button>
            )}
          </div>
        )}

        <div className='flex flex-wrap items-center gap-2.5'>
          <Input
            value={draft.ip}
            onChange={(e) => setDraft((d) => ({ ...d, ip: e.target.value }))}
            placeholder={t('Filter source IP...', '源 IP 过滤...')}
            className='h-8 w-40 bg-background font-mono text-xs sm:w-44'
          />
          <Input
            value={draft.site}
            onChange={(e) => setDraft((d) => ({ ...d, site: e.target.value }))}
            placeholder={t('Site name...', '防护应用名称...')}
            className='h-8 w-40 bg-background text-xs sm:w-44'
          />
          {view === 'logs' && (
            <>
              <Input
                value={draft.path}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, path: e.target.value }))
                }
                placeholder={t('Request path / URL...', '请求路径 / URL...')}
                className='h-8 w-44 bg-background font-mono text-xs sm:w-56'
              />
              <Input
                value={draft.category}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, category: e.target.value }))
                }
                placeholder={t('Rule ID / category...', '规则 ID / 类型...')}
                className='h-8 w-40 bg-background font-mono text-xs sm:w-44'
              />
            </>
          )}
          {view === 'events' && hasFilters && (
            <Button
              variant='ghost'
              size='sm'
              onClick={resetFilters}
              className='h-8 gap-1 px-2 text-xs text-muted-foreground'
            >
              <RotateCcw className='size-3' />
              {t('Reset', '重置')}
            </Button>
          )}
        </div>
      </div>

      {/* Table Body — Stale-While-Revalidate (never blanks while filtering) */}
      <div
        className={`transition-opacity duration-150 ${
          isFetching && (groupsLoadedOnce || logsLoadedOnce)
            ? 'opacity-70'
            : 'opacity-100'
        }`}
      >
        {view === 'events' ? (
          <Table>
            <TableHeader>
              <TableRow className='bg-muted/30 hover:bg-muted/30'>
                <TableHead className='ps-5'>{t('Source IP', '源 IP')}</TableHead>
                <TableHead>{t('Target Site', '目标应用')}</TableHead>
                <TableHead>{t('Attack Type', '攻击类型')}</TableHead>
                <TableHead>{t('Hits / Max Score', '次数 / 最高分')}</TableHead>
                <TableHead>{t('Duration', '持续时间')}</TableHead>
                <TableHead>{t('Last Seen', '最近触发')}</TableHead>
                <TableHead className='pe-5 text-right'>
                  {t('Actions', '操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!groupsLoadedOnce && fetchingGroups ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-36 text-center text-sm text-muted-foreground'
                  >
                    {t('Loading event groups...', '正在加载聚合事件...')}
                  </TableCell>
                </TableRow>
              ) : groups.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className='py-14 text-center'>
                    <div className='flex flex-col items-center gap-2.5 text-muted-foreground'>
                      <Layers className='size-6 opacity-50' />
                      <p className='text-sm'>{resolvedEmptyEventsText}</p>
                      <div className='flex items-center gap-2'>
                        {hasFilters && (
                          <Button
                            variant='outline'
                            size='sm'
                            onClick={resetFilters}
                          >
                            {t('Clear Filters', '清空筛选条件')}
                          </Button>
                        )}
                        {emptyAction}
                      </div>
                    </div>
                  </TableCell>
                </TableRow>
              ) : (
                groups.map((g) => (
                  <TableRow
                    key={`${g.client_ip}::${g.route_name}`}
                    onClick={() => handleDrillIntoGroup(g)}
                    className='group cursor-pointer'
                  >
                    <TableCell className='ps-5'>
                      <div>{renderIpContextCell(g.client_ip, g.latest_path)}</div>
                      <div className='mt-0.5 max-w-[180px] truncate font-mono text-[11px] text-muted-foreground'>
                        {g.latest_path}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className='text-xs font-medium text-foreground'>
                        {g.route_name || t('Default Site', '默认应用')}
                      </div>
                      {g.host && (
                        <div className='font-mono text-[11px] text-muted-foreground'>
                          {g.host}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <div className='flex items-center gap-2'>
                        <ActionBadge action={g.latest_action} />
                        <Badge
                          variant='secondary'
                          className='font-mono text-[11px] font-normal'
                        >
                          {g.top_category || 'security'}
                        </Badge>
                      </div>
                    </TableCell>
                    <TableCell className='tabular-nums'>
                      <div className='flex items-center gap-1.5 font-mono text-xs'>
                        {g.blocked_count > 0 && (
                          <span className='inline-flex items-center rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 text-[11px] font-medium text-rose-600 dark:text-rose-400'>
                            {g.blocked_count}
                          </span>
                        )}
                        {g.deceived_count > 0 && (
                          <span className='inline-flex items-center rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-400'>
                            {g.deceived_count}
                          </span>
                        )}
                        {g.blocked_count === 0 && g.deceived_count === 0 && (
                          <span className='font-semibold text-foreground'>
                            {isZh
                              ? `${g.count} 次`
                              : `${g.count} ${g.count === 1 ? 'hit' : 'hits'}`}
                          </span>
                        )}
                        <span className='text-[11px] text-muted-foreground'>
                          {t(`Max ${g.max_score}`, `最高 ${g.max_score} 分`)}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground whitespace-nowrap tabular-nums'>
                      <span className='inline-flex items-center gap-1'>
                        <Clock className='size-3 opacity-70' />
                        {formatDuration(g.duration_secs, isZh)}
                      </span>
                    </TableCell>
                    <TableCell className='font-mono text-xs text-muted-foreground whitespace-nowrap tabular-nums'>
                      {formatTimeShort(g.last_seen)}
                    </TableCell>
                    <TableCell
                      className='pe-5 text-right whitespace-nowrap'
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='sm'
                          className='h-7 gap-1 px-2 text-xs'
                          onClick={() => handleDrillIntoGroup(g)}
                        >
                          {t('View Logs', '查看日志')}
                          <ArrowUpRight className='size-3' />
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-7 text-muted-foreground hover:text-destructive'
                          title={t(`Block ${g.client_ip}`, `拉黑 ${g.client_ip}`)}
                          onClick={() =>
                            setBlockIpTarget({
                              ip: g.client_ip,
                              path: g.latest_path,
                            })
                          }
                        >
                          <Ban className='size-3.5' />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        ) : (
          <Table>
            <TableHeader>
              <TableRow className='bg-muted/30 hover:bg-muted/30'>
                <TableHead className='ps-5'>{t('Time', '时间')}</TableHead>
                <TableHead>{t('Action', '动作')}</TableHead>
                <TableHead>{t('Risk Score', '风险分')}</TableHead>
                <TableHead>{t('Source IP / JA4', '来源 IP / JA4')}</TableHead>
                <TableHead>{t('Site & Path', '应用与请求路径')}</TableHead>
                <TableHead>{t('Reason', '触发原因')}</TableHead>
                <TableHead className='pe-5 text-right'>
                  {t('Latency / Actions', '耗时 / 操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!logsLoadedOnce && fetchingLogs ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-36 text-center text-sm text-muted-foreground'
                  >
                    {t('Loading logs...', '正在加载日志...')}
                  </TableCell>
                </TableRow>
              ) : logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className='py-14 text-center'>
                    <div className='flex flex-col items-center gap-2.5 text-muted-foreground'>
                      <ShieldAlert className='size-6 opacity-50' />
                      <p className='text-sm'>{resolvedEmptyLogsText}</p>
                      <div className='flex items-center gap-2'>
                        {hasFilters ? (
                          <Button
                            variant='outline'
                            size='sm'
                            onClick={resetFilters}
                          >
                            {t('Clear Filters', '清空筛选条件')}
                          </Button>
                        ) : (
                          emptyAction ?? (
                            <Button variant='outline' size='sm' asChild>
                              <Link
                                to='/deception'
                                search={{ tab: 'test' }}
                              >
                                {t(
                                  'Open Playground to test payloads',
                                  '前往红蓝演练台触发样本'
                                )}
                              </Link>
                            </Button>
                          )
                        )}
                      </div>
                    </div>
                  </TableCell>
                </TableRow>
              ) : (
                logs.map((ev, idx) => (
                  <TableRow
                    key={ev.request_id}
                    onClick={() => openLogIndex(idx)}
                    data-state={
                      selectedIdx === idx && detailedEvent
                        ? 'selected'
                        : undefined
                    }
                    className='group cursor-pointer'
                  >
                    <TableCell className='ps-5 font-mono text-xs text-muted-foreground whitespace-nowrap tabular-nums'>
                      {formatTimeShort(ev.timestamp)}
                    </TableCell>
                    <TableCell>
                      <ActionBadge action={ev.action} />
                    </TableCell>
                    <TableCell className='whitespace-nowrap tabular-nums'>
                      <div className='font-mono text-xs font-semibold'>
                        {t(`${ev.total_score} pts`, `${ev.total_score} 分`)}
                      </div>
                      {ev.nanoscore !== undefined && ev.nanoscore !== null && (
                        <div className='font-mono text-[11px] text-muted-foreground'>
                          NS {ev.nanoscore}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className='whitespace-nowrap'>
                      <div>{renderIpContextCell(ev.client_ip, ev.path)}</div>
                      {ev.ja4 && (
                        <div className='mt-0.5 flex items-center gap-1 font-mono text-[11px] text-muted-foreground'>
                          <Fingerprint className='size-3' />
                          <span className='max-w-[115px] truncate'>
                            {ev.ja4}
                          </span>
                        </div>
                      )}
                    </TableCell>
                    <TableCell className='max-w-[260px]'>
                      <div className='flex items-center gap-1.5 font-mono text-xs'>
                        <Badge
                          variant='secondary'
                          className='px-1.5 py-0 text-[10px]'
                        >
                          {ev.method}
                        </Badge>
                        <span className='truncate' title={ev.path}>
                          {ev.path}
                        </span>
                      </div>
                      <div className='mt-0.5 truncate text-xs text-muted-foreground'>
                        {ev.route_name || ev.host || 'default'}
                      </div>
                    </TableCell>
                    <TableCell className='max-w-[240px]'>
                      <div className='truncate text-xs' title={ev.reason}>
                        {ev.reason}
                      </div>
                      {ev.findings?.length > 0 && (
                        <div className='mt-0.5 truncate font-mono text-[11px] text-muted-foreground'>
                          {ev.findings.map((f) => f.rule_id).join(', ')}
                        </div>
                      )}
                    </TableCell>
                    <TableCell
                      className='pe-5 text-right whitespace-nowrap'
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className='inline-flex items-center gap-1'>
                        <span className='font-mono text-xs text-muted-foreground tabular-nums group-hover:hidden'>
                          {formatLatencyUs(ev.latency_us)}
                        </span>
                        <div className='hidden items-center gap-1 group-hover:inline-flex'>
                          <Button
                            variant='ghost'
                            size='icon'
                            className='size-7'
                            title={t('Inspect request', '查看完整剖析')}
                            onClick={() => openLogIndex(idx)}
                          >
                            <Eye className='size-3.5' />
                          </Button>
                          <Button
                            variant='ghost'
                            size='icon'
                            className='size-7 text-muted-foreground hover:text-destructive'
                            title={t(`Block ${ev.client_ip}`, `拉黑 ${ev.client_ip}`)}
                            onClick={() =>
                              setBlockIpTarget({
                                ip: ev.client_ip,
                                path: ev.path,
                              })
                            }
                          >
                            <Ban className='size-3.5' />
                          </Button>
                        </div>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        )}
      </div>

      {/* Pagination Footer */}
      <div className='flex items-center justify-between border-t border-border/60 px-5 py-3 text-xs text-muted-foreground'>
        <span className='tabular-nums'>
          {t(
            `${currentTotal} total · Page ${currentPage} of ${totalPages}`,
            `共 ${currentTotal} 条 · 第 ${currentPage} / ${totalPages} 页`
          )}
          {isFetching && t(' · Syncing...', ' · 同步中...')}
        </span>
        <div className='flex items-center gap-2'>
          <Button
            variant='outline'
            size='sm'
            className='h-8 text-xs'
            disabled={currentPage <= 1 || isFetching}
            onClick={() =>
              view === 'events'
                ? setGroupPage((p) => Math.max(1, p - 1))
                : setLogPage((p) => Math.max(1, p - 1))
            }
          >
            <ChevronLeft className='size-3.5' />
            {t('Previous', '上一页')}
          </Button>
          <Button
            variant='outline'
            size='sm'
            className='h-8 text-xs'
            disabled={currentPage >= totalPages || isFetching}
            onClick={() =>
              view === 'events'
                ? setGroupPage((p) => Math.min(totalPages, p + 1))
                : setLogPage((p) => Math.min(totalPages, p + 1))
            }
          >
            {t('Next', '下一页')}
            <ChevronRight className='size-3.5' />
          </Button>
        </div>
      </div>

      <EventInspectorSheet
        event={detailedEvent}
        currentIndex={selectedIdx}
        totalCount={logs.length}
        onPrev={() => openLogIndex(selectedIdx - 1)}
        onNext={() => openLogIndex(selectedIdx + 1)}
        onClose={() => {
          setDetailedEvent(null)
          setSelectedIdx(-1)
        }}
        onActionDone={loadLogs}
      />

      <ConfirmDialog
        open={Boolean(blockIpTarget)}
        onOpenChange={(o) => !o && setBlockIpTarget(null)}
        title={t('Block Source IP', '拉黑来源 IP')}
        desc={t(
          `Add ${blockIpTarget?.ip ?? ''} to the L0 IP blocklist? Subsequent requests from this IP will be blocked immediately.`,
          `确定将 ${blockIpTarget?.ip ?? ''} 加入 L0 IP 黑名单吗？加入后该来源的后续请求将被立即阻断。`
        )}
        confirmText={t('Block IP', '立即拉黑')}
        destructive
        isLoading={blockingIp}
        handleConfirm={handleConfirmBlockIp}
      />
    </div>
  )
}
