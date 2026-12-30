import { useCallback, useEffect, useState } from 'react'
import { Link, useSearch } from '@tanstack/react-router'
import {
  Gauge,
  Hourglass,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  Trash2,
  Unlock,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  CcAction,
  CcRule,
  RouteConfig,
  WaitingRoomSiteStatus,
} from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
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
import { ScopedEventsPanel } from '@/components/scoped-event-views'
import { ActionBadge } from '@/components/waf-badges'
import { CcDialog } from '@/features/protections/cc-dialog'

export function CcGuardPage() {
  const { t } = useI18n()
  const search = useSearch({ from: '/_authenticated/cc/' })
  const refreshGlobalStatus = useWafStore((s) => s.refreshGlobalStatus)
  const [tab, setTab] = useState<'limits' | 'waiting_room' | 'logs'>(
    search.tab ?? 'limits'
  )

  useEffect(() => {
    if (search.tab) setTab(search.tab)
  }, [search.tab])

  const [clearOpen, setClearOpen] = useState(false)
  const [clearing, setClearing] = useState(false)

  const [ccRules, setCcRules] = useState<CcRule[]>([])
  const [sites, setSites] = useState<RouteConfig[]>([])
  const [wrStatus, setWrStatus] = useState<WaitingRoomSiteStatus[]>([])
  const [loading, setLoading] = useState(true)
  const [savingSiteId, setSavingSiteId] = useState<string | null>(null)

  const [ruleDialogOpen, setRuleDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<CcRule | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<CcRule | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadAll = useCallback(async () => {
    setLoading(true)
    try {
      const [ccs, sRes, wrRes] = await Promise.all([
        api.getCcRules(),
        api.getSites().catch(() => ({ sites: [], site_stats: {} })),
        api.getWaitingRoomStatus().catch(() => ({ sites: [] })),
      ])
      setCcRules(ccs)
      setSites(sRes.sites || [])
      setWrStatus(wrRes.sites || [])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load rate limiting configuration', '加载 CC 配置失败')
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  const handleClearAll = async () => {
    setClearing(true)
    try {
      const res = await api.clearAllQuarantines()
      toast.success(
        t(
          `Released ${res.cleared_cc_bans} rate-limit bans and ${res.cleared_quarantines} AI quarantine sessions`,
          `已解封 ${res.cleared_cc_bans} 条 CC 限频封禁与 ${res.cleared_quarantines} 个 AI 隔离会话`
        )
      )
      setClearOpen(false)
      await refreshGlobalStatus()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to release all bans', '一键解封失败')
      )
    } finally {
      setClearing(false)
    }
  }

  const handleSaveRule = async (rule: CcRule) => {
    await api.upsertCcRule(rule)
    toast.success(
      t(`Rate-limit rule "${rule.name}" saved`, `限频规则「${rule.name}」已保存`)
    )
    await loadAll()
  }

  const handleToggleRule = async (rule: CcRule) => {
    const updated = { ...rule, enabled: !rule.enabled }
    setCcRules((prev) => prev.map((r) => (r.id === rule.id ? updated : r)))
    try {
      await api.upsertCcRule(updated)
      toast.success(
        t(
          `Rate-limit rule "${rule.name}" ${updated.enabled ? 'enabled' : 'disabled'}`,
          `限频规则「${rule.name}」已${updated.enabled ? '启用' : '停用'}`
        )
      )
    } catch (err) {
      setCcRules((prev) => prev.map((r) => (r.id === rule.id ? rule : r)))
      toast.error(
        err instanceof Error ? err.message : t('Failed to toggle rule', '切换失败')
      )
    }
  }

  const handleConfirmDeleteRule = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteCcRule(deleteTarget.id)
      toast.success(
        t(
          `Rate-limit rule "${deleteTarget.name}" deleted`,
          `限频规则「${deleteTarget.name}」已删除`
        )
      )
      setDeleteTarget(null)
      await loadAll()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to delete rule', '删除失败')
      )
    } finally {
      setDeleting(false)
    }
  }

  const updateSiteCcLocal = (
    siteId: string,
    patch: Partial<RouteConfig['cc']>
  ) => {
    setSites((prev) =>
      prev.map((s) =>
        s.id === siteId ? { ...s, cc: { ...s.cc, ...patch } } : s
      )
    )
  }

  const saveSite = async (site: RouteConfig, msg?: string) => {
    setSavingSiteId(site.id)
    try {
      await api.updateSite(site.id, site)
      toast.success(
        msg ?? t(`Settings saved for "${site.name}"`, `应用「${site.name}」配置已保存`)
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
      await loadAll()
    } finally {
      setSavingSiteId(null)
    }
  }

  const enabledSitesCount = sites.filter((s) => s.cc.enabled).length

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title={t('Rate Limiting', 'CC 防护')}
          description={t(
            'Throttle per-IP request bursts and brute-force attempts with sliding windows, plus a Waiting Room for traffic spikes',
            '按单 IP 滑动窗口限制高频请求与接口爆破，并提供高峰期无上限并发排队等候室'
          )}
          actions={
            <>
              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                onClick={loadAll}
                disabled={loading}
              >
                <RefreshCw
                  className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
                />
                {t('Refresh', '刷新')}
              </Button>
              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                asChild
              >
                <Link to='/acl' search={{ tab: 'bans' }}>
                  <ShieldBan className='size-3.5' />
                  {t('Banned IPs', '查看已封禁 IP')}
                </Link>
              </Button>
              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                onClick={() => setClearOpen(true)}
              >
                <Unlock className='size-3.5' />
                {t('Release All', '解封全部')}
              </Button>
              <Button
                size='sm'
                className='h-9 px-3.5 text-xs'
                onClick={() => {
                  setEditingRule(null)
                  setRuleDialogOpen(true)
                }}
              >
                <Plus className='size-4' />
                {t('New Path Rule', '新建路径规则')}
              </Button>
            </>
          }
        />

        <Tabs
          value={tab}
          onValueChange={(v) =>
            setTab(v as 'limits' | 'waiting_room' | 'logs')
          }
          className='space-y-5'
        >
          <TabsList className='h-9 border border-border/70 bg-card p-1'>
            <TabsTrigger value='limits' className='h-7 gap-1.5 px-3.5 text-xs'>
              <Gauge className='size-3.5' />
              {t('Rate Limits', '频率限制')} ({ccRules.length + enabledSitesCount})
            </TabsTrigger>
            <TabsTrigger
              value='waiting_room'
              className='h-7 gap-1.5 px-3.5 text-xs'
            >
              <Hourglass className='size-3.5' />
              {t('Waiting Room', '等候室排队')}
            </TabsTrigger>
            <TabsTrigger value='logs' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldAlert className='size-3.5' />
              {t('Rate-Limit Logs', '限频记录')}
            </TabsTrigger>
          </TabsList>

          {/* Tab 1: Rate Limits (Path rules + Per-site default policies) */}
          <TabsContent value='limits' className='space-y-6'>
            {/* Section 1: Path-level CC Rules */}
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='flex flex-wrap items-center justify-between gap-2 border-b border-border/60 bg-muted/20 px-5 py-3.5'>
                <div>
                  <h2 className='text-sm font-semibold'>
                    {t('Path Rate-Limit Rules', '路径级限频规则')}
                  </h2>
                  <p className='text-xs text-muted-foreground'>
                    {t(
                      'Set per-path rate thresholds and penalties for sensitive endpoints like login, verification, or exports',
                      '针对登录、验证码、导出等敏感接口单独设定高频访问阈值与惩罚动作'
                    )}
                  </p>
                </div>
                <Badge variant='secondary' className='font-mono text-xs'>
                  {t(`${ccRules.length} rules`, `共 ${ccRules.length} 条`)}
                </Badge>
              </div>

              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-16 ps-5'>
                      {t('Enabled', '启用')}
                    </TableHead>
                    <TableHead>{t('Rule Name', '规则名称')}</TableHead>
                    <TableHead>
                      {t('Site / Path Prefix', '应用 / 路径前缀')}
                    </TableHead>
                    <TableHead>{t('Threshold / Ban', '阈值 / 罚时')}</TableHead>
                    <TableHead>{t('Action', '超限动作')}</TableHead>
                    <TableHead className='pe-5 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {ccRules.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className='py-12 text-center'>
                        <div className='flex flex-col items-center gap-2 text-muted-foreground'>
                          <Gauge className='size-6 opacity-50' />
                          <p className='text-sm'>
                            {t(
                              'No custom path rate-limit rules',
                              '暂无自定义路径限频规则'
                            )}
                          </p>
                          <Button
                            variant='outline'
                            size='sm'
                            onClick={() => {
                              setEditingRule(null)
                              setRuleDialogOpen(true)
                            }}
                          >
                            <Plus className='size-3.5' />
                            {t('New Path Rule', '新建路径规则')}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ) : (
                    ccRules.map((cc) => {
                      const siteName = cc.site_id
                        ? sites.find((s) => s.id === cc.site_id)?.name ||
                          cc.site_id
                        : t('All Sites', '全部应用')
                      return (
                        <TableRow
                          key={cc.id}
                          className={!cc.enabled ? 'opacity-60' : undefined}
                        >
                          <TableCell className='ps-5'>
                            <Switch
                              checked={cc.enabled}
                              onCheckedChange={() => handleToggleRule(cc)}
                            />
                          </TableCell>
                          <TableCell className='text-sm font-medium'>
                            {cc.name}
                          </TableCell>
                          <TableCell className='text-xs'>
                            <div className='font-medium text-foreground'>
                              {siteName}
                            </div>
                            <code className='font-mono text-[11px] text-muted-foreground'>
                              {cc.path_prefix}
                            </code>
                          </TableCell>
                          <TableCell className='font-mono text-xs tabular-nums'>
                            {t(
                              `${cc.max_requests} req / ${cc.window_secs}s · Ban ${cc.ban_secs}s`,
                              `${cc.max_requests} 次 / ${cc.window_secs}s · 罚 ${cc.ban_secs}s`
                            )}
                          </TableCell>
                          <TableCell>
                            <ActionBadge action={cc.action} />
                          </TableCell>
                          <TableCell className='pe-5 text-right whitespace-nowrap'>
                            <div className='inline-flex items-center gap-1'>
                              <Button
                                variant='ghost'
                                size='icon'
                                className='size-8'
                                title={t('Edit rule', '编辑规则')}
                                onClick={() => {
                                  setEditingRule(cc)
                                  setRuleDialogOpen(true)
                                }}
                              >
                                <Pencil className='size-3.5' />
                              </Button>
                              <Button
                                variant='ghost'
                                size='icon'
                                className='size-8 text-muted-foreground hover:text-destructive'
                                title={t('Delete rule', '删除规则')}
                                onClick={() => setDeleteTarget(cc)}
                              >
                                <Trash2 className='size-3.5' />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      )
                    })
                  )}
                </TableBody>
              </Table>
            </div>

            {/* Section 2: Per-Site Default CC Policies */}
            <div className='space-y-3'>
              <div className='flex items-center justify-between'>
                <div>
                  <h2 className='text-sm font-semibold'>
                    {t('Default Site Rate Limits', '应用默认限频策略')}
                  </h2>
                  <p className='text-xs text-muted-foreground'>
                    {t(
                      'Enable baseline per-IP throttling for each site to prevent single-IP floods',
                      '为每个防护应用快速开启兜底限频，避免单 IP 刷穿整站'
                    )}
                  </p>
                </div>
                <Badge variant='secondary' className='font-mono text-xs'>
                  {t(
                    `${enabledSitesCount} / ${sites.length} enabled`,
                    `已开启 ${enabledSitesCount} / ${sites.length}`
                  )}
                </Badge>
              </div>

              {sites.length === 0 ? (
                <div className='rounded-xl border border-border/70 bg-card py-12 text-center text-sm text-muted-foreground shadow-2xs'>
                  {t('No protected sites configured yet', '尚未添加防护应用')}
                </div>
              ) : (
                <div className='grid gap-4 lg:grid-cols-2'>
                  {sites.map((site) => (
                    <div
                      key={site.id}
                      className='space-y-3.5 rounded-xl border border-border/70 bg-card p-5 shadow-2xs'
                    >
                      <div className='flex items-center justify-between gap-3'>
                        <div className='min-w-0'>
                          <div className='flex items-center gap-2'>
                            <span className='truncate text-sm font-semibold'>
                              {site.name}
                            </span>
                            <Badge
                              variant={
                                site.cc.enabled ? 'default' : 'secondary'
                              }
                              className='text-[11px]'
                            >
                              {site.cc.enabled
                                ? t('Enabled', '已开启')
                                : t('Disabled', '未开启')}
                            </Badge>
                          </div>
                          <div className='mt-0.5 truncate font-mono text-xs text-muted-foreground'>
                            {(site.hosts || []).join(', ') || '*'} ·{' '}
                            {site.path_prefix || '/'}
                          </div>
                        </div>
                        <Switch
                          checked={site.cc.enabled}
                          onCheckedChange={(v) => {
                            const next = {
                              ...site,
                              cc: { ...site.cc, enabled: v },
                            }
                            updateSiteCcLocal(site.id, { enabled: v })
                            saveSite(
                              next,
                              t(
                                `Default rate limit ${v ? 'enabled' : 'disabled'} for "${site.name}"`,
                                `应用「${site.name}」默认限频已${v ? '开启' : '关闭'}`
                              )
                            )
                          }}
                        />
                      </div>

                      {site.cc.enabled && (
                        <div className='grid gap-3 border-t border-border/60 pt-3.5 sm:grid-cols-4'>
                          <div className='space-y-1'>
                            <Label className='text-[11px] text-muted-foreground'>
                              {t('Window (s)', '窗口 (秒)')}
                            </Label>
                            <Input
                              type='number'
                              min={1}
                              value={site.cc.window_secs}
                              onChange={(e) =>
                                updateSiteCcLocal(site.id, {
                                  window_secs: Number(e.target.value) || 60,
                                })
                              }
                              className='h-8 font-mono text-xs'
                            />
                          </div>
                          <div className='space-y-1'>
                            <Label className='text-[11px] text-muted-foreground'>
                              {t('Max Requests', '最大请求数')}
                            </Label>
                            <Input
                              type='number'
                              min={1}
                              value={site.cc.max_requests}
                              onChange={(e) =>
                                updateSiteCcLocal(site.id, {
                                  max_requests: Number(e.target.value) || 120,
                                })
                              }
                              className='h-8 font-mono text-xs'
                            />
                          </div>
                          <div className='space-y-1'>
                            <Label className='text-[11px] text-muted-foreground'>
                              {t('Action', '超限动作')}
                            </Label>
                            <Select
                              value={site.cc.action}
                              onValueChange={(v) =>
                                updateSiteCcLocal(site.id, {
                                  action: v as CcAction,
                                })
                              }
                            >
                              <SelectTrigger className='h-8 text-xs'>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value='challenge'>
                                  {t('CAPTCHA', '人机验证')}
                                </SelectItem>
                                <SelectItem value='block'>
                                  {t('Block', '硬拦截')}
                                </SelectItem>
                                <SelectItem value='tarpit'>
                                  {t('Tarpit', 'Tarpit 降速')}
                                </SelectItem>
                                <SelectItem value='quarantine'>
                                  {t('Quarantine', 'AI 隔离')}
                                </SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div className='flex items-end'>
                            <Button
                              size='sm'
                              variant='outline'
                              className='h-8 w-full text-xs'
                              disabled={savingSiteId === site.id}
                              onClick={() =>
                                saveSite(
                                  site,
                                  t(
                                    `Rate limit settings saved for "${site.name}"`,
                                    `应用「${site.name}」的 CC 限频已保存`
                                  )
                                )
                              }
                            >
                              {savingSiteId === site.id
                                ? t('Saving...', '保存中...')
                                : t('Save', '保存')}
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </TabsContent>

          {/* Tab 2: Waiting Room */}
          <TabsContent value='waiting_room' className='space-y-5'>
            <div className='grid gap-4 md:grid-cols-2 xl:grid-cols-3'>
              {sites.map((site) => {
                const st = wrStatus.find((x) => x.site_id === site.id)
                const wr = site.waiting_room ?? {
                  enabled: false,
                  max_concurrent: 500,
                  session_timeout_secs: 300,
                  paths: [],
                }
                return (
                  <div
                    key={site.id}
                    className='space-y-3.5 rounded-xl border border-border/70 bg-card p-5 shadow-2xs'
                  >
                    <div className='flex items-center justify-between gap-2'>
                      <div className='flex items-center gap-2'>
                        <span className='text-sm font-semibold'>
                          {site.name}
                        </span>
                        <Badge
                          variant={wr.enabled ? 'default' : 'secondary'}
                          className='text-[11px]'
                        >
                          {wr.enabled
                            ? t('Active', '排队防护中')
                            : t('Disabled', '未开启')}
                        </Badge>
                      </div>
                      <Switch
                        checked={wr.enabled}
                        onCheckedChange={async (checked) => {
                          const updated: RouteConfig = {
                            ...site,
                            waiting_room: { ...wr, enabled: checked },
                          }
                          setSites((prev) =>
                            prev.map((s) => (s.id === site.id ? updated : s))
                          )
                          await saveSite(
                            updated,
                            t(
                              `Waiting Room ${checked ? 'enabled' : 'disabled'} for "${site.name}"`,
                              `应用「${site.name}」等候室已${checked ? '开启' : '关闭'}`
                            )
                          )
                          await loadAll()
                        }}
                      />
                    </div>

                    <div className='grid grid-cols-2 gap-2 rounded-lg bg-muted/40 p-2.5 text-center'>
                      <div>
                        <div className='text-[11px] text-muted-foreground'>
                          {t('Active / Limit', '当前在线 / 上限')}
                        </div>
                        <div className='mt-0.5 font-mono text-base font-bold tabular-nums'>
                          {st?.active_count ?? 0} / {wr.max_concurrent}
                        </div>
                      </div>
                      <div>
                        <div className='text-[11px] text-muted-foreground'>
                          {t('Queued', '正在排队人数')}
                        </div>
                        <div className='mt-0.5 font-mono text-base font-bold text-sky-600 tabular-nums dark:text-sky-400'>
                          {st?.queued_count ?? 0}
                        </div>
                      </div>
                    </div>

                    <div className='grid grid-cols-2 gap-2.5'>
                      <div className='space-y-1'>
                        <Label className='text-[11px] text-muted-foreground'>
                          {t('Max Concurrent', '最大并发人数')}
                        </Label>
                        <Input
                          type='number'
                          min={1}
                          value={wr.max_concurrent}
                          onChange={(e) => {
                            const val = Math.max(1, Number(e.target.value) || 1)
                            setSites((prev) =>
                              prev.map((s) =>
                                s.id === site.id
                                  ? {
                                      ...s,
                                      waiting_room: {
                                        ...wr,
                                        max_concurrent: val,
                                      },
                                    }
                                  : s
                              )
                            )
                          }}
                          className='h-8 font-mono text-xs'
                        />
                      </div>
                      <div className='space-y-1'>
                        <Label className='text-[11px] text-muted-foreground'>
                          {t('Session Timeout (s)', '会话超时 (秒)')}
                        </Label>
                        <Input
                          type='number'
                          min={15}
                          value={wr.session_timeout_secs}
                          onChange={(e) => {
                            const val = Math.max(
                              15,
                              Number(e.target.value) || 60
                            )
                            setSites((prev) =>
                              prev.map((s) =>
                                s.id === site.id
                                  ? {
                                      ...s,
                                      waiting_room: {
                                        ...wr,
                                        session_timeout_secs: val,
                                      },
                                    }
                                  : s
                              )
                            )
                          }}
                          className='h-8 font-mono text-xs'
                        />
                      </div>
                    </div>

                    <div className='flex items-center justify-between border-t border-border/60 pt-3'>
                      <Button
                        variant='ghost'
                        size='sm'
                        className='h-7 text-xs text-muted-foreground'
                        onClick={async () => {
                          await api.clearWaitingRoom(site.id)
                          toast.success(
                            t(
                              `Cleared queue and active slots for "${site.name}"`,
                              `已清空「${site.name}」排队与活跃槽位`
                            )
                          )
                          await loadAll()
                        }}
                      >
                        {t('Clear Queue', '清空队列')}
                      </Button>
                      <Button
                        size='sm'
                        className='h-7 text-xs'
                        disabled={savingSiteId === site.id}
                        onClick={() =>
                          saveSite(
                            site,
                            t(
                              `Waiting Room settings saved for "${site.name}"`,
                              `应用「${site.name}」等候室参数已保存`
                            )
                          )
                        }
                      >
                        {t('Save', '保存参数')}
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>

            <ScopedEventsPanel
              scope='waiting_room'
              defaultView='logs'
              eventTabLabel={t('Queue Events', '排队事件')}
              logTabLabel={t('Queue Logs', '排队日志')}
              showActionPills={false}
              emptyEventsText={t(
                'No Waiting Room queue events',
                '暂无等候室排队触发事件'
              )}
              emptyLogsText={t(
                'No Waiting Room queue logs',
                '暂无等候室排队触发日志'
              )}
            />
          </TabsContent>

          {/* Tab 3: Rate-Limit Logs */}
          <TabsContent value='logs'>
            <ScopedEventsPanel
              scope='cc'
              defaultView='logs'
              eventTabLabel={t('Rate-Limit Events', '限频事件')}
              logTabLabel={t('Rate-Limit Logs', '限频日志')}
              emptyEventsText={t(
                'No aggregated rate-limit events',
                '暂无 CC 频率限制聚合事件'
              )}
              emptyLogsText={t(
                'No rate-limit block logs',
                '暂无 CC 频率限制拦截日志'
              )}
            />
          </TabsContent>
        </Tabs>

        <CcDialog
          open={ruleDialogOpen}
          onOpenChange={setRuleDialogOpen}
          initialRule={editingRule}
          sites={sites}
          onSave={handleSaveRule}
        />

        <ConfirmDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(o) => !o && setDeleteTarget(null)}
          title={t('Delete Rate-Limit Rule', '删除 CC 限频规则')}
          desc={t(
            `Delete rate-limit rule "${deleteTarget?.name ?? ''}"?`,
            `确定删除限频规则「${deleteTarget?.name ?? ''}」吗？`
          )}
          confirmText={t('Delete Rule', '删除规则')}
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDeleteRule}
        />

        <ConfirmDialog
          open={clearOpen}
          onOpenChange={setClearOpen}
          title={t('Release All Bans & Quarantines', '解封全部限频与隔离')}
          desc={t(
            'Clear all active temporary rate-limit bans and AI quarantine sessions?',
            '确定清空所有当前活跃的 CC 临时封禁与 AI 隔离会话吗？'
          )}
          confirmText={t('Release All', '确认解封全部')}
          destructive
          isLoading={clearing}
          handleConfirm={handleClearAll}
        />
      </Main>
    </>
  )
}
