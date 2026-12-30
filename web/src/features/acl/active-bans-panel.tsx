import { useCallback, useEffect, useState } from 'react'
import {
  CheckCircle2,
  Clock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Unlock,
} from 'lucide-react'
import { toast } from 'sonner'
import type { AutoBanPolicySnapshot, UnifiedBanEntry } from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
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
import { ConfirmDialog } from '@/components/confirm-dialog'

function formatDuration(secs: number): string {
  if (secs < 60) return `${secs}s`
  const m = Math.floor(secs / 60)
  const s = secs % 60
  if (m < 60) return s > 0 ? `${m}m ${s}s` : `${m}m`
  const h = Math.floor(m / 60)
  const remM = m % 60
  return remM > 0 ? `${h}h ${remM}m` : `${h}h`
}

function formatReadableDuration(secs: number, isZh: boolean): string {
  if (secs % 60 === 0 && secs >= 60) {
    const mins = secs / 60
    return isZh ? `${mins} 分钟` : `${mins} min`
  }
  return isZh ? `${secs} 秒` : `${secs}s`
}

interface ActiveBansPanelProps {
  onBansChanged?: (count: number) => void
  onAllowlisted?: () => void
  compact?: boolean
}

export function ActiveBansPanel({
  onBansChanged,
  onAllowlisted,
}: ActiveBansPanelProps) {
  const { t, isZh } = useI18n()
  const refreshGlobalStatus = useWafStore((s) => s.refreshGlobalStatus)
  const setQuarantinedCount = useWafStore((s) => s.setQuarantinedCount)

  const [policy, setPolicy] = useState<AutoBanPolicySnapshot | null>(null)
  const [bans, setBans] = useState<UnifiedBanEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [savingPolicy, setSavingPolicy] = useState(false)
  const [search, setSearch] = useState('')

  // SafeLine-style clean modal for plain-language Auto-Ban Policy
  const [policyOpen, setPolicyOpen] = useState(false)
  const [editingRow, setEditingRow] = useState<'quarantine' | 'sinkhole' | null>(
    null
  )
  const [quarantineSecsInput, setQuarantineSecsInput] = useState('600')
  const [sinkholeSecsInput, setSinkholeSecsInput] = useState('900')

  const [unbanTarget, setUnbanTarget] = useState<UnifiedBanEntry | null>(null)
  const [unbanning, setUnbanning] = useState(false)
  const [allowTarget, setAllowTarget] = useState<UnifiedBanEntry | null>(null)
  const [allowing, setAllowing] = useState(false)
  const [clearAllOpen, setClearAllOpen] = useState(false)
  const [clearingAll, setClearingAll] = useState(false)

  const loadBans = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getBans()
      setPolicy(res.policy)
      setBans(res.bans || [])
      setQuarantineSecsInput(String(res.policy.quarantine_secs))
      setSinkholeSecsInput(String(res.policy.sinkhole_duration_secs))
      setQuarantinedCount(res.total)
      onBansChanged?.(res.total)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load active IP bans', '加载封禁 IP 列表失败')
      )
    } finally {
      setLoading(false)
    }
  }, [onBansChanged, setQuarantinedCount])

  useEffect(() => {
    loadBans()
  }, [loadBans])

  const patchPolicy = async (
    patch: Parameters<typeof api.updateBanPolicy>[0],
    successMsg: string
  ) => {
    setSavingPolicy(true)
    try {
      const res = await api.updateBanPolicy(patch)
      setPolicy(res.policy)
      setQuarantineSecsInput(String(res.policy.quarantine_secs))
      setSinkholeSecsInput(String(res.policy.sinkhole_duration_secs))
      setEditingRow(null)
      toast.success(successMsg)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update auto-ban policy', '保存自动封禁配置失败')
      )
      await loadBans()
    } finally {
      setSavingPolicy(false)
    }
  }

  const handleConfirmUnban = async () => {
    if (!unbanTarget) return
    setUnbanning(true)
    try {
      await api.unbanEntry(unbanTarget.id)
      toast.success(
        t(
          `Unbanned ${unbanTarget.client_ip} (old decoy cookies auto-clear on next visit)`,
          `已解封 ${unbanTarget.client_ip}（残留诱捕 Cookie 下次访问自动清除）`
        )
      )
      setUnbanTarget(null)
      await Promise.all([loadBans(), refreshGlobalStatus()])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to unban IP', '解封失败')
      )
    } finally {
      setUnbanning(false)
    }
  }

  const handleConfirmAllow = async () => {
    if (!allowTarget) return
    setAllowing(true)
    try {
      const res = await api.unbanAndAllow({
        client_ip: allowTarget.client_ip,
        client_id: allowTarget.id,
      })
      toast.success(
        t(
          `Unbanned and added ${res.cidr} to allowlist`,
          `已解封并将 ${res.cidr} 加入白名单`
        )
      )
      setAllowTarget(null)
      await Promise.all([loadBans(), refreshGlobalStatus()])
      onAllowlisted?.()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to allowlist IP', '解封并加白失败')
      )
    } finally {
      setAllowing(false)
    }
  }

  const handleConfirmClearAll = async () => {
    setClearingAll(true)
    try {
      const res = await api.clearAllBans()
      toast.success(
        t(
          `Unbanned all (${res.cleared_quarantines} quarantine + ${res.cleared_cc_bans} rate-limit)`,
          `已解封全部（${res.cleared_quarantines} 条隔离/黑洞 + ${res.cleared_cc_bans} 条限流）`
        )
      )
      setClearAllOpen(false)
      await Promise.all([loadBans(), refreshGlobalStatus()])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to unban all IPs', '一键解封失败')
      )
    } finally {
      setClearingAll(false)
    }
  }

  const q = search.trim().toLowerCase()
  const filteredBans = bans.filter(
    (b) =>
      !q ||
      b.client_ip.toLowerCase().includes(q) ||
      b.client_id.toLowerCase().includes(q) ||
      b.reason.toLowerCase().includes(q) ||
      b.source.toLowerCase().includes(q)
  )

  const renderSourceBadge = (source: string) => {
    if (source === 'sinkhole') {
      return (
        <Badge
          variant='outline'
          className='border-rose-500/35 bg-rose-500/10 font-normal text-rose-700 dark:text-rose-300'
        >
          {t('Honeypot Sinkhole', '蜜罐黑洞')}
        </Badge>
      )
    }
    if (source === 'cc_rate_limit') {
      return (
        <Badge
          variant='outline'
          className='border-amber-500/40 bg-amber-500/10 font-normal text-amber-700 dark:text-amber-300'
        >
          {t('Rate Limit (CC)', 'CC 限流')}
        </Badge>
      )
    }
    return (
      <Badge
        variant='outline'
        className='border-destructive/35 bg-destructive/10 font-normal text-destructive'
      >
        {t('AI Quarantine', 'AI 隔离')}
      </Badge>
    )
  }

  return (
    <>
      {/* Pure White List-First Card (SafeLine-style airy filter bar + borderless table) */}
      <div className='overflow-hidden rounded-xl border border-border/60 bg-card shadow-[0_1px_2px_rgba(15,23,42,0.03)]'>
        <div className='flex flex-wrap items-center justify-between gap-3 border-b border-border/50 px-5 py-3.5'>
          <div className='flex flex-wrap items-center gap-2.5'>
            <div className='relative w-52 sm:w-64'>
              <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('Source IP or reason...', '源 IP 或封禁原因')}
                className='h-8 bg-background ps-8 text-xs'
              />
            </div>

            {/* Quiet inline policy status indicator — click to edit */}
            {policy && (
              <button
                type='button'
                onClick={() => setPolicyOpen(true)}
                className='inline-flex h-8 items-center gap-2 rounded-lg border border-border/70 bg-muted/30 px-3 text-xs text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground'
              >
                <span
                  className={`size-2 rounded-full ${
                    policy.auto_ban_enabled
                      ? 'bg-emerald-500'
                      : 'bg-muted-foreground/40'
                  }`}
                />
                <span>
                  {policy.ban_scope === 'session_only'
                    ? t('IP-Free · Session/Token Only', '不封 IP · 仅隔离会话/令牌')
                    : policy.auto_ban_enabled
                      ? t('Auto-Ban On', '自动封 IP 已开启')
                      : t('Auto-Ban Off', '自动封 IP 已关闭')}
                </span>
                {policy.exempt_loopback_auto_ban && (
                  <>
                    <span className='text-border'>·</span>
                    <span className='text-emerald-700 dark:text-emerald-400'>
                      {t('127.0.0.1 Exempt', '已豁免 127.0.0.1')}
                    </span>
                  </>
                )}
              </button>
            )}
          </div>

          <div className='flex flex-wrap items-center gap-2'>
            <Button
              variant='outline'
              size='sm'
              className='h-8 text-xs'
              onClick={loadBans}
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
              className='h-8 text-xs'
              disabled={bans.length === 0}
              onClick={() => setClearAllOpen(true)}
            >
              <Unlock className='size-3.5' />
              {t('Unban All', '解封全部')}
            </Button>
            <Button
              size='sm'
              className='h-8 text-xs'
              onClick={() => setPolicyOpen(true)}
            >
              <SlidersHorizontal className='size-3.5' />
              {t('Auto-Ban Policy', '自动封禁配置')}
            </Button>
          </div>
        </div>

        <Table>
          <TableHeader>
            <TableRow className='border-border/50 bg-transparent hover:bg-transparent'>
              <TableHead className='h-10 ps-5 text-xs font-normal text-muted-foreground'>
                {t('Source IP', '源 IP')}
              </TableHead>
              <TableHead className='h-10 text-xs font-normal text-muted-foreground'>
                {t('Source', '封禁来源')}
              </TableHead>
              <TableHead className='h-10 text-xs font-normal text-muted-foreground'>
                {t('Reason', '详情')}
              </TableHead>
              <TableHead className='h-10 text-xs font-normal text-muted-foreground'>
                {t('Remaining', '剩余封禁时间')}
              </TableHead>
              <TableHead className='h-10 pe-5 text-right text-xs font-normal text-muted-foreground'>
                {t('Actions', '操作')}
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filteredBans.length === 0 ? (
              <TableRow className='hover:bg-transparent'>
                <TableCell colSpan={5} className='py-20 text-center'>
                  <div className='flex flex-col items-center gap-2 text-muted-foreground'>
                    {bans.length === 0 ? (
                      <>
                        <CheckCircle2 className='size-7 text-emerald-500/50' />
                        <span className='text-sm'>
                          {t('No banned IPs', '暂无数据')}
                        </span>
                      </>
                    ) : (
                      <>
                        <ShieldOff className='size-7 opacity-40' />
                        <span className='text-sm'>
                          {t('No matching records', '无匹配记录')}
                        </span>
                      </>
                    )}
                  </div>
                </TableCell>
              </TableRow>
            ) : (
              filteredBans.map((b) => (
                <TableRow
                  key={b.id}
                  className='border-border/45 hover:bg-muted/25'
                >
                  <TableCell className='py-3.5 ps-5'>
                    <div className='font-mono text-xs font-semibold text-foreground'>
                      {b.client_ip}
                    </div>
                    {b.client_id !== b.client_ip && (
                      <div className='mt-0.5 font-mono text-[11px] text-muted-foreground'>
                        {b.client_id}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className='py-3.5 whitespace-nowrap'>
                    {renderSourceBadge(b.source)}
                  </TableCell>
                  <TableCell className='max-w-md py-3.5'>
                    <div
                      className='truncate text-xs text-foreground/85'
                      title={b.reason}
                    >
                      {b.reason}
                    </div>
                    {b.agent_risk_score > 0 && (
                      <div className='mt-0.5 flex items-center gap-2 font-mono text-[11px] text-muted-foreground'>
                        <span className='inline-flex items-center gap-1 text-destructive'>
                          <ShieldAlert className='size-3' />
                          {t('Risk', '风险分')} {b.agent_risk_score}
                        </span>
                        {b.mutation_events > 0 && (
                          <span>
                            · {b.mutation_events} {t('mutations', '次变异')}
                          </span>
                        )}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className='py-3.5 whitespace-nowrap'>
                    <span className='inline-flex items-center gap-1 font-mono text-xs text-muted-foreground tabular-nums'>
                      <Clock className='size-3' />
                      {formatDuration(b.remaining_secs)}
                    </span>
                  </TableCell>
                  <TableCell className='py-3.5 pe-5 text-right whitespace-nowrap'>
                    <div className='inline-flex items-center gap-1'>
                      <Button
                        variant='ghost'
                        size='sm'
                        className='h-7 px-2.5 text-xs text-foreground hover:bg-muted'
                        onClick={() => setUnbanTarget(b)}
                      >
                        <Unlock className='size-3.5' />
                        {t('Unban', '解封')}
                      </Button>
                      {b.client_ip && b.client_ip !== 'unknown' && (
                        <Button
                          variant='ghost'
                          size='sm'
                          className='h-7 px-2.5 text-xs text-emerald-700 hover:bg-emerald-500/10 hover:text-emerald-700 dark:text-emerald-400'
                          onClick={() => setAllowTarget(b)}
                        >
                          <ShieldCheck className='size-3.5' />
                          {t('Allowlist', '解封并加白')}
                        </Button>
                      )}
                    </div>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      {/* SafeLine-style Plain-Language Auto-Ban Policy Dialog */}
      <Dialog
        open={policyOpen}
        onOpenChange={(o) => {
          setPolicyOpen(o)
          if (!o) setEditingRow(null)
        }}
      >
        <DialogContent className='p-6 sm:max-w-[620px]'>
          <DialogHeader>
            <DialogTitle className='text-base font-semibold'>
              {t('Auto IP Ban Policy', '自动封禁全局配置')}
            </DialogTitle>
          </DialogHeader>

          {policy && (
            <div className='space-y-3 pt-1'>
              {/* Strategy Row 1: Master Auto-Ban & AI Quarantine */}
              <div className='rounded-xl border border-border/70 bg-card p-4 shadow-2xs'>
                <div className='flex items-center justify-between gap-4'>
                  <div className='flex items-center gap-3.5'>
                    <Switch
                      checked={policy.auto_ban_enabled}
                      disabled={savingPolicy}
                      onCheckedChange={(v) =>
                        patchPolicy(
                          { auto_ban_enabled: v },
                          v
                            ? t('Auto IP banning enabled', '已开启自动封禁 IP')
                            : t(
                                'Auto IP banning disabled (per-request blocking remains active)',
                                '已关闭自动封禁 IP（单次攻击仍正常拦截）'
                              )
                        )
                      }
                    />
                    <div className='space-y-0.5'>
                      <div className='text-sm font-medium text-foreground'>
                        {t('Automatic IP Quarantine', '高频攻击 / AI 变异自动封禁')}
                      </div>
                      <p className='text-xs text-muted-foreground'>
                        {isZh ? (
                          <>
                            当某 IP 连续触发攻击变异试探或限流隔离时，自动封禁此 IP{' '}
                            <span className='font-mono font-semibold text-teal-600 dark:text-teal-400'>
                              {formatReadableDuration(policy.quarantine_secs, true)}
                            </span>
                            （关闭后仅拦截单次恶意请求，不封 IP）
                          </>
                        ) : (
                          <>
                            Automatically quarantine an IP for{' '}
                            <span className='font-mono font-semibold text-teal-600 dark:text-teal-400'>
                              {formatReadableDuration(policy.quarantine_secs, false)}
                            </span>{' '}
                            on repeated mutation probes (when off, attacks are still blocked per request)
                          </>
                        )}
                      </p>
                    </div>
                  </div>
                  <Button
                    type='button'
                    variant='ghost'
                    size='sm'
                    className='h-7 shrink-0 text-xs text-teal-600 hover:text-teal-700 dark:text-teal-400'
                    onClick={() =>
                      setEditingRow(
                        editingRow === 'quarantine' ? null : 'quarantine'
                      )
                    }
                  >
                    {editingRow === 'quarantine'
                      ? t('Cancel', '取消')
                      : t('Edit', '编辑')}
                  </Button>
                </div>

                {editingRow === 'quarantine' && (
                  <div className='mt-3 flex items-center gap-2 border-t border-border/50 pt-3'>
                    <span className='text-xs text-muted-foreground'>
                      {t('Quarantine duration (seconds):', '封禁时长（秒）：')}
                    </span>
                    <Input
                      type='number'
                      min={30}
                      max={86400}
                      value={quarantineSecsInput}
                      onChange={(e) => setQuarantineSecsInput(e.target.value)}
                      className='h-8 w-28 font-mono text-xs'
                    />
                    <Button
                      size='sm'
                      className='h-8 text-xs'
                      disabled={savingPolicy}
                      onClick={() =>
                        patchPolicy(
                          {
                            quarantine_secs: Math.max(
                              30,
                              Number(quarantineSecsInput) || 600
                            ),
                          },
                          t('Quarantine duration saved', '隔离时长已保存')
                        )
                      }
                    >
                      {t('Save', '保存')}
                    </Button>
                  </div>
                )}
              </div>

              {/* Strategy Row 1.5: NAT-Safe IP-Free Mode (Session / Canary Token Only) */}
              <div className='rounded-xl border border-border/70 bg-card p-4 shadow-2xs'>
                <div className='flex items-center justify-between gap-4'>
                  <div className='flex items-center gap-3.5'>
                    <Switch
                      checked={policy.ban_scope === 'session_only'}
                      disabled={savingPolicy}
                      onCheckedChange={(v) =>
                        patchPolicy(
                          { ban_scope: v ? 'session_only' : 'ip_and_session' },
                          v
                            ? t(
                                'NAT-safe mode enabled: never ban by IP (isolate by session/token only)',
                                '已开启不封 IP 模式：仅按会话/追踪令牌隔离，不误杀同 IP 正常用户'
                              )
                            : t(
                                'Switched to IP + Session correlation mode',
                                '已切回 IP + 会话联合隔离模式'
                              )
                        )
                      }
                    />
                    <div className='space-y-0.5'>
                      <div className='text-sm font-medium text-foreground'>
                        {t(
                          'Never Ban by IP · Session & Token Only (NAT-Safe)',
                          '不封 IP 模式（仅按会话 / 追踪令牌隔离 · 防 NAT 误杀）'
                        )}
                      </div>
                      <p className='text-xs text-muted-foreground'>
                        {isZh ? (
                          <>
                            开启后绝不按出口 IP 封禁，仅针对异常 AI 的{' '}
                            <span className='font-mono text-foreground/80'>
                              Authorization / Session Cookie / 追踪令牌
                            </span>{' '}
                            或精确指纹实施隔离与静默黑洞；即使关闭上方“自动封 IP”，蜜罐黑洞仍可独立运行
                          </>
                        ) : (
                          <>
                            Never bind IP-wide bans across shared NAT/office IPs — isolate strictly by{' '}
                            <span className='font-mono text-foreground/80'>
                              Authorization / Session Cookie / Canary Token
                            </span>{' '}
                            or exact fingerprint; keeps session/canary sinkhole active even when Auto IP Ban is off
                          </>
                        )}
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Strategy Row 2: Honeypot Sinkhole */}
              <div
                className={`rounded-xl border border-border/70 bg-card p-4 shadow-2xs ${
                  !policy.auto_ban_enabled && policy.ban_scope !== 'session_only'
                    ? 'opacity-55'
                    : ''
                }`}
              >
                <div className='flex items-center justify-between gap-4'>
                  <div className='flex items-center gap-3.5'>
                    <Switch
                      checked={policy.sinkhole_enabled}
                      disabled={
                        savingPolicy ||
                        (!policy.auto_ban_enabled &&
                          policy.ban_scope !== 'session_only')
                      }
                      onCheckedChange={(v) =>
                        patchPolicy(
                          { sinkhole_enabled: v },
                          v
                            ? t('Honeypot sinkhole enabled', '已开启蜜罐黑洞隔离')
                            : t('Honeypot sinkhole disabled', '已关闭蜜罐黑洞隔离')
                        )
                      }
                    />
                    <div className='space-y-0.5'>
                      <div className='text-sm font-medium text-foreground'>
                        {t('Honeypot Sinkhole Isolation', '蜜罐陷阱自动黑洞隔离')}
                      </div>
                      <p className='text-xs text-muted-foreground'>
                        {isZh ? (
                          <>
                            当某{' '}
                            {policy.ban_scope === 'session_only'
                              ? '会话/令牌'
                              : 'IP'}{' '}
                            探测{' '}
                            <span className='font-mono text-foreground/80'>
                              /swagger-ui.html
                            </span>
                            、
                            <span className='font-mono text-foreground/80'>
                              /.env
                            </span>{' '}
                            等蜜罐路径时，自动隔离进假响应黑洞{' '}
                            <span className='font-mono font-semibold text-teal-600 dark:text-teal-400'>
                              {formatReadableDuration(
                                policy.sinkhole_duration_secs,
                                true
                              )}
                            </span>
                          </>
                        ) : (
                          <>
                            When{' '}
                            {policy.ban_scope === 'session_only'
                              ? 'a session/token'
                              : 'an IP'}{' '}
                            hits decoy traps like{' '}
                            <span className='font-mono text-foreground/80'>
                              /swagger-ui.html
                            </span>{' '}
                            or{' '}
                            <span className='font-mono text-foreground/80'>
                              /.env
                            </span>
                            , silently isolate it in a fake-response sinkhole for{' '}
                            <span className='font-mono font-semibold text-teal-600 dark:text-teal-400'>
                              {formatReadableDuration(
                                policy.sinkhole_duration_secs,
                                false
                              )}
                            </span>
                          </>
                        )}
                      </p>
                    </div>
                  </div>
                  <Button
                    type='button'
                    variant='ghost'
                    size='sm'
                    disabled={
                      !policy.auto_ban_enabled &&
                      policy.ban_scope !== 'session_only'
                    }
                    className='h-7 shrink-0 text-xs text-teal-600 hover:text-teal-700 dark:text-teal-400'
                    onClick={() =>
                      setEditingRow(
                        editingRow === 'sinkhole' ? null : 'sinkhole'
                      )
                    }
                  >
                    {editingRow === 'sinkhole'
                      ? t('Cancel', '取消')
                      : t('Edit', '编辑')}
                  </Button>
                </div>

                {editingRow === 'sinkhole' && (
                  <div className='mt-3 flex items-center gap-2 border-t border-border/50 pt-3'>
                    <span className='text-xs text-muted-foreground'>
                      {t('Sinkhole duration (seconds):', '黑洞隔离时长（秒）：')}
                    </span>
                    <Input
                      type='number'
                      min={30}
                      max={86400}
                      value={sinkholeSecsInput}
                      onChange={(e) => setSinkholeSecsInput(e.target.value)}
                      className='h-8 w-28 font-mono text-xs'
                    />
                    <Button
                      size='sm'
                      className='h-8 text-xs'
                      disabled={savingPolicy}
                      onClick={() =>
                        patchPolicy(
                          {
                            sinkhole_duration_secs: Math.max(
                              30,
                              Number(sinkholeSecsInput) || 900
                            ),
                          },
                          t('Sinkhole duration saved', '黑洞时长已保存')
                        )
                      }
                    >
                      {t('Save', '保存')}
                    </Button>
                  </div>
                )}
              </div>

              {/* Strategy Row 3: Localhost Exemption */}
              <div className='rounded-xl border border-border/70 bg-card p-4 shadow-2xs'>
                <div className='flex items-center justify-between gap-4'>
                  <div className='flex items-center gap-3.5'>
                    <Switch
                      checked={policy.exempt_loopback_auto_ban}
                      disabled={savingPolicy}
                      onCheckedChange={(v) =>
                        patchPolicy(
                          { exempt_loopback_auto_ban: v },
                          v
                            ? t(
                                'Localhost 127.0.0.1 exempted from auto-ban',
                                '已开启本机 127.0.0.1 自动封禁豁免'
                              )
                            : t(
                                'Localhost 127.0.0.1 can now be auto-banned',
                                '已取消本机 127.0.0.1 自动封禁豁免'
                              )
                        )
                      }
                    />
                    <div className='space-y-0.5'>
                      <div className='text-sm font-medium text-foreground'>
                        {t('Exempt Localhost (127.0.0.1 / ::1)', '本机调试豁免（127.0.0.1 / ::1）')}
                      </div>
                      <p className='text-xs text-muted-foreground'>
                        {isZh ? (
                          <>
                            永远不对本机回环地址{' '}
                            <span className='font-mono font-semibold text-teal-600 dark:text-teal-400'>
                              127.0.0.1
                            </span>{' '}
                            触发自动封禁或种诱捕 Cookie；本地测试攻击仍会正常返回 403，但不会锁死自己
                          </>
                        ) : (
                          <>
                            Never auto-ban or plant decoy cookies on loopback{' '}
                            <span className='font-mono font-semibold text-teal-600 dark:text-teal-400'>
                              127.0.0.1
                            </span>
                            ; local attack tests still return 403 without locking you out
                          </>
                        )}
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(unbanTarget)}
        onOpenChange={(o) => !o && setUnbanTarget(null)}
        title={t('Unban IP', '确认解封 IP')}
        desc={t(
          `Immediately unban "${unbanTarget?.client_ip ?? ''}" and invalidate old decoy cookies?`,
          `确定立即解封「${unbanTarget?.client_ip ?? ''}」并使旧诱捕 Cookie 自动失效吗？`
        )}
        confirmText={t('Unban', '确认解封')}
        isLoading={unbanning}
        handleConfirm={handleConfirmUnban}
      />

      <ConfirmDialog
        open={Boolean(allowTarget)}
        onOpenChange={(o) => !o && setAllowTarget(null)}
        title={t('Unban & Add to Allowlist', '解封并加入白名单')}
        desc={t(
          `Unban "${allowTarget?.client_ip ?? ''}" and add it to the permanent IP allowlist?`,
          `确定解封「${allowTarget?.client_ip ?? ''}」并将其加入永久白名单吗？`
        )}
        confirmText={t('Unban & Allowlist', '解封并加白')}
        isLoading={allowing}
        handleConfirm={handleConfirmAllow}
      />

      <ConfirmDialog
        open={clearAllOpen}
        onOpenChange={setClearAllOpen}
        title={t('Unban All Active IPs', '解封全部 IP')}
        desc={t(
          'Immediately release all Sinkhole, AI Quarantine, and CC Rate-Limit IP bans?',
          '确定立即解除所有黑洞、AI 隔离和 CC 限流封禁吗？'
        )}
        confirmText={t('Unban All', '确认解封全部')}
        destructive
        isLoading={clearingAll}
        handleConfirm={handleConfirmClearAll}
      />
    </>
  )
}
