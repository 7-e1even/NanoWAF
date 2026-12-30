import { useCallback, useEffect, useState } from 'react'
import { useSearch } from '@tanstack/react-router'
import {
  FileCode2,
  ListFilter,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type { CustomRule, IpListEntry } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, makeId } from '@/lib/format'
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
import { WafHeader } from '@/components/layout/waf-header'
import { ScopedEventsPanel } from '@/components/scoped-event-views'
import { ActionBadge } from '@/components/waf-badges'
import { RuleDialog } from '@/features/protections/rule-dialog'
import { ActiveBansPanel } from './active-bans-panel'

export function AclPage() {
  const { t } = useI18n()
  const search = useSearch({ from: '/_authenticated/acl/' })
  const quarantinedCount = useWafStore((s) => s.quarantinedCount)
  const setQuarantinedCount = useWafStore((s) => s.setQuarantinedCount)
  const [activeTab, setActiveTab] = useState<'bans' | 'ip' | 'rules' | 'logs'>(
    search.tab ?? 'bans'
  )
  const [ruleKind, setRuleKind] = useState<'all' | 'allow' | 'deny'>(
    search.kind ?? 'all'
  )

  useEffect(() => {
    if (search.tab) setActiveTab(search.tab)
    if (search.kind) setRuleKind(search.kind)
  }, [search.tab, search.kind])

  const [rules, setRules] = useState<CustomRule[]>([])
  const [ipLists, setIpLists] = useState<IpListEntry[]>([])
  const [activeBansCount, setActiveBansCount] = useState(quarantinedCount)
  const [loading, setLoading] = useState(true)

  // Custom rule modal
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<CustomRule | null>(null)
  const [deleteRuleTarget, setDeleteRuleTarget] = useState<CustomRule | null>(
    null
  )
  const [deletingRule, setDeletingRule] = useState(false)

  // IP list quick-add
  const [ipType, setIpType] = useState<'deny' | 'allow'>('deny')
  const [newCidr, setNewCidr] = useState('')
  const [newComment, setNewComment] = useState('')
  const [addingIp, setAddingIp] = useState(false)
  const [deleteIpTarget, setDeleteIpTarget] = useState<IpListEntry | null>(null)
  const [deletingIp, setDeletingIp] = useState(false)

  const loadData = useCallback(async () => {
    setLoading(true)
    try {
      const [r, ips, bansRes] = await Promise.all([
        api.getRules(),
        api.getIpLists(),
        api.getBans().catch(() => null),
      ])
      setRules(r)
      setIpLists(ips)
      if (bansRes) {
        setActiveBansCount(bansRes.total)
        setQuarantinedCount(bansRes.total)
      }
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr(
              'Failed to load access control configuration',
              '加载封禁与黑白名单配置失败'
            )
      )
    } finally {
      setLoading(false)
    }
  }, [setQuarantinedCount])

  useEffect(() => {
    loadData()
  }, [loadData])

  const handleSaveRule = async (rule: CustomRule, isEdit: boolean) => {
    if (isEdit) {
      await api.updateRule(rule.id, rule)
      toast.success(t(`Rule "${rule.name}" updated`, `规则「${rule.name}」已更新`))
    } else {
      await api.createRule(rule)
      toast.success(t(`Rule "${rule.name}" created`, `规则「${rule.name}」已创建`))
    }
    await loadData()
  }

  const handleToggleRule = async (rule: CustomRule) => {
    const next = !rule.enabled
    setRules((prev) =>
      prev.map((r) => (r.id === rule.id ? { ...r, enabled: next } : r))
    )
    try {
      await api.toggleRule(rule.id, next)
      toast.success(
        t(
          `Rule "${rule.name}" ${next ? 'enabled' : 'disabled'}`,
          `规则「${rule.name}」已${next ? '启用' : '停用'}`
        )
      )
    } catch (err) {
      setRules((prev) => prev.map((r) => (r.id === rule.id ? rule : r)))
      toast.error(
        err instanceof Error ? err.message : t('Failed to toggle rule', '切换失败')
      )
    }
  }

  const handleConfirmDeleteRule = async () => {
    if (!deleteRuleTarget) return
    setDeletingRule(true)
    try {
      await api.deleteRule(deleteRuleTarget.id)
      toast.success(
        t(
          `Rule "${deleteRuleTarget.name}" deleted`,
          `规则「${deleteRuleTarget.name}」已删除`
        )
      )
      setDeleteRuleTarget(null)
      await loadData()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to delete rule', '删除失败')
      )
    } finally {
      setDeletingRule(false)
    }
  }

  const handleAddIp = async (e: React.FormEvent) => {
    e.preventDefault()
    const raw = newCidr.trim()
    if (!raw) return
    const cidr = raw.includes('/')
      ? raw
      : raw.includes(':')
        ? `${raw}/128`
        : `${raw}/32`
    setAddingIp(true)
    try {
      await api.upsertIpEntry({
        id: makeId(ipType),
        cidr,
        list_type: ipType,
        comment: newComment.trim(),
        enabled: true,
        created_at: new Date().toISOString(),
      })
      toast.success(
        t(
          `Added ${cidr} to IP ${ipType === 'deny' ? 'blocklist' : 'allowlist'}`,
          `已将 ${cidr} 加入 IP ${ipType === 'deny' ? '黑名单' : '白名单'}`
        )
      )
      setNewCidr('')
      setNewComment('')
      await loadData()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to add IP entry', '添加失败')
      )
    } finally {
      setAddingIp(false)
    }
  }

  const handleConfirmDeleteIp = async () => {
    if (!deleteIpTarget) return
    setDeletingIp(true)
    try {
      await api.deleteIpEntry(deleteIpTarget.id)
      toast.success(
        t(`Removed ${deleteIpTarget.cidr}`, `已移除 ${deleteIpTarget.cidr}`)
      )
      setDeleteIpTarget(null)
      await loadData()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to remove IP entry', '移除失败')
      )
    } finally {
      setDeletingIp(false)
    }
  }

  const allowRulesCount = rules.filter((r) => r.action === 'allow').length
  const denyRulesCount = rules.filter((r) => r.action !== 'allow').length
  const filteredRules = rules.filter((r) => {
    if (ruleKind === 'allow') return r.action === 'allow'
    if (ruleKind === 'deny') return r.action !== 'allow'
    return true
  })

  const filteredIps = ipLists.filter((x) => x.list_type === ipType)
  const denyIpCount = ipLists.filter((x) => x.list_type === 'deny').length
  const allowIpCount = ipLists.filter((x) => x.list_type === 'allow').length

  return (
    <>
      <WafHeader />

      <Main className='space-y-4'>
        <Tabs
          value={activeTab}
          onValueChange={(v) =>
            setActiveTab(v as 'bans' | 'ip' | 'rules' | 'logs')
          }
          className='space-y-4'
        >
          {/* Single SafeLine-style white top toolbar: Tabs on left, primary actions on right */}
          <div className='flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/60 bg-card px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.03)]'>
            <TabsList className='h-8 bg-muted p-0.5'>
              <TabsTrigger value='bans' className='h-7 gap-1.5 px-3 text-xs'>
                <ShieldBan className='size-3.5' />
                {t('Banned IPs', '已封禁 IP')}
                {activeBansCount > 0 && (
                  <Badge
                    variant='destructive'
                    className='ms-0.5 rounded-full px-1.5 py-0 font-mono text-[10px]'
                  >
                    {activeBansCount}
                  </Badge>
                )}
              </TabsTrigger>
              <TabsTrigger value='ip' className='h-7 gap-1.5 px-3 text-xs'>
                <ListFilter className='size-3.5' />
                {t('IP Lists', '静态黑白名单')} ({ipLists.length})
              </TabsTrigger>
              <TabsTrigger value='rules' className='h-7 gap-1.5 px-3 text-xs'>
                <FileCode2 className='size-3.5' />
                {t('Custom Rules', '自定义规则')} ({rules.length})
              </TabsTrigger>
              <TabsTrigger value='logs' className='h-7 gap-1.5 px-3 text-xs'>
                <ShieldAlert className='size-3.5' />
                {t('Match Logs', '命中记录')}
              </TabsTrigger>
            </TabsList>

            <div className='flex items-center gap-2'>
              <Button
                variant='outline'
                size='sm'
                className='h-8 text-xs'
                onClick={loadData}
                disabled={loading}
              >
                <RefreshCw
                  className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
                />
                {t('Refresh', '刷新')}
              </Button>
              <Button
                size='sm'
                className='h-8 px-3 text-xs'
                onClick={() => {
                  setActiveTab('rules')
                  setEditingRule(null)
                  setRuleDialogOpen(true)
                }}
              >
                <Plus className='size-3.5' />
                {t('New Rule', '添加规则')}
              </Button>
            </div>
          </div>

          {/* Tab 0: Unified Active IP Bans & Auto-Ban Switches */}
          <TabsContent value='bans'>
            <ActiveBansPanel
              onBansChanged={setActiveBansCount}
              onAllowlisted={loadData}
            />
          </TabsContent>

          {/* Tab 1: IP Lists */}
          <TabsContent value='ip' className='space-y-4'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='flex flex-col justify-between gap-3 border-b border-border/60 bg-muted/20 px-5 py-3.5 lg:flex-row lg:items-center'>
                <div className='inline-flex items-center rounded-lg bg-muted p-1 text-xs'>
                  <button
                    type='button'
                    onClick={() => setIpType('deny')}
                    className={`h-7 rounded-md px-3 transition-colors ${
                      ipType === 'deny'
                        ? 'bg-background font-medium text-foreground shadow-xs'
                        : 'text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {t('Blocklist', '黑名单')} ({denyIpCount})
                  </button>
                  <button
                    type='button'
                    onClick={() => setIpType('allow')}
                    className={`h-7 rounded-md px-3 transition-colors ${
                      ipType === 'allow'
                        ? 'bg-background font-medium text-foreground shadow-xs'
                        : 'text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {t('Allowlist', '白名单')} ({allowIpCount})
                  </button>
                </div>

                <form
                  onSubmit={handleAddIp}
                  className='flex flex-1 flex-wrap items-center gap-2 lg:max-w-xl lg:flex-nowrap'
                >
                  <Input
                    value={newCidr}
                    onChange={(e) => setNewCidr(e.target.value)}
                    placeholder={t(
                      'IP or CIDR (e.g. 203.0.113.5/32)',
                      'IP 或 CIDR（如 203.0.113.5/32）'
                    )}
                    className='h-8 flex-1 bg-background font-mono text-xs'
                  />
                  <Input
                    value={newComment}
                    onChange={(e) => setNewComment(e.target.value)}
                    placeholder={t('Note (optional)', '备注（可选）')}
                    className='h-8 w-36 bg-background text-xs'
                  />
                  <Button
                    type='submit'
                    size='sm'
                    className='h-8 shrink-0 text-xs'
                    disabled={addingIp || !newCidr.trim()}
                  >
                    <Plus className='size-3.5' />
                    {ipType === 'deny'
                      ? t('Add to Blocklist', '加入黑名单')
                      : t('Add to Allowlist', '加入白名单')}
                  </Button>
                </form>
              </div>

              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='ps-5'>IP / CIDR</TableHead>
                    <TableHead>{t('List', '名单类型')}</TableHead>
                    <TableHead>{t('Note', '备注')}</TableHead>
                    <TableHead>{t('Created', '添加时间')}</TableHead>
                    <TableHead className='pe-5 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredIps.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className='py-14 text-center'>
                        <div className='flex flex-col items-center gap-2 text-muted-foreground'>
                          {ipType === 'deny' ? (
                            <ShieldBan className='size-6 opacity-50' />
                          ) : (
                            <ShieldCheck className='size-6 opacity-50' />
                          )}
                          <p className='text-sm'>
                            {ipType === 'deny'
                              ? t(
                                  'No IP blocklist entries yet. Add one above.',
                                  '暂无 IP 黑名单记录，可在上方快捷添加'
                                )
                              : t(
                                  'No IP allowlist entries yet. Add one above.',
                                  '暂无 IP 白名单记录，可在上方快捷添加'
                                )}
                          </p>
                        </div>
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredIps.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell className='ps-5 font-mono text-xs font-medium'>
                          {item.cidr}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              item.list_type === 'deny'
                                ? 'destructive'
                                : 'outline'
                            }
                          >
                            {item.list_type === 'deny'
                              ? t('Blocklist', '黑名单')
                              : t('Allowlist', '白名单')}
                          </Badge>
                        </TableCell>
                        <TableCell className='text-xs text-muted-foreground'>
                          {item.comment || '-'}
                        </TableCell>
                        <TableCell className='text-xs text-muted-foreground tabular-nums'>
                          {formatDateTimeFull(item.created_at)}
                        </TableCell>
                        <TableCell className='pe-5 text-right'>
                          <Button
                            variant='ghost'
                            size='sm'
                            className='h-7 text-xs text-muted-foreground hover:text-destructive'
                            onClick={() => setDeleteIpTarget(item)}
                          >
                            <Trash2 className='size-3.5' />
                            {t('Remove', '移除')}
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          {/* Tab 2: Custom Rules */}
          <TabsContent value='rules'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='flex flex-wrap items-center justify-between gap-3 border-b border-border/60 bg-muted/20 px-5 py-3.5'>
                <div className='flex flex-wrap items-center gap-1.5'>
                  {[
                    {
                      id: 'all' as const,
                      label: `${t('All Rules', '全部规则')} (${rules.length})`,
                    },
                    {
                      id: 'allow' as const,
                      label: `${t('Allow Rules', '白名单放行')} (${allowRulesCount})`,
                    },
                    {
                      id: 'deny' as const,
                      label: `${t('Block Rules', '黑名单拦截')} (${denyRulesCount})`,
                    },
                  ].map((pill) => (
                    <button
                      key={pill.id}
                      type='button'
                      onClick={() => setRuleKind(pill.id)}
                      className={`h-7 rounded-md border px-2.5 text-xs transition-colors ${
                        ruleKind === pill.id
                          ? 'border-foreground/30 bg-background font-medium text-foreground shadow-2xs'
                          : 'border-transparent text-muted-foreground hover:bg-background/70 hover:text-foreground'
                      }`}
                    >
                      {pill.label}
                    </button>
                  ))}
                </div>
              </div>

              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-16 ps-5'>
                      {t('Enabled', '启用')}
                    </TableHead>
                    <TableHead>{t('Rule', '规则名称')}</TableHead>
                    <TableHead>{t('Conditions', '匹配条件')}</TableHead>
                    <TableHead>{t('Action / Score', '动作 / 评分')}</TableHead>
                    <TableHead>{t('Note', '备注')}</TableHead>
                    <TableHead className='pe-5 text-right'>
                      {t('Actions', '操作')}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredRules.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className='py-14 text-center'>
                        <div className='flex flex-col items-center gap-2.5 text-muted-foreground'>
                          <FileCode2 className='size-6 opacity-50' />
                          <p className='text-sm'>
                            {t(
                              'No matching custom access control rules',
                              '暂无匹配的自定义访问控制规则'
                            )}
                          </p>
                          <Button
                            size='sm'
                            onClick={() => {
                              setEditingRule(null)
                              setRuleDialogOpen(true)
                            }}
                          >
                            <Plus className='size-4' />
                            {t('New Custom Rule', '新建自定义规则')}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredRules.map((r) => {
                      const conds =
                        r.conditions && r.conditions.length > 0
                          ? r.conditions
                          : [
                              {
                                key: r.target,
                                op: r.match_type,
                                value: r.pattern,
                                header_name: r.header_name,
                              },
                            ]
                      return (
                        <TableRow
                          key={r.id}
                          className={!r.enabled ? 'opacity-60' : undefined}
                        >
                          <TableCell className='ps-5'>
                            <Switch
                              checked={r.enabled}
                              onCheckedChange={() => handleToggleRule(r)}
                            />
                          </TableCell>
                          <TableCell>
                            <div className='text-sm font-medium'>{r.name}</div>
                            <div className='font-mono text-xs text-muted-foreground'>
                              {r.id}
                            </div>
                          </TableCell>
                          <TableCell className='max-w-[360px] whitespace-normal'>
                            <div className='flex flex-wrap items-center gap-1.5'>
                              <Badge
                                variant='secondary'
                                className='font-mono uppercase'
                              >
                                {r.match_mode === 'any' ? 'OR' : 'AND'}
                              </Badge>
                              {conds.map((c, idx) => (
                                <span
                                  key={idx}
                                  className='inline-block max-w-[280px] truncate rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-xs'
                                >
                                  {c.key}
                                  {c.header_name ? `[${c.header_name}]` : ''}{' '}
                                  {c.op} &ldquo;{c.value}&rdquo;
                                </span>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell className='whitespace-nowrap'>
                            <div className='flex items-center gap-1.5'>
                              <ActionBadge action={r.action} />
                              <span className='font-mono text-xs text-muted-foreground tabular-nums'>
                                +{r.score}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell className='max-w-[200px] truncate text-xs text-muted-foreground'>
                            {r.comment || '-'}
                          </TableCell>
                          <TableCell className='pe-5 text-right whitespace-nowrap'>
                            <div className='inline-flex items-center gap-1'>
                              <Button
                                variant='ghost'
                                size='icon'
                                className='size-8'
                                title={t('Edit rule', '编辑规则')}
                                onClick={() => {
                                  setEditingRule(r)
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
                                onClick={() => setDeleteRuleTarget(r)}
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
          </TabsContent>

          {/* Tab 3: Match Logs */}
          <TabsContent value='logs'>
            <ScopedEventsPanel
              scope='acl'
              defaultView='events'
              eventTabLabel={t('Events', '命中事件')}
              logTabLabel={t('Logs', '命中日志')}
              emptyEventsText={t(
                'No access control or custom rule match events',
                '暂无黑白名单或自定义规则命中事件'
              )}
              emptyLogsText={t(
                'No access control or custom rule match logs',
                '暂无黑白名单或自定义规则命中日志'
              )}
            />
          </TabsContent>
        </Tabs>

        <RuleDialog
          open={ruleDialogOpen}
          onOpenChange={setRuleDialogOpen}
          initialRule={editingRule}
          defaultAction={ruleKind === 'allow' ? 'allow' : 'block'}
          onSave={handleSaveRule}
        />
        <ConfirmDialog
          open={Boolean(deleteRuleTarget)}
          onOpenChange={(o) => !o && setDeleteRuleTarget(null)}
          title={t('Delete Custom Rule', '删除自定义规则')}
          desc={t(
            `Delete rule "${deleteRuleTarget?.name ?? ''}"?`,
            `确定删除规则「${deleteRuleTarget?.name ?? ''}」吗？`
          )}
          confirmText={t('Delete Rule', '删除规则')}
          destructive
          isLoading={deletingRule}
          handleConfirm={handleConfirmDeleteRule}
        />
        <ConfirmDialog
          open={Boolean(deleteIpTarget)}
          onOpenChange={(o) => !o && setDeleteIpTarget(null)}
          title={t('Remove IP List Entry', '移除 IP 名单记录')}
          desc={t(
            `Remove ${deleteIpTarget?.cidr ?? ''} from the ${deleteIpTarget?.list_type === 'deny' ? 'blocklist' : 'allowlist'}?`,
            `确定从${deleteIpTarget?.list_type === 'deny' ? '黑名单' : '白名单'}中移除 ${deleteIpTarget?.cidr ?? ''} 吗？`
          )}
          confirmText={t('Remove', '确认移除')}
          destructive
          isLoading={deletingIp}
          handleConfirm={handleConfirmDeleteIp}
        />
      </Main>
    </>
  )
}
