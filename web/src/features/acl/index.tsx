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
import { ScopedEventsPanel } from '@/components/scoped-event-views'
import { ActionBadge } from '@/components/waf-badges'
import { RuleDialog } from '@/features/protections/rule-dialog'

export function AclPage() {
  const search = useSearch({ from: '/_authenticated/acl/' })
  const [activeTab, setActiveTab] = useState<'ip' | 'rules' | 'logs'>(
    search.tab ?? 'ip'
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
      const [r, ips] = await Promise.all([api.getRules(), api.getIpLists()])
      setRules(r)
      setIpLists(ips)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载黑白名单配置失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const handleSaveRule = async (rule: CustomRule, isEdit: boolean) => {
    if (isEdit) {
      await api.updateRule(rule.id, rule)
      toast.success(`规则「${rule.name}」已更新`)
    } else {
      await api.createRule(rule)
      toast.success(`规则「${rule.name}」已创建`)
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
      toast.success(`规则「${rule.name}」已${next ? '启用' : '停用'}`)
    } catch (err) {
      setRules((prev) => prev.map((r) => (r.id === rule.id ? rule : r)))
      toast.error(err instanceof Error ? err.message : '切换失败')
    }
  }

  const handleConfirmDeleteRule = async () => {
    if (!deleteRuleTarget) return
    setDeletingRule(true)
    try {
      await api.deleteRule(deleteRuleTarget.id)
      toast.success(`规则「${deleteRuleTarget.name}」已删除`)
      setDeleteRuleTarget(null)
      await loadData()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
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
        `已将 ${cidr} 加入 IP ${ipType === 'deny' ? '黑名单' : '白名单'}`
      )
      setNewCidr('')
      setNewComment('')
      await loadData()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '添加失败')
    } finally {
      setAddingIp(false)
    }
  }

  const handleConfirmDeleteIp = async () => {
    if (!deleteIpTarget) return
    setDeletingIp(true)
    try {
      await api.deleteIpEntry(deleteIpTarget.id)
      toast.success(`已移除 ${deleteIpTarget.cidr}`)
      setDeleteIpTarget(null)
      await loadData()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '移除失败')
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

      <Main className='space-y-6'>
        <PageHeader
          title='黑白名单'
          description='管理 L0 IP/CIDR 黑白名单与多条件自定义规则（AND / OR 组合路径、Header、UA 等），实时生效'
          actions={
            <>
              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                onClick={loadData}
                disabled={loading}
              >
                <RefreshCw
                  className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
                />
                刷新
              </Button>
              <Button
                size='sm'
                className='h-9 px-3.5 text-xs'
                onClick={() => {
                  setActiveTab('rules')
                  setEditingRule(null)
                  setRuleDialogOpen(true)
                }}
              >
                <Plus className='size-4' />
                新建自定义规则
              </Button>
            </>
          }
        />

        <Tabs
          value={activeTab}
          onValueChange={(v) => setActiveTab(v as 'ip' | 'rules' | 'logs')}
          className='space-y-5'
        >
          <TabsList className='h-9 border border-border/70 bg-card p-1'>
            <TabsTrigger value='ip' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ListFilter className='size-3.5' />
              IP 黑白名单 ({ipLists.length})
            </TabsTrigger>
            <TabsTrigger value='rules' className='h-7 gap-1.5 px-3.5 text-xs'>
              <FileCode2 className='size-3.5' />
              自定义规则 ({rules.length})
            </TabsTrigger>
            <TabsTrigger value='logs' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldAlert className='size-3.5' />
              命中记录
            </TabsTrigger>
          </TabsList>

          {/* Tab 1: IP 黑白名单 */}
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
                    黑名单 ({denyIpCount})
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
                    白名单 ({allowIpCount})
                  </button>
                </div>

                <form
                  onSubmit={handleAddIp}
                  className='flex flex-1 flex-wrap items-center gap-2 lg:max-w-xl lg:flex-nowrap'
                >
                  <Input
                    value={newCidr}
                    onChange={(e) => setNewCidr(e.target.value)}
                    placeholder='IP 或 CIDR（如 203.0.113.5/32）'
                    className='h-8 flex-1 bg-background font-mono text-xs'
                  />
                  <Input
                    value={newComment}
                    onChange={(e) => setNewComment(e.target.value)}
                    placeholder='备注（可选）'
                    className='h-8 w-36 bg-background text-xs'
                  />
                  <Button
                    type='submit'
                    size='sm'
                    className='h-8 shrink-0 text-xs'
                    disabled={addingIp || !newCidr.trim()}
                  >
                    <Plus className='size-3.5' />
                    加入{ipType === 'deny' ? '黑名单' : '白名单'}
                  </Button>
                </form>
              </div>

              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='ps-5'>IP / CIDR</TableHead>
                    <TableHead>名单类型</TableHead>
                    <TableHead>备注</TableHead>
                    <TableHead>添加时间</TableHead>
                    <TableHead className='pe-5 text-right'>操作</TableHead>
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
                            暂无 IP {ipType === 'deny' ? '黑名单' : '白名单'}
                            记录，可在上方快捷添加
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
                            {item.list_type === 'deny' ? '黑名单' : '白名单'}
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
                            移除
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </TabsContent>

          {/* Tab 2: 自定义规则 */}
          <TabsContent value='rules'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='flex flex-wrap items-center justify-between gap-3 border-b border-border/60 bg-muted/20 px-5 py-3.5'>
                <div className='flex flex-wrap items-center gap-1.5'>
                  {[
                    { id: 'all' as const, label: `全部规则 (${rules.length})` },
                    {
                      id: 'allow' as const,
                      label: `白名单放行 (${allowRulesCount})`,
                    },
                    {
                      id: 'deny' as const,
                      label: `黑名单拦截 (${denyRulesCount})`,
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
                    <TableHead className='w-16 ps-5'>启用</TableHead>
                    <TableHead>规则名称</TableHead>
                    <TableHead>匹配条件</TableHead>
                    <TableHead>动作 / 评分</TableHead>
                    <TableHead>备注</TableHead>
                    <TableHead className='pe-5 text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredRules.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className='py-14 text-center'>
                        <div className='flex flex-col items-center gap-2.5 text-muted-foreground'>
                          <FileCode2 className='size-6 opacity-50' />
                          <p className='text-sm'>暂无匹配的自定义访问控制规则</p>
                          <Button
                            size='sm'
                            onClick={() => {
                              setEditingRule(null)
                              setRuleDialogOpen(true)
                            }}
                          >
                            <Plus className='size-4' />
                            新建自定义规则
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
                                title='编辑规则'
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
                                title='删除规则'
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

          {/* Tab 3: 命中记录 */}
          <TabsContent value='logs'>
            <ScopedEventsPanel
              scope='acl'
              defaultView='events'
              eventTabLabel='命中事件'
              logTabLabel='命中日志'
              emptyEventsText='暂无黑白名单或自定义规则命中事件'
              emptyLogsText='暂无黑白名单或自定义规则命中日志'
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
          title='删除自定义规则'
          desc={`确定删除规则「${deleteRuleTarget?.name ?? ''}」吗？`}
          confirmText='删除规则'
          destructive
          isLoading={deletingRule}
          handleConfirm={handleConfirmDeleteRule}
        />
        <ConfirmDialog
          open={Boolean(deleteIpTarget)}
          onOpenChange={(o) => !o && setDeleteIpTarget(null)}
          title='移除 IP 名单记录'
          desc={`确定从${deleteIpTarget?.list_type === 'deny' ? '黑名单' : '白名单'}中移除 ${deleteIpTarget?.cidr ?? ''} 吗？`}
          confirmText='确认移除'
          destructive
          isLoading={deletingIp}
          handleConfirm={handleConfirmDeleteIp}
        />
      </Main>
    </>
  )
}
