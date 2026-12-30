import { useCallback, useEffect, useState } from 'react'
import { Link, useSearch } from '@tanstack/react-router'
import {
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  Download,
  FileCode2,
  Pencil,
  Plus,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react'
import { toast } from 'sonner'
import type { CustomRule, IpListEntry } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, makeId } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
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
import { ActionBadge } from '@/components/waf-badges'
import { RuleDialog } from '@/features/protections/rule-dialog'

export function AclRulesPage() {
  const { t } = useI18n()
  const search = useSearch({ from: '/_authenticated/acl/rules' })
  const [activeTab, setActiveTab] = useState<'allow' | 'deny' | 'ip'>(
    search.tab === 'ip' || search.tab === 'deny' ? search.tab : 'allow'
  )

  useEffect(() => {
    if (search.tab === 'allow' || search.tab === 'deny' || search.tab === 'ip') {
      setActiveTab(search.tab)
    }
  }, [search.tab])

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
      toast.error(
        err instanceof Error
          ? err.message
          : tr(
              'Failed to load access control configuration',
              '加载黑白名单配置失败'
            )
      )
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

  const handleMoveRule = async (ruleId: string, delta: -1 | 1) => {
    const idx = rules.findIndex((x) => x.id === ruleId)
    const nextIdx = idx + delta
    if (idx < 0 || nextIdx < 0 || nextIdx >= rules.length) return
    const nextOrder = [...rules]
    const [item] = nextOrder.splice(idx, 1)
    nextOrder.splice(nextIdx, 0, item)
    setRules(nextOrder)
    try {
      await api.reorderRules(nextOrder.map((x) => x.id))
      toast.success(t('Rule priority updated', '规则执行优先级已更新'))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Reorder failed')
      loadData()
    }
  }

  const handleImportRulesJson = async () => {
    const raw = window.prompt(
      t('Paste exported JSON rules array:', '请粘贴导出的自定义规则 JSON 数组：')
    )
    if (!raw) return
    try {
      const parsed = JSON.parse(raw)
      if (!Array.isArray(parsed)) throw new Error('Expected JSON array')
      const r = await api.importRules(parsed, false)
      toast.success(t(`Imported ${r.imported} rules`, `成功导入 ${r.imported} 条规则`))
      loadData()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Invalid JSON')
    }
  }

  const allowRules = rules.filter((r) => r.action === 'allow')
  const denyRules = rules.filter((r) => r.action !== 'allow')
  const filteredIps = ipLists.filter((x) => x.list_type === ipType)
  const denyIpCount = ipLists.filter((x) => x.list_type === 'deny').length
  const allowIpCount = ipLists.filter((x) => x.list_type === 'allow').length

  const renderRulesTable = (list: CustomRule[], emptyLabel: string) => (
    <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
      <Table>
        <TableHeader>
          <TableRow className='hover:bg-transparent'>
            <TableHead className='w-16 ps-5'>{t('Enabled', '启用')}</TableHead>
            <TableHead>{t('Rule', '规则名称')}</TableHead>
            <TableHead>{t('Conditions', '匹配条件')}</TableHead>
            <TableHead>{t('Action / Score', '动作 / 评分')}</TableHead>
            <TableHead>{t('Hits / Author', '命中 / 作者')}</TableHead>
            <TableHead className='pe-5 text-right'>
              {t('Actions', '操作')}
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {list.length === 0 ? (
            <TableRow>
              <TableCell colSpan={6} className='py-14 text-center'>
                <div className='flex flex-col items-center gap-2.5 text-muted-foreground'>
                  <FileCode2 className='size-6 opacity-50' />
                  <p className='text-sm'>{emptyLabel}</p>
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
            list.map((r) => {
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
                <TableRow key={r.id}>
                  <TableCell className='ps-5'>
                    <Switch
                      checked={r.enabled}
                      onCheckedChange={() => handleToggleRule(r)}
                    />
                  </TableCell>
                  <TableCell>
                    <div className='font-medium'>{r.name}</div>
                    <div className='font-mono text-xs text-muted-foreground'>
                      {r.id}
                    </div>
                  </TableCell>
                  <TableCell>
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
                          className='rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-xs'
                        >
                          {c.key}
                          {c.header_name ? `[${c.header_name}]` : ''} {c.op}{' '}
                          &ldquo;{c.value}&rdquo;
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
                  <TableCell className='text-xs text-muted-foreground whitespace-nowrap'>
                    <div className='font-mono tabular-nums'>
                      {t('Today', '今日')} {r.hits_today ?? 0} / {t('Total', '累计')} {r.hits_total ?? 0}
                    </div>
                    <div className='text-[11px]'>
                      {r.author || 'admin'} · {r.phase === 'response' ? 'resp' : 'req'}
                    </div>
                  </TableCell>
                  <TableCell className='pe-5 text-right whitespace-nowrap'>
                    <div className='inline-flex items-center gap-1'>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-7'
                        title={t('Move up', '上移优先级')}
                        onClick={() => handleMoveRule(r.id, -1)}
                      >
                        <ArrowUp className='size-3.5' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-7'
                        title={t('Move down', '下移优先级')}
                        onClick={() => handleMoveRule(r.id, 1)}
                      >
                        <ArrowDown className='size-3.5' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-7'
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
                        className='size-7 text-muted-foreground hover:text-destructive'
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
  )

  return (
    <>
      <WafHeader
        breadcrumbs={[
          { label: t('Access Control', '黑白名单'), to: '/acl' },
          { label: t('Rules & IP Lists', '规则与 IP 名单') },
        ]}
      />

      <Main className='space-y-5'>
        <div className='flex flex-wrap items-center justify-between gap-3'>
          <div>
            <h1 className='text-xl font-semibold tracking-tight'>
              {t('Access Control & Custom Rules', '黑白名单与自定义规则')}
            </h1>
            <p className='mt-0.5 text-sm text-muted-foreground'>
              {t(
                'Manage allowlist rules, multi-condition block rules, and L0 IP/CIDR lists',
                '统一管理放行白名单规则、多条件黑名单规则与 L0 IP/CIDR 名单组'
              )}
            </p>
          </div>
          <div className='flex items-center gap-2'>
            <Button variant='outline' size='sm' className='h-8 text-xs' asChild>
              <a href={api.rulesExportUrl()} download='nanowaf-custom-rules.json'>
                <Download className='size-3.5' />
                {t('Export', '导出')}
              </a>
            </Button>
            <Button
              variant='outline'
              size='sm'
              className='h-8 text-xs'
              onClick={handleImportRulesJson}
            >
              <Upload className='size-3.5' />
              {t('Import', '导入')}
            </Button>
          </div>
          <div className='flex flex-wrap items-center gap-2'>
            <Button
              variant='outline'
              size='sm'
              className='h-9 bg-card text-xs'
              asChild
            >
              <Link to='/acl'>
                <ArrowLeft className='size-3.5' />
                {t('Back to Logs', '返回命中日志')}
              </Link>
            </Button>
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
              {t('Refresh', '刷新')}
            </Button>
            {activeTab !== 'ip' && (
              <Button
                size='sm'
                className='h-9 text-xs'
                onClick={() => {
                  setEditingRule(null)
                  setRuleDialogOpen(true)
                }}
              >
                <Plus className='size-4' />
                {t('New Rule', '新建规则')}
              </Button>
            )}
          </div>
        </div>

        <Tabs
          value={activeTab}
          onValueChange={(v) => setActiveTab(v as 'allow' | 'deny' | 'ip')}
          className='space-y-4'
        >
          <TabsList className='border border-border/70 bg-card p-1'>
            <TabsTrigger value='allow' className='px-4 text-xs'>
              {t('Allow Rules', '白名单规则')} ({allowRules.length})
            </TabsTrigger>
            <TabsTrigger value='deny' className='px-4 text-xs'>
              {t('Block Rules', '黑名单规则')} ({denyRules.length})
            </TabsTrigger>
            <TabsTrigger value='ip' className='px-4 text-xs'>
              {t('IP Lists', 'IP 组与黑白名单')} ({ipLists.length})
            </TabsTrigger>
          </TabsList>

          <TabsContent value='allow'>
            {renderRulesTable(
              allowRules,
              t('No allowlist rules configured', '暂无白名单放行规则')
            )}
          </TabsContent>

          <TabsContent value='deny'>
            {renderRulesTable(
              denyRules,
              t(
                'No blocklist or custom deny rules configured',
                '暂无黑名单或自定义拦截规则'
              )
            )}
          </TabsContent>

          <TabsContent value='ip' className='space-y-4'>
            <div className='rounded-xl border border-border/70 bg-card p-5 shadow-2xs'>
              <div className='flex flex-col justify-between gap-3 sm:flex-row sm:items-center'>
                <div className='inline-flex items-center rounded-lg bg-muted p-1 text-xs'>
                  <button
                    type='button'
                    onClick={() => setIpType('deny')}
                    className={`h-8 rounded-md px-3.5 transition-colors ${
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
                    className={`h-8 rounded-md px-3.5 transition-colors ${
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
                  className='flex flex-1 flex-wrap items-center gap-2 sm:max-w-xl sm:flex-nowrap'
                >
                  <Input
                    value={newCidr}
                    onChange={(e) => setNewCidr(e.target.value)}
                    placeholder={t(
                      'Enter IP or CIDR (e.g. 203.0.113.5 or 10.0.0.0/8)',
                      '输入 IP 或 CIDR（如 203.0.113.5 或 10.0.0.0/8）'
                    )}
                    className='h-9 flex-1 font-mono text-xs'
                  />
                  <Input
                    value={newComment}
                    onChange={(e) => setNewComment(e.target.value)}
                    placeholder={t('Note (optional)', '备注（可选）')}
                    className='h-9 w-36 text-xs sm:w-40'
                  />
                  <Button
                    type='submit'
                    size='sm'
                    className='h-9 shrink-0 text-xs'
                    disabled={addingIp || !newCidr.trim()}
                  >
                    <Plus className='size-4' />
                    {ipType === 'deny'
                      ? t('Add to Blocklist', '加入黑名单')
                      : t('Add to Allowlist', '加入白名单')}
                  </Button>
                </form>
              </div>
            </div>

            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <Table>
                <TableHeader>
                  <TableRow className='hover:bg-transparent'>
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
        </Tabs>

        <RuleDialog
          open={ruleDialogOpen}
          onOpenChange={setRuleDialogOpen}
          initialRule={editingRule}
          defaultAction={activeTab === 'allow' ? 'allow' : 'block'}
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
