import { useCallback, useEffect, useState } from 'react'
import { Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type {
  AgentUaSigDef,
  DeclarativeRule,
  LureDef,
  RuleBundleDetail,
  TrapDef,
} from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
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
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'
import { ActionBadge, SeverityBadge } from '@/components/waf-badges'
import {
  AgentSigDialog,
  LureDialog,
  TrapDialog,
  WebRuleDialog,
} from './bundle-dialogs'

type BundleSection = 'rules' | 'agent_sigs' | 'lures' | 'traps'

type DeleteTarget =
  | { kind: 'web'; id: string; label: string }
  | { kind: 'sig'; pattern: string; label: string }
  | { kind: 'lure'; id: string; label: string }
  | { kind: 'trap'; id: string; label: string }

const CREATE_BUTTON_LABEL: Record<BundleSection, [string, string]> = {
  rules: ['New Virtual Patch', '新建虚拟补丁'],
  agent_sigs: ['New Scanner Signature', '新建扫描器特征'],
  lures: ['New Lure', '新建蜜罐诱饵'],
  traps: ['New Trap', '新建交互陷阱'],
}

export function RuleBundlePage({ embedded = false }: { embedded?: boolean }) {
  const { t, isZh } = useI18n()
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)
  const [bundle, setBundle] = useState<RuleBundleDetail | null>(null)
  const [section, setSection] = useState<BundleSection>('rules')
  const [search, setSearch] = useState('')
  const [reloading, setReloading] = useState(false)

  // Editor dialogs
  const [webDialogOpen, setWebDialogOpen] = useState(false)
  const [editingWebRule, setEditingWebRule] = useState<DeclarativeRule | null>(
    null
  )

  const [sigDialogOpen, setSigDialogOpen] = useState(false)
  const [editingSig, setEditingSig] = useState<AgentUaSigDef | null>(null)

  const [lureDialogOpen, setLureDialogOpen] = useState(false)
  const [editingLure, setEditingLure] = useState<LureDef | null>(null)

  const [trapDialogOpen, setTrapDialogOpen] = useState(false)
  const [editingTrap, setEditingTrap] = useState<TrapDef | null>(null)

  // Delete confirmation
  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadBundle = useCallback(async () => {
    try {
      const data = await api.getRuleBundle()
      setBundle(data)
      if (data.summary) setRuleBundle(data.summary)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load rule bundle', '加载规则包失败')
      )
    }
  }, [setRuleBundle])

  useEffect(() => {
    loadBundle()
  }, [loadBundle])

  const handleReload = async () => {
    setReloading(true)
    try {
      const res = await api.reloadRules()
      if (res.summary) setRuleBundle(res.summary)
      await loadBundle()
      toast.success(t('Rule bundle hot reloaded', '规则包已热重载'))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to reload', '重载失败'))
    } finally {
      setReloading(false)
    }
  }

  const openCreateDialog = () => {
    if (section === 'rules') {
      setEditingWebRule(null)
      setWebDialogOpen(true)
    } else if (section === 'agent_sigs') {
      setEditingSig(null)
      setSigDialogOpen(true)
    } else if (section === 'lures') {
      setEditingLure(null)
      setLureDialogOpen(true)
    } else {
      setEditingTrap(null)
      setTrapDialogOpen(true)
    }
  }

  // --- CRUD Handlers ---

  const handleSaveWebRule = async (rule: DeclarativeRule, isEdit: boolean) => {
    const res = await api.saveBundleWebRule(rule, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit
        ? t(
            `Virtual patch "${rule.id}" updated and hot reloaded`,
            `虚拟补丁「${rule.id}」已更新并热生效`
          )
        : t(`Created virtual patch "${rule.id}"`, `已新建虚拟补丁「${rule.id}」`)
    )
    await loadBundle()
  }

  const handleToggleWebRule = async (rule: DeclarativeRule) => {
    const next = !rule.enabled
    setBundle((prev) =>
      prev
        ? {
            ...prev,
            web_rules: prev.web_rules.map((r) =>
              r.id === rule.id ? { ...r, enabled: next } : r
            ),
          }
        : prev
    )
    try {
      const res = await api.toggleBundleWebRule(rule.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Virtual patch "${rule.id}" ${next ? 'enabled' : 'disabled'}`,
          `虚拟补丁「${rule.id}」已${next ? '启用' : '停用'}`
        )
      )
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update status', '状态切换失败')
      )
    }
  }

  const handleSaveAgentSig = async (payload: {
    original_pattern?: string
    pattern: string
    score: number
    label: string
  }) => {
    const res = await api.saveBundleAgentSig(payload)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      payload.original_pattern
        ? t(
            `Scanner signature "${payload.pattern}" updated`,
            `扫描器特征「${payload.pattern}」已更新`
          )
        : t(
            `Added scanner signature "${payload.pattern}"`,
            `已新增扫描器特征「${payload.pattern}」`
          )
    )
    await loadBundle()
  }

  const handleSaveLure = async (lure: LureDef, isEdit: boolean) => {
    const res = await api.saveBundleLure(lure, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit
        ? t(`Lure "${lure.id}" updated`, `蜜罐诱饵「${lure.id}」已更新`)
        : t(`Created lure "${lure.id}"`, `已新建蜜罐诱饵「${lure.id}」`)
    )
    await loadBundle()
  }

  const handleToggleLure = async (lure: LureDef) => {
    const next = !lure.enabled
    setBundle((prev) =>
      prev
        ? {
            ...prev,
            honeypot_lures: prev.honeypot_lures.map((l) =>
              l.id === lure.id ? { ...l, enabled: next } : l
            ),
          }
        : prev
    )
    try {
      const res = await api.toggleBundleLure(lure.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Lure "${lure.id}" ${next ? 'enabled' : 'disabled'}`,
          `蜜罐诱饵「${lure.id}」已${next ? '启用' : '停用'}`
        )
      )
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update status', '状态切换失败')
      )
    }
  }

  const handleSaveTrap = async (trap: TrapDef, isEdit: boolean) => {
    const res = await api.saveBundleTrap(trap, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit
        ? t(`Trap "${trap.id}" updated`, `交互陷阱「${trap.id}」已更新`)
        : t(`Created trap "${trap.id}"`, `已新建交互陷阱「${trap.id}」`)
    )
    await loadBundle()
  }

  const handleToggleTrap = async (trap: TrapDef) => {
    const next = !trap.enabled
    setBundle((prev) =>
      prev
        ? {
            ...prev,
            honeypot_traps: prev.honeypot_traps.map((item) =>
              item.id === trap.id ? { ...item, enabled: next } : item
            ),
          }
        : prev
    )
    try {
      const res = await api.toggleBundleTrap(trap.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Trap "${trap.id}" ${next ? 'enabled' : 'disabled'}`,
          `交互陷阱「${trap.id}」已${next ? '启用' : '停用'}`
        )
      )
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update status', '状态切换失败')
      )
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      if (deleteTarget.kind === 'web') {
        const res = await api.deleteBundleWebRule(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      } else if (deleteTarget.kind === 'sig') {
        const res = await api.deleteBundleAgentSig(deleteTarget.pattern)
        if (res.summary) setRuleBundle(res.summary)
      } else if (deleteTarget.kind === 'lure') {
        const res = await api.deleteBundleLure(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      } else {
        const res = await api.deleteBundleTrap(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      }
      toast.success(
        t(`Deleted "${deleteTarget.label}"`, `已删除「${deleteTarget.label}」`)
      )
      setDeleteTarget(null)
      await loadBundle()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to delete', '删除失败'))
    } finally {
      setDeleting(false)
    }
  }

  const q = search.trim().toLowerCase()
  const allWebRules = bundle?.web_rules ?? []
  const allAgentSigs = bundle?.agent_ua_signatures ?? []
  const allLures = bundle?.honeypot_lures ?? []
  const allTraps = bundle?.honeypot_traps ?? []

  const filteredWebRules = allWebRules.filter(
    (r) =>
      !q ||
      r.id.toLowerCase().includes(q) ||
      r.name.toLowerCase().includes(q) ||
      r.category.toLowerCase().includes(q) ||
      r.conditions.some((c) => c.pattern.toLowerCase().includes(q))
  )
  const filteredAgentSigs = allAgentSigs.filter(
    (s) =>
      !q ||
      s.pattern.toLowerCase().includes(q) ||
      s.label.toLowerCase().includes(q)
  )
  const filteredLures = allLures.filter(
    (l) =>
      !q ||
      l.id.toLowerCase().includes(q) ||
      l.trigger.toLowerCase().includes(q) ||
      l.content.toLowerCase().includes(q)
  )
  const filteredTraps = allTraps.filter(
    (t) =>
      !q ||
      t.id.toLowerCase().includes(q) ||
      t.name.toLowerCase().includes(q) ||
      (t.path || '').toLowerCase().includes(q) ||
      (t.path_prefix || '').toLowerCase().includes(q) ||
      (t.path_regex || '').toLowerCase().includes(q)
  )

  const formatCount = (active: number, total: number) =>
    active === total ? `${total}` : `${active} / ${total}`

  const content = (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div>
          <h2 className='text-base font-semibold tracking-tight'>
            {t('Rule Bundle & Honeypot', '规则包与蜜罐')}
          </h2>
          <p className='text-xs text-muted-foreground'>
            {bundle?.writable_dir
              ? t(
                  'Manage, toggle, and hot-compile rules online. Changes apply immediately and sync to the external rules directory.',
                  '支持在线增删改与启停，保存后实时热编译生效并同步写入外部规则目录'
                )
              : t(
                  'Manage, toggle, and hot-compile rules online. Changes apply immediately (pass --rules-dir at startup to persist to disk).',
                  '支持在线增删改与启停，保存后实时热编译生效（启动时指定 --rules-dir 可持久化到磁盘）'
                )}
          </p>
        </div>
        <div className='flex items-center gap-2'>
          <Button
            variant='outline'
            size='sm'
            onClick={handleReload}
            disabled={reloading}
          >
            <RefreshCw
              className={`size-3.5 ${reloading ? 'animate-spin' : ''}`}
            />
            {t('Hot Reload', '热重载')}
          </Button>
          <Button size='sm' onClick={openCreateDialog}>
            <Plus className='size-4' />
            {t(...CREATE_BUTTON_LABEL[section])}
          </Button>
        </div>
      </div>

      <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-5'>
        <Card>
          <CardHeader className='pb-2'>
            <CardDescription>{t('Bundle Status', '规则包状态')}</CardDescription>
            <CardTitle className='text-2xl'>
              {bundle ? t('Loaded', '已加载') : t('Loading', '加载中')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Badge
              variant={
                bundle?.summary.fingerprint_chaos_enabled
                  ? 'default'
                  : 'secondary'
              }
            >
              {t('Fingerprint Poisoning', '指纹混沌')}{' '}
              {bundle?.summary.fingerprint_chaos_enabled
                ? t('Active', '已激活')
                : t('Off', '已关闭')}
            </Badge>
          </CardContent>
        </Card>

        <Card
          onClick={() => setSection('rules')}
          className={`cursor-pointer transition-colors hover:border-foreground/30 ${
            section === 'rules' ? 'border-foreground/40' : ''
          }`}
        >
          <CardHeader className='pb-2'>
            <CardDescription>
              {t('External Virtual Patches', '外部虚拟补丁')}
            </CardDescription>
            <CardTitle className='text-2xl tabular-nums'>
              {formatCount(
                bundle?.summary.web_rules_count ?? 0,
                allWebRules.length
              )}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card
          onClick={() => setSection('agent_sigs')}
          className={`cursor-pointer transition-colors hover:border-foreground/30 ${
            section === 'agent_sigs' ? 'border-foreground/40' : ''
          }`}
        >
          <CardHeader className='pb-2'>
            <CardDescription>
              {t('Scanner Signatures', '扫描器特征')}
            </CardDescription>
            <CardTitle className='text-2xl tabular-nums'>
              {allAgentSigs.length}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card
          onClick={() => setSection('lures')}
          className={`cursor-pointer transition-colors hover:border-foreground/30 ${
            section === 'lures' ? 'border-foreground/40' : ''
          }`}
        >
          <CardHeader className='pb-2'>
            <CardDescription>
              {t('Honeypot Lures', '蜜罐诱饵 (Lures)')}
            </CardDescription>
            <CardTitle className='text-2xl tabular-nums'>
              {formatCount(
                bundle?.summary.honeypot_lures_count ?? 0,
                allLures.length
              )}
            </CardTitle>
          </CardHeader>
        </Card>

        <Card
          onClick={() => setSection('traps')}
          className={`cursor-pointer transition-colors hover:border-foreground/30 ${
            section === 'traps' ? 'border-foreground/40' : ''
          }`}
        >
          <CardHeader className='pb-2'>
            <CardDescription>
              {t('Honeypot Traps', '交互陷阱 (Traps)')}
            </CardDescription>
            <CardTitle className='text-2xl tabular-nums'>
              {formatCount(
                bundle?.summary.honeypot_traps_count ?? 0,
                allTraps.length
              )}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      <div className='mb-4 flex flex-col justify-between gap-3 sm:flex-row sm:items-center'>
        <div className='inline-flex flex-wrap items-center rounded-md bg-muted p-0.5 text-xs'>
          {(
            [
              {
                id: 'rules' as const,
                label: t(
                  `Virtual Patches (${allWebRules.length})`,
                  `虚拟补丁 (${allWebRules.length})`
                ),
              },
              {
                id: 'agent_sigs' as const,
                label: t(
                  `Scanner Signatures (${allAgentSigs.length})`,
                  `扫描器特征 (${allAgentSigs.length})`
                ),
              },
              {
                id: 'lures' as const,
                label: t(
                  `Lures (${allLures.length})`,
                  `蜜罐诱饵 (${allLures.length})`
                ),
              },
              {
                id: 'traps' as const,
                label: t(
                  `Traps (${allTraps.length})`,
                  `交互陷阱 (${allTraps.length})`
                ),
              },
            ] as const
          ).map((s) => (
            <button
              key={s.id}
              type='button'
              onClick={() => setSection(s.id)}
              className={`h-8 rounded-sm px-3 transition-colors ${
                section === s.id
                  ? 'bg-background font-medium text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>

        <div className='relative w-full sm:w-72'>
          <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t(
              'Search ID, keyword, path, or regex...',
              '搜索 ID、关键字、路径或正则...'
            )}
            className='h-9 ps-8 text-xs'
          />
        </div>
      </div>

      <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
        {section === 'rules' && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className='w-16 ps-4'>
                  {t('Enabled', '启用')}
                </TableHead>
                <TableHead>{t('Rule ID', '规则 ID')}</TableHead>
                <TableHead>{t('Name & Category', '名称与分类')}</TableHead>
                <TableHead>{t('Severity', '级别')}</TableHead>
                <TableHead>{t('Action / Score', '动作 / 评分')}</TableHead>
                <TableHead>{t('Conditions', '条件')}</TableHead>
                <TableHead className='pe-4 text-right'>
                  {t('Actions', '操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredWebRules.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('No matching rules', '无匹配规则')}
                  </TableCell>
                </TableRow>
              ) : (
                filteredWebRules.map((r) => (
                  <TableRow
                    key={r.id}
                    className={!r.enabled ? 'opacity-60' : undefined}
                  >
                    <TableCell className='ps-4'>
                      <Switch
                        checked={r.enabled}
                        onCheckedChange={() => handleToggleWebRule(r)}
                        aria-label={t(`Toggle ${r.id}`, `切换 ${r.id}`)}
                      />
                    </TableCell>
                    <TableCell className='font-mono text-xs font-medium whitespace-nowrap'>
                      {r.id}
                    </TableCell>
                    <TableCell>
                      <div className='text-sm font-medium'>{r.name}</div>
                      <div className='font-mono text-xs text-muted-foreground'>
                        {r.category} ·{' '}
                        {r.match_logic === 'any' ? 'OR' : 'AND'}
                      </div>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={r.severity} />
                    </TableCell>
                    <TableCell className='whitespace-nowrap'>
                      <div className='flex items-center gap-1.5'>
                        <ActionBadge action={r.action} />
                        <span className='font-mono text-xs text-muted-foreground tabular-nums'>
                          +{r.score}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className='flex flex-wrap gap-1'>
                        {r.conditions.map((c, i) => (
                          <span
                            key={i}
                            className='max-w-xs truncate rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-xs'
                            title={`${c.negate ? '!' : ''}${c.target}${c.header_name ? `[${c.header_name}]` : ''}:${c.match_type}(${c.pattern})`}
                          >
                            {c.negate ? '!' : ''}
                            {c.target}
                            {c.header_name ? `[${c.header_name}]` : ''}:
                            {c.match_type}({c.pattern})
                          </span>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className='pe-4 text-right whitespace-nowrap'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8'
                          title={t('Edit rule', '编辑规则')}
                          onClick={() => {
                            setEditingWebRule(r)
                            setWebDialogOpen(true)
                          }}
                        >
                          <Pencil className='size-3.5' />
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8 text-muted-foreground hover:text-destructive'
                          title={t('Delete rule', '删除规则')}
                          onClick={() =>
                            setDeleteTarget({
                              kind: 'web',
                              id: r.id,
                              label: `${r.id} (${r.name})`,
                            })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        )}

        {section === 'agent_sigs' && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className='ps-4'>
                  {t('User-Agent Pattern', 'UA 匹配特征')}
                </TableHead>
                <TableHead>{t('Threat Score', '威胁评分')}</TableHead>
                <TableHead>{t('Description', '说明标签')}</TableHead>
                <TableHead className='pe-4 text-right'>
                  {t('Actions', '操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredAgentSigs.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={4}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('No matching scanner signatures', '无匹配扫描器特征')}
                  </TableCell>
                </TableRow>
              ) : (
                filteredAgentSigs.map((s) => (
                  <TableRow key={s.pattern}>
                    <TableCell className='ps-4 font-mono text-xs font-medium whitespace-nowrap'>
                      {s.pattern}
                    </TableCell>
                    <TableCell className='whitespace-nowrap'>
                      <Badge
                        variant={s.score >= 85 ? 'destructive' : 'secondary'}
                        className='font-mono tabular-nums'
                      >
                        +{s.score}
                      </Badge>
                    </TableCell>
                    <TableCell className='text-sm text-muted-foreground'>
                      {s.label}
                    </TableCell>
                    <TableCell className='pe-4 text-right whitespace-nowrap'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8'
                          title={t('Edit signature', '编辑特征')}
                          onClick={() => {
                            setEditingSig(s)
                            setSigDialogOpen(true)
                          }}
                        >
                          <Pencil className='size-3.5' />
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8 text-muted-foreground hover:text-destructive'
                          title={t('Delete signature', '删除特征')}
                          onClick={() =>
                            setDeleteTarget({
                              kind: 'sig',
                              pattern: s.pattern,
                              label: s.pattern,
                            })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        )}

        {section === 'lures' && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className='w-16 ps-4'>
                  {t('Enabled', '启用')}
                </TableHead>
                <TableHead>{t('Lure ID', '诱饵 ID')}</TableHead>
                <TableHead>{t('Trigger', '触发时机')}</TableHead>
                <TableHead>{t('Placement', '植入位置')}</TableHead>
                <TableHead>{t('Content Preview', '内容预览')}</TableHead>
                <TableHead className='pe-4 text-right'>
                  {t('Actions', '操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredLures.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('No matching lures', '无匹配诱饵')}
                  </TableCell>
                </TableRow>
              ) : (
                filteredLures.map((l) => (
                  <TableRow
                    key={l.id}
                    className={!l.enabled ? 'opacity-60' : undefined}
                  >
                    <TableCell className='ps-4'>
                      <Switch
                        checked={l.enabled}
                        onCheckedChange={() => handleToggleLure(l)}
                        aria-label={t(`Toggle ${l.id}`, `切换 ${l.id}`)}
                      />
                    </TableCell>
                    <TableCell className='font-mono text-xs font-medium whitespace-nowrap'>
                      {l.id}
                    </TableCell>
                    <TableCell className='font-mono text-xs whitespace-nowrap'>
                      {l.trigger}
                    </TableCell>
                    <TableCell className='whitespace-nowrap'>
                      <Badge variant='outline' className='font-mono'>
                        {l.place}
                        {l.header_name ? ` (${l.header_name})` : ''}
                      </Badge>
                    </TableCell>
                    <TableCell className='max-w-md truncate font-mono text-xs text-muted-foreground'>
                      {l.content}
                    </TableCell>
                    <TableCell className='pe-4 text-right whitespace-nowrap'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8'
                          title={t('Edit lure', '编辑诱饵')}
                          onClick={() => {
                            setEditingLure(l)
                            setLureDialogOpen(true)
                          }}
                        >
                          <Pencil className='size-3.5' />
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8 text-muted-foreground hover:text-destructive'
                          title={t('Delete lure', '删除诱饵')}
                          onClick={() =>
                            setDeleteTarget({
                              kind: 'lure',
                              id: l.id,
                              label: l.id,
                            })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        )}

        {section === 'traps' && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className='w-16 ps-4'>
                  {t('Enabled', '启用')}
                </TableHead>
                <TableHead>{t('Trap ID / Name', '陷阱 ID / 名称')}</TableHead>
                <TableHead>{t('Match Pattern', '匹配表达式')}</TableHead>
                <TableHead>{t('Action', '动作')}</TableHead>
                <TableHead>{t('Status / Delay', '响应状态 / 延迟')}</TableHead>
                <TableHead>{t('Body Template', '模板内容')}</TableHead>
                <TableHead className='pe-4 text-right'>
                  {t('Actions', '操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredTraps.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('No matching traps', '无匹配陷阱')}
                  </TableCell>
                </TableRow>
              ) : (
                filteredTraps.map((trap) => (
                  <TableRow
                    key={trap.id}
                    className={!trap.enabled ? 'opacity-60' : undefined}
                  >
                    <TableCell className='ps-4'>
                      <Switch
                        checked={trap.enabled}
                        onCheckedChange={() => handleToggleTrap(trap)}
                        aria-label={t(`Toggle ${trap.id}`, `切换 ${trap.id}`)}
                      />
                    </TableCell>
                    <TableCell>
                      <div className='font-mono text-xs font-medium'>
                        {trap.id}
                      </div>
                      <div className='text-xs text-muted-foreground'>
                        {trap.name}
                      </div>
                    </TableCell>
                    <TableCell className='max-w-xs truncate font-mono text-xs'>
                      {trap.method ? `[${trap.method}] ` : ''}
                      {trap.path ||
                        trap.path_prefix ||
                        trap.path_regex ||
                        trap.query_regex ||
                        trap.body_regex ||
                        (trap.header_name
                          ? `${trap.header_name}: ${trap.header_regex}`
                          : '*')}
                    </TableCell>
                    <TableCell>
                      <ActionBadge action={trap.action} />
                    </TableCell>
                    <TableCell className='font-mono text-xs text-muted-foreground whitespace-nowrap tabular-nums'>
                      HTTP {trap.status} · {trap.tarpit_ms}ms
                    </TableCell>
                    <TableCell className='max-w-sm truncate font-mono text-xs text-muted-foreground'>
                      {trap.body}
                    </TableCell>
                    <TableCell className='pe-4 text-right whitespace-nowrap'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8'
                          title={t('Edit trap', '编辑陷阱')}
                          onClick={() => {
                            setEditingTrap(trap)
                            setTrapDialogOpen(true)
                          }}
                        >
                          <Pencil className='size-3.5' />
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8 text-muted-foreground hover:text-destructive'
                          title={t('Delete trap', '删除陷阱')}
                          onClick={() =>
                            setDeleteTarget({
                              kind: 'trap',
                              id: trap.id,
                              label: `${trap.id} (${trap.name})`,
                            })
                          }
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        )}
      </div>

      <WebRuleDialog
        open={webDialogOpen}
        onOpenChange={setWebDialogOpen}
        initialRule={editingWebRule}
        onSave={handleSaveWebRule}
      />
      <AgentSigDialog
        open={sigDialogOpen}
        onOpenChange={setSigDialogOpen}
        initialSig={editingSig}
        onSave={handleSaveAgentSig}
      />
      <LureDialog
        open={lureDialogOpen}
        onOpenChange={setLureDialogOpen}
        initialLure={editingLure}
        onSave={handleSaveLure}
      />
      <TrapDialog
        open={trapDialogOpen}
        onOpenChange={setTrapDialogOpen}
        initialTrap={editingTrap}
        onSave={handleSaveTrap}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title={t('Delete Rule', '确认删除规则')}
        desc={
          isZh ? (
            <span>
              确定要永久删除{' '}
              <code className='rounded bg-muted px-1.5 py-0.5 font-mono text-xs'>
                {deleteTarget?.label}
              </code>{' '}
              吗？删除后会立即热生效
              {bundle?.writable_dir ? '并同步更新磁盘规则文件' : ''}。
            </span>
          ) : (
            <span>
              Permanently delete{' '}
              <code className='rounded bg-muted px-1.5 py-0.5 font-mono text-xs'>
                {deleteTarget?.label}
              </code>
              ? This change hot reloads immediately
              {bundle?.writable_dir ? ' and updates the rule file on disk' : ''}.
            </span>
          )
        }
        confirmText={
          deleting ? t('Deleting...', '删除中...') : t('Delete', '确认删除')
        }
        destructive
        isLoading={deleting}
        handleConfirm={handleConfirmDelete}
      />
    </div>
  )

  if (embedded) return content

  return (
    <>
      <WafHeader />
      <Main>{content}</Main>
    </>
  )
}
