import { useCallback, useEffect, useState } from 'react'
import { useSearch } from '@tanstack/react-router'
import {
  Bot,
  Crosshair,
  FlaskConical,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  AgentUaSigDef,
  LureDef,
  RuleBundleDetail,
  TrapDef,
} from '@/types/api'
import { api } from '@/lib/api'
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
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ActionBadge } from '@/components/waf-badges'
import { AttackQuarantinePage } from '@/features/attack/quarantine-page'
import { PlaygroundFeature } from '@/features/playground'
import { AgentSigDialog, LureDialog, TrapDialog } from './bundle-dialogs'

type HoneypotTab = 'traps' | 'lures' | 'scanners' | 'quarantine' | 'test'

function formatLureTrigger(trigger: string): string {
  if (trigger === '4xx') return '访问 404/报错页时'
  if (trigger === 'scanner') return '识别到扫描器时'
  if (trigger === 'suspect') return '可疑探测时'
  if (trigger === 'always') return '所有响应'
  if (trigger.startsWith('path_prefix:')) {
    return `访问 ${trigger.slice('path_prefix:'.length)} 时`
  }
  return trigger
}

function formatLurePlace(place: string, headerName?: string | null): string {
  const base =
    place === 'header'
      ? 'HTTP 响应头'
      : place === 'html_comment'
        ? '网页注释'
        : place === 'html_script'
          ? '网页脚本'
          : place === 'robots'
            ? 'robots.txt'
            : place
  return headerName ? `${base} (${headerName})` : base
}

type DeleteTarget =
  | { kind: 'trap'; id: string; label: string }
  | { kind: 'lure'; id: string; label: string }
  | { kind: 'sig'; pattern: string; label: string }

export function DeceptionHubPage() {
  const search = useSearch({ from: '/_authenticated/deception/' })
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)
  const quarantinedCount = useWafStore((s) => s.quarantinedCount)

  const [tab, setTab] = useState<HoneypotTab>(search.tab ?? 'traps')
  const [bundle, setBundle] = useState<RuleBundleDetail | null>(null)
  const [query, setQuery] = useState('')
  const [reloading, setReloading] = useState(false)

  // Dialogs
  const [trapDialogOpen, setTrapDialogOpen] = useState(false)
  const [editingTrap, setEditingTrap] = useState<TrapDef | null>(null)

  const [lureDialogOpen, setLureDialogOpen] = useState(false)
  const [editingLure, setEditingLure] = useState<LureDef | null>(null)

  const [sigDialogOpen, setSigDialogOpen] = useState(false)
  const [editingSig, setEditingSig] = useState<AgentUaSigDef | null>(null)

  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null)
  const [deleting, setDeleting] = useState(false)

  useEffect(() => {
    if (search.tab) setTab(search.tab)
  }, [search.tab])

  const loadBundle = useCallback(async () => {
    try {
      const data = await api.getRuleBundle()
      setBundle(data)
      if (data.summary) setRuleBundle(data.summary)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载蜜罐与扫描器配置失败')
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
      toast.success('蜜罐与扫描器配置已热重载')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重载失败')
    } finally {
      setReloading(false)
    }
  }

  const handleSaveTrap = async (trap: TrapDef, isEdit: boolean) => {
    const res = await api.saveBundleTrap(trap, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit ? `蜜罐陷阱「${trap.id}」已更新` : `已新建蜜罐陷阱「${trap.id}」`
    )
    await loadBundle()
  }

  const handleToggleTrap = async (trap: TrapDef) => {
    const next = !trap.enabled
    setBundle((prev) =>
      prev
        ? {
            ...prev,
            honeypot_traps: prev.honeypot_traps.map((t) =>
              t.id === trap.id ? { ...t, enabled: next } : t
            ),
          }
        : prev
    )
    try {
      const res = await api.toggleBundleTrap(trap.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(`蜜罐陷阱「${trap.id}」已${next ? '启用' : '停用'}`)
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(err instanceof Error ? err.message : '切换失败')
    }
  }

  const handleSaveLure = async (lure: LureDef, isEdit: boolean) => {
    const res = await api.saveBundleLure(lure, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit ? `诱饵「${lure.id}」已更新` : `已新建诱饵「${lure.id}」`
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
      toast.success(`诱饵「${lure.id}」已${next ? '启用' : '停用'}`)
      await loadBundle()
    } catch (err) {
      await loadBundle()
      toast.error(err instanceof Error ? err.message : '切换失败')
    }
  }

  const handleSaveSig = async (payload: {
    original_pattern?: string
    pattern: string
    score: number
    label: string
  }) => {
    const res = await api.saveBundleAgentSig(payload)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      payload.original_pattern
        ? `扫描器特征「${payload.pattern}」已更新`
        : `已新增扫描器特征「${payload.pattern}」`
    )
    await loadBundle()
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      if (deleteTarget.kind === 'trap') {
        const res = await api.deleteBundleTrap(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      } else if (deleteTarget.kind === 'lure') {
        const res = await api.deleteBundleLure(deleteTarget.id)
        if (res.summary) setRuleBundle(res.summary)
      } else {
        const res = await api.deleteBundleAgentSig(deleteTarget.pattern)
        if (res.summary) setRuleBundle(res.summary)
      }
      toast.success(`已删除「${deleteTarget.label}」`)
      setDeleteTarget(null)
      await loadBundle()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
    } finally {
      setDeleting(false)
    }
  }

  const q = query.trim().toLowerCase()
  const allTraps = bundle?.honeypot_traps ?? []
  const allLures = bundle?.honeypot_lures ?? []
  const allSigs = bundle?.agent_ua_signatures ?? []

  const filteredTraps = allTraps.filter(
    (t) =>
      !q ||
      t.id.toLowerCase().includes(q) ||
      t.name.toLowerCase().includes(q) ||
      (t.path || '').toLowerCase().includes(q) ||
      (t.path_prefix || '').toLowerCase().includes(q) ||
      (t.path_regex || '').toLowerCase().includes(q)
  )
  const filteredLures = allLures.filter(
    (l) =>
      !q ||
      l.id.toLowerCase().includes(q) ||
      l.trigger.toLowerCase().includes(q) ||
      l.content.toLowerCase().includes(q)
  )
  const filteredSigs = allSigs.filter(
    (s) =>
      !q ||
      s.pattern.toLowerCase().includes(q) ||
      s.label.toLowerCase().includes(q)
  )

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title='蜜罐反制'
          badge={
            <Badge
              variant={
                bundle?.summary.fingerprint_chaos_enabled
                  ? 'default'
                  : 'secondary'
              }
              className='rounded-full px-2.5 py-0.5 text-xs font-normal'
            >
              指纹伪装{' '}
              {bundle?.summary.fingerprint_chaos_enabled ? '已开启' : '已关闭'}
            </Badge>
          }
          description='识别漏洞扫描器与 AI 自动化工具，埋设虚假路径陷阱与诱饵并将其拖入黑洞消耗'
          actions={
            (tab === 'traps' || tab === 'lures' || tab === 'scanners') && (
              <>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-9 bg-card text-xs'
                  onClick={handleReload}
                  disabled={reloading}
                >
                  <RefreshCw
                    className={`size-3.5 ${reloading ? 'animate-spin' : ''}`}
                  />
                  热重载
                </Button>
                <Button
                  size='sm'
                  className='h-9 px-3.5 text-xs'
                  onClick={() => {
                    if (tab === 'traps') {
                      setEditingTrap(null)
                      setTrapDialogOpen(true)
                    } else if (tab === 'lures') {
                      setEditingLure(null)
                      setLureDialogOpen(true)
                    } else {
                      setEditingSig(null)
                      setSigDialogOpen(true)
                    }
                  }}
                >
                  <Plus className='size-4' />
                  {tab === 'traps'
                    ? '新建蜜罐陷阱'
                    : tab === 'lures'
                      ? '新建诱饵'
                      : '新建扫描器特征'}
                </Button>
              </>
            )
          }
        />

        <Tabs
          value={tab}
          onValueChange={(v) => {
            setTab(v as HoneypotTab)
            setQuery('')
          }}
          className='space-y-5'
        >
          <div className='flex flex-wrap items-center justify-between gap-3'>
            <TabsList className='h-9 border border-border/70 bg-card p-1'>
              <TabsTrigger value='traps' className='h-7 gap-1.5 px-3.5 text-xs'>
                <Crosshair className='size-3.5' />
                蜜罐陷阱 ({allTraps.length})
              </TabsTrigger>
              <TabsTrigger value='lures' className='h-7 gap-1.5 px-3.5 text-xs'>
                <Sparkles className='size-3.5' />
                诱饵投放 ({allLures.length})
              </TabsTrigger>
              <TabsTrigger
                value='scanners'
                className='h-7 gap-1.5 px-3.5 text-xs'
              >
                <Radar className='size-3.5' />
                扫描器识别 ({allSigs.length})
              </TabsTrigger>
              <TabsTrigger
                value='quarantine'
                className='h-7 gap-1.5 px-3.5 text-xs'
              >
                <Bot className='size-3.5' />
                黑洞隔离
                {quarantinedCount > 0 && (
                  <Badge
                    variant='destructive'
                    className='ms-0.5 rounded-full px-1.5 py-0 font-mono text-[10px]'
                  >
                    {quarantinedCount}
                  </Badge>
                )}
              </TabsTrigger>
              <TabsTrigger value='test' className='h-7 gap-1.5 px-3.5 text-xs'>
                <FlaskConical className='size-3.5' />
                在线测试
              </TabsTrigger>
            </TabsList>

            {(tab === 'traps' || tab === 'lures' || tab === 'scanners') && (
              <div className='relative w-full sm:w-64'>
                <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder='搜索关键字、路径或特征...'
                  className='h-9 bg-card ps-8 text-xs'
                />
              </div>
            )}
          </div>

          {/* Tab 1: 蜜罐陷阱 */}
          <TabsContent value='traps' className='space-y-3'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='border-b border-border/60 bg-muted/20 px-5 py-3 text-xs text-muted-foreground'>
                当扫描器或 AI 探测访问以下虚假路径（如 <code>/.env</code>、<code>/.git/config</code>）时，不触达真实业务，直接返回逼真假数据并将其拖入黑洞。
              </div>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-16 ps-5'>启用</TableHead>
                    <TableHead>陷阱名称</TableHead>
                    <TableHead>诱捕路径 / 匹配特征</TableHead>
                    <TableHead>处置动作</TableHead>
                    <TableHead>假响应状态 / 延迟</TableHead>
                    <TableHead>伪造内容预览</TableHead>
                    <TableHead className='pe-5 text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredTraps.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={7}
                        className='py-12 text-center text-sm text-muted-foreground'
                      >
                        暂无匹配的蜜罐陷阱
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredTraps.map((t) => (
                      <TableRow
                        key={t.id}
                        className={!t.enabled ? 'opacity-60' : undefined}
                      >
                        <TableCell className='ps-5'>
                          <Switch
                            checked={t.enabled}
                            onCheckedChange={() => handleToggleTrap(t)}
                          />
                        </TableCell>
                        <TableCell className='max-w-[220px] whitespace-normal'>
                          <div className='text-sm font-medium'>{t.name || t.id}</div>
                          <div className='font-mono text-xs text-muted-foreground'>
                            {t.id}
                          </div>
                        </TableCell>
                        <TableCell className='max-w-[220px]'>
                          <div
                            className='truncate font-mono text-xs'
                            title={
                              (t.method ? `[${t.method}] ` : '') +
                              (t.path ||
                                t.path_prefix ||
                                t.path_regex ||
                                t.query_regex ||
                                t.body_regex ||
                                (t.header_name
                                  ? `${t.header_name}: ${t.header_regex}`
                                  : '*'))
                            }
                          >
                            {t.method ? `[${t.method}] ` : ''}
                            {t.path ||
                              t.path_prefix ||
                              t.path_regex ||
                              t.query_regex ||
                              t.body_regex ||
                              (t.header_name
                                ? `${t.header_name}: ${t.header_regex}`
                                : '*')}
                          </div>
                        </TableCell>
                        <TableCell>
                          <ActionBadge action={t.action} />
                        </TableCell>
                        <TableCell className='text-xs text-muted-foreground whitespace-nowrap tabular-nums'>
                          返回 {t.status} ·{' '}
                          {t.tarpit_ms > 0
                            ? `拖慢 ${t.tarpit_ms}ms`
                            : '无延迟'}
                        </TableCell>
                        <TableCell className='max-w-[240px]'>
                          <div
                            className='truncate font-mono text-xs text-muted-foreground'
                            title={t.body}
                          >
                            {t.body}
                          </div>
                        </TableCell>
                        <TableCell className='pe-5 text-right whitespace-nowrap'>
                          <div className='inline-flex items-center gap-1'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8'
                              title='编辑陷阱'
                              onClick={() => {
                                setEditingTrap(t)
                                setTrapDialogOpen(true)
                              }}
                            >
                              <Pencil className='size-3.5' />
                            </Button>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8 text-muted-foreground hover:text-destructive'
                              title='删除陷阱'
                              onClick={() =>
                                setDeleteTarget({
                                  kind: 'trap',
                                  id: t.id,
                                  label: `${t.id} (${t.name})`,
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
            </div>
          </TabsContent>

          {/* Tab 2: 诱饵投放 */}
          <TabsContent value='lures' className='space-y-3'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='border-b border-border/60 bg-muted/20 px-5 py-3 text-xs text-muted-foreground'>
                在 404 响应头或 robots.txt 中暗藏虚假接口线索（带无状态金丝雀标记），引诱自动化扫描器和 AI 顺藤摸瓜踩进蜜罐，不影响正常用户页面。
              </div>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='w-16 ps-5'>启用</TableHead>
                    <TableHead>诱饵 ID</TableHead>
                    <TableHead>投放时机</TableHead>
                    <TableHead>投放位置</TableHead>
                    <TableHead>线索内容</TableHead>
                    <TableHead className='pe-5 text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredLures.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={6}
                        className='py-12 text-center text-sm text-muted-foreground'
                      >
                        暂无匹配的诱饵配置
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredLures.map((l) => (
                      <TableRow
                        key={l.id}
                        className={!l.enabled ? 'opacity-60' : undefined}
                      >
                        <TableCell className='ps-5'>
                          <Switch
                            checked={l.enabled}
                            onCheckedChange={() => handleToggleLure(l)}
                          />
                        </TableCell>
                        <TableCell className='font-mono text-xs font-medium whitespace-nowrap'>
                          {l.id}
                        </TableCell>
                        <TableCell className='text-xs whitespace-nowrap'>
                          {formatLureTrigger(l.trigger)}
                        </TableCell>
                        <TableCell className='whitespace-nowrap'>
                          <Badge variant='outline' className='font-normal'>
                            {formatLurePlace(l.place, l.header_name)}
                          </Badge>
                        </TableCell>
                        <TableCell className='max-w-[320px]'>
                          <div
                            className='truncate font-mono text-xs text-muted-foreground'
                            title={l.content}
                          >
                            {l.content}
                          </div>
                        </TableCell>
                        <TableCell className='pe-5 text-right whitespace-nowrap'>
                          <div className='inline-flex items-center gap-1'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8'
                              title='编辑诱饵'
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
                              title='删除诱饵'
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
            </div>
          </TabsContent>

          {/* Tab 3: 扫描器识别 */}
          <TabsContent value='scanners' className='space-y-3'>
            <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
              <div className='border-b border-border/60 bg-muted/20 px-5 py-3 text-xs text-muted-foreground'>
                按 User-Agent 关键字毫秒级识别 sqlmap、nuclei、nikto、Playwright、Browser-Use 等漏洞扫描器与 AI 自动化浏览器（不区分大小写）。
              </div>
              <Table>
                <TableHeader>
                  <TableRow className='bg-muted/30 hover:bg-muted/30'>
                    <TableHead className='ps-5'>User-Agent 关键字</TableHead>
                    <TableHead>风险加分</TableHead>
                    <TableHead>工具说明</TableHead>
                    <TableHead className='pe-5 text-right'>操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredSigs.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={4}
                        className='py-12 text-center text-sm text-muted-foreground'
                      >
                        暂无匹配的扫描器特征
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredSigs.map((s) => (
                      <TableRow key={s.pattern}>
                        <TableCell className='ps-5 font-mono text-xs font-medium whitespace-nowrap'>
                          {s.pattern}
                        </TableCell>
                        <TableCell className='whitespace-nowrap'>
                          <Badge
                            variant={
                              s.score >= 85 ? 'destructive' : 'secondary'
                            }
                            className='font-mono tabular-nums'
                          >
                            +{s.score}
                          </Badge>
                        </TableCell>
                        <TableCell className='whitespace-normal text-sm text-muted-foreground'>
                          {s.label}
                        </TableCell>
                        <TableCell className='pe-5 text-right whitespace-nowrap'>
                          <div className='inline-flex items-center gap-1'>
                            <Button
                              variant='ghost'
                              size='icon'
                              className='size-8'
                              title='编辑特征'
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
                              title='删除特征'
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
            </div>
          </TabsContent>

          {/* Tab 4: 黑洞隔离 */}
          <TabsContent value='quarantine'>
            <AttackQuarantinePage embedded />
          </TabsContent>

          {/* Tab 5: 在线测试 */}
          <TabsContent value='test'>
            <PlaygroundFeature embedded />
          </TabsContent>
        </Tabs>

        <TrapDialog
          open={trapDialogOpen}
          onOpenChange={setTrapDialogOpen}
          initialTrap={editingTrap}
          onSave={handleSaveTrap}
        />
        <LureDialog
          open={lureDialogOpen}
          onOpenChange={setLureDialogOpen}
          initialLure={editingLure}
          onSave={handleSaveLure}
        />
        <AgentSigDialog
          open={sigDialogOpen}
          onOpenChange={setSigDialogOpen}
          initialSig={editingSig}
          onSave={handleSaveSig}
        />

        <ConfirmDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(o) => !o && setDeleteTarget(null)}
          title='确认删除'
          desc={`确定永久删除「${deleteTarget?.label ?? ''}」吗？删除后立即热生效。`}
          confirmText={deleting ? '删除中...' : '确认删除'}
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDelete}
        />
      </Main>
    </>
  )
}
