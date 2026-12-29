import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  FileCode2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type { DeclarativeRule } from '@/types/api'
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
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ActionBadge, SeverityBadge } from '@/components/waf-badges'
import { WebRuleDialog } from '@/features/deception/bundle-dialogs'

const CATEGORY_LABELS: Record<string, string> = {
  rce: '远程命令执行',
  expression_injection: '表达式注入',
  deserialization: '反序列化',
  webshell: '木马上传',
  ssrf: '内网探测',
  path_traversal: '路径穿越',
  sqli: 'SQL 注入',
  xss: '跨站脚本',
  virtual_patch: '漏洞补丁',
  info_leak: '信息泄露',
}

const TARGET_LABELS: Record<string, string> = {
  uri: '完整URL',
  path: '路径',
  query: '查询参数',
  headers: '全部请求头',
  header: '请求头',
  cookie: 'Cookie',
  body: '请求体',
  fields: '参数值',
  method: '请求方法',
  filename: '上传文件名',
}

const MATCH_LABELS: Record<string, string> = {
  contains: '包含',
  exact: '等于',
  prefix: '开头为',
  regex: '正则',
}

export function PatchesPage() {
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)
  const [rules, setRules] = useState<DeclarativeRule[]>([])
  const [writableDir, setWritableDir] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [categoryFilter, setCategoryFilter] = useState<string>('all')
  const [loading, setLoading] = useState(true)
  const [reloading, setReloading] = useState(false)

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<DeclarativeRule | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<DeclarativeRule | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadRules = useCallback(async () => {
    setLoading(true)
    try {
      const data = await api.getRuleBundle()
      setRules(data.web_rules || [])
      setWritableDir(data.writable_dir ?? null)
      if (data.summary) setRuleBundle(data.summary)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载漏洞补丁失败')
    } finally {
      setLoading(false)
    }
  }, [setRuleBundle])

  useEffect(() => {
    loadRules()
  }, [loadRules])

  const handleReload = async () => {
    setReloading(true)
    try {
      const res = await api.reloadRules()
      if (res.summary) setRuleBundle(res.summary)
      await loadRules()
      toast.success('漏洞补丁已热重载')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重载失败')
    } finally {
      setReloading(false)
    }
  }

  const handleSave = async (rule: DeclarativeRule, isEdit: boolean) => {
    const res = await api.saveBundleWebRule(rule, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit ? `漏洞补丁「${rule.id}」已更新` : `已新建漏洞补丁「${rule.id}」`
    )
    await loadRules()
  }

  const handleToggle = async (rule: DeclarativeRule) => {
    const next = !rule.enabled
    setRules((prev) =>
      prev.map((r) => (r.id === rule.id ? { ...r, enabled: next } : r))
    )
    try {
      const res = await api.toggleBundleWebRule(rule.id, next)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(`漏洞补丁「${rule.id}」已${next ? '启用' : '停用'}`)
      await loadRules()
    } catch (err) {
      await loadRules()
      toast.error(err instanceof Error ? err.message : '切换失败')
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      const res = await api.deleteBundleWebRule(deleteTarget.id)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(`已删除漏洞补丁「${deleteTarget.id}」`)
      setDeleteTarget(null)
      await loadRules()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
    } finally {
      setDeleting(false)
    }
  }

  const categories = useMemo(() => {
    const counts = new Map<string, number>()
    for (const r of rules) {
      counts.set(r.category, (counts.get(r.category) ?? 0) + 1)
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1])
  }, [rules])

  const q = search.trim().toLowerCase()
  const filtered = rules.filter((r) => {
    if (categoryFilter !== 'all' && r.category !== categoryFilter) return false
    if (!q) return true
    return (
      r.id.toLowerCase().includes(q) ||
      r.name.toLowerCase().includes(q) ||
      r.category.toLowerCase().includes(q) ||
      r.conditions.some((c) => c.pattern.toLowerCase().includes(q))
    )
  })
  const activeCount = rules.filter((r) => r.enabled).length

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title='漏洞补丁'
          badge={
            <Badge
              variant='secondary'
              className='rounded-full px-2.5 py-0.5 text-xs font-normal tabular-nums'
            >
              已启用 {activeCount} / {rules.length}
            </Badge>
          }
          description={`针对 Log4j2、Fastjson、Spring4Shell 等高危 CVE 在网关层快速下发虚拟补丁，保存即热生效${
            writableDir ? '并同步写回磁盘' : ''
          }`}
          actions={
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
                  setEditingRule(null)
                  setDialogOpen(true)
                }}
              >
                <Plus className='size-4' />
                新建漏洞补丁
              </Button>
            </>
          }
        />

        <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
          {/* Integrated Filter & Search Bar */}
          <div className='flex flex-col justify-between gap-3 border-b border-border/60 bg-muted/20 px-5 py-3.5 lg:flex-row lg:items-center'>
            <div className='flex flex-wrap items-center gap-1.5'>
              <button
                type='button'
                onClick={() => setCategoryFilter('all')}
                className={`h-7 rounded-md border px-2.5 text-xs transition-colors ${
                  categoryFilter === 'all'
                    ? 'border-foreground/30 bg-background font-medium text-foreground shadow-2xs'
                    : 'border-transparent text-muted-foreground hover:bg-background/70 hover:text-foreground'
                }`}
              >
                全部 ({rules.length})
              </button>
              {categories.map(([cat, count]) => (
                <button
                  key={cat}
                  type='button'
                  onClick={() => setCategoryFilter(cat)}
                  className={`h-7 rounded-md border px-2.5 text-xs transition-colors ${
                    categoryFilter === cat
                      ? 'border-foreground/30 bg-background font-medium text-foreground shadow-2xs'
                      : 'border-transparent text-muted-foreground hover:bg-background/70 hover:text-foreground'
                  }`}
                >
                  {CATEGORY_LABELS[cat] ?? cat} ({count})
                </button>
              ))}
            </div>

            <div className='relative w-full shrink-0 lg:w-64'>
              <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder='搜索 CVE、名称或特征...'
                className='h-8 bg-background ps-8 text-xs'
              />
            </div>
          </div>

          <Table>
            <TableHeader>
              <TableRow className='bg-muted/30 hover:bg-muted/30'>
                <TableHead className='w-16 ps-5'>启用</TableHead>
                <TableHead>漏洞补丁与分类</TableHead>
                <TableHead className='w-20'>级别</TableHead>
                <TableHead className='w-28'>动作 / 评分</TableHead>
                <TableHead>匹配特征</TableHead>
                <TableHead className='w-24 pe-5 text-right'>操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && rules.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-36 text-center text-sm text-muted-foreground'
                  >
                    正在加载漏洞补丁规则...
                  </TableCell>
                </TableRow>
              ) : filtered.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className='py-14 text-center'>
                    <div className='flex flex-col items-center gap-2 text-muted-foreground'>
                      <FileCode2 className='size-6 opacity-50' />
                      <p className='text-sm'>暂无匹配的漏洞补丁规则</p>
                      {(search || categoryFilter !== 'all') && (
                        <Button
                          variant='outline'
                          size='sm'
                          onClick={() => {
                            setSearch('')
                            setCategoryFilter('all')
                          }}
                        >
                          清空筛选
                        </Button>
                      )}
                    </div>
                  </TableCell>
                </TableRow>
              ) : (
                filtered.map((r) => (
                  <TableRow
                    key={r.id}
                    className={!r.enabled ? 'opacity-60' : undefined}
                  >
                    <TableCell className='ps-5'>
                      <Switch
                        checked={r.enabled}
                        onCheckedChange={() => handleToggle(r)}
                        aria-label={`切换 ${r.id}`}
                      />
                    </TableCell>
                    <TableCell className='max-w-[280px] whitespace-normal'>
                      <div className='text-sm font-medium leading-snug'>
                        {r.name}
                      </div>
                      <div className='mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground'>
                        <span className='font-mono text-[11px] font-medium text-foreground/80'>
                          {r.id}
                        </span>
                        <span>·</span>
                        <span>{CATEGORY_LABELS[r.category] ?? r.category}</span>
                        <span>·</span>
                        <span>
                          {r.match_logic === 'any' ? '任一匹配' : '全部匹配'}
                        </span>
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
                    <TableCell className='max-w-[340px] whitespace-normal'>
                      <div className='flex flex-wrap gap-1'>
                        {r.conditions.map((c, i) => {
                          const targetText =
                            (TARGET_LABELS[c.target] ?? c.target) +
                            (c.header_name ? `[${c.header_name}]` : '')
                          const opText =
                            MATCH_LABELS[c.match_type] ?? c.match_type
                          const label = `${c.negate ? '不' : ''}${targetText} ${opText} ${c.pattern}`
                          return (
                            <span
                              key={i}
                              className='inline-block max-w-[280px] truncate rounded border bg-muted/40 px-1.5 py-0.5 text-xs'
                              title={label}
                            >
                              <span className='text-muted-foreground'>
                                {c.negate ? '非 ' : ''}
                                {targetText} {opText}{' '}
                              </span>
                              <span className='font-mono'>{c.pattern}</span>
                            </span>
                          )
                        })}
                      </div>
                    </TableCell>
                    <TableCell className='pe-5 text-right whitespace-nowrap'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8'
                          title='编辑补丁'
                          onClick={() => {
                            setEditingRule(r)
                            setDialogOpen(true)
                          }}
                        >
                          <Pencil className='size-3.5' />
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8 text-muted-foreground hover:text-destructive'
                          title='删除补丁'
                          onClick={() => setDeleteTarget(r)}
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

        <WebRuleDialog
          open={dialogOpen}
          onOpenChange={setDialogOpen}
          initialRule={editingRule}
          onSave={handleSave}
        />

        <ConfirmDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(o) => !o && setDeleteTarget(null)}
          title='确认删除漏洞补丁'
          desc={`确定永久删除漏洞补丁「${deleteTarget?.id ?? ''} (${deleteTarget?.name ?? ''})」吗？`}
          confirmText={deleting ? '删除中...' : '确认删除'}
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDelete}
        />
      </Main>
    </>
  )
}
