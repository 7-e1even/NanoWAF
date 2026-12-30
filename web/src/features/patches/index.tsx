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
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ActionBadge, SeverityBadge } from '@/components/waf-badges'
import { WebRuleDialog } from '@/features/deception/bundle-dialogs'

const CATEGORY_LABELS: Record<string, [string, string]> = {
  rce: ['RCE', '远程命令执行'],
  expression_injection: ['Expression Injection', '表达式注入'],
  deserialization: ['Deserialization', '反序列化'],
  webshell: ['Webshell', '木马上传'],
  ssrf: ['SSRF', '内网探测'],
  path_traversal: ['Path Traversal', '路径穿越'],
  sqli: ['SQLi', 'SQL 注入'],
  xss: ['XSS', '跨站脚本'],
  virtual_patch: ['Virtual Patch', '漏洞补丁'],
  info_leak: ['Info Leak', '信息泄露'],
}

const TARGET_LABELS: Record<string, [string, string]> = {
  uri: ['Full URI', '完整URL'],
  path: ['Path', '路径'],
  query: ['Query', '查询参数'],
  headers: ['All Headers', '全部请求头'],
  header: ['Header', '请求头'],
  cookie: ['Cookie', 'Cookie'],
  body: ['Body', '请求体'],
  fields: ['Form Fields', '参数值'],
  method: ['Method', '请求方法'],
  filename: ['Filename', '上传文件名'],
}

const MATCH_LABELS: Record<string, [string, string]> = {
  contains: ['contains', '包含'],
  exact: ['equals', '等于'],
  prefix: ['starts with', '开头为'],
  regex: ['regex', '正则'],
}

export function PatchesPage() {
  const { t, isZh } = useI18n()
  const labelOf = (map: Record<string, [string, string]>, key: string) =>
    map[key] ? (isZh ? map[key][1] : map[key][0]) : key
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
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load virtual patches', '加载漏洞补丁失败')
      )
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
      toast.success(t('Virtual patches hot-reloaded', '漏洞补丁已热重载'))
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to reload patches', '重载失败')
      )
    } finally {
      setReloading(false)
    }
  }

  const handleSave = async (rule: DeclarativeRule, isEdit: boolean) => {
    const res = await api.saveBundleWebRule(rule, isEdit)
    if (res.summary) setRuleBundle(res.summary)
    toast.success(
      isEdit
        ? t(`Virtual patch "${rule.id}" updated`, `漏洞补丁「${rule.id}」已更新`)
        : t(`Virtual patch "${rule.id}" created`, `已新建漏洞补丁「${rule.id}」`)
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
      toast.success(
        t(
          `Virtual patch "${rule.id}" ${next ? 'enabled' : 'disabled'}`,
          `漏洞补丁「${rule.id}」已${next ? '启用' : '停用'}`
        )
      )
      await loadRules()
    } catch (err) {
      await loadRules()
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to toggle patch', '切换失败')
      )
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      const res = await api.deleteBundleWebRule(deleteTarget.id)
      if (res.summary) setRuleBundle(res.summary)
      toast.success(
        t(
          `Virtual patch "${deleteTarget.id}" deleted`,
          `已删除漏洞补丁「${deleteTarget.id}」`
        )
      )
      setDeleteTarget(null)
      await loadRules()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to delete patch', '删除失败')
      )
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
          title={t('Virtual Patches', '漏洞补丁')}
          badge={
            <Badge
              variant='secondary'
              className='rounded-full px-2.5 py-0.5 text-xs font-normal tabular-nums'
            >
              {t(
                `${activeCount} / ${rules.length} active`,
                `已启用 ${activeCount} / ${rules.length}`
              )}
            </Badge>
          }
          description={`${t(
            'Deploy gateway-level virtual patches for critical CVEs (Log4j2, Fastjson, Spring4Shell) with instant Hot Reload on save',
            '针对 Log4j2、Fastjson、Spring4Shell 等高危 CVE 在网关层快速下发虚拟补丁，保存即热生效'
          )}${
            writableDir ? t(' and disk persistence', '并同步写回磁盘') : ''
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
                {t('Hot Reload', '热重载')}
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
                {t('New Virtual Patch', '新建漏洞补丁')}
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
                {t('All', '全部')} ({rules.length})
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
                  {labelOf(CATEGORY_LABELS, cat)} ({count})
                </button>
              ))}
            </div>

            <div className='relative w-full shrink-0 lg:w-64'>
              <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(
                  'Search CVE, name, or pattern...',
                  '搜索 CVE、名称或特征...'
                )}
                className='h-8 bg-background ps-8 text-xs'
              />
            </div>
          </div>

          <Table>
            <TableHeader>
              <TableRow className='bg-muted/30 hover:bg-muted/30'>
                <TableHead className='w-16 ps-5'>
                  {t('Enabled', '启用')}
                </TableHead>
                <TableHead>{t('Patch & Category', '漏洞补丁与分类')}</TableHead>
                <TableHead className='w-20'>{t('Severity', '级别')}</TableHead>
                <TableHead className='w-28'>
                  {t('Action / Score', '动作 / 评分')}
                </TableHead>
                <TableHead>{t('Match Criteria', '匹配特征')}</TableHead>
                <TableHead className='w-24 pe-5 text-right'>
                  {t('Actions', '操作')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && rules.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-36 text-center text-sm text-muted-foreground'
                  >
                    {t('Loading virtual patches...', '正在加载漏洞补丁规则...')}
                  </TableCell>
                </TableRow>
              ) : filtered.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className='py-14 text-center'>
                    <div className='flex flex-col items-center gap-2 text-muted-foreground'>
                      <FileCode2 className='size-6 opacity-50' />
                      <p className='text-sm'>
                        {t('No matching virtual patches', '暂无匹配的漏洞补丁规则')}
                      </p>
                      {(search || categoryFilter !== 'all') && (
                        <Button
                          variant='outline'
                          size='sm'
                          onClick={() => {
                            setSearch('')
                            setCategoryFilter('all')
                          }}
                        >
                          {t('Clear Filters', '清空筛选')}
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
                        aria-label={t(`Toggle ${r.id}`, `切换 ${r.id}`)}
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
                        <span>{labelOf(CATEGORY_LABELS, r.category)}</span>
                        <span>·</span>
                        <span>
                          {r.match_logic === 'any'
                            ? t('Match Any', '任一匹配')
                            : t('Match All', '全部匹配')}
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
                            labelOf(TARGET_LABELS, c.target) +
                            (c.header_name ? `[${c.header_name}]` : '')
                          const opText = labelOf(MATCH_LABELS, c.match_type)
                          const label = `${c.negate ? t('NOT ', '不') : ''}${targetText} ${opText} ${c.pattern}`
                          return (
                            <span
                              key={i}
                              className='inline-block max-w-[280px] truncate rounded border bg-muted/40 px-1.5 py-0.5 text-xs'
                              title={label}
                            >
                              <span className='text-muted-foreground'>
                                {c.negate ? t('NOT ', '非 ') : ''}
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
                          title={t('Edit patch', '编辑补丁')}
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
                          title={t('Delete patch', '删除补丁')}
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
          title={t('Delete Virtual Patch', '确认删除漏洞补丁')}
          desc={t(
            `Permanently delete virtual patch "${deleteTarget?.id ?? ''} (${deleteTarget?.name ?? ''})"?`,
            `确定永久删除漏洞补丁「${deleteTarget?.id ?? ''} (${deleteTarget?.name ?? ''})」吗？`
          )}
          confirmText={
            deleting ? t('Deleting...', '删除中...') : t('Delete', '确认删除')
          }
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDelete}
        />
      </Main>
    </>
  )
}
