import { useCallback, useEffect, useState } from 'react'
import { Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type { DeclarativeRule } from '@/types/api'
import { api } from '@/lib/api'
import { useWafStore } from '@/stores/waf-store'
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
import { ActionBadge, SeverityBadge } from '@/components/waf-badges'
import { WebRuleDialog } from '@/features/deception/bundle-dialogs'

const CATEGORY_LABELS: Record<string, string> = {
  rce: '远程命令执行',
  expression_injection: '表达式注入',
  deserialization: '反序列化漏洞',
  webshell: '木马上传',
  ssrf: '内网探测 (SSRF)',
  path_traversal: '路径穿越读取',
  sqli: 'SQL 注入',
  xss: '跨站脚本 (XSS)',
  virtual_patch: '漏洞补丁',
  info_leak: '敏感信息泄露',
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
  regex: '正则匹配',
}

export function AttackPatchesPanel() {
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)
  const [rules, setRules] = useState<DeclarativeRule[]>([])
  const [writableDir, setWritableDir] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [reloading, setReloading] = useState(false)

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<DeclarativeRule | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<DeclarativeRule | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadRules = useCallback(async () => {
    try {
      const data = await api.getRuleBundle()
      setRules(data.web_rules || [])
      setWritableDir(data.writable_dir ?? null)
      if (data.summary) setRuleBundle(data.summary)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载漏洞补丁失败')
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

  const q = search.trim().toLowerCase()
  const filtered = rules.filter(
    (r) =>
      !q ||
      r.id.toLowerCase().includes(q) ||
      r.name.toLowerCase().includes(q) ||
      r.category.toLowerCase().includes(q) ||
      r.conditions.some((c) => c.pattern.toLowerCase().includes(q))
  )
  const activeCount = rules.filter((r) => r.enabled).length

  return (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-3'>
        <div>
          <h2 className='text-sm font-semibold'>
            漏洞补丁（已启用 {activeCount} / 共 {rules.length} 条）
          </h2>
          <p className='text-xs text-muted-foreground'>
            针对 Log4j2、Fastjson、Spring4Shell 等高危 CVE 或业务漏洞在网关层快速打虚拟补丁，无需改业务代码、保存即热生效
            {writableDir ? '并同步写回磁盘' : ''}
          </p>
        </div>
        <div className='flex flex-wrap items-center gap-2'>
          <div className='relative w-64'>
            <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder='搜索 CVE 编号、名称或特征...'
              className='h-8 ps-8 text-xs'
            />
          </div>
          <Button
            variant='outline'
            size='sm'
            className='h-8 text-xs'
            onClick={handleReload}
            disabled={reloading}
          >
            <RefreshCw
              className={`size-3.5 ${reloading ? 'animate-spin' : ''}`}
            />
            刷新
          </Button>
          <Button
            size='sm'
            className='h-8 text-xs'
            onClick={() => {
              setEditingRule(null)
              setDialogOpen(true)
            }}
          >
            <Plus className='size-3.5' />
            新建漏洞补丁
          </Button>
        </div>
      </div>

      <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className='w-16 ps-4'>启用</TableHead>
              <TableHead>补丁 ID</TableHead>
              <TableHead>漏洞名称与分类</TableHead>
              <TableHead>级别</TableHead>
              <TableHead>动作 / 评分</TableHead>
              <TableHead>匹配特征</TableHead>
              <TableHead className='pe-4 text-right'>操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={7}
                  className='h-24 text-center text-xs text-muted-foreground'
                >
                  暂无匹配的漏洞补丁规则
                </TableCell>
              </TableRow>
            ) : (
              filtered.map((r) => (
                <TableRow
                  key={r.id}
                  className={!r.enabled ? 'opacity-60' : undefined}
                >
                  <TableCell className='ps-4'>
                    <Switch
                      checked={r.enabled}
                      onCheckedChange={() => handleToggle(r)}
                      aria-label={`切换 ${r.id}`}
                    />
                  </TableCell>
                  <TableCell className='font-mono text-xs font-medium whitespace-nowrap'>
                    {r.id}
                  </TableCell>
                  <TableCell>
                    <div className='text-sm font-medium'>{r.name}</div>
                    <div className='text-xs text-muted-foreground'>
                      {CATEGORY_LABELS[r.category] ?? r.category} ·{' '}
                      {r.match_logic === 'any' ? '满足任一条件' : '满足全部条件'}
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
                      {r.conditions.map((c, i) => {
                        const targetText =
                          (TARGET_LABELS[c.target] ?? c.target) +
                          (c.header_name ? `[${c.header_name}]` : '')
                        const opText = MATCH_LABELS[c.match_type] ?? c.match_type
                        const label = `${c.negate ? '不' : ''}${targetText} ${opText} ${c.pattern}`
                        return (
                          <span
                            key={i}
                            className='max-w-xs truncate rounded border bg-muted/40 px-1.5 py-0.5 text-xs'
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
                  <TableCell className='pe-4 text-right whitespace-nowrap'>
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
    </div>
  )
}
