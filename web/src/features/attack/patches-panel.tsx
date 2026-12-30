import { useCallback, useEffect, useState } from 'react'
import { Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type { DeclarativeRule } from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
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

const CATEGORY_LABELS: Record<string, [string, string]> = {
  rce: ['Remote Code Execution', '远程命令执行'],
  expression_injection: ['Expression Injection', '表达式注入'],
  deserialization: ['Deserialization', '反序列化漏洞'],
  webshell: ['Webshell Upload', '木马上传'],
  ssrf: ['SSRF', '内网探测 (SSRF)'],
  path_traversal: ['Path Traversal', '路径穿越读取'],
  sqli: ['SQL Injection', 'SQL 注入'],
  xss: ['Cross-Site Scripting (XSS)', '跨站脚本 (XSS)'],
  virtual_patch: ['Virtual Patch', '漏洞补丁'],
  info_leak: ['Information Disclosure', '敏感信息泄露'],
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
  regex: ['matches regex', '正则匹配'],
}

export function AttackPatchesPanel() {
  const { t, isZh } = useI18n()
  const labelOf = (map: Record<string, [string, string]>, key: string) =>
    map[key] ? (isZh ? map[key][1] : map[key][0]) : key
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
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load virtual patches', '加载漏洞补丁失败')
      )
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
            {t(
              `Virtual Patches (${activeCount} active / ${rules.length} total)`,
              `漏洞补丁（已启用 ${activeCount} / 共 ${rules.length} 条）`
            )}
          </h2>
          <p className='text-xs text-muted-foreground'>
            {t(
              'Deploy gateway-level virtual patches for critical CVEs (Log4j2, Fastjson, Spring4Shell) or application flaws without code changes — hot-reloaded on save',
              '针对 Log4j2、Fastjson、Spring4Shell 等高危 CVE 或业务漏洞在网关层快速打虚拟补丁，无需改业务代码、保存即热生效'
            )}
            {writableDir
              ? t(' and persisted to disk', '并同步写回磁盘')
              : ''}
          </p>
        </div>
        <div className='flex flex-wrap items-center gap-2'>
          <div className='relative w-64'>
            <Search className='absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground' />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t(
                'Search CVE ID, name, or pattern...',
                '搜索 CVE 编号、名称或特征...'
              )}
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
            {t('Refresh', '刷新')}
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
            {t('New Virtual Patch', '新建漏洞补丁')}
          </Button>
        </div>
      </div>

      <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className='w-16 ps-4'>
                {t('Enabled', '启用')}
              </TableHead>
              <TableHead>{t('Patch ID', '补丁 ID')}</TableHead>
              <TableHead>{t('Name & Category', '漏洞名称与分类')}</TableHead>
              <TableHead>{t('Severity', '级别')}</TableHead>
              <TableHead>{t('Action / Score', '动作 / 评分')}</TableHead>
              <TableHead>{t('Match Criteria', '匹配特征')}</TableHead>
              <TableHead className='pe-4 text-right'>
                {t('Actions', '操作')}
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={7}
                  className='h-24 text-center text-xs text-muted-foreground'
                >
                  {t('No matching virtual patches', '暂无匹配的漏洞补丁规则')}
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
                      aria-label={t(`Toggle ${r.id}`, `切换 ${r.id}`)}
                    />
                  </TableCell>
                  <TableCell className='font-mono text-xs font-medium whitespace-nowrap'>
                    {r.id}
                  </TableCell>
                  <TableCell>
                    <div className='text-sm font-medium'>{r.name}</div>
                    <div className='text-xs text-muted-foreground'>
                      {labelOf(CATEGORY_LABELS, r.category)} ·{' '}
                      {r.match_logic === 'any'
                        ? t('Match any condition', '满足任一条件')
                        : t('Match all conditions', '满足全部条件')}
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
                          labelOf(TARGET_LABELS, c.target) +
                          (c.header_name ? `[${c.header_name}]` : '')
                        const opText = labelOf(MATCH_LABELS, c.match_type)
                        const label = `${c.negate ? t('NOT ', '不') : ''}${targetText} ${opText} ${c.pattern}`
                        return (
                          <span
                            key={i}
                            className='max-w-xs truncate rounded border bg-muted/40 px-1.5 py-0.5 text-xs'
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
                  <TableCell className='pe-4 text-right whitespace-nowrap'>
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
    </div>
  )
}
