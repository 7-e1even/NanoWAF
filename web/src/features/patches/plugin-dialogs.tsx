import { useEffect, useRef, useState } from 'react'
import {
  Code2,
  Copy,
  Download,
  ListChecks,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  DeclarativeRule,
  LureDef,
  PluginDetailResponse,
  PluginRegistryConfig,
  RuleBundleSummary,
  TrapDef,
} from '@/types/api'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ActionBadge, SeverityBadge } from '@/components/waf-badges'

const SAMPLE_PLUGIN_YAML = `id: custom-app-guard
name: 企业自研系统防护规则包
version: "1.0.0"
author: SecOps
vendor: InternalApp
category: custom_patch
tags:
  - 应急防护
  - 未授权访问
cves:
  - CVE-2026-00001
description: 示例 YAML 规则包：拦截旧版调试与未授权导出接口，导入后立即热生效。
rules:
  - id: PLG-CUSTOM-DEBUG-BLOCK
    name: 阻断旧版未授权调试导出接口
    category: virtual_patch
    severity: critical
    score: 95
    action: block
    enabled: true
    match_logic: all
    conditions:
      - target: path
        match_type: prefix
        pattern: /internal/legacy-export
`

const TARGET_LABELS: Record<string, [string, string]> = {
  uri: ['URI', '完整URL'],
  path: ['Path', '路径'],
  query: ['Query', '查询参数'],
  headers: ['Headers', '全部请求头'],
  header: ['Header', '请求头'],
  cookie: ['Cookie', 'Cookie'],
  body: ['Body', '请求体'],
  fields: ['Fields', '参数值'],
  method: ['Method', '方法'],
  filename: ['Filename', '文件名'],
}

const MATCH_LABELS: Record<string, [string, string]> = {
  contains: ['contains', '包含'],
  exact: ['equals', '等于'],
  prefix: ['starts with', '开头为'],
  regex: ['regex', '正则'],
}

export function PluginDetailDialog({
  open,
  onOpenChange,
  loading,
  detail,
  onToggleRule,
  onToggleTrap,
  onToggleLure,
  onEditYaml,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  loading: boolean
  detail: PluginDetailResponse | null
  onToggleRule: (rule: DeclarativeRule, nextEnabled: boolean) => Promise<void>
  onToggleTrap: (trap: TrapDef, nextEnabled: boolean) => Promise<void>
  onToggleLure: (lure: LureDef, nextEnabled: boolean) => Promise<void>
  onEditYaml: (yaml: string) => void
}) {
  const { t, isZh } = useI18n()
  const [view, setView] = useState<'rules' | 'yaml'>('rules')
  const [togglingId, setTogglingId] = useState<string | null>(null)

  useEffect(() => {
    if (open) {
      setView(
        detail && detail.pack.rules.length === 0 && detail.pack.traps.length === 0
          ? 'yaml'
          : 'rules'
      )
    }
  }, [open, detail?.pack.id])

  const labelOf = (map: Record<string, [string, string]>, key: string) =>
    map[key] ? (isZh ? map[key][1] : map[key][0]) : key

  const handleCopy = async (yaml: string) => {
    try {
      await navigator.clipboard.writeText(yaml)
      toast.success(t('YAML copied to clipboard', '已复制 YAML 内容'))
    } catch {
      toast.error(t('Copy failed', '复制失败'))
    }
  }

  const handleDownload = (id: string, yaml: string) => {
    const blob = new Blob([yaml], { type: 'text/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${id}.yaml`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleToggle = async (rule: DeclarativeRule) => {
    setTogglingId(rule.id)
    try {
      await onToggleRule(rule, !rule.enabled)
    } finally {
      setTogglingId(null)
    }
  }

  const handleToggleTrap = async (trap: TrapDef) => {
    setTogglingId(trap.id)
    try {
      await onToggleTrap(trap, !trap.enabled)
    } finally {
      setTogglingId(null)
    }
  }

  const handleToggleLure = async (lure: LureDef) => {
    setTogglingId(lure.id)
    try {
      await onToggleLure(lure, !lure.enabled)
    } finally {
      setTogglingId(null)
    }
  }

  const rules = detail?.pack.rules ?? []
  const traps = detail?.pack.traps ?? []
  const uaSigs = detail?.pack.ua_signatures ?? []
  const lures = detail?.pack.lures ?? []

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='max-w-3xl'>
        <DialogHeader>
          <DialogTitle className='flex flex-wrap items-center gap-2 text-base'>
            <ShieldCheck className='size-4 text-primary' />
            {detail?.pack.name ?? t('Rule Pack Details', '规则包详情')}
            {detail?.pack.version && (
              <Badge variant='secondary' className='font-mono text-xs'>
                v{detail.pack.version}
              </Badge>
            )}
            {detail?.installed && (
              <Badge className='border-emerald-500/30 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300'>
                {t('Installed', '已安装')}
              </Badge>
            )}
          </DialogTitle>
          <DialogDescription className='text-xs'>
            {detail?.pack.description}
          </DialogDescription>
        </DialogHeader>

        {loading || !detail ? (
          <div className='flex h-52 items-center justify-center text-sm text-muted-foreground'>
            <Loader2 className='me-2 size-4 animate-spin' />
            {t('Loading rule pack...', '正在加载规则包内容...')}
          </div>
        ) : (
          <div className='space-y-3'>
            {/* Switch between Rule List & Raw YAML */}
            <div className='flex flex-wrap items-center justify-between gap-2'>
              <div className='inline-flex items-center gap-1 rounded-lg border bg-muted/40 p-0.5'>
                <button
                  type='button'
                  onClick={() => setView('rules')}
                  className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors ${
                    view === 'rules'
                      ? 'bg-background text-foreground shadow-2xs'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  <ListChecks className='size-3.5' />
                  {t('Contained Rules', '规则明细')} ({rules.length + traps.length})
                </button>
                <button
                  type='button'
                  onClick={() => setView('yaml')}
                  className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors ${
                    view === 'yaml'
                      ? 'bg-background text-foreground shadow-2xs'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  <Code2 className='size-3.5' />
                  YAML
                </button>
              </div>
              {view === 'rules' && !detail.installed && rules.length > 0 && (
                <span className='text-[11px] text-muted-foreground'>
                  {t(
                    'Install this pack to toggle individual rules',
                    '安装本规则包后，可在此单独开关任意一条规则'
                  )}
                </span>
              )}
            </div>

            {view === 'rules' ? (
              <ScrollArea className='h-80 rounded-lg border bg-card'>
                <div className='divide-y divide-border/60'>
                  {rules.map((r) => (
                    <div
                      key={r.id}
                      className={`flex items-start justify-between gap-3 px-4 py-3 ${
                        !r.enabled ? 'opacity-60' : ''
                      }`}
                    >
                      <div className='min-w-0 flex-1 space-y-1.5'>
                        <div className='flex flex-wrap items-center gap-2'>
                          <span className='text-xs font-medium'>{r.name}</span>
                          <SeverityBadge severity={r.severity} />
                          <ActionBadge action={r.action} />
                          <span className='font-mono text-[11px] text-muted-foreground'>
                            {r.id}
                          </span>
                        </div>
                        <div className='flex flex-wrap gap-1'>
                          {r.conditions.map((c, idx) => (
                            <span
                              key={idx}
                              className='max-w-full truncate rounded border bg-muted/40 px-1.5 py-0.5 text-[11px]'
                            >
                              <span className='text-muted-foreground'>
                                {c.negate ? t('NOT ', '非 ') : ''}
                                {labelOf(TARGET_LABELS, c.target)}
                                {c.header_name ? `[${c.header_name}]` : ''}{' '}
                                {labelOf(MATCH_LABELS, c.match_type)}{' '}
                              </span>
                              <span className='font-mono'>{c.pattern}</span>
                            </span>
                          ))}
                        </div>
                      </div>
                      {detail.installed && (
                        <Switch
                          checked={r.enabled}
                          disabled={togglingId === r.id}
                          onCheckedChange={() => handleToggle(r)}
                          aria-label={t(`Toggle ${r.id}`, `切换 ${r.id}`)}
                        />
                      )}
                    </div>
                  ))}

                  {traps.map((trItem) => (
                    <div
                      key={trItem.id}
                      className={`flex items-start justify-between gap-3 px-4 py-3 ${
                        !trItem.enabled ? 'opacity-60' : ''
                      }`}
                    >
                      <div className='min-w-0 flex-1 space-y-1'>
                        <div className='flex flex-wrap items-center gap-2'>
                          <Badge variant='outline' className='text-[10px]'>
                            {t('Honeypot Trap', '蜜罐陷阱')}
                          </Badge>
                          <span className='text-xs font-medium'>{trItem.name}</span>
                          <span className='font-mono text-[11px] text-muted-foreground'>
                            {trItem.id}
                          </span>
                        </div>
                        <div className='font-mono text-[11px] text-muted-foreground'>
                          {trItem.method ?? 'ANY'}{' '}
                          {trItem.path ?? trItem.path_prefix ?? trItem.path_regex ?? '*'} → HTTP{' '}
                          {trItem.status} ({trItem.action})
                        </div>
                      </div>
                      {detail.installed && (
                        <Switch
                          checked={trItem.enabled}
                          disabled={togglingId === trItem.id}
                          onCheckedChange={() => handleToggleTrap(trItem)}
                          aria-label={t(`Toggle ${trItem.id}`, `切换 ${trItem.id}`)}
                        />
                      )}
                    </div>
                  ))}

                  {lures.map((lureItem) => (
                    <div
                      key={lureItem.id}
                      className={`flex items-start justify-between gap-3 px-4 py-3 ${
                        !lureItem.enabled ? 'opacity-60' : ''
                      }`}
                    >
                      <div className='min-w-0 flex-1 space-y-1'>
                        <div className='flex flex-wrap items-center gap-2'>
                          <Badge variant='outline' className='text-[10px]'>
                            {t('Decoy Lure', '语义诱饵')}
                          </Badge>
                          <span className='font-mono text-xs font-medium'>
                            {lureItem.id}
                          </span>
                          <span className='text-[11px] text-muted-foreground'>
                            {lureItem.place}
                            {lureItem.header_name ? ` (${lureItem.header_name})` : ''}
                          </span>
                        </div>
                        <div className='truncate font-mono text-[11px] text-muted-foreground'>
                          {lureItem.content}
                        </div>
                      </div>
                      {detail.installed && (
                        <Switch
                          checked={lureItem.enabled}
                          disabled={togglingId === lureItem.id}
                          onCheckedChange={() => handleToggleLure(lureItem)}
                          aria-label={t(`Toggle ${lureItem.id}`, `切换 ${lureItem.id}`)}
                        />
                      )}
                    </div>
                  ))}

                  {uaSigs.length > 0 && (
                    <div className='px-4 py-3'>
                      <div className='mb-1.5 text-xs font-medium'>
                        {t('Scanner / AI Agent Signatures', '扫描器 / AI 客户端特征')} (
                        {uaSigs.length})
                      </div>
                      <div className='flex flex-wrap gap-1.5'>
                        {uaSigs.map((s) => (
                          <Badge
                            key={s.pattern}
                            variant='secondary'
                            className='font-mono text-[11px]'
                          >
                            {s.pattern} (+{s.score})
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </ScrollArea>
            ) : (
              <ScrollArea className='h-80 rounded-lg border bg-muted/30 p-3'>
                <pre className='font-mono text-xs leading-relaxed whitespace-pre-wrap break-all'>
                  {detail.yaml}
                </pre>
              </ScrollArea>
            )}
          </div>
        )}

        <DialogFooter className='gap-2 sm:justify-between'>
          <div className='flex flex-wrap items-center gap-2'>
            {detail && (
              <>
                <Button
                  variant='outline'
                  size='sm'
                  className='text-xs'
                  onClick={() => handleCopy(detail.yaml)}
                >
                  <Copy className='size-3.5' />
                  {t('Copy YAML', '复制 YAML')}
                </Button>
                <Button
                  variant='outline'
                  size='sm'
                  className='text-xs'
                  onClick={() => handleDownload(detail.pack.id, detail.yaml)}
                >
                  <Download className='size-3.5' />
                  {t('Export .yaml', '导出 .yaml')}
                </Button>
                {detail.installed && (
                  <Button
                    variant='outline'
                    size='sm'
                    className='text-xs'
                    onClick={() => {
                      onOpenChange(false)
                      onEditYaml(detail.yaml)
                    }}
                  >
                    <Pencil className='size-3.5' />
                    {t('Edit YAML', '在线编辑 YAML')}
                  </Button>
                )}
              </>
            )}
          </div>
          <Button size='sm' onClick={() => onOpenChange(false)}>
            {t('Close', '关闭')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function ImportPluginDialog({
  open,
  onOpenChange,
  initialYaml,
  onImported,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialYaml?: string
  onImported: (summary?: RuleBundleSummary) => Promise<void>
}) {
  const { t } = useI18n()
  const [yaml, setYaml] = useState('')
  const [importing, setImporting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    if (open) {
      setYaml(initialYaml ?? '')
      setError(null)
    }
  }, [open, initialYaml])

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setYaml(reader.result)
        setError(null)
      }
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  const handleSubmit = async () => {
    if (!yaml.trim()) {
      setError(t('YAML content cannot be empty', '请先粘贴或上传 YAML 规则包内容'))
      return
    }
    setImporting(true)
    setError(null)
    try {
      const res = await api.importPluginYaml(yaml)
      toast.success(
        t(
          `Saved rule pack "${res.plugin.name}" (${res.plugin.rules.length} rules)`,
          `已启用规则包「${res.plugin.name}」（含 ${res.plugin.rules.length} 条规则）`
        )
      )
      setYaml('')
      onOpenChange(false)
      await onImported(res.summary)
    } catch (err) {
      setError(
        err instanceof Error ? err.message : t('Invalid YAML rule pack', 'YAML 校验或安装失败')
      )
    } finally {
      setImporting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='max-w-2xl'>
        <DialogHeader>
          <DialogTitle className='text-base'>
            {initialYaml
              ? t('Edit Rule Pack YAML', '编辑规则包 YAML')
              : t('Import / Create YAML Rule Pack', '导入或新建 YAML 规则包')}
          </DialogTitle>
          <DialogDescription className='text-xs'>
            {t(
              'Upload a .yaml/.yml file or paste YAML below. NanoWAF validates syntax, regexes, and path conflicts before hot-loading.',
              '支持上传 .yaml / .yml 文件或直接编写内容，系统会自动校验语法、正则和路径冲突，通过后立即热生效。'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-3'>
          <div className='flex flex-wrap items-center justify-between gap-2'>
            <div className='flex items-center gap-2'>
              <input
                ref={fileInputRef}
                type='file'
                accept='.yaml,.yml,text/yaml'
                className='hidden'
                onChange={handleFileUpload}
              />
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-8 text-xs'
                onClick={() => fileInputRef.current?.click()}
              >
                <Upload className='size-3.5' />
                {t('Choose .yaml File', '选择本地 .yaml 文件')}
              </Button>
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-8 text-xs'
                onClick={() => {
                  setYaml(SAMPLE_PLUGIN_YAML)
                  setError(null)
                }}
              >
                <Sparkles className='size-3.5' />
                {t('Fill Sample Template', '填入标准模板')}
              </Button>
            </div>
            <span className='text-[11px] text-muted-foreground'>
              {t('Same id updates existing pack', '相同 id 将直接热更新原规则包')}
            </span>
          </div>

          <Textarea
            value={yaml}
            onChange={(e) => {
              setYaml(e.target.value)
              setError(null)
            }}
            placeholder={SAMPLE_PLUGIN_YAML}
            className='h-72 font-mono text-xs leading-relaxed'
          />

          {error && (
            <div className='rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive'>
              {error}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button
            variant='outline'
            size='sm'
            onClick={() => onOpenChange(false)}
            disabled={importing}
          >
            {t('Cancel', '取消')}
          </Button>
          <Button size='sm' onClick={handleSubmit} disabled={importing}>
            {importing ? (
              <Loader2 className='size-3.5 animate-spin' />
            ) : (
              <ShieldCheck className='size-3.5' />
            )}
            {importing
              ? t('Validating...', '校验并生效中...')
              : t('Validate & Apply', '校验并立即启用')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function PluginRegistriesDialog({
  open,
  onOpenChange,
  registries,
  onChanged,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  registries: PluginRegistryConfig[]
  onChanged: () => Promise<void>
}) {
  const { t } = useI18n()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [saving, setSaving] = useState(false)
  const [syncingId, setSyncingId] = useState<string | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<PluginRegistryConfig | null>(null)

  const handleAdd = async () => {
    if (!url.trim()) {
      toast.error(t('Please enter index.json URL', '请填写仓库索引 index.json 地址'))
      return
    }
    setSaving(true)
    try {
      const res = await api.addPluginRegistry({
        name: name.trim() || url.trim(),
        index_url: url.trim(),
      })
      setName('')
      setUrl('')
      toast.success(t('Registry added, syncing...', '仓库源已添加，正在拉取索引...'))
      try {
        const syncRes = await api.syncPluginRegistry(res.registry.id)
        toast.success(
          t(
            `Synced ${syncRes.plugin_count} rule packs`,
            `同步成功，拉取到 ${syncRes.plugin_count} 个规则包`
          )
        )
      } catch (syncErr) {
        toast.error(
          syncErr instanceof Error ? syncErr.message : t('Sync failed', '同步索引失败')
        )
      }
      await onChanged()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to add registry', '添加仓库源失败')
      )
    } finally {
      setSaving(false)
    }
  }

  const handleSync = async (reg: PluginRegistryConfig) => {
    setSyncingId(reg.id)
    try {
      const res = await api.syncPluginRegistry(reg.id)
      toast.success(
        t(
          `Synced "${reg.name}" (${res.plugin_count} packs)`,
          `已同步「${reg.name}」，共 ${res.plugin_count} 个规则包`
        )
      )
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Sync failed', '同步仓库失败'))
      await onChanged()
    } finally {
      setSyncingId(null)
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    try {
      await api.deletePluginRegistry(deleteTarget.id)
      toast.success(
        t(`Removed registry "${deleteTarget.name}"`, `已移除仓库源「${deleteTarget.name}」`)
      )
      setDeleteTarget(null)
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to delete', '删除失败'))
    }
  }

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className='max-w-2xl'>
          <DialogHeader>
            <DialogTitle className='text-base'>
              {t('Rule Hub Registries', '规则仓库源管理')}
            </DialogTitle>
            <DialogDescription className='text-xs'>
              {t(
                'Subscribe to GitHub repositories or internal HTTP servers hosting index.json + *.yaml packs (auto jsDelivr CDN fallback).',
                '可接入任意 GitHub 开源仓库或企业内网静态 HTTP 地址（包含 index.json 和对应 .yaml 文件），raw.githubusercontent.com 自动支持 jsDelivr CDN 兜底。'
              )}
            </DialogDescription>
          </DialogHeader>

          <div className='space-y-4'>
            <div className='grid grid-cols-1 gap-2 rounded-lg border bg-muted/20 p-3 sm:grid-cols-12'>
              <div className='space-y-1 sm:col-span-4'>
                <Label className='text-xs'>{t('Name', '仓库名称')}</Label>
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t('e.g. Company SecOps', '如：内部安全规则库')}
                  className='h-8 bg-background text-xs'
                />
              </div>
              <div className='space-y-1 sm:col-span-6'>
                <Label className='text-xs'>
                  {t('Index URL (index.json)', '索引地址 (index.json)')}
                </Label>
                <Input
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder='https://raw.githubusercontent.com/.../plugins/index.json'
                  className='h-8 bg-background font-mono text-xs'
                />
              </div>
              <div className='flex items-end sm:col-span-2'>
                <Button
                  size='sm'
                  className='h-8 w-full text-xs'
                  onClick={handleAdd}
                  disabled={saving}
                >
                  {saving ? (
                    <Loader2 className='size-3.5 animate-spin' />
                  ) : (
                    <Plus className='size-3.5' />
                  )}
                  {t('Add', '添加')}
                </Button>
              </div>
            </div>

            {registries.length === 0 ? (
              <div className='rounded-lg border border-dashed py-8 text-center text-xs text-muted-foreground'>
                {t(
                  'No remote registries configured. Add a GitHub or HTTP index.json URL above.',
                  '暂未配置远程规则仓库源，请在上方填入 GitHub 或内网 index.json 地址。'
                )}
              </div>
            ) : (
              <div className='space-y-2'>
                {registries.map((reg) => (
                  <div
                    key={reg.id}
                    className='flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5'
                  >
                    <div className='min-w-0 flex-1'>
                      <div className='flex items-center gap-2'>
                        <span className='text-xs font-medium'>{reg.name}</span>
                        {reg.id === 'official-github' && (
                          <Badge
                            variant='outline'
                            className='border-primary/30 bg-primary/8 text-[10px] text-primary'
                          >
                            GitHub 官方源
                          </Badge>
                        )}
                        <Badge variant='secondary' className='text-[10px]'>
                          {reg.plugin_count} {t('packs', '个规则包')}
                        </Badge>
                      </div>
                      <div className='truncate font-mono text-[11px] text-muted-foreground'>
                        {reg.index_url}
                      </div>
                      {reg.last_error ? (
                        <div className='mt-0.5 text-[11px] text-destructive'>
                          {reg.last_error}
                        </div>
                      ) : reg.last_sync_at ? (
                        <div className='mt-0.5 text-[11px] text-muted-foreground'>
                          {t('Last synced:', '最近同步:')} {reg.last_sync_at}
                        </div>
                      ) : null}
                    </div>
                    <div className='flex items-center gap-1'>
                      <Button
                        variant='outline'
                        size='sm'
                        className='h-7 text-xs'
                        onClick={() => handleSync(reg)}
                        disabled={syncingId === reg.id}
                      >
                        <RefreshCw
                          className={`size-3 ${syncingId === reg.id ? 'animate-spin' : ''}`}
                        />
                        {t('Sync', '同步')}
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-7 text-muted-foreground hover:text-destructive'
                        onClick={() => setDeleteTarget(reg)}
                      >
                        <Trash2 className='size-3.5' />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <DialogFooter>
            <Button size='sm' onClick={() => onOpenChange(false)}>
              {t('Done', '完成')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title={t('Remove Registry Source', '确认移除仓库源')}
        desc={t(
          `Remove "${deleteTarget?.name ?? ''}"? Already installed packs remain active locally.`,
          `确定移除远程仓库源「${deleteTarget?.name ?? ''}」吗？已安装到本地的规则包不受影响。`
        )}
        confirmText={t('Remove', '确认移除')}
        destructive
        handleConfirm={handleConfirmDelete}
      />
    </>
  )
}
