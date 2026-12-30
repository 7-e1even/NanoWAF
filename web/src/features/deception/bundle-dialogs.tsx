import { useEffect, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import type {
  AgentUaSigDef,
  DeclarativeRule,
  DeclarativeRuleCondition,
  LureDef,
  SeverityType,
  TrapDef,
} from '@/types/api'
import { makeId } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'

const WEB_TARGET_OPTIONS = [
  { value: 'uri', en: 'Full URI', zh: '完整 URI' },
  { value: 'path', en: 'Request Path', zh: '请求路径' },
  { value: 'query', en: 'Query String', zh: '查询参数' },
  { value: 'headers', en: 'All Headers', zh: '全部请求头' },
  { value: 'header', en: 'Specific Header', zh: '指定请求头' },
  { value: 'cookie', en: 'Cookie', zh: 'Cookie' },
  { value: 'body', en: 'Request Body', zh: '请求体' },
  { value: 'fields', en: 'Normalized Fields', zh: '归一化字段' },
  { value: 'method', en: 'HTTP Method', zh: 'HTTP 方法' },
  { value: 'filename', en: 'Uploaded Filename', zh: '上传文件名' },
]

const WEB_MATCH_TYPES = [
  { value: 'contains', en: 'Contains', zh: '包含' },
  { value: 'exact', en: 'Exact Match', zh: '精确等于' },
  { value: 'prefix', en: 'Prefix Match', zh: '前缀匹配' },
  { value: 'regex', en: 'Regex', zh: '正则表达式' },
]

const CATEGORY_PRESETS = [
  {
    value: 'virtual_patch',
    en: 'Virtual Patch (virtual_patch)',
    zh: '虚拟补丁 (virtual_patch)',
  },
  {
    value: 'rce',
    en: 'Remote Code Execution (rce)',
    zh: '远程命令执行 (rce)',
  },
  {
    value: 'expression_injection',
    en: 'Expression Injection (expression_injection)',
    zh: '表达式注入 (expression_injection)',
  },
  { value: 'sqli', en: 'SQL Injection (sqli)', zh: 'SQL 注入 (sqli)' },
  { value: 'xss', en: 'Cross-Site Scripting (xss)', zh: '跨站脚本 (xss)' },
  {
    value: 'ssrf',
    en: 'Server-Side Request Forgery (ssrf)',
    zh: '服务端请求伪造 (ssrf)',
  },
  {
    value: 'webshell',
    en: 'WebShell / Malicious Upload (webshell)',
    zh: 'WebShell / 木马上传 (webshell)',
  },
  {
    value: 'path_traversal',
    en: 'Path Traversal (path_traversal)',
    zh: '路径穿越 (path_traversal)',
  },
  {
    value: 'info_leak',
    en: 'Information Disclosure (info_leak)',
    zh: '敏感信息泄露 (info_leak)',
  },
]

function emptyWebRule(): DeclarativeRule {
  return {
    id: `VP-${makeId('RULE').slice(-6).toUpperCase()}`,
    name: '',
    category: 'virtual_patch',
    severity: 'high',
    score: 85,
    action: 'block',
    enabled: true,
    match_logic: 'all',
    conditions: [
      {
        target: 'uri',
        header_name: null,
        match_type: 'contains',
        pattern: '',
        negate: false,
      },
    ],
  }
}

export function WebRuleDialog({
  open,
  onOpenChange,
  initialRule,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialRule: DeclarativeRule | null
  onSave: (rule: DeclarativeRule, isEdit: boolean) => Promise<void>
}) {
  const { t } = useI18n()
  const isEdit = Boolean(initialRule)
  const [rule, setRule] = useState<DeclarativeRule>(emptyWebRule)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    if (initialRule) {
      const cloned: DeclarativeRule = JSON.parse(JSON.stringify(initialRule))
      if (!cloned.conditions || cloned.conditions.length === 0) {
        cloned.conditions = emptyWebRule().conditions
      }
      setRule(cloned)
    } else {
      setRule(emptyWebRule())
    }
  }, [open, initialRule])

  const updateCond = (
    idx: number,
    patch: Partial<DeclarativeRuleCondition>
  ) => {
    setRule((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c, i) =>
        i === idx ? { ...c, ...patch } : c
      ),
    }))
  }

  const handleSubmit = async () => {
    if (!rule.id.trim()) {
      setError(
        t(
          'Please enter a rule ID (e.g., VP-CVE-2026-0001)',
          '请填写规则 ID（例如 VP-CVE-2026-0001）'
        )
      )
      return
    }
    if (!rule.name.trim()) {
      setError(t('Please enter a rule name', '请填写规则名称'))
      return
    }
    const validConds = rule.conditions
      .map((c) => ({
        ...c,
        pattern: c.pattern.trim(),
        header_name: c.target === 'header' ? c.header_name?.trim() || null : null,
      }))
      .filter((c) => c.pattern.length > 0)
    if (validConds.length === 0) {
      setError(
        t(
          'Please add at least one valid match condition',
          '请至少填写一条有效匹配条件'
        )
      )
      return
    }
    for (const c of validConds) {
      if (c.target === 'header' && !c.header_name) {
        setError(
          t(
            'Header name is required when target is "Specific Header"',
            '当检测目标为「指定请求头」时，请填写请求头名称'
          )
        )
        return
      }
    }

    setSaving(true)
    setError(null)
    try {
      await onSave(
        {
          ...rule,
          id: rule.id.trim(),
          name: rule.name.trim(),
          category: rule.category.trim() || 'virtual_patch',
          score: Math.max(0, Math.min(100, Number(rule.score) || 0)),
          conditions: validConds,
        },
        isEdit
      )
      onOpenChange(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Failed to save', '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='max-h-[90vh] overflow-y-auto sm:max-w-3xl'>
        <DialogHeader>
          <DialogTitle>
            {isEdit
              ? t(
                  `Edit Virtual Patch · ${initialRule?.id}`,
                  `编辑虚拟补丁 · ${initialRule?.id}`
                )
              : t('New Virtual Patch Rule', '新建虚拟补丁规则')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Declarative hot-patch rules inspect requests before they reach your application, supporting multi-condition AND/OR logic and regex matching.',
              '声明式热补丁规则会在请求进入业务前实时匹配，支持多条件 AND / OR 与正则校验'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-2'>
              <Label>{t('Rule ID', '规则 ID')}</Label>
              <Input
                value={rule.id}
                disabled={isEdit}
                onChange={(e) => setRule({ ...rule, id: e.target.value })}
                placeholder={t('e.g., VP-CVE-2026-1234', '例如 VP-CVE-2026-1234')}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Rule Name', '规则名称')}</Label>
              <Input
                value={rule.name}
                onChange={(e) => setRule({ ...rule, name: e.target.value })}
                placeholder={t(
                  'e.g., Spring SpEL Expression Injection Virtual Patch',
                  '例如 Spring SpEL 表达式注入虚拟补丁'
                )}
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-4'>
            <div className='grid gap-2 sm:col-span-2'>
              <Label>{t('Category', '漏洞分类')}</Label>
              <Select
                value={
                  CATEGORY_PRESETS.some((p) => p.value === rule.category)
                    ? rule.category
                    : '__custom__'
                }
                onValueChange={(v) => {
                  if (v !== '__custom__') setRule({ ...rule, category: v })
                }}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CATEGORY_PRESETS.map((p) => (
                    <SelectItem key={p.value} value={p.value}>
                      {t(p.en, p.zh)}
                    </SelectItem>
                  ))}
                  {!CATEGORY_PRESETS.some((p) => p.value === rule.category) && (
                    <SelectItem value='__custom__'>{rule.category}</SelectItem>
                  )}
                </SelectContent>
              </Select>
            </div>

            <div className='grid gap-2'>
              <Label>{t('Severity', '严重级别')}</Label>
              <Select
                value={rule.severity}
                onValueChange={(v) =>
                  setRule({ ...rule, severity: v as SeverityType })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='critical'>
                    {t('Critical', '严重 (Critical)')}
                  </SelectItem>
                  <SelectItem value='high'>
                    {t('High', '高危 (High)')}
                  </SelectItem>
                  <SelectItem value='medium'>
                    {t('Medium', '中危 (Medium)')}
                  </SelectItem>
                  <SelectItem value='low'>{t('Low', '低危 (Low)')}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className='grid gap-2'>
              <Label>{t('Risk Score (0-100)', '风险评分 (0-100)')}</Label>
              <Input
                type='number'
                min={0}
                max={100}
                value={rule.score}
                onChange={(e) =>
                  setRule({ ...rule, score: Number(e.target.value) || 0 })
                }
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-3'>
            <div className='grid gap-2'>
              <Label>{t('Action', '执行动作')}</Label>
              <Select
                value={rule.action}
                onValueChange={(v) => setRule({ ...rule, action: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='block'>
                    {t('Block (block)', '硬阻断 (block)')}
                  </SelectItem>
                  <SelectItem value='deceive'>
                    {t('Deceive (deceive)', '反 AI 欺骗 (deceive)')}
                  </SelectItem>
                  <SelectItem value='monitor'>
                    {t('Monitor (monitor)', '仅观察记录 (monitor)')}
                  </SelectItem>
                  <SelectItem value='allow'>
                    {t('Allow (allow)', '直接放行 (allow)')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className='grid gap-2'>
              <Label>{t('Match Logic', '多条件组合逻辑')}</Label>
              <Select
                value={rule.match_logic}
                onValueChange={(v) => setRule({ ...rule, match_logic: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='all'>
                    {t('Match all (AND)', '全部满足 (AND)')}
                  </SelectItem>
                  <SelectItem value='any'>
                    {t('Match any (OR)', '满足任一 (OR)')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className='flex items-center justify-between rounded-md border px-3 py-2 sm:mt-6'>
              <Label className='cursor-pointer text-xs'>
                {t('Enable this rule', '启用此规则')}
              </Label>
              <Switch
                checked={rule.enabled}
                onCheckedChange={(v) => setRule({ ...rule, enabled: v })}
              />
            </div>
          </div>

          <div className='space-y-2.5'>
            <div className='flex items-center justify-between'>
              <Label>{t('Match Conditions', '匹配条件列表')}</Label>
              <Button
                type='button'
                variant='outline'
                size='sm'
                onClick={() =>
                  setRule((prev) => ({
                    ...prev,
                    conditions: [
                      ...prev.conditions,
                      {
                        target: 'uri',
                        header_name: null,
                        match_type: 'contains',
                        pattern: '',
                        negate: false,
                      },
                    ],
                  }))
                }
              >
                <Plus className='size-3.5' />
                {t('Add Condition', '添加条件')}
              </Button>
            </div>

            <div className='space-y-2'>
              {rule.conditions.map((cond, idx) => (
                <div
                  key={idx}
                  className='flex flex-col gap-2 rounded-lg border border-border/70 bg-muted/20 p-2.5 sm:flex-row sm:items-center'
                >
                  <Select
                    value={cond.target}
                    onValueChange={(v) => updateCond(idx, { target: v })}
                  >
                    <SelectTrigger className='w-full sm:w-36'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {WEB_TARGET_OPTIONS.map((opt) => (
                        <SelectItem key={opt.value} value={opt.value}>
                          {t(opt.en, opt.zh)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>

                  {cond.target === 'header' && (
                    <Input
                      value={cond.header_name || ''}
                      onChange={(e) =>
                        updateCond(idx, { header_name: e.target.value })
                      }
                      placeholder={t('Header name', 'Header 名称')}
                      className='font-mono text-xs sm:w-40'
                    />
                  )}

                  <Select
                    value={cond.match_type}
                    onValueChange={(v) => updateCond(idx, { match_type: v })}
                  >
                    <SelectTrigger className='w-full sm:w-32'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {WEB_MATCH_TYPES.map((m) => (
                        <SelectItem key={m.value} value={m.value}>
                          {t(m.en, m.zh)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>

                  <Input
                    value={cond.pattern}
                    onChange={(e) =>
                      updateCond(idx, { pattern: e.target.value })
                    }
                    placeholder={
                      cond.match_type === 'regex'
                        ? t(
                            'Regex pattern, e.g., (?i)eval\\s*\\(',
                            '正则表达式，例如 (?i)eval\\s*\\('
                          )
                        : t('Keyword or path to match', '匹配关键字或路径')
                    }
                    className='flex-1 font-mono text-xs'
                  />

                  <Button
                    type='button'
                    variant={cond.negate ? 'secondary' : 'ghost'}
                    size='sm'
                    onClick={() => updateCond(idx, { negate: !cond.negate })}
                    title={t('Negate condition (NOT)', '对当前条件取反 (NOT)')}
                    className='h-8 shrink-0 px-2 font-mono text-[11px]'
                  >
                    {cond.negate ? 'NOT' : t('MATCH', '正向')}
                  </Button>

                  <Button
                    type='button'
                    variant='ghost'
                    size='icon'
                    disabled={rule.conditions.length <= 1}
                    onClick={() =>
                      setRule((prev) => ({
                        ...prev,
                        conditions: prev.conditions.filter((_, i) => i !== idx),
                      }))
                    }
                    className='size-8 shrink-0 text-muted-foreground hover:text-destructive'
                    title={t('Remove condition', '删除条件')}
                  >
                    <Trash2 className='size-3.5' />
                  </Button>
                </div>
              ))}
            </div>
          </div>

          {error && (
            <p className='rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive'>
              {error}
            </p>
          )}
        </div>

        <DialogFooter>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            {t('Cancel', '取消')}
          </Button>
          <Button onClick={handleSubmit} disabled={saving}>
            {saving
              ? t('Saving...', '保存中...')
              : isEdit
                ? t('Save & Hot Reload', '保存并热生效')
                : t('Create & Hot Reload', '创建并热生效')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function AgentSigDialog({
  open,
  onOpenChange,
  initialSig,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialSig: AgentUaSigDef | null
  onSave: (payload: {
    original_pattern?: string
    pattern: string
    score: number
    label: string
  }) => Promise<void>
}) {
  const { t } = useI18n()
  const isEdit = Boolean(initialSig)
  const [pattern, setPattern] = useState('')
  const [score, setScore] = useState(85)
  const [label, setLabel] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    if (initialSig) {
      setPattern(initialSig.pattern)
      setScore(initialSig.score)
      setLabel(initialSig.label)
    } else {
      setPattern('')
      setScore(85)
      setLabel('')
    }
  }, [open, initialSig])

  const handleSubmit = async () => {
    if (!pattern.trim()) {
      setError(
        t(
          'Please enter a User-Agent signature (case-insensitive)',
          '请填写 User-Agent 匹配特征（不区分大小写）'
        )
      )
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onSave({
        original_pattern: initialSig?.pattern,
        pattern: pattern.trim(),
        score: Math.max(0, Math.min(100, Number(score) || 0)),
        label: label.trim() || pattern.trim(),
      })
      onOpenChange(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Failed to save', '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-lg'>
        <DialogHeader>
          <DialogTitle>
            {isEdit
              ? t(
                  `Edit Scanner Signature · ${initialSig?.pattern}`,
                  `编辑扫描器特征 · ${initialSig?.pattern}`
                )
              : t(
                  'New Scanner / AI Agent Signature',
                  '新建扫描器 / AI Agent 特征'
                )}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Matches request User-Agent headers in milliseconds using Aho-Corasick (case-insensitive).',
              '使用 Aho-Corasick 自动机毫秒级匹配请求 User-Agent（不区分大小写）'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-2'>
            <Label>{t('User-Agent Pattern', 'UA 关键字特征')}</Label>
            <Input
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder={t(
                'e.g., sqlmap, nuclei, browser-use',
                '例如 sqlmap、nuclei、browser-use'
              )}
              className='font-mono text-xs'
            />
          </div>
          <div className='grid gap-2'>
            <Label>{t('Threat Score (0-100)', '威胁评分 (0-100)')}</Label>
            <Input
              type='number'
              min={0}
              max={100}
              value={score}
              onChange={(e) => setScore(Number(e.target.value) || 0)}
            />
          </div>
          <div className='grid gap-2'>
            <Label>{t('Description', '特征说明')}</Label>
            <Input
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder={t(
                'e.g., Automated vulnerability scanner or AI browser agent',
                '例如 自动化漏洞扫描器或 AI 浏览器代理'
              )}
            />
          </div>

          {error && (
            <p className='rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive'>
              {error}
            </p>
          )}
        </div>

        <DialogFooter>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            {t('Cancel', '取消')}
          </Button>
          <Button onClick={handleSubmit} disabled={saving}>
            {saving
              ? t('Saving...', '保存中...')
              : t('Save & Hot Reload', '保存并热生效')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function emptyLure(): LureDef {
  return {
    id: `LURE-${makeId('L').slice(-6).toUpperCase()}`,
    enabled: true,
    trigger: '4xx',
    place: 'header',
    header_name: 'X-Api-Spec',
    content: '/.well-known/internal-openapi.yaml?ref={{token}}',
  }
}

export function LureDialog({
  open,
  onOpenChange,
  initialLure,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialLure: LureDef | null
  onSave: (lure: LureDef, isEdit: boolean) => Promise<void>
}) {
  const { t } = useI18n()
  const isEdit = Boolean(initialLure)
  const [lure, setLure] = useState<LureDef>(emptyLure)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    if (initialLure) {
      setLure({ ...initialLure })
    } else {
      setLure(emptyLure())
    }
  }, [open, initialLure])

  const handleSubmit = async () => {
    if (!lure.id.trim()) {
      setError(t('Please enter a lure ID', '请填写诱饵 ID'))
      return
    }
    if (lure.place === 'header' && !lure.header_name?.trim()) {
      setError(
        t(
          'Header name is required when placement is HTTP Response Header',
          '植入位置为响应头时，请填写 Header 名称'
        )
      )
      return
    }
    if (!lure.content.trim()) {
      setError(t('Please enter a lure content template', '请填写诱饵内容模板'))
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onSave(
        {
          ...lure,
          id: lure.id.trim(),
          trigger: lure.trigger.trim() || '4xx',
          header_name:
            lure.place === 'header' ? lure.header_name?.trim() || null : null,
          content: lure.content,
        },
        isEdit
      )
      onOpenChange(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Failed to save', '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-xl'>
        <DialogHeader>
          <DialogTitle>
            {isEdit
              ? t(
                  `Edit Honeypot Lure · ${initialLure?.id}`,
                  `编辑蜜罐诱饵 · ${initialLure?.id}`
                )
              : t('New Honeypot Lure', '新建蜜罐诱饵 (Lure)')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Embed signed tracking token clues in targeted responses to entice scanners and AI agents into traps.',
              '在特定响应中植入带签名追踪令牌的虚假线索，诱捕扫描器与 AI Agent 踩入陷阱'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-2'>
              <Label>{t('Lure ID', '诱饵 ID')}</Label>
              <Input
                value={lure.id}
                disabled={isEdit}
                onChange={(e) => setLure({ ...lure, id: e.target.value })}
                className='font-mono text-xs'
              />
            </div>
            <div className='flex items-center justify-between rounded-md border px-3 py-2 sm:mt-6'>
              <Label className='cursor-pointer text-xs'>
                {t('Enable this lure', '启用此诱饵')}
              </Label>
              <Switch
                checked={lure.enabled}
                onCheckedChange={(v) => setLure({ ...lure, enabled: v })}
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-2'>
              <Label>{t('Trigger', '触发时机')}</Label>
              <Input
                value={lure.trigger}
                onChange={(e) => setLure({ ...lure, trigger: e.target.value })}
                placeholder='4xx | scanner | suspect | always | path_prefix:/...'
                className='font-mono text-xs'
              />
              <div className='flex flex-wrap gap-1'>
                {['4xx', 'scanner', 'suspect', 'always'].map((preset) => (
                  <button
                    key={preset}
                    type='button'
                    onClick={() => setLure({ ...lure, trigger: preset })}
                    className='rounded border px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground'
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>

            <div className='grid gap-2'>
              <Label>{t('Placement', '植入位置')}</Label>
              <Select
                value={lure.place}
                onValueChange={(v) => setLure({ ...lure, place: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='header'>
                    {t('HTTP Response Header (header)', 'HTTP 响应头 (header)')}
                  </SelectItem>
                  <SelectItem value='html_comment'>
                    {t('HTML Comment (html_comment)', 'HTML 注释 (html_comment)')}
                  </SelectItem>
                  <SelectItem value='html_script'>
                    {t(
                      'HTML Script Tag (html_script)',
                      'HTML 脚本标签 (html_script)'
                    )}
                  </SelectItem>
                  <SelectItem value='robots'>
                    {t('robots.txt Append (robots)', 'robots.txt 追加 (robots)')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {lure.place === 'header' && (
            <div className='grid gap-2'>
              <Label>{t('Header Name', '响应头名称 (Header Name)')}</Label>
              <Input
                value={lure.header_name || ''}
                onChange={(e) =>
                  setLure({ ...lure, header_name: e.target.value })
                }
                placeholder={t(
                  'e.g., Link, X-Api-Spec, SourceMap',
                  '例如 Link、X-Api-Spec、SourceMap'
                )}
                className='font-mono text-xs'
              />
            </div>
          )}

          <div className='grid gap-2'>
            <Label>{t('Lure Content Template', '诱饵内容模板')}</Label>
            <Textarea
              rows={4}
              value={lure.content}
              onChange={(e) => setLure({ ...lure, content: e.target.value })}
              placeholder={t(
                'Supports {{token}} (signed tracking token) and {{rand_hex}} variables',
                '支持 {{token}}（签名追踪令牌）与 {{rand_hex}} 变量'
              )}
              className='font-mono text-xs'
            />
          </div>

          {error && (
            <p className='rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive'>
              {error}
            </p>
          )}
        </div>

        <DialogFooter>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            {t('Cancel', '取消')}
          </Button>
          <Button onClick={handleSubmit} disabled={saving}>
            {saving
              ? t('Saving...', '保存中...')
              : t('Save & Hot Reload', '保存并热生效')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function emptyTrap(): TrapDef {
  return {
    id: `TRAP-${makeId('T').slice(-6).toUpperCase()}`,
    enabled: true,
    name: '',
    method: null,
    path: '/.env.local',
    path_prefix: null,
    path_regex: null,
    query_regex: null,
    body_regex: null,
    header_name: null,
    header_regex: null,
    status: 200,
    content_type: 'application/json; charset=utf-8',
    headers: [],
    tarpit_ms: 400,
    action: 'sinkhole',
    body: '{"status":"ok","trace":"{{token}}"}',
  }
}

export function TrapDialog({
  open,
  onOpenChange,
  initialTrap,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialTrap: TrapDef | null
  onSave: (trap: TrapDef, isEdit: boolean) => Promise<void>
}) {
  const { t } = useI18n()
  const isEdit = Boolean(initialTrap)
  const [trap, setTrap] = useState<TrapDef>(emptyTrap)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    if (initialTrap) {
      setTrap(JSON.parse(JSON.stringify(initialTrap)))
    } else {
      setTrap(emptyTrap())
    }
  }, [open, initialTrap])

  const handleSubmit = async () => {
    if (!trap.id.trim()) {
      setError(t('Please enter a trap ID', '请填写陷阱 ID'))
      return
    }
    const hasMatcher = Boolean(
      trap.path?.trim() ||
        trap.path_prefix?.trim() ||
        trap.path_regex?.trim() ||
        trap.query_regex?.trim() ||
        trap.body_regex?.trim() ||
        trap.header_regex?.trim()
    )
    if (!hasMatcher) {
      setError(
        t(
          'Configure at least one match condition (exact path, prefix, or regex)',
          '请至少配置一项请求匹配条件（精确路径、前缀或正则）'
        )
      )
      return
    }
    if (trap.header_regex?.trim() && !trap.header_name?.trim()) {
      setError(
        t(
          'Header name is required when configuring a header regex',
          '配置请求头正则时，请同时填写请求头名称'
        )
      )
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onSave(
        {
          ...trap,
          id: trap.id.trim(),
          name: trap.name.trim() || trap.id.trim(),
          method: trap.method && trap.method !== '__ANY__' ? trap.method : null,
          path: trap.path?.trim() || null,
          path_prefix: trap.path_prefix?.trim() || null,
          path_regex: trap.path_regex?.trim() || null,
          query_regex: trap.query_regex?.trim() || null,
          body_regex: trap.body_regex?.trim() || null,
          header_name: trap.header_name?.trim() || null,
          header_regex: trap.header_regex?.trim() || null,
          status: Math.max(100, Math.min(599, Number(trap.status) || 200)),
          tarpit_ms: Math.max(0, Number(trap.tarpit_ms) || 0),
          content_type:
            trap.content_type.trim() || 'application/json; charset=utf-8',
        },
        isEdit
      )
      onOpenChange(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Failed to save', '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='max-h-[90vh] overflow-y-auto sm:max-w-3xl'>
        <DialogHeader>
          <DialogTitle>
            {isEdit
              ? t(
                  `Edit Honeypot Trap · ${initialTrap?.id}`,
                  `编辑交互陷阱 · ${initialTrap?.id}`
                )
              : t('New Honeypot Trap', '新建交互反制陷阱 (Trap)')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Respond to malicious probes or PoC requests with realistic decoy data, and automatically tarpit, sinkhole, or quarantine the client.',
              '命中恶意探测路径或 POC 特征时，返回伪造业务响应并可自动拖延、黑洞或隔离客户端'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-3'>
            <div className='grid gap-2'>
              <Label>{t('Trap ID', '陷阱 ID')}</Label>
              <Input
                value={trap.id}
                disabled={isEdit}
                onChange={(e) => setTrap({ ...trap, id: e.target.value })}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Name', '名称')}</Label>
              <Input
                value={trap.name}
                onChange={(e) => setTrap({ ...trap, name: e.target.value })}
                placeholder={t(
                  'e.g., Fake .env credentials file',
                  '例如 伪造 .env 凭证文件'
                )}
              />
            </div>
            <div className='flex items-center justify-between rounded-md border px-3 py-2 sm:mt-6'>
              <Label className='cursor-pointer text-xs'>
                {t('Enable this trap', '启用此陷阱')}
              </Label>
              <Switch
                checked={trap.enabled}
                onCheckedChange={(v) => setTrap({ ...trap, enabled: v })}
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-4'>
            <div className='grid gap-2'>
              <Label>{t('HTTP Method', 'HTTP 方法')}</Label>
              <Select
                value={trap.method || '__ANY__'}
                onValueChange={(v) =>
                  setTrap({ ...trap, method: v === '__ANY__' ? null : v })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='__ANY__'>
                    {t('Any Method', '任意方法')}
                  </SelectItem>
                  <SelectItem value='GET'>GET</SelectItem>
                  <SelectItem value='POST'>POST</SelectItem>
                  <SelectItem value='PUT'>PUT</SelectItem>
                  <SelectItem value='DELETE'>DELETE</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('Exact Path (path)', '精确路径 (path)')}</Label>
              <Input
                value={trap.path || ''}
                onChange={(e) => setTrap({ ...trap, path: e.target.value })}
                placeholder={t('e.g., /.env', '例如 /.env')}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>
                {t('Path Prefix (path_prefix)', '路径前缀 (path_prefix)')}
              </Label>
              <Input
                value={trap.path_prefix || ''}
                onChange={(e) =>
                  setTrap({ ...trap, path_prefix: e.target.value })
                }
                placeholder={t('e.g., /actuator/', '例如 /actuator/')}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>
                {t('Path Regex (path_regex)', '路径正则 (path_regex)')}
              </Label>
              <Input
                value={trap.path_regex || ''}
                onChange={(e) =>
                  setTrap({ ...trap, path_regex: e.target.value })
                }
                placeholder={t(
                  'e.g., (?i)\\.git/config$',
                  '例如 (?i)\\.git/config$'
                )}
                className='font-mono text-xs'
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-4'>
            <div className='grid gap-2'>
              <Label>{t('Query Regex', 'Query 正则')}</Label>
              <Input
                value={trap.query_regex || ''}
                onChange={(e) =>
                  setTrap({ ...trap, query_regex: e.target.value })
                }
                placeholder={t('Optional', '可选')}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Body Regex', 'Body 正则')}</Label>
              <Input
                value={trap.body_regex || ''}
                onChange={(e) =>
                  setTrap({ ...trap, body_regex: e.target.value })
                }
                placeholder={t('Optional', '可选')}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Header Name', '请求头名称')}</Label>
              <Input
                value={trap.header_name || ''}
                onChange={(e) =>
                  setTrap({ ...trap, header_name: e.target.value })
                }
                placeholder={t('Optional', '可选')}
                className='font-mono text-xs'
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Header Regex', '请求头正则')}</Label>
              <Input
                value={trap.header_regex || ''}
                onChange={(e) =>
                  setTrap({ ...trap, header_regex: e.target.value })
                }
                placeholder={t('Optional', '可选')}
                className='font-mono text-xs'
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-4'>
            <div className='grid gap-2'>
              <Label>{t('Action', '反制动作')}</Label>
              <Select
                value={trap.action}
                onValueChange={(v) => setTrap({ ...trap, action: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='sinkhole'>
                    {t('Sinkhole (sinkhole)', '黑洞欺骗 (sinkhole)')}
                  </SelectItem>
                  <SelectItem value='quarantine'>
                    {t('Quarantine (quarantine)', '拉入隔离 (quarantine)')}
                  </SelectItem>
                  <SelectItem value='tarpit'>
                    {t('Tarpit (tarpit)', '延时拖延 (tarpit)')}
                  </SelectItem>
                  <SelectItem value='log_only'>
                    {t('Log Only (log_only)', '仅记录 (log_only)')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('HTTP Status Code', 'HTTP 状态码')}</Label>
              <Input
                type='number'
                min={100}
                max={599}
                value={trap.status}
                onChange={(e) =>
                  setTrap({ ...trap, status: Number(e.target.value) || 200 })
                }
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Tarpit Delay (ms)', 'Tarpit 延迟 (ms)')}</Label>
              <Input
                type='number'
                min={0}
                value={trap.tarpit_ms}
                onChange={(e) =>
                  setTrap({ ...trap, tarpit_ms: Number(e.target.value) || 0 })
                }
              />
            </div>
            <div className='grid gap-2'>
              <Label>Content-Type</Label>
              <Input
                value={trap.content_type}
                onChange={(e) =>
                  setTrap({ ...trap, content_type: e.target.value })
                }
                className='font-mono text-xs'
              />
            </div>
          </div>

          <div className='grid gap-2'>
            <Label>{t('Decoy Response Body Template', '伪造响应体模板')}</Label>
            <Textarea
              rows={5}
              value={trap.body}
              onChange={(e) => setTrap({ ...trap, body: e.target.value })}
              placeholder={t(
                'Supports Yarx dynamic variables such as {{token}}, {{rand_hex}}, {{md5(v)}}, and {{b64(v)}}',
                '支持 {{token}}、{{rand_hex}}、{{md5(v)}}、{{b64(v)}} 等 Yarx 动态变量'
              )}
              className='font-mono text-xs'
            />
          </div>

          {error && (
            <p className='rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive'>
              {error}
            </p>
          )}
        </div>

        <DialogFooter>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            {t('Cancel', '取消')}
          </Button>
          <Button onClick={handleSubmit} disabled={saving}>
            {saving
              ? t('Saving...', '保存中...')
              : t('Save & Hot Reload', '保存并热生效')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
