import { useEffect, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import type { CustomRule, RuleCondition } from '@/types/api'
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

interface RuleDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialRule: CustomRule | null
  defaultAction?: 'allow' | 'block'
  onSave: (rule: CustomRule, isEdit: boolean) => Promise<void>
}

const KEY_OPTIONS = [
  { value: 'path', label: 'Request Path', labelZh: '请求路径' },
  { value: 'src_ip', label: 'Source IP', labelZh: '来源 IP' },
  { value: 'geo', label: 'GeoIP (Country/City)', labelZh: '地理位置 (国家/省市)' },
  { value: 'asn', label: 'ASN Number', labelZh: 'ASN 自治系统号' },
  { value: 'ip_group', label: 'IP Group', labelZh: 'IP 组' },
  { value: 'ja4', label: 'TLS JA4 Fingerprint', labelZh: 'TLS JA4 指纹' },
  { value: 'host', label: 'Host', labelZh: '域名 Host' },
  { value: 'query', label: 'Query String', labelZh: '查询参数' },
  { value: 'method', label: 'HTTP Method', labelZh: 'HTTP 方法' },
  { value: 'header', label: 'Request Header', labelZh: '指定请求头' },
  { value: 'full_req_headers', label: 'Full Request Headers', labelZh: '完整请求头' },
  { value: 'cookie', label: 'Cookie', labelZh: 'Cookie' },
  { value: 'user_agent', label: 'User-Agent', labelZh: 'User-Agent' },
  { value: 'referer', label: 'Referer', labelZh: 'Referer' },
  { value: 'body', label: 'Request Body', labelZh: '请求体' },
  { value: 'status_code', label: 'Response Status Code', labelZh: '响应状态码' },
  { value: 'resp_header', label: 'Response Header', labelZh: '指定响应头' },
  { value: 'full_resp_headers', label: 'Full Response Headers', labelZh: '完整响应头' },
  { value: 'resp_body', label: 'Response Body', labelZh: '响应体' },
  { value: 'any', label: 'Any Field', labelZh: '任意位置' },
]

const OP_OPTIONS = [
  { value: 'contains', label: 'Contains', labelZh: '包含' },
  { value: 'not_contains', label: 'Not Contains', labelZh: '不包含' },
  { value: 'eq', label: 'Equals', labelZh: '等于' },
  { value: 'neq', label: 'Not Equals', labelZh: '不等于' },
  { value: 'prefix', label: 'Prefix', labelZh: '前缀' },
  { value: 'cidr', label: 'CIDR Range', labelZh: 'CIDR 网段' },
  { value: 'in_group', label: 'In IP Group', labelZh: '属于 IP 组' },
  { value: 'not_in_group', label: 'Not In IP Group', labelZh: '不属于 IP 组' },
  { value: 'regex', label: 'Regex', labelZh: '正则' },
]

function emptyRule(defaultAction: 'allow' | 'block' = 'block'): CustomRule {
  return {
    id: makeId('rule'),
    name: '',
    enabled: true,
    target: 'path',
    header_name: null,
    match_type: 'contains',
    pattern: '',
    conditions: [{ key: 'path', op: 'prefix', value: '/admin', header_name: null }],
    match_mode: 'all',
    action: defaultAction,
    score: defaultAction === 'allow' ? 0 : 85,
    comment: '',
  }
}

export function RuleDialog({
  open,
  onOpenChange,
  initialRule,
  defaultAction = 'block',
  onSave,
}: RuleDialogProps) {
  const { t, isZh } = useI18n()
  const isEdit = Boolean(initialRule)
  const [rule, setRule] = useState<CustomRule>(() => emptyRule(defaultAction))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    if (initialRule) {
      const cloned: CustomRule = JSON.parse(JSON.stringify(initialRule))
      if (!cloned.conditions || cloned.conditions.length === 0) {
        cloned.conditions = [
          {
            key: cloned.target || 'any',
            op:
              cloned.match_type === 'exact'
                ? 'eq'
                : cloned.match_type || 'contains',
            value: cloned.pattern || '',
            header_name: cloned.header_name || null,
          },
        ]
      }
      setRule(cloned)
    } else {
      setRule(emptyRule(defaultAction))
    }
  }, [open, initialRule, defaultAction])

  const updateCond = (idx: number, patch: Partial<RuleCondition>) => {
    setRule((prev) => ({
      ...prev,
      conditions: prev.conditions.map((c, i) =>
        i === idx ? { ...c, ...patch } : c
      ),
    }))
  }

  const handleSubmit = async () => {
    if (!rule.name.trim()) {
      setError(t('Rule name is required', '请填写规则名称'))
      return
    }
    const validConds = rule.conditions.filter((c) => c.value.trim().length > 0)
    if (validConds.length === 0) {
      setError(
        t('Add at least one valid match condition', '请至少添加一个有效匹配条件')
      )
      return
    }
    const first = validConds[0]
    const payload: CustomRule = {
      ...rule,
      name: rule.name.trim(),
      phase: validConds.some((c) =>
        ['status_code', 'resp_header', 'full_resp_headers', 'resp_body'].includes(c.key)
      )
        ? 'response'
        : rule.phase || 'request',
      conditions: validConds,
      target: first.key,
      match_type: first.op === 'eq' ? 'exact' : first.op,
      pattern: first.value,
      header_name: first.header_name || null,
    }
    setSaving(true)
    setError(null)
    try {
      await onSave(payload, isEdit)
      onOpenChange(false)
    } catch (err) {
      setError(
        err instanceof Error ? err.message : t('Failed to save rule', '保存失败')
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-3xl'>
        <DialogHeader>
          <DialogTitle>
            {isEdit
              ? t(
                  `Edit Rule · ${initialRule?.name}`,
                  `编辑规则 · ${initialRule?.name}`
                )
              : t('New Custom Rule', '新建自定义规则')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Combine multiple AND / OR conditions to block, allow, challenge, or deceive matching traffic in real time',
              '支持多条件 AND / OR 组合，实时触发拦截、放行、人机验证或欺骗'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-3'>
            <div className='grid gap-2 sm:col-span-2'>
              <Label>{t('Rule Name *', '规则名称 *')}</Label>
              <Input
                value={rule.name}
                onChange={(e) => setRule({ ...rule, name: e.target.value })}
                placeholder={t(
                  'e.g. Restrict external access to admin panel',
                  '例如：限制外部访问管理后台'
                )}
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Logic', '条件逻辑')}</Label>
              <Select
                value={rule.match_mode}
                onValueChange={(v) => setRule({ ...rule, match_mode: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='all'>
                    {t('Match All (AND)', '全部满足 (AND)')}
                  </SelectItem>
                  <SelectItem value='any'>
                    {t('Match Any (OR)', '任一满足 (OR)')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className='space-y-2.5 rounded-lg border bg-muted/30 p-3.5'>
            <div className='flex items-center justify-between'>
              <span className='text-xs font-medium'>
                {t('Conditions', '匹配条件')} ({rule.conditions.length})
              </span>
              <Button
                type='button'
                variant='outline'
                size='sm'
                className='h-7 text-xs'
                onClick={() =>
                  setRule((prev) => ({
                    ...prev,
                    conditions: [
                      ...prev.conditions,
                      { key: 'path', op: 'contains', value: '', header_name: null },
                    ],
                  }))
                }
              >
                <Plus className='size-3.5' />
                {t('Add Condition', '添加条件')}
              </Button>
            </div>
            {rule.conditions.map((cond, idx) => (
              <div
                key={idx}
                className='grid grid-cols-1 items-center gap-2 sm:grid-cols-12'
              >
                <div className='sm:col-span-3'>
                  <Select
                    value={cond.key}
                    onValueChange={(v) => updateCond(idx, { key: v })}
                  >
                    <SelectTrigger className='h-8 w-full text-xs'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {KEY_OPTIONS.map((k) => (
                        <SelectItem key={k.value} value={k.value}>
                          {isZh ? k.labelZh : k.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                {(cond.key === 'header' || cond.key === 'resp_header' || cond.key === 'cookie') && (
                  <div className='sm:col-span-2'>
                    <Input
                      value={cond.header_name ?? ''}
                      onChange={(e) =>
                        updateCond(idx, { header_name: e.target.value })
                      }
                      placeholder={
                        cond.key === 'cookie'
                          ? t('Cookie name', 'Cookie 名')
                          : t('Header name', 'Header 名')
                      }
                      className='h-8 font-mono text-xs'
                    />
                  </div>
                )}
                <div
                  className={
                    cond.key === 'header' || cond.key === 'resp_header' || cond.key === 'cookie'
                      ? 'sm:col-span-2'
                      : 'sm:col-span-3'
                  }
                >
                  <Select
                    value={cond.op}
                    onValueChange={(v) => updateCond(idx, { op: v })}
                  >
                    <SelectTrigger className='h-8 w-full text-xs'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {OP_OPTIONS.map((op) => (
                        <SelectItem key={op.value} value={op.value}>
                          {isZh ? op.labelZh : op.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div
                  className={
                    cond.key === 'header' || cond.key === 'resp_header' || cond.key === 'cookie'
                      ? 'sm:col-span-4'
                      : 'sm:col-span-5'
                  }
                >
                  <Input
                    value={cond.value}
                    onChange={(e) => updateCond(idx, { value: e.target.value })}
                    placeholder={t('Value / CIDR / Regex', '匹配值 / CIDR / 正则')}
                    className='h-8 font-mono text-xs'
                  />
                </div>
                <div className='flex justify-end sm:col-span-1'>
                  <Button
                    type='button'
                    variant='ghost'
                    size='icon'
                    className='size-8 text-muted-foreground hover:text-destructive'
                    disabled={rule.conditions.length <= 1}
                    onClick={() =>
                      setRule((prev) => ({
                        ...prev,
                        conditions: prev.conditions.filter((_, i) => i !== idx),
                      }))
                    }
                  >
                    <Trash2 className='size-3.5' />
                  </Button>
                </div>
              </div>
            ))}
          </div>

          <div className='grid gap-4 sm:grid-cols-3'>
            <div className='grid gap-2'>
              <Label>{t('Action', '处置动作')}</Label>
              <Select
                value={rule.action}
                onValueChange={(v) => setRule({ ...rule, action: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='block'>{t('Block', '硬拦截')}</SelectItem>
                  <SelectItem value='allow'>
                    {t('Allow', '加白放行')}
                  </SelectItem>
                  <SelectItem value='challenge'>
                    {t('CAPTCHA', '人机验证')}
                  </SelectItem>
                  <SelectItem value='deceive'>
                    {t('Deceive', '反AI欺骗')}
                  </SelectItem>
                  <SelectItem value='monitor'>
                    {t('Monitor', '仅记录告警')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('Risk Score (0–100)', '风险评分 (0–100)')}</Label>
              <Input
                type='number'
                min={0}
                max={100}
                value={rule.score}
                onChange={(e) =>
                  setRule({ ...rule, score: Number(e.target.value) || 85 })
                }
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Note', '备注')}</Label>
              <Input
                value={rule.comment}
                onChange={(e) => setRule({ ...rule, comment: e.target.value })}
                placeholder={t('Optional note', '可选备注')}
              />
            </div>
          </div>
        </div>

        <DialogFooter className='sm:justify-between'>
          <span className='self-center text-xs text-destructive'>{error}</span>
          <div className='flex items-center gap-2'>
            <Button variant='outline' onClick={() => onOpenChange(false)}>
              {t('Cancel', '取消')}
            </Button>
            <Button onClick={handleSubmit} disabled={saving}>
              {saving ? t('Saving...', '保存中...') : t('Save Rule', '保存规则')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
