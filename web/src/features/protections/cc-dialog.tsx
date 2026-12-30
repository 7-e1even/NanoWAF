import { useEffect, useState } from 'react'
import type { CcAction, CcRule, RouteConfig } from '@/types/api'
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

interface CcDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialRule: CcRule | null
  sites: RouteConfig[]
  onSave: (rule: CcRule) => Promise<void>
}

function emptyCc(): CcRule {
  return {
    id: makeId('cc'),
    name: '',
    enabled: true,
    site_id: null,
    path_prefix: '/',
    rule_type: 'rate',
    error_status_codes: [],
    count_by: 'ip',
    session_key: '',
    block_scope: 'site',
    user_agent_contains: '',
    window_secs: 60,
    max_requests: 120,
    action: 'challenge',
    ban_secs: 600,
    comment: '',
  }
}

export function CcDialog({
  open,
  onOpenChange,
  initialRule,
  sites,
  onSave,
}: CcDialogProps) {
  const { t } = useI18n()
  const [rule, setRule] = useState<CcRule>(emptyCc())
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setError(null)
    setRule(initialRule ? JSON.parse(JSON.stringify(initialRule)) : emptyCc())
  }, [open, initialRule])

  const handleSubmit = async () => {
    if (!rule.name.trim()) {
      setError(t('Rule name is required', '请填写规则名称'))
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onSave({
        ...rule,
        name: rule.name.trim(),
        path_prefix: rule.path_prefix.trim() || '/',
      })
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
      <DialogContent className='sm:max-w-lg'>
        <DialogHeader>
          <DialogTitle>
            {initialRule
              ? t(
                  `Edit Rate-Limit Rule · ${initialRule.name}`,
                  `编辑限频规则 · ${initialRule.name}`
                )
              : t('New Rate-Limit Rule', '新建 CC 限频规则')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Limit per-IP request frequency within a sliding window and apply an action when exceeded',
              '限制单 IP 在滑动窗口内的请求频次，超限时触发指定处置'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-2'>
              <Label>{t('Rule Name *', '规则名称 *')}</Label>
              <Input
                value={rule.name}
                onChange={(e) => setRule({ ...rule, name: e.target.value })}
                placeholder={t(
                  'e.g. Login brute-force protection',
                  '例如：登录接口防爆破'
                )}
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Target Site', '生效站点')}</Label>
              <Select
                value={rule.site_id ?? '__all__'}
                onValueChange={(v) =>
                  setRule({ ...rule, site_id: v === '__all__' ? null : v })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='__all__'>
                    {t('All Sites', '全部站点')}
                  </SelectItem>
                  {sites.map((s) => (
                    <SelectItem key={s.id} value={s.id}>
                      {s.name} ({s.path_prefix})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-3'>
            <div className='grid gap-2'>
              <Label>{t('Rule Mode', '规则模式')}</Label>
              <Select
                value={rule.rule_type ?? 'rate'}
                onValueChange={(v) => setRule({ ...rule, rule_type: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='rate'>{t('Request Frequency', '请求频次限速')}</SelectItem>
                  <SelectItem value='error_rate'>{t('Error Status Rate', '高频错误状态码')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('Count Dimension', '统计维度')}</Label>
              <Select
                value={rule.count_by ?? 'ip'}
                onValueChange={(v) => setRule({ ...rule, count_by: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='ip'>{t('Client IP', '源 IP')}</SelectItem>
                  <SelectItem value='session_cookie'>{t('Session Cookie', 'Session Cookie')}</SelectItem>
                  <SelectItem value='session_header'>{t('Request Header', '自定义 Header')}</SelectItem>
                  <SelectItem value='session_query'>{t('Query Parameter', 'Query 参数')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('Block Scope', '封禁范围')}</Label>
              <Select
                value={rule.block_scope ?? 'site'}
                onValueChange={(v) => setRule({ ...rule, block_scope: v })}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='site'>{t('Entire Site', '全站点封禁')}</SelectItem>
                  <SelectItem value='matched_url'>{t('Matched URL Only', '仅拦截当前路径')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {((rule.count_by && rule.count_by !== 'ip') || rule.rule_type === 'error_rate') && (
            <div className='grid gap-4 sm:grid-cols-2'>
              {rule.count_by && rule.count_by !== 'ip' && (
                <div className='grid gap-2'>
                  <Label>{t('Session Key Name', '会话键名')}</Label>
                  <Input
                    value={rule.session_key ?? ''}
                    onChange={(e) => setRule({ ...rule, session_key: e.target.value })}
                    placeholder='JSESSIONID / X-Session-Token'
                    className='font-mono text-xs'
                  />
                </div>
              )}
              {rule.rule_type === 'error_rate' && (
                <div className='grid gap-2'>
                  <Label>{t('Error Status Codes (comma, empty=4xx/5xx)', '错误状态码（逗号分隔，空=全部 4xx/5xx）')}</Label>
                  <Input
                    value={(rule.error_status_codes || []).join(',')}
                    onChange={(e) =>
                      setRule({
                        ...rule,
                        error_status_codes: e.target.value
                          .split(',')
                          .map((x) => Number(x.trim()))
                          .filter((n) => Number.isFinite(n) && n >= 400 && n < 600),
                      })
                    }
                    placeholder='404, 401, 500'
                    className='font-mono text-xs'
                  />
                </div>
              )}
            </div>
          )}

          <div className='grid gap-4 sm:grid-cols-3'>
            <div className='grid gap-2'>
              <Label>{t('Path Prefix', '路径前缀')}</Label>
              <Input
                value={rule.path_prefix}
                onChange={(e) =>
                  setRule({ ...rule, path_prefix: e.target.value })
                }
                placeholder='/api/login'
                className='font-mono'
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Window (1-1800s)', '窗口 (1-1800秒)')}</Label>
              <Input
                type='number'
                min={1}
                max={1800}
                value={rule.window_secs}
                onChange={(e) =>
                  setRule({
                    ...rule,
                    window_secs: Math.min(1800, Math.max(1, Number(e.target.value) || 60)),
                  })
                }
              />
            </div>
            <div className='grid gap-2'>
              <Label>{t('Max Requests', '最大请求数')}</Label>
              <Input
                type='number'
                min={1}
                value={rule.max_requests}
                onChange={(e) =>
                  setRule({
                    ...rule,
                    max_requests: Number(e.target.value) || 60,
                  })
                }
              />
            </div>
          </div>

          <div className='grid gap-4 sm:grid-cols-2'>
            <div className='grid gap-2'>
              <Label>{t('Action', '超限动作')}</Label>
              <Select
                value={rule.action}
                onValueChange={(v) =>
                  setRule({ ...rule, action: v as CcAction })
                }
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='challenge'>
                    {t('CAPTCHA', '人机验证')}
                  </SelectItem>
                  <SelectItem value='block'>
                    {t('Block (429)', '直接拦截 (429)')}
                  </SelectItem>
                  <SelectItem value='tarpit'>
                    {t('Tarpit', '延迟粘滞')}
                  </SelectItem>
                  <SelectItem value='quarantine'>
                    {t('Quarantine', '隔离会话')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('Ban Duration (s)', '封禁时长 (秒)')}</Label>
              <Input
                type='number'
                min={10}
                value={rule.ban_secs}
                onChange={(e) =>
                  setRule({ ...rule, ban_secs: Number(e.target.value) || 600 })
                }
              />
            </div>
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
