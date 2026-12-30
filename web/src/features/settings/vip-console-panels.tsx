import { useCallback, useEffect, useState } from 'react'
import { KeyRound, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type { ApiTokenItem, ConsoleSecurityConfig } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { CopyButton } from '@/components/copy-button'

export function VipConsolePanels() {
  const { t } = useI18n()
  const checkAuth = useWafStore((s) => s.checkAuth)
  const [tokens, setTokens] = useState<ApiTokenItem[]>([])
  const [newTokenName, setNewTokenName] = useState('')
  const [createdPlainToken, setCreatedPlainToken] = useState<string | null>(
    null
  )
  const [creatingTok, setCreatingTok] = useState(false)

  const [sec, setSec] = useState<ConsoleSecurityConfig>({
    brand_name: 'NanoWAF',
    max_login_failures: 5,
    lockout_secs: 60,
    session_ttl_hours: 24,
    allow_ips: [],
  })
  const [allowIpsText, setAllowIpsText] = useState('')
  const [savingSec, setSavingSec] = useState(false)

  const loadAll = useCallback(async () => {
    try {
      const [tokRes, secRes] = await Promise.all([
        api.getApiTokens(),
        api.getConsoleSecurity(),
      ])
      setTokens(tokRes.tokens || [])
      setSec(secRes)
      setAllowIpsText((secRes.allow_ips || []).join(', '))
    } catch {
      // non-fatal
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreatingTok(true)
    try {
      const res = await api.createApiToken(newTokenName.trim() || 'API Token')
      setCreatedPlainToken(res.token)
      setNewTokenName('')
      toast.success(
        t(
          'API token created. Copy and store it now.',
          '已生成新的 API Token，请及时复制保存'
        )
      )
      await loadAll()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to create token', '生成 Token 失败')
      )
    } finally {
      setCreatingTok(false)
    }
  }

  const handleDeleteToken = async (id: string) => {
    try {
      await api.deleteApiToken(id)
      setTokens((prev) => prev.filter((t) => t.id !== id))
      toast.success(t('API token revoked', 'API Token 已吊销'))
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to revoke token', '吊销失败')
      )
    }
  }

  const handleSaveSec = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingSec(true)
    try {
      const allow_ips = allowIpsText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean)
      const res = await api.updateConsoleSecurity({ ...sec, allow_ips })
      setSec(res.console_security)
      await checkAuth()
      toast.success(
        t(
          'Console security policy and branding saved',
          '控制台安全策略与品牌样式已保存'
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSavingSec(false)
    }
  }

  return (
    <div className='space-y-5'>
      {/* 1. API Token Management */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <KeyRound className='size-4 text-muted-foreground' />
            {t('API Tokens', '控制台 API Token（OpenAPI / CI 自动化集成）')}
          </CardTitle>
          <CardDescription>
            {t('Authenticate management API requests without cookies using ', '通过请求头 ')}
            <code>Authorization: Bearer &lt;token&gt;</code>
            {t(' or ', ' 或 ')}
            <code>X-NanoWAF-Token</code>
            {t(' headers', ' 免 Cookie 调用全部管理 API')}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <form onSubmit={handleCreateToken} className='flex flex-wrap gap-2'>
            <Input
              value={newTokenName}
              onChange={(e) => setNewTokenName(e.target.value)}
              placeholder={t(
                'Token name, e.g. CI/CD rule sync or SOC integration',
                'Token 用途名称，例如 CI/CD 规则同步、SOC 态势对接'
              )}
              className='h-9 max-w-md text-xs'
            />
            <Button type='submit' size='sm' className='h-9' disabled={creatingTok}>
              <Plus className='size-4' />
              {creatingTok
                ? t('Creating...', '生成中...')
                : t('Create Token', '生成 API Token')}
            </Button>
          </form>

          {createdPlainToken && (
            <div className='space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs'>
              <div className='flex items-center justify-between gap-2'>
                <span className='font-medium text-amber-700 dark:text-amber-300'>
                  {t(
                    'This token will only be shown once. Copy and store it securely:',
                    '新 Token 仅明文展示这一次，请立即复制保存：'
                  )}
                </span>
                <CopyButton
                  text={createdPlainToken}
                  label={t('Copy Token', '复制 Token')}
                />
              </div>
              <div className='break-all rounded bg-background/80 px-2.5 py-1.5 font-mono text-xs'>
                {createdPlainToken}
              </div>
            </div>
          )}

          <div className='overflow-hidden rounded-lg border'>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className='ps-4'>{t('Name', '名称')}</TableHead>
                  <TableHead>{t('Prefix', '前缀')}</TableHead>
                  <TableHead>{t('Created', '创建时间')}</TableHead>
                  <TableHead>{t('Last Used', '最近使用')}</TableHead>
                  <TableHead className='pe-4 text-right'>
                    {t('Actions', '操作')}
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tokens.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={5}
                      className='py-8 text-center text-xs text-muted-foreground'
                    >
                      {t('No API tokens created yet', '尚未生成 API Token')}
                    </TableCell>
                  </TableRow>
                ) : (
                  tokens.map((tok) => (
                    <TableRow key={tok.id}>
                      <TableCell className='ps-4 font-medium text-xs'>
                        {tok.name}
                      </TableCell>
                      <TableCell>
                        <Badge variant='outline' className='font-mono text-[11px]'>
                          {tok.prefix}
                        </Badge>
                      </TableCell>
                      <TableCell className='font-mono text-xs text-muted-foreground'>
                        {formatDateTimeFull(tok.created_at)}
                      </TableCell>
                      <TableCell className='font-mono text-xs text-muted-foreground'>
                        {tok.last_used_at
                          ? formatDateTimeFull(tok.last_used_at)
                          : t('Never', '未使用')}
                      </TableCell>
                      <TableCell className='pe-4 text-right'>
                        <Button
                          type='button'
                          variant='ghost'
                          size='icon'
                          className='size-7 text-muted-foreground hover:text-destructive'
                          title={t('Revoke Token', '吊销 Token')}
                          onClick={() => handleDeleteToken(tok.id)}
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* 2. Console Login Security & White-Label Brand Name */}
      <form onSubmit={handleSaveSec}>
        <Card className='rounded-xl border-border/70 shadow-2xs'>
          <CardHeader>
            <CardTitle className='flex items-center gap-2 text-base'>
              <ShieldCheck className='size-4 text-muted-foreground' />
              {t(
                'Console Login Security & Branding',
                '控制台登录安全策略与品牌样式'
              )}
            </CardTitle>
            <CardDescription>
              {t(
                'Customize console branding, brute-force lockout thresholds, session duration, and admin IP allowlist',
                '自定义控制台品牌名称、登录防爆破锁定阈值、会话时长及管理端 IP 访问白名单'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className='space-y-4'>
            <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
              <div className='grid gap-1.5'>
                <Label className='text-xs'>
                  {t('Brand Name', '控制台品牌名称')}
                </Label>
                <Input
                  value={sec.brand_name}
                  onChange={(e) =>
                    setSec({ ...sec, brand_name: e.target.value })
                  }
                  placeholder='NanoWAF'
                  className='text-xs'
                />
              </div>
              <div className='grid gap-1.5'>
                <Label className='text-xs'>
                  {t('Max Failed Logins', '连续失败锁定阈值（次）')}
                </Label>
                <Input
                  type='number'
                  min={1}
                  max={50}
                  value={sec.max_login_failures}
                  onChange={(e) =>
                    setSec({
                      ...sec,
                      max_login_failures: Number(e.target.value) || 5,
                    })
                  }
                  className='text-xs'
                />
              </div>
              <div className='grid gap-1.5'>
                <Label className='text-xs'>
                  {t('Lockout Duration (s)', '账号锁定时长（秒）')}
                </Label>
                <Input
                  type='number'
                  min={10}
                  value={sec.lockout_secs}
                  onChange={(e) =>
                    setSec({
                      ...sec,
                      lockout_secs: Number(e.target.value) || 60,
                    })
                  }
                  className='text-xs'
                />
              </div>
              <div className='grid gap-1.5'>
                <Label className='text-xs'>
                  {t('Session TTL (hours)', '登录会话有效期（小时）')}
                </Label>
                <Input
                  type='number'
                  min={1}
                  max={720}
                  value={sec.session_ttl_hours}
                  onChange={(e) =>
                    setSec({
                      ...sec,
                      session_ttl_hours: Number(e.target.value) || 24,
                    })
                  }
                  className='text-xs'
                />
              </div>
            </div>

            <div className='grid gap-1.5'>
              <Label className='text-xs'>
                {t(
                  'Console IP Allowlist (comma-separated CIDRs; leave blank for unrestricted access, include 127.0.0.1/32 when set)',
                  '控制台访问 IP 白名单（CIDR 逗号分隔，留空不限制；配置时请确保包含本机 127.0.0.1/32）'
                )}
              </Label>
              <Input
                value={allowIpsText}
                onChange={(e) => setAllowIpsText(e.target.value)}
                placeholder={t(
                  'e.g. 127.0.0.1/32, 10.0.0.0/8',
                  '例如 127.0.0.1/32, 10.0.0.0/8'
                )}
                className='max-w-2xl font-mono text-xs'
              />
            </div>

            <label className='flex max-w-md items-center justify-between rounded-lg border px-3.5 py-2.5 text-xs'>
              <div>
                <div className='font-medium'>
                  {t('Require SVG CAPTCHA on Login', '登录页启用图形验证码')}
                </div>
                <div className='text-muted-foreground'>
                  {t(
                    'Display a 4-character SVG verification challenge on the console sign-in page',
                    '在管理控制台登录页展示 4 位 SVG 图形验证码，进一步防御撞库爆破'
                  )}
                </div>
              </div>
              <Switch
                checked={Boolean(sec.login_captcha_enabled)}
                onCheckedChange={(v) => setSec({ ...sec, login_captcha_enabled: v })}
              />
            </label>
          </CardContent>
          <CardFooter className='justify-end border-t pt-4'>
            <Button type='submit' size='sm' disabled={savingSec}>
              {savingSec
                ? t('Saving...', '保存中...')
                : t('Save Security Policy', '保存安全策略')}
            </Button>
          </CardFooter>
        </Card>
      </form>
    </div>
  )
}
