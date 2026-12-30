import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { AlertCircle, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { LanguageSwitch } from '@/components/language-switch'
import { AuthLayout } from '../auth-layout'

export function SignIn() {
  const navigate = useNavigate()
  const { isZh, t } = useI18n()
  const checkAuth = useWafStore((s) => s.checkAuth)
  const authInfo = useWafStore((s) => s.auth)
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [needTotp, setNeedTotp] = useState(false)
  const [needCaptcha, setNeedCaptcha] = useState(
    Boolean(authInfo?.login_captcha_enabled)
  )
  const [captchaId, setCaptchaId] = useState('')
  const [captchaSvg, setCaptchaSvg] = useState('')
  const [captchaCode, setCaptchaCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refreshCaptcha = useCallback(async () => {
    try {
      const res = await api.getLoginCaptcha()
      setCaptchaId(res.captcha_id)
      setCaptchaSvg(res.svg)
      setCaptchaCode('')
    } catch {
      // non-fatal
    }
  }, [])

  useEffect(() => {
    if (authInfo?.login_captcha_enabled) {
      setNeedCaptcha(true)
      refreshCaptcha()
    }
  }, [authInfo?.login_captcha_enabled, refreshCaptcha])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!password.trim()) {
      setError(t('Please enter your password', '请输入密码'))
      return
    }
    setLoading(true)
    setError(null)
    try {
      await api.login(password, {
        username: username.trim() || 'admin',
        totp_code: totpCode.trim() || undefined,
        captcha_id: needCaptcha ? captchaId : undefined,
        captcha_code: needCaptcha ? captchaCode.trim() : undefined,
      })
      await checkAuth()
      toast.success(t('Signed in', '登录成功'))
      navigate({ to: '/', replace: true })
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.message.toLowerCase().includes('2fa') || err.message.toLowerCase().includes('two-factor')) {
          setNeedTotp(true)
          setError(
            t('Enter your 6-digit authenticator code (2FA)', '请输入 6 位动态口令 (2FA)')
          )
        } else if (err.message.toLowerCase().includes('verification code')) {
          setNeedCaptcha(true)
          refreshCaptcha()
          setError(t('Invalid verification code, please retry', '图形验证码错误，请重试'))
        } else if (err.status === 429) {
          setError(
            t(
              'Too many failed attempts. Please wait 60 seconds and try again.',
              '登录失败次数过多，已被锁定，请 60 秒后重试'
            )
          )
        } else if (err.status === 401) {
          setError(
            t(
              'Invalid username or password. Check the initial password printed in the server terminal.',
              '用户名或密码错误，请核对启动终端输出的初始密码'
            )
          )
        } else {
          setError(err.message)
        }
      } else {
        setError(
          t(
            'Unable to reach the NanoWAF management service',
            '无法连接到 NanoWAF 管理服务'
          )
        )
      }
      if (needCaptcha) refreshCaptcha()
    } finally {
      setLoading(false)
    }
  }

  return (
    <AuthLayout>
      <div className='fixed top-4 right-14'>
        <LanguageSwitch />
      </div>
      <Card className='gap-4'>
        <CardHeader>
          <CardTitle className='text-lg tracking-tight'>
            {t('Sign In', '登录控制台')}
          </CardTitle>
          <CardDescription>
            {authInfo?.login_subtitle ||
              t(
                'Enter your account credentials to access the NanoWAF Console',
                '输入账号凭据以访问 NanoWAF 管理控制台'
              )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {error && (
            <Alert variant='destructive' className='mb-4'>
              <AlertCircle className='size-4' />
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <form onSubmit={handleSubmit} className='grid gap-3.5'>
            <div className='grid gap-1.5'>
              <Label htmlFor='waf-username'>
                {t('Account Username', '账号用户名')}
              </Label>
              <Input
                id='waf-username'
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className='font-mono'
                autoComplete='username'
              />
            </div>
            <div className='grid gap-1.5'>
              <Label htmlFor='waf-password'>{t('Password', '密码')}</Label>
              <Input
                id='waf-password'
                type='password'
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t('Enter password', '请输入登录密码')}
                autoComplete='current-password'
              />
            </div>
            {needCaptcha && (
              <div className='grid gap-1.5'>
                <Label>{t('Verification Code', '图形验证码')}</Label>
                <div className='flex items-center gap-2'>
                  <Input
                    value={captchaCode}
                    onChange={(e) => setCaptchaCode(e.target.value)}
                    placeholder={t('4 chars', '4位字符')}
                    className='font-mono uppercase'
                  />
                  {captchaSvg && (
                    <div
                      className='shrink-0 cursor-pointer overflow-hidden rounded border'
                      title={t('Click to refresh', '点击刷新')}
                      onClick={refreshCaptcha}
                      dangerouslySetInnerHTML={{ __html: captchaSvg }}
                    />
                  )}
                  <Button
                    type='button'
                    variant='ghost'
                    size='icon'
                    onClick={refreshCaptcha}
                  >
                    <RefreshCw className='size-3.5' />
                  </Button>
                </div>
              </div>
            )}
            {needTotp && (
              <div className='grid gap-1.5'>
                <Label>{t('2FA Authenticator Code (TOTP)', '2FA 动态口令 (6位数字)')}</Label>
                <Input
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder='123456'
                  maxLength={6}
                  className='font-mono tracking-widest'
                />
              </div>
            )}
            <Button type='submit' className='mt-1 w-full' disabled={loading}>
              {loading
                ? t('Verifying...', '正在验证...')
                : t('Sign In', '登录')}
            </Button>
          </form>

          {(authInfo?.oidc_enabled || authInfo?.cas_enabled) && (
            <div className='mt-3 flex flex-wrap gap-2 border-t pt-3'>
              {authInfo.oidc_enabled && (
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='flex-1 text-xs'
                  onClick={() => {
                    window.location.href = '/api/auth/oidc/start'
                  }}
                >
                  {t('Sign in with OIDC', 'OIDC 第三方登录')}
                </Button>
              )}
              {authInfo.cas_enabled && (
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='flex-1 text-xs'
                  onClick={() => {
                    window.location.href = '/api/auth/cas/start'
                  }}
                >
                  {t('Sign in with CAS', 'CAS 统一登录')}
                </Button>
              )}
            </div>
          )}
        </CardContent>
        <CardFooter>
          <p className='w-full text-center text-xs text-muted-foreground'>
            {isZh ? (
              <>
                首次启动时初始密码会打印在服务端终端（本地调试可加{' '}
                <code className='font-mono text-foreground'>--no-auth</code>）
              </>
            ) : (
              <>
                The initial password is printed to the server terminal on first
                launch (use{' '}
                <code className='font-mono text-foreground'>--no-auth</code> for
                local development).
              </>
            )}
          </p>
        </CardFooter>
      </Card>
    </AuthLayout>
  )
}
