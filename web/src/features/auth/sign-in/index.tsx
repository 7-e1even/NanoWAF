import { useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { AlertCircle } from 'lucide-react'
import { toast } from 'sonner'
import { api, ApiError } from '@/lib/api'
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
import { AuthLayout } from '../auth-layout'

export function SignIn() {
  const navigate = useNavigate()
  const checkAuth = useWafStore((s) => s.checkAuth)
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!password.trim()) {
      setError('请输入管理员密码')
      return
    }
    setLoading(true)
    setError(null)
    try {
      await api.login(password)
      await checkAuth()
      toast.success('登录成功')
      navigate({ to: '/', replace: true })
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          setError('登录失败次数过多，已被锁定，请 60 秒后重试')
        } else if (err.status === 401) {
          setError('密码错误，请核对启动终端输出的初始密码')
        } else {
          setError(err.message)
        }
      } else {
        setError('无法连接到 NanoWAF 管理服务')
      }
    } finally {
      setLoading(false)
    }
  }

  return (
    <AuthLayout>
      <Card className='gap-4'>
        <CardHeader>
          <CardTitle className='text-lg tracking-tight'>登录控制台</CardTitle>
          <CardDescription>输入管理员密码以访问 NanoWAF 管理控制台</CardDescription>
        </CardHeader>
        <CardContent>
          {error && (
            <Alert variant='destructive' className='mb-4'>
              <AlertCircle className='size-4' />
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <form onSubmit={handleSubmit} className='grid gap-4'>
            <div className='grid gap-2'>
              <Label htmlFor='waf-username'>管理员账号</Label>
              <Input
                id='waf-username'
                value='admin'
                disabled
                className='font-mono'
              />
            </div>
            <div className='grid gap-2'>
              <Label htmlFor='waf-password'>密码</Label>
              <Input
                id='waf-password'
                type='password'
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder='请输入管理员密码'
              />
            </div>
            <Button type='submit' className='mt-1 w-full' disabled={loading}>
              {loading ? '正在验证...' : '登录'}
            </Button>
          </form>
        </CardContent>
        <CardFooter>
          <p className='w-full text-center text-xs text-muted-foreground'>
            首次启动时初始密码会打印在服务端终端（本地调试可加{' '}
            <code className='font-mono text-foreground'>--no-auth</code>）
          </p>
        </CardFooter>
      </Card>
    </AuthLayout>
  )
}
