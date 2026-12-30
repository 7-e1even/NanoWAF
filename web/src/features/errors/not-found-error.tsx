import { useNavigate, useRouter } from '@tanstack/react-router'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'

export function NotFoundError() {
  const navigate = useNavigate()
  const { history } = useRouter()
  const { t } = useI18n()
  return (
    <div className='h-svh'>
      <div className='m-auto flex h-full w-full flex-col items-center justify-center gap-2'>
        <h1 className='text-[7rem] leading-tight font-bold'>404</h1>
        <span className='font-medium'>{t('Page Not Found', '页面不存在')}</span>
        <p className='text-center text-muted-foreground'>
          {t(
            'The page you requested does not exist or may have been moved.',
            '您访问的页面不存在或已被移除。'
          )}
        </p>
        <div className='mt-6 flex gap-4'>
          <Button variant='outline' onClick={() => history.go(-1)}>
            {t('Go Back', '返回上一页')}
          </Button>
          <Button onClick={() => navigate({ to: '/' })}>
            {t('Back to Home', '返回首页')}
          </Button>
        </div>
      </div>
    </div>
  )
}
