import { useNavigate, useRouter } from '@tanstack/react-router'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'

export function ForbiddenError() {
  const navigate = useNavigate()
  const { history } = useRouter()
  const { t } = useI18n()
  return (
    <div className='h-svh'>
      <div className='m-auto flex h-full w-full flex-col items-center justify-center gap-2'>
        <h1 className='text-[7rem] leading-tight font-bold'>403</h1>
        <span className='font-medium'>{t('Access Forbidden', '无权访问')}</span>
        <p className='text-center text-muted-foreground'>
          {t(
            "You don't have the necessary permission to view this resource.",
            '您没有查看该资源的权限。'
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
