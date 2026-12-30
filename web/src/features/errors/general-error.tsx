import { useNavigate, useRouter } from '@tanstack/react-router'
import { cn } from '@/lib/utils'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'

type GeneralErrorProps = React.HTMLAttributes<HTMLDivElement> & {
  minimal?: boolean
}

export function GeneralError({
  className,
  minimal = false,
}: GeneralErrorProps) {
  const navigate = useNavigate()
  const { history } = useRouter()
  const { t } = useI18n()
  return (
    <div className={cn('h-svh w-full', className)}>
      <div className='m-auto flex h-full w-full flex-col items-center justify-center gap-2'>
        {!minimal && (
          <h1 className='text-[7rem] leading-tight font-bold'>500</h1>
        )}
        <span className='font-medium'>
          {t('Something went wrong', '页面发生异常')}
        </span>
        <p className='text-center text-muted-foreground'>
          {t(
            'An unexpected error occurred. Please try again later.',
            '服务暂时不可用，请稍后重试。'
          )}
        </p>
        {!minimal && (
          <div className='mt-6 flex gap-4'>
            <Button variant='outline' onClick={() => history.go(-1)}>
              {t('Go Back', '返回上一页')}
            </Button>
            <Button onClick={() => navigate({ to: '/' })}>
              {t('Back to Home', '返回首页')}
            </Button>
          </div>
        )}
      </div>
    </div>
  )
}
