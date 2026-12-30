import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'

export function MaintenanceError() {
  const { t } = useI18n()
  return (
    <div className='h-svh'>
      <div className='m-auto flex h-full w-full flex-col items-center justify-center gap-2'>
        <h1 className='text-[7rem] leading-tight font-bold'>503</h1>
        <span className='font-medium'>
          {t('Service is under maintenance', '服务维护中')}
        </span>
        <p className='text-center text-muted-foreground'>
          {t(
            'The site is temporarily unavailable. Please check back shortly.',
            '站点正在维护，请稍后再试。'
          )}
        </p>
        <div className='mt-6 flex gap-4'>
          <Button variant='outline' onClick={() => window.location.reload()}>
            {t('Reload', '刷新页面')}
          </Button>
        </div>
      </div>
    </div>
  )
}
