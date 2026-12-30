import { useState, type ReactNode } from 'react'
import { X } from 'lucide-react'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'

interface IntroBannerProps {
  storageKey: string
  icon: ReactNode
  title: string
  description: string
  action?: ReactNode
}

export function IntroBanner({
  storageKey,
  icon,
  title,
  description,
  action,
}: IntroBannerProps) {
  const { t } = useI18n()
  const fullKey = `nanowaf_intro_dismissed:${storageKey}`
  const [dismissed, setDismissed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(fullKey) === '1'
    } catch {
      return false
    }
  })

  if (dismissed) return null

  const handleDismiss = () => {
    setDismissed(true)
    try {
      window.localStorage.setItem(fullKey, '1')
    } catch {
      // ignore storage quota errors
    }
  }

  return (
    <div className='rounded-xl border border-border/70 bg-card px-5 py-4 shadow-2xs'>
      <div className='flex flex-col justify-between gap-4 sm:flex-row sm:items-center'>
        <div className='flex min-w-0 items-start gap-3.5'>
          <div className='mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-muted/50 text-foreground'>
            {icon}
          </div>
          <div className='min-w-0 space-y-1'>
            <h2 className='text-[15px] font-semibold tracking-tight text-foreground'>
              {title}
            </h2>
            <p className='text-sm leading-relaxed text-muted-foreground'>
              {description}
            </p>
          </div>
        </div>
        <div className='flex shrink-0 items-center gap-2 self-end sm:self-center'>
          {action}
          <Button
            variant='ghost'
            size='sm'
            onClick={handleDismiss}
            className='h-8 gap-1 text-xs text-muted-foreground hover:text-foreground'
          >
            <X className='size-3.5' />
            {t('Dismiss', '不再提示')}
          </Button>
        </div>
      </div>
    </div>
  )
}
