import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

interface PageHeaderProps {
  title: string
  badge?: ReactNode
  description?: string
  actions?: ReactNode
  className?: string
}

export function PageHeader({
  title,
  badge,
  description,
  actions,
  className,
}: PageHeaderProps) {
  return (
    <div
      className={cn(
        'flex flex-col justify-between gap-3 sm:flex-row sm:items-end',
        className
      )}
    >
      <div className='min-w-0 space-y-1'>
        <div className='flex flex-wrap items-center gap-2.5'>
          <h1 className='text-xl font-semibold tracking-tight text-foreground'>
            {title}
          </h1>
          {badge}
        </div>
        {description && (
          <p className='text-sm text-muted-foreground'>{description}</p>
        )}
      </div>
      {actions && (
        <div className='flex shrink-0 flex-wrap items-center gap-2'>
          {actions}
        </div>
      )}
    </div>
  )
}
