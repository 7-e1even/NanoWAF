import type { ReactNode } from 'react'
import { Info } from 'lucide-react'
import { cn } from '@/lib/utils'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'

interface PageHeaderProps {
  title: string
  badge?: ReactNode
  description?: string
  actions?: ReactNode
  className?: string
}

/**
 * Calm, SafeLine-inspired compact toolbar header:
 * Breadcrumbs in the top bar already identify the page, so this stays a single
 * breathable horizontal row with optional info-tooltip for the longer description.
 */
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
        'flex flex-col justify-between gap-3 rounded-xl border border-border/60 bg-card px-4 py-3 shadow-[0_1px_2px_rgba(15,23,42,0.03)] sm:flex-row sm:items-center',
        className
      )}
    >
      <div className='flex min-w-0 items-center gap-2'>
        <h1 className='truncate text-[15px] font-semibold tracking-tight text-foreground'>
          {title}
        </h1>
        {badge}
        {description && (
          <Tooltip>
            <TooltipTrigger asChild>
              <button
                type='button'
                className='inline-flex size-5 shrink-0 items-center justify-center rounded-full text-muted-foreground/70 transition-colors hover:bg-muted hover:text-foreground'
                aria-label={description}
              >
                <Info className='size-3.5' />
              </button>
            </TooltipTrigger>
            <TooltipContent side='bottom' className='max-w-sm text-xs'>
              {description}
            </TooltipContent>
          </Tooltip>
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
