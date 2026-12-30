import { Check, Languages } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'

export function LanguageSwitch({ className }: { className?: string }) {
  const { locale, setLocale, t } = useI18n()

  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button
          variant='ghost'
          size='sm'
          className={cn(
            'h-8 gap-1.5 px-2 text-xs font-medium text-muted-foreground hover:text-foreground',
            className
          )}
          title={t('Switch language', '切换界面语言')}
          aria-label={t('Switch language', '切换界面语言')}
        >
          <Languages className='size-3.5' />
          <span>{locale === 'zh' ? '中文' : 'EN'}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align='end' className='min-w-[120px]'>
        <DropdownMenuItem onClick={() => setLocale('en')}>
          English
          <Check
            size={14}
            className={cn('ms-auto', locale !== 'en' && 'hidden')}
          />
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => setLocale('zh')}>
          简体中文
          <Check
            size={14}
            className={cn('ms-auto', locale !== 'zh' && 'hidden')}
          />
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
