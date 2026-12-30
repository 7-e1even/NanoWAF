import { Link } from '@tanstack/react-router'
import { useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from '@/components/ui/sidebar'
import { NanoWafLogo } from '@/components/nanowaf-logo'

export function AppTitle() {
  const { setOpenMobile } = useSidebar()
  const { t } = useI18n()
  const version = useWafStore((s) => s.auth?.version)
  const brandName = useWafStore((s) => s.auth?.brand_name) || 'NanoWAF'

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <SidebarMenuButton size='lg' asChild>
          <Link to='/' onClick={() => setOpenMobile(false)}>
            <div className='flex aspect-square size-8 items-center justify-center rounded-lg border bg-background text-foreground'>
              <NanoWafLogo className='size-5' />
            </div>
            <div className='grid flex-1 text-start text-sm leading-tight'>
              <span className='truncate font-semibold'>{brandName}</span>
              <span className='truncate text-xs text-muted-foreground'>
                {version ? `v${version}` : t('WAF Console', 'WAF 控制台')}
              </span>
            </div>
          </Link>
        </SidebarMenuButton>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
