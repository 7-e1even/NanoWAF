import { useMemo } from 'react'
import { useLayout } from '@/context/layout-provider'
import { useWafStore } from '@/stores/waf-store'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarRail,
} from '@/components/ui/sidebar'
import { AppTitle } from './app-title'
import { sidebarData } from './data/sidebar-data'
import { NavGroup } from './nav-group'
import { NavUser } from './nav-user'

export function AppSidebar() {
  const { collapsible } = useLayout()
  const quarantinedCount = useWafStore((s) => s.quarantinedCount)

  const navGroups = useMemo(
    () =>
      sidebarData.navGroups.map((group) => ({
        ...group,
        items: group.items.map((item) => {
          if (!item.items && item.url === '/deception' && quarantinedCount > 0) {
            return {
              ...item,
              badge: String(quarantinedCount),
            }
          }
          return item
        }),
      })),
    [quarantinedCount]
  )

  return (
    <Sidebar collapsible={collapsible} variant='sidebar'>
      <SidebarHeader className='flex h-14 justify-center border-b border-sidebar-border px-2 py-0'>
        <AppTitle />
      </SidebarHeader>
      <SidebarContent className='px-2 py-2'>
        {navGroups.map((props, idx) => (
          <NavGroup key={props.title || idx} {...props} />
        ))}
      </SidebarContent>
      <SidebarFooter className='px-2 py-3'>
        <NavUser />
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  )
}
