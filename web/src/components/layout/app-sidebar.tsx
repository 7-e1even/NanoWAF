import { useMemo } from 'react'
import { useLayout } from '@/context/layout-provider'
import { useI18n } from '@/lib/i18n'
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
  const { isZh } = useI18n()
  const quarantinedCount = useWafStore((s) => s.quarantinedCount)

  const navGroups = useMemo(
    () =>
      sidebarData.navGroups.map((group) => ({
        ...group,
        title: isZh && group.titleZh ? group.titleZh : group.title,
        items: group.items.map((item) => {
          const localizedTitle =
            isZh && item.titleZh ? item.titleZh : item.title
          if (!item.items && item.url === '/acl' && quarantinedCount > 0) {
            return {
              ...item,
              title: localizedTitle,
              badge: String(quarantinedCount),
            }
          }
          return {
            ...item,
            title: localizedTitle,
          }
        }),
      })),
    [quarantinedCount, isZh]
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
