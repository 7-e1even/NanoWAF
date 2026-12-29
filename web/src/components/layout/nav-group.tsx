import { type ReactNode } from 'react'
import { Link, useLocation } from '@tanstack/react-router'
import {
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from '@/components/ui/sidebar'
import { Badge } from '../ui/badge'
import {
  type NavItem,
  type NavLink,
  type NavGroup as NavGroupProps,
} from './types'

export function NavGroup({ title, items }: NavGroupProps) {
  const href = useLocation({ select: (location) => location.href })
  return (
    <SidebarGroup className='px-1 py-1.5'>
      {title ? (
        <SidebarGroupLabel className='h-7 px-3 text-[11px] font-medium tracking-wider text-muted-foreground/75'>
          {title}
        </SidebarGroupLabel>
      ) : null}
      <SidebarMenu className='gap-0.5'>
        {items.map((item) => {
          if (item.items) return null
          return (
            <SidebarMenuLink
              key={`${item.title}-${item.url}`}
              item={item}
              href={href}
            />
          )
        })}
      </SidebarMenu>
    </SidebarGroup>
  )
}

function NavBadge({ children }: { children: ReactNode }) {
  return (
    <Badge
      variant='secondary'
      className='ms-auto rounded-full px-1.5 py-0 font-mono text-[11px] tabular-nums'
    >
      {children}
    </Badge>
  )
}

function SidebarMenuLink({ item, href }: { item: NavLink; href: string }) {
  const { setOpenMobile } = useSidebar()
  const active = checkIsActive(href, item)
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        isActive={active}
        tooltip={item.title}
        className='h-9 gap-2.5 rounded-lg px-3 text-[13.5px] font-normal data-[active=true]:bg-sidebar-accent data-[active=true]:font-medium data-[active=true]:text-sidebar-accent-foreground [&>svg]:size-[17px] [&>svg]:text-muted-foreground data-[active=true]:[&>svg]:text-foreground'
      >
        <Link to={item.url} onClick={() => setOpenMobile(false)}>
          {item.icon && <item.icon />}
          <span>{item.title}</span>
          {item.badge && <NavBadge>{item.badge}</NavBadge>}
        </Link>
      </SidebarMenuButton>
    </SidebarMenuItem>
  )
}

function normalizePath(url?: string) {
  if (!url) return ''
  const path = url.split('?')[0].split('#')[0]
  return path.length > 1 ? path.replace(/\/+$/, '') : path
}

function checkIsActive(href: string, item: NavItem) {
  const path = normalizePath(href)
  if (item.items) {
    return item.items.some((sub) => path === normalizePath(sub.url))
  }
  const target = normalizePath(item.url)
  if (!target) return false
  if (target === '/') return path === '/'
  return path === target || path.startsWith(`${target}/`)
}
