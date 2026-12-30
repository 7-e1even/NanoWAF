import { useEffect } from 'react'
import { Outlet } from '@tanstack/react-router'
import { setUnauthorizedListener } from '@/lib/api'
import { getCookie } from '@/lib/cookies'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { LayoutProvider } from '@/context/layout-provider'
import { SearchProvider } from '@/context/search-provider'
import { useWafStore } from '@/stores/waf-store'
import { SidebarInset, SidebarProvider } from '@/components/ui/sidebar'
import { AppSidebar } from '@/components/layout/app-sidebar'
import { NanoWafLogo } from '@/components/nanowaf-logo'
import { SkipToMain } from '@/components/skip-to-main'
import { SignIn } from '@/features/auth/sign-in'

type AuthenticatedLayoutProps = {
  children?: React.ReactNode
}

export function AuthenticatedLayout({ children }: AuthenticatedLayoutProps) {
  const { t } = useI18n()
  const defaultOpen = getCookie('sidebar_state') !== 'false'
  const auth = useWafStore((s) => s.auth)
  const authChecked = useWafStore((s) => s.authChecked)
  const checkAuth = useWafStore((s) => s.checkAuth)
  const markUnauthenticated = useWafStore((s) => s.markUnauthenticated)
  const refreshGlobalStatus = useWafStore((s) => s.refreshGlobalStatus)

  useEffect(() => {
    if (!authChecked) {
      checkAuth()
    }
    setUnauthorizedListener(() => {
      markUnauthenticated()
    })
    return () => setUnauthorizedListener(null)
  }, [authChecked, checkAuth, markUnauthenticated])

  const isAuthorized = Boolean(auth && (auth.authenticated || auth.auth_disabled))

  useEffect(() => {
    if (isAuthorized) {
      refreshGlobalStatus()
    }
  }, [isAuthorized, refreshGlobalStatus])

  if (!authChecked) {
    return (
      <div className='flex min-h-svh flex-col items-center justify-center gap-3 bg-background'>
        <NanoWafLogo className='size-9 text-foreground' />
        <p className='text-sm text-muted-foreground'>
          {t('Connecting to NanoWAF Console...', '正在连接 NanoWAF 控制台...')}
        </p>
      </div>
    )
  }

  if (!isAuthorized) {
    return <SignIn />
  }

  return (
    <SearchProvider>
      <LayoutProvider>
        <SidebarProvider defaultOpen={defaultOpen}>
          <SkipToMain />
          <AppSidebar />
          <SidebarInset
            className={cn(
              '@container/content bg-canvas',
              'has-data-[layout=fixed]:h-svh',
              'peer-data-[variant=inset]:has-data-[layout=fixed]:h-[calc(100svh-(var(--spacing)*4))]'
            )}
          >
            {children ?? <Outlet />}
          </SidebarInset>
        </SidebarProvider>
      </LayoutProvider>
    </SearchProvider>
  )
}
