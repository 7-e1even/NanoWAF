import { Fragment, useState } from 'react'
import { Link, useLocation } from '@tanstack/react-router'
import { ChevronRight, LogOut, RefreshCw, Search as SearchIcon } from 'lucide-react'
import { toast } from 'sonner'
import type { GuardMode } from '@/types/api'
import { api } from '@/lib/api'
import { useSearch } from '@/context/search-provider'
import { useWafStore } from '@/stores/waf-store'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Header } from '@/components/layout/header'
import { ThemeSwitch } from '@/components/theme-switch'

const MODE_LABELS: Record<GuardMode, string> = {
  deceive: '反AI欺骗',
  block: '硬阻断',
  monitor: '观察模式',
}

export interface BreadcrumbItem {
  label: string
  to?: string
}

function deriveBreadcrumbs(pathname: string): BreadcrumbItem[] {
  const p = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname
  if (p === '/') return [{ label: '统计报表' }]
  if (p === '/sites') return [{ label: '防护应用' }]
  if (p === '/attack') return [{ label: '攻击防护' }]
  if (p === '/attack/modules')
    return [{ label: '攻击防护', to: '/attack' }, { label: '语义分析模块' }]
  if (p === '/attack/quarantine')
    return [{ label: '蜜罐反制', to: '/deception' }, { label: '黑洞隔离' }]
  if (p === '/patches') return [{ label: '漏洞补丁' }]
  if (p === '/acl') return [{ label: '黑白名单' }]
  if (p === '/acl/rules') return [{ label: '黑白名单' }]
  if (p === '/cc') return [{ label: 'CC 防护' }]
  if (p === '/captcha') return [{ label: '人机验证' }]
  if (p === '/auth-guard') return [{ label: '身份认证' }]
  if (p === '/deception') return [{ label: '蜜罐反制' }]
  if (p === '/settings') return [{ label: '通用设置' }]
  return [{ label: '控制台' }]
}

export function WafHeader({ breadcrumbs }: { breadcrumbs?: BreadcrumbItem[] }) {
  const pathname = useLocation({ select: (loc) => loc.pathname })
  const { setOpen: setSearchOpen } = useSearch()
  const auth = useWafStore((s) => s.auth)
  const mode = useWafStore((s) => s.mode)
  const setMode = useWafStore((s) => s.setMode)
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)
  const logout = useWafStore((s) => s.logout)

  const [switching, setSwitching] = useState(false)
  const [reloading, setReloading] = useState(false)

  const crumbs = breadcrumbs ?? deriveBreadcrumbs(pathname)

  const handleModeChange = async (val: string) => {
    const next = val as GuardMode
    if (next === mode || switching) return
    setSwitching(true)
    try {
      await api.setMode(next)
      setMode(next)
      toast.success(`全局防护模式已切换为「${MODE_LABELS[next]}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '模式切换失败')
    } finally {
      setSwitching(false)
    }
  }

  const handleReloadRules = async () => {
    if (reloading) return
    setReloading(true)
    try {
      const res = await api.reloadRules()
      if (res.summary) {
        setRuleBundle(res.summary)
        toast.success('规则包热重载成功', {
          description: `${res.summary.web_rules_count} 条规则 · ${res.summary.honeypot_traps_count} 个陷阱`,
        })
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '规则包重载失败')
    } finally {
      setReloading(false)
    }
  }

  const handleLogout = async () => {
    await logout()
    toast.info('已退出登录')
  }

  const showLogout = Boolean(auth && !auth.auth_disabled)

  return (
    <Header fixed>
      {/* Left: Calm SafeLine-style Breadcrumb */}
      <nav
        aria-label='面包屑导航'
        className='flex min-w-0 items-center gap-1.5 text-sm'
      >
        <Link
          to='/'
          className='hidden font-medium text-muted-foreground transition-colors hover:text-foreground sm:inline'
        >
          NanoWAF
        </Link>
        {crumbs.map((c, idx) => {
          const isLast = idx === crumbs.length - 1
          return (
            <Fragment key={`${c.label}-${idx}`}>
              <ChevronRight className='hidden size-3.5 shrink-0 text-muted-foreground/60 sm:inline' />
              {idx > 0 && (
                <ChevronRight className='size-3.5 shrink-0 text-muted-foreground/60 sm:hidden' />
              )}
              {c.to && !isLast ? (
                <Link
                  to={c.to}
                  className='truncate text-muted-foreground transition-colors hover:text-foreground'
                >
                  {c.label}
                </Link>
              ) : (
                <span className='truncate font-medium text-foreground'>
                  {c.label}
                </span>
              )}
            </Fragment>
          )
        })}
      </nav>

      {/* Right: Quiet compact utilities */}
      <div className='ms-auto flex items-center gap-2'>
        <Button
          variant='outline'
          size='sm'
          onClick={() => setSearchOpen(true)}
          className='h-8 gap-2 border-border/70 bg-muted/30 px-2.5 text-xs font-normal text-muted-foreground hover:bg-muted/60 hover:text-foreground'
          title='打开命令面板 (⌘K)'
        >
          <SearchIcon className='size-3.5' />
          <span className='hidden md:inline'>快速跳转</span>
          <kbd className='pointer-events-none hidden rounded border bg-background px-1 font-mono text-[10px] font-medium text-muted-foreground sm:inline-block'>
            ⌘K
          </kbd>
        </Button>

        <Select
          value={mode}
          onValueChange={handleModeChange}
          disabled={switching}
        >
          <SelectTrigger
            size='sm'
            className='hidden h-8 w-[120px] border-border/70 text-xs sm:flex'
            aria-label='全局防护模式'
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent align='end'>
            <SelectItem value='deceive'>
              <span className='inline-flex items-center gap-2'>
                <span className='size-2 rounded-full bg-amber-500' />
                反AI欺骗
              </span>
            </SelectItem>
            <SelectItem value='block'>
              <span className='inline-flex items-center gap-2'>
                <span className='size-2 rounded-full bg-destructive' />
                硬阻断
              </span>
            </SelectItem>
            <SelectItem value='monitor'>
              <span className='inline-flex items-center gap-2'>
                <span className='size-2 rounded-full bg-muted-foreground' />
                观察模式
              </span>
            </SelectItem>
          </SelectContent>
        </Select>

        <Button
          variant='outline'
          size='sm'
          onClick={handleReloadRules}
          disabled={reloading}
          title='热重载外部规则包与蜜罐'
          className='hidden h-8 gap-1.5 border-border/70 text-xs lg:inline-flex'
        >
          <RefreshCw className={`size-3.5 ${reloading ? 'animate-spin' : ''}`} />
          <span>重载规则</span>
        </Button>

        <ThemeSwitch />

        {showLogout && (
          <Button
            variant='ghost'
            size='icon'
            onClick={handleLogout}
            title='退出登录'
            aria-label='退出登录'
            className='size-8'
          >
            <LogOut className='size-4' />
          </Button>
        )}
      </div>
    </Header>
  )
}
