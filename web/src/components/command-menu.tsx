import React from 'react'
import { useNavigate } from '@tanstack/react-router'
import {
  ArrowRight,
  ChevronRight,
  Eye,
  Laptop,
  Moon,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sun,
} from 'lucide-react'
import { toast } from 'sonner'
import type { GuardMode } from '@/types/api'
import { api } from '@/lib/api'
import { useSearch } from '@/context/search-provider'
import { useTheme } from '@/context/theme-provider'
import { useWafStore } from '@/stores/waf-store'
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { sidebarData } from './layout/data/sidebar-data'
import { ScrollArea } from './ui/scroll-area'

const QUICK_SUBPAGES: {
  parent: string
  title: string
  to: string
  search?: Record<string, string>
  keywords: string
}[] = [
  {
    parent: '攻击防护',
    title: '语义分析模块',
    to: '/attack',
    search: { tab: 'modules' },
    keywords: 'sqli xss rce modules 语义 规则灵敏度',
  },
  {
    parent: '黑白名单',
    title: 'IP 黑白名单',
    to: '/acl',
    search: { tab: 'ip' },
    keywords: 'acl ip cidr allow deny 黑白名单',
  },
  {
    parent: '黑白名单',
    title: '自定义规则',
    to: '/acl',
    search: { tab: 'rules' },
    keywords: 'acl rules custom 自定义规则 放行 拦截',
  },
  {
    parent: 'CC 防护',
    title: '等候室排队',
    to: '/cc',
    search: { tab: 'waiting_room' },
    keywords: 'waiting room 等候室 排队 并发',
  },
  {
    parent: '蜜罐反制',
    title: '蜜罐陷阱',
    to: '/deception',
    search: { tab: 'traps' },
    keywords: 'honeypot traps 蜜罐 陷阱',
  },
  {
    parent: '蜜罐反制',
    title: '诱饵投放',
    to: '/deception',
    search: { tab: 'lures' },
    keywords: 'honeypot lures 诱饵 金丝雀',
  },
  {
    parent: '蜜罐反制',
    title: '扫描器识别',
    to: '/deception',
    search: { tab: 'scanners' },
    keywords: 'scanner sqlmap nuclei ua agent 扫描器',
  },
  {
    parent: '蜜罐反制',
    title: '黑洞隔离名单',
    to: '/deception',
    search: { tab: 'quarantine' },
    keywords: 'quarantine 黑洞 隔离 ai 解封',
  },
  {
    parent: '蜜罐反制',
    title: '在线攻防测试',
    to: '/deception',
    search: { tab: 'test' },
    keywords: 'playground simulate 测试 演练',
  },
  {
    parent: '通用设置',
    title: '网络、SSL 证书与协议限额',
    to: '/settings',
    search: { tab: 'network' },
    keywords: 'ssl certs proxy xff 证书 代理 拦截页 限额',
  },
  {
    parent: '通用设置',
    title: '告警、威胁情报与指纹库',
    to: '/settings',
    search: { tab: 'alerts' },
    keywords: 'alert dingtalk feishu ja4 告警 指纹 自定义错误页',
  },
  {
    parent: '通用设置',
    title: '控制台与 API Token / 密码',
    to: '/settings',
    search: { tab: 'console' },
    keywords: 'password admin token siem 审计 密码',
  },
  {
    parent: '通用设置',
    title: '高级引擎（OpenAPI / NanoScore）',
    to: '/settings',
    search: { tab: 'engine' },
    keywords: 'openapi schema nanoscore gbdt model 引擎 模型',
  },
]

export function CommandMenu() {
  const navigate = useNavigate()
  const { setTheme } = useTheme()
  const { open, setOpen } = useSearch()
  const setMode = useWafStore((s) => s.setMode)
  const setRuleBundle = useWafStore((s) => s.setRuleBundle)

  const runCommand = React.useCallback(
    (command: () => unknown) => {
      setOpen(false)
      command()
    },
    [setOpen]
  )

  const switchMode = async (m: GuardMode, label: string) => {
    try {
      await api.setMode(m)
      setMode(m)
      toast.success(`防护模式已切换为「${label}」`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '模式切换失败')
    }
  }

  const reloadRules = async () => {
    try {
      const res = await api.reloadRules()
      if (res.summary) {
        setRuleBundle(res.summary)
        toast.success('规则包已热重载')
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重载失败')
    }
  }

  return (
    <CommandDialog modal open={open} onOpenChange={setOpen}>
      <CommandInput placeholder='输入页面名称、功能模块或快捷指令...' />
      <CommandList>
        <ScrollArea type='hover' className='h-80 pe-1'>
          <CommandEmpty>未找到匹配结果</CommandEmpty>

          <CommandGroup heading='主导航'>
            {sidebarData.navGroups.flatMap((group) =>
              group.items.map((navItem, i) => {
                if (!navItem.url) return null
                return (
                  <CommandItem
                    key={`${navItem.url}-${i}`}
                    value={`${navItem.title} ${navItem.url}`}
                    onSelect={() => {
                      runCommand(() => navigate({ to: navItem.url }))
                    }}
                  >
                    <div className='flex size-4 items-center justify-center'>
                      <ArrowRight className='size-2.5 text-muted-foreground/80' />
                    </div>
                    {navItem.title}
                  </CommandItem>
                )
              })
            )}
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading='子功能与配置'>
            {QUICK_SUBPAGES.map((sub) => (
              <CommandItem
                key={`${sub.parent}-${sub.title}`}
                value={`${sub.parent} ${sub.title} ${sub.keywords}`}
                onSelect={() => {
                  runCommand(() =>
                    navigate({
                      to: sub.to,
                      ...(sub.search ? { search: sub.search as never } : {}),
                    })
                  )
                }}
              >
                <div className='flex size-4 items-center justify-center'>
                  <ArrowRight className='size-2.5 text-muted-foreground/80' />
                </div>
                <span className='text-muted-foreground'>{sub.parent}</span>
                <ChevronRight className='size-3 text-muted-foreground/60' />
                <span>{sub.title}</span>
              </CommandItem>
            ))}
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading='全局防护控制'>
            <CommandItem
              onSelect={() =>
                runCommand(() => switchMode('deceive', '反AI欺骗'))
              }
            >
              <ShieldAlert /> <span>切换为：反AI欺骗</span>
            </CommandItem>
            <CommandItem
              onSelect={() => runCommand(() => switchMode('block', '硬阻断'))}
            >
              <Shield /> <span>切换为：硬阻断</span>
            </CommandItem>
            <CommandItem
              onSelect={() =>
                runCommand(() => switchMode('monitor', '观察模式'))
              }
            >
              <Eye /> <span>切换为：观察模式</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => reloadRules())}>
              <RefreshCw /> <span>热重载外部规则包</span>
            </CommandItem>
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading='界面主题'>
            <CommandItem onSelect={() => runCommand(() => setTheme('light'))}>
              <Sun /> <span>浅色主题</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => setTheme('dark'))}>
              <Moon className='scale-90' />
              <span>深色主题</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => setTheme('system'))}>
              <Laptop />
              <span>跟随系统</span>
            </CommandItem>
          </CommandGroup>
        </ScrollArea>
      </CommandList>
    </CommandDialog>
  )
}
