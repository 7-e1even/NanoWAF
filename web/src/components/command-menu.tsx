import React from 'react'
import { useNavigate } from '@tanstack/react-router'
import {
  ArrowRight,
  ChevronRight,
  Eye,
  Languages,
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
import { useI18n } from '@/lib/i18n'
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
  parentZh: string
  title: string
  titleZh: string
  to: string
  search?: Record<string, string>
  keywords: string
}[] = [
  {
    parent: 'Dashboard',
    parentZh: '统计报表',
    title: 'Live Traffic Topology',
    titleZh: '实时流量拓扑',
    to: '/',
    search: { tab: 'topology' },
    keywords: 'topology traffic flow architecture site waf origin upstream 拓扑 流量 架构',
  },
  {
    parent: 'Attack Protection',
    parentZh: '攻击防护',
    title: 'Detection Modules',
    titleZh: '语义分析模块',
    to: '/attack',
    search: { tab: 'modules' },
    keywords: 'sqli xss rce modules semantic sensitivity 语义 规则灵敏度',
  },
  {
    parent: 'Plugin Market',
    parentZh: '插件市场',
    title: 'Plugin Market (Rules, Honeypots & AI Defense)',
    titleZh: '插件市场 (防护规则 / 蜜罐陷阱 / AI 反制)',
    to: '/patches',
    keywords: 'plugin market store hub repo repository yaml cve patch honeypot trap spring oa middleware 插件 市场 生态 规则 仓库 蜜罐 导入',
  },
  {
    parent: 'Access & Bans',
    parentZh: '封禁与黑白名单',
    title: 'Active Banned IPs & Auto-Ban Switches',
    titleZh: '已封禁 IP 与自动封禁开关',
    to: '/acl',
    search: { tab: 'bans' },
    keywords: 'ban unban quarantine sinkhole ip block auto ban 封禁 解封 隔离 黑洞 开关',
  },
  {
    parent: 'Access & Bans',
    parentZh: '封禁与黑白名单',
    title: 'IP Allow / Deny Lists',
    titleZh: '静态 IP 黑白名单',
    to: '/acl',
    search: { tab: 'ip' },
    keywords: 'acl ip cidr allow deny blocklist allowlist 黑白名单',
  },
  {
    parent: 'Access & Bans',
    parentZh: '封禁与黑白名单',
    title: 'Custom Rules',
    titleZh: '自定义规则',
    to: '/acl',
    search: { tab: 'rules' },
    keywords: 'acl rules custom allow block 自定义规则 放行 拦截',
  },
  {
    parent: 'Rate Limiting',
    parentZh: 'CC 防护',
    title: 'Waiting Room',
    titleZh: '等候室排队',
    to: '/cc',
    search: { tab: 'waiting_room' },
    keywords: 'waiting room queue concurrency cc 等候室 排队 并发',
  },
  {
    parent: 'Deception',
    parentZh: '蜜罐反制',
    title: 'Honeypot Traps',
    titleZh: '蜜罐陷阱',
    to: '/deception',
    search: { tab: 'traps' },
    keywords: 'honeypot traps deception 蜜罐 陷阱',
  },
  {
    parent: 'Deception',
    parentZh: '蜜罐反制',
    title: 'Decoy Lures',
    titleZh: '诱饵投放',
    to: '/deception',
    search: { tab: 'lures' },
    keywords: 'honeypot lures tracking token decoy 诱饵 追踪令牌',
  },
  {
    parent: 'Deception',
    parentZh: '蜜罐反制',
    title: 'Scanner Detection',
    titleZh: '扫描器识别',
    to: '/deception',
    search: { tab: 'scanners' },
    keywords: 'scanner sqlmap nuclei ua agent bot 扫描器',
  },
  {
    parent: 'Deception',
    parentZh: '蜜罐反制',
    title: 'Quarantine & Sinkhole',
    titleZh: '黑洞隔离名单',
    to: '/deception',
    search: { tab: 'quarantine' },
    keywords: 'quarantine sinkhole ai unban isolate 黑洞 隔离 解封',
  },
  {
    parent: 'Deception',
    parentZh: '蜜罐反制',
    title: 'Playground',
    titleZh: '在线攻防测试',
    to: '/deception',
    search: { tab: 'test' },
    keywords: 'playground simulate test dry-run 测试 演练',
  },
  {
    parent: 'Settings',
    parentZh: '通用设置',
    title: 'Listen Ports, SSL Certs & Limits',
    titleZh: '监听端口、SSL 证书与协议限额',
    to: '/settings',
    search: { tab: 'network' },
    keywords: 'port listen 8080 80 443 ssl certs proxy xff tls limits block page 端口 监听 证书 代理 拦截页 限额',
  },
  {
    parent: 'Settings',
    parentZh: '通用设置',
    title: 'Alerts, Threat Feeds & Fingerprints',
    titleZh: '告警、威胁情报与指纹库',
    to: '/settings',
    search: { tab: 'alerts' },
    keywords: 'alert dingtalk feishu webhook ja4 fingerprint error pages 告警 指纹 自定义错误页',
  },
  {
    parent: 'Settings',
    parentZh: '通用设置',
    title: 'Console, API Tokens & Password',
    titleZh: '控制台与 API Token / 密码',
    to: '/settings',
    search: { tab: 'console' },
    keywords: 'password admin token siem audit console 审计 密码',
  },
  {
    parent: 'Settings',
    parentZh: '通用设置',
    title: 'Advanced Engines (OpenAPI / NanoScore)',
    titleZh: '高级引擎（OpenAPI / NanoScore）',
    to: '/settings',
    search: { tab: 'engine' },
    keywords: 'openapi schema nanoscore gbdt model engine 引擎 模型',
  },
]

export function CommandMenu() {
  const navigate = useNavigate()
  const { setTheme } = useTheme()
  const { isZh, setLocale, t } = useI18n()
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
      toast.success(
        t(`Guard mode switched to "${label}"`, `防护模式已切换为「${label}」`)
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to switch mode', '模式切换失败')
      )
    }
  }

  const reloadRules = async () => {
    try {
      const res = await api.reloadRules()
      if (res.summary) {
        setRuleBundle(res.summary)
        toast.success(t('Rule bundle hot-reloaded', '规则包已热重载'))
      }
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to reload rules', '重载失败')
      )
    }
  }

  return (
    <CommandDialog modal open={open} onOpenChange={setOpen}>
      <CommandInput
        placeholder={t(
          'Search pages, modules, or actions...',
          '输入页面名称、功能模块或快捷指令...'
        )}
      />
      <CommandList>
        <ScrollArea type='hover' className='h-80 pe-1'>
          <CommandEmpty>{t('No results found', '未找到匹配结果')}</CommandEmpty>

          <CommandGroup heading={t('Navigation', '主导航')}>
            {sidebarData.navGroups.flatMap((group) =>
              group.items.map((navItem, i) => {
                if (!navItem.url) return null
                const label =
                  isZh && navItem.titleZh ? navItem.titleZh : navItem.title
                return (
                  <CommandItem
                    key={`${navItem.url}-${i}`}
                    value={`${navItem.title} ${navItem.titleZh ?? ''} ${navItem.url}`}
                    onSelect={() => {
                      runCommand(() => navigate({ to: navItem.url }))
                    }}
                  >
                    <div className='flex size-4 items-center justify-center'>
                      <ArrowRight className='size-2.5 text-muted-foreground/80' />
                    </div>
                    {label}
                  </CommandItem>
                )
              })
            )}
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading={t('Modules & Settings', '子功能与配置')}>
            {QUICK_SUBPAGES.map((sub) => (
              <CommandItem
                key={`${sub.parent}-${sub.title}`}
                value={`${sub.parent} ${sub.parentZh} ${sub.title} ${sub.titleZh} ${sub.keywords}`}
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
                <span className='text-muted-foreground'>
                  {isZh ? sub.parentZh : sub.parent}
                </span>
                <ChevronRight className='size-3 text-muted-foreground/60' />
                <span>{isZh ? sub.titleZh : sub.title}</span>
              </CommandItem>
            ))}
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading={t('Guard Controls', '全局防护控制')}>
            <CommandItem
              onSelect={() =>
                runCommand(() =>
                  switchMode('deceive', t('Deceive', '反AI欺骗'))
                )
              }
            >
              <ShieldAlert />{' '}
              <span>{t('Switch mode: Deceive', '切换为：反AI欺骗')}</span>
            </CommandItem>
            <CommandItem
              onSelect={() =>
                runCommand(() => switchMode('block', t('Block', '硬阻断')))
              }
            >
              <Shield />{' '}
              <span>{t('Switch mode: Block', '切换为：硬阻断')}</span>
            </CommandItem>
            <CommandItem
              onSelect={() =>
                runCommand(() =>
                  switchMode('monitor', t('Monitor', '观察模式'))
                )
              }
            >
              <Eye />{' '}
              <span>{t('Switch mode: Monitor', '切换为：观察模式')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => reloadRules())}>
              <RefreshCw />{' '}
              <span>{t('Hot reload rule bundle', '热重载外部规则包')}</span>
            </CommandItem>
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading={t('Theme', '界面主题')}>
            <CommandItem onSelect={() => runCommand(() => setTheme('light'))}>
              <Sun /> <span>{t('Light', '浅色主题')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => setTheme('dark'))}>
              <Moon className='scale-90' />
              <span>{t('Dark', '深色主题')}</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => setTheme('system'))}>
              <Laptop />
              <span>{t('System', '跟随系统')}</span>
            </CommandItem>
          </CommandGroup>

          <CommandSeparator />

          <CommandGroup heading={t('Language', '界面语言')}>
            <CommandItem onSelect={() => runCommand(() => setLocale('en'))}>
              <Languages /> <span>English</span>
            </CommandItem>
            <CommandItem onSelect={() => runCommand(() => setLocale('zh'))}>
              <Languages /> <span>简体中文</span>
            </CommandItem>
          </CommandGroup>
        </ScrollArea>
      </CommandList>
    </CommandDialog>
  )
}
