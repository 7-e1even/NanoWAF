import {
  BarChart3,
  Bot,
  FileCode2,
  Gauge,
  Globe,
  KeyRound,
  ListFilter,
  Radar,
  Settings,
  ShieldAlert,
} from 'lucide-react'
import { type SidebarData } from '../types'

export const sidebarData: SidebarData = {
  user: {
    name: 'admin',
    email: 'Administrator',
    avatar: '',
  },
  teams: [],
  navGroups: [
    {
      title: 'Overview',
      titleZh: '概览与接入',
      items: [
        {
          title: 'Dashboard',
          titleZh: '统计报表',
          url: '/',
          icon: BarChart3,
        },
        {
          title: 'Sites',
          titleZh: '防护应用',
          url: '/sites',
          icon: Globe,
        },
      ],
    },
    {
      title: 'Protection',
      titleZh: '安全防护',
      items: [
        {
          title: 'Attack Protection',
          titleZh: '攻击防护',
          url: '/attack',
          icon: ShieldAlert,
        },
        {
          title: 'Virtual Patches',
          titleZh: '漏洞补丁',
          url: '/patches',
          icon: FileCode2,
        },
        {
          title: 'Access & Bans',
          titleZh: '封禁与黑白名单',
          url: '/acl',
          icon: ListFilter,
        },
        {
          title: 'Rate Limiting',
          titleZh: 'CC 防护',
          url: '/cc',
          icon: Gauge,
        },
        {
          title: 'CAPTCHA',
          titleZh: '人机验证',
          url: '/captcha',
          icon: Bot,
        },
        {
          title: 'Authentication',
          titleZh: '身份认证',
          url: '/auth-guard',
          icon: KeyRound,
        },
      ],
    },
    {
      title: 'Deception & System',
      titleZh: '反制与系统',
      items: [
        {
          title: 'Deception',
          titleZh: '蜜罐反制',
          url: '/deception',
          icon: Radar,
        },
        {
          title: 'Settings',
          titleZh: '通用设置',
          url: '/settings',
          icon: Settings,
        },
      ],
    },
  ],
}
