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
    email: '系统管理员',
    avatar: '',
  },
  teams: [],
  navGroups: [
    {
      title: '概览与接入',
      items: [
        {
          title: '统计报表',
          url: '/',
          icon: BarChart3,
        },
        {
          title: '防护应用',
          url: '/sites',
          icon: Globe,
        },
      ],
    },
    {
      title: '安全防护',
      items: [
        {
          title: '攻击防护',
          url: '/attack',
          icon: ShieldAlert,
        },
        {
          title: '漏洞补丁',
          url: '/patches',
          icon: FileCode2,
        },
        {
          title: '黑白名单',
          url: '/acl',
          icon: ListFilter,
        },
        {
          title: 'CC 防护',
          url: '/cc',
          icon: Gauge,
        },
        {
          title: '人机验证',
          url: '/captcha',
          icon: Bot,
        },
        {
          title: '身份认证',
          url: '/auth-guard',
          icon: KeyRound,
        },
      ],
    },
    {
      title: '反制与系统',
      items: [
        {
          title: '蜜罐反制',
          url: '/deception',
          icon: Radar,
        },
        {
          title: '通用设置',
          url: '/settings',
          icon: Settings,
        },
      ],
    },
  ],
}
