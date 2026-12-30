import { useState } from 'react'
import { ChevronRight, SlidersHorizontal } from 'lucide-react'
import type { RouteConfig } from '@/types/api'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover'
import { Switch } from '@/components/ui/switch'
import type { GateKind } from './gate-quick-dialog'
import type { SiteVipTab } from './site-vip-dialog'

export interface ActiveControlChip {
  key: string
  label: string
  detail?: string
  dotClass: string
  tone?: 'default' | 'destructive'
  onClick: () => void
}

export function getActiveSiteControls(
  site: RouteConfig,
  t: (en: string, zh: string) => string,
  handlers: {
    onOpenGate: (gate: GateKind) => void
    onOpenVip: (tab: SiteVipTab) => void
    onToggleDeceive: () => void
    onToggleSso: () => void
    onToggleMaintenance: () => void
  }
): ActiveControlChip[] {
  const chips: ActiveControlChip[] = []

  if (site.maintenance_mode) {
    chips.push({
      key: 'maint',
      label: t('Maintenance', '维护中'),
      detail: '503',
      dotClass: 'bg-destructive',
      tone: 'destructive',
      onClick: handlers.onToggleMaintenance,
    })
  }
  if (site.deceive_enabled) {
    chips.push({
      key: 'deceive',
      label: t('Deception', '反AI'),
      dotClass: 'bg-amber-500',
      onClick: handlers.onToggleDeceive,
    })
  }
  if (site.cc.enabled) {
    chips.push({
      key: 'cc',
      label: t('CC', '限频'),
      detail: `${site.cc.max_requests}/${site.cc.window_secs}s`,
      dotClass: 'bg-emerald-500',
      onClick: () => handlers.onOpenGate('cc'),
    })
  }
  if (site.captcha.enabled) {
    chips.push({
      key: 'captcha',
      label: t('CAPTCHA', '人机'),
      detail: `${site.captcha.difficulty}b`,
      dotClass: 'bg-emerald-500',
      onClick: () => handlers.onOpenGate('captcha'),
    })
  }
  if (site.auth.enabled) {
    chips.push({
      key: 'auth',
      label: t('Auth', '认证'),
      detail: `${site.auth.users.length}`,
      dotClass: 'bg-emerald-500',
      onClick: () => handlers.onOpenGate('auth'),
    })
  }
  if (site.dynamic_protect.enabled) {
    const dynDetail =
      site.dynamic_protect.protect_html && site.dynamic_protect.protect_js
        ? 'H+J'
        : site.dynamic_protect.protect_js
          ? 'JS'
          : site.dynamic_protect.protect_html
            ? 'HTML'
            : 'ON'
    chips.push({
      key: 'dynamic',
      label: t('Dynamic', '动态防护'),
      detail: dynDetail,
      dotClass: 'bg-emerald-500',
      onClick: () => handlers.onOpenGate('dynamic'),
    })
  }
  if (site.waiting_room?.enabled) {
    chips.push({
      key: 'waiting_room',
      label: t('Queue', '等候室'),
      detail: `${site.waiting_room.max_concurrent}`,
      dotClass: 'bg-sky-500',
      onClick: () => handlers.onOpenVip('waiting_room'),
    })
  }
  if (site.tamper?.enabled) {
    chips.push({
      key: 'tamper',
      label: t('Anti-Tamper', '防篡改'),
      detail: `${site.tamper.baselines?.length ?? 0}`,
      dotClass: 'bg-rose-500',
      onClick: () => handlers.onOpenVip('tamper'),
    })
  }
  if ((site.header_rules?.length ?? 0) > 0) {
    chips.push({
      key: 'headers',
      label: t('Headers', '改写'),
      detail: `${site.header_rules?.length}`,
      dotClass: 'bg-indigo-500',
      onClick: () => handlers.onOpenVip('headers'),
    })
  }
  if (site.sso_enabled) {
    chips.push({
      key: 'sso',
      label: t('SSO', '统一认证'),
      dotClass: 'bg-violet-500',
      onClick: handlers.onToggleSso,
    })
  }

  return chips
}

export interface SiteControlsInlineProps {
  site: RouteConfig
  busyKey: string | null
  onOpenGate: (gate: GateKind) => void
  onOpenVip: (tab: SiteVipTab) => void
  onToggleDeceive: () => void
  onToggleSso: () => void
  onToggleMaintenance: () => void
}

export function SiteControlsInline({
  site,
  busyKey,
  onOpenGate,
  onOpenVip,
  onToggleDeceive,
  onToggleSso,
  onToggleMaintenance,
}: SiteControlsInlineProps) {
  const { t } = useI18n()

  type PillItem = {
    key: string
    label: string
    active: boolean
    detail?: string
    dotClass: string
    activeClass: string
    busy?: boolean
    title: string
    onClick: () => void
  }

  const toggleItems: PillItem[] = [
    {
      key: 'deceive',
      label: t('Anti-AI', '反AI'),
      active: site.deceive_enabled,
      dotClass: 'bg-amber-500',
      activeClass:
        'border-amber-500/40 bg-amber-500/10 font-medium text-amber-800 hover:bg-amber-500/15 dark:text-amber-300',
      busy: busyKey === `${site.id}:deceive`,
      title: site.deceive_enabled
        ? t(
            'Anti-AI Deception & Honeypot: ON — click to disable',
            '反AI欺骗与蜜罐：已开启，点击直接关闭'
          )
        : t(
            'Anti-AI Deception & Honeypot: OFF — click to enable',
            '反AI欺骗与蜜罐：未开启，点击直接开启'
          ),
      onClick: onToggleDeceive,
    },
    {
      key: 'sso',
      label: 'SSO',
      active: Boolean(site.sso_enabled),
      dotClass: 'bg-violet-500',
      activeClass:
        'border-violet-500/40 bg-violet-500/10 font-medium text-violet-800 hover:bg-violet-500/15 dark:text-violet-300',
      busy: busyKey === `${site.id}:sso`,
      title: site.sso_enabled
        ? t('Unified SSO: ON — click to disable', '统一身份认证 (SSO)：已开启，点击直接关闭')
        : t('Unified SSO: OFF — click to enable', '统一身份认证 (SSO)：未开启，点击直接开启'),
      onClick: onToggleSso,
    },
    {
      key: 'maint',
      label: t('503 Maint', '维护503'),
      active: Boolean(site.maintenance_mode),
      dotClass: 'bg-destructive',
      activeClass:
        'border-destructive/45 bg-destructive/10 font-medium text-destructive hover:bg-destructive/15',
      busy: busyKey === `${site.id}:maint`,
      title: site.maintenance_mode
        ? t(
            'Maintenance Mode (503): ON — click to resume traffic',
            '维护模式（返回 503）：已开启，点击恢复正常访问'
          )
        : t(
            'Maintenance Mode (503): OFF — click to enable',
            '维护模式（返回 503）：未开启，点击直接开启'
          ),
      onClick: onToggleMaintenance,
    },
  ]

  const configItems: PillItem[] = [
    {
      key: 'cc',
      label: t('CC', 'CC限频'),
      active: site.cc.enabled,
      detail: site.cc.enabled
        ? `${site.cc.max_requests}/${site.cc.window_secs}s`
        : undefined,
      dotClass: 'bg-emerald-500',
      activeClass:
        'border-emerald-500/40 bg-emerald-500/10 font-medium text-emerald-800 hover:bg-emerald-500/15 dark:text-emerald-300',
      title: site.cc.enabled
        ? t(
            `Rate Limiting (CC): ${site.cc.max_requests}/${site.cc.window_secs}s — click to configure`,
            `CC 频率限制：已开启（${site.cc.max_requests}/${site.cc.window_secs}s），点击修改`
          )
        : t('Rate Limiting (CC): OFF — click to configure', 'CC 频率限制：未开启，点击配置'),
      onClick: () => onOpenGate('cc'),
    },
    {
      key: 'captcha',
      label: t('CAPTCHA', '人机'),
      active: site.captcha.enabled,
      detail: site.captcha.enabled ? `${site.captcha.difficulty}b` : undefined,
      dotClass: 'bg-emerald-500',
      activeClass:
        'border-emerald-500/40 bg-emerald-500/10 font-medium text-emerald-800 hover:bg-emerald-500/15 dark:text-emerald-300',
      title: site.captcha.enabled
        ? t('CAPTCHA Challenge: ON — click to configure', '人机验证：已开启，点击配置')
        : t('CAPTCHA Challenge: OFF — click to configure', '人机验证：未开启，点击配置'),
      onClick: () => onOpenGate('captcha'),
    },
    {
      key: 'auth',
      label: t('Auth', '身份认证'),
      active: site.auth.enabled,
      detail: site.auth.enabled ? `${site.auth.users.length}` : undefined,
      dotClass: 'bg-emerald-500',
      activeClass:
        'border-emerald-500/40 bg-emerald-500/10 font-medium text-emerald-800 hover:bg-emerald-500/15 dark:text-emerald-300',
      title: site.auth.enabled
        ? t('Site Authentication: ON — click to configure', '身份认证：已开启，点击配置')
        : t('Site Authentication: OFF — click to configure', '身份认证：未开启，点击配置'),
      onClick: () => onOpenGate('auth'),
    },
    {
      key: 'dynamic',
      label: t('Dynamic', '动态防护'),
      active: site.dynamic_protect.enabled,
      detail: site.dynamic_protect.enabled
        ? site.dynamic_protect.protect_html && site.dynamic_protect.protect_js
          ? 'H+J'
          : site.dynamic_protect.protect_js
            ? 'JS'
            : 'HTML'
        : undefined,
      dotClass: 'bg-emerald-500',
      activeClass:
        'border-emerald-500/40 bg-emerald-500/10 font-medium text-emerald-800 hover:bg-emerald-500/15 dark:text-emerald-300',
      title: site.dynamic_protect.enabled
        ? t('HTML/JS Dynamic Protection: ON — click to configure', 'HTML/JS 动态防护：已开启，点击配置')
        : t('HTML/JS Dynamic Protection: OFF — click to configure', 'HTML/JS 动态防护：未开启，点击配置'),
      onClick: () => onOpenGate('dynamic'),
    },
    {
      key: 'waiting_room',
      label: t('Queue', '等候室'),
      active: Boolean(site.waiting_room?.enabled),
      detail: site.waiting_room?.enabled
        ? `${site.waiting_room.max_concurrent}`
        : undefined,
      dotClass: 'bg-sky-500',
      activeClass:
        'border-sky-500/40 bg-sky-500/10 font-medium text-sky-800 hover:bg-sky-500/15 dark:text-sky-300',
      title: site.waiting_room?.enabled
        ? t('Waiting Room: ON — click to configure', '高峰排队等候室：已开启，点击配置')
        : t('Waiting Room: OFF — click to configure', '高峰排队等候室：未开启，点击配置'),
      onClick: () => onOpenVip('waiting_room'),
    },
    {
      key: 'tamper',
      label: t('Anti-Tamper', '防篡改'),
      active: Boolean(site.tamper?.enabled),
      detail: site.tamper?.enabled
        ? `${site.tamper.baselines?.length ?? 0}`
        : undefined,
      dotClass: 'bg-rose-500',
      activeClass:
        'border-rose-500/40 bg-rose-500/10 font-medium text-rose-800 hover:bg-rose-500/15 dark:text-rose-300',
      title: site.tamper?.enabled
        ? t('Web Anti-Tamper: ON — click to configure', '网页防篡改：已开启，点击配置')
        : t('Web Anti-Tamper: OFF — click to configure', '网页防篡改：未开启，点击配置'),
      onClick: () => onOpenVip('tamper'),
    },
    {
      key: 'headers',
      label: t('Headers', 'Header改写'),
      active: (site.header_rules?.length ?? 0) > 0,
      detail:
        (site.header_rules?.length ?? 0) > 0
          ? `${site.header_rules?.length}`
          : undefined,
      dotClass: 'bg-indigo-500',
      activeClass:
        'border-indigo-500/40 bg-indigo-500/10 font-medium text-indigo-800 hover:bg-indigo-500/15 dark:text-indigo-300',
      title:
        (site.header_rules?.length ?? 0) > 0
          ? t(
              `Header Rewrite Rules: ${site.header_rules?.length} active — click to edit`,
              `请求/响应 Header 改写：已配置 ${site.header_rules?.length} 条，点击编辑`
            )
          : t(
              'Header Rewrite Rules: None — click to configure',
              '请求/响应 Header 改写：未配置，点击配置'
            ),
      onClick: () => onOpenVip('headers'),
    },
  ]

  const renderPill = (item: PillItem) => (
    <button
      key={item.key}
      type='button'
      disabled={item.busy}
      onClick={item.onClick}
      title={item.title}
      className={`inline-flex h-6.5 items-center gap-1.5 rounded-md border px-2 text-[11px] whitespace-nowrap transition-colors disabled:opacity-50 ${
        item.active
          ? item.activeClass
          : 'border-border/65 bg-background text-muted-foreground hover:border-foreground/30 hover:bg-muted/50 hover:text-foreground'
      }`}
    >
      <span
        className={`size-1.5 shrink-0 rounded-full ${
          item.active ? item.dotClass : 'bg-muted-foreground/30'
        }`}
      />
      <span>{item.label}</span>
      {item.detail && (
        <span className='font-mono text-[10px] opacity-80'>{item.detail}</span>
      )}
    </button>
  )

  return (
    <div className='flex flex-wrap items-center gap-1.5'>
      {toggleItems.map(renderPill)}
      <span
        aria-hidden='true'
        className='mx-0.5 hidden h-3.5 w-px bg-border/70 sm:inline-block'
      />
      {configItems.map(renderPill)}
    </div>
  )
}

interface SiteControlsPopoverProps {
  site: RouteConfig
  busyKey: string | null
  onOpenGate: (gate: GateKind) => void
  onOpenVip: (tab: SiteVipTab) => void
  onToggleDeceive: () => void
  onToggleSso: () => void
  onToggleMaintenance: () => void
  triggerLabel?: string
  compactTrigger?: boolean
}

export function SiteControlsPopover({
  site,
  busyKey,
  onOpenGate,
  onOpenVip,
  onToggleDeceive,
  onToggleSso,
  onToggleMaintenance,
  triggerLabel,
  compactTrigger = false,
}: SiteControlsPopoverProps) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)

  const configRows: {
    key: string
    label: string
    active: boolean
    detail?: string
    dotClass: string
    onClick: () => void
  }[] = [
    {
      key: 'cc',
      label: t('Rate Limiting (CC)', 'CC 频率限制'),
      active: site.cc.enabled,
      detail: site.cc.enabled
        ? `${site.cc.max_requests}/${site.cc.window_secs}s`
        : undefined,
      dotClass: 'bg-emerald-500',
      onClick: () => {
        setOpen(false)
        onOpenGate('cc')
      },
    },
    {
      key: 'captcha',
      label: t('CAPTCHA Challenge', '人机验证'),
      active: site.captcha.enabled,
      detail: site.captcha.enabled ? `${site.captcha.difficulty}b` : undefined,
      dotClass: 'bg-emerald-500',
      onClick: () => {
        setOpen(false)
        onOpenGate('captcha')
      },
    },
    {
      key: 'auth',
      label: t('Site Authentication', '身份认证'),
      active: site.auth.enabled,
      detail: site.auth.enabled
        ? t(`${site.auth.users.length} users`, `${site.auth.users.length}人`)
        : undefined,
      dotClass: 'bg-emerald-500',
      onClick: () => {
        setOpen(false)
        onOpenGate('auth')
      },
    },
    {
      key: 'dynamic',
      label: t('Dynamic Protection', 'HTML/JS 动态防护'),
      active: site.dynamic_protect.enabled,
      detail: site.dynamic_protect.enabled
        ? site.dynamic_protect.protect_html && site.dynamic_protect.protect_js
          ? 'H+J'
          : site.dynamic_protect.protect_js
            ? 'JS'
            : 'HTML'
        : undefined,
      dotClass: 'bg-emerald-500',
      onClick: () => {
        setOpen(false)
        onOpenGate('dynamic')
      },
    },
    {
      key: 'waiting_room',
      label: t('Waiting Room', '高峰排队等候室'),
      active: Boolean(site.waiting_room?.enabled),
      detail: site.waiting_room?.enabled
        ? `${site.waiting_room.max_concurrent}`
        : undefined,
      dotClass: 'bg-sky-500',
      onClick: () => {
        setOpen(false)
        onOpenVip('waiting_room')
      },
    },
    {
      key: 'tamper',
      label: t('Web Anti-Tamper', '网页防篡改'),
      active: Boolean(site.tamper?.enabled),
      detail: site.tamper?.enabled
        ? t(
            `${site.tamper.baselines?.length ?? 0} pages`,
            `${site.tamper.baselines?.length ?? 0}页`
          )
        : undefined,
      dotClass: 'bg-rose-500',
      onClick: () => {
        setOpen(false)
        onOpenVip('tamper')
      },
    },
    {
      key: 'headers',
      label: t('Header Rewrite Rules', '请求/响应 Header 改写'),
      active: (site.header_rules?.length ?? 0) > 0,
      detail:
        (site.header_rules?.length ?? 0) > 0
          ? `${site.header_rules?.length}`
          : undefined,
      dotClass: 'bg-indigo-500',
      onClick: () => {
        setOpen(false)
        onOpenVip('headers')
      },
    },
  ]

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        {compactTrigger ? (
          <Button
            type='button'
            variant='ghost'
            size='sm'
            className='h-6 gap-1 rounded-md border border-dashed border-border/80 px-2 text-[11px] font-normal text-muted-foreground hover:border-foreground/30 hover:text-foreground'
            title={t('Configure security controls', '配置该站点的全部安全能力')}
          >
            <SlidersHorizontal className='size-3' />
            <span>{triggerLabel ?? t('Controls', '配置')}</span>
          </Button>
        ) : (
          <Button
            type='button'
            variant='outline'
            size='sm'
            className='h-7 gap-1.5 px-2.5 text-xs'
          >
            <SlidersHorizontal className='size-3.5' />
            <span>{triggerLabel ?? t('Security Controls', '安全能力')}</span>
          </Button>
        )}
      </PopoverTrigger>
      <PopoverContent align='end' className='w-80 p-0'>
        <div className='border-b border-border/60 bg-muted/25 px-3.5 py-2.5'>
          <div className='truncate text-xs font-semibold text-foreground'>
            {t(`Security Controls · ${site.name}`, `安全能力 · ${site.name}`)}
          </div>
          <div className='text-[11px] text-muted-foreground'>
            {t(
              'Toggle instant protections or click a module to configure',
              '开关即时生效，点击具体模块进入详细配置'
            )}
          </div>
        </div>

        {/* Section 1: Instant Switches */}
        <div className='space-y-1 border-b border-border/60 p-2'>
          <div className='flex items-center justify-between rounded-md px-2 py-1.5 hover:bg-muted/40'>
            <div className='flex items-center gap-2 text-xs'>
              <span
                className={`size-1.5 rounded-full ${
                  site.deceive_enabled
                    ? 'bg-amber-500'
                    : 'bg-muted-foreground/35'
                }`}
              />
              <span>{t('Anti-AI Deception', '反AI欺骗与蜜罐')}</span>
            </div>
            <Switch
              checked={site.deceive_enabled}
              disabled={busyKey === `${site.id}:deceive`}
              onCheckedChange={onToggleDeceive}
            />
          </div>

          <div className='flex items-center justify-between rounded-md px-2 py-1.5 hover:bg-muted/40'>
            <div className='flex items-center gap-2 text-xs'>
              <span
                className={`size-1.5 rounded-full ${
                  site.sso_enabled ? 'bg-violet-500' : 'bg-muted-foreground/35'
                }`}
              />
              <span>{t('Unified SSO', '统一身份认证 (SSO)')}</span>
            </div>
            <Switch
              checked={Boolean(site.sso_enabled)}
              disabled={busyKey === `${site.id}:sso`}
              onCheckedChange={onToggleSso}
            />
          </div>

          <div className='flex items-center justify-between rounded-md px-2 py-1.5 hover:bg-muted/40'>
            <div className='flex items-center gap-2 text-xs'>
              <span
                className={`size-1.5 rounded-full ${
                  site.maintenance_mode
                    ? 'bg-destructive'
                    : 'bg-muted-foreground/35'
                }`}
              />
              <span
                className={
                  site.maintenance_mode
                    ? 'font-medium text-destructive'
                    : undefined
                }
              >
                {t('Maintenance Mode (503)', '维护模式（返回 503）')}
              </span>
            </div>
            <Switch
              checked={Boolean(site.maintenance_mode)}
              disabled={busyKey === `${site.id}:maint`}
              onCheckedChange={onToggleMaintenance}
            />
          </div>
        </div>

        {/* Section 2: Configurable Gates & VIP Modules */}
        <div className='p-2'>
          {configRows.map((row) => (
            <button
              key={row.key}
              type='button'
              onClick={row.onClick}
              className='flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-xs transition-colors hover:bg-muted/50'
            >
              <span className='flex items-center gap-2'>
                <span
                  className={`size-1.5 rounded-full ${
                    row.active ? row.dotClass : 'bg-muted-foreground/35'
                  }`}
                />
                <span className={row.active ? 'font-medium text-foreground' : 'text-muted-foreground'}>
                  {row.label}
                </span>
              </span>
              <span className='flex items-center gap-1.5'>
                {row.active ? (
                  <Badge
                    variant='secondary'
                    className='h-5 rounded px-1.5 font-mono text-[10px] font-normal'
                  >
                    {row.detail ?? t('On', '已开')}
                  </Badge>
                ) : (
                  <span className='text-[11px] text-muted-foreground/70'>
                    {t('Off', '未开')}
                  </span>
                )}
                <ChevronRight className='size-3.5 text-muted-foreground/60' />
              </span>
            </button>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  )
}
