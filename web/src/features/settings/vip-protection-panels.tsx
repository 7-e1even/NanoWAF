import { useCallback, useEffect, useState } from 'react'
import {
  BellRing,
  Code2,
  Eye,
  Fingerprint,
  Globe2,
  Plus,
  RefreshCw,
  Send,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  AlertChannel,
  AlertConfig,
  CustomErrorPagesConfig,
  IpFeedGroup,
  Ja4BlacklistEntry,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, makeId } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'

const CHANNEL_KIND_LABEL: Record<
  AlertChannel['kind'],
  { en: string; zh: string }
> = {
  dingtalk: { en: 'DingTalk', zh: '钉钉机器人' },
  feishu: { en: 'Feishu', zh: '飞书机器人' },
  wecom: { en: 'WeCom', zh: '企业微信' },
  discord: { en: 'Discord', zh: 'Discord Webhook' },
  telegram: { en: 'Telegram', zh: 'Telegram 机器人' },
  email: { en: 'Email (SMTP)', zh: '邮件 (SMTP)' },
  webhook: { en: 'Webhook', zh: '通用 Webhook' },
  syslog: { en: 'Syslog (UDP)', zh: 'Syslog (UDP)' },
}

const PAGE_SCENES: {
  key: keyof Omit<CustomErrorPagesConfig, 'accent_color'>
  labelEn: string
  labelZh: string
  code: string
}[] = [
  {
    key: 'block_403_html',
    labelEn: 'Attack Blocked',
    labelZh: '攻击拦截',
    code: '403',
  },
  {
    key: 'rate_limit_429_html',
    labelEn: 'Rate Limited',
    labelZh: '频率限制',
    code: '429',
  },
  {
    key: 'maintenance_503_html',
    labelEn: 'Maintenance',
    labelZh: '应用维护',
    code: '503',
  },
  {
    key: 'waiting_room_465_html',
    labelEn: 'Waiting Room',
    labelZh: '等候室',
    code: '465',
  },
  {
    key: 'auth_467_html',
    labelEn: 'Authentication',
    labelZh: '身份认证',
    code: '467',
  },
  {
    key: 'captcha_468_html',
    labelEn: 'CAPTCHA',
    labelZh: '人机验证',
    code: '468',
  },
]

export function VipProtectionPanels() {
  const { t, isZh } = useI18n()
  const getChannelLabel = (kind: AlertChannel['kind']) => {
    const entry = CHANNEL_KIND_LABEL[kind]
    return entry ? t(entry.en, entry.zh) : kind
  }
  // --- Alerts ---
  const [alerts, setAlerts] = useState<AlertConfig>({
    enabled: false,
    cooldown_secs: 60,
    on_high_attack: true,
    on_tamper: true,
    on_cc_ban: true,
    on_honeypot: true,
    channels: [],
  })
  const [savingAlerts, setSavingAlerts] = useState(false)
  const [testingChId, setTestingChId] = useState<string | null>(null)
  const [newCh, setNewCh] = useState<{
    name: string
    kind: AlertChannel['kind']
    endpoint: string
    secret: string
  }>({ name: '', kind: 'dingtalk', endpoint: '', secret: '' })

  // --- JA4 Blacklist ---
  const [ja4Rules, setJa4Rules] = useState<Ja4BlacklistEntry[]>([])
  const [newJa4, setNewJa4] = useState({
    ja4: '',
    label: '',
    action: 'block' as Ja4BlacklistEntry['action'],
  })

  // --- IP Feed Groups ---
  const [ipGroups, setIpGroups] = useState<IpFeedGroup[]>([])
  const [syncingGroupId, setSyncingGroupId] = useState<string | null>(null)
  const [newGroup, setNewGroup] = useState({
    name: '',
    list_type: 'deny' as 'deny' | 'allow',
    source_url: '',
    cidrs_text: '',
    comment: '',
  })

  // --- Custom HTML Error Pages ---
  const [errorPages, setErrorPages] = useState<CustomErrorPagesConfig>({
    accent_color: '#ea580c',
    block_403_html: '',
    rate_limit_429_html: '',
    maintenance_503_html: '',
    captcha_468_html: '',
    waiting_room_465_html: '',
    auth_467_html: '',
  })
  const [savingPages, setSavingPages] = useState(false)
  const [previewHtml, setPreviewHtml] = useState<string | null>(null)

  const loadAll = useCallback(async () => {
    try {
      const [al, ja4, ipg, ep] = await Promise.all([
        api.getAlerts(),
        api.getJa4Rules(),
        api.getIpGroups(),
        api.getErrorPages(),
      ])
      setAlerts(al)
      setJa4Rules(ja4.rules || [])
      setIpGroups(ipg.groups || [])
      setErrorPages(ep)
    } catch {
      // Non-fatal on initial load
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  // --- Alert Handlers ---
  const handleSaveAlerts = async (next: AlertConfig) => {
    setSavingAlerts(true)
    try {
      const res = await api.updateAlerts(next)
      setAlerts(res.alerts)
      toast.success(t('Alert policy saved', '告警通知策略已保存'))
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSavingAlerts(false)
    }
  }

  const handleAddChannel = () => {
    if (!newCh.endpoint.trim()) {
      toast.error(
        t(
          'Enter a Webhook URL or Syslog server address',
          '请填写 Webhook 地址或 Syslog 服务器地址'
        )
      )
      return
    }
    const ch: AlertChannel = {
      id: makeId('alert'),
      name: newCh.name.trim() || getChannelLabel(newCh.kind),
      kind: newCh.kind,
      enabled: true,
      endpoint: newCh.endpoint.trim(),
      secret: newCh.secret.trim() || null,
    }
    const next = { ...alerts, channels: [...alerts.channels, ch] }
    setNewCh({ name: '', kind: newCh.kind, endpoint: '', secret: '' })
    handleSaveAlerts(next)
  }

  const handleTestChannel = async (ch: AlertChannel) => {
    setTestingChId(ch.id)
    try {
      const res = await api.testAlert(ch)
      toast.success(
        t(
          `Test alert sent: ${res.message || 'OK'}`,
          `测试告警发送成功：${res.message || 'OK'}`
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to send test alert', '发送失败')
      )
    } finally {
      setTestingChId(null)
    }
  }

  // --- JA4 Handlers ---
  const handleAddJa4 = async () => {
    if (!newJa4.ja4.trim()) {
      toast.error(
        t(
          'Enter a full JA4 fingerprint or prefix',
          '请输入 JA4 指纹字符串（支持完整指纹或前缀）'
        )
      )
      return
    }
    try {
      await api.upsertJa4Rule({
        id: makeId('ja4'),
        ja4: newJa4.ja4.trim(),
        label: newJa4.label.trim() || newJa4.ja4.trim(),
        action: newJa4.action,
        enabled: true,
        created_at: new Date().toISOString(),
      })
      toast.success(t('JA4 fingerprint rule added', '已添加恶意 JA4 指纹规则'))
      setNewJa4({ ja4: '', label: '', action: 'block' })
      const res = await api.getJa4Rules()
      setJa4Rules(res.rules || [])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to add rule', '添加失败')
      )
    }
  }

  // --- IP Group Handlers ---
  const handleAddIpGroup = async () => {
    if (!newGroup.name.trim()) {
      toast.error(t('Enter an IP group name', '请填写 IP 组名称'))
      return
    }
    const cidrs = newGroup.cidrs_text
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    try {
      await api.upsertIpGroup({
        id: makeId('ipg'),
        name: newGroup.name.trim(),
        list_type: newGroup.list_type,
        source_url: newGroup.source_url.trim() || null,
        enabled: true,
        updated_at: new Date().toISOString(),
        comment: newGroup.comment.trim(),
        cidrs,
      })
      toast.success(
        t(
          `IP feed group "${newGroup.name.trim()}" created`,
          `已创建 IP 情报组「${newGroup.name.trim()}」`
        )
      )
      setNewGroup({
        name: '',
        list_type: 'deny',
        source_url: '',
        cidrs_text: '',
        comment: '',
      })
      const res = await api.getIpGroups()
      setIpGroups(res.groups || [])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to create IP group', '创建失败')
      )
    }
  }

  const handleSyncGroup = async (id: string) => {
    setSyncingGroupId(id)
    try {
      const res = await api.syncIpGroup(id)
      toast.success(
        t(
          `Synced ${res.synced_count} valid IP/CIDR entries`,
          `同步成功，共拉取 ${res.synced_count} 条有效 IP / CIDR`
        )
      )
      const list = await api.getIpGroups()
      setIpGroups(list.groups || [])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to sync IP feed', '拉取同步失败')
      )
    } finally {
      setSyncingGroupId(null)
    }
  }

  // --- Error Pages Handlers ---
  const handleSaveErrorPages = async () => {
    setSavingPages(true)
    try {
      const res = await api.updateErrorPages(errorPages)
      setErrorPages(res.error_pages)
      toast.success(
        t('Custom error pages saved', '自定义拦截与提示页面模板已保存')
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save error pages', '保存失败')
      )
    } finally {
      setSavingPages(false)
    }
  }

  return (
    <div className='space-y-5'>
      {/* 1. Real-Time Alerting (DingTalk / Feishu / WeCom / Webhook / Syslog) */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader className='flex flex-row items-center justify-between gap-4'>
          <div>
            <CardTitle className='flex items-center gap-2 text-base'>
              <BellRing className='size-4 text-muted-foreground' />
              {t('Alert Channels & Syslog', '实时告警通知与 Syslog 推送')}
            </CardTitle>
            <CardDescription>
              {t(
                'Send real-time alerts via DingTalk, Feishu, WeCom, generic webhooks, or RFC 5424 Syslog (UDP) with storm cooldown',
                '支持钉钉、飞书、企业微信、通用 Webhook 及 RFC 5424 Syslog UDP 实时告警推送与防风暴冷却'
              )}
            </CardDescription>
          </div>
          <Switch
            checked={alerts.enabled}
            onCheckedChange={(v) => setAlerts({ ...alerts, enabled: v })}
          />
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='grid gap-3 sm:grid-cols-2 lg:grid-cols-5'>
            <label className='flex items-center justify-between rounded-lg border px-3 py-2 text-xs'>
              <span>{t('High-Risk Attacks', '高危攻击拦截')}</span>
              <Switch
                checked={alerts.on_high_attack}
                onCheckedChange={(v) =>
                  setAlerts({ ...alerts, on_high_attack: v })
                }
              />
            </label>
            <label className='flex items-center justify-between rounded-lg border px-3 py-2 text-xs'>
              <span>{t('Anti-Tamper Alerts', '网页防篡改告警')}</span>
              <Switch
                checked={alerts.on_tamper}
                onCheckedChange={(v) => setAlerts({ ...alerts, on_tamper: v })}
              />
            </label>
            <label className='flex items-center justify-between rounded-lg border px-3 py-2 text-xs'>
              <span>{t('Rate Limit Bans', 'CC 频率封禁')}</span>
              <Switch
                checked={alerts.on_cc_ban}
                onCheckedChange={(v) => setAlerts({ ...alerts, on_cc_ban: v })}
              />
            </label>
            <label className='flex items-center justify-between rounded-lg border px-3 py-2 text-xs'>
              <span>{t('Honeypot Hits', '蜜罐陷阱命中')}</span>
              <Switch
                checked={alerts.on_honeypot}
                onCheckedChange={(v) =>
                  setAlerts({ ...alerts, on_honeypot: v })
                }
              />
            </label>
            <div className='flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs'>
              <span className='shrink-0 text-muted-foreground'>
                {t('Cooldown (s)', '冷却(秒)')}
              </span>
              <Input
                type='number'
                min={5}
                value={alerts.cooldown_secs}
                onChange={(e) =>
                  setAlerts({
                    ...alerts,
                    cooldown_secs: Number(e.target.value) || 60,
                  })
                }
                className='h-7 text-xs'
              />
            </div>
          </div>

          <div className='grid gap-2 rounded-lg border bg-muted/20 p-3 sm:grid-cols-12'>
            <Select
              value={newCh.kind}
              onValueChange={(v) =>
                setNewCh({ ...newCh, kind: v as AlertChannel['kind'] })
              }
            >
              <SelectTrigger className='h-8 text-xs sm:col-span-2'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='dingtalk'>
                  {t('DingTalk', '钉钉机器人')}
                </SelectItem>
                <SelectItem value='feishu'>
                  {t('Feishu', '飞书机器人')}
                </SelectItem>
                <SelectItem value='wecom'>{t('WeCom', '企业微信')}</SelectItem>
                <SelectItem value='discord'>Discord</SelectItem>
                <SelectItem value='telegram'>Telegram</SelectItem>
                <SelectItem value='email'>{t('Email (SMTP)', '邮件 (SMTP)')}</SelectItem>
                <SelectItem value='webhook'>
                  {t('Webhook', '通用 Webhook')}
                </SelectItem>
                <SelectItem value='syslog'>Syslog (UDP)</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={newCh.name}
              onChange={(e) => setNewCh({ ...newCh, name: e.target.value })}
              placeholder={t('Channel name', '通道名称')}
              className='h-8 text-xs sm:col-span-2'
            />
            <Input
              value={newCh.endpoint}
              onChange={(e) => setNewCh({ ...newCh, endpoint: e.target.value })}
              placeholder={
                newCh.kind === 'syslog'
                  ? t(
                      'Syslog address, e.g. 10.0.0.5:514',
                      'Syslog 地址，如 10.0.0.5:514'
                    )
                  : 'Webhook URL (https://...)'
              }
              className='h-8 font-mono text-xs sm:col-span-4'
            />
            <Input
              value={newCh.secret}
              onChange={(e) => setNewCh({ ...newCh, secret: e.target.value })}
              placeholder={t(
                'Signing secret / Bearer token (optional)',
                '加签密钥 / Bearer Token（可选）'
              )}
              className='h-8 font-mono text-xs sm:col-span-2'
            />
            <Button
              type='button'
              size='sm'
              className='h-8 text-xs sm:col-span-2'
              onClick={handleAddChannel}
            >
              <Plus className='size-3.5' />
              {t('Add Channel', '添加通道')}
            </Button>
          </div>

          {alerts.channels.length > 0 && (
            <div className='divide-y rounded-lg border'>
              {alerts.channels.map((ch) => (
                <div
                  key={ch.id}
                  className='flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs'
                >
                  <div className='flex min-w-0 items-center gap-2.5'>
                    <Switch
                      checked={ch.enabled}
                      onCheckedChange={(v) => {
                        const next = {
                          ...alerts,
                          channels: alerts.channels.map((c) =>
                            c.id === ch.id ? { ...c, enabled: v } : c
                          ),
                        }
                        handleSaveAlerts(next)
                      }}
                    />
                    <Badge variant='outline'>{getChannelLabel(ch.kind)}</Badge>
                    <span className='font-medium'>{ch.name}</span>
                    <span className='max-w-md truncate font-mono text-muted-foreground'>
                      {ch.endpoint}
                    </span>
                  </div>
                  <div className='flex items-center gap-1'>
                    <Button
                      type='button'
                      variant='outline'
                      size='sm'
                      className='h-7 gap-1 text-xs'
                      disabled={testingChId === ch.id}
                      onClick={() => handleTestChannel(ch)}
                    >
                      <Send className='size-3' />
                      {testingChId === ch.id
                        ? t('Sending...', '发送中...')
                        : t('Send Test', '发送测试')}
                    </Button>
                    <Button
                      type='button'
                      variant='ghost'
                      size='icon'
                      className='size-7 text-muted-foreground hover:text-destructive'
                      onClick={() =>
                        handleSaveAlerts({
                          ...alerts,
                          channels: alerts.channels.filter(
                            (c) => c.id !== ch.id
                          ),
                        })
                      }
                    >
                      <Trash2 className='size-3.5' />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
        <CardFooter className='justify-end border-t pt-4'>
          <Button
            size='sm'
            disabled={savingAlerts}
            onClick={() => handleSaveAlerts(alerts)}
          >
            {savingAlerts
              ? t('Saving...', '保存中...')
              : t('Save Alert Policy', '保存告警策略')}
          </Button>
        </CardFooter>
      </Card>

      {/* 2. Malicious JA4 TLS Fingerprint Blacklist */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Fingerprint className='size-4 text-muted-foreground' />
            {t(
              `JA4 Fingerprint Denylist (${ja4Rules.length})`,
              `恶意 JA4 指纹库（共 ${ja4Rules.length} 条）`
            )}
          </CardTitle>
          <CardDescription>
            {t(
              'Detect C2 frameworks, scanners, and malicious bots at the TLS handshake layer using JA4 fingerprints',
              '在 TLS 握手层基于 JA4 指纹识别 C2 框架、扫描器与恶意爬虫，支持在线增删改与动作定制'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='grid gap-2 sm:grid-cols-12'>
            <Input
              value={newJa4.ja4}
              onChange={(e) => setNewJa4({ ...newJa4, ja4: e.target.value })}
              placeholder={t(
                'JA4 fingerprint or prefix, e.g. t13d190900_9dc949149365_...',
                'JA4 指纹或前缀，如 t13d190900_9dc949149365_...'
              )}
              className='h-8 font-mono text-xs sm:col-span-5'
            />
            <Input
              value={newJa4.label}
              onChange={(e) => setNewJa4({ ...newJa4, label: e.target.value })}
              placeholder={t(
                'Description (e.g. Sliver / custom scraper)',
                '指纹说明（如 Sliver / 自定义爬虫）'
              )}
              className='h-8 text-xs sm:col-span-3'
            />
            <Select
              value={newJa4.action}
              onValueChange={(v) =>
                setNewJa4({
                  ...newJa4,
                  action: v as Ja4BlacklistEntry['action'],
                })
              }
            >
              <SelectTrigger className='h-8 text-xs sm:col-span-2'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='block'>{t('Block', '硬阻断')}</SelectItem>
                <SelectItem value='challenge'>
                  {t('CAPTCHA', '人机验证')}
                </SelectItem>
                <SelectItem value='deceive'>
                  {t('Deceive', '反AI欺骗')}
                </SelectItem>
                <SelectItem value='monitor'>
                  {t('Monitor', '仅观察')}
                </SelectItem>
              </SelectContent>
            </Select>
            <Button
              type='button'
              size='sm'
              className='h-8 text-xs sm:col-span-2'
              onClick={handleAddJa4}
            >
              <Plus className='size-3.5' />
              {t('Add Rule', '添加指纹')}
            </Button>
          </div>

          <div className='overflow-hidden rounded-lg border'>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className='w-16 ps-4'>
                    {t('Enabled', '启用')}
                  </TableHead>
                  <TableHead>{t('JA4 Fingerprint', 'JA4 指纹')}</TableHead>
                  <TableHead>{t('Description', '说明')}</TableHead>
                  <TableHead>{t('Action', '动作')}</TableHead>
                  <TableHead className='pe-4 text-right'>
                    {t('Actions', '操作')}
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ja4Rules.map((r) => (
                  <TableRow
                    key={r.id}
                    className={!r.enabled ? 'opacity-60' : undefined}
                  >
                    <TableCell className='ps-4'>
                      <Switch
                        checked={r.enabled}
                        onCheckedChange={async (v) => {
                          await api.toggleJa4Rule(r.id, v)
                          setJa4Rules((prev) =>
                            prev.map((x) =>
                              x.id === r.id ? { ...x, enabled: v } : x
                            )
                          )
                          toast.success(
                            t(
                              `JA4 rule ${v ? 'enabled' : 'disabled'}`,
                              `指纹规则已${v ? '启用' : '停用'}`
                            )
                          )
                        }}
                      />
                    </TableCell>
                    <TableCell className='font-mono text-xs'>{r.ja4}</TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {r.label}
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline' className='font-mono text-[11px]'>
                        {r.action}
                      </Badge>
                    </TableCell>
                    <TableCell className='pe-4 text-right'>
                      <Button
                        type='button'
                        variant='ghost'
                        size='icon'
                        className='size-7 text-muted-foreground hover:text-destructive'
                        onClick={async () => {
                          await api.deleteJa4Rule(r.id)
                          setJa4Rules((prev) =>
                            prev.filter((x) => x.id !== r.id)
                          )
                          toast.success(
                            t('JA4 fingerprint rule deleted', '已删除 JA4 指纹规则')
                          )
                        }}
                      >
                        <Trash2 className='size-3.5' />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* 3. Subscribable IP Intelligence Groups */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Globe2 className='size-4 text-muted-foreground' />
            {t(
              `IP Intelligence Feeds (${ipGroups.length})`,
              `IP 情报组与远程订阅（共 ${ipGroups.length} 个组）`
            )}
          </CardTitle>
          <CardDescription>
            {t(
              'Manage bulk threat denylists or office/crawler allowlists with one-click sync from remote plain-text IP/CIDR URLs',
              '批量管理威胁情报黑名单或办公网/爬虫白名单，支持配置远程纯文本 IP/CIDR 订阅链接一键拉取同步'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='space-y-2.5 rounded-lg border bg-muted/20 p-3'>
            <div className='grid gap-2 sm:grid-cols-12'>
              <Input
                value={newGroup.name}
                onChange={(e) =>
                  setNewGroup({ ...newGroup, name: e.target.value })
                }
                placeholder={t(
                  'Group name (e.g. Malicious Scanner Feed)',
                  'IP 组名称（如 恶意扫描 IP 情报）'
                )}
                className='h-8 text-xs sm:col-span-3'
              />
              <Select
                value={newGroup.list_type}
                onValueChange={(v) =>
                  setNewGroup({
                    ...newGroup,
                    list_type: v as 'deny' | 'allow',
                  })
                }
              >
                <SelectTrigger className='h-8 text-xs sm:col-span-2'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='deny'>
                    {t('Denylist (Block)', '黑名单组 (拦截)')}
                  </SelectItem>
                  <SelectItem value='allow'>
                    {t('Allowlist (Bypass)', '白名单组 (放行)')}
                  </SelectItem>
                </SelectContent>
              </Select>
              <Input
                value={newGroup.source_url}
                onChange={(e) =>
                  setNewGroup({ ...newGroup, source_url: e.target.value })
                }
                placeholder={t(
                  'Optional: remote IP feed URL (one IP/CIDR per line)',
                  '可选：远程 IP 列表订阅 URL（每行一个 IP/CIDR）'
                )}
                className='h-8 font-mono text-xs sm:col-span-5'
              />
              <Button
                type='button'
                size='sm'
                className='h-8 text-xs sm:col-span-2'
                onClick={handleAddIpGroup}
              >
                <Plus className='size-3.5' />
                {t('Add Group', '添加 IP 组')}
              </Button>
            </div>
            <Textarea
              rows={2}
              value={newGroup.cidrs_text}
              onChange={(e) =>
                setNewGroup({ ...newGroup, cidrs_text: e.target.value })
              }
              placeholder={t(
                'Optional: paste IPs or CIDRs (newline or comma separated), e.g. 203.0.113.0/24, 198.51.100.10',
                '可选：直接粘贴多条 IP 或 CIDR（换行或逗号分隔），如 203.0.113.0/24, 198.51.100.10'
              )}
              className='font-mono text-xs'
            />
          </div>

          {ipGroups.length > 0 && (
            <div className='divide-y rounded-lg border'>
              {ipGroups.map((g) => (
                <div
                  key={g.id}
                  className='flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs'
                >
                  <div className='min-w-0 space-y-0.5'>
                    <div className='flex items-center gap-2'>
                      <span className='font-medium'>{g.name}</span>
                      <Badge
                        variant={
                          g.list_type === 'deny' ? 'destructive' : 'secondary'
                        }
                      >
                        {g.list_type === 'deny'
                          ? t('Denylist', '黑名单')
                          : t('Allowlist', '白名单')}{' '}
                        ·{' '}
                        {t(
                          `${g.cidrs.length} ${g.cidrs.length === 1 ? 'entry' : 'entries'}`,
                          `${g.cidrs.length} 条`
                        )}
                      </Badge>
                      <span className='text-[11px] text-muted-foreground'>
                        {t('Updated', '更新于')}{' '}
                        {formatDateTimeFull(g.updated_at)}
                      </span>
                    </div>
                    {g.source_url && (
                      <div className='truncate font-mono text-[11px] text-muted-foreground'>
                        {t('Feed URL:', '订阅源：')} {g.source_url}
                      </div>
                    )}
                  </div>
                  <div className='flex items-center gap-1'>
                    {g.source_url && (
                      <Button
                        type='button'
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 text-xs'
                        disabled={syncingGroupId === g.id}
                        onClick={() => handleSyncGroup(g.id)}
                      >
                        <RefreshCw
                          className={`size-3 ${syncingGroupId === g.id ? 'animate-spin' : ''}`}
                        />
                        {t('Sync Feed', '同步订阅')}
                      </Button>
                    )}
                    <Button
                      type='button'
                      variant='ghost'
                      size='icon'
                      className='size-7 text-muted-foreground hover:text-destructive'
                      onClick={async () => {
                        await api.deleteIpGroup(g.id)
                        setIpGroups((prev) => prev.filter((x) => x.id !== g.id))
                        toast.success(
                          t(
                            `IP group "${g.name}" deleted`,
                            `已删除 IP 组「${g.name}」`
                          )
                        )
                      }}
                    >
                      <Trash2 className='size-3.5' />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 4. White-Label Custom HTML Error & Gate Pages */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Code2 className='size-4 text-muted-foreground' />
            {t('Custom Error Pages', '自定义拦截与提示页面 HTML（去品牌白标）')}
          </CardTitle>
          <CardDescription>
            {t(
              'Customize HTML responses for each security gate (leave blank to use built-in pages). Supported placeholders: ',
              '为各防护场景定制专属 HTML 页面（留空则使用内置页面），支持占位符 '
            )}
            <code>{'{{site_name}}'}</code>
            {t(', ', '、')}
            <code>{'{{request_id}}'}</code>
            {t(', ', '、')}
            <code>{'{{reason}}'}</code>
            {t(', ', '、')}
            <code>{'{{client_ip}}'}</code>
            {t(', ', '、')}
            <code>{'{{accent_color}}'}</code>
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='flex items-center gap-3'>
            <Label className='text-xs'>{t('Accent Color', '品牌强调色')}</Label>
            <Input
              type='color'
              value={errorPages.accent_color || '#ea580c'}
              onChange={(e) =>
                setErrorPages({ ...errorPages, accent_color: e.target.value })
              }
              className='h-8 w-12 cursor-pointer p-1'
            />
            <Input
              value={errorPages.accent_color}
              onChange={(e) =>
                setErrorPages({ ...errorPages, accent_color: e.target.value })
              }
              className='h-8 w-28 font-mono text-xs'
            />
          </div>

          <Tabs defaultValue='block_403_html' className='space-y-3'>
            <TabsList className='flex flex-wrap'>
              {PAGE_SCENES.map((s) => (
                <TabsTrigger key={s.key} value={s.key} className='text-xs'>
                  {t(s.labelEn, s.labelZh)} ({s.code})
                </TabsTrigger>
              ))}
            </TabsList>

            {PAGE_SCENES.map((s) => {
              const sceneLabel = t(s.labelEn, s.labelZh)
              return (
                <TabsContent key={s.key} value={s.key} className='space-y-2'>
                  <div className='flex items-center justify-between'>
                    <span className='text-xs text-muted-foreground'>
                      {t(
                        `${s.labelEn} (HTTP ${s.code}) Custom HTML`,
                        `${s.labelZh}（HTTP ${s.code}）自定义 HTML`
                      )}
                    </span>
                    <div className='flex items-center gap-2'>
                      <Button
                        type='button'
                        variant='outline'
                        size='sm'
                        className='h-7 text-xs'
                        onClick={() =>
                          setErrorPages({
                            ...errorPages,
                            [s.key]: isZh
                              ? `<!doctype html>\n<html lang="zh-CN">\n<head><meta charset="utf-8"><title>${sceneLabel} · {{site_name}}</title></head>\n<body style="font-family:system-ui;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#f6f7f9">\n  <div style="background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:32px;max-width:460px;text-align:center">\n    <h1 style="color:{{accent_color}};margin-top:0">${sceneLabel} (${s.code})</h1>\n    <p style="color:#52525b">访问 {{site_name}} 的请求已被安全策略处理。</p>\n    <p style="font-size:12px;color:#a1a1aa">事件编号: {{request_id}} · IP: {{client_ip}}</p>\n  </div>\n</body>\n</html>`
                              : `<!doctype html>\n<html lang="en">\n<head><meta charset="utf-8"><title>${sceneLabel} · {{site_name}}</title></head>\n<body style="font-family:system-ui;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#f6f7f9">\n  <div style="background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:32px;max-width:460px;text-align:center">\n    <h1 style="color:{{accent_color}};margin-top:0">${sceneLabel} (${s.code})</h1>\n    <p style="color:#52525b">Your request to {{site_name}} was handled by the security policy.</p>\n    <p style="font-size:12px;color:#a1a1aa">Request ID: {{request_id}} · IP: {{client_ip}}</p>\n  </div>\n</body>\n</html>`,
                          })
                        }
                      >
                        {t('Insert Template', '填入示例模板')}
                      </Button>
                      <Button
                        type='button'
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 text-xs'
                        disabled={!errorPages[s.key]?.trim()}
                        onClick={() =>
                          setPreviewHtml(
                            errorPages[s.key]
                              .replace(/\{\{site_name\}\}/g, 'demo.example.com')
                              .replace(
                                /\{\{request_id\}\}/g,
                                'req-preview-8842'
                              )
                              .replace(/\{\{reason\}\}/g, 'SQLI-AST-BLOCK')
                              .replace(/\{\{client_ip\}\}/g, '203.0.113.42')
                              .replace(
                                /\{\{accent_color\}\}/g,
                                errorPages.accent_color || '#ea580c'
                              )
                          )
                        }
                      >
                        <Eye className='size-3' />
                        {t('Preview', '预览')}
                      </Button>
                    </div>
                  </div>
                  <Textarea
                    rows={8}
                    value={errorPages[s.key]}
                    onChange={(e) =>
                      setErrorPages({ ...errorPages, [s.key]: e.target.value })
                    }
                    placeholder={t(
                      'Leave blank to use the built-in page; enter full HTML to customize this response',
                      '留空则使用内置页面；填入完整 HTML 即可替换对应拦截/提示页'
                    )}
                    className='font-mono text-xs'
                  />
                </TabsContent>
              )
            })}
          </Tabs>
        </CardContent>
        <CardFooter className='justify-end border-t pt-4'>
          <Button
            size='sm'
            disabled={savingPages}
            onClick={handleSaveErrorPages}
          >
            {savingPages
              ? t('Saving...', '保存中...')
              : t('Save Templates', '保存页面模板')}
          </Button>
        </CardFooter>
      </Card>

      <Dialog
        open={Boolean(previewHtml)}
        onOpenChange={(o) => !o && setPreviewHtml(null)}
      >
        <DialogContent className='sm:max-w-3xl'>
          <DialogHeader>
            <DialogTitle>
              {t('Custom Error Page Preview', '自定义页面实时预览')}
            </DialogTitle>
          </DialogHeader>
          {previewHtml && (
            <iframe
              title='Custom Error Page Preview'
              srcDoc={previewHtml}
              sandbox=''
              className='h-[460px] w-full rounded-lg border bg-white'
            />
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}
