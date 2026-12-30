import { useCallback, useEffect, useState } from 'react'
import {
  Bot,
  Database,
  Download,
  Globe2,
  KeyRound,
  Network,
  Plus,
  RefreshCw,
  Rss,
  Shield,
  Trash2,
  Users,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  AccessLogEntry,
  AiConfig,
  AuditLogEntry,
  ChallengeLogEntry,
  ClusterConfig,
  ConsoleUserItem,
  DnsProviderConfig,
  GeoDbStatus,
  GeoInfo,
  RuleSubscription,
  SlaveNodeStatus,
  StorageConfig,
  StorageStats,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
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
import { CopyButton } from '@/components/copy-button'
import { SoftwareUpdateCard } from '@/components/upgrade-button'

// ---------------------------------------------------------------------------
// 1. DNS-01 Provider Manager (Cloudflare / Aliyun / DNSPod)
// ---------------------------------------------------------------------------

export function DnsProvidersPanel() {
  const { t } = useI18n()
  const [providers, setProviders] = useState<DnsProviderConfig[]>([])
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<'cloudflare' | 'aliyun' | 'dnspod'>('cloudflare')
  const [apiToken, setApiToken] = useState('')
  const [akId, setAkId] = useState('')
  const [akSecret, setAkSecret] = useState('')
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.getDnsProviders()
      setProviders(res.providers || [])
    } catch {
      // non-fatal
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim()) {
      toast.error(t('Provider name is required', '请填写服务商名称'))
      return
    }
    setSaving(true)
    try {
      await api.upsertDnsProvider({
        id: '',
        name: name.trim(),
        provider,
        api_token: apiToken.trim(),
        access_key_id: akId.trim(),
        access_key_secret: akSecret.trim(),
        comment: '',
        created_at: '',
      })
      toast.success(t('DNS provider saved', 'DNS 服务商凭证已保存'))
      setName('')
      setApiToken('')
      setAkId('')
      setAkSecret('')
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to save', '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card className='rounded-xl border-border/70 shadow-2xs'>
      <CardHeader>
        <CardTitle className='text-base'>
          {t('DNS-01 Providers (Wildcard ACME)', 'DNS-01 解析服务商（泛域名自动签发）')}
        </CardTitle>
        <CardDescription>
          {t(
            'Configure Cloudflare, Alibaba Cloud DNS, or Tencent Cloud DNSPod API credentials for wildcard Let’s Encrypt automation.',
            '配置 Cloudflare / 阿里云 DNS / 腾讯云 DNSPod 凭证，实现 *.example.com 泛域名自动签发与续期'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className='space-y-4'>
        <form onSubmit={handleAdd} className='grid gap-2 sm:grid-cols-12'>
          <Select
            value={provider}
            onValueChange={(v) => setProvider(v as 'cloudflare' | 'aliyun' | 'dnspod')}
          >
            <SelectTrigger className='h-8 text-xs sm:col-span-2'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='cloudflare'>Cloudflare</SelectItem>
              <SelectItem value='aliyun'>{t('Aliyun DNS', '阿里云 DNS')}</SelectItem>
              <SelectItem value='dnspod'>{t('Tencent DNSPod', '腾讯云 DNSPod')}</SelectItem>
            </SelectContent>
          </Select>
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('Label (e.g. Prod CF)', '名称（如生产 CF）')}
            className='h-8 text-xs sm:col-span-2'
          />
          {provider === 'cloudflare' ? (
            <Input
              type='password'
              value={apiToken}
              onChange={(e) => setApiToken(e.target.value)}
              placeholder='Cloudflare API Token (Zone:DNS:Edit)'
              className='h-8 font-mono text-xs sm:col-span-6'
            />
          ) : (
            <>
              <Input
                value={akId}
                onChange={(e) => setAkId(e.target.value)}
                placeholder='AccessKey ID / SecretId'
                className='h-8 font-mono text-xs sm:col-span-3'
              />
              <Input
                type='password'
                value={akSecret}
                onChange={(e) => setAkSecret(e.target.value)}
                placeholder='AccessKey Secret / SecretKey'
                className='h-8 font-mono text-xs sm:col-span-3'
              />
            </>
          )}
          <Button type='submit' size='sm' className='h-8 text-xs sm:col-span-2' disabled={saving}>
            <Plus className='size-3.5' />
            {t('Add', '添加')}
          </Button>
        </form>

        {providers.length > 0 && (
          <div className='divide-y rounded-lg border text-xs'>
            {providers.map((p) => (
              <div key={p.id} className='flex items-center justify-between px-3 py-2'>
                <div className='flex items-center gap-2'>
                  <Badge variant='secondary' className='uppercase text-[10px]'>
                    {p.provider}
                  </Badge>
                  <span className='font-medium'>{p.name}</span>
                  <span className='font-mono text-muted-foreground'>{p.id}</span>
                </div>
                <Button
                  variant='ghost'
                  size='icon'
                  className='size-7 text-muted-foreground hover:text-destructive'
                  onClick={async () => {
                    await api.deleteDnsProvider(p.id)
                    toast.success(t('DNS provider removed', '已删除 DNS 服务商'))
                    load()
                  }}
                >
                  <Trash2 className='size-3.5' />
                </Button>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

// ---------------------------------------------------------------------------
// 2. GeoIP / ASN Database & Rule Subscriptions Panel
// ---------------------------------------------------------------------------

export function GeoAndSubscriptionsPanel() {
  const { t } = useI18n()
  const [geoStatus, setGeoStatus] = useState<GeoDbStatus | null>(null)
  const [cityPath, setCityPath] = useState('')
  const [asnPath, setAsnPath] = useState('')
  const [lookupIp, setLookupIp] = useState('8.8.8.8')
  const [lookupRes, setLookupRes] = useState<GeoInfo | null>(null)

  const [subs, setSubs] = useState<RuleSubscription[]>([])
  const [subName, setSubName] = useState('')
  const [subKind, setSubKind] = useState<'ip_group' | 'ja4' | 'web_rules'>('ip_group')
  const [subUrl, setSubUrl] = useState('')
  const [syncingId, setSyncingId] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [g, s] = await Promise.all([api.getGeoStatus(), api.getRuleSubscriptions()])
      setGeoStatus(g.status)
      setCityPath(g.config.city_db_path || '')
      setAsnPath(g.config.asn_db_path || '')
      setSubs(s.subscriptions || [])
    } catch {
      // non-fatal
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const handleLoadGeoPaths = async () => {
    try {
      const res = await api.uploadGeoDb({
        city_db_path: cityPath.trim() || undefined,
        asn_db_path: asnPath.trim() || undefined,
      })
      setGeoStatus(res.status)
      toast.success(t('GeoIP MMDB databases loaded', 'GeoIP MMDB 数据库已热加载'))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to load MMDB', '加载失败'))
    }
  }

  const handleLookup = async () => {
    if (!lookupIp.trim()) return
    try {
      const res = await api.lookupGeo(lookupIp.trim())
      setLookupRes(res.geo)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Lookup failed', '查询失败'))
    }
  }

  const handleAddSub = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!subName.trim() || !subUrl.trim()) return
    try {
      await api.upsertRuleSubscription({
        id: '',
        name: subName.trim(),
        kind: subKind,
        url: subUrl.trim(),
        enabled: true,
        interval_mins: 360,
        item_count: 0,
      })
      setSubName('')
      setSubUrl('')
      toast.success(t('Rule subscription added', '远程规则订阅已添加'))
      load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Failed to add subscription', '添加失败'))
    }
  }

  return (
    <div className='space-y-5'>
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Globe2 className='size-4 text-muted-foreground' />
            {t('GeoIP & ASN Offline Database (MMDB)', '离线 GeoIP 与 ASN 数据库 (MMDB)')}
          </CardTitle>
          <CardDescription>
            {t(
              'Load GeoLite2-City.mmdb and GeoLite2-ASN.mmdb for country/province/city & ASN custom rules and attack log enrichment.',
              '热加载 MaxMind GeoLite2-City.mmdb 与 GeoLite2-ASN.mmdb，用于国家/省市/ASN 拦截规则与攻击日志归属地展示'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-3.5 text-xs'>
          <div className='flex flex-wrap gap-2'>
            <Badge variant={geoStatus?.city_db_loaded ? 'default' : 'secondary'}>
              City DB: {geoStatus?.city_db_loaded ? t('Loaded', '已加载') : t('Not Loaded', '未加载')}
            </Badge>
            <Badge variant={geoStatus?.asn_db_loaded ? 'default' : 'secondary'}>
              ASN DB: {geoStatus?.asn_db_loaded ? t('Loaded', '已加载') : t('Not Loaded', '未加载')}
            </Badge>
          </div>
          <div className='grid gap-2 sm:grid-cols-12'>
            <Input
              value={cityPath}
              onChange={(e) => setCityPath(e.target.value)}
              placeholder='data/geo/GeoLite2-City.mmdb'
              className='h-8 font-mono text-xs sm:col-span-5'
            />
            <Input
              value={asnPath}
              onChange={(e) => setAsnPath(e.target.value)}
              placeholder='data/geo/GeoLite2-ASN.mmdb'
              className='h-8 font-mono text-xs sm:col-span-5'
            />
            <Button size='sm' className='h-8 text-xs sm:col-span-2' onClick={handleLoadGeoPaths}>
              {t('Load DB', '加载数据库')}
            </Button>
          </div>
          <div className='flex flex-wrap items-center gap-2 border-t pt-3'>
            <Input
              value={lookupIp}
              onChange={(e) => setLookupIp(e.target.value)}
              placeholder='IPv4 / IPv6'
              className='h-8 w-44 font-mono text-xs'
            />
            <Button variant='outline' size='sm' className='h-8 text-xs' onClick={handleLookup}>
              {t('Lookup IP', '测试归属地')}
            </Button>
            {lookupRes && (
              <span className='font-mono text-muted-foreground'>
                {[lookupRes.country_code, lookupRes.country_name, lookupRes.province, lookupRes.city]
                  .filter(Boolean)
                  .join(' / ') || t('No match', '未匹配')}
                {lookupRes.asn ? ` · AS${lookupRes.asn} (${lookupRes.asn_org || ''})` : ''}
              </span>
            )}
          </div>
        </CardContent>
      </Card>

      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Rss className='size-4 text-muted-foreground' />
            {t('Remote Rule Subscriptions', '远程威胁情报与规则订阅')}
          </CardTitle>
          <CardDescription>
            {t(
              'Automatically sync external IP blocklists, JA4 fingerprint lists, or JSON/TOML custom web rule feeds on schedule.',
              '定时拉取远程 IP 黑名单、JA4 指纹库或 JSON/TOML 自定义防护规则集并热更新'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-3'>
          <form onSubmit={handleAddSub} className='grid gap-2 sm:grid-cols-12'>
            <Select
              value={subKind}
              onValueChange={(v) => setSubKind(v as 'ip_group' | 'ja4' | 'web_rules')}
            >
              <SelectTrigger className='h-8 text-xs sm:col-span-2'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='ip_group'>IP Feed</SelectItem>
                <SelectItem value='ja4'>JA4 Feed</SelectItem>
                <SelectItem value='web_rules'>Web Rules</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={subName}
              onChange={(e) => setSubName(e.target.value)}
              placeholder={t('Subscription name', '订阅名称')}
              className='h-8 text-xs sm:col-span-3'
            />
            <Input
              value={subUrl}
              onChange={(e) => setSubUrl(e.target.value)}
              placeholder='https://feeds.example.com/threat-ips.txt'
              className='h-8 font-mono text-xs sm:col-span-5'
            />
            <Button type='submit' size='sm' className='h-8 text-xs sm:col-span-2'>
              <Plus className='size-3.5' />
              {t('Subscribe', '添加订阅')}
            </Button>
          </form>

          {subs.length > 0 && (
            <div className='divide-y rounded-lg border text-xs'>
              {subs.map((s) => (
                <div key={s.id} className='flex flex-wrap items-center justify-between gap-2 px-3 py-2'>
                  <div className='space-y-0.5'>
                    <div className='flex items-center gap-2'>
                      <Badge variant='outline' className='text-[10px]'>
                        {s.kind}
                      </Badge>
                      <span className='font-medium'>{s.name}</span>
                      <span className='text-muted-foreground'>
                        ({s.item_count} {t('items', '条')})
                      </span>
                    </div>
                    <div className='font-mono text-[11px] text-muted-foreground'>{s.url}</div>
                  </div>
                  <div className='flex items-center gap-1'>
                    <Button
                      variant='outline'
                      size='sm'
                      className='h-7 text-xs'
                      disabled={syncingId === s.id}
                      onClick={async () => {
                        setSyncingId(s.id)
                        try {
                          const r = await api.syncRuleSubscription(s.id)
                          toast.success(
                            t(`Synced ${r.subscription.item_count} items`, `同步完成，共 ${r.subscription.item_count} 条`)
                          )
                          load()
                        } catch (err) {
                          toast.error(err instanceof Error ? err.message : 'Sync failed')
                        } finally {
                          setSyncingId(null)
                        }
                      }}
                    >
                      <RefreshCw className={`size-3 ${syncingId === s.id ? 'animate-spin' : ''}`} />
                      {t('Sync', '立即同步')}
                    </Button>
                    <Button
                      variant='ghost'
                      size='icon'
                      className='size-7 text-muted-foreground hover:text-destructive'
                      onClick={async () => {
                        await api.deleteRuleSubscription(s.id)
                        load()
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
    </div>
  )
}

// ---------------------------------------------------------------------------
// 3. Enterprise Governance Panels: RBAC Users + Storage/Logs + Cluster + AI/MCP
// ---------------------------------------------------------------------------

export function EnterpriseConsolePanels() {
  const { t } = useI18n()

  // --- RBAC Users & TOTP ---
  const [users, setUsers] = useState<ConsoleUserItem[]>([])
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'operator' })
  const [totpSetup, setTotpSetup] = useState<{ userId: string; secret: string; uri: string } | null>(null)
  const [totpVerifyCode, setTotpVerifyCode] = useState('')

  // --- Storage & Persistent Logs ---
  const [storageCfg, setStorageCfg] = useState<StorageConfig | null>(null)
  const [storageStats, setStorageStats] = useState<StorageStats | null>(null)
  const [accessLogs, setAccessLogs] = useState<AccessLogEntry[]>([])
  const [challengeLogs, setChallengeLogs] = useState<ChallengeLogEntry[]>([])
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([])

  // --- Cluster ---
  const [clusterCfg, setClusterCfg] = useState<ClusterConfig | null>(null)
  const [slaves, setSlaves] = useState<SlaveNodeStatus[]>([])

  // --- AI & MCP ---
  const [aiCfg, setAiCfg] = useState<AiConfig | null>(null)

  const loadAll = useCallback(async () => {
    try {
      const [uRes, stRes, clRes, aiRes, acc, chal, aud] = await Promise.all([
        api.getConsoleUsers().catch(() => ({ users: [] })),
        api.getStorage().catch(() => null),
        api.getCluster().catch(() => null),
        api.getAiConfig().catch(() => null),
        api.getAccessLogs({ page: 1, page_size: 20 }).catch(() => ({ items: [] })),
        api.getChallengeLogs({ page: 1, page_size: 20 }).catch(() => ({ items: [] })),
        api.getAuditLogs({ page: 1, page_size: 20 }).catch(() => ({ items: [] })),
      ])
      setUsers(uRes.users || [])
      if (stRes) {
        setStorageCfg(stRes.config)
        setStorageStats(stRes.stats)
      }
      if (clRes) {
        setClusterCfg(clRes.config)
        setSlaves(clRes.slaves || [])
      }
      if (aiRes) setAiCfg(aiRes)
      setAccessLogs(acc.items || [])
      setChallengeLogs(chal.items || [])
      setAuditLogs(aud.items || [])
    } catch {
      // non-fatal
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  return (
    <div className='space-y-5'>
      {/* 0. Software Version & One-Click Self-Upgrade */}
      <SoftwareUpdateCard />

      {/* A. Multi-User RBAC & TOTP 2FA */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Users className='size-4 text-muted-foreground' />
            {t('Console Users, RBAC & 2FA (TOTP)', '多用户权限管理 (RBAC) 与 2FA 双因素认证')}
          </CardTitle>
          <CardDescription>
            {t(
              'Manage multi-tenant console accounts with fine-grained roles (super_admin, admin, operator, auditor, read_only) and RFC 6238 TOTP 2FA.',
              '管理多角色控制台账号（超级管理员 / 管理员 / 运维 / 审计员 / 只读），支持 RFC 6238 动态口令 (TOTP) 双因素认证'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <form
            className='grid gap-2 sm:grid-cols-12'
            onSubmit={async (e) => {
              e.preventDefault()
              if (!newUser.username.trim() || newUser.password.length < 6) {
                toast.error(t('Username and 6+ char password required', '请输入用户名与至少 6 位密码'))
                return
              }
              try {
                await api.createConsoleUser(newUser)
                toast.success(t('User created', '账号创建成功'))
                setNewUser({ username: '', password: '', role: 'operator' })
                loadAll()
              } catch (err) {
                toast.error(err instanceof Error ? err.message : 'Failed')
              }
            }}
          >
            <Input
              value={newUser.username}
              onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              placeholder={t('Username', '用户名')}
              className='h-8 font-mono text-xs sm:col-span-3'
            />
            <Input
              type='password'
              value={newUser.password}
              onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
              placeholder={t('Password (6+ chars)', '初始密码（≥6位）')}
              className='h-8 text-xs sm:col-span-4'
            />
            <Select
              value={newUser.role}
              onValueChange={(v) => setNewUser({ ...newUser, role: v })}
            >
              <SelectTrigger className='h-8 text-xs sm:col-span-3'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='super_admin'>super_admin</SelectItem>
                <SelectItem value='admin'>admin</SelectItem>
                <SelectItem value='operator'>operator</SelectItem>
                <SelectItem value='auditor'>auditor</SelectItem>
                <SelectItem value='read_only'>read_only</SelectItem>
              </SelectContent>
            </Select>
            <Button type='submit' size='sm' className='h-8 text-xs sm:col-span-2'>
              <Plus className='size-3.5' />
              {t('Create', '新建')}
            </Button>
          </form>

          {totpSetup && (
            <div className='space-y-2 rounded-lg border border-primary/35 bg-primary/5 p-3 text-xs'>
              <div className='font-semibold'>
                {t('TOTP 2FA Secret Key (add to Google Authenticator / 1Password)', '2FA 密钥（请添加到身份验证器）')}
              </div>
              <div className='flex flex-wrap items-center gap-2'>
                <code className='rounded bg-background px-2 py-1 font-mono'>{totpSetup.secret}</code>
                <CopyButton text={totpSetup.uri} label={t('Copy otpauth URI', '复制 URI')} />
              </div>
              <div className='flex items-center gap-2'>
                <Input
                  value={totpVerifyCode}
                  onChange={(e) => setTotpVerifyCode(e.target.value)}
                  placeholder='6-digit code'
                  maxLength={6}
                  className='h-8 w-36 font-mono text-xs'
                />
                <Button
                  size='sm'
                  className='h-8 text-xs'
                  onClick={async () => {
                    try {
                      await api.verifyUserTotp(totpSetup.userId, totpVerifyCode)
                      toast.success(t('2FA enabled', '2FA 双因素认证已绑定启用'))
                      setTotpSetup(null)
                      setTotpVerifyCode('')
                      loadAll()
                    } catch (err) {
                      toast.error(err instanceof Error ? err.message : 'Invalid code')
                    }
                  }}
                >
                  {t('Verify & Enable 2FA', '校验并启用')}
                </Button>
              </div>
            </div>
          )}

          <div className='overflow-hidden rounded-lg border'>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className='ps-4'>{t('Username', '账号')}</TableHead>
                  <TableHead>{t('Role', '角色')}</TableHead>
                  <TableHead>{t('2FA', '双因素')}</TableHead>
                  <TableHead>{t('Last Login', '最近登录')}</TableHead>
                  <TableHead className='pe-4 text-right'>{t('Actions', '操作')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell className='ps-4 font-mono text-xs font-medium'>{u.username}</TableCell>
                    <TableCell>
                      <Badge variant='secondary' className='font-mono text-[11px]'>
                        {u.role}
                      </Badge>
                    </TableCell>
                    <TableCell className='text-xs'>
                      {u.totp_enabled ? (
                        <Badge variant='default' className='text-[10px]'>
                          TOTP ON
                        </Badge>
                      ) : (
                        <span className='text-muted-foreground'>Off</span>
                      )}
                    </TableCell>
                    <TableCell className='font-mono text-xs text-muted-foreground'>
                      {u.last_login_at ? formatDateTimeFull(u.last_login_at) : '-'}
                    </TableCell>
                    <TableCell className='pe-4 text-right'>
                      <div className='inline-flex items-center gap-1'>
                        <Button
                          variant='outline'
                          size='sm'
                          className='h-7 text-xs'
                          onClick={async () => {
                            try {
                              const r = await api.setupUserTotp(u.id)
                              setTotpSetup({ userId: u.id, secret: r.secret, uri: r.otpauth_uri })
                            } catch (err) {
                              toast.error(err instanceof Error ? err.message : 'Failed')
                            }
                          }}
                        >
                          <Shield className='size-3' />
                          2FA
                        </Button>
                        {u.username !== 'admin' && (
                          <Button
                            variant='ghost'
                            size='icon'
                            className='size-7 text-muted-foreground hover:text-destructive'
                            onClick={async () => {
                              await api.deleteConsoleUser(u.id)
                              loadAll()
                            }}
                          >
                            <Trash2 className='size-3.5' />
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* B. Embedded SQLite WAL Storage & Persistent Logs Explorer */}
      {storageCfg && storageStats && (
        <Card className='rounded-xl border-border/70 shadow-2xs'>
          <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-2 space-y-0'>
            <div>
              <CardTitle className='flex items-center gap-2 text-base'>
                <Database className='size-4 text-muted-foreground' />
                {t('SQLite WAL Persistence & Full Logs', '嵌入式 SQLite WAL 存储与全量日志')}
              </CardTitle>
              <CardDescription className='text-xs'>
                {storageStats.db_path} · {(storageStats.file_size_bytes / (1024 * 1024)).toFixed(2)} MB ·{' '}
                {storageStats.security_events_count} {t('events', '攻击日志')} /{' '}
                {storageStats.access_logs_count} {t('access', '访问日志')} /{' '}
                {storageStats.audit_logs_count} {t('audit', '审计日志')}
              </CardDescription>
            </div>
            <div className='flex flex-wrap items-center gap-1.5'>
              <Button variant='outline' size='sm' className='h-7 text-xs' asChild>
                <a href={api.eventsExportUrl('csv')} download='nanowaf-events.csv'>
                  <Download className='size-3' />
                  CSV
                </a>
              </Button>
              <Button variant='outline' size='sm' className='h-7 text-xs' asChild>
                <a href={api.eventsExportUrl('jsonl')} download='nanowaf-events.jsonl'>
                  <Download className='size-3' />
                  JSONL
                </a>
              </Button>
              <Button
                variant='outline'
                size='sm'
                className='h-7 text-xs'
                onClick={async () => {
                  const r = await api.cleanupStorage()
                  setStorageStats(r.stats)
                  toast.success(t('Expired logs cleaned', '过期日志已清理'))
                }}
              >
                {t('Run Cleanup', '立即清理')}
              </Button>
            </div>
          </CardHeader>
          <CardContent className='space-y-4'>
            <div className='grid gap-3 sm:grid-cols-4'>
              <div className='grid gap-1'>
                <Label className='text-xs'>{t('Event Retention (days)', '安全日志保留天数')}</Label>
                <Input
                  type='number'
                  min={1}
                  max={365}
                  value={storageCfg.retention_days}
                  onChange={(e) =>
                    setStorageCfg({ ...storageCfg, retention_days: Number(e.target.value) || 30 })
                  }
                  className='h-8 text-xs'
                />
              </div>
              <div className='grid gap-1'>
                <Label className='text-xs'>{t('Access Log Days', '访问日志保留天数')}</Label>
                <Input
                  type='number'
                  min={1}
                  max={90}
                  value={storageCfg.access_log_retention_days}
                  onChange={(e) =>
                    setStorageCfg({
                      ...storageCfg,
                      access_log_retention_days: Number(e.target.value) || 7,
                    })
                  }
                  className='h-8 text-xs'
                />
              </div>
              <label className='flex items-center justify-between self-end rounded-lg border px-3 py-1.5 text-xs'>
                <span>{t('Record Access Logs', '记录全量访问日志')}</span>
                <Switch
                  checked={storageCfg.access_log_enabled}
                  onCheckedChange={(v) => setStorageCfg({ ...storageCfg, access_log_enabled: v })}
                />
              </label>
              <Button
                size='sm'
                className='h-8 self-end text-xs'
                onClick={async () => {
                  await api.updateStorage(storageCfg)
                  toast.success(t('Storage settings saved', '存储配置已保存'))
                }}
              >
                {t('Save Retention', '保存保留策略')}
              </Button>
            </div>

            <Tabs defaultValue='audit' className='space-y-2'>
              <TabsList className='h-8 p-0.5'>
                <TabsTrigger value='audit' className='h-7 text-xs'>
                  {t('Admin Audit Logs', '管理员操作审计')} ({auditLogs.length})
                </TabsTrigger>
                <TabsTrigger value='access' className='h-7 text-xs'>
                  {t('Full Access Logs', '全量访问日志')} ({accessLogs.length})
                </TabsTrigger>
                <TabsTrigger value='challenges' className='h-7 text-xs'>
                  {t('Challenge / Auth Logs', '验证与认证日志')} ({challengeLogs.length})
                </TabsTrigger>
              </TabsList>

              <TabsContent value='audit' className='overflow-hidden rounded-lg border'>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className='text-xs'>{t('Time', '时间')}</TableHead>
                      <TableHead className='text-xs'>{t('Actor', '操作者')}</TableHead>
                      <TableHead className='text-xs'>{t('Action', '操作')}</TableHead>
                      <TableHead className='text-xs'>{t('Status', '结果')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditLogs.slice(0, 10).map((a) => (
                      <TableRow key={a.id}>
                        <TableCell className='font-mono text-[11px] text-muted-foreground'>
                          {formatDateTimeFull(a.timestamp)}
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          {a.actor} <Badge variant='outline' className='text-[10px]'>{a.actor_role}</Badge>
                        </TableCell>
                        <TableCell className='font-mono text-xs'>{a.detail}</TableCell>
                        <TableCell className='font-mono text-xs'>{a.status}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TabsContent>

              <TabsContent value='access' className='overflow-hidden rounded-lg border'>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className='text-xs'>{t('Time', '时间')}</TableHead>
                      <TableHead className='text-xs'>IP</TableHead>
                      <TableHead className='text-xs'>{t('Request', '请求')}</TableHead>
                      <TableHead className='text-xs'>{t('Status', '状态')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {accessLogs.slice(0, 10).map((l) => (
                      <TableRow key={l.id}>
                        <TableCell className='font-mono text-[11px] text-muted-foreground'>
                          {formatDateTimeFull(l.timestamp)}
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          {l.client_ip} {l.country ? `(${l.country})` : ''}
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          {l.method} {l.path}
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          HTTP {l.status_code} · {l.latency_ms}ms
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TabsContent>

              <TabsContent value='challenges' className='overflow-hidden rounded-lg border'>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className='text-xs'>{t('Time', '时间')}</TableHead>
                      <TableHead className='text-xs'>{t('Type', '类型')}</TableHead>
                      <TableHead className='text-xs'>IP / User</TableHead>
                      <TableHead className='text-xs'>{t('Outcome', '结果')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {challengeLogs.slice(0, 10).map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className='font-mono text-[11px] text-muted-foreground'>
                          {formatDateTimeFull(c.timestamp)}
                        </TableCell>
                        <TableCell>
                          <Badge variant='outline' className='text-[10px]'>{c.kind}</Badge>
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          {c.client_ip} {c.username ? `(${c.username})` : ''}
                        </TableCell>
                        <TableCell className='text-xs'>
                          {c.outcome} · {c.detail}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>
      )}

      {/* C. Master-Slave Cluster Auto Sync */}
      {clusterCfg && (
        <Card className='rounded-xl border-border/70 shadow-2xs'>
          <CardHeader>
            <CardTitle className='flex items-center gap-2 text-base'>
              <Network className='size-4 text-muted-foreground' />
              {t('Master-Slave Cluster Auto Sync', '主从集群配置自动同步')}
            </CardTitle>
            <CardDescription>
              {t(
                'Synchronize sites, SSL certificates, custom rules, and protection policies across multiple NanoWAF nodes with HMAC-signed snapshots.',
                '通过 HMAC 签名快照自动将站点、SSL 证书、自定义规则与防护策略从主节点同步到所有从节点'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className='space-y-3.5 text-xs'>
            <div className='grid gap-3 sm:grid-cols-3'>
              <div className='grid gap-1'>
                <Label className='text-xs'>{t('Node Role', '节点角色')}</Label>
                <Select
                  value={clusterCfg.role}
                  onValueChange={(v) => setClusterCfg({ ...clusterCfg, role: v })}
                >
                  <SelectTrigger className='h-8 text-xs'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='standalone'>{t('Standalone', '单机模式')}</SelectItem>
                    <SelectItem value='master'>{t('Master (Primary)', '主节点 (Master)')}</SelectItem>
                    <SelectItem value='slave'>{t('Slave (Replica)', '从节点 (Slave)')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='grid gap-1'>
                <Label className='text-xs'>{t('Node Name', '节点名称')}</Label>
                <Input
                  value={clusterCfg.node_name}
                  onChange={(e) => setClusterCfg({ ...clusterCfg, node_name: e.target.value })}
                  className='h-8 font-mono text-xs'
                />
              </div>
              <div className='grid gap-1'>
                <Label className='text-xs'>{t('Sync Interval (s)', '同步间隔（秒）')}</Label>
                <Input
                  type='number'
                  min={5}
                  value={clusterCfg.sync_interval_secs}
                  onChange={(e) =>
                    setClusterCfg({ ...clusterCfg, sync_interval_secs: Number(e.target.value) || 30 })
                  }
                  className='h-8 text-xs'
                />
              </div>
            </div>

            {clusterCfg.role === 'slave' && (
              <div className='grid gap-1'>
                <Label className='text-xs'>{t('Master Console URL', '主节点管理地址')}</Label>
                <Input
                  value={clusterCfg.master_url}
                  onChange={(e) => setClusterCfg({ ...clusterCfg, master_url: e.target.value })}
                  placeholder='http://10.0.0.1:9090'
                  className='h-8 font-mono text-xs'
                />
              </div>
            )}

            <div className='flex flex-wrap items-end gap-2'>
              <div className='grid flex-1 gap-1'>
                <Label className='text-xs'>{t('Cluster Pairing Token', '集群配对密钥')}</Label>
                <Input
                  value={clusterCfg.pairing_token}
                  onChange={(e) => setClusterCfg({ ...clusterCfg, pairing_token: e.target.value })}
                  className='h-8 font-mono text-xs'
                />
              </div>
              <Button
                variant='outline'
                size='sm'
                className='h-8 text-xs'
                onClick={async () => {
                  const r = await api.regenerateClusterToken()
                  setClusterCfg({ ...clusterCfg, pairing_token: r.pairing_token })
                  toast.success(t('New pairing token generated', '已生成新集群配对密钥'))
                }}
              >
                <KeyRound className='size-3.5' />
                {t('Generate', '生成密钥')}
              </Button>
              <Button
                size='sm'
                className='h-8 text-xs'
                onClick={async () => {
                  const r = await api.updateCluster(clusterCfg)
                  setClusterCfg(r.config)
                  toast.success(t('Cluster config saved', '集群配置已保存'))
                }}
              >
                {t('Save', '保存')}
              </Button>
              {clusterCfg.role === 'slave' && (
                <Button
                  variant='outline'
                  size='sm'
                  className='h-8 text-xs'
                  onClick={async () => {
                    try {
                      const r = await api.syncClusterNow()
                      setClusterCfg(r.config)
                      toast.success(
                        r.applied
                          ? t('Synced new snapshot from master', '已从主节点拉取并应用最新配置')
                          : t('Already up to date', '配置已是最新')
                      )
                    } catch (err) {
                      toast.error(err instanceof Error ? err.message : 'Sync failed')
                    }
                  }}
                >
                  <RefreshCw className='size-3.5' />
                  {t('Sync Now', '立即同步')}
                </Button>
              )}
            </div>

            {slaves.length > 0 && (
              <div className='divide-y rounded-lg border'>
                {slaves.map((s) => (
                  <div key={s.node_id} className='flex items-center justify-between px-3 py-2'>
                    <div className='flex items-center gap-2'>
                      <Badge variant={s.last_sync_ok ? 'default' : 'destructive'}>
                        {s.last_sync_ok ? 'OK' : 'ERR'}
                      </Badge>
                      <span className='font-mono font-medium'>{s.node_name}</span>
                      <span className='text-muted-foreground'>
                        {s.remote_ip} · v{s.version} · {formatDateTimeFull(s.last_seen_at)}
                      </span>
                    </div>
                    <Button
                      variant='ghost'
                      size='icon'
                      className='size-7'
                      onClick={async () => {
                        await api.deleteClusterSlave(s.node_id)
                        loadAll()
                      }}
                    >
                      <Trash2 className='size-3.5' />
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* D. AI Security Analyzer & Built-in MCP Server */}
      {aiCfg && (
        <Card className='rounded-xl border-border/70 shadow-2xs'>
          <CardHeader>
            <CardTitle className='flex items-center gap-2 text-base'>
              <Bot className='size-4 text-muted-foreground' />
              {t('AI Log Analysis & Built-in MCP Server', 'AI 日志智能研判与内置 MCP Server')}
            </CardTitle>
            <CardDescription>
              {t(
                'Connect any OpenAI-compatible LLM for one-click event analysis, and expose NanoWAF tools to AI agents via MCP (`POST /api/mcp` or `nanowaf mcp`).',
                '接入任意 OpenAI 兼容大模型进行攻击事件研判，并通过内置 MCP 服务（POST /api/mcp 或 CLI `nanowaf mcp`）直接供 AI 助手调用'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className='space-y-3.5 text-xs'>
            <div className='grid gap-3 sm:grid-cols-2'>
              <label className='flex items-center justify-between rounded-lg border px-3 py-2'>
                <span>{t('Enable External LLM Analysis', '启用外部大模型 AI 分析')}</span>
                <Switch
                  checked={aiCfg.enabled}
                  onCheckedChange={(v) => setAiCfg({ ...aiCfg, enabled: v })}
                />
              </label>
              <label className='flex items-center justify-between rounded-lg border px-3 py-2'>
                <span>{t('Enable HTTP MCP Endpoint (/api/mcp)', '启用内置 MCP 接口 (/api/mcp)')}</span>
                <Switch
                  checked={aiCfg.mcp_enabled}
                  onCheckedChange={(v) => setAiCfg({ ...aiCfg, mcp_enabled: v })}
                />
              </label>
            </div>
            <div className='grid gap-3 sm:grid-cols-3'>
              <div className='grid gap-1'>
                <Label className='text-xs'>API Base URL</Label>
                <Input
                  value={aiCfg.api_base_url}
                  onChange={(e) => setAiCfg({ ...aiCfg, api_base_url: e.target.value })}
                  placeholder='https://api.openai.com/v1'
                  className='h-8 font-mono text-xs'
                />
              </div>
              <div className='grid gap-1'>
                <Label className='text-xs'>Model</Label>
                <Input
                  value={aiCfg.model}
                  onChange={(e) => setAiCfg({ ...aiCfg, model: e.target.value })}
                  placeholder='gpt-4o-mini'
                  className='h-8 font-mono text-xs'
                />
              </div>
              <div className='grid gap-1'>
                <Label className='text-xs'>API Key</Label>
                <Input
                  type='password'
                  value={aiCfg.api_key}
                  onChange={(e) => setAiCfg({ ...aiCfg, api_key: e.target.value })}
                  placeholder='sk-...'
                  className='h-8 font-mono text-xs'
                />
              </div>
            </div>
            <div className='flex items-center justify-between border-t pt-3'>
              <span className='font-mono text-[11px] text-muted-foreground'>
                Bypass Open API: POST /api/open/detect · MCP Stdio: nanowaf mcp
              </span>
              <Button
                size='sm'
                className='h-8 text-xs'
                onClick={async () => {
                  const r = await api.updateAiConfig(aiCfg)
                  setAiCfg(r.ai)
                  toast.success(t('AI & MCP settings saved', 'AI 与 MCP 配置已保存'))
                }}
              >
                {t('Save AI & MCP', '保存配置')}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
