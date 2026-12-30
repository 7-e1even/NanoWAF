import { useCallback, useEffect, useState } from 'react'
import { useSearch } from '@tanstack/react-router'
import {
  BellRing,
  Cpu,
  Lock,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  Wand2,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  GuardMode,
  L1WebConfig,
  ListenerStatus,
  ResponseGuardConfig,
  ServerSettings,
  SslCertConfig,
  StealthAntiAiConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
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
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import {
  AcmeCertDialog,
  SelfSignedCertDialog,
  UploadCertDialog,
} from '@/features/sites/cert-dialogs'
import { NanoScoreModelPage } from '@/features/deception/model-page'
import { OpenApiSchemaPage } from '@/features/deception/schema-page'
import {
  DnsProvidersPanel,
  EnterpriseConsolePanels,
  GeoAndSubscriptionsPanel,
} from './enterprise-panels'
import { VipConsolePanels } from './vip-console-panels'
import { VipProtectionPanels } from './vip-protection-panels'

export function Settings() {
  const { t } = useI18n()
  const search = useSearch({ from: '/_authenticated/settings/' })
  const [tab, setTab] = useState<'network' | 'alerts' | 'console' | 'engine'>(
    search.tab ?? 'network'
  )

  useEffect(() => {
    if (search.tab) {
      setTab(search.tab)
    }
  }, [search.tab])

  const setGlobalMode = useWafStore((s) => s.setMode)
  const authDisabled = useWafStore((s) => s.auth?.auth_disabled ?? false)

  // --- Shared Settings State ---
  const [server, setServer] = useState<ServerSettings | null>(null)
  const [listeners, setListeners] = useState<ListenerStatus[]>([])
  const [savingListen, setSavingListen] = useState(false)
  const [l1, setL1] = useState<L1WebConfig | null>(null)
  const [respGuard, setRespGuard] = useState<ResponseGuardConfig | null>(null)
  const [stealth, setStealth] = useState<StealthAntiAiConfig | null>(null)
  const [trustedProxiesText, setTrustedProxiesText] = useState('')
  const [savingProxy, setSavingProxy] = useState(false)
  const [savingLimits, setSavingLimits] = useState(false)
  const [savingConsole, setSavingConsole] = useState(false)

  // --- SSL Certs State ---
  const [certs, setCerts] = useState<SslCertConfig[]>([])
  const [relatedSites, setRelatedSites] = useState<Record<string, string[]>>({})
  const [tlsActive, setTlsActive] = useState(false)
  const [uploadCertOpen, setUploadCertOpen] = useState(false)
  const [selfSignedOpen, setSelfSignedOpen] = useState(false)
  const [acmeOpen, setAcmeOpen] = useState(false)
  const [renewingId, setRenewingId] = useState<string | null>(null)
  const [deleteCertTarget, setDeleteCertTarget] =
    useState<SslCertConfig | null>(null)
  const [deletingCert, setDeletingCert] = useState(false)

  // --- Password State ---
  const [curPw, setCurPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [savingPw, setSavingPw] = useState(false)

  const [loading, setLoading] = useState(true)

  const loadAll = useCallback(async () => {
    setLoading(true)
    try {
      const [sys, certRes] = await Promise.all([
        api.getSystemSettings(),
        api.getCerts(),
      ])
      setServer(sys.server)
      setListeners(sys.listeners || [])
      setL1(sys.l1_web)
      setRespGuard(sys.response_guard)
      setStealth(sys.stealth ?? null)
      setTrustedProxiesText((sys.server.trusted_proxies || []).join('\n'))
      setCerts(certRes.certs || [])
      setRelatedSites(certRes.related_sites || {})
      setTlsActive(Boolean(certRes.tls_active))
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load settings', '加载通用设置失败')
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  // --- Handlers: SSL Certs ---
  const reloadCerts = async () => {
    const res = await api.getCerts()
    setCerts(res.certs || [])
    setRelatedSites(res.related_sites || {})
    setTlsActive(Boolean(res.tls_active))
  }

  const handleConfirmDeleteCert = async () => {
    if (!deleteCertTarget) return
    setDeletingCert(true)
    try {
      await api.deleteCert(deleteCertTarget.id)
      toast.success(
        t(
          `Certificate "${deleteCertTarget.name}" deleted`,
          `证书「${deleteCertTarget.name}」已删除`
        )
      )
      setDeleteCertTarget(null)
      await reloadCerts()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to delete certificate', '删除证书失败')
      )
    } finally {
      setDeletingCert(false)
    }
  }

  // --- Handlers: Default Proxy Listen Address (Hot-Reload) ---
  const handleSaveListen = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!server) return
    const nextAddr = server.proxy_listen.trim()
    if (!nextAddr || !nextAddr.includes(':')) {
      toast.error(
        t(
          'Enter a valid host:port address, e.g. 0.0.0.0:8080 or 0.0.0.0:80',
          '请输入有效的 IP:端口 地址，例如 0.0.0.0:8080 或 0.0.0.0:80'
        )
      )
      return
    }
    setSavingListen(true)
    try {
      const res = await api.updateSystemSettings({
        server: { proxy_listen: nextAddr },
      })
      if (res.listeners) {
        setListeners(res.listeners)
        const def = res.listeners.find((l) => l.is_default)
        if (def && !def.active && def.error) {
          toast.warning(
            t(
              `Saved ${nextAddr}, but bind failed: ${def.error}`,
              `已保存 ${nextAddr}，但端口绑定失败：${def.error}`
            )
          )
        } else {
          toast.success(
            t(
              `Proxy listener hot-reloaded to ${nextAddr}`,
              `默认代理监听地址已热切换为 ${nextAddr}`
            )
          )
        }
      } else {
        toast.success(
          t(`Proxy listen address saved (${nextAddr})`, `代理监听地址已保存（${nextAddr}）`)
        )
      }
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update listen address', '修改监听端口失败')
      )
    } finally {
      setSavingListen(false)
    }
  }

  // --- Handlers: Proxy & Src IP ---
  const handleSaveProxy = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!server) return
    setSavingProxy(true)
    try {
      const trusted_proxies = trustedProxiesText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean)
      await api.updateSystemSettings({
        server: {
          src_ip_mode: server.src_ip_mode,
          src_ip_header: server.src_ip_header.trim() || 'X-Forwarded-For',
          trusted_proxies,
          strict_path_forwarding: server.strict_path_forwarding,
          ssl_protocols: server.ssl_protocols ?? ['TLSv1.2', 'TLSv1.3'],
          ssl_cipher_profile: server.ssl_cipher_profile ?? 'intermediate',
          proxy_protocol_enabled: Boolean(server.proxy_protocol_enabled),
        },
      })
      toast.success(
        t('Proxy and client IP settings saved', '代理与源 IP 配置已保存')
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSavingProxy(false)
    }
  }

  // --- Handlers: Block Page & Protocol Limits ---
  const handleSaveLimits = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!server) return
    setSavingLimits(true)
    try {
      await api.updateSystemSettings({
        server: {
          custom_block_title: server.custom_block_title,
          custom_block_message: server.custom_block_message,
          opaque_block_responses: server.opaque_block_responses,
          max_body_bytes: server.max_body_bytes,
          max_headers: server.max_headers,
          max_header_bytes: server.max_header_bytes,
          max_json_depth: server.max_json_depth,
        },
        ...(stealth ? { stealth: { enabled: stealth.enabled } } : {}),
      })
      toast.success(
        t('Block page and protocol limits saved', '拦截页与协议限额已保存')
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSavingLimits(false)
    }
  }

  // --- Handlers: Console Mode, L1/L3 & SIEM ---
  const handleSaveConsole = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!server) return
    setSavingConsole(true)
    try {
      const res = await api.updateSystemSettings({
        server: {
          mode: server.mode,
          proxy_listen: server.proxy_listen.trim(),
          audit_log_path: server.audit_log_path?.trim() || null,
        },
        ...(l1 ? { l1_web: l1 } : {}),
        ...(respGuard ? { response_guard: respGuard } : {}),
      })
      if (res.listeners) setListeners(res.listeners)
      setGlobalMode(server.mode)
      toast.success(
        t(
          'Console settings and audit log path saved',
          '控制台运行配置与审计路径已保存'
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSavingConsole(false)
    }
  }

  // --- Handlers: Password ---
  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newPw.length < 6) {
      toast.error(
        t('New password must be at least 6 characters', '新密码长度至少 6 位')
      )
      return
    }
    if (newPw !== confirmPw) {
      toast.error(t('New passwords do not match', '两次输入的新密码不一致'))
      return
    }
    setSavingPw(true)
    try {
      await api.changePassword(curPw, newPw)
      toast.success(t('Admin password updated', '管理员密码已更新'))
      setCurPw('')
      setNewPw('')
      setConfirmPw('')
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to update password', '修改密码失败')
      )
    } finally {
      setSavingPw(false)
    }
  }

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title={t('Settings', '通用设置')}
          description={t(
            'Manage SSL certificates, proxy client IP settings, block pages, alerts, console security, and detection engines',
            '管理 SSL 证书、代理源 IP、拦截页限额、告警指纹、控制台安全与高级引擎'
          )}
          actions={
            <Button
              variant='outline'
              size='sm'
              className='h-9 bg-card text-xs'
              onClick={loadAll}
              disabled={loading}
            >
              <RefreshCw
                className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
              />
              {t('Refresh', '刷新')}
            </Button>
          }
        />

        <Tabs
          value={tab}
          onValueChange={(v) =>
            setTab(v as 'network' | 'alerts' | 'console' | 'engine')
          }
          className='space-y-5'
        >
          <TabsList className='h-9 border border-border/70 bg-card p-1'>
            <TabsTrigger value='network' className='h-7 gap-1.5 px-3.5 text-xs'>
              <Network className='size-3.5' />
              {t('Network & TLS', '网络与证书')}
            </TabsTrigger>
            <TabsTrigger value='alerts' className='h-7 gap-1.5 px-3.5 text-xs'>
              <BellRing className='size-3.5' />
              {t('Alerts & Fingerprints', '告警与指纹')}
            </TabsTrigger>
            <TabsTrigger value='console' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldCheck className='size-3.5' />
              {t('Console Security', '控制台安全')}
            </TabsTrigger>
            <TabsTrigger value='engine' className='h-7 gap-1.5 px-3.5 text-xs'>
              <Cpu className='size-3.5' />
              {t('Engines', '高级引擎')}
            </TabsTrigger>
          </TabsList>

          {/* TAB 1: Network & TLS (Proxy Listeners / SSL Certificates / Proxy Client IP / Block Page & Limits) */}
          <TabsContent value='network' className='space-y-5'>
            {/* Card 0: Proxy Listen Ports (Hot-Reload Multi-Port) */}
            {server && (
              <form onSubmit={handleSaveListen}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>
                      {t('Proxy Listen Ports (Hot Reload)', '代理监听端口（支持多端口热生效）')}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'Change the default reverse-proxy port anytime without restarting. You can also assign custom ports per site in the Sites page.',
                        '可随时修改默认反代端口并立即热切换，无需重启；也可在「防护应用 → 编辑应用」中为每个站点单独配置自定义监听端口（如 80、443、8081）。'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-4'>
                    <div className='grid gap-4 sm:grid-cols-2'>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Default Proxy Listen Address', '默认代理监听地址')}
                        </Label>
                        <div className='flex gap-2'>
                          <Input
                            value={server.proxy_listen}
                            onChange={(e) =>
                              setServer({
                                ...server,
                                proxy_listen: e.target.value,
                              })
                            }
                            placeholder='0.0.0.0:8080'
                            className='font-mono text-xs'
                          />
                          <Button
                            type='submit'
                            size='sm'
                            className='shrink-0'
                            disabled={savingListen}
                          >
                            {savingListen
                              ? t('Applying...', '生效中...')
                              : t('Apply Port', '立即生效')}
                          </Button>
                        </div>
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Admin Console Listen Address (CLI/TOML)', '管理台监听地址（启动参数配置）')}
                        </Label>
                        <Input
                          value={server.admin_listen}
                          disabled
                          className='font-mono text-xs'
                        />
                      </div>
                    </div>

                    {listeners.length > 0 && (
                      <div className='space-y-2 border-t pt-3.5'>
                        <div className='text-xs font-medium text-muted-foreground'>
                          {t('Active Proxy Listeners', '当前监听端口状态')}
                        </div>
                        <div className='flex flex-wrap gap-2'>
                          {listeners.map((l) => (
                            <div
                              key={l.listen_addr}
                              className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs ${
                                l.active
                                  ? 'border-emerald-500/35 bg-emerald-500/5'
                                  : 'border-destructive/40 bg-destructive/10 text-destructive'
                              }`}
                            >
                              <span
                                className={`size-2 rounded-full ${
                                  l.active ? 'bg-emerald-500' : 'bg-destructive'
                                }`}
                              />
                              <span className='font-mono font-medium'>
                                {l.listen_addr}
                              </span>
                              {l.is_default && (
                                <Badge variant='secondary' className='text-[10px]'>
                                  {t('Default', '默认')}
                                </Badge>
                              )}
                              {l.site_names.length > 0 && (
                                <span className='text-[11px] text-muted-foreground'>
                                  · {l.site_names.join(', ')}
                                </span>
                              )}
                              {!l.active && l.error && (
                                <span className='text-[11px]'>({l.error})</span>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </CardContent>
                </Card>
              </form>
            )}

            {/* Card 1: SSL Certificates */}
            <Card className='rounded-xl border-border/70 shadow-2xs'>
              <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-2 space-y-0'>
                <div>
                  <CardTitle className='text-base'>
                    {t('SSL Certificates', 'SSL 证书管理')}
                  </CardTitle>
                  <CardDescription className='flex items-center gap-2 pt-0.5'>
                    <span
                      className={`size-2 rounded-full ${
                        tlsActive ? 'bg-emerald-500' : 'bg-muted-foreground/40'
                      }`}
                    />
                    <span>
                      {tlsActive
                        ? t(
                            `TLS SNI listener active · ${certs.length} ${certs.length === 1 ? 'certificate' : 'certificates'}`,
                            `TLS SNI 监听已激活 · 共 ${certs.length} 张证书`
                          )
                        : t(
                            'Manage multi-domain SNI certificates with hot reload—no restart required',
                            '托管多域名 SNI 证书，上传或自签后无需重启热生效'
                          )}
                    </span>
                  </CardDescription>
                </div>
                <div className='flex flex-wrap items-center gap-2'>
                  <Button
                    variant='outline'
                    size='sm'
                    className='h-8 text-xs'
                    onClick={() => setAcmeOpen(true)}
                  >
                    <ShieldCheck className='size-3.5' />
                    {t('Free ACME Cert', '免费申请 ACME')}
                  </Button>
                  <Button
                    variant='outline'
                    size='sm'
                    className='h-8 text-xs'
                    onClick={() => setSelfSignedOpen(true)}
                  >
                    <Wand2 className='size-3.5' />
                    {t('Self-Signed', '一键自签')}
                  </Button>
                  <Button
                    size='sm'
                    className='h-8 text-xs'
                    onClick={() => setUploadCertOpen(true)}
                  >
                    <Upload className='size-3.5' />
                    {t('Upload Certificate', '上传证书')}
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className='overflow-hidden rounded-lg border'>
                  <Table>
                    <TableHeader>
                      <TableRow className='bg-muted/30 hover:bg-muted/30'>
                        <TableHead className='ps-4'>
                          {t('Name', '证书名称')}
                        </TableHead>
                        <TableHead>{t('Domains', '绑定域名')}</TableHead>
                        <TableHead>{t('Source', '来源')}</TableHead>
                        <TableHead>{t('Expires', '有效期')}</TableHead>
                        <TableHead className='pe-4 text-right'>
                          {t('Actions', '操作')}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {certs.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={5} className='py-8 text-center'>
                            <div className='flex flex-col items-center gap-1.5 text-muted-foreground'>
                              <Lock className='size-5 opacity-50' />
                              <span className='text-xs'>
                                {t(
                                  'No SSL certificates yet. Upload a certificate or generate a self-signed one.',
                                  '暂无 SSL 证书，点击右上角上传或签发自签名证书'
                                )}
                              </span>
                            </div>
                          </TableCell>
                        </TableRow>
                      ) : (
                        certs.map((c) => (
                          <TableRow key={c.id}>
                            <TableCell className='text-xs font-medium'>
                              <div>{c.name}</div>
                              <div className='font-mono text-[11px] text-muted-foreground'>
                                {c.key_algorithm || 'TLS'}{c.issuer ? ` · ${c.issuer}` : ''}
                                {(relatedSites[c.id]?.length ?? 0) > 0
                                  ? ` · ${relatedSites[c.id].join(', ')}`
                                  : ''}
                              </div>
                            </TableCell>
                            <TableCell>
                              <div className='flex flex-wrap gap-1'>
                                {(c.domains || []).map((d) => (
                                  <Badge
                                    key={d}
                                    variant='secondary'
                                    className='font-mono text-[11px]'
                                  >
                                    {d}
                                  </Badge>
                                ))}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant={c.source === 'acme' ? 'default' : c.self_signed ? 'outline' : 'secondary'}
                              >
                                {c.source === 'acme'
                                  ? `ACME (${c.challenge_type || 'http-01'})`
                                  : c.self_signed
                                    ? t('Self-Signed', '自签名')
                                    : t('Uploaded CA', 'CA 上传')}
                              </Badge>
                            </TableCell>
                            <TableCell className='text-xs text-muted-foreground tabular-nums'>
                              {formatDateTimeFull(c.expires_at)}
                            </TableCell>
                            <TableCell className='text-right'>
                              <div className='inline-flex items-center gap-1'>
                                {c.source === 'acme' && (
                                  <Button
                                    variant='outline'
                                    size='sm'
                                    className='h-7 text-xs'
                                    disabled={renewingId === c.id}
                                    onClick={async () => {
                                      setRenewingId(c.id)
                                      try {
                                        await api.renewAcmeCert(c.id)
                                        toast.success(t('Certificate renewed', '证书续期成功'))
                                        reloadCerts()
                                      } catch (err) {
                                        toast.error(err instanceof Error ? err.message : 'Renew failed')
                                      } finally {
                                        setRenewingId(null)
                                      }
                                    }}
                                  >
                                    <RefreshCw className={`size-3 ${renewingId === c.id ? 'animate-spin' : ''}`} />
                                    {t('Renew', '续期')}
                                  </Button>
                                )}
                                <Button
                                  variant='ghost'
                                  size='sm'
                                  className='h-7 text-xs text-muted-foreground hover:text-destructive'
                                  onClick={() => setDeleteCertTarget(c)}
                                >
                                  <Trash2 className='size-3.5' />
                                  {t('Delete', '删除')}
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>
              </CardContent>
            </Card>

            <DnsProvidersPanel />

            {/* Card 3: Proxy & Client IP */}
            {server && (
              <form onSubmit={handleSaveProxy}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>
                      {t('Proxy & Client IP', '代理与源 IP 配置')}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'Prevent X-Forwarded-For spoofing against rate limits and denylists. Use Trusted Proxy mode when deployed behind a CDN or Nginx.',
                        '防止外部伪造 X-Forwarded-For 绕过限频与黑名单；部署在 CDN / Nginx 后方时建议使用可信代理安全解析'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-4'>
                    <div className='grid gap-3 sm:grid-cols-3'>
                      {[
                        {
                          id: 'trusted_proxy',
                          title: t('Trusted Proxy', '可信代理安全解析'),
                          desc: t(
                            'Parse forwarded headers only when the peer IP is in a trusted CIDR',
                            '仅当直连对端位于可信网段时解析代理头'
                          ),
                        },
                        {
                          id: 'socket_ip',
                          title: t('Direct Socket IP', '直连 TCP 地址'),
                          desc: t(
                            'Ignore all proxy headers and use the direct TCP peer IP',
                            '忽略所有代理头，直接取对端连接 IP'
                          ),
                        },
                        {
                          id: 'header',
                          title: t('Custom Header', '指定请求头'),
                          desc: t(
                            'Read client IP directly from a header such as CF-Connecting-IP',
                            '直接读取自定义头（如 CF-Connecting-IP）'
                          ),
                        },
                      ].map((opt) => (
                        <button
                          key={opt.id}
                          type='button'
                          onClick={() =>
                            setServer({ ...server, src_ip_mode: opt.id })
                          }
                          className={`rounded-lg border p-3.5 text-left transition-colors ${
                            server.src_ip_mode === opt.id
                              ? 'border-foreground/40 bg-muted/60'
                              : 'border-border hover:bg-muted/30'
                          }`}
                        >
                          <div className='text-sm font-medium'>{opt.title}</div>
                          <div className='mt-1 text-xs text-muted-foreground'>
                            {opt.desc}
                          </div>
                        </button>
                      ))}
                    </div>

                    <div className='grid gap-4 sm:grid-cols-2'>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Client IP Header', '源 IP 请求头')}
                        </Label>
                        <Input
                          value={server.src_ip_header}
                          onChange={(e) =>
                            setServer({
                              ...server,
                              src_ip_header: e.target.value,
                            })
                          }
                          placeholder='X-Forwarded-For'
                          className='font-mono text-xs'
                        />
                      </div>
                      <div className='flex items-center justify-between self-end rounded-lg border px-3.5 py-2.5'>
                        <div className='pe-3'>
                          <div className='text-sm font-medium'>
                            {t('Strict Path Forwarding', '严格路径转发')}
                          </div>
                          <div className='text-xs text-muted-foreground'>
                            {t(
                              'Prevent path normalization mismatches between proxy and origin',
                              '消除代理与源站路径解析差异'
                            )}
                          </div>
                        </div>
                        <Switch
                          checked={server.strict_path_forwarding}
                          onCheckedChange={(v) =>
                            setServer({
                              ...server,
                              strict_path_forwarding: v,
                            })
                          }
                        />
                      </div>
                    </div>

                    <div className='grid gap-1.5'>
                      <Label className='text-xs'>
                        {t(
                          'Trusted Proxy CIDRs (one per line)',
                          '可信代理 CIDR（每行一个）'
                        )}
                      </Label>
                      <Textarea
                        rows={3}
                        value={trustedProxiesText}
                        onChange={(e) => setTrustedProxiesText(e.target.value)}
                        placeholder={'127.0.0.1/32\n::1/128\n10.0.0.0/8'}
                        className='font-mono text-xs'
                      />
                    </div>
                    <div className='grid gap-4 border-t pt-4 sm:grid-cols-2'>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Global SSL Protocols (Hot-Reload)', '全局 TLS 合规协议（热生效）')}
                        </Label>
                        <Select
                          value={
                            (server.ssl_protocols ?? ['TLSv1.2', 'TLSv1.3']).includes(
                              'TLSv1.2'
                            )
                              ? 'tls12_13'
                              : 'tls13_only'
                          }
                          onValueChange={(v) =>
                            setServer({
                              ...server,
                              ssl_protocols:
                                v === 'tls13_only'
                                  ? ['TLSv1.3']
                                  : ['TLSv1.2', 'TLSv1.3'],
                            })
                          }
                        >
                          <SelectTrigger className='h-9 text-xs'>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value='tls12_13'>
                              TLS 1.2 + TLS 1.3 ({t('Recommended', '推荐')})
                            </SelectItem>
                            <SelectItem value='tls13_only'>
                              TLS 1.3 Only ({t('Strict', '严格')})
                            </SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className='flex items-center justify-between self-end rounded-lg border px-3.5 py-2.5'>
                        <div className='pe-3'>
                          <div className='text-sm font-medium'>
                            {t('Global PROXY Protocol v1/v2', '全局启用 PROXY Protocol')}
                          </div>
                          <div className='text-xs text-muted-foreground'>
                            {t(
                              'Parse client IP from HAProxy/NLB PROXY headers on default listener',
                              '在默认监听端口解析前置四层 LB 传入的 PROXY 协议头'
                            )}
                          </div>
                        </div>
                        <Switch
                          checked={Boolean(server.proxy_protocol_enabled)}
                          onCheckedChange={(v) =>
                            setServer({ ...server, proxy_protocol_enabled: v })
                          }
                        />
                      </div>
                    </div>
                  </CardContent>
                  <CardFooter className='justify-end border-t pt-4'>
                    <Button type='submit' size='sm' disabled={savingProxy}>
                      {savingProxy
                        ? t('Saving...', '保存中...')
                        : t('Save Proxy Settings', '保存代理配置')}
                    </Button>
                  </CardFooter>
                </Card>
              </form>
            )}

            {/* Card 4: Block Page & Protocol Limits */}
            {server && (
              <form onSubmit={handleSaveLimits}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>
                      {t('Block Page & Protocol Limits', '拦截页与协议限额')}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'Customize browser 403 block pages, opaque zero-oracle responses, and L0 protocol parsing limits',
                        '自定义浏览器 403 拦截页面、静默零预言机模式与 L0 协议解析上限'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-5'>
                    <div className='grid gap-5 lg:grid-cols-2'>
                      <div className='space-y-3.5'>
                        <div className='grid gap-1.5'>
                          <Label className='text-xs'>
                            {t('Block Page Title', '自定义拦截页标题')}
                          </Label>
                          <Input
                            value={server.custom_block_title}
                            onChange={(e) =>
                              setServer({
                                ...server,
                                custom_block_title: e.target.value,
                              })
                            }
                          />
                        </div>
                        <div className='grid gap-1.5'>
                          <Label className='text-xs'>
                            {t('Block Page Message', '自定义拦截页说明')}
                          </Label>
                          <Textarea
                            rows={2}
                            value={server.custom_block_message}
                            onChange={(e) =>
                              setServer({
                                ...server,
                                custom_block_message: e.target.value,
                              })
                            }
                          />
                        </div>
                        <div className='flex items-center justify-between rounded-lg border p-3.5'>
                          <div className='pe-3'>
                            <div className='text-sm font-medium'>
                              {t('Opaque Block Responses', '静默零预言机响应')}
                            </div>
                            <div className='text-xs text-muted-foreground'>
                              {t(
                                'Strip rule IDs, risk scores, and WAF signatures from 403 responses',
                                '403 响应剥离规则 ID、评分与 WAF 标识'
                              )}
                            </div>
                          </div>
                          <Switch
                            checked={server.opaque_block_responses}
                            onCheckedChange={(v) =>
                              setServer({
                                ...server,
                                opaque_block_responses: v,
                              })
                            }
                          />
                        </div>
                        {stealth && (
                          <div className='flex items-center justify-between rounded-lg border p-3.5'>
                            <div className='pe-3'>
                              <div className='text-sm font-medium'>
                                {t('Stealth Anti-AI Mode', 'AI 无感反渗透隐身模式')}
                              </div>
                              <div className='text-xs text-muted-foreground'>
                                {t(
                                  'Remove x-protected-by globally and mirror upstream responses for stealth anti-AI defense',
                                  '全局隐藏 x-protected-by 与 WAF 标识，启用上游同构假阴性拦截与无痕黑洞（细项可在「蜜罐反制」页调整）'
                                )}
                              </div>
                            </div>
                            <Switch
                              checked={stealth.enabled}
                              onCheckedChange={(v) =>
                                setStealth({
                                  ...stealth,
                                  enabled: v,
                                })
                              }
                            />
                          </div>
                        )}
                      </div>

                      {/* Live Preview */}
                      <div className='flex flex-col items-center justify-center space-y-2 rounded-xl border bg-muted/35 p-6 text-center'>
                        <div className='flex size-10 items-center justify-center rounded-lg border bg-card text-destructive'>
                          <ShieldAlert className='size-5' />
                        </div>
                        <div className='text-sm font-semibold'>
                          {server.opaque_block_responses
                            ? '403 Forbidden'
                            : server.custom_block_title ||
                              'Blocked For Attack Detected'}
                        </div>
                        <p className='max-w-xs text-xs text-muted-foreground'>
                          {server.opaque_block_responses
                            ? t(
                                'Opaque mode is enabled. Only a minimal denial response is returned.',
                                '静默模式已启用，仅返回精简拒绝响应。'
                              )
                            : server.custom_block_message ||
                              'This request was intercepted by NanoWAF security protection.'}
                        </p>
                        {!server.opaque_block_responses && (
                          <div className='pt-1 font-mono text-[11px] text-muted-foreground'>
                            Event ID: 8a3f91bc · NanoWAF
                          </div>
                        )}
                      </div>
                    </div>

                    <div className='grid grid-cols-2 gap-3 border-t pt-4 sm:grid-cols-4'>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Max Body (Bytes)', '最大 Body (Bytes)')}
                        </Label>
                        <Input
                          type='number'
                          value={server.max_body_bytes}
                          onChange={(e) =>
                            setServer({
                              ...server,
                              max_body_bytes: Number(e.target.value) || 2097152,
                            })
                          }
                          className='font-mono text-xs'
                        />
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Max Headers', '最大 Header 数')}
                        </Label>
                        <Input
                          type='number'
                          value={server.max_headers}
                          onChange={(e) =>
                            setServer({
                              ...server,
                              max_headers: Number(e.target.value) || 100,
                            })
                          }
                          className='font-mono text-xs'
                        />
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Max Header Bytes', 'Header 字节上限')}
                        </Label>
                        <Input
                          type='number'
                          value={server.max_header_bytes}
                          onChange={(e) =>
                            setServer({
                              ...server,
                              max_header_bytes: Number(e.target.value) || 16384,
                            })
                          }
                          className='font-mono text-xs'
                        />
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Max JSON Depth', 'JSON 嵌套深度')}
                        </Label>
                        <Input
                          type='number'
                          value={server.max_json_depth}
                          onChange={(e) =>
                            setServer({
                              ...server,
                              max_json_depth: Number(e.target.value) || 32,
                            })
                          }
                          className='font-mono text-xs'
                        />
                      </div>
                    </div>
                  </CardContent>
                  <CardFooter className='justify-end border-t pt-4'>
                    <Button type='submit' size='sm' disabled={savingLimits}>
                      {savingLimits
                        ? t('Saving...', '保存中...')
                        : t('Save Block Page & Limits', '保存拦截页与限额')}
                    </Button>
                  </CardFooter>
                </Card>
              </form>
            )}
          </TabsContent>

          {/* TAB 2: Alerts & Fingerprints (Alert Channels / IP Feeds / JA4 Denylist / Custom Error Pages) */}
          <TabsContent value='alerts' className='space-y-5'>
            <VipProtectionPanels />
          </TabsContent>

          {/* TAB 3: Console Security */}
          <TabsContent value='console' className='space-y-5'>
            {server && (
              <form onSubmit={handleSaveConsole}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>
                      {t(
                        'Global Guard Mode & SIEM Audit',
                        '全局防护模式与 SIEM 审计'
                      )}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'Configure the default guard mode, L1/L3 detection toggles, and structured JSONL audit log path',
                        '配置默认防护模式、L1/L3 引擎开关以及结构化 JSONL 审计日志落盘路径'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-5'>
                    <div className='grid gap-4 sm:grid-cols-3'>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Global Guard Mode', '全局默认防护模式')}
                        </Label>
                        <Select
                          value={server.mode}
                          onValueChange={(v) =>
                            setServer({ ...server, mode: v as GuardMode })
                          }
                        >
                          <SelectTrigger className='w-full'>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value='deceive'>
                              {t('Deceive (Recommended)', '反AI欺骗（推荐）')}
                            </SelectItem>
                            <SelectItem value='block'>
                              {t('Block', '硬阻断')}
                            </SelectItem>
                            <SelectItem value='monitor'>
                              {t('Monitor', '观察模式')}
                            </SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Proxy Listen Address', '代理监听地址（热生效）')}
                        </Label>
                        <Input
                          value={server.proxy_listen}
                          onChange={(e) =>
                            setServer({
                              ...server,
                              proxy_listen: e.target.value,
                            })
                          }
                          className='font-mono text-xs'
                        />
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>
                          {t('Admin Listen Address', '管理台监听地址')}
                        </Label>
                        <Input
                          value={server.admin_listen}
                          disabled
                          className='font-mono text-xs'
                        />
                      </div>
                    </div>

                    <div className='grid gap-4 lg:grid-cols-2'>
                      {l1 && (
                        <div className='space-y-3 rounded-lg border p-4'>
                          <div className='flex items-center justify-between'>
                            <div>
                              <div className='text-sm font-medium'>
                                {t('L1 Semantic Engine', 'L1 语义检测引擎')}
                              </div>
                              <div className='text-xs text-muted-foreground'>
                                {t(
                                  'SQL/JS AST parsing and composite risk scoring',
                                  'SQL/JS AST 语法分析与综合风险评分'
                                )}
                              </div>
                            </div>
                            <Switch
                              checked={l1.enabled}
                              onCheckedChange={(v) =>
                                setL1({ ...l1, enabled: v })
                              }
                            />
                          </div>
                          <div className='grid gap-1.5 border-t pt-3'>
                            <Label className='text-xs'>
                              {t('Default Block Threshold', '默认拦截阈值')}
                            </Label>
                            <Input
                              type='number'
                              min={10}
                              max={200}
                              value={l1.block_threshold}
                              onChange={(e) =>
                                setL1({
                                  ...l1,
                                  block_threshold:
                                    Number(e.target.value) || 60,
                                })
                              }
                              className='max-w-[160px] font-mono text-xs'
                            />
                          </div>
                        </div>
                      )}

                      {respGuard && (
                        <div className='space-y-3 rounded-lg border p-4'>
                          <div className='flex items-center justify-between'>
                            <div>
                              <div className='text-sm font-medium'>
                                {t('L3 Response DLP', 'L3 响应防泄漏 DLP')}
                              </div>
                              <div className='text-xs text-muted-foreground'>
                                {t(
                                  'Prevent secret leakage and suppress error oracles',
                                  '阻断敏感密钥外泄并消除报错预言机'
                                )}
                              </div>
                            </div>
                            <Switch
                              checked={respGuard.enabled}
                              onCheckedChange={(v) =>
                                setRespGuard({ ...respGuard, enabled: v })
                              }
                            />
                          </div>
                          {respGuard.enabled && (
                            <div className='space-y-2 border-t pt-3'>
                              <div className='flex items-center justify-between text-xs'>
                                <span>
                                  {t(
                                    'Block sensitive file and secret leaks',
                                    '拦截敏感文件与密钥泄漏'
                                  )}
                                </span>
                                <Switch
                                  checked={respGuard.block_sensitive_leaks}
                                  onCheckedChange={(v) =>
                                    setRespGuard({
                                      ...respGuard,
                                      block_sensitive_leaks: v,
                                    })
                                  }
                                />
                              </div>
                              <div className='flex items-center justify-between text-xs'>
                                <span>
                                  {t(
                                    'Detect SQL and template error oracles',
                                    '检测 SQL / 模板报错预言机'
                                  )}
                                </span>
                                <Switch
                                  checked={respGuard.detect_error_oracles}
                                  onCheckedChange={(v) =>
                                    setRespGuard({
                                      ...respGuard,
                                      detect_error_oracles: v,
                                    })
                                  }
                                />
                              </div>
                              <div className='flex items-center justify-between text-xs'>
                                <span>
                                  {t(
                                    'Sanitize upstream 5xx stack traces for scanners',
                                    '对扫描器折叠上游 5xx 堆栈'
                                  )}
                                </span>
                                <Switch
                                  checked={respGuard.sanitize_5xx_errors}
                                  onCheckedChange={(v) =>
                                    setRespGuard({
                                      ...respGuard,
                                      sanitize_5xx_errors: v,
                                    })
                                  }
                                />
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    <div className='grid gap-1.5'>
                      <Label className='text-xs'>
                        {t(
                          'SIEM JSONL Audit Log Path (leave blank to disable)',
                          'SIEM JSONL 审计日志路径（留空不落盘）'
                        )}
                      </Label>
                      <Input
                        value={server.audit_log_path ?? ''}
                        onChange={(e) =>
                          setServer({
                            ...server,
                            audit_log_path: e.target.value || null,
                          })
                        }
                        placeholder='/var/log/nanowaf/audit.jsonl'
                        className='max-w-xl font-mono text-xs'
                      />
                    </div>
                  </CardContent>
                  <CardFooter className='justify-end border-t pt-4'>
                    <Button type='submit' size='sm' disabled={savingConsole}>
                      {savingConsole
                        ? t('Saving...', '保存中...')
                        : t('Save Console Settings', '保存控制台配置')}
                    </Button>
                  </CardFooter>
                </Card>
              </form>
            )}

            {/* Admin Password Card */}
            <form onSubmit={handleChangePassword}>
              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Change Admin Password', '修改管理员密码')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Update the console administrator password and persist it to configuration',
                      '修改控制台管理员登录密码并立即持久化至配置文件'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className='max-w-2xl space-y-4'>
                  <div className='grid gap-1.5'>
                    <Label className='text-xs'>
                      {t('Current Password', '当前密码')}
                      {authDisabled
                        ? t(
                            ' (optional when auth is disabled)',
                            '（免鉴权模式可留空）'
                          )
                        : ''}
                    </Label>
                    <Input
                      type='password'
                      value={curPw}
                      onChange={(e) => setCurPw(e.target.value)}
                      placeholder={t('Enter current password', '请输入当前密码')}
                    />
                  </div>
                  <div className='grid gap-4 sm:grid-cols-2'>
                    <div className='grid gap-1.5'>
                      <Label className='text-xs'>
                        {t(
                          'New Password (min 6 characters)',
                          '新密码（至少 6 位）'
                        )}
                      </Label>
                      <Input
                        type='password'
                        value={newPw}
                        onChange={(e) => setNewPw(e.target.value)}
                        placeholder={t('Enter new password', '请输入新密码')}
                      />
                    </div>
                    <div className='grid gap-1.5'>
                      <Label className='text-xs'>
                        {t('Confirm New Password', '确认新密码')}
                      </Label>
                      <Input
                        type='password'
                        value={confirmPw}
                        onChange={(e) => setConfirmPw(e.target.value)}
                        placeholder={t(
                          'Re-enter new password',
                          '请再次输入新密码'
                        )}
                      />
                    </div>
                  </div>
                </CardContent>
                <CardFooter className='justify-end border-t pt-4'>
                  <Button type='submit' size='sm' disabled={savingPw}>
                    {savingPw
                      ? t('Updating...', '更新中...')
                      : t('Update Password', '更新密码')}
                  </Button>
                </CardFooter>
              </Card>
            </form>

            <VipConsolePanels />
            <EnterpriseConsolePanels />
          </TabsContent>

          {/* TAB 4: Engines (OpenAPI / NanoScore) */}
          <TabsContent value='engine' className='space-y-6'>
            <GeoAndSubscriptionsPanel />
            <OpenApiSchemaPage embedded />
            <NanoScoreModelPage embedded />
          </TabsContent>
        </Tabs>

        <AcmeCertDialog
          open={acmeOpen}
          onOpenChange={setAcmeOpen}
          onCreated={reloadCerts}
        />
        <UploadCertDialog
          open={uploadCertOpen}
          onOpenChange={setUploadCertOpen}
          onCreated={reloadCerts}
        />
        <SelfSignedCertDialog
          open={selfSignedOpen}
          onOpenChange={setSelfSignedOpen}
          onCreated={reloadCerts}
        />
        <ConfirmDialog
          open={Boolean(deleteCertTarget)}
          onOpenChange={(o) => !o && setDeleteCertTarget(null)}
          title={t('Delete SSL Certificate', '删除 SSL 证书')}
          desc={t(
            `Delete certificate "${deleteCertTarget?.name ?? ''}"? Sites using it will fall back to the default TLS configuration.`,
            `确定删除证书「${deleteCertTarget?.name ?? ''}」吗？绑定该证书的应用将回退默认 TLS 配置。`
          )}
          confirmText={t('Delete Certificate', '删除证书')}
          destructive
          isLoading={deletingCert}
          handleConfirm={handleConfirmDeleteCert}
        />
      </Main>
    </>
  )
}
