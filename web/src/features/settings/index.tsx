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
  ResponseGuardConfig,
  ServerSettings,
  SslCertConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull } from '@/lib/format'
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
  SelfSignedCertDialog,
  UploadCertDialog,
} from '@/features/sites/cert-dialogs'
import { NanoScoreModelPage } from '@/features/deception/model-page'
import { OpenApiSchemaPage } from '@/features/deception/schema-page'
import { VipConsolePanels } from './vip-console-panels'
import { VipProtectionPanels } from './vip-protection-panels'

export function Settings() {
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
  const [l1, setL1] = useState<L1WebConfig | null>(null)
  const [respGuard, setRespGuard] = useState<ResponseGuardConfig | null>(null)
  const [trustedProxiesText, setTrustedProxiesText] = useState('')
  const [savingProxy, setSavingProxy] = useState(false)
  const [savingLimits, setSavingLimits] = useState(false)
  const [savingConsole, setSavingConsole] = useState(false)

  // --- SSL Certs State ---
  const [certs, setCerts] = useState<SslCertConfig[]>([])
  const [tlsActive, setTlsActive] = useState(false)
  const [uploadCertOpen, setUploadCertOpen] = useState(false)
  const [selfSignedOpen, setSelfSignedOpen] = useState(false)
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
      setL1(sys.l1_web)
      setRespGuard(sys.response_guard)
      setTrustedProxiesText((sys.server.trusted_proxies || []).join('\n'))
      setCerts(certRes.certs || [])
      setTlsActive(Boolean(certRes.tls_active))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载通用设置失败')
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
    setTlsActive(Boolean(res.tls_active))
  }

  const handleConfirmDeleteCert = async () => {
    if (!deleteCertTarget) return
    setDeletingCert(true)
    try {
      await api.deleteCert(deleteCertTarget.id)
      toast.success(`证书「${deleteCertTarget.name}」已删除`)
      setDeleteCertTarget(null)
      await reloadCerts()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除证书失败')
    } finally {
      setDeletingCert(false)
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
        },
      })
      toast.success('代理与源 IP 配置已保存')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存失败')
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
      })
      toast.success('拦截页与协议限额已保存')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存失败')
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
      await api.updateSystemSettings({
        server: {
          mode: server.mode,
          audit_log_path: server.audit_log_path?.trim() || null,
        },
        ...(l1 ? { l1_web: l1 } : {}),
        ...(respGuard ? { response_guard: respGuard } : {}),
      })
      setGlobalMode(server.mode)
      toast.success('控制台运行配置与审计路径已保存')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存失败')
    } finally {
      setSavingConsole(false)
    }
  }

  // --- Handlers: Password ---
  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newPw.length < 6) {
      toast.error('新密码长度至少 6 位')
      return
    }
    if (newPw !== confirmPw) {
      toast.error('两次输入的新密码不一致')
      return
    }
    setSavingPw(true)
    try {
      await api.changePassword(curPw, newPw)
      toast.success('管理员密码已更新')
      setCurPw('')
      setNewPw('')
      setConfirmPw('')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '修改密码失败')
    } finally {
      setSavingPw(false)
    }
  }

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title='通用设置'
          description='管理 SSL 证书、代理源 IP、拦截页限额、告警指纹、控制台安全与高级引擎'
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
              刷新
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
              网络与证书
            </TabsTrigger>
            <TabsTrigger value='alerts' className='h-7 gap-1.5 px-3.5 text-xs'>
              <BellRing className='size-3.5' />
              告警与指纹
            </TabsTrigger>
            <TabsTrigger value='console' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldCheck className='size-3.5' />
              控制台安全
            </TabsTrigger>
            <TabsTrigger value='engine' className='h-7 gap-1.5 px-3.5 text-xs'>
              <Cpu className='size-3.5' />
              高级引擎
            </TabsTrigger>
          </TabsList>

          {/* TAB 1: 网络与证书（SSL 证书 / 代理源 IP / 拦截页与限额） */}
          <TabsContent value='network' className='space-y-5'>
            {/* Card 1: SSL 证书管理 */}
            <Card className='rounded-xl border-border/70 shadow-2xs'>
              <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-2 space-y-0'>
                <div>
                  <CardTitle className='text-base'>SSL 证书管理</CardTitle>
                  <CardDescription className='flex items-center gap-2 pt-0.5'>
                    <span
                      className={`size-2 rounded-full ${
                        tlsActive ? 'bg-emerald-500' : 'bg-muted-foreground/40'
                      }`}
                    />
                    <span>
                      {tlsActive
                        ? `TLS SNI 监听已激活 · 共 ${certs.length} 张证书`
                        : '托管多域名 SNI 证书，上传或自签后无需重启热生效'}
                    </span>
                  </CardDescription>
                </div>
                <div className='flex items-center gap-2'>
                  <Button
                    variant='outline'
                    size='sm'
                    className='h-8 text-xs'
                    onClick={() => setSelfSignedOpen(true)}
                  >
                    <Wand2 className='size-3.5' />
                    一键自签
                  </Button>
                  <Button
                    size='sm'
                    className='h-8 text-xs'
                    onClick={() => setUploadCertOpen(true)}
                  >
                    <Upload className='size-3.5' />
                    上传证书
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className='overflow-hidden rounded-lg border'>
                  <Table>
                    <TableHeader>
                      <TableRow className='bg-muted/30 hover:bg-muted/30'>
                        <TableHead className='ps-4'>证书名称</TableHead>
                        <TableHead>绑定域名</TableHead>
                        <TableHead>来源</TableHead>
                        <TableHead>有效期</TableHead>
                        <TableHead className='pe-4 text-right'>操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {certs.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={5} className='py-8 text-center'>
                            <div className='flex flex-col items-center gap-1.5 text-muted-foreground'>
                              <Lock className='size-5 opacity-50' />
                              <span className='text-xs'>
                                暂无 SSL 证书，点击右上角上传或签发自签名证书
                              </span>
                            </div>
                          </TableCell>
                        </TableRow>
                      ) : (
                        certs.map((c) => (
                          <TableRow key={c.id}>
                            <TableCell className='text-xs font-medium'>
                              {c.name}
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
                                variant={c.self_signed ? 'outline' : 'default'}
                              >
                                {c.self_signed ? '自签名' : 'CA 上传'}
                              </Badge>
                            </TableCell>
                            <TableCell className='text-xs text-muted-foreground tabular-nums'>
                              {formatDateTimeFull(c.expires_at)}
                            </TableCell>
                            <TableCell className='text-right'>
                              <Button
                                variant='ghost'
                                size='sm'
                                className='h-7 text-xs text-muted-foreground hover:text-destructive'
                                onClick={() => setDeleteCertTarget(c)}
                              >
                                <Trash2 className='size-3.5' />
                                删除
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>
              </CardContent>
            </Card>

            {/* Card 3: 代理与源 IP 配置 */}
            {server && (
              <form onSubmit={handleSaveProxy}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>代理与源 IP 配置</CardTitle>
                    <CardDescription>
                      防止外部伪造 X-Forwarded-For 绕过限频与黑名单；部署在 CDN / Nginx 后方时建议使用可信代理安全解析
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-4'>
                    <div className='grid gap-3 sm:grid-cols-3'>
                      {[
                        {
                          id: 'trusted_proxy',
                          title: '可信代理安全解析',
                          desc: '仅当直连对端位于可信网段时解析代理头',
                        },
                        {
                          id: 'socket_ip',
                          title: '直连 TCP 地址',
                          desc: '忽略所有代理头，直接取对端连接 IP',
                        },
                        {
                          id: 'header',
                          title: '指定请求头',
                          desc: '直接读取自定义头（如 CF-Connecting-IP）',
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
                        <Label className='text-xs'>源 IP 请求头</Label>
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
                          <div className='text-sm font-medium'>严格路径转发</div>
                          <div className='text-xs text-muted-foreground'>
                            消除代理与源站路径解析差异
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
                      <Label className='text-xs'>可信代理 CIDR（每行一个）</Label>
                      <Textarea
                        rows={3}
                        value={trustedProxiesText}
                        onChange={(e) => setTrustedProxiesText(e.target.value)}
                        placeholder={'127.0.0.1/32\n::1/128\n10.0.0.0/8'}
                        className='font-mono text-xs'
                      />
                    </div>
                  </CardContent>
                  <CardFooter className='justify-end border-t pt-4'>
                    <Button type='submit' size='sm' disabled={savingProxy}>
                      {savingProxy ? '保存中...' : '保存代理配置'}
                    </Button>
                  </CardFooter>
                </Card>
              </form>
            )}

            {/* Card 4: 拦截页与协议限额 */}
            {server && (
              <form onSubmit={handleSaveLimits}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>拦截页与协议限额</CardTitle>
                    <CardDescription>
                      自定义浏览器 403 拦截页面、静默零预言机模式与 L0 协议解析上限
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-5'>
                    <div className='grid gap-5 lg:grid-cols-2'>
                      <div className='space-y-3.5'>
                        <div className='grid gap-1.5'>
                          <Label className='text-xs'>自定义拦截页标题</Label>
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
                          <Label className='text-xs'>自定义拦截页说明</Label>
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
                              静默零预言机响应
                            </div>
                            <div className='text-xs text-muted-foreground'>
                              403 响应剥离规则 ID、评分与 WAF 标识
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
                            ? '静默模式已启用，仅返回精简拒绝响应。'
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
                        <Label className='text-xs'>最大 Body (Bytes)</Label>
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
                        <Label className='text-xs'>最大 Header 数</Label>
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
                        <Label className='text-xs'>Header 字节上限</Label>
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
                        <Label className='text-xs'>JSON 嵌套深度</Label>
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
                      {savingLimits ? '保存中...' : '保存拦截页与限额'}
                    </Button>
                  </CardFooter>
                </Card>
              </form>
            )}
          </TabsContent>

          {/* TAB 2: 告警与指纹（告警通道 / 威胁情报 / JA4 黑名单 / 自定义状态页） */}
          <TabsContent value='alerts' className='space-y-5'>
            <VipProtectionPanels />
          </TabsContent>

          {/* TAB 3: 控制台安全 */}
          <TabsContent value='console' className='space-y-5'>
            {server && (
              <form onSubmit={handleSaveConsole}>
                <Card className='rounded-xl border-border/70 shadow-2xs'>
                  <CardHeader>
                    <CardTitle className='text-base'>
                      全局防护模式与 SIEM 审计
                    </CardTitle>
                    <CardDescription>
                      配置默认防护模式、L1/L3 引擎开关以及结构化 JSONL 审计日志落盘路径
                    </CardDescription>
                  </CardHeader>
                  <CardContent className='space-y-5'>
                    <div className='grid gap-4 sm:grid-cols-3'>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>全局默认防护模式</Label>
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
                              反AI欺骗（推荐）
                            </SelectItem>
                            <SelectItem value='block'>硬阻断</SelectItem>
                            <SelectItem value='monitor'>观察模式</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>代理监听地址</Label>
                        <Input
                          value={server.proxy_listen}
                          disabled
                          className='font-mono text-xs'
                        />
                      </div>
                      <div className='grid gap-1.5'>
                        <Label className='text-xs'>管理台监听地址</Label>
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
                                L1 语义检测引擎
                              </div>
                              <div className='text-xs text-muted-foreground'>
                                SQL/JS AST 语法分析与综合风险评分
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
                            <Label className='text-xs'>默认拦截阈值</Label>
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
                                L3 响应防泄漏 DLP
                              </div>
                              <div className='text-xs text-muted-foreground'>
                                阻断敏感密钥外泄并消除报错预言机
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
                                <span>拦截敏感文件与密钥泄漏</span>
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
                                <span>检测 SQL / 模板报错预言机</span>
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
                                <span>对扫描器折叠上游 5xx 堆栈</span>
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
                        SIEM JSONL 审计日志路径（留空不落盘）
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
                      {savingConsole ? '保存中...' : '保存控制台配置'}
                    </Button>
                  </CardFooter>
                </Card>
              </form>
            )}

            {/* Admin Password Card */}
            <form onSubmit={handleChangePassword}>
              <Card className='rounded-xl border-border/70 shadow-2xs'>
                <CardHeader>
                  <CardTitle className='text-base'>修改管理员密码</CardTitle>
                  <CardDescription>
                    修改控制台管理员登录密码并立即持久化至配置文件
                  </CardDescription>
                </CardHeader>
                <CardContent className='max-w-2xl space-y-4'>
                  <div className='grid gap-1.5'>
                    <Label className='text-xs'>
                      当前密码{authDisabled ? '（免鉴权模式可留空）' : ''}
                    </Label>
                    <Input
                      type='password'
                      value={curPw}
                      onChange={(e) => setCurPw(e.target.value)}
                      placeholder='请输入当前密码'
                    />
                  </div>
                  <div className='grid gap-4 sm:grid-cols-2'>
                    <div className='grid gap-1.5'>
                      <Label className='text-xs'>新密码（至少 6 位）</Label>
                      <Input
                        type='password'
                        value={newPw}
                        onChange={(e) => setNewPw(e.target.value)}
                        placeholder='请输入新密码'
                      />
                    </div>
                    <div className='grid gap-1.5'>
                      <Label className='text-xs'>确认新密码</Label>
                      <Input
                        type='password'
                        value={confirmPw}
                        onChange={(e) => setConfirmPw(e.target.value)}
                        placeholder='请再次输入新密码'
                      />
                    </div>
                  </div>
                </CardContent>
                <CardFooter className='justify-end border-t pt-4'>
                  <Button type='submit' size='sm' disabled={savingPw}>
                    {savingPw ? '更新中...' : '更新密码'}
                  </Button>
                </CardFooter>
              </Card>
            </form>

            <VipConsolePanels />
          </TabsContent>

          {/* TAB 3: 高级引擎 (OpenAPI / NanoScore) */}
          <TabsContent value='engine' className='space-y-6'>
            <OpenApiSchemaPage embedded />
            <NanoScoreModelPage embedded />
          </TabsContent>
        </Tabs>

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
          title='删除 SSL 证书'
          desc={`确定删除证书「${deleteCertTarget?.name ?? ''}」吗？绑定该证书的应用将回退默认 TLS 配置。`}
          confirmText='删除证书'
          destructive
          isLoading={deletingCert}
          handleConfirm={handleConfirmDeleteCert}
        />
      </Main>
    </>
  )
}
