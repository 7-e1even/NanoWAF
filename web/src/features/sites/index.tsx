import { useCallback, useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import {
  ArrowRight,
  Globe,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Terminal,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type {
  GuardMode,
  RouteConfig,
  SiteTrafficCounter,
  SslCertConfig,
} from '@/types/api'
import { api } from '@/lib/api'
import { formatNumber } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { GateQuickDialog, type GateKind } from './gate-quick-dialog'
import { NginxDialog } from './nginx-dialog'
import { SiteEditorDialog } from './site-editor-dialog'
import { SiteVipDialog, type SiteVipTab } from './site-vip-dialog'

export function SitesListPage() {
  const [sites, setSites] = useState<RouteConfig[]>([])
  const [siteStats, setSiteStats] = useState<Record<string, SiteTrafficCounter>>(
    {}
  )
  const [certs, setCerts] = useState<SslCertConfig[]>([])
  const [tlsActive, setTlsActive] = useState(false)
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [busyKey, setBusyKey] = useState<string | null>(null)

  const [editorOpen, setEditorOpen] = useState(false)
  const [editingSite, setEditingSite] = useState<RouteConfig | null>(null)
  const [nginxSite, setNginxSite] = useState<{ id: string; name: string } | null>(
    null
  )
  const [gateModal, setGateModal] = useState<{
    site: RouteConfig
    gate: GateKind
  } | null>(null)
  const [vipModal, setVipModal] = useState<{
    site: RouteConfig
    tab: SiteVipTab
  } | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RouteConfig | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadData = useCallback(async () => {
    setLoading(true)
    try {
      const [sRes, cRes] = await Promise.all([api.getSites(), api.getCerts()])
      setSites(sRes.sites || [])
      setSiteStats(sRes.site_stats || {})
      setCerts(cRes.certs || [])
      setTlsActive(Boolean(cRes.tls_active))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载防护应用失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  const patchSiteOptimistic = async (
    site: RouteConfig,
    updated: RouteConfig,
    key: string,
    successMsg: string
  ) => {
    if (busyKey === key) return
    setBusyKey(key)
    setSites((prev) => prev.map((s) => (s.id === site.id ? updated : s)))
    try {
      await api.updateSite(site.id, updated)
      toast.success(successMsg)
    } catch (err) {
      setSites((prev) => prev.map((s) => (s.id === site.id ? site : s)))
      toast.error(err instanceof Error ? err.message : '更新失败')
    } finally {
      setBusyKey(null)
    }
  }

  const handleSaveSite = async (site: RouteConfig, isEdit: boolean) => {
    if (isEdit) {
      await api.updateSite(site.id, site)
      toast.success(`应用「${site.name}」已更新`)
    } else {
      await api.createSite(site)
      toast.success(`应用「${site.name}」已创建`)
    }
    await loadData()
  }

  const handleSaveGate = async (updated: RouteConfig, gateLabel: string) => {
    await api.updateSite(updated.id, updated)
    toast.success(`${updated.name} · ${gateLabel}已保存`)
    await loadData()
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteSite(deleteTarget.id)
      toast.success(`应用「${deleteTarget.name}」已删除`)
      setDeleteTarget(null)
      await loadData()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除应用失败')
    } finally {
      setDeleting(false)
    }
  }

  const q = search.trim().toLowerCase()
  const filteredSites = sites.filter(
    (s) =>
      !q ||
      s.name.toLowerCase().includes(q) ||
      s.upstream.toLowerCase().includes(q) ||
      s.path_prefix.toLowerCase().includes(q) ||
      (s.hosts || []).some((h) => h.toLowerCase().includes(q))
  )

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title='防护应用'
          badge={
            <Badge
              variant='secondary'
              className='rounded-full px-2.5 py-0.5 text-xs font-normal tabular-nums'
            >
              共 {sites.length} 个应用
            </Badge>
          }
          description='管理反代域名、上游服务与各应用独立的安全能力开关（CC、人机验证、认证、防篡改等）'
          actions={
            <>
              <div className='relative w-52 sm:w-64'>
                <Search className='absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground' />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder='搜索应用名、域名或上游...'
                  className='h-9 bg-card ps-9 text-xs'
                />
              </div>

              <Button
                variant='outline'
                size='sm'
                className='h-9 bg-card text-xs'
                asChild
              >
                <Link to='/settings' search={{ tab: 'network' }}>
                  <Network className='size-3.5' />
                  代理与源 IP
                </Link>
              </Button>

              <Button
                variant='outline'
                size='icon'
                className='size-9 bg-card'
                onClick={loadData}
                disabled={loading}
                title='刷新应用列表'
              >
                <RefreshCw
                  className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
                />
              </Button>

              <Button
                size='sm'
                className='h-9 px-3.5 text-xs'
                onClick={() => {
                  setEditingSite(null)
                  setEditorOpen(true)
                }}
              >
                <Plus className='size-4' />
                添加应用
              </Button>
            </>
          }
        />

        {/* Spacious Horizontal App Cards */}
        {filteredSites.length === 0 ? (
          <div className='flex flex-col items-center justify-center gap-3 rounded-xl border border-border/70 bg-card py-16 text-center shadow-2xs'>
            <div className='flex size-12 items-center justify-center rounded-xl border bg-muted/50 text-muted-foreground'>
              <Globe className='size-6' />
            </div>
            <div className='space-y-1'>
              <p className='text-sm font-medium text-foreground'>
                {sites.length === 0 ? '尚未接入任何防护应用' : '未找到匹配的应用'}
              </p>
              <p className='text-xs text-muted-foreground'>
                {sites.length === 0
                  ? '添加首个 Web 应用或 API 网关，即可启用语义分析、反 AI 欺骗与安全门禁'
                  : '请尝试修改搜索关键词或清空过滤条件'}
              </p>
            </div>
            {sites.length === 0 && (
              <Button
                size='sm'
                className='mt-1'
                onClick={() => {
                  setEditingSite(null)
                  setEditorOpen(true)
                }}
              >
                <Plus className='size-4' />
                添加首个应用
              </Button>
            )}
          </div>
        ) : (
          <div className='space-y-3'>
            {filteredSites.map((site) => {
              const stats = siteStats[site.name] || {
                access: 0,
                blocked: 0,
                deceived: 0,
                status_4xx: 0,
                status_5xx: 0,
              }
              const upstreams =
                site.upstreams && site.upstreams.length > 0
                  ? site.upstreams
                  : [site.upstream]
              const certObj = certs.find((c) => c.id === site.cert_id)
              const isHttps = Boolean(certObj || tlsActive)

              const gateButtons: {
                kind: GateKind
                label: string
                active: boolean
                detail?: string
              }[] = [
                {
                  kind: 'captcha',
                  label: '人机验证',
                  active: site.captcha.enabled,
                  detail: site.captcha.enabled
                    ? `${site.captcha.difficulty}b`
                    : undefined,
                },
                {
                  kind: 'auth',
                  label: '身份认证',
                  active: site.auth.enabled,
                  detail: site.auth.enabled
                    ? `${site.auth.users.length}人`
                    : undefined,
                },
                {
                  kind: 'dynamic',
                  label: '动态防护',
                  active: site.dynamic_protect.enabled,
                  detail: site.dynamic_protect.enabled
                    ? site.dynamic_protect.protect_js
                      ? 'H+J'
                      : 'HTML'
                    : undefined,
                },
                {
                  kind: 'cc',
                  label: 'CC 限频',
                  active: site.cc.enabled,
                  detail: site.cc.enabled
                    ? `${site.cc.max_requests}/${site.cc.window_secs}s`
                    : undefined,
                },
              ]

              return (
                <div
                  key={site.id}
                  className={`rounded-xl border border-border/70 bg-card px-6 py-4 shadow-2xs transition-colors hover:border-border ${
                    !site.enabled ? 'opacity-65' : ''
                  }`}
                >
                  {/* Top Row: Switch + App Identity + Run Mode + Stats + Actions */}
                  <div className='flex flex-col justify-between gap-4 lg:flex-row lg:items-center'>
                    <div className='flex min-w-0 items-start gap-3.5'>
                      <div className='pt-0.5'>
                        <Switch
                          checked={site.enabled}
                          disabled={busyKey === `${site.id}:enabled`}
                          onCheckedChange={(checked) =>
                            patchSiteOptimistic(
                              site,
                              { ...site, enabled: checked },
                              `${site.id}:enabled`,
                              `应用「${site.name}」已${checked ? '启用' : '停用'}`
                            )
                          }
                          aria-label={`切换 ${site.name} 启用状态`}
                        />
                      </div>

                      <div className='min-w-0 space-y-1.5'>
                        <div className='flex flex-wrap items-center gap-2'>
                          <h3 className='text-[15px] font-semibold tracking-tight text-foreground'>
                            {site.name}
                          </h3>
                          <Badge
                            variant={isHttps ? 'outline' : 'secondary'}
                            className='font-mono text-[11px]'
                          >
                            {certObj ? 'HTTPS SNI' : isHttps ? 'HTTPS' : 'HTTP'}
                          </Badge>
                          {site.comment && (
                            <span className='truncate text-xs text-muted-foreground'>
                              {site.comment}
                            </span>
                          )}
                        </div>

                        <div className='flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground'>
                          <span className='inline-flex items-center gap-1 font-mono text-foreground/85'>
                            <Globe className='size-3.5 text-muted-foreground' />
                            {site.hosts && site.hosts.length > 0
                              ? site.hosts.join(', ')
                              : '* (全局默认)'}
                            <span className='text-muted-foreground'>
                              {site.path_prefix || '/'}
                            </span>
                          </span>
                          <ArrowRight className='hidden size-3 text-muted-foreground/60 sm:inline' />
                          <span className='inline-flex items-center gap-1 font-mono'>
                            <Server className='size-3.5 text-muted-foreground' />
                            {upstreams.join(', ')}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* Right Cluster: Mode + Stats + Row Actions */}
                    <div className='flex flex-wrap items-center gap-3 lg:shrink-0'>
                      <Select
                        value={site.mode ?? 'inherit'}
                        disabled={busyKey === `${site.id}:mode`}
                        onValueChange={(v) => {
                          const nextMode =
                            v === 'inherit' ? null : (v as GuardMode)
                          const labelMap: Record<string, string> = {
                            inherit: '继承全局',
                            deceive: '反AI欺骗',
                            block: '硬阻断',
                            monitor: '观察模式',
                          }
                          patchSiteOptimistic(
                            site,
                            { ...site, mode: nextMode },
                            `${site.id}:mode`,
                            `${site.name} 防护模式已设为「${labelMap[v]}」`
                          )
                        }}
                      >
                        <SelectTrigger
                          size='sm'
                          className='h-8 w-[114px] text-xs'
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent align='end'>
                          <SelectItem value='inherit'>继承全局</SelectItem>
                          <SelectItem value='deceive'>反AI欺骗</SelectItem>
                          <SelectItem value='block'>硬阻断</SelectItem>
                          <SelectItem value='monitor'>观察模式</SelectItem>
                        </SelectContent>
                      </Select>

                      <Link
                        to='/attack'
                        search={{ site: site.name }}
                        title={`查看应用「${site.name}」的攻击日志`}
                        className='flex items-center gap-3 rounded-lg border border-border/60 bg-muted/30 px-3 py-1.5 font-mono text-xs tabular-nums transition-colors hover:bg-muted/70'
                      >
                        <div>
                          <span className='text-muted-foreground'>访问 </span>
                          <span className='font-semibold text-foreground'>
                            {formatNumber(stats.access)}
                          </span>
                        </div>
                        <span className='h-3 w-px bg-border' />
                        <div>
                          <span className='text-muted-foreground'>拦截 </span>
                          <span className='font-semibold text-foreground'>
                            {formatNumber(stats.blocked + stats.deceived)}
                          </span>
                        </div>
                      </Link>

                      <div className='flex items-center gap-1'>
                        <Button
                          variant='ghost'
                          size='sm'
                          className='h-8 px-2.5 text-xs'
                          onClick={() => {
                            setEditingSite(site)
                            setEditorOpen(true)
                          }}
                        >
                          <Pencil className='size-3.5' />
                          编辑
                        </Button>
                        <Button
                          variant='ghost'
                          size='sm'
                          className='h-8 px-2.5 text-xs'
                          onClick={() =>
                            setNginxSite({ id: site.id, name: site.name })
                          }
                        >
                          <Terminal className='size-3.5' />
                          Nginx
                        </Button>
                        <Button
                          variant='ghost'
                          size='icon'
                          className='size-8 text-muted-foreground hover:text-destructive'
                          onClick={() => setDeleteTarget(site)}
                          title='删除应用'
                        >
                          <Trash2 className='size-3.5' />
                        </Button>
                      </div>
                    </div>
                  </div>

                  {/* Bottom Gate Chips Strip — airy spacing, instant config */}
                  <div className='mt-3.5 flex flex-wrap items-center gap-2 border-t border-border/50 pt-3'>
                    <span className='me-1 text-xs text-muted-foreground'>
                      安全能力
                    </span>
                    {gateButtons.map((g) => (
                      <button
                        key={g.kind}
                        type='button'
                        onClick={() => setGateModal({ site, gate: g.kind })}
                        className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors ${
                          g.active
                            ? 'border-foreground/25 bg-muted/80 font-medium text-foreground'
                            : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                        }`}
                      >
                        <span
                          className={`size-1.5 rounded-full ${
                            g.active
                              ? 'bg-emerald-500'
                              : 'bg-muted-foreground/35'
                          }`}
                        />
                        <span>{g.label}</span>
                        {g.detail && (
                          <span className='font-mono text-[11px] text-muted-foreground'>
                            · {g.detail}
                          </span>
                        )}
                      </button>
                    ))}

                    <Tooltip>
                      <TooltipTrigger asChild>
                        <button
                          type='button'
                          disabled={busyKey === `${site.id}:deceive`}
                          onClick={() =>
                            patchSiteOptimistic(
                              site,
                              {
                                ...site,
                                deceive_enabled: !site.deceive_enabled,
                              },
                              `${site.id}:deceive`,
                              `${site.name} · 反AI欺骗已${!site.deceive_enabled ? '开启' : '关闭'}`
                            )
                          }
                          className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors disabled:opacity-50 ${
                            site.deceive_enabled
                              ? 'border-foreground/25 bg-muted/80 font-medium text-foreground'
                              : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                          }`}
                        >
                          <span
                            className={`size-1.5 rounded-full ${
                              site.deceive_enabled
                                ? 'bg-amber-500'
                                : 'bg-muted-foreground/35'
                            }`}
                          />
                          <span>反AI</span>
                        </button>
                      </TooltipTrigger>
                      <TooltipContent>
                        点击即时切换：对扫描器与 AI 攻击启用指纹混沌投毒与蜜罐黑洞
                      </TooltipContent>
                    </Tooltip>

                    <button
                      type='button'
                      onClick={() =>
                        setVipModal({ site, tab: 'waiting_room' })
                      }
                      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors ${
                        site.waiting_room?.enabled
                          ? 'border-foreground/25 bg-muted/80 font-medium text-foreground'
                          : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full ${
                          site.waiting_room?.enabled
                            ? 'bg-sky-500'
                            : 'bg-muted-foreground/35'
                        }`}
                      />
                      <span>等候室</span>
                      {site.waiting_room?.enabled && (
                        <span className='font-mono text-[11px] text-muted-foreground'>
                          · {site.waiting_room.max_concurrent}人
                        </span>
                      )}
                    </button>

                    <button
                      type='button'
                      onClick={() => setVipModal({ site, tab: 'tamper' })}
                      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors ${
                        site.tamper?.enabled
                          ? 'border-foreground/25 bg-muted/80 font-medium text-foreground'
                          : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full ${
                          site.tamper?.enabled
                            ? 'bg-rose-500'
                            : 'bg-muted-foreground/35'
                        }`}
                      />
                      <span>防篡改</span>
                      {site.tamper?.enabled && (
                        <span className='font-mono text-[11px] text-muted-foreground'>
                          · {site.tamper.baselines?.length ?? 0}页
                        </span>
                      )}
                    </button>

                    <button
                      type='button'
                      onClick={() => setVipModal({ site, tab: 'headers' })}
                      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors ${
                        (site.header_rules?.length ?? 0) > 0
                          ? 'border-foreground/25 bg-muted/80 font-medium text-foreground'
                          : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full ${
                          (site.header_rules?.length ?? 0) > 0
                            ? 'bg-indigo-500'
                            : 'bg-muted-foreground/35'
                        }`}
                      />
                      <span>Header 改写</span>
                      {(site.header_rules?.length ?? 0) > 0 && (
                        <span className='font-mono text-[11px] text-muted-foreground'>
                          · {site.header_rules?.length}
                        </span>
                      )}
                    </button>

                    <button
                      type='button'
                      disabled={busyKey === `${site.id}:sso`}
                      onClick={() =>
                        patchSiteOptimistic(
                          site,
                          { ...site, sso_enabled: !site.sso_enabled },
                          `${site.id}:sso`,
                          `${site.name} · 已${!site.sso_enabled ? '加入' : '退出'}统一认证 (SSO)`
                        )
                      }
                      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors disabled:opacity-50 ${
                        site.sso_enabled
                          ? 'border-foreground/25 bg-muted/80 font-medium text-foreground'
                          : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full ${
                          site.sso_enabled
                            ? 'bg-violet-500'
                            : 'bg-muted-foreground/35'
                        }`}
                      />
                      <span>统一认证</span>
                    </button>

                    <button
                      type='button'
                      disabled={busyKey === `${site.id}:maint`}
                      onClick={() =>
                        patchSiteOptimistic(
                          site,
                          {
                            ...site,
                            maintenance_mode: !site.maintenance_mode,
                          },
                          `${site.id}:maint`,
                          `${site.name} · 维护模式已${!site.maintenance_mode ? '开启 (返回503)' : '关闭'}`
                        )
                      }
                      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors disabled:opacity-50 ${
                        site.maintenance_mode
                          ? 'border-destructive/40 bg-destructive/10 font-medium text-destructive'
                          : 'border-border/70 bg-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                      }`}
                    >
                      <span
                        className={`size-1.5 rounded-full ${
                          site.maintenance_mode
                            ? 'bg-destructive'
                            : 'bg-muted-foreground/35'
                        }`}
                      />
                      <span>{site.maintenance_mode ? '维护中 (503)' : '维护模式'}</span>
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}

        <SiteEditorDialog
          open={editorOpen}
          onOpenChange={setEditorOpen}
          initialSite={editingSite}
          certs={certs}
          onSave={handleSaveSite}
        />
        <GateQuickDialog
          site={gateModal?.site ?? null}
          gate={gateModal?.gate ?? null}
          onClose={() => setGateModal(null)}
          onSave={handleSaveGate}
        />
        <SiteVipDialog
          site={vipModal?.site ?? null}
          tab={vipModal?.tab ?? null}
          onClose={() => setVipModal(null)}
          onSave={(u) => handleSaveGate(u, '高级防护配置')}
          onRefreshSites={loadData}
        />
        <NginxDialog
          siteId={nginxSite?.id ?? null}
          siteName={nginxSite?.name ?? ''}
          onClose={() => setNginxSite(null)}
        />
        <ConfirmDialog
          open={Boolean(deleteTarget)}
          onOpenChange={(o) => !o && setDeleteTarget(null)}
          title='删除防护应用'
          desc={`确定删除应用「${deleteTarget?.name ?? ''}」吗？此操作不可撤销。`}
          confirmText='删除应用'
          destructive
          isLoading={deleting}
          handleConfirm={handleConfirmDelete}
        />
      </Main>
    </>
  )
}
