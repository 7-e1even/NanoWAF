import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type { GlobalSsoConfig, RouteConfig } from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ScopedEventsPanel } from '@/components/scoped-event-views'

export function AuthGuardPage() {
  const { t } = useI18n()
  const [sites, setSites] = useState<RouteConfig[]>([])
  const [newUserMap, setNewUserMap] = useState<
    Record<string, { username: string; password: string }>
  >({})
  const [loading, setLoading] = useState(true)
  const [savingId, setSavingId] = useState<string | null>(null)
  const [sso, setSso] = useState<GlobalSsoConfig>(() => ({
    enabled: false,
    title: tr('NanoWAF Unified SSO', 'NanoWAF 统一身份认证中心'),
    ttl_secs: 86400,
    users: [],
  }))
  const [ssoUserDraft, setSsoUserDraft] = useState({
    username: '',
    password: '',
  })
  const [savingSso, setSavingSso] = useState(false)

  const loadSites = useCallback(async () => {
    setLoading(true)
    try {
      const [res, ssoRes] = await Promise.all([api.getSites(), api.getSso()])
      setSites(res.sites || [])
      setSso(ssoRes)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr(
              'Failed to load authentication configuration',
              '加载身份认证配置失败'
            )
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadSites()
  }, [loadSites])

  const saveSsoConfig = async (next: GlobalSsoConfig) => {
    setSavingSso(true)
    try {
      const res = await api.updateSso(next)
      setSso(res.sso)
      toast.success(
        t('Unified SSO configuration saved', '统一身份认证中心 (SSO) 配置已保存')
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save SSO configuration', '保存 SSO 失败')
      )
    } finally {
      setSavingSso(false)
    }
  }

  const patchSiteAuthLocal = (
    siteId: string,
    patch: Partial<RouteConfig['auth']>
  ) => {
    setSites((prev) =>
      prev.map((s) =>
        s.id === siteId ? { ...s, auth: { ...s.auth, ...patch } } : s
      )
    )
  }

  const saveSite = async (site: RouteConfig) => {
    setSavingId(site.id)
    try {
      await api.updateSite(site.id, site)
      toast.success(
        t(
          `Authentication settings saved for "${site.name}"`,
          `应用「${site.name}」身份认证配置已保存`
        )
      )
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
      await loadSites()
    } finally {
      setSavingId(null)
    }
  }

  const addUserToSite = (site: RouteConfig) => {
    const draft = newUserMap[site.id]
    const username = draft?.username?.trim() || ''
    const password = draft?.password || ''
    if (!username || !password) {
      toast.error(t('Username and password are required', '请填写用户名与密码'))
      return
    }
    const nextUsers = [
      ...site.auth.users.filter((u) => u.username !== username),
      { username, password_hash: password },
    ]
    const updated: RouteConfig = {
      ...site,
      auth: { ...site.auth, users: nextUsers },
    }
    patchSiteAuthLocal(site.id, { users: nextUsers })
    setNewUserMap((prev) => ({
      ...prev,
      [site.id]: { username: '', password: '' },
    }))
    saveSite(updated)
  }

  const removeUserFromSite = (site: RouteConfig, username: string) => {
    const nextUsers = site.auth.users.filter((u) => u.username !== username)
    const updated: RouteConfig = {
      ...site,
      auth: { ...site.auth, users: nextUsers },
    }
    patchSiteAuthLocal(site.id, { users: nextUsers })
    saveSite(updated)
  }

  const enabledCount = sites.filter((s) => s.auth.enabled).length

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title={t('Authentication', '身份认证')}
          badge={
            <Badge
              variant='secondary'
              className='rounded-full px-2.5 py-0.5 text-xs font-normal tabular-nums'
            >
              {t(
                `${enabledCount} / ${sites.length} enabled`,
                `已开启 ${enabledCount} / ${sites.length}`
              )}
            </Badge>
          }
          description={t(
            'Add gateway-level login protection and Unified SSO for internal tools or staging environments without modifying application code',
            '无需改动业务代码，在网关层为内部后台或测试环境增加独立登录门禁与统一认证 (SSO)'
          )}
          actions={
            <Button
              variant='outline'
              size='sm'
              className='h-9 bg-card text-xs'
              onClick={loadSites}
              disabled={loading}
            >
              <RefreshCw
                className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
              />
              {t('Refresh', '刷新')}
            </Button>
          }
        />

        <Tabs defaultValue='config' className='space-y-5'>
          <TabsList className='h-9 border border-border/70 bg-card p-1'>
            <TabsTrigger value='config' className='h-7 gap-1.5 px-3.5 text-xs'>
              <KeyRound className='size-3.5' />
              {t('Auth Policies', '认证策略')}
            </TabsTrigger>
            <TabsTrigger value='logs' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldAlert className='size-3.5' />
              {t('Auth Logs', '认证记录')}
            </TabsTrigger>
          </TabsList>

          <TabsContent value='config' className='space-y-6'>
            {/* Unified SSO Authentication Center */}
            <div className='space-y-4 rounded-xl border border-border/70 bg-card p-5 shadow-2xs'>
              <div className='flex items-center justify-between gap-3'>
                <div>
                  <div className='flex items-center gap-2'>
                    <span className='text-sm font-semibold'>
                      {t('Unified SSO', '统一身份认证中心 (SSO)')}
                    </span>
                    <Badge
                      variant={sso.enabled ? 'default' : 'secondary'}
                      className='text-[11px]'
                    >
                      {sso.enabled
                        ? t('Enabled', '已启用')
                        : t('Disabled', '未启用')}
                    </Badge>
                  </div>
                  <p className='mt-0.5 text-xs text-muted-foreground'>
                    {t(
                      'When enabled, all sites enrolled in Unified SSO share a single login session across protected applications',
                      '开启后，所有勾选「加入统一认证」的应用共享登录会话，一次登录即可通行全部受保护应用'
                    )}
                  </p>
                </div>
                <Switch
                  checked={sso.enabled}
                  onCheckedChange={(v) => setSso({ ...sso, enabled: v })}
                />
              </div>

              <div className='grid gap-4 border-t border-border/60 pt-4 sm:grid-cols-2'>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('Login Page Title', '统一登录页标题')}
                  </Label>
                  <Input
                    value={sso.title}
                    onChange={(e) => setSso({ ...sso, title: e.target.value })}
                    className='h-8 text-xs'
                  />
                </div>
                <div className='grid gap-1.5'>
                  <Label className='text-xs'>
                    {t('SSO Session TTL (seconds)', 'SSO 会话有效期 (秒)')}
                  </Label>
                  <Input
                    type='number'
                    min={300}
                    value={sso.ttl_secs}
                    onChange={(e) =>
                      setSso({
                        ...sso,
                        ttl_secs: Number(e.target.value) || 86400,
                      })
                    }
                    className='h-8 font-mono text-xs'
                  />
                </div>
              </div>

              <div className='space-y-2.5'>
                <Label className='text-xs'>
                  {t('SSO Accounts', '统一认证账号')} ({sso.users.length})
                </Label>
                {sso.users.length > 0 && (
                  <div className='flex flex-wrap gap-1.5'>
                    {sso.users.map((u) => (
                      <Badge
                        key={u.username}
                        variant='secondary'
                        className='gap-1.5 py-1 font-mono text-xs'
                      >
                        {u.username}
                        <button
                          type='button'
                          onClick={() =>
                            saveSsoConfig({
                              ...sso,
                              users: sso.users.filter(
                                (x) => x.username !== u.username
                              ),
                            })
                          }
                          className='text-muted-foreground hover:text-destructive'
                        >
                          <Trash2 className='size-3' />
                        </button>
                      </Badge>
                    ))}
                  </div>
                )}
                <div className='flex flex-wrap items-center gap-2 sm:flex-nowrap'>
                  <Input
                    placeholder={t('SSO username', 'SSO 用户名')}
                    value={ssoUserDraft.username}
                    onChange={(e) =>
                      setSsoUserDraft({
                        ...ssoUserDraft,
                        username: e.target.value,
                      })
                    }
                    className='h-8 max-w-xs text-xs'
                  />
                  <Input
                    type='password'
                    placeholder={t('Password', '登录密码')}
                    value={ssoUserDraft.password}
                    onChange={(e) =>
                      setSsoUserDraft({
                        ...ssoUserDraft,
                        password: e.target.value,
                      })
                    }
                    className='h-8 max-w-xs text-xs'
                  />
                  <Button
                    type='button'
                    variant='outline'
                    size='sm'
                    className='h-8 shrink-0 text-xs'
                    onClick={() => {
                      if (
                        !ssoUserDraft.username.trim() ||
                        !ssoUserDraft.password
                      ) {
                        toast.error(
                          t(
                            'SSO username and password are required',
                            '请填写 SSO 用户名与密码'
                          )
                        )
                        return
                      }
                      const nextUsers = [
                        ...sso.users.filter(
                          (x) => x.username !== ssoUserDraft.username.trim()
                        ),
                        {
                          username: ssoUserDraft.username.trim(),
                          password_hash: ssoUserDraft.password,
                        },
                      ]
                      setSsoUserDraft({ username: '', password: '' })
                      saveSsoConfig({ ...sso, users: nextUsers })
                    }}
                  >
                    <Plus className='size-3.5' />
                    {t('Add Account', '添加账号')}
                  </Button>
                  <Button
                    size='sm'
                    className='ms-auto h-8 shrink-0 text-xs'
                    disabled={savingSso}
                    onClick={() => saveSsoConfig(sso)}
                  >
                    {savingSso
                      ? t('Saving...', '保存中...')
                      : t('Save SSO', '保存 SSO 配置')}
                  </Button>
                </div>
              </div>
            </div>

            {/* Per-Site Auth Cards */}
            <div className='space-y-3'>
              <div>
                <h2 className='text-sm font-semibold'>
                  {t('Per-Site Login Gate', '应用独立登录门禁')}
                </h2>
                <p className='text-xs text-muted-foreground'>
                  {t(
                    'Enable standalone username/password authentication with dedicated user lists per site',
                    '为单个防护应用单独开启账号密码认证，独立管理访问名单'
                  )}
                </p>
              </div>

              {sites.length === 0 ? (
                <div className='rounded-xl border border-border/70 bg-card py-12 text-center text-sm text-muted-foreground shadow-2xs'>
                  {t('No protected sites configured yet', '尚未接入任何防护应用')}
                </div>
              ) : (
                <div className='grid gap-4 lg:grid-cols-2'>
                  {sites.map((site) => {
                    const userDraft = newUserMap[site.id] || {
                      username: '',
                      password: '',
                    }
                    return (
                      <div
                        key={site.id}
                        className='space-y-3.5 rounded-xl border border-border/70 bg-card p-5 shadow-2xs'
                      >
                        <div className='flex items-center justify-between gap-3'>
                          <div className='min-w-0'>
                            <div className='flex items-center gap-2'>
                              <span className='truncate text-sm font-semibold'>
                                {site.name}
                              </span>
                              <Badge
                                variant={
                                  site.auth.enabled ? 'default' : 'secondary'
                                }
                                className='text-[11px]'
                              >
                                {site.auth.enabled
                                  ? t(
                                      `Enabled · ${site.auth.users.length} users`,
                                      `已开启 · ${site.auth.users.length} 人`
                                    )
                                  : t('Disabled', '未开启')}
                              </Badge>
                            </div>
                            <div className='mt-0.5 truncate font-mono text-xs text-muted-foreground'>
                              {(site.hosts || []).join(', ') || '*'} ·{' '}
                              {site.path_prefix || '/'}
                            </div>
                          </div>
                          <Switch
                            checked={site.auth.enabled}
                            onCheckedChange={(checked) => {
                              const next = {
                                ...site,
                                auth: { ...site.auth, enabled: checked },
                              }
                              patchSiteAuthLocal(site.id, { enabled: checked })
                              saveSite(next)
                            }}
                          />
                        </div>

                        {site.auth.enabled && (
                          <div className='space-y-3 border-t border-border/60 pt-3.5'>
                            {site.auth.users.length === 0 && (
                              <div className='flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300'>
                                <AlertTriangle className='size-3.5 shrink-0' />
                                <span>
                                  {t(
                                    'No allowed accounts configured yet. Add at least one user below.',
                                    '尚未添加允许登录的账号，请先在下方新增至少一个访问账号。'
                                  )}
                                </span>
                              </div>
                            )}

                            <div className='grid gap-3 sm:grid-cols-3'>
                              <div className='space-y-1.5 sm:col-span-2'>
                                <Label className='text-xs'>
                                  {t('Login Page Title', '登录页标题')}
                                </Label>
                                <Input
                                  value={site.auth.title}
                                  onChange={(e) =>
                                    patchSiteAuthLocal(site.id, {
                                      title: e.target.value,
                                    })
                                  }
                                  className='h-8 text-xs'
                                />
                              </div>
                              <div className='space-y-1.5'>
                                <Label className='text-xs'>
                                  {t('Session TTL (s)', '有效期 (秒)')}
                                </Label>
                                <div className='flex gap-1.5'>
                                  <Input
                                    type='number'
                                    min={60}
                                    value={site.auth.ttl_secs}
                                    onChange={(e) =>
                                      patchSiteAuthLocal(site.id, {
                                        ttl_secs:
                                          Number(e.target.value) || 86400,
                                      })
                                    }
                                    className='h-8 font-mono text-xs'
                                  />
                                  <Button
                                    size='sm'
                                    variant='outline'
                                    className='h-8 shrink-0 text-xs'
                                    disabled={savingId === site.id}
                                    onClick={() => saveSite(site)}
                                  >
                                    {t('Save', '保存')}
                                  </Button>
                                </div>
                              </div>
                            </div>

                            <div className='space-y-2'>
                              <Label className='text-xs'>
                                {t('Allowed Accounts', '允许访问账号')}
                              </Label>
                              <div className='flex gap-2'>
                                <Input
                                  value={userDraft.username}
                                  onChange={(e) =>
                                    setNewUserMap((prev) => ({
                                      ...prev,
                                      [site.id]: {
                                        ...userDraft,
                                        username: e.target.value,
                                      },
                                    }))
                                  }
                                  placeholder={t('Username', '用户名')}
                                  className='h-8 flex-1 text-xs'
                                />
                                <Input
                                  type='password'
                                  value={userDraft.password}
                                  onChange={(e) =>
                                    setNewUserMap((prev) => ({
                                      ...prev,
                                      [site.id]: {
                                        ...userDraft,
                                        password: e.target.value,
                                      },
                                    }))
                                  }
                                  placeholder={t('Password', '密码')}
                                  className='h-8 flex-1 text-xs'
                                />
                                <Button
                                  type='button'
                                  size='sm'
                                  className='h-8 shrink-0 text-xs'
                                  onClick={() => addUserToSite(site)}
                                >
                                  <Plus className='size-3.5' />
                                  {t('Add', '添加')}
                                </Button>
                              </div>

                              {site.auth.users.length > 0 && (
                                <div className='divide-y rounded-lg border'>
                                  {site.auth.users.map((u) => (
                                    <div
                                      key={u.username}
                                      className='flex items-center justify-between px-3 py-2 text-xs'
                                    >
                                      <span className='font-mono font-medium'>
                                        {u.username}
                                      </span>
                                      <Button
                                        type='button'
                                        variant='ghost'
                                        size='sm'
                                        className='h-6 px-2 text-xs text-muted-foreground hover:text-destructive'
                                        onClick={() =>
                                          removeUserFromSite(site, u.username)
                                        }
                                      >
                                        <Trash2 className='size-3' />
                                        {t('Remove', '移除')}
                                      </Button>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </TabsContent>

          <TabsContent value='logs'>
            <ScopedEventsPanel
              scope='auth'
              defaultView='logs'
              eventTabLabel={t('Auth Events', '认证事件')}
              logTabLabel={t('Auth Logs', '认证日志')}
              showActionPills={false}
              emptyEventsText={t(
                'No authentication block events',
                '暂无身份认证拦截事件'
              )}
              emptyLogsText={t(
                'No authentication block logs',
                '暂无身份认证拦截日志'
              )}
            />
          </TabsContent>
        </Tabs>
      </Main>
    </>
  )
}
