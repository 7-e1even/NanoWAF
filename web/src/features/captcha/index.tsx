import { useCallback, useEffect, useState } from 'react'
import { Bot, RefreshCw, ShieldAlert } from 'lucide-react'
import { toast } from 'sonner'
import type { RouteConfig } from '@/types/api'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ScopedEventsPanel } from '@/components/scoped-event-views'

export function CaptchaGuardPage() {
  const { t } = useI18n()
  const [sites, setSites] = useState<RouteConfig[]>([])
  const [pathsDraft, setPathsDraft] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [savingId, setSavingId] = useState<string | null>(null)

  const loadSites = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getSites()
      const list = res.sites || []
      setSites(list)
      const map: Record<string, string> = {}
      for (const s of list) {
        map[s.id] = (s.captcha.paths || []).join(', ')
      }
      setPathsDraft(map)
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load CAPTCHA configuration', '加载应用人机配置失败')
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadSites()
  }, [loadSites])

  const patchSiteLocal = (
    siteId: string,
    patch: Partial<RouteConfig['captcha']>
  ) => {
    setSites((prev) =>
      prev.map((s) =>
        s.id === siteId ? { ...s, captcha: { ...s.captcha, ...patch } } : s
      )
    )
  }

  const saveSite = async (site: RouteConfig) => {
    setSavingId(site.id)
    try {
      const paths = (pathsDraft[site.id] || '')
        .split(/[\n,]/)
        .map((x) => x.trim())
        .filter(Boolean)
      const payload: RouteConfig = {
        ...site,
        captcha: { ...site.captcha, paths },
      }
      await api.updateSite(site.id, payload)
      setSites((prev) => prev.map((s) => (s.id === site.id ? payload : s)))
      toast.success(
        t(
          `CAPTCHA settings saved for "${site.name}"`,
          `应用「${site.name}」人机验证配置已保存`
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

  const enabledCount = sites.filter((s) => s.captcha.enabled).length

  return (
    <>
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title={t('CAPTCHA', '人机验证')}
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
            'Serve local SHA-256 Proof-of-Work (PoW) challenges to bots and sensitive endpoints with zero third-party dependencies',
            '对恶意爬虫与敏感入口下发本地 SHA-256 工作量证明（PoW）挑战，无需依赖第三方验证码'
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
              <Bot className='size-3.5' />
              {t('Site Policies', '应用策略')} ({sites.length})
            </TabsTrigger>
            <TabsTrigger value='logs' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldAlert className='size-3.5' />
              {t('Challenge Logs', '验证记录')}
            </TabsTrigger>
          </TabsList>

          <TabsContent value='config'>
            {sites.length === 0 ? (
              <div className='rounded-xl border border-border/70 bg-card py-14 text-center text-sm text-muted-foreground shadow-2xs'>
                {t('No protected sites configured yet', '尚未接入任何防护应用')}
              </div>
            ) : (
              <div className='grid gap-4 lg:grid-cols-2'>
                {sites.map((site) => (
                  <div
                    key={site.id}
                    className='space-y-4 rounded-xl border border-border/70 bg-card p-5 shadow-2xs'
                  >
                    <div className='flex items-center justify-between gap-3'>
                      <div className='min-w-0'>
                        <div className='flex items-center gap-2'>
                          <span className='truncate text-sm font-semibold'>
                            {site.name}
                          </span>
                          <Badge
                            variant={
                              site.captcha.enabled ? 'default' : 'secondary'
                            }
                            className='text-[11px]'
                          >
                            {site.captcha.enabled
                              ? t(
                                  `Enabled · ${site.captcha.difficulty} bit`,
                                  `已开启 · ${site.captcha.difficulty} bit`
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
                        checked={site.captcha.enabled}
                        onCheckedChange={(checked) => {
                          const next = {
                            ...site,
                            captcha: { ...site.captcha, enabled: checked },
                          }
                          patchSiteLocal(site.id, { enabled: checked })
                          saveSite(next)
                        }}
                      />
                    </div>

                    {site.captcha.enabled && (
                      <div className='space-y-3 border-t border-border/60 pt-3.5'>
                        <div className='grid gap-3 sm:grid-cols-2'>
                          <div className='space-y-1.5'>
                            <Label className='text-xs'>
                              {t('PoW Difficulty', 'PoW 验证难度')}
                            </Label>
                            <Select
                              value={String(site.captcha.difficulty)}
                              onValueChange={(v) =>
                                patchSiteLocal(site.id, {
                                  difficulty: Number(v),
                                })
                              }
                            >
                              <SelectTrigger className='h-8 text-xs'>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value='10'>
                                  {t(
                                    '10 bit (Fast / Seamless)',
                                    '10 bit（极速无感）'
                                  )}
                                </SelectItem>
                                <SelectItem value='12'>
                                  {t(
                                    '12 bit (Recommended)',
                                    '12 bit（标准推荐）'
                                  )}
                                </SelectItem>
                                <SelectItem value='15'>
                                  {t(
                                    '15 bit (High Protection)',
                                    '15 bit（高强度防爬）'
                                  )}
                                </SelectItem>
                              </SelectContent>
                            </Select>
                          </div>

                          <div className='space-y-1.5'>
                            <Label className='text-xs'>
                              {t('Pass TTL (seconds)', '通过有效期 (秒)')}
                            </Label>
                            <Input
                              type='number'
                              min={60}
                              value={site.captcha.ttl_secs}
                              onChange={(e) =>
                                patchSiteLocal(site.id, {
                                  ttl_secs: Number(e.target.value) || 3600,
                                })
                              }
                              className='h-8 font-mono text-xs'
                            />
                          </div>
                        </div>

                        <div className='space-y-1.5'>
                          <Label className='text-xs'>
                            {t(
                              'Protected Path Prefixes (comma-separated, leave blank for entire site)',
                              '生效路径前缀（逗号分隔，留空覆盖全站）'
                            )}
                          </Label>
                          <div className='flex gap-2'>
                            <Input
                              value={pathsDraft[site.id] ?? ''}
                              onChange={(e) =>
                                setPathsDraft((prev) => ({
                                  ...prev,
                                  [site.id]: e.target.value,
                                }))
                              }
                              placeholder='/login, /api/export'
                              className='h-8 flex-1 font-mono text-xs'
                            />
                            <Button
                              size='sm'
                              className='h-8 shrink-0 text-xs'
                              disabled={savingId === site.id}
                              onClick={() => saveSite(site)}
                            >
                              {savingId === site.id
                                ? t('Saving...', '保存中...')
                                : t('Save', '保存')}
                            </Button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value='logs'>
            <ScopedEventsPanel
              scope='captcha'
              defaultView='logs'
              eventTabLabel={t('Challenge Events', '验证事件')}
              logTabLabel={t('Challenge Logs', '验证日志')}
              showActionPills={false}
              emptyEventsText={t(
                'No CAPTCHA challenge events',
                '暂无人机验证触发事件'
              )}
              emptyLogsText={t(
                'No CAPTCHA challenge logs',
                '暂无人机验证触发日志'
              )}
            />
          </TabsContent>
        </Tabs>
      </Main>
    </>
  )
}
