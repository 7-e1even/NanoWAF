import { useEffect, useState } from 'react'
import { Camera, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import type { RouteConfig, SiteHeaderRule } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, makeId } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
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

export type SiteVipTab = 'waiting_room' | 'tamper' | 'headers'

export function SiteVipDialog({
  site,
  tab,
  onClose,
  onSave,
  onRefreshSites,
}: {
  site: RouteConfig | null
  tab: SiteVipTab | null
  onClose: () => void
  onSave: (updated: RouteConfig) => Promise<void>
  onRefreshSites: () => Promise<void>
}) {
  const { t } = useI18n()
  const [draft, setDraft] = useState<RouteConfig | null>(null)
  const [wrPaths, setWrPaths] = useState('')
  const [capturePath, setCapturePath] = useState('/')
  const [capturing, setCapturing] = useState(false)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!site || !tab) {
      setDraft(null)
      return
    }
    const cloned: RouteConfig = JSON.parse(JSON.stringify(site))
    if (!cloned.waiting_room) {
      cloned.waiting_room = {
        enabled: false,
        max_concurrent: 500,
        session_timeout_secs: 300,
        paths: [],
      }
    }
    if (!cloned.tamper) {
      cloned.tamper = {
        enabled: false,
        auto_restore: true,
        alert_only: false,
        paths: ['/'],
        baselines: [],
      }
    }
    if (!cloned.header_rules) {
      cloned.header_rules = []
    }
    setDraft(cloned)
    setWrPaths((cloned.waiting_room.paths || []).join(', '))
    setCapturePath('/')
  }, [site, tab])

  if (!draft || !tab) return null

  const handleSave = async () => {
    setSaving(true)
    try {
      const next: RouteConfig = {
        ...draft,
        waiting_room: draft.waiting_room
          ? {
              ...draft.waiting_room,
              max_concurrent: Math.max(
                1,
                Number(draft.waiting_room.max_concurrent) || 1
              ),
              session_timeout_secs: Math.max(
                15,
                Number(draft.waiting_room.session_timeout_secs) || 60
              ),
              paths: wrPaths
                .split(/[\n,]/)
                .map((s) => s.trim())
                .filter(Boolean),
            }
          : undefined,
      }
      await onSave(next)
      onClose()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to save settings', '保存失败')
      )
    } finally {
      setSaving(false)
    }
  }

  const handleCaptureBaseline = async () => {
    const p = capturePath.trim() || '/'
    setCapturing(true)
    try {
      const res = await api.captureTamperBaseline(draft.id, p)
      toast.success(
        t(
          `Captured baseline for ${res.baseline.path} (${res.baseline.size_bytes} bytes · SHA256 ${res.baseline.sha256.slice(0, 12)}...)`,
          `已抓取 ${res.baseline.path} 安全基线 (${res.baseline.size_bytes} bytes · SHA256 ${res.baseline.sha256.slice(0, 12)}...)`
        )
      )
      await onRefreshSites()
      const fresh = (await api.getSites()).sites.find((s) => s.id === draft.id)
      if (fresh?.tamper) {
        setDraft((prev) => (prev ? { ...prev, tamper: fresh.tamper } : prev))
      }
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to capture baseline', '抓取基线失败')
      )
    } finally {
      setCapturing(false)
    }
  }

  const handleDeleteBaseline = async (path: string) => {
    try {
      await api.deleteTamperBaseline(draft.id, path)
      toast.success(t(`Removed baseline for ${path}`, `已移除基线 ${path}`))
      setDraft((prev) =>
        prev && prev.tamper
          ? {
              ...prev,
              tamper: {
                ...prev.tamper,
                baselines: prev.tamper.baselines.filter((b) => b.path !== path),
              },
            }
          : prev
      )
      await onRefreshSites()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to delete baseline', '删除基线失败')
      )
    }
  }

  const addHeaderRule = (preset?: Partial<SiteHeaderRule>) => {
    const rule: SiteHeaderRule = {
      id: makeId('hdr'),
      enabled: true,
      phase: preset?.phase ?? 'response',
      action: preset?.action ?? 'set',
      name: preset?.name ?? '',
      value: preset?.value ?? '',
    }
    setDraft((prev) =>
      prev
        ? { ...prev, header_rules: [...(prev.header_rules || []), rule] }
        : prev
    )
  }

  const updateHeaderRule = (idx: number, patch: Partial<SiteHeaderRule>) => {
    setDraft((prev) =>
      prev
        ? {
            ...prev,
            header_rules: (prev.header_rules || []).map((r, i) =>
              i === idx ? { ...r, ...patch } : r
            ),
          }
        : prev
    )
  }

  const titleMap: Record<SiteVipTab, string> = {
    waiting_room: t(
      `Waiting Room · ${draft.name}`,
      `等候室排队配置 · ${draft.name}`
    ),
    tamper: t(
      `Anti-Tamper · ${draft.name}`,
      `网页防篡改保护 · ${draft.name}`
    ),
    headers: t(
      `Header Rules · ${draft.name}`,
      `HTTP Header 改写规则 · ${draft.name}`
    ),
  }

  const descMap: Record<SiteVipTab, string> = {
    waiting_room: t(
      'Queue excess traffic in a waiting room when concurrency exceeds the limit and release visitors automatically.',
      '并发流量超限时自动引导访客进入排队等候室并轮询放行，不设免费版人数上限'
    ),
    tamper: t(
      'Verify page integrity with real-time SHA-256 checksums, restore trusted snapshots automatically, and send alerts on tampering.',
      '基于 SHA-256 哈希实时校验关键页面完整性，发现异常篡改时自动回滚安全缓存快照并触发告警'
    ),
    headers: t(
      'Set, append, or remove HTTP request and response headers before forwarding to upstream or returning to clients.',
      '在请求转发至上游前或响应返回客户端前，动态添加、覆盖或移除指定 HTTP 请求头与安全响应头'
    ),
  }

  return (
    <Dialog open={Boolean(site && tab)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className='max-h-[90vh] overflow-y-auto sm:max-w-2xl'>
        <DialogHeader>
          <DialogTitle>{titleMap[tab]}</DialogTitle>
          <DialogDescription>{descMap[tab]}</DialogDescription>
        </DialogHeader>

        {tab === 'waiting_room' && draft.waiting_room && (
          <div className='space-y-4'>
            <div className='flex items-center justify-between rounded-lg border p-3.5'>
              <div>
                <div className='text-sm font-medium'>
                  {t('Enable Waiting Room', '开启等候室排队')}
                </div>
                <div className='text-xs text-muted-foreground'>
                  {t(
                    'Queue visitors automatically when active concurrency exceeds the limit to protect upstream services',
                    '同时在线人数超出上限时自动排队，保护上游数据库与核心接口不被打垮'
                  )}
                </div>
              </div>
              <Switch
                checked={draft.waiting_room.enabled}
                onCheckedChange={(v) =>
                  setDraft({
                    ...draft,
                    waiting_room: { ...draft.waiting_room!, enabled: v },
                  })
                }
              />
            </div>

            <div className='grid gap-4 sm:grid-cols-2'>
              <div className='grid gap-1.5'>
                <Label className='text-xs'>
                  {t(
                    'Max Concurrent Visitors',
                    '同时在线并发上限（不限人数）'
                  )}
                </Label>
                <Input
                  type='number'
                  min={1}
                  value={draft.waiting_room.max_concurrent}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      waiting_room: {
                        ...draft.waiting_room!,
                        max_concurrent: Number(e.target.value) || 1,
                      },
                    })
                  }
                />
              </div>
              <div className='grid gap-1.5'>
                <Label className='text-xs'>
                  {t('Session Timeout (s)', '活跃会话超时释放（秒）')}
                </Label>
                <Input
                  type='number'
                  min={15}
                  value={draft.waiting_room.session_timeout_secs}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      waiting_room: {
                        ...draft.waiting_room!,
                        session_timeout_secs: Number(e.target.value) || 60,
                      },
                    })
                  }
                />
              </div>
            </div>

            <div className='grid gap-1.5'>
              <Label className='text-xs'>
                {t(
                  'Target Path Prefixes (comma-separated; blank for entire site)',
                  '生效路径前缀（逗号分隔，留空表示全站生效）'
                )}
              </Label>
              <Input
                value={wrPaths}
                onChange={(e) => setWrPaths(e.target.value)}
                placeholder={t(
                  'e.g. /checkout, /flash-sale (blank for entire site)',
                  '例如 /checkout, /seckill（留空全站生效）'
                )}
                className='font-mono text-xs'
              />
            </div>
          </div>
        )}

        {tab === 'tamper' && draft.tamper && (
          <div className='space-y-4'>
            <div className='flex items-center justify-between rounded-lg border p-3.5'>
              <div>
                <div className='text-sm font-medium'>
                  {t('Enable Anti-Tamper', '开启网页防篡改校验')}
                </div>
                <div className='text-xs text-muted-foreground'>
                  {t(
                    'Continuously verify SHA-256 hashes of protected paths to block defacement and injected payloads',
                    '实时核对受保护路径的 SHA-256 哈希，阻断挂马与主页篡改'
                  )}
                </div>
              </div>
              <Switch
                checked={draft.tamper.enabled}
                onCheckedChange={(v) =>
                  setDraft({
                    ...draft,
                    tamper: { ...draft.tamper!, enabled: v },
                  })
                }
              />
            </div>

            <div className='grid gap-3 sm:grid-cols-2'>
              <div className='flex items-center justify-between rounded-lg border p-3'>
                <div>
                  <div className='text-xs font-medium'>
                    {t('Auto-Restore Snapshot', '发现篡改自动恢复快照')}
                  </div>
                  <div className='text-[11px] text-muted-foreground'>
                    {t(
                      'Serve the verified baseline snapshot immediately with zero downtime',
                      '直接返回安全基线快照，业务零感知'
                    )}
                  </div>
                </div>
                <Switch
                  checked={draft.tamper.auto_restore}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      tamper: { ...draft.tamper!, auto_restore: v },
                    })
                  }
                />
              </div>
              <div className='flex items-center justify-between rounded-lg border p-3'>
                <div>
                  <div className='text-xs font-medium'>
                    {t('Alert Only', '仅告警不拦截')}
                  </div>
                  <div className='text-[11px] text-muted-foreground'>
                    {t(
                      'Log events and send alerts without modifying responses',
                      '记录日志并推送告警，不修改响应'
                    )}
                  </div>
                </div>
                <Switch
                  checked={draft.tamper.alert_only}
                  onCheckedChange={(v) =>
                    setDraft({
                      ...draft,
                      tamper: { ...draft.tamper!, alert_only: v },
                    })
                  }
                />
              </div>
            </div>

            <div className='space-y-2 rounded-lg border bg-muted/20 p-3.5'>
              <Label className='text-xs font-medium'>
                {t(
                  'Capture Baseline from Upstream',
                  '一键抓取上游页面建立安全基线'
                )}
              </Label>
              <div className='flex gap-2'>
                <Input
                  value={capturePath}
                  onChange={(e) => setCapturePath(e.target.value)}
                  placeholder={t(
                    'Page path, e.g. / or /index.html',
                    '页面路径，例如 / 或 /index.html'
                  )}
                  className='font-mono text-xs'
                />
                <Button
                  type='button'
                  size='sm'
                  onClick={handleCaptureBaseline}
                  disabled={capturing}
                >
                  <Camera className='size-3.5' />
                  {capturing
                    ? t('Capturing...', '抓取中...')
                    : t('Capture Baseline', '抓取基线')}
                </Button>
              </div>
            </div>

            <div className='space-y-2'>
              <div className='text-xs font-medium text-muted-foreground'>
                {t(
                  `Locked Baselines (${draft.tamper.baselines.length})`,
                  `已锁定的安全基线（${draft.tamper.baselines.length} 个页面）`
                )}
              </div>
              {draft.tamper.baselines.length === 0 ? (
                <div className='rounded-lg border border-dashed py-8 text-center text-xs text-muted-foreground'>
                  {t(
                    'No baselines captured yet. Enter a path (such as ',
                    '尚未抓取基线，输入路径（如 '
                  )}
                  <code>/</code>
                  {t(
                    ') and click Capture Baseline to lock a verified snapshot.',
                    '）并点击「抓取基线」即可锁定正常页面快照'
                  )}
                </div>
              ) : (
                <div className='divide-y rounded-lg border'>
                  {draft.tamper.baselines.map((b) => (
                    <div
                      key={b.path}
                      className='flex items-center justify-between gap-2 px-3 py-2.5 text-xs'
                    >
                      <div className='min-w-0'>
                        <div className='flex items-center gap-2'>
                          <span className='font-mono font-medium'>{b.path}</span>
                          <Badge variant='outline' className='font-mono text-[10px]'>
                            SHA256: {b.sha256.slice(0, 12)}...
                          </Badge>
                        </div>
                        <div className='mt-0.5 text-[11px] text-muted-foreground'>
                          {b.content_type} · {t('Updated', '更新于')}{' '}
                          {formatDateTimeFull(b.updated_at)}
                        </div>
                      </div>
                      <Button
                        type='button'
                        variant='ghost'
                        size='icon'
                        className='size-7 text-muted-foreground hover:text-destructive'
                        onClick={() => handleDeleteBaseline(b.path)}
                        title={t('Delete baseline', '删除基线')}
                      >
                        <Trash2 className='size-3.5' />
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === 'headers' && (
          <div className='space-y-3'>
            <div className='flex flex-wrap items-center justify-between gap-2'>
              <div className='flex flex-wrap gap-1.5'>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='h-7 text-xs'
                  onClick={() =>
                    addHeaderRule({
                      phase: 'response',
                      action: 'set',
                      name: 'Strict-Transport-Security',
                      value: 'max-age=31536000; includeSubDomains',
                    })
                  }
                >
                  + HSTS
                </Button>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='h-7 text-xs'
                  onClick={() =>
                    addHeaderRule({
                      phase: 'response',
                      action: 'set',
                      name: 'X-Frame-Options',
                      value: 'SAMEORIGIN',
                    })
                  }
                >
                  {t('+ Clickjacking', '+ 防点击劫持')}
                </Button>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='h-7 text-xs'
                  onClick={() =>
                    addHeaderRule({
                      phase: 'response',
                      action: 'remove',
                      name: 'X-Powered-By',
                      value: '',
                    })
                  }
                >
                  {t('- Strip X-Powered-By', '- 隐藏 X-Powered-By')}
                </Button>
              </div>
              <Button
                type='button'
                size='sm'
                className='h-7 text-xs'
                onClick={() => addHeaderRule()}
              >
                <Plus className='size-3.5' />
                {t('Add Rule', '添加 Header 规则')}
              </Button>
            </div>

            {(draft.header_rules || []).length === 0 ? (
              <div className='rounded-lg border border-dashed py-10 text-center text-xs text-muted-foreground'>
                {t(
                  'No header rewrite rules configured. Use a preset above or add a custom rule.',
                  '暂无自定义 HTTP Header 改写规则，可使用上方快捷模板或新增自定义规则'
                )}
              </div>
            ) : (
              <div className='space-y-2'>
                {(draft.header_rules || []).map((r, idx) => (
                  <div
                    key={r.id}
                    className='flex flex-col gap-2 rounded-lg border bg-muted/20 p-2.5 sm:flex-row sm:items-center'
                  >
                    <Switch
                      checked={r.enabled}
                      onCheckedChange={(v) => updateHeaderRule(idx, { enabled: v })}
                    />
                    <Select
                      value={r.phase}
                      onValueChange={(v) =>
                        updateHeaderRule(idx, {
                          phase: v as 'request' | 'response',
                        })
                      }
                    >
                      <SelectTrigger className='h-8 w-28 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='response'>
                          {t('Response', '响应头')}
                        </SelectItem>
                        <SelectItem value='request'>
                          {t('Request', '请求头')}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                    <Select
                      value={r.action}
                      onValueChange={(v) =>
                        updateHeaderRule(idx, {
                          action: v as 'set' | 'add' | 'remove',
                        })
                      }
                    >
                      <SelectTrigger className='h-8 w-24 text-xs'>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value='set'>
                          {t('Set', '设置/覆盖')}
                        </SelectItem>
                        <SelectItem value='add'>{t('Add', '追加')}</SelectItem>
                        <SelectItem value='remove'>
                          {t('Remove', '移除')}
                        </SelectItem>
                      </SelectContent>
                    </Select>
                    <Input
                      value={r.name}
                      onChange={(e) =>
                        updateHeaderRule(idx, { name: e.target.value })
                      }
                      placeholder={t('Header name', 'Header 名')}
                      className='h-8 font-mono text-xs sm:w-44'
                    />
                    {r.action !== 'remove' && (
                      <Input
                        value={r.value}
                        onChange={(e) =>
                          updateHeaderRule(idx, { value: e.target.value })
                        }
                        placeholder={t('Header value', 'Header 值')}
                        className='h-8 flex-1 font-mono text-xs'
                      />
                    )}
                    <Button
                      type='button'
                      variant='ghost'
                      size='icon'
                      className='size-8 shrink-0 text-muted-foreground hover:text-destructive'
                      onClick={() =>
                        setDraft({
                          ...draft,
                          header_rules: (draft.header_rules || []).filter(
                            (_, i) => i !== idx
                          ),
                        })
                      }
                    >
                      <Trash2 className='size-3.5' />
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <DialogFooter>
          <Button variant='outline' onClick={onClose}>
            {t('Cancel', '取消')}
          </Button>
          <Button onClick={handleSave} disabled={saving}>
            {saving
              ? t('Saving...', '保存中...')
              : t('Save Settings', '保存配置')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
