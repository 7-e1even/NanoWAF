import { useCallback, useEffect, useState } from 'react'
import {
  ExternalLink,
  FileCode2,
  FileText,
  Plus,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type { ReportSchedule, SavedReport } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, formatNumber } from '@/lib/format'
import { tr, useI18n } from '@/lib/i18n'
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'

export function ReportsView({ siteNames }: { siteNames: string[] }) {
  const { t } = useI18n()
  const [reports, setReports] = useState<SavedReport[]>([])
  const [schedules, setSchedules] = useState<ReportSchedule[]>([])
  const [schedFreq, setSchedFreq] = useState<'daily' | 'weekly' | 'monthly'>('daily')
  const [schedHour, setSchedHour] = useState('8')
  const [name, setName] = useState('')
  const [siteFilter, setSiteFilter] = useState('__all__')
  const [windowMins, setWindowMins] = useState('1440')
  const [generating, setGenerating] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<SavedReport | null>(null)
  const [deleting, setDeleting] = useState(false)

  const load = useCallback(async () => {
    try {
      const [res, sRes] = await Promise.all([
        api.getReports(),
        api.getReportSchedules().catch(() => ({ schedules: [] })),
      ])
      setReports(res.reports || [])
      setSchedules(sRes.schedules || [])
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('Failed to load reports', '加载防护报告列表失败')
      )
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault()
    setGenerating(true)
    try {
      const res = await api.generateReport({
        name: name.trim() || undefined,
        site_filter: siteFilter === '__all__' ? null : siteFilter,
        window_mins: Number(windowMins) || 1440,
      })
      toast.success(
        t(
          `Generated report "${res.report.name}"`,
          `已生成防护报告「${res.report.name}」`
        )
      )
      setName('')
      await load()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to generate report', '生成报告失败')
      )
    } finally {
      setGenerating(false)
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteReport(deleteTarget.id)
      toast.success(
        t(
          `Deleted report "${deleteTarget.name}"`,
          `已删除报告「${deleteTarget.name}」`
        )
      )
      setDeleteTarget(null)
      await load()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : t('Failed to delete report', '删除失败')
      )
    } finally {
      setDeleting(false)
    }
  }

  return (
    <div className='space-y-5'>
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader className='pb-3'>
          <CardTitle className='text-sm font-semibold'>
            {t('Generate Security Report', '生成安全防护报告')}
          </CardTitle>
          <CardDescription className='text-xs'>
            {t(
              'Archive traffic overview, 7-dimension security posture, top attack sources, and targeted paths. Export as printable HTML (save as PDF), Markdown, or JSON.',
              '一键归档流量总览、七维安全态势、Top 攻击来源与受攻击页面，支持导出可打印 HTML（直接另存 PDF）、Markdown 与 JSON'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            onSubmit={handleGenerate}
            className='flex flex-wrap items-center gap-2.5'
          >
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t(
                'Report name (optional, auto-timestamped e.g. 2026-Q4 Weekly Report)',
                '报告名称（留空自动按时间命名，如 2026-Q4 安全周报）'
              )}
              className='h-9 min-w-[240px] flex-1 text-xs'
            />
            <Select value={siteFilter} onValueChange={setSiteFilter}>
              <SelectTrigger className='h-9 w-40 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='__all__'>
                  {t('All Sites', '全部防护应用')}
                </SelectItem>
                {siteNames.map((s) => (
                  <SelectItem key={s} value={s}>
                    {s}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={windowMins} onValueChange={setWindowMins}>
              <SelectTrigger className='h-9 w-36 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='60'>
                  {t('Last 1 hour', '近 1 小时')}
                </SelectItem>
                <SelectItem value='360'>
                  {t('Last 6 hours', '近 6 小时')}
                </SelectItem>
                <SelectItem value='1440'>
                  {t('Last 24 hours', '近 24 小时')}
                </SelectItem>
              </SelectContent>
            </Select>
            <Button type='submit' size='sm' className='h-9' disabled={generating}>
              <Plus className='size-4' />
              {generating
                ? t('Generating...', '生成中...')
                : t('Generate', '立即生成')}
            </Button>
          </form>
        </CardContent>
      </Card>

      <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className='ps-5'>
                {t('Report Name', '报告名称')}
              </TableHead>
              <TableHead>{t('Scope & Window', '范围与窗口')}</TableHead>
              <TableHead>{t('Summary Metrics', '核心指标摘要')}</TableHead>
              <TableHead>{t('Generated At', '生成时间')}</TableHead>
              <TableHead className='pe-5 text-right'>
                {t('Export / Actions', '导出 / 操作')}
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {reports.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={5}
                  className='py-14 text-center text-xs text-muted-foreground'
                >
                  {t(
                    'No reports yet. Click "Generate" above to create an exportable security report.',
                    '暂无历史报告，点击上方「立即生成」即可创建可导出打印的安全防护报告'
                  )}
                </TableCell>
              </TableRow>
            ) : (
              reports.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className='ps-5'>
                    <div className='font-medium'>{r.name}</div>
                    <div className='font-mono text-xs text-muted-foreground'>
                      {r.id}
                    </div>
                  </TableCell>
                  <TableCell className='text-xs'>
                    <Badge variant='outline'>
                      {r.site_filter || t('All Sites', '全部应用')}
                    </Badge>
                    <span className='ms-2 text-muted-foreground'>
                      {t('Last ', '近 ')}
                      {r.window_mins >= 60
                        ? `${Math.round(r.window_mins / 60)}h`
                        : `${r.window_mins}m`}
                    </span>
                  </TableCell>
                  <TableCell className='text-xs tabular-nums'>
                    <span>
                      {t('Requests', '请求')} {formatNumber(r.total_requests)}
                    </span>
                    <span className='mx-2 text-muted-foreground'>·</span>
                    <span className='text-destructive'>
                      {t('Blocked', '拦截')} {formatNumber(r.blocked_total)}
                    </span>
                    <span className='mx-2 text-muted-foreground'>·</span>
                    <span className='text-amber-600 dark:text-amber-400'>
                      {t('Deceived', '欺骗')} {formatNumber(r.deceived_total)}
                    </span>
                  </TableCell>
                  <TableCell className='font-mono text-xs text-muted-foreground whitespace-nowrap'>
                    {formatDateTimeFull(r.created_at)}
                  </TableCell>
                  <TableCell className='pe-5 text-right whitespace-nowrap'>
                    <div className='inline-flex items-center gap-1'>
                      <Button
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 px-2 text-xs'
                        asChild
                      >
                        <a
                          href={api.reportExportUrl(r.id, 'html')}
                          target='_blank'
                          rel='noreferrer'
                        >
                          <ExternalLink className='size-3' />
                          HTML / PDF
                        </a>
                      </Button>
                      <Button
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 px-2 text-xs'
                        asChild
                      >
                        <a
                          href={api.reportExportUrl(r.id, 'md')}
                          download={`${r.id}.md`}
                        >
                          <FileText className='size-3' />
                          MD
                        </a>
                      </Button>
                      <Button
                        variant='outline'
                        size='sm'
                        className='h-7 gap-1 px-2 text-xs'
                        asChild
                      >
                        <a
                          href={api.reportExportUrl(r.id, 'json')}
                          download={`${r.id}.json`}
                        >
                          <FileCode2 className='size-3' />
                          JSON
                        </a>
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-7 text-muted-foreground hover:text-destructive'
                        onClick={() => setDeleteTarget(r)}
                        title={t('Delete report', '删除报告')}
                      >
                        <Trash2 className='size-3.5' />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => {
          if (!o) setDeleteTarget(null)
        }}
        title={t('Delete Security Report', '确认删除防护报告')}
        desc={t(
          `Are you sure you want to delete report "${deleteTarget?.name ?? ''}"?`,
          `确定要删除报告「${deleteTarget?.name ?? ''}」吗？`
        )}
        confirmText={
          deleting ? t('Deleting...', '删除中...') : t('Delete', '确认删除')
        }
        destructive
        isLoading={deleting}
        handleConfirm={handleConfirmDelete}
      />

      {/* Scheduled Automatic Reports */}
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader className='pb-3'>
          <CardTitle className='text-sm font-semibold'>
            {t('Scheduled Reports (Daily / Weekly / Monthly)', '定时自动生成报告（日报 / 周报 / 月报）')}
          </CardTitle>
          <CardDescription className='text-xs'>
            {t(
              'Automatically archive reports on schedule and optionally push summary notifications to enabled Alert channels.',
              '按周期自动归档防护报告，并自动推送摘要至已启用的告警通知通道'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-3'>
          <form
            className='flex flex-wrap items-center gap-2'
            onSubmit={async (e) => {
              e.preventDefault()
              try {
                await api.upsertReportSchedule({
                  id: '',
                  name: `${schedFreq.toUpperCase()} Security Report`,
                  enabled: true,
                  frequency: schedFreq,
                  hour_utc: Number(schedHour) || 8,
                  site_filter: siteFilter === '__all__' ? null : siteFilter,
                  notify_alerts: true,
                  last_run_at: null,
                })
                toast.success(t('Report schedule created', '定时报告计划已创建'))
                load()
              } catch (err) {
                toast.error(err instanceof Error ? err.message : 'Failed')
              }
            }}
          >
            <Select
              value={schedFreq}
              onValueChange={(v) => setSchedFreq(v as 'daily' | 'weekly' | 'monthly')}
            >
              <SelectTrigger className='h-8 w-36 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='daily'>{t('Daily', '每日 (日报)')}</SelectItem>
                <SelectItem value='weekly'>{t('Weekly (Mon)', '每周一 (周报)')}</SelectItem>
                <SelectItem value='monthly'>{t('Monthly (1st)', '每月1日 (月报)')}</SelectItem>
              </SelectContent>
            </Select>
            <Input
              type='number'
              min={0}
              max={23}
              value={schedHour}
              onChange={(e) => setSchedHour(e.target.value)}
              className='h-8 w-28 text-xs'
              placeholder='UTC Hour'
            />
            <Button type='submit' size='sm' className='h-8 text-xs'>
              <Plus className='size-3.5' />
              {t('Add Schedule', '新增计划')}
            </Button>
          </form>
          {schedules.length > 0 && (
            <div className='divide-y rounded-lg border text-xs'>
              {schedules.map((s) => (
                <div key={s.id} className='flex items-center justify-between px-3 py-2'>
                  <div className='flex items-center gap-2'>
                    <Badge variant='outline'>{s.frequency}</Badge>
                    <span className='font-medium'>{s.name}</span>
                    <span className='text-muted-foreground'>
                      UTC {String(s.hour_utc).padStart(2, '0')}:00 · {s.site_filter || t('All Sites', '全站')}
                    </span>
                  </div>
                  <Button
                    variant='ghost'
                    size='icon'
                    className='size-7 text-muted-foreground hover:text-destructive'
                    onClick={async () => {
                      await api.deleteReportSchedule(s.id)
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
    </div>
  )
}
