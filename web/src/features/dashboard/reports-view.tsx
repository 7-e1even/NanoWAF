import { useCallback, useEffect, useState } from 'react'
import {
  ExternalLink,
  FileCode2,
  FileText,
  Plus,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import type { SavedReport } from '@/types/api'
import { api } from '@/lib/api'
import { formatDateTimeFull, formatNumber } from '@/lib/format'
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
  const [reports, setReports] = useState<SavedReport[]>([])
  const [name, setName] = useState('')
  const [siteFilter, setSiteFilter] = useState('__all__')
  const [windowMins, setWindowMins] = useState('1440')
  const [generating, setGenerating] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<SavedReport | null>(null)
  const [deleting, setDeleting] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.getReports()
      setReports(res.reports || [])
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载防护报告列表失败')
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
      toast.success(`已生成防护报告「${res.report.name}」`)
      setName('')
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '生成报告失败')
    } finally {
      setGenerating(false)
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteReport(deleteTarget.id)
      toast.success(`已删除报告「${deleteTarget.name}」`)
      setDeleteTarget(null)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除失败')
    } finally {
      setDeleting(false)
    }
  }

  return (
    <div className='space-y-5'>
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader className='pb-3'>
          <CardTitle className='text-sm font-semibold'>生成安全防护报告</CardTitle>
          <CardDescription className='text-xs'>
            一键归档流量总览、七维安全态势、Top 攻击来源与受攻击页面，支持导出可打印 HTML（直接另存 PDF）、Markdown 与 JSON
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
              placeholder='报告名称（留空自动按时间命名，如 2026-Q4 安全周报）'
              className='h-9 min-w-[240px] flex-1 text-xs'
            />
            <Select value={siteFilter} onValueChange={setSiteFilter}>
              <SelectTrigger className='h-9 w-40 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='__all__'>全部防护应用</SelectItem>
                {siteNames.map((s) => (
                  <SelectItem key={s} value={s}>
                    {s}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={windowMins} onValueChange={setWindowMins}>
              <SelectTrigger className='h-9 w-32 text-xs'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='60'>近 1 小时</SelectItem>
                <SelectItem value='360'>近 6 小时</SelectItem>
                <SelectItem value='1440'>近 24 小时</SelectItem>
              </SelectContent>
            </Select>
            <Button type='submit' size='sm' className='h-9' disabled={generating}>
              <Plus className='size-4' />
              {generating ? '生成中...' : '立即生成'}
            </Button>
          </form>
        </CardContent>
      </Card>

      <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className='ps-5'>报告名称</TableHead>
              <TableHead>范围与窗口</TableHead>
              <TableHead>核心指标摘要</TableHead>
              <TableHead>生成时间</TableHead>
              <TableHead className='pe-5 text-right'>导出 / 操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {reports.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={5}
                  className='py-14 text-center text-xs text-muted-foreground'
                >
                  暂无历史报告，点击上方「立即生成」即可创建可导出打印的安全防护报告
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
                      {r.site_filter || '全部应用'}
                    </Badge>
                    <span className='ms-2 text-muted-foreground'>
                      近 {r.window_mins >= 60 ? `${Math.round(r.window_mins / 60)}h` : `${r.window_mins}m`}
                    </span>
                  </TableCell>
                  <TableCell className='text-xs tabular-nums'>
                    <span>请求 {formatNumber(r.total_requests)}</span>
                    <span className='mx-2 text-muted-foreground'>·</span>
                    <span className='text-destructive'>
                      拦截 {formatNumber(r.blocked_total)}
                    </span>
                    <span className='mx-2 text-muted-foreground'>·</span>
                    <span className='text-amber-600 dark:text-amber-400'>
                      欺骗 {formatNumber(r.deceived_total)}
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
                        title='删除报告'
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
        title='确认删除防护报告'
        desc={`确定要删除报告「${deleteTarget?.name ?? ''}」吗？`}
        confirmText={deleting ? '删除中...' : '确认删除'}
        destructive
        isLoading={deleting}
        handleConfirm={handleConfirmDelete}
      />
    </div>
  )
}
