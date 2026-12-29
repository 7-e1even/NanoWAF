import { useCallback, useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowLeft, Bot, RefreshCw, Unlock } from 'lucide-react'
import { toast } from 'sonner'
import type { QuarantinedClientInfo } from '@/types/api'
import { api } from '@/lib/api'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'

export function AttackQuarantinePage({
  embedded = false,
}: {
  embedded?: boolean
}) {
  const refreshGlobalStatus = useWafStore((s) => s.refreshGlobalStatus)
  const [quarantine, setQuarantine] = useState<QuarantinedClientInfo[]>([])
  const [loading, setLoading] = useState(true)
  const [releaseTarget, setReleaseTarget] =
    useState<QuarantinedClientInfo | null>(null)
  const [releasing, setReleasing] = useState(false)
  const [clearAllOpen, setClearAllOpen] = useState(false)
  const [clearingAll, setClearingAll] = useState(false)

  const loadQuarantine = useCallback(async () => {
    setLoading(true)
    try {
      setQuarantine(await api.getQuarantine())
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加载隔离列表失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadQuarantine()
  }, [loadQuarantine])

  const handleConfirmRelease = async () => {
    if (!releaseTarget) return
    setReleasing(true)
    try {
      await api.unquarantine(releaseTarget.client_id)
      toast.success(`已解除会话「${releaseTarget.client_id}」的隔离状态`)
      setReleaseTarget(null)
      await Promise.all([loadQuarantine(), refreshGlobalStatus()])
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '解除隔离失败')
    } finally {
      setReleasing(false)
    }
  }

  const handleConfirmClearAll = async () => {
    setClearingAll(true)
    try {
      const res = await api.clearAllQuarantines()
      toast.success(
        `已清空 ${res.cleared_quarantines} 个 AI 隔离会话与 ${res.cleared_cc_bans} 条 CC 封禁`
      )
      setClearAllOpen(false)
      await Promise.all([loadQuarantine(), refreshGlobalStatus()])
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '一键解封失败')
    } finally {
      setClearingAll(false)
    }
  }

  const content = (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-3'>
        <div>
          {embedded ? (
            <h2 className='text-sm font-semibold'>黑洞隔离名单</h2>
          ) : (
            <h1 className='text-xl font-semibold tracking-tight'>黑洞隔离名单</h1>
          )}
          <p className='mt-0.5 text-xs text-muted-foreground'>
            踩中蜜罐陷阱或连续触发 AI 变异试探的客户端会自动进入黑洞/隔离，这里可随时查看并一键解除
          </p>
        </div>
        <div className='flex flex-wrap items-center gap-2'>
          {!embedded && (
            <Button
              variant='outline'
              size='sm'
              className='h-8 bg-card text-xs'
              asChild
            >
              <Link to='/deception'>
                <ArrowLeft className='size-3.5' />
                返回蜜罐反制
              </Link>
            </Button>
          )}
          <Button
            variant='outline'
            size='sm'
            className='h-8 bg-card text-xs'
            onClick={loadQuarantine}
            disabled={loading}
          >
            <RefreshCw
              className={`size-3.5 ${loading ? 'animate-spin' : ''}`}
            />
            刷新
          </Button>
          <Button
            variant='destructive'
            size='sm'
            className='h-8 text-xs'
            disabled={quarantine.length === 0}
            onClick={() => setClearAllOpen(true)}
          >
            <Unlock className='size-3.5' />
            解封全部
          </Button>
        </div>
      </div>

      <div className='overflow-hidden rounded-xl border border-border/70 bg-card shadow-2xs'>
        <Table>
          <TableHeader>
            <TableRow className='bg-muted/30 hover:bg-muted/30'>
              <TableHead className='ps-5'>客户端指纹 / Client ID</TableHead>
              <TableHead>AI 风险分</TableHead>
              <TableHead>变异次数</TableHead>
              <TableHead>隔离原因</TableHead>
              <TableHead>剩余时间</TableHead>
              <TableHead className='pe-5 text-right'>操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {quarantine.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className='py-14 text-center'>
                  <div className='flex flex-col items-center gap-2.5 text-muted-foreground'>
                    <Bot className='size-6 opacity-50' />
                    <p className='text-sm'>当前没有处于黑洞或隔离中的客户端</p>
                    <Button variant='outline' size='sm' asChild>
                      <Link to='/deception' search={{ tab: 'test' }}>
                        前往在线测试体验拦截与蜜罐
                      </Link>
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ) : (
              quarantine.map((q) => (
                <TableRow key={q.client_id}>
                  <TableCell className='ps-5 font-mono text-xs font-medium'>
                    {q.client_id}
                  </TableCell>
                  <TableCell>
                    <Badge variant='destructive' className='font-mono'>
                      {q.agent_risk_score}
                    </Badge>
                  </TableCell>
                  <TableCell className='font-mono text-xs tabular-nums'>
                    {q.mutation_events} 次
                  </TableCell>
                  <TableCell className='max-w-md truncate text-xs text-muted-foreground'>
                    {q.reason}
                  </TableCell>
                  <TableCell className='font-mono text-xs text-muted-foreground tabular-nums'>
                    {q.remaining_secs}s
                  </TableCell>
                  <TableCell className='pe-5 text-right'>
                    <Button
                      variant='outline'
                      size='sm'
                      className='h-7 text-xs'
                      onClick={() => setReleaseTarget(q)}
                    >
                      <Unlock className='size-3.5' />
                      解除隔离
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      <ConfirmDialog
        open={Boolean(releaseTarget)}
        onOpenChange={(o) => !o && setReleaseTarget(null)}
        title='解除黑洞隔离'
        desc={`确定解除客户端「${releaseTarget?.client_id ?? ''}」的黑洞隔离状态吗？`}
        confirmText='解除隔离'
        isLoading={releasing}
        handleConfirm={handleConfirmRelease}
      />

      <ConfirmDialog
        open={clearAllOpen}
        onOpenChange={setClearAllOpen}
        title='解封全部隔离与 CC 封禁'
        desc='确定立即解除所有活跃的黑洞隔离会话及 CC 频率限制临时封禁吗？'
        confirmText='确认解封全部'
        destructive
        isLoading={clearingAll}
        handleConfirm={handleConfirmClearAll}
      />
    </div>
  )

  if (embedded) return content

  return (
    <>
      <WafHeader
        breadcrumbs={[
          { label: '蜜罐反制', to: '/deception' },
          { label: '黑洞隔离' },
        ]}
      />
      <Main className='space-y-5'>{content}</Main>
    </>
  )
}
