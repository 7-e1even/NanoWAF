import { useEffect, useState } from 'react'
import {
  ArrowDown,
  ArrowUp,
  Ban,
  ChevronDown,
  Fingerprint,
  Globe2,
  Play,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { toast } from 'sonner'
import type { AiEventAnalysis, InspectionDecision, SecurityEvent } from '@/types/api'
import { api } from '@/lib/api'
import {
  buildCurlFromEvent,
  formatDateTimeFull,
  formatLatencyUs,
  makeId,
} from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { CopyButton } from '@/components/copy-button'
import { ActionBadge, LayerBadge, SeverityBadge } from '@/components/waf-badges'

interface EventInspectorSheetProps {
  event: SecurityEvent | null
  currentIndex: number
  totalCount: number
  onPrev: () => void
  onNext: () => void
  onClose: () => void
  onActionDone?: () => void
}

export function EventInspectorSheet({
  event,
  currentIndex,
  totalCount,
  onPrev,
  onNext,
  onClose,
  onActionDone,
}: EventInspectorSheetProps) {
  const { t } = useI18n()
  const [blockingIp, setBlockingIp] = useState(false)
  const [whitelisting, setWhitelisting] = useState(false)
  const [replaying, setReplaying] = useState(false)
  const [replayRes, setReplayRes] = useState<InspectionDecision | null>(null)
  const [analyzing, setAnalyzing] = useState(false)
  const [aiAnalysis, setAiAnalysis] = useState<AiEventAnalysis | null>(null)

  useEffect(() => {
    setReplayRes(null)
    setAiAnalysis(null)
  }, [event?.request_id])

  const hasPrev = currentIndex > 0
  const hasNext = currentIndex >= 0 && currentIndex < totalCount - 1

  useEffect(() => {
    if (!event) return
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return
      }
      if (e.key === 'ArrowUp' && hasPrev) {
        e.preventDefault()
        onPrev()
      } else if (e.key === 'ArrowDown' && hasNext) {
        e.preventDefault()
        onNext()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [event, hasPrev, hasNext, onPrev, onNext])

  if (!event) return null

  const fullUrl = `${event.host ? `http://${event.host}` : ''}${event.path}${event.query ? `?${event.query}` : ''}`
  const curlCmd = buildCurlFromEvent(event)
  const rawHttpLines = [
    `${event.method} ${event.path}${event.query ? `?${event.query}` : ''} HTTP/1.1`,
    ...(event.host ? [`Host: ${event.host}`] : []),
    ...(event.req_headers || [])
      .filter(([k]) => k.toLowerCase() !== 'host')
      .map(([k, v]) => `${k}: ${v}`),
  ]

  const handleQuickBlockIp = async () => {
    setBlockingIp(true)
    try {
      const cidr = event.client_ip.includes('/')
        ? event.client_ip
        : event.client_ip.includes(':')
          ? `${event.client_ip}/128`
          : `${event.client_ip}/32`
      await api.upsertIpEntry({
        id: makeId('deny'),
        cidr,
        list_type: 'deny',
        comment: t(
          `Blocked from event ${event.request_id.slice(0, 8)} (${event.reason})`,
          `事件 ${event.request_id.slice(0, 8)} 拉黑 (${event.reason})`
        ),
        enabled: true,
        created_at: new Date().toISOString(),
      })
      toast.success(t(`Blocked ${cidr}`, `已拉黑 ${cidr}`))
      onActionDone?.()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to block IP', '拉黑失败')
      )
    } finally {
      setBlockingIp(false)
    }
  }

  const handleWhitelist = async (scope: 'path_and_rule' | 'path' | 'ip') => {
    setWhitelisting(true)
    try {
      const res = await api.whitelistEvent(event.request_id, scope)
      toast.success(
        res.message || t('False-positive allowlist rule applied', '误报加白策略已生效')
      )
      onActionDone?.()
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('Failed to allowlist', '加白失败')
      )
    } finally {
      setWhitelisting(false)
    }
  }

  const handleReplay = async () => {
    setReplaying(true)
    try {
      const res = await api.replayEvent(event.request_id)
      setReplayRes(res.replay)
      toast.success(
        t(
          `Replayed: ${res.replay.action.toUpperCase()} (score ${res.replay.total_score})`,
          `重放结果：${res.replay.action.toUpperCase()}（风险分 ${res.replay.total_score}）`
        )
      )
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('Replay failed', '重放失败'))
    } finally {
      setReplaying(false)
    }
  }

  const handleAiAnalyze = async () => {
    setAnalyzing(true)
    try {
      const res = await api.aiAnalyzeEvent(event.request_id)
      setAiAnalysis(res.analysis)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t('AI analysis failed', 'AI 分析失败'))
    } finally {
      setAnalyzing(false)
    }
  }

  const maxAttr = Math.max(
    ...(event.nanoscore_top || []).map(([, w]) => Math.abs(w)),
    0.01
  )

  return (
    <Sheet open={Boolean(event)} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className='flex w-full flex-col sm:max-w-2xl'>
        <SheetHeader className='space-y-2 border-b pb-3'>
          {/* Continuous Navigation Bar */}
          {totalCount > 0 && currentIndex >= 0 && (
            <div className='flex items-center gap-2 pe-8'>
              <div className='inline-flex items-center gap-1'>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-7 gap-1 px-2 text-xs'
                  disabled={!hasPrev}
                  onClick={onPrev}
                  title={t('Previous (↑)', '上一条 (↑)')}
                >
                  <ArrowUp className='size-3.5' />
                  {t('Prev', '上一条')}
                </Button>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-7 gap-1 px-2 text-xs'
                  disabled={!hasNext}
                  onClick={onNext}
                  title={t('Next (↓)', '下一条 (↓)')}
                >
                  <ArrowDown className='size-3.5' />
                  {t('Next', '下一条')}
                </Button>
              </div>
              <Badge variant='secondary' className='font-mono text-xs tabular-nums'>
                {currentIndex + 1} / {totalCount}
              </Badge>
              <span className='hidden text-[11px] text-muted-foreground sm:inline'>
                {t('Use ↑ / ↓ keys to navigate', '键盘 ↑ / ↓ 快速切换')}
              </span>
            </div>
          )}

          <SheetTitle className='flex flex-wrap items-center gap-2'>
            <ActionBadge action={event.action} />
            <Badge variant='secondary' className='font-mono'>
              {event.method}
            </Badge>
            <span className='font-mono text-sm break-all'>{event.path}</span>
          </SheetTitle>
          <SheetDescription className='tabular-nums'>
            {event.route_name} · {formatDateTimeFull(event.timestamp)} ·{' '}
            {t('Latency', '耗时')} {formatLatencyUs(event.latency_us)}
          </SheetDescription>
        </SheetHeader>

        <div className='flex-1 space-y-5 overflow-y-auto px-4 py-3'>
          {/* Request Metadata */}
          <div className='overflow-hidden rounded-lg border'>
            <div className='border-b bg-muted/40 px-3.5 py-2 font-mono text-xs break-all'>
              {fullUrl}
            </div>
            <div className='grid grid-cols-2 divide-y text-xs sm:grid-cols-3 sm:divide-x sm:divide-y-0'>
              <div className='space-y-1 p-3'>
                <div className='text-muted-foreground'>
                  {t('Source IP', '来源 IP')}
                </div>
                <div className='flex items-center justify-between gap-2'>
                  <span className='font-mono font-medium tabular-nums'>
                    {event.client_ip}
                  </span>
                  <Button
                    variant='outline'
                    size='sm'
                    disabled={blockingIp}
                    onClick={handleQuickBlockIp}
                    className='h-6 px-2 text-xs text-destructive hover:text-destructive'
                  >
                    <Ban className='size-3' />
                    {blockingIp ? '...' : t('Block', '拉黑')}
                  </Button>
                </div>
              </div>
              <div className='space-y-1 p-3'>
                <div className='text-muted-foreground'>
                  {t('Risk Score / Status', '风险分 / 状态码')}
                </div>
                <div className='font-mono font-medium tabular-nums'>
                  {t(`${event.total_score} pts`, `${event.total_score} 分`)} ·
                  HTTP {event.status_code}
                  {event.agent_risk_score > 0
                    ? ` · AI ${event.agent_risk_score}`
                    : ''}
                </div>
              </div>
              <div className='col-span-2 space-y-1 p-3 sm:col-span-1'>
                <div className='text-muted-foreground'>
                  {t('Request ID', '请求 ID')}
                </div>
                <div className='truncate font-mono' title={event.request_id}>
                  {event.request_id}
                </div>
              </div>
            </div>
            {(event.country || event.asn) && (
              <div className='flex flex-wrap items-center gap-2 border-t px-3.5 py-2 text-xs'>
                <Globe2 className='size-3.5 text-muted-foreground' />
                <span className='text-muted-foreground'>{t('GeoIP / ASN', '归属地 / ASN')}</span>
                <span className='font-medium'>
                  {[event.country, event.province, event.city].filter(Boolean).join(' · ') || '-'}
                </span>
                {event.asn && (
                  <Badge variant='outline' className='font-mono text-[11px]'>
                    AS{event.asn} {event.asn_org || ''}
                  </Badge>
                )}
              </div>
            )}
            {event.ja4 && (
              <div className='flex items-center gap-2 border-t px-3.5 py-2 text-xs'>
                <Fingerprint className='size-3.5 text-muted-foreground' />
                <span className='text-muted-foreground'>
                  {t('TLS JA4 Fingerprint', 'TLS JA4 指纹')}
                </span>
                <span className='font-mono'>{event.ja4}</span>
              </div>
            )}
          </div>

          {/* NanoScore White-Box Attribution */}
          {event.nanoscore !== null && event.nanoscore !== undefined && (
            <div className='space-y-3 rounded-lg border p-4'>
              <div className='flex items-center justify-between'>
                <span className='text-xs font-semibold'>
                  {t('NanoScore White-Box Attribution', 'NanoScore 白盒评分归因')}
                </span>
                <span className='font-mono text-sm font-semibold tabular-nums'>
                  {event.nanoscore} / 100
                </span>
              </div>
              <div className='h-2 w-full overflow-hidden rounded-full bg-muted'>
                <div
                  className='h-2 rounded-full bg-primary'
                  style={{
                    width: `${Math.min(100, Math.max(2, event.nanoscore))}%`,
                  }}
                />
              </div>
              {event.nanoscore_top && event.nanoscore_top.length > 0 && (
                <div className='space-y-1.5 pt-1'>
                  {event.nanoscore_top.map(([feat, weight]) => {
                    const pct = Math.max(
                      8,
                      Math.round((Math.abs(weight) / maxAttr) * 100)
                    )
                    return (
                      <div
                        key={feat}
                        className='relative flex items-center justify-between overflow-hidden rounded-sm px-2.5 py-1 text-xs'
                      >
                        <div
                          className={`pointer-events-none absolute inset-y-0 left-0 rounded-sm ${
                            weight >= 0 ? 'bg-primary/15' : 'bg-emerald-500/15'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                        <span className='relative z-10 font-mono'>{feat}</span>
                        <span className='relative z-10 font-mono font-medium tabular-nums'>
                          {weight >= 0 ? `+${weight}` : weight}
                        </span>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          )}

          {/* AST & Token Trace Findings */}
          <div className='space-y-2.5'>
            <div className='flex items-center justify-between text-xs'>
              <span className='font-semibold'>
                {t('AST Semantics & Token Trace', 'AST 语义与 Token 追踪')} (
                {event.findings?.length ?? 0})
              </span>
              <span className='text-muted-foreground'>
                {t(`Reason: ${event.reason}`, `原因：${event.reason}`)}
              </span>
            </div>
            {!event.findings || event.findings.length === 0 ? (
              <div className='rounded-lg border p-3.5 text-xs text-muted-foreground'>
                {t(
                  `No specific rule hits (Reason: ${event.reason})`,
                  `无细分规则命中（触发原因：${event.reason}）`
                )}
              </div>
            ) : (
              <div className='space-y-2.5'>
                {event.findings.map((f, idx) => (
                  <div
                    key={`${f.rule_id}-${idx}`}
                    className='space-y-2 rounded-lg border p-3.5 text-xs'
                  >
                    <div className='flex flex-wrap items-center justify-between gap-2'>
                      <div className='flex flex-wrap items-center gap-1.5'>
                        <LayerBadge layer={f.layer} />
                        <SeverityBadge severity={f.severity} />
                        <span className='font-mono font-semibold'>
                          {f.rule_id}
                        </span>
                        <span className='font-mono text-muted-foreground'>
                          @ {f.location}
                        </span>
                      </div>
                      <Badge
                        variant='secondary'
                        className='font-mono tabular-nums'
                      >
                        +{f.score}
                      </Badge>
                    </div>
                    <p className='leading-relaxed text-foreground/90'>
                      {f.explanation}
                    </p>
                    {f.matched_sample && (
                      <div className='rounded-md border bg-muted/50 px-3 py-1.5 font-mono break-all'>
                        <span className='me-2 text-muted-foreground select-none'>
                          {t('Payload', '载荷')}
                        </span>
                        {f.matched_sample}
                      </div>
                    )}
                    {f.token_trace && (
                      <div className='rounded-md border bg-muted/40 px-3 py-1.5 font-mono text-muted-foreground break-all'>
                        <span className='me-2 font-medium text-foreground select-none'>
                          AST
                        </span>
                        {f.token_trace}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Replay Result & AI Analysis Panels */}
          {replayRes && (
            <div className='space-y-1.5 rounded-lg border border-blue-500/35 bg-blue-500/5 p-3.5 text-xs'>
              <div className='flex items-center justify-between'>
                <span className='font-semibold'>
                  {t('Live Request Replay Result', '实时请求重放验证结果')}
                </span>
                <div className='flex items-center gap-2'>
                  <ActionBadge action={replayRes.action} />
                  <span className='font-mono'>{replayRes.total_score} pts</span>
                </div>
              </div>
              <div className='text-muted-foreground'>
                {t('Reason', '原因')}: <span className='font-mono'>{replayRes.reason}</span> · HTTP{' '}
                {replayRes.status_code} ({formatLatencyUs(replayRes.latency_us)})
              </div>
            </div>
          )}

          {aiAnalysis && (
            <div className='space-y-2 rounded-lg border border-primary/35 bg-primary/5 p-3.5 text-xs'>
              <div className='flex items-center justify-between'>
                <span className='flex items-center gap-1.5 font-semibold'>
                  <Sparkles className='size-3.5 text-primary' />
                  {t('AI Security Assessment', 'AI 智能安全研判')}
                </span>
                <Badge variant='outline' className='font-mono text-[11px]'>
                  {aiAnalysis.risk_level.toUpperCase()} · {aiAnalysis.provider}
                </Badge>
              </div>
              <p className='leading-relaxed'>{aiAnalysis.summary}</p>
              <div className='text-muted-foreground'>
                <strong>{t('Vector', '攻击向量')}:</strong> {aiAnalysis.attack_vector}
              </div>
              <div className='text-muted-foreground'>
                <strong>{t('False Positive Check', '误报研判')}:</strong>{' '}
                {aiAnalysis.false_positive_assessment}
              </div>
              {aiAnalysis.recommended_actions.length > 0 && (
                <ul className='list-disc space-y-1 ps-4 text-muted-foreground'>
                  {aiAnalysis.recommended_actions.map((act, i) => (
                    <li key={i}>{act}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {/* Raw HTTP Request */}
          <div className='space-y-2'>
            <div className='flex items-center justify-between'>
              <span className='text-xs font-semibold'>
                {t('Raw HTTP Request', '原始 HTTP 请求')}
              </span>
              <CopyButton
                text={`${rawHttpLines.join('\n')}${event.req_body_preview ? `\n\n${event.req_body_preview}` : ''}`}
                label={t('Copy Raw', '复制报文')}
                toastMessage={t('HTTP request copied', '已复制 HTTP 报文')}
              />
            </div>
            <pre className='max-h-60 overflow-auto rounded-md border bg-muted/50 p-3.5 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all'>
              {rawHttpLines.join('\n')}
              {event.req_body_preview ? `\n\n${event.req_body_preview}` : ''}
            </pre>
          </div>
        </div>

        <SheetFooter className='border-t pt-4 sm:flex-row sm:items-center sm:justify-between'>
          <div className='flex flex-wrap items-center gap-2'>
            <CopyButton
              text={curlCmd}
              label='Copy as cURL'
              toastMessage={t('cURL command copied', '已复制 cURL 命令')}
            />
            <Button variant='outline' size='sm' disabled={replaying} onClick={handleReplay}>
              <Play className='size-3.5' />
              {replaying ? t('Replaying...', '重放中...') : t('Replay', '请求重放')}
            </Button>
            <Button variant='outline' size='sm' disabled={analyzing} onClick={handleAiAnalyze}>
              <Sparkles className='size-3.5' />
              {analyzing ? t('Analyzing...', '研判中...') : t('AI Analyze', 'AI 研判')}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant='outline' size='sm' disabled={whitelisting}>
                  <ShieldCheck className='size-3.5' />
                  {whitelisting
                    ? t('Applying...', '处理中...')
                    : t('Allowlist False Positive', '一键误报加白')}
                  <ChevronDown className='size-3.5' />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align='start' className='w-56'>
                <DropdownMenuItem
                  onClick={() => handleWhitelist('path_and_rule')}
                >
                  <div className='flex flex-col'>
                    <span className='text-xs font-medium'>
                      {t('Allowlist Matched Rule', '加白命中规则')}
                    </span>
                    <span className='text-[11px] text-muted-foreground'>
                      {t(
                        `Disable matched rule on site "${event.route_name}"`,
                        `在站点「${event.route_name}」禁用命中规则`
                      )}
                    </span>
                  </div>
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => handleWhitelist('path')}>
                  <div className='flex flex-col'>
                    <span className='text-xs font-medium'>
                      {t('Allowlist Path', '加白此路径')}
                    </span>
                    <span className='truncate font-mono text-[11px] text-muted-foreground'>
                      {event.path}
                    </span>
                  </div>
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => handleWhitelist('ip')}>
                  <div className='flex flex-col'>
                    <span className='text-xs font-medium'>
                      {t('Allowlist Source IP', '加白来源 IP')}
                    </span>
                    <span className='font-mono text-[11px] text-muted-foreground'>
                      {event.client_ip}
                    </span>
                  </div>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>

          <Button variant='outline' size='sm' onClick={onClose}>
            {t('Close', '关闭')}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
