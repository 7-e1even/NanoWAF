import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpCircle,
  CheckCircle2,
  Container,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { toast } from 'sonner'
import type { UpgradeProgress, VersionCheckInfo } from '@/types/api'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { useWafStore } from '@/stores/waf-store'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { CopyButton } from '@/components/copy-button'

const ACTIVE_STATES = new Set([
  'checking',
  'downloading',
  'verifying',
  'extracting',
  'smoke_testing',
  'installing',
  'restarting',
])

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function progressPercent(p: UpgradeProgress | null, reconnecting: boolean): number {
  if (reconnecting) return 98
  if (!p) return 0
  switch (p.state) {
    case 'idle':
      return 0
    case 'checking':
      return 8
    case 'downloading': {
      if (p.total_bytes > 0) {
        const ratio = Math.min(1, p.downloaded_bytes / p.total_bytes)
        return Math.round(12 + ratio * 60)
      }
      return 35
    }
    case 'verifying':
      return 78
    case 'extracting':
      return 84
    case 'smoke_testing':
      return 90
    case 'installing':
      return 94
    case 'restarting':
      return 97
    case 'completed':
      return 100
    default:
      return 0
  }
}

function stateLabel(
  state: string,
  reconnecting: boolean,
  t: (en: string, zh: string) => string
): string {
  if (reconnecting) {
    return t(
      'Waiting for upgraded NanoWAF instance to come back online...',
      '正在等待新版 NanoWAF 重启恢复连接...'
    )
  }
  switch (state) {
    case 'checking':
      return t('Checking release metadata...', '正在获取版本元数据...')
    case 'downloading':
      return t('Downloading verified release archive...', '正在下载官方发布包...')
    case 'verifying':
      return t('Verifying SHA-256 checksum...', '正在校验 SHA-256 完整性签名...')
    case 'extracting':
      return t('Extracting binary archive...', '正在解压二进制程序...')
    case 'smoke_testing':
      return t('Running pre-install smoke test...', '正在执行启动自检 (--version)...')
    case 'installing':
      return t('Atomically swapping executable...', '正在原子替换可执行文件...')
    case 'restarting':
      return t('Restarting NanoWAF in-place...', '正在原地无感重启 NanoWAF...')
    case 'completed':
      return t('Upgrade complete', '升级完成')
    case 'failed':
      return t('Upgrade failed', '升级失败')
    default:
      return t('Idle', '空闲')
  }
}

function useUpgradeFlow() {
  const { t } = useI18n()
  const auth = useWafStore((s) => s.auth)

  const [info, setInfo] = useState<VersionCheckInfo | null>(null)
  const [checking, setChecking] = useState(false)
  const [checkError, setCheckError] = useState<string | null>(null)
  const [progress, setProgress] = useState<UpgradeProgress | null>(null)
  const [reconnecting, setReconnecting] = useState(false)
  const pollTimerRef = useRef<number | null>(null)
  const reconnectAttemptsRef = useRef(0)
  const mountedRef = useRef(true)

  const canRoleUpgrade =
    !auth ||
    auth.auth_disabled ||
    !auth.role ||
    auth.role === 'super_admin' ||
    auth.role === 'admin'

  const clearTimer = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }, [])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      clearTimer()
    }
  }, [clearTimer])

  const startReconnectLoop = useCallback(() => {
    clearTimer()
    setReconnecting(true)
    reconnectAttemptsRef.current = 0

    const tick = async () => {
      if (!mountedRef.current) return
      reconnectAttemptsRef.current += 1
      try {
        const me = await api.authMe()
        if (!mountedRef.current) return
        setReconnecting(false)
        setProgress({
          state: 'completed',
          target_version: `v${me.version}`,
          downloaded_bytes: 0,
          total_bytes: 0,
          message: `v${me.version}`,
          error: null,
          updated_at: new Date().toISOString(),
        })
        toast.success(
          t(
            `NanoWAF upgraded to v${me.version}! Reloading console...`,
            `NanoWAF 已成功升级至 v${me.version}，正在刷新控制台...`
          )
        )
        window.setTimeout(() => {
          window.location.reload()
        }, 900)
        return
      } catch {
        if (!mountedRef.current) return
        if (reconnectAttemptsRef.current >= 60) {
          setReconnecting(false)
          toast.error(
            t(
              'Timed out waiting for NanoWAF to restart. Please refresh manually.',
              '等待服务重启超时，请手动刷新页面或检查服务端日志'
            )
          )
          return
        }
        pollTimerRef.current = window.setTimeout(tick, 1200)
      }
    }

    pollTimerRef.current = window.setTimeout(tick, 1200)
  }, [clearTimer, t])

  const pollStatus = useCallback(() => {
    clearTimer()
    const tick = async () => {
      if (!mountedRef.current) return
      try {
        const st = await api.getUpgradeStatus()
        if (!mountedRef.current) return
        setProgress(st)
        if (st.state === 'restarting') {
          startReconnectLoop()
          return
        }
        if (ACTIVE_STATES.has(st.state)) {
          pollTimerRef.current = window.setTimeout(tick, 600)
          return
        }
        if (st.state === 'failed') {
          toast.error(
            st.error || t('Self-upgrade failed', '一键更新失败')
          )
        } else if (st.state === 'completed') {
          toast.success(
            st.message || t('Already up to date', '当前已是最新版本')
          )
        }
      } catch {
        // Server likely closed the connection mid-exec(); transition to reconnect loop
        if (!mountedRef.current) return
        startReconnectLoop()
      }
    }
    pollTimerRef.current = window.setTimeout(tick, 500)
  }, [clearTimer, startReconnectLoop, t])

  const checkUpdate = useCallback(
    async (force = false, silent = false) => {
      setChecking(true)
      setCheckError(null)
      try {
        const res = await api.checkVersionUpdate(force)
        if (!mountedRef.current) return null
        setInfo(res.info)
        if (!silent && force) {
          if (res.info.has_update) {
            toast.info(
              t(
                `New version ${res.info.latest_tag} is available`,
                `发现新版本 ${res.info.latest_tag}`
              )
            )
          } else {
            toast.success(
              t(
                `Already on the latest version (v${res.info.current_version})`,
                `当前已是最新版本 (v${res.info.current_version})`
              )
            )
          }
        }
        return res.info
      } catch (err) {
        if (!mountedRef.current) return null
        const msg =
          err instanceof Error
            ? err.message
            : t('Failed to reach GitHub Releases', '检查更新失败，无法连接 GitHub Releases')
        setCheckError(msg)
        if (!silent) {
          toast.error(msg)
        }
        return null
      } finally {
        if (mountedRef.current) setChecking(false)
      }
    },
    [t]
  )

  const triggerUpgrade = useCallback(
    async (force = false) => {
      if (!canRoleUpgrade) {
        toast.error(
          t(
            'Only super_admin or admin users can trigger upgrades',
            '仅 super_admin 或 admin 角色可执行版本更新'
          )
        )
        return
      }
      try {
        const res = await api.triggerUpgrade({
          tag: info?.latest_tag,
          force,
        })
        if (!mountedRef.current) return
        setProgress(res.progress)
        pollStatus()
      } catch (err) {
        toast.error(
          err instanceof Error
            ? err.message
            : t('Failed to start upgrade', '无法启动更新任务')
        )
      }
    },
    [canRoleUpgrade, info?.latest_tag, pollStatus, t]
  )

  const isUpgrading =
    reconnecting || Boolean(progress && ACTIVE_STATES.has(progress.state))

  return {
    auth,
    info,
    checking,
    checkError,
    progress,
    reconnecting,
    isUpgrading,
    canRoleUpgrade,
    checkUpdate,
    triggerUpgrade,
  }
}

// ---------------------------------------------------------------------------
// Shared Upgrade Modal Dialog
// ---------------------------------------------------------------------------

function UpgradeModal({
  open,
  onOpenChange,
  flow,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  flow: ReturnType<typeof useUpgradeFlow>
}) {
  const { t } = useI18n()
  const {
    auth,
    info,
    checking,
    checkError,
    progress,
    reconnecting,
    isUpgrading,
    canRoleUpgrade,
    checkUpdate,
    triggerUpgrade,
  } = flow

  const pct = progressPercent(progress, reconnecting)
  const currentVersion = info?.current_version ?? auth?.version ?? '0.2.7'
  const dockerCmd = 'docker compose pull && docker compose up -d'

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (isUpgrading && !next) return
        onOpenChange(next)
      }}
    >
      <DialogContent className='sm:max-w-xl' showCloseButton={!isUpgrading}>
        <DialogHeader>
          <DialogTitle className='flex items-center gap-2'>
            <ArrowUpCircle className='size-5 text-emerald-600 dark:text-emerald-400' />
            <span>{t('NanoWAF One-Click Upgrade', 'NanoWAF 一键更新')}</span>
            {info?.has_update && (
              <Badge className='bg-emerald-600 text-white hover:bg-emerald-600'>
                {info.latest_tag}
              </Badge>
            )}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Downloads the official GitHub Release binary, verifies SHA-256 checksum, runs pre-install self-check, and restarts in-place.',
              '自动从 GitHub Releases 下载官方发行包，强制校验 SHA-256 签名并执行启动自检后原地热重启。'
            )}
          </DialogDescription>
        </DialogHeader>

        <div className='space-y-4 text-xs'>
          {/* Version & Environment Summary */}
          <div className='grid grid-cols-2 gap-2.5 rounded-lg border bg-muted/30 p-3 sm:grid-cols-3'>
            <div>
              <div className='text-[11px] text-muted-foreground'>
                {t('Current Version', '当前版本')}
              </div>
              <div className='mt-0.5 font-mono text-sm font-semibold'>
                v{currentVersion}
              </div>
            </div>
            <div>
              <div className='text-[11px] text-muted-foreground'>
                {t('Latest Release', '最新版本')}
              </div>
              <div className='mt-0.5 font-mono text-sm font-semibold'>
                {info ? info.latest_tag : checking ? '...' : '—'}
              </div>
            </div>
            <div className='col-span-2 sm:col-span-1'>
              <div className='text-[11px] text-muted-foreground'>
                {t('Runtime Target', '运行环境')}
              </div>
              <div className='mt-0.5 flex items-center gap-1.5 font-mono text-[11px]'>
                <Badge variant='outline' className='px-1.5 py-0 text-[10px] uppercase'>
                  {info?.deployment_mode ?? 'binary'}
                </Badge>
                <span className='truncate text-muted-foreground' title={info?.target}>
                  {info?.target ?? '—'}
                </span>
              </div>
            </div>
          </div>

          {checkError && (
            <div className='flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-destructive'>
              <AlertTriangle className='mt-0.5 size-4 shrink-0' />
              <div className='min-w-0 break-all'>{checkError}</div>
            </div>
          )}

          {/* Live Upgrade Progress */}
          {(isUpgrading || progress?.state === 'failed' || progress?.state === 'completed') && (
            <div className='space-y-2 rounded-lg border bg-background p-3'>
              <div className='flex items-center justify-between gap-2'>
                <div className='flex items-center gap-2 font-medium'>
                  {isUpgrading ? (
                    <Loader2 className='size-4 animate-spin text-emerald-600' />
                  ) : progress?.state === 'completed' ? (
                    <CheckCircle2 className='size-4 text-emerald-600' />
                  ) : (
                    <AlertTriangle className='size-4 text-destructive' />
                  )}
                  <span>
                    {stateLabel(progress?.state ?? 'idle', reconnecting, t)}
                  </span>
                </div>
                <span className='font-mono text-muted-foreground'>{pct}%</span>
              </div>
              <div className='h-2 w-full overflow-hidden rounded-full bg-muted'>
                <div
                  className={`h-full transition-all duration-300 ${
                    progress?.state === 'failed'
                      ? 'bg-destructive'
                      : 'bg-emerald-600 dark:bg-emerald-500'
                  }`}
                  style={{ width: `${pct}%` }}
                />
              </div>
              <div className='flex items-center justify-between text-[11px] text-muted-foreground'>
                <span className='truncate'>
                  {progress?.error || progress?.message}
                </span>
                {progress && progress.total_bytes > 0 && (
                  <span className='shrink-0 font-mono'>
                    {formatBytes(progress.downloaded_bytes)} /{' '}
                    {formatBytes(progress.total_bytes)}
                  </span>
                )}
              </div>
            </div>
          )}

          {/* Release Notes */}
          {info?.release_notes && (
            <div className='space-y-1.5'>
              <div className='flex items-center justify-between'>
                <span className='font-medium text-foreground'>
                  {t('Release Notes', '更新日志')} ({info.latest_tag})
                </span>
                {info.release_url && (
                  <a
                    href={info.release_url}
                    target='_blank'
                    rel='noreferrer'
                    className='inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground'
                  >
                    <span>GitHub</span>
                    <ExternalLink className='size-3' />
                  </a>
                )}
              </div>
              <pre className='max-h-44 overflow-y-auto rounded-lg border bg-muted/20 p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap text-muted-foreground'>
                {info.release_notes}
              </pre>
            </div>
          )}

          {/* Verification & Capability Notice */}
          {info && (
            <div className='flex items-start gap-2 rounded-lg border border-border/70 bg-muted/20 p-2.5 text-[11px] text-muted-foreground'>
              <ShieldCheck className='mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400' />
              <div className='space-y-1'>
                <div>{info.self_update_note}</div>
                {info.asset_name && (
                  <div className='font-mono text-[10px]'>
                    {info.asset_name} ({formatBytes(info.asset_size)}) · SHA-256 Verified
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Docker Permanent Image Refresh Hint */}
          {info?.deployment_mode === 'docker' && (
            <div className='space-y-1.5 rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5 text-[11px]'>
              <div className='flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400'>
                <Container className='size-3.5' />
                <span>
                  {t(
                    'Docker Mode Tip (Hot-upgrade takes effect immediately)',
                    'Docker 容器提示（一键更新将立即原地生效）'
                  )}
                </span>
              </div>
              <p className='text-muted-foreground'>
                {t(
                  'One-click upgrade replaces the running binary inside this container immediately. To persist across container rebuilds, refresh the image later:',
                  '一键更新会立即替换当前容器内的主程序并无缝重启；如需重建容器后保持新版镜像，可随时执行：'
                )}
              </p>
              <div className='flex items-center justify-between gap-2 rounded border bg-background px-2.5 py-1.5'>
                <code className='truncate font-mono text-[11px]'>{dockerCmd}</code>
                <CopyButton text={dockerCmd} className='h-6 px-2 text-[11px]' />
              </div>
            </div>
          )}
        </div>

        <DialogFooter className='gap-2 sm:justify-between'>
          <Button
            type='button'
            variant='outline'
            size='sm'
            disabled={checking || isUpgrading}
            onClick={() => checkUpdate(true, false)}
          >
            <RefreshCw className={`size-3.5 ${checking ? 'animate-spin' : ''}`} />
            {t('Check Again', '重新检查')}
          </Button>
          <div className='flex items-center gap-2'>
            {!isUpgrading && (
              <Button
                type='button'
                variant='ghost'
                size='sm'
                onClick={() => onOpenChange(false)}
              >
                {t('Close', '关闭')}
              </Button>
            )}
            <Button
              type='button'
              size='sm'
              disabled={
                isUpgrading ||
                checking ||
                !info ||
                !info.can_self_update ||
                !canRoleUpgrade
              }
              onClick={() => triggerUpgrade(!info?.has_update)}
              className='gap-1.5'
            >
              {isUpgrading ? (
                <Loader2 className='size-3.5 animate-spin' />
              ) : (
                <Download className='size-3.5' />
              )}
              {info?.has_update
                ? t(`Upgrade to ${info.latest_tag}`, `一键更新至 ${info.latest_tag}`)
                : t('Reinstall Latest', '重新安装当前版本')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ---------------------------------------------------------------------------
// 1. Compact Header Update Pill (only visible when a newer release exists)
// ---------------------------------------------------------------------------

export function HeaderUpgradePill() {
  const { t } = useI18n()
  const flow = useUpgradeFlow()
  const [open, setOpen] = useState(false)

  useEffect(() => {
    void flow.checkUpdate(false, true)
    // Run once on mount to silently discover new releases
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (!flow.info?.has_update && !flow.isUpgrading) {
    return null
  }

  return (
    <>
      <Button
        type='button'
        variant='outline'
        size='sm'
        onClick={() => setOpen(true)}
        className='h-8 gap-1.5 border-emerald-500/40 bg-emerald-500/10 px-2.5 text-xs font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300'
        title={t(
          `New release ${flow.info?.latest_tag ?? ''} available — click to upgrade`,
          `发现新版本 ${flow.info?.latest_tag ?? ''}，点击一键更新`
        )}
      >
        {flow.isUpgrading ? (
          <Loader2 className='size-3.5 animate-spin' />
        ) : (
          <ArrowUpCircle className='size-3.5' />
        )}
        <span className='hidden sm:inline'>
          {flow.isUpgrading
            ? t('Upgrading...', '更新中...')
            : `${flow.info?.latest_tag ?? ''}`}
        </span>
      </Button>
      <UpgradeModal open={open} onOpenChange={setOpen} flow={flow} />
    </>
  )
}

// ---------------------------------------------------------------------------
// 2. Settings Page Software Update Card (always visible in Console tab)
// ---------------------------------------------------------------------------

export function SoftwareUpdateCard() {
  const { t } = useI18n()
  const flow = useUpgradeFlow()
  const [open, setOpen] = useState(false)

  useEffect(() => {
    void flow.checkUpdate(false, true)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const currentVersion = flow.info?.current_version ?? flow.auth?.version ?? '0.2.7'
  const cliCmd = 'nanowaf upgrade'

  return (
    <>
      <Card className='rounded-xl border-border/70 shadow-2xs'>
        <CardHeader className='flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between'>
          <div>
            <CardTitle className='flex items-center gap-2 text-base'>
              <ArrowUpCircle className='size-4 text-emerald-600 dark:text-emerald-400' />
              {t('Software Version & One-Click Upgrade', '版本检测与一键更新')}
              <Badge variant='secondary' className='font-mono text-[11px]'>
                v{currentVersion}
              </Badge>
              {flow.info?.has_update ? (
                <Badge className='bg-emerald-600 text-[11px] text-white hover:bg-emerald-600'>
                  {t(`New: ${flow.info.latest_tag}`, `有新版本 ${flow.info.latest_tag}`)}
                </Badge>
              ) : flow.info ? (
                <Badge
                  variant='outline'
                  className='border-emerald-500/30 text-[11px] text-emerald-700 dark:text-emerald-400'
                >
                  {t('Up to date', '已是最新')}
                </Badge>
              ) : null}
            </CardTitle>
            <CardDescription>
              {t(
                'Check GitHub Releases, inspect changelogs, and perform SHA-256 verified in-place upgrades from the console or CLI.',
                '检测 GitHub Releases 官方新版、查看更新日志，并通过控制台或命令行完成 SHA-256 校验原地升级。'
              )}
            </CardDescription>
          </div>
          <div className='flex flex-wrap items-center gap-2'>
            <Button
              type='button'
              variant='outline'
              size='sm'
              className='h-8 text-xs'
              disabled={flow.checking || flow.isUpgrading}
              onClick={() => flow.checkUpdate(true, false)}
            >
              <RefreshCw
                className={`size-3.5 ${flow.checking ? 'animate-spin' : ''}`}
              />
              {t('Check for Updates', '检查更新')}
            </Button>
            <Button
              type='button'
              size='sm'
              className='h-8 text-xs'
              onClick={() => setOpen(true)}
            >
              <Download className='size-3.5' />
              {flow.info?.has_update
                ? t(`Upgrade to ${flow.info.latest_tag}`, `一键更新至 ${flow.info.latest_tag}`)
                : t('Upgrade Details', '更新详情')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className='space-y-3 text-xs'>
          <div className='grid gap-2.5 sm:grid-cols-3'>
            <div className='rounded-lg border bg-muted/20 px-3 py-2'>
              <div className='text-[11px] text-muted-foreground'>
                {t('Deployment Mode', '部署模式')}
              </div>
              <div className='mt-0.5 font-mono font-medium uppercase'>
                {flow.info?.deployment_mode ?? 'binary'}
              </div>
            </div>
            <div className='rounded-lg border bg-muted/20 px-3 py-2'>
              <div className='text-[11px] text-muted-foreground'>
                {t('Platform Target', '目标架构')}
              </div>
              <div className='mt-0.5 truncate font-mono font-medium'>
                {flow.info?.target ?? '—'}
              </div>
            </div>
            <div className='rounded-lg border bg-muted/20 px-3 py-2'>
              <div className='text-[11px] text-muted-foreground'>
                {t('CLI Upgrade Command', '命令行一键更新')}
              </div>
              <div className='mt-0.5 flex items-center justify-between gap-2'>
                <code className='inline-flex items-center gap-1 font-mono font-medium'>
                  <Terminal className='size-3 text-muted-foreground' />
                  {cliCmd}
                </code>
                <CopyButton text={cliCmd} className='h-6 px-2 text-[10px]' />
              </div>
            </div>
          </div>

          {flow.checkError && (
            <div className='flex items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] text-destructive'>
              <AlertTriangle className='size-3.5 shrink-0' />
              <span className='truncate'>{flow.checkError}</span>
            </div>
          )}
        </CardContent>
      </Card>

      <UpgradeModal open={open} onOpenChange={setOpen} flow={flow} />
    </>
  )
}
