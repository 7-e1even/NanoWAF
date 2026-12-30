import { useEffect, useState } from 'react'
import { api } from '@/lib/api'
import { tr, useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { CopyButton } from '@/components/copy-button'

interface NginxDialogProps {
  siteId: string | null
  siteName: string
  onClose: () => void
}

export function NginxDialog({ siteId, siteName, onClose }: NginxDialogProps) {
  const { t } = useI18n()
  const [snippet, setSnippet] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!siteId) return
    setLoading(true)
    setError(null)
    api
      .getSiteNginx(siteId)
      .then((res) => setSnippet(res.snippet))
      .catch((err) =>
        setError(
          err instanceof Error
            ? err.message
            : tr('Failed to load Nginx config', '获取失败')
        )
      )
      .finally(() => setLoading(false))
  }, [siteId])

  return (
    <Dialog open={Boolean(siteId)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className='sm:max-w-2xl'>
        <DialogHeader>
          <DialogTitle>
            {t('Nginx Integration', 'Nginx 接入配置')} · {siteName}
          </DialogTitle>
          <DialogDescription>
            {t(
              'Add the snippet below to your existing Nginx configuration to proxy traffic through NanoWAF',
              '将下方配置段加入现有 Nginx 中以转发流量至 NanoWAF'
            )}
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <Skeleton className='h-48 w-full' />
        ) : error ? (
          <div className='rounded-md border border-destructive/40 bg-destructive/10 p-4 text-xs text-destructive'>
            {error}
          </div>
        ) : (
          <pre className='max-h-96 overflow-auto rounded-md border bg-muted/50 p-4 font-mono text-xs leading-relaxed whitespace-pre'>
            {snippet}
          </pre>
        )}

        <DialogFooter className='sm:justify-between'>
          <span className='self-center text-xs text-muted-foreground'>
            {t(
              'Ensure your Nginx node IP is added to the Trusted Proxies list in Proxy & Client IP settings',
              '请确保 Nginx 节点 IP 已加入「源 IP 与代理」可信列表'
            )}
          </span>
          <div className='flex items-center gap-2'>
            {snippet && (
              <CopyButton
                text={snippet}
                label={t('Copy Config', '复制配置')}
                toastMessage={t('Nginx config copied', 'Nginx 配置已复制')}
              />
            )}
            <Button variant='outline' size='sm' onClick={onClose}>
              {t('Close', '关闭')}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
