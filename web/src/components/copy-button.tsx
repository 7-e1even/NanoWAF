import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { copyToClipboard } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'

interface CopyButtonProps {
  text: string
  label?: string
  toastMessage?: string
  className?: string
}

export function CopyButton({
  text,
  label,
  toastMessage,
  className,
}: CopyButtonProps) {
  const { t } = useI18n()
  const [copied, setCopied] = useState(false)

  const displayLabel = label ?? t('Copy', '复制')
  const displayToast = toastMessage ?? t('Copied to clipboard', '已复制到剪贴板')

  const handleCopy = async () => {
    const ok = await copyToClipboard(text)
    if (ok) {
      setCopied(true)
      toast.success(displayToast)
      window.setTimeout(() => setCopied(false), 1800)
    } else {
      toast.error(t('Copy failed. Please copy manually.', '复制失败，请手动复制'))
    }
  }

  return (
    <Button
      type='button'
      variant='outline'
      size='sm'
      onClick={handleCopy}
      className={className}
    >
      {copied ? (
        <Check className='size-3.5 text-emerald-600 dark:text-emerald-400' />
      ) : (
        <Copy className='size-3.5' />
      )}
      <span>{copied ? t('Copied', '已复制') : displayLabel}</span>
    </Button>
  )
}
