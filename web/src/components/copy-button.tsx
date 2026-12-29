import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { copyToClipboard } from '@/lib/format'
import { Button } from '@/components/ui/button'

interface CopyButtonProps {
  text: string
  label?: string
  toastMessage?: string
  className?: string
}

export function CopyButton({
  text,
  label = '复制',
  toastMessage = '已复制到剪贴板',
  className,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    const ok = await copyToClipboard(text)
    if (ok) {
      setCopied(true)
      toast.success(toastMessage)
      window.setTimeout(() => setCopied(false), 1800)
    } else {
      toast.error('复制失败，请手动复制')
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
      <span>{copied ? '已复制' : label}</span>
    </Button>
  )
}
