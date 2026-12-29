import type { ActionType, LayerType, SeverityType } from '@/types/api'
import { Badge } from '@/components/ui/badge'

export function ActionBadge({ action }: { action: ActionType | string }) {
  const act = action.toLowerCase()
  switch (act) {
    case 'block':
      return <Badge variant='destructive'>拦截</Badge>
    case 'deceive':
    case 'quarantine':
    case 'sinkhole':
      return (
        <Badge variant='default'>
          {act === 'deceive'
            ? '反AI欺骗'
            : act === 'quarantine'
              ? '临时隔离'
              : '假数据+黑洞'}
        </Badge>
      )
    case 'challenge':
    case 'tarpit':
      return (
        <Badge
          variant='outline'
          className='border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
        >
          {act === 'challenge' ? '人机验证' : '拖慢响应'}
        </Badge>
      )
    case 'allow':
      return (
        <Badge
          variant='outline'
          className='border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
        >
          放行
        </Badge>
      )
    case 'monitor':
    case 'log_only':
      return (
        <Badge variant='secondary'>
          {act === 'monitor' ? '仅观察' : '仅记录'}
        </Badge>
      )
    default:
      return <Badge variant='secondary'>{action}</Badge>
  }
}

export function LayerBadge({ layer }: { layer: LayerType | string }) {
  const map: Record<string, string> = {
    l0_protocol: 'L0 协议',
    l1_web_semantic: 'L1 语义',
    l2_anti_agent: 'L2 反AI',
    l3_response_guard: 'L3 响应',
  }
  return <Badge variant='outline'>{map[layer] || layer}</Badge>
}

export function SeverityBadge({ severity }: { severity: SeverityType | string }) {
  const s = severity.toLowerCase()
  if (s === 'critical' || s === 'high') {
    return <Badge variant='destructive'>{s === 'critical' ? '严重' : '高危'}</Badge>
  }
  if (s === 'medium') {
    return (
      <Badge
        variant='outline'
        className='border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
      >
        中危
      </Badge>
    )
  }
  return <Badge variant='secondary'>低危</Badge>
}
