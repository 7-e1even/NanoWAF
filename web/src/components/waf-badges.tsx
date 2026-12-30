import type { ActionType, LayerType, SeverityType } from '@/types/api'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'

export function ActionBadge({ action }: { action: ActionType | string }) {
  const { t } = useI18n()
  const act = action.toLowerCase()
  switch (act) {
    case 'block':
      return <Badge variant='destructive'>{t('Blocked', '拦截')}</Badge>
    case 'deceive':
    case 'quarantine':
    case 'sinkhole':
      return (
        <Badge variant='default'>
          {act === 'deceive'
            ? t('Deceived', '反AI欺骗')
            : act === 'quarantine'
              ? t('Quarantined', '临时隔离')
              : t('Sinkholed', '假数据+黑洞')}
        </Badge>
      )
    case 'challenge':
    case 'tarpit':
      return (
        <Badge
          variant='outline'
          className='border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
        >
          {act === 'challenge'
            ? t('Challenged', '人机验证')
            : t('Tarpit', '拖慢响应')}
        </Badge>
      )
    case 'allow':
      return (
        <Badge
          variant='outline'
          className='border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
        >
          {t('Allowed', '放行')}
        </Badge>
      )
    case 'monitor':
    case 'log_only':
      return (
        <Badge variant='secondary'>
          {act === 'monitor' ? t('Monitored', '仅观察') : t('Logged', '仅记录')}
        </Badge>
      )
    default:
      return <Badge variant='secondary'>{action}</Badge>
  }
}

export function LayerBadge({ layer }: { layer: LayerType | string }) {
  const { t } = useI18n()
  const map: Record<string, string> = {
    l0_protocol: t('L0 Protocol', 'L0 协议'),
    l1_web_semantic: t('L1 Semantic', 'L1 语义'),
    l2_anti_agent: t('L2 Anti-AI', 'L2 反AI'),
    l3_response_guard: t('L3 Response', 'L3 响应'),
  }
  return <Badge variant='outline'>{map[layer] || layer}</Badge>
}

export function SeverityBadge({ severity }: { severity: SeverityType | string }) {
  const { t } = useI18n()
  const s = severity.toLowerCase()
  if (s === 'critical' || s === 'high') {
    return (
      <Badge variant='destructive'>
        {s === 'critical' ? t('Critical', '严重') : t('High', '高危')}
      </Badge>
    )
  }
  if (s === 'medium') {
    return (
      <Badge
        variant='outline'
        className='border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
      >
        {t('Medium', '中危')}
      </Badge>
    )
  }
  return <Badge variant='secondary'>{t('Low', '低危')}</Badge>
}
