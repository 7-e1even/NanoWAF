import { Link } from '@tanstack/react-router'
import { ArrowLeft, ShieldBan } from 'lucide-react'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'
import { ActiveBansPanel } from '@/features/acl/active-bans-panel'

export function AttackQuarantinePage({
  embedded = false,
}: {
  embedded?: boolean
}) {
  const { t } = useI18n()

  const content = (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-3'>
        <div>
          {embedded ? (
            <h2 className='text-sm font-semibold'>
              {t('Active IP Bans & Quarantine', '黑洞隔离与封禁管理')}
            </h2>
          ) : (
            <h1 className='text-xl font-semibold tracking-tight'>
              {t('Active IP Bans & Quarantine', '黑洞隔离与封禁管理')}
            </h1>
          )}
          <p className='mt-0.5 text-xs text-muted-foreground'>
            {t(
              'Synced with Access Control → Banned IPs. Toggle automatic IP banning, exempt localhost, or unban any IP in one click.',
              '与「封禁与黑白名单 → 已封禁 IP」实时同步，可直接开关自动封禁、豁免本机或一键解封任意 IP。'
            )}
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
                {t('Back to Deception', '返回蜜罐反制')}
              </Link>
            </Button>
          )}
          <Button
            variant='outline'
            size='sm'
            className='h-8 bg-card text-xs'
            asChild
          >
            <Link to='/acl' search={{ tab: 'bans' }}>
              <ShieldBan className='size-3.5' />
              {t('Open Full Ban Center', '前往封禁与黑白名单')}
            </Link>
          </Button>
        </div>
      </div>

      <ActiveBansPanel />
    </div>
  )

  if (embedded) return content

  return (
    <>
      <WafHeader
        breadcrumbs={[
          { label: t('Access Control', '封禁与黑白名单'), to: '/acl' },
          { label: t('Banned IPs', '已封禁 IP') },
        ]}
      />
      <Main className='space-y-5'>{content}</Main>
    </>
  )
}
