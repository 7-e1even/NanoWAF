import { useEffect, useState } from 'react'
import { Link, useSearch } from '@tanstack/react-router'
import { FileCode2, SlidersHorizontal } from 'lucide-react'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import { Main } from '@/components/layout/main'
import { WafHeader } from '@/components/layout/waf-header'
import { ScopedEventsPanel } from '@/components/scoped-event-views'
import { AttackModulesPage } from './modules-page'

export function AttackPage() {
  const { t } = useI18n()
  const search = useSearch({ from: '/_authenticated/attack/' })
  const [tab, setTab] = useState<'events' | 'modules'>(
    search.tab === 'modules' ? 'modules' : 'events'
  )

  useEffect(() => {
    if (search.tab === 'events' || search.tab === 'modules') {
      setTab(search.tab)
    } else if (search.site || search.ip) {
      setTab('events')
    }
  }, [search.tab, search.site, search.ip])

  return (
    <>
      <WafHeader
        breadcrumbs={
          tab === 'modules'
            ? [
                { label: t('Attack Protection', '攻击防护'), to: '/attack' },
                { label: t('Detection Modules', '语义分析模块') },
              ]
            : [{ label: t('Attack Protection', '攻击防护') }]
        }
      />

      <Main className='space-y-4'>
        {tab === 'modules' ? (
          <AttackModulesPage embedded onBack={() => setTab('events')} />
        ) : (
          <ScopedEventsPanel
            scope='attack'
            defaultView='events'
            eventTabLabel={t('Attack Events', '攻击事件')}
            logTabLabel={t('Attack Logs', '攻击日志')}
            initialSite={search.site}
            initialIp={search.ip}
            toolbarRight={
              <>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-8 text-xs'
                  onClick={() => setTab('modules')}
                >
                  <SlidersHorizontal className='size-3.5' />
                  {t('Detection Modules', '语义分析模块')}
                </Button>
                <Button
                  variant='outline'
                  size='sm'
                  className='h-8 text-xs'
                  asChild
                >
                  <Link to='/patches'>
                    <FileCode2 className='size-3.5' />
                    {t('Virtual Patches', '加强规则')}
                  </Link>
                </Button>
              </>
            }
            emptyEventsText={t('No data', '暂无数据')}
            emptyLogsText={t('No data', '暂无数据')}
          />
        )}
      </Main>
    </>
  )
}
