import { useEffect, useState } from 'react'
import { useSearch } from '@tanstack/react-router'
import { ShieldAlert, SlidersHorizontal } from 'lucide-react'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Main } from '@/components/layout/main'
import { PageHeader } from '@/components/layout/page-header'
import { WafHeader } from '@/components/layout/waf-header'
import { ScopedEventsPanel } from '@/components/scoped-event-views'
import { AttackModulesPage } from './modules-page'

export function AttackPage() {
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
      <WafHeader />

      <Main className='space-y-6'>
        <PageHeader
          title='攻击防护'
          description='实时查看 Web 攻击拦截记录，并按需调节 12 项内置语义检测引擎的灵敏度等级'
        />

        <Tabs
          value={tab}
          onValueChange={(v) => setTab(v as 'events' | 'modules')}
          className='space-y-5'
        >
          <TabsList className='h-9 border border-border/70 bg-card p-1'>
            <TabsTrigger value='events' className='h-7 gap-1.5 px-3.5 text-xs'>
              <ShieldAlert className='size-3.5' />
              攻击记录
            </TabsTrigger>
            <TabsTrigger value='modules' className='h-7 gap-1.5 px-3.5 text-xs'>
              <SlidersHorizontal className='size-3.5' />
              语义引擎
            </TabsTrigger>
          </TabsList>

          <TabsContent value='events'>
            <ScopedEventsPanel
              scope='attack'
              defaultView='events'
              eventTabLabel='攻击事件'
              logTabLabel='攻击日志'
              initialSite={search.site}
              initialIp={search.ip}
              emptyEventsText='暂无 Web 攻击聚合事件，业务流量正常'
              emptyLogsText='暂无 Web 攻击日志记录'
            />
          </TabsContent>

          <TabsContent value='modules'>
            <AttackModulesPage embedded />
          </TabsContent>
        </Tabs>
      </Main>
    </>
  )
}
