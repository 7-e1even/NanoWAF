import { createFileRoute, redirect } from '@tanstack/react-router'
import { AttackPage } from '@/features/attack'

export interface AttackSearchParams {
  site?: string
  ip?: string
  tab?: 'events' | 'modules' | 'patches'
}

export const Route = createFileRoute('/_authenticated/attack/')({
  validateSearch: (search: Record<string, unknown>): AttackSearchParams => ({
    site:
      typeof search.site === 'string' && search.site ? search.site : undefined,
    ip: typeof search.ip === 'string' && search.ip ? search.ip : undefined,
    tab:
      search.tab === 'events' ||
      search.tab === 'modules' ||
      search.tab === 'patches'
        ? search.tab
        : undefined,
  }),
  beforeLoad: ({ search }) => {
    if (search.tab === 'patches') {
      throw redirect({ to: '/patches' })
    }
  },
  component: AttackPage,
})
