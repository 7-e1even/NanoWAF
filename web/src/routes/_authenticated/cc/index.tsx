import { createFileRoute } from '@tanstack/react-router'
import { CcGuardPage } from '@/features/cc'

export interface CcSearchParams {
  tab?: 'limits' | 'waiting_room' | 'logs'
}

export const Route = createFileRoute('/_authenticated/cc/')({
  validateSearch: (search: Record<string, unknown>): CcSearchParams => ({
    tab:
      search.tab === 'limits' ||
      search.tab === 'waiting_room' ||
      search.tab === 'logs'
        ? search.tab
        : undefined,
  }),
  component: CcGuardPage,
})
