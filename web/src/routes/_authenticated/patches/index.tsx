import { createFileRoute } from '@tanstack/react-router'
import { PatchesPage } from '@/features/patches'

export interface PluginMarketSearchParams {
  category?: string
}

export const Route = createFileRoute('/_authenticated/patches/')({
  validateSearch: (
    search: Record<string, unknown>
  ): PluginMarketSearchParams => ({
    category:
      typeof search.category === 'string' && search.category
        ? search.category
        : undefined,
  }),
  component: PatchesPage,
})
