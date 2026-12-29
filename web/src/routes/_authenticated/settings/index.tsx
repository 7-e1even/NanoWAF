import { createFileRoute } from '@tanstack/react-router'
import { Settings } from '@/features/settings'

export interface SettingsSearchParams {
  tab?: 'network' | 'alerts' | 'console' | 'engine'
}

export const Route = createFileRoute('/_authenticated/settings/')({
  validateSearch: (search: Record<string, unknown>): SettingsSearchParams => {
    const raw = search.tab
    if (
      raw === 'network' ||
      raw === 'alerts' ||
      raw === 'console' ||
      raw === 'engine'
    ) {
      return { tab: raw }
    }
    if (raw === 'protection') return { tab: 'network' }
    return { tab: undefined }
  },
  component: Settings,
})
