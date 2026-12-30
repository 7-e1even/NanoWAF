import { createFileRoute } from '@tanstack/react-router'
import { DeceptionHubPage } from '@/features/deception'

export interface DeceptionSearchParams {
  tab?: 'fingerprint' | 'traps' | 'lures' | 'scanners' | 'quarantine' | 'test'
}

export const Route = createFileRoute('/_authenticated/deception/')({
  validateSearch: (search: Record<string, unknown>): DeceptionSearchParams => {
    const raw = search.tab
    if (
      raw === 'fingerprint' ||
      raw === 'traps' ||
      raw === 'lures' ||
      raw === 'scanners' ||
      raw === 'quarantine' ||
      raw === 'test'
    ) {
      return { tab: raw }
    }
    if (raw === 'bundle') return { tab: 'traps' }
    if (raw === 'playground') return { tab: 'test' }
    return { tab: undefined }
  },
  component: DeceptionHubPage,
})
