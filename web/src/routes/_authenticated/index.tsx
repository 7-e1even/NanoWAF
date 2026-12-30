import { createFileRoute } from '@tanstack/react-router'
import { Dashboard } from '@/features/dashboard'

export interface DashboardSearchParams {
  tab?: 'overview' | 'topology' | 'posture' | 'reports' | 'distribution'
}

export const Route = createFileRoute('/_authenticated/')({
  validateSearch: (search: Record<string, unknown>): DashboardSearchParams => {
    const raw = search.tab
    if (
      raw === 'overview' ||
      raw === 'topology' ||
      raw === 'posture' ||
      raw === 'reports' ||
      raw === 'distribution'
    ) {
      return { tab: raw }
    }
    return { tab: undefined }
  },
  component: Dashboard,
})
