import { createFileRoute } from '@tanstack/react-router'
import { SitesListPage } from '@/features/sites'

export const Route = createFileRoute('/_authenticated/sites/')({
  component: SitesListPage,
})
