import { createFileRoute } from '@tanstack/react-router'
import { PatchesPage } from '@/features/patches'

export const Route = createFileRoute('/_authenticated/patches/')({
  component: PatchesPage,
})
