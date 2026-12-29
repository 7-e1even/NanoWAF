import { createFileRoute } from '@tanstack/react-router'
import { AttackQuarantinePage } from '@/features/attack/quarantine-page'

export const Route = createFileRoute('/_authenticated/attack/quarantine')({
  component: AttackQuarantinePage,
})
