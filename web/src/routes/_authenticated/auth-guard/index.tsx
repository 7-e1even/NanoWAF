import { createFileRoute } from '@tanstack/react-router'
import { AuthGuardPage } from '@/features/auth-guard'

export const Route = createFileRoute('/_authenticated/auth-guard/')({
  component: AuthGuardPage,
})
