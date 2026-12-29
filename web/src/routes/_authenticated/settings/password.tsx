import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/settings/password')({
  beforeLoad: () => {
    throw redirect({ to: '/settings', search: { tab: 'console' } })
  },
})
