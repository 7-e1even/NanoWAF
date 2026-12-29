import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/settings/limits')({
  beforeLoad: () => {
    throw redirect({ to: '/settings', search: { tab: 'network' } })
  },
})
