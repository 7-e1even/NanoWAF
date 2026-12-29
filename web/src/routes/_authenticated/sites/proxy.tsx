import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/sites/proxy')({
  beforeLoad: () => {
    throw redirect({ to: '/settings', search: { tab: 'network' } })
  },
})
