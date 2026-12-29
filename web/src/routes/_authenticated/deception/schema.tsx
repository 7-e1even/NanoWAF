import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/deception/schema')({
  beforeLoad: () => {
    throw redirect({ to: '/settings', search: { tab: 'engine' } })
  },
})
