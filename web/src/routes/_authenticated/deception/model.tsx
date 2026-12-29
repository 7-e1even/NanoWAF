import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/deception/model')({
  beforeLoad: () => {
    throw redirect({ to: '/settings', search: { tab: 'engine' } })
  },
})
