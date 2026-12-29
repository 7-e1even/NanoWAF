import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/attack/modules')({
  beforeLoad: () => {
    throw redirect({ to: '/attack', search: { tab: 'modules' } })
  },
})
