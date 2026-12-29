import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/protections/ip-lists')({
  beforeLoad: () => {
    throw redirect({ to: '/acl', search: { tab: 'ip' } })
  },
})
