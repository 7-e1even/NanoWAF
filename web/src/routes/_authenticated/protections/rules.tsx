import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/protections/rules')({
  beforeLoad: () => {
    throw redirect({ to: '/acl', search: { tab: 'rules' } })
  },
})
