import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/protections/cc')({
  beforeLoad: () => {
    throw redirect({ to: '/cc' })
  },
})
