import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/protections/')({
  beforeLoad: () => {
    throw redirect({ to: '/attack/modules' })
  },
})
