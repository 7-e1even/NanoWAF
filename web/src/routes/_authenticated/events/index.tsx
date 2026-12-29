import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/events/')({
  validateSearch: (search: Record<string, unknown>) => ({
    site: typeof search.site === 'string' && search.site ? search.site : undefined,
    ip: typeof search.ip === 'string' && search.ip ? search.ip : undefined,
  }),
  beforeLoad: ({ search }) => {
    throw redirect({ to: '/attack', search })
  },
})
