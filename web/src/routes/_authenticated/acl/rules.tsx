import { createFileRoute, redirect } from '@tanstack/react-router'

export const Route = createFileRoute('/_authenticated/acl/rules')({
  validateSearch: (search: Record<string, unknown>) => ({
    tab:
      search.tab === 'allow' || search.tab === 'deny' || search.tab === 'ip'
        ? search.tab
        : undefined,
  }),
  beforeLoad: ({ search }) => {
    if (search.tab === 'ip') {
      throw redirect({ to: '/acl', search: { tab: 'ip' } })
    }
    throw redirect({
      to: '/acl',
      search: {
        tab: 'rules',
        ...(search.tab === 'allow' || search.tab === 'deny'
          ? { kind: search.tab }
          : {}),
      },
    })
  },
})
