import { createFileRoute } from '@tanstack/react-router'
import { AclPage } from '@/features/acl'

export interface AclSearchParams {
  tab?: 'bans' | 'ip' | 'rules' | 'logs'
  kind?: 'all' | 'allow' | 'deny'
}

export const Route = createFileRoute('/_authenticated/acl/')({
  validateSearch: (search: Record<string, unknown>): AclSearchParams => {
    const raw = search.tab
    if (raw === 'bans' || raw === 'ip' || raw === 'rules' || raw === 'logs') {
      return {
        tab: raw,
        kind:
          search.kind === 'allow' || search.kind === 'deny'
            ? search.kind
            : undefined,
      }
    }
    if (raw === 'allow' || raw === 'deny') {
      return { tab: 'rules', kind: raw }
    }
    return {}
  },
  component: AclPage,
})
