import { create } from 'zustand'
import type {
  AuthMeResponse,
  DashboardResponse,
  GuardMode,
  RuleBundleSummary,
} from '@/types/api'
import { api } from '@/lib/api'

interface WafState {
  auth: AuthMeResponse | null
  authChecked: boolean
  mode: GuardMode
  ruleBundle: RuleBundleSummary | null
  quarantinedCount: number
  checkAuth: () => Promise<AuthMeResponse>
  markUnauthenticated: () => void
  logout: () => Promise<void>
  setMode: (mode: GuardMode) => void
  setRuleBundle: (bundle: RuleBundleSummary) => void
  setQuarantinedCount: (count: number) => void
  syncFromDashboard: (data: DashboardResponse) => void
  refreshGlobalStatus: () => Promise<void>
}

export const useWafStore = create<WafState>((set) => ({
  auth: null,
  authChecked: false,
  mode: 'deceive',
  ruleBundle: null,
  quarantinedCount: 0,

  checkAuth: async () => {
    try {
      const me = await api.authMe()
      set({ auth: me, authChecked: true })
      return me
    } catch {
      const fallback: AuthMeResponse = {
        authenticated: false,
        auth_disabled: false,
        username: 'admin',
        version: '0.2.5',
      }
      set({ auth: fallback, authChecked: true })
      return fallback
    }
  },

  markUnauthenticated: () =>
    set((state) =>
      state.auth && !state.auth.auth_disabled
        ? { auth: { ...state.auth, authenticated: false } }
        : state
    ),

  logout: async () => {
    try {
      await api.logout()
    } catch {
      // ignore logout error
    }
    set((state) => ({
      auth: state.auth ? { ...state.auth, authenticated: false } : null,
    }))
  },

  setMode: (mode) => set({ mode }),
  setRuleBundle: (ruleBundle) => set({ ruleBundle }),
  setQuarantinedCount: (quarantinedCount) => set({ quarantinedCount }),

  syncFromDashboard: (data) =>
    set({
      mode: data.mode,
      ruleBundle: data.rule_bundle,
      quarantinedCount: data.quarantined_clients,
    }),

  refreshGlobalStatus: async () => {
    try {
      const d = await api.getDashboard(60)
      set({
        mode: d.mode,
        ruleBundle: d.rule_bundle,
        quarantinedCount: d.quarantined_clients,
      })
    } catch {
      // ignore if unauthenticated
    }
  },
}))
