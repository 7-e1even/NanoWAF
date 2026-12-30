import { create } from 'zustand'

export type Locale = 'en' | 'zh'

const STORAGE_KEY = 'nanowaf_locale'

function readInitialLocale(): Locale {
  if (typeof window === 'undefined') return 'en'
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY)
    if (saved === 'zh' || saved === 'en') return saved
  } catch {
    // ignore storage errors in restricted contexts
  }
  return 'en'
}

function syncDocumentLocale(locale: Locale) {
  if (typeof document === 'undefined') return
  document.documentElement.lang = locale === 'zh' ? 'zh-CN' : 'en'
  document.title = locale === 'zh' ? 'NanoWAF 控制台' : 'NanoWAF Console'
}

interface LocaleState {
  locale: Locale
  setLocale: (locale: Locale) => void
  toggleLocale: () => void
}

const initialLocale = readInitialLocale()
syncDocumentLocale(initialLocale)

export const useLocaleStore = create<LocaleState>((set) => ({
  locale: initialLocale,
  setLocale: (locale) => {
    try {
      window.localStorage.setItem(STORAGE_KEY, locale)
    } catch {
      // ignore storage errors
    }
    syncDocumentLocale(locale)
    set({ locale })
  },
  toggleLocale: () =>
    set((state) => {
      const next: Locale = state.locale === 'en' ? 'zh' : 'en'
      try {
        window.localStorage.setItem(STORAGE_KEY, next)
      } catch {
        // ignore storage errors
      }
      syncDocumentLocale(next)
      return { locale: next }
    }),
}))

export function getLocale(): Locale {
  return useLocaleStore.getState().locale
}

export function getIntlLocale(): 'en-US' | 'zh-CN' {
  return getLocale() === 'zh' ? 'zh-CN' : 'en-US'
}

/** Non-React translation helper (safe for api.ts, format.ts, event callbacks). */
export function tr(en: string, zh: string): string {
  return getLocale() === 'zh' ? zh : en
}

/** Reactive translation hook for React components. Defaults to English ('en'). */
export function useI18n() {
  const locale = useLocaleStore((s) => s.locale)
  const setLocale = useLocaleStore((s) => s.setLocale)
  const toggleLocale = useLocaleStore((s) => s.toggleLocale)
  const isZh = locale === 'zh'
  const t = (en: string, zh: string) => (isZh ? zh : en)
  return { locale, isZh, setLocale, toggleLocale, t }
}
