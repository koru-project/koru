import { useCallback, useEffect, useState } from 'react'

export type ThemePreference = 'system' | 'light' | 'dark'
const KEY = 'koru.theme'

function read(): ThemePreference {
  try {
    const v = localStorage.getItem(KEY)
    if (v === 'light' || v === 'dark' || v === 'system') return v
  } catch {
    // Unavailable storage: follow the system.
  }
  return 'system'
}

function apply(pref: ThemePreference) {
  const root = document.documentElement
  if (pref === 'system') root.removeAttribute('data-theme')
  else root.setAttribute('data-theme', pref)
}

apply(read())

/** The explicit preference; System stays System while the OS theme changes. */
export function useThemePreference(): [ThemePreference, (p: ThemePreference) => void] {
  const [pref, setPref] = useState<ThemePreference>(read)
  useEffect(() => apply(pref), [pref])
  const update = useCallback((p: ThemePreference) => {
    try {
      localStorage.setItem(KEY, p)
    } catch {
      // Applied for this page only.
    }
    setPref(p)
  }, [])
  return [pref, update]
}
