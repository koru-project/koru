import type { ReactNode } from 'react'
import { NavLink, Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Activity, FileCog, Gauge, Globe, KeyRound, LogOut, ListTree, ScrollText, Shield, UserRound } from 'lucide-react'
import { api, type User } from '../api'
import { LANGUAGES, setLanguage, type Language } from '../i18n'
import { useThemePreference, type ThemePreference } from '../theme'
import { Notice } from './ui'

const NAV = [
  {
    key: 'nav.groupWatch',
    items: [
      { to: '/', key: 'nav.overview', icon: Gauge, end: true },
      { to: '/events', key: 'nav.events', icon: ListTree, end: false },
      { to: '/requests', key: 'nav.requests', icon: ScrollText, end: false },
    ],
  },
  {
    key: 'nav.groupConfigure',
    items: [
      { to: '/sites', key: 'nav.sites', icon: Globe, end: false },
      { to: '/config', key: 'nav.config', icon: FileCog, end: false },
      { to: '/certificates', key: 'nav.certificates', icon: KeyRound, end: false },
    ],
  },
  {
    key: 'nav.groupAdmin',
    items: [
      { to: '/activity', key: 'nav.activity', icon: Activity, end: false },
      { to: '/account', key: 'nav.account', icon: UserRound, end: false },
    ],
  },
]

export default function Shell({ user, children }: { user: User; children: ReactNode }) {
  const { t, i18n } = useTranslation()
  const client = useQueryClient()
  const [theme, setTheme] = useThemePreference()
  const status = useQuery({ queryKey: ['status'], queryFn: api.status, refetchInterval: 15_000 })
  const logout = useMutation({
    mutationFn: api.logout,
    onSettled: () => {
      client.clear()
      void client.invalidateQueries({ queryKey: ['auth'] })
    },
  })

  return (
    <div className="shell">
      <nav className="sidebar" aria-label={t('nav.label')}>
        <div className="brand">
          <Shield size={22} aria-hidden />
          koru
        </div>
        {NAV.map((group) => (
          <div key={group.key} className="nav-group" role="group" aria-label={t(group.key)}>
            <div className="nav-heading" aria-hidden>
              {t(group.key)}
            </div>
            {group.items.map(({ to, key, icon: Icon, end }) => (
              <NavLink key={to} to={to} end={end} className="nav-link">
                <Icon size={18} aria-hidden />
                {t(key)}
              </NavLink>
            ))}
          </div>
        ))}
        {status.data && <div className="sidebar-foot">koru {status.data.version}</div>}
      </nav>
      <div className="main">
        <header className="topbar">
          <span className="who">{t('shell.signedInAs', { name: user.name })}</span>
          <label className="visually-hidden" htmlFor="theme">
            {t('shell.theme')}
          </label>
          <select id="theme" value={theme} onChange={(e) => setTheme(e.target.value as ThemePreference)} style={{ width: 'auto' }}>
            <option value="system">{t('shell.themeSystem')}</option>
            <option value="light">{t('shell.themeLight')}</option>
            <option value="dark">{t('shell.themeDark')}</option>
          </select>
          <label className="visually-hidden" htmlFor="language">
            {t('shell.language')}
          </label>
          <select id="language" value={i18n.language} onChange={(e) => setLanguage(e.target.value as Language)} style={{ width: 'auto' }}>
            {LANGUAGES.map((l) => (
              <option key={l} value={l}>
                {t(`shell.lang_${l}`)}
              </option>
            ))}
          </select>
          <button className="btn ghost" onClick={() => logout.mutate()} disabled={logout.isPending}>
            <LogOut size={16} aria-hidden />
            {t('shell.signOut')}
          </button>
        </header>
        <main className="content" id="main">
          {status.data?.pending_changes && (
            <Notice kind="warning">
              <p>
                {t('shell.pending')} <Link to="/config">{t('shell.pendingLink')}</Link>
              </p>
            </Notice>
          )}
          {status.data && status.data.events_dropped > 0 && (
            <Notice kind="warning">
              <p>{t('shell.dropped', { count: status.data.events_dropped })}</p>
            </Notice>
          )}
          {children}
        </main>
      </div>
    </div>
  )
}
