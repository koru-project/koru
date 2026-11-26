import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { NavLink, Link, useLocation } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Activity, FileCog, Gauge, Globe, KeyRound, LogOut, ListTree, Menu, Monitor, Moon, ScrollText, Server, Shield, Sun, UserRound, X } from 'lucide-react'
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
      { to: '/server', key: 'nav.server', icon: Server, end: false },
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

/** The brand, the navigation and the version: the same in the sidebar and in the phone's sheet. */
function SidebarContent({ version }: { version?: string }) {
  const { t } = useTranslation()
  return (
    <>
      <div className="brand">
        <Shield size={20} aria-hidden />
        <span className="brand-name">koru</span>
        <span className="brand-app">{t('shell.admin')}</span>
      </div>
      <nav className="sidebar-nav" aria-label={t('nav.label')}>
        {NAV.map((group) => (
          <div key={group.key} className="nav-group" role="group" aria-label={t(group.key)}>
            <div className="nav-heading" aria-hidden>
              {t(group.key)}
            </div>
            {group.items.map(({ to, key, icon: Icon, end }) => (
              <NavLink key={to} to={to} end={end} className="nav-link">
                <Icon size={17} aria-hidden />
                <span>{t(key)}</span>
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      {version && <div className="sidebar-foot">koru {version}</div>}
    </>
  )
}

function initials(name: string): string {
  const letters = name
    .trim()
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0].toLocaleUpperCase())
  return letters.join('') || '?'
}

const THEMES: { value: ThemePreference; icon: typeof Sun; key: string }[] = [
  { value: 'light', icon: Sun, key: 'shell.themeLight' },
  { value: 'dark', icon: Moon, key: 'shell.themeDark' },
  { value: 'system', icon: Monitor, key: 'shell.themeSystem' },
]

/** The account menu in the header's top-right corner: who is signed in, appearance, language, sign out. */
function UserMenu({ user, onSignOut, signingOut }: { user: User; onSignOut: () => void; signingOut: boolean }) {
  const { t, i18n } = useTranslation()
  const [theme, setTheme] = useThemePreference()
  const [open, setOpen] = useState(false)
  const id = useId()
  const box = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const location = useLocation()

  useEffect(() => setOpen(false), [location.pathname])
  useEffect(() => {
    if (!open) return
    const away = (e: PointerEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false)
    }
    const key = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false)
        button.current?.focus()
      }
    }
    document.addEventListener('pointerdown', away)
    document.addEventListener('keydown', key)
    return () => {
      document.removeEventListener('pointerdown', away)
      document.removeEventListener('keydown', key)
    }
  }, [open])

  return (
    <div className="user-menu" ref={box}>
      <button ref={button} type="button" className="avatar-btn" aria-label={t('shell.accountMenu', { name: user.name })} aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        <span className="avatar" aria-hidden>
          {initials(user.name)}
        </span>
      </button>
      {open && (
        <div className="menu-panel" id={id}>
          <div className="menu-who">
            <span className="menu-name">{user.name}</span>
            <span className="muted small">{t('shell.signedIn')}</span>
          </div>
          <div className="menu-sep" />
          <Link to="/account" className="menu-item">
            <UserRound size={16} aria-hidden />
            {t('nav.account')}
          </Link>
          <div className="menu-sep" />
          <div className="menu-row">
            <span className="muted">{t('shell.theme')}</span>
            <div className="segmented" role="group" aria-label={t('shell.theme')}>
              {THEMES.map(({ value, icon: Icon, key }) => (
                <button key={value} type="button" aria-label={t(key)} title={t(key)} aria-pressed={theme === value} onClick={() => setTheme(value)}>
                  <Icon size={15} aria-hidden />
                </button>
              ))}
            </div>
          </div>
          <div className="menu-row">
            <span className="muted">{t('shell.language')}</span>
            <div className="segmented" role="group" aria-label={t('shell.language')}>
              {LANGUAGES.map((l) => (
                <button key={l} type="button" lang={l} aria-label={t(`shell.lang_${l}`)} title={t(`shell.lang_${l}`)} aria-pressed={i18n.language === l} onClick={() => setLanguage(l as Language)}>
                  {l.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
          <div className="menu-sep" />
          <button type="button" className="menu-item" onClick={onSignOut} disabled={signingOut}>
            <LogOut size={16} aria-hidden />
            {t('shell.signOut')}
          </button>
        </div>
      )}
    </div>
  )
}

/**
 * The frame of every page: a sidebar that stays where it is (its links
 * scroll on their own when they do not fit), a header that stays at the
 * top, and the page, which is what scrolls. Below 860px the sidebar is a
 * sheet opened from the header.
 */
export default function Shell({ user, children }: { user: User; children: ReactNode }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const location = useLocation()
  const [sheet, setSheet] = useState(false)
  const sheetRef = useRef<HTMLDialogElement>(null)
  const status = useQuery({ queryKey: ['status'], queryFn: api.status, refetchInterval: 15_000 })
  const logout = useMutation({
    mutationFn: api.logout,
    onSettled: () => {
      client.clear()
      void client.invalidateQueries({ queryKey: ['auth'] })
    },
  })

  // A new page starts at its top, as a page loaded afresh would.
  useEffect(() => {
    window.scrollTo(0, 0)
    setSheet(false)
  }, [location.pathname])

  useEffect(() => {
    const d = sheetRef.current
    if (!d) return
    if (sheet && !d.open) d.showModal()
    if (!sheet && d.open) d.close()
  }, [sheet])

  return (
    <div className="shell">
      <aside className="sidebar">
        <SidebarContent version={status.data?.version} />
      </aside>
      <dialog
        ref={sheetRef}
        className="sheet"
        aria-label={t('nav.label')}
        onClose={() => setSheet(false)}
        onClick={(e) => {
          if (e.target === e.currentTarget) setSheet(false)
        }}
      >
        <div className="sheet-body">
          <SidebarContent version={status.data?.version} />
          <button type="button" className="btn ghost icon-btn sheet-close" aria-label={t('shell.closeMenu')} onClick={() => setSheet(false)}>
            <X size={18} aria-hidden />
          </button>
        </div>
      </dialog>
      <div className="main">
        <header className="topbar">
          <button type="button" className="btn ghost icon-btn menu-btn" aria-label={t('shell.openMenu')} onClick={() => setSheet(true)}>
            <Menu size={20} aria-hidden />
          </button>
          <div className="topbar-start">
            {status.data?.pending_changes && (
              <Link to="/config" className="pill warning" title={t('shell.pending')}>
                {t('shell.pendingShort')}
              </Link>
            )}
          </div>
          <UserMenu user={user} onSignOut={() => logout.mutate()} signingOut={logout.isPending} />
        </header>
        <main className="content" id="main">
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
