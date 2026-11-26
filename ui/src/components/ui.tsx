import { type ReactNode, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Ban, CheckCircle2, ChevronLeft, ChevronRight, Info, KeyRound, OctagonAlert, ShieldAlert, ShieldCheck, ShieldOff, Eye, NotebookPen } from 'lucide-react'
import type { Action } from '../api'
import { countryName, flag, number } from '../format'

export function Notice({ kind = 'info', children, role }: { kind?: 'info' | 'error' | 'warning' | 'success'; children: ReactNode; role?: 'alert' | 'status' }) {
  const Icon = { info: Info, error: OctagonAlert, warning: AlertTriangle, success: CheckCircle2 }[kind]
  return (
    <div className={`notice ${kind}`} role={role ?? (kind === 'error' ? 'alert' : 'status')}>
      <Icon size={18} aria-hidden />
      <div>{children}</div>
    </div>
  )
}

export function Field({ label, hint, children, htmlFor }: { label: string; hint?: ReactNode; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="field">
      <label htmlFor={htmlFor}>{label}</label>
      <div className="field-control">{children}</div>
      {hint && <span className="hint">{hint}</span>}
    </div>
  )
}

/** A text box with one entry per line, edited as a list of strings. */
export function LinesInput({ id, value, onChange, rows = 3, placeholder, describedBy }: { id?: string; value: string[]; onChange: (v: string[]) => void; rows?: number; placeholder?: string; describedBy?: string }) {
  return (
    <textarea
      id={id}
      rows={rows}
      spellCheck={false}
      placeholder={placeholder}
      aria-describedby={describedBy}
      value={value.join('\n')}
      onChange={(e) => onChange(e.target.value.split('\n'))}
      className="mono"
    />
  )
}

/** `Name: value` lines as a header map; `Name:` alone means "remove this header". */
export function parseHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const at = line.indexOf(':')
    const name = (at < 0 ? line : line.slice(0, at)).trim()
    if (name) out[name] = at < 0 ? '' : line.slice(at + 1).trim()
  }
  return out
}

export function formatHeaders(headers: Record<string, string> | undefined): string {
  return Object.entries(headers ?? {})
    .map(([name, value]) => (value ? `${name}: ${value}` : `${name}:`))
    .join('\n')
}

/** A text box of `Name: value` lines, edited as a header map. */
export function HeadersInput({ id, value, onChange, placeholder }: { id?: string; value: Record<string, string> | undefined; onChange: (v: Record<string, string>) => void; placeholder?: string }) {
  // The text is kept as typed: a half-written line must not be rewritten under the cursor.
  const [text, setText] = useState(() => formatHeaders(value))
  return (
    <textarea
      id={id}
      rows={3}
      spellCheck={false}
      placeholder={placeholder}
      value={text}
      onChange={(e) => {
        setText(e.target.value)
        onChange(parseHeaders(e.target.value))
      }}
      className="mono"
    />
  )
}

/** Drop the blank lines a LinesInput leaves behind. */
export function clean(lines: string[] | undefined): string[] {
  return (lines ?? []).map((l) => l.trim()).filter(Boolean)
}

/** "1–50 of 1,234", with buttons to the newer and the older page. */
export function Pager({ from, to, total, onNewer, onOlder, size, sizes, onSize, top = false }: { from: number; to: number; total: number; onNewer?: () => void; onOlder?: () => void; size: number; sizes: number[]; onSize: (n: number) => void; top?: boolean }) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <nav className={top ? 'pager top' : 'pager'} aria-label={t('common.pages')}>
      <span className="muted small" aria-live="polite">
        {total === 0 ? t('common.pageNone') : t('common.pageRange', { from: number(from), to: number(to), total: number(total) })}
      </span>
      <span className="spacer" />
      <label className="small muted" htmlFor={id}>
        {t('common.perPage')}
      </label>
      <select id={id} value={size} onChange={(e) => onSize(Number(e.target.value))} style={{ width: 'auto' }}>
        {sizes.map((n) => (
          <option key={n} value={n}>
            {n}
          </option>
        ))}
      </select>
      <button type="button" className="btn small" disabled={!onNewer} onClick={onNewer}>
        <ChevronLeft size={15} aria-hidden />
        {t('common.newer')}
      </button>
      <button type="button" className="btn small" disabled={!onOlder} onClick={onOlder}>
        {t('common.older')}
        <ChevronRight size={15} aria-hidden />
      </button>
    </nav>
  )
}

/** A country as its flag and code; the name is the tooltip and what a screen reader says. */
export function Country({ code, name = false }: { code: string; name?: boolean }) {
  const full = countryName(code)
  return (
    <span className="country" title={full}>
      <span aria-hidden>{flag(code)}</span> {name ? full : <abbr title={full}>{code}</abbr>}
    </span>
  )
}

export function ActionBadge({ action }: { action: Action | string }) {
  const { t } = useTranslation()
  const Icon = { block: ShieldAlert, detect: Eye, log: NotebookPen, pass: ShieldCheck, ban: Ban }[action] ?? (action.startsWith('tls-') ? KeyRound : Info)
  // Certificate events: good news, bad news, or neither.
  const tone = { 'tls-issued': 'good', 'tls-renewed': 'good', 'tls-failed': 'bad', ban: 'block' }[action] ?? action
  return (
    <span className={`badge ${tone}`}>
      <Icon size={13} aria-hidden />
      {t(`action.${action}`, { defaultValue: action })}
    </span>
  )
}

export function ModeBadge({ mode }: { mode: string }) {
  const { t } = useTranslation()
  const [cls, Icon] = mode === 'block' ? ['good', ShieldCheck] : mode === 'detect' ? ['warn', Eye] : ['bad', ShieldOff]
  return (
    <span className={`badge ${cls}`}>
      <Icon size={13} aria-hidden />
      {t(`mode.${mode}`, { defaultValue: mode })}
    </span>
  )
}

/** A modal built on <dialog>: Escape closes it and focus returns to the opener. */
export function Dialog({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) {
      const opener = document.activeElement as HTMLElement | null
      d.showModal()
      return () => opener?.focus?.()
    }
    if (!open && d.open) d.close()
  }, [open])
  return (
    <dialog ref={ref} aria-labelledby={titleId} onClose={onClose} onCancel={(e) => { e.preventDefault(); onClose() }}>
      {open && (
        <>
          <h2 id={titleId}>{title}</h2>
          {children}
        </>
      )}
    </dialog>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** A section of a settings page: a heading, what it is for, its action, then its rows. */
export function SettingsSection({ title, description, actions, children, id }: { title: string; description?: ReactNode; actions?: ReactNode; children: ReactNode; id?: string }) {
  return (
    <section className="settings-section" aria-labelledby={id}>
      <div className="settings-head">
        <div>
          <h2 id={id}>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {actions && <div className="row">{actions}</div>}
      </div>
      <div className="settings-card">{children}</div>
    </section>
  )
}

/** One setting: its name and what it does on the left, its control on the right. */
export function SettingRow({ label, hint, htmlFor, children }: { label: string; hint?: ReactNode; htmlFor?: string; children: ReactNode }) {
  return (
    <div className="setting-row">
      <div className="setting-label">
        {htmlFor ? <label htmlFor={htmlFor}>{label}</label> : <span className="label">{label}</span>}
        {hint && <p>{hint}</p>}
      </div>
      <div className="control">{children}</div>
    </div>
  )
}
