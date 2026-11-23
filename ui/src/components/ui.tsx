import { type ReactNode, useEffect, useId, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, CheckCircle2, Info, OctagonAlert, ShieldAlert, ShieldCheck, ShieldOff, Eye, NotebookPen } from 'lucide-react'
import type { Action } from '../api'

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
      {children}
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

/** Drop the blank lines a LinesInput leaves behind. */
export function clean(lines: string[] | undefined): string[] {
  return (lines ?? []).map((l) => l.trim()).filter(Boolean)
}

export function ActionBadge({ action }: { action: Action | string }) {
  const { t } = useTranslation()
  const Icon = { block: ShieldAlert, detect: Eye, log: NotebookPen, pass: ShieldCheck }[action as Action] ?? Info
  return (
    <span className={`badge ${action}`}>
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
