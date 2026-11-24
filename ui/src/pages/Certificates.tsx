import { useId, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Copy, Download, KeyRound, Plus, ShieldOff, Trash2 } from 'lucide-react'
import { api, type Authority, type CertRecord, type IssuedCert } from '../api'
import { Dialog, Empty, Field, Notice, errorText } from '../components/ui'
import { dateTime } from '../format'

/** Save a base64 file through the browser. */
export function download(base64: string, filename: string) {
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/x-pkcs12' }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

function StatusBadge({ c }: { c: CertRecord }) {
  const { t } = useTranslation()
  const cls = c.status === 'valid' ? 'good' : c.status === 'revoked' ? 'bad' : 'warn'
  return <span className={`badge ${cls}`}>{t(`certs.status_${c.status}`)}</span>
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const { t } = useTranslation()
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className="btn ghost icon-btn"
      aria-label={label}
      title={done ? t('certs.copied') : label}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => setDone(true))
      }}
    >
      <Copy size={15} aria-hidden />
    </button>
  )
}

function IssueForm({ ca, onIssued }: { ca: Authority; onIssued: () => void }) {
  const { t } = useTranslation()
  const id = useId()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [days, setDays] = useState(365)
  const [legacy, setLegacy] = useState(false)
  const [ownPassword, setOwnPassword] = useState(false)
  const [password, setPassword] = useState('')
  const issue = useMutation({
    mutationFn: () => api.issueCert({ dir: ca.dir, name: name.trim(), email: email.trim() || undefined, days, legacy, password: ownPassword ? password : undefined }),
    onSuccess: (r) => {
      download(r.p12, r.filename)
      onIssued()
    },
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    issue.mutate()
  }
  if (issue.data) return <IssuedPanel issued={issue.data} onAnother={() => { issue.reset(); setName(''); setEmail(''); setPassword('') }} />
  return (
    <form onSubmit={submit} className="stack">
      {issue.isError && <Notice kind="error">{errorText(issue.error)}</Notice>}
      <div className="grid-2">
        <Field label={t('certs.person')} htmlFor={`${id}-n`} hint={t('certs.personHint')}>
          <input id={`${id}-n`} type="text" required value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label={t('certs.email')} htmlFor={`${id}-e`}>
          <input id={`${id}-e`} type="text" inputMode="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        <Field label={t('certs.days')} htmlFor={`${id}-d`}>
          <input id={`${id}-d`} type="number" min={1} max={1095} value={days} onChange={(e) => setDays(Number(e.target.value))} />
        </Field>
      </div>
      <label className="check">
        <input type="checkbox" checked={ownPassword} onChange={(e) => setOwnPassword(e.target.checked)} />
        {t('certs.ownPassword')}
      </label>
      {ownPassword && (
        <Field label={t('certs.password')} htmlFor={`${id}-p`} hint={t('certs.passwordHint')}>
          <input id={`${id}-p`} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
      )}
      <label className="check">
        <input type="checkbox" checked={legacy} onChange={(e) => setLegacy(e.target.checked)} />
        {t('certs.legacy')}
      </label>
      <div>
        <button className="btn primary" type="submit" disabled={issue.isPending || !name.trim()}>
          <KeyRound size={16} aria-hidden />
          {t('certs.issue')}
        </button>
      </div>
    </form>
  )
}

function IssuedPanel({ issued, onAnother }: { issued: IssuedCert; onAnother: () => void }) {
  const { t } = useTranslation()
  return (
    <div className="stack">
      <Notice kind="success">
        <p>{t('certs.issued', { name: issued.record.name, file: issued.filename })}</p>
      </Notice>
      {issued.password && (
        <Notice kind="warning">
          <p>{t('certs.passwordOnce')}</p>
          <p className="row">
            <code className="mono" style={{ fontSize: '1.05rem' }}>
              {issued.password}
            </code>
            <CopyButton text={issued.password} label={t('certs.copyPassword')} />
          </p>
        </Notice>
      )}
      <p className="small muted">
        {t('certs.fingerprint')}: <span className="mono">{issued.record.fingerprint}</span>
      </p>
      <p className="small muted">{t('certs.install')}</p>
      <div className="row">
        <button className="btn" onClick={() => download(issued.p12, issued.filename)}>
          <Download size={16} aria-hidden />
          {t('certs.downloadAgain')}
        </button>
        <button className="btn ghost" onClick={onAnother}>
          {t('certs.another')}
        </button>
      </div>
    </div>
  )
}

function AuthorityCard({ ca, onChange }: { ca: Authority; onChange: () => void }) {
  const { t } = useTranslation()
  const [issuing, setIssuing] = useState(false)
  const [revoking, setRevoking] = useState<CertRecord | null>(null)
  const revoke = useMutation({
    mutationFn: (c: CertRecord) => api.revokeCert(ca.dir, c.serial),
    onSuccess: () => {
      setRevoking(null)
      onChange()
    },
  })
  const close = () => {
    setRevoking(null)
    revoke.reset()
  }
  const [deleting, setDeleting] = useState(false)
  const [typed, setTyped] = useState('')
  const remove = useMutation({
    mutationFn: () => api.deleteAuthority(ca.dir, typed),
    onSuccess: () => {
      setDeleting(false)
      onChange()
    },
  })
  const closeDelete = () => {
    setDeleting(false)
    setTyped('')
    remove.reset()
  }
  const confirmId = useId()
  return (
    <section className="card" aria-label={ca.name}>
      <div className="card-head">
        <div>
          <h2>{ca.name}</h2>
          <p>{t('certs.until', { when: dateTime(ca.not_after * 1000) })}</p>
        </div>
        <div className="row">
          <button className="btn primary" onClick={() => setIssuing(!issuing)} aria-expanded={issuing}>
            <Plus size={16} aria-hidden />
            {t('certs.issueNew')}
          </button>
          <button
            className="btn ghost"
            onClick={() => setDeleting(true)}
            disabled={ca.used_by.length > 0}
            title={ca.used_by.length > 0 ? t('certs.deleteInUse', { list: ca.used_by.join(', ') }) : undefined}
          >
            <Trash2 size={16} aria-hidden />
            {t('certs.deleteAuthority')}
          </button>
        </div>
      </div>

      <dl className="detail" style={{ display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '4px 12px', margin: '0 0 12px' }}>
        <dt className="muted small">client_ca</dt>
        <dd className="row" style={{ margin: 0, flexWrap: 'nowrap' }}>
          <span className="mono small" style={{ wordBreak: 'break-all', flex: '1 1 0', minWidth: 0 }}>
            {ca.ca_file}
          </span>
          <CopyButton text={ca.ca_file} label={t('certs.copyPath')} />
        </dd>
        <dt className="muted small">client_crl</dt>
        <dd className="row" style={{ margin: 0, flexWrap: 'nowrap' }}>
          <span className="mono small" style={{ wordBreak: 'break-all', flex: '1 1 0', minWidth: 0 }}>
            {ca.crl_file}
          </span>
          <CopyButton text={ca.crl_file} label={t('certs.copyPath')} />
        </dd>
        <dt className="muted small">{t('certs.usedBy')}</dt>
        <dd style={{ margin: 0 }}>{ca.used_by.length ? ca.used_by.join(', ') : <span className="muted small">{t('certs.unused')}</span>}</dd>
      </dl>
      {ca.missing_crl.length > 0 && (
        <Notice kind="warning">
          <p>{t('certs.missingCrl', { list: ca.missing_crl.join(', ') })}</p>
        </Notice>
      )}

      {issuing && (
        <div className="list-item" style={{ marginBottom: 16 }}>
          <IssueForm ca={ca} onIssued={onChange} />
        </div>
      )}

      {ca.certs.length === 0 ? (
        <Empty>{t('certs.none')}</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('certs.person')}</th>
                <th>{t('certs.serial')}</th>
                <th>{t('certs.issuedOn')}</th>
                <th>{t('certs.expires')}</th>
                <th>{t('certs.state')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {ca.certs.map((c) => (
                <tr key={c.serial}>
                  <td>
                    {c.name}
                    {c.email && <div className="muted small">{c.email}</div>}
                  </td>
                  <td className="mono small" title={c.serial}>
                    {c.serial.slice(0, 16)}
                  </td>
                  <td style={{ whiteSpace: 'nowrap' }}>{dateTime(c.issued * 1000)}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{dateTime(c.not_after * 1000)}</td>
                  <td>
                    <StatusBadge c={c} />
                  </td>
                  <td className="num">
                    {c.status === 'valid' && (
                      <button className="btn small danger" onClick={() => setRevoking(c)}>
                        <ShieldOff size={14} aria-hidden />
                        {t('certs.revoke')}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Dialog open={deleting} onClose={closeDelete} title={t('certs.deleteTitle', { name: ca.name })}>
        <p>{t('certs.deleteBody', { count: ca.certs.length })}</p>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault()
            if (typed.trim() === ca.name) remove.mutate()
          }}
        >
          <Field label={t('certs.deleteType', { name: ca.name })} htmlFor={confirmId}>
            <input id={confirmId} type="text" autoComplete="off" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} />
          </Field>
          {remove.isError && <Notice kind="error">{errorText(remove.error)}</Notice>}
          <div className="actions">
            <button type="button" className="btn" onClick={closeDelete}>
              {t('common.cancel')}
            </button>
            <button type="submit" className="btn danger" disabled={remove.isPending || typed.trim() !== ca.name}>
              {t('certs.deleteAuthority')}
            </button>
          </div>
        </form>
      </Dialog>

      <Dialog open={revoking !== null} onClose={close} title={t('certs.revokeTitle')}>
        <p>{t('certs.revokeBody', { name: revoking?.name ?? '' })}</p>
        {revoke.isError && <Notice kind="error">{errorText(revoke.error)}</Notice>}
        <div className="actions">
          <button className="btn" onClick={close}>
            {t('common.cancel')}
          </button>
          <button className="btn danger" disabled={revoke.isPending} onClick={() => revoking && revoke.mutate(revoking)}>
            {t('certs.revoke')}
          </button>
        </div>
      </Dialog>
    </section>
  )
}

export default function Certificates() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const id = useId()
  const cas = useQuery({ queryKey: ['authorities'], queryFn: api.authorities })
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const create = useMutation({
    mutationFn: () => api.createAuthority(name.trim()),
    onSuccess: () => {
      setCreating(false)
      setName('')
      refresh()
    },
  })
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ['authorities'] })
    void client.invalidateQueries({ queryKey: ['status'] })
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('certs.title')}</h1>
          <p>{t('certs.sub')}</p>
        </div>
        <button className="btn" onClick={() => setCreating(true)}>
          <Plus size={16} aria-hidden />
          {t('certs.newAuthority')}
        </button>
      </div>
      {cas.isError && <Notice kind="error">{errorText(cas.error)}</Notice>}
      {cas.data?.length === 0 && (
        <section className="card">
          <Empty>{t('certs.noAuthorities')}</Empty>
        </section>
      )}
      <div className="stack">
        {cas.data?.map((ca) => (
          <AuthorityCard key={ca.dir} ca={ca} onChange={refresh} />
        ))}
      </div>

      <Dialog open={creating} onClose={() => setCreating(false)} title={t('certs.newAuthority')}>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
          className="stack"
        >
          <p className="muted">{t('certs.newAuthorityHint')}</p>
          {create.isError && <Notice kind="error">{errorText(create.error)}</Notice>}
          <Field label={t('certs.authorityName')} htmlFor={`${id}-ca`}>
            <input id={`${id}-ca`} type="text" required value={name} placeholder={t('certs.authorityPlaceholder')} onChange={(e) => setName(e.target.value)} />
          </Field>
          <div className="actions">
            <button type="button" className="btn" onClick={() => setCreating(false)}>
              {t('common.cancel')}
            </button>
            <button type="submit" className="btn primary" disabled={create.isPending || !name.trim()}>
              {t('certs.create')}
            </button>
          </div>
        </form>
      </Dialog>
    </>
  )
}
