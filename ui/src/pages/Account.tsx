import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { Field, Notice, errorText } from '../components/ui'
import { dateTime } from '../format'

const MIN_PASSWORD = 12

export default function Account() {
  const { t } = useTranslation()
  const users = useQuery({ queryKey: ['users'], queryFn: api.users })
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const change = useMutation({
    mutationFn: () => api.changePassword(current, next),
    onSuccess: () => {
      setCurrent('')
      setNext('')
      setAgain('')
    },
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    change.reset()
    if ([...next].length < MIN_PASSWORD) return setProblem(t('account.tooShort', { n: MIN_PASSWORD }))
    if (next !== again) return setProblem(t('account.mismatch'))
    setProblem(null)
    change.mutate()
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('account.title')}</h1>
        </div>
      </div>
      <div className="cards">
        <section className="card">
          <h2 style={{ marginBottom: 12 }}>{t('account.password')}</h2>
          <form onSubmit={submit} className="stack" noValidate>
            {problem && <Notice kind="error">{problem}</Notice>}
            {change.isError && <Notice kind="error">{errorText(change.error)}</Notice>}
            {change.isSuccess && <Notice kind="success">{t('account.changed')}</Notice>}
            <Field label={t('account.current')} htmlFor="pw-current">
              <input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
            </Field>
            <Field label={t('account.new')} htmlFor="pw-new" hint={t('account.newHint', { n: MIN_PASSWORD })}>
              <input id="pw-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
            </Field>
            <Field label={t('account.again')} htmlFor="pw-again">
              <input id="pw-again" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} required />
            </Field>
            <div>
              <button className="btn primary" type="submit" disabled={change.isPending}>
                {t('account.change')}
              </button>
            </div>
          </form>
        </section>
        <section className="card">
          <h2 style={{ marginBottom: 4 }}>{t('account.users')}</h2>
          <p className="muted small" style={{ marginTop: 0 }}>
            {t('account.usersHint')}
          </p>
          <pre className="mono small">koru admin user add NAME -c koru.toml{'\n'}koru admin user passwd NAME -c koru.toml{'\n'}koru admin user remove NAME -c koru.toml</pre>
          {users.isError && <Notice kind="error">{errorText(users.error)}</Notice>}
          <ul className="toplist">
            {users.data?.map((u) => (
              <li key={u.id}>
                <span>{u.name}</span>
                <span className="muted small">{t('account.since', { when: dateTime(u.created * 1000) })}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </>
  )
}
