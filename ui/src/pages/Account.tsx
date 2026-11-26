import { useId, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { KeyRound, Plus, Trash2 } from 'lucide-react'
import { api, type User } from '../api'
import { Dialog, Field, Notice, SettingRow, SettingsSection, errorText } from '../components/ui'
import { dateTime } from '../format'

const MIN_PASSWORD = 12

export default function Account() {
  const { t } = useTranslation()
  const users = useQuery({ queryKey: ['users'], queryFn: api.users })
  const auth = useQuery({ queryKey: ['auth'], queryFn: api.authState, staleTime: 60_000 })
  const me = auth.data?.user?.name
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
    <div className="settings">
      <div className="page-head">
        <div>
          <h1>{t('account.title')}</h1>
          <p>{t('account.sub')}</p>
        </div>
      </div>
      <SettingsSection title={t('account.password')} description={t('account.passwordSub')}>
        <form onSubmit={submit} noValidate>
          {(problem || change.isError || change.isSuccess) && (
            <div className="card-block">
              {problem && <Notice kind="error">{problem}</Notice>}
              {change.isError && <Notice kind="error">{errorText(change.error)}</Notice>}
              {change.isSuccess && <Notice kind="success">{t('account.changed')}</Notice>}
            </div>
          )}
          <SettingRow label={t('account.current')} htmlFor="pw-current">
            <input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
          </SettingRow>
          <SettingRow label={t('account.new')} htmlFor="pw-new" hint={t('account.newHint', { n: MIN_PASSWORD })}>
            <input id="pw-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
          </SettingRow>
          <SettingRow label={t('account.again')} htmlFor="pw-again">
            <input id="pw-again" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} required />
          </SettingRow>
          <div className="settings-foot">
            <button className="btn primary" type="submit" disabled={change.isPending}>
              {t('account.change')}
            </button>
          </div>
        </form>
      </SettingsSection>
      <Users users={users.data} error={users.error} me={me} />
    </div>
  )
}

/** A new password, typed twice: the problem with it, if any. */
function passwordProblem(t: (k: string, o?: Record<string, unknown>) => string, password: string, again: string): string | null {
  if ([...password].length < MIN_PASSWORD) return t('account.tooShort', { n: MIN_PASSWORD })
  if (password !== again) return t('account.mismatch')
  return null
}

/** The admin users: add one, set another's password, remove one. */
function Users({ users, error, me }: { users?: User[]; error: unknown; me?: string }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const refresh = () => void client.invalidateQueries({ queryKey: ['users'] })
  const ids = { name: useId(), pw: useId(), again: useId(), setPw: useId(), setAgain: useId() }

  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [pw, setPw] = useState('')
  const [again, setAgain] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const add = useMutation({
    mutationFn: () => api.addUser(name.trim(), pw),
    onSuccess: () => {
      setName('')
      setPw('')
      setAgain('')
      setAdding(false)
      refresh()
    },
  })
  const submitAdd = (e: FormEvent) => {
    e.preventDefault()
    add.reset()
    const p = passwordProblem(t, pw, again)
    setProblem(p)
    if (!p) add.mutate()
  }

  const [setting, setSetting] = useState<User | null>(null)
  const [newPw, setNewPw] = useState('')
  const [newAgain, setNewAgain] = useState('')
  const [setProblemText, setSetProblem] = useState<string | null>(null)
  const setPassword = useMutation({
    mutationFn: (u: User) => api.setUserPassword(u.name, newPw),
    onSuccess: () => closeSet(),
  })
  const closeSet = () => {
    setSetting(null)
    setNewPw('')
    setNewAgain('')
    setSetProblem(null)
    setPassword.reset()
  }
  const submitSet = (e: FormEvent) => {
    e.preventDefault()
    const p = passwordProblem(t, newPw, newAgain)
    setSetProblem(p)
    if (!p && setting) setPassword.mutate(setting)
  }

  const [removing, setRemoving] = useState<User | null>(null)
  const remove = useMutation({
    mutationFn: (u: User) => api.removeUser(u.name),
    onSuccess: () => {
      closeRemove()
      refresh()
    },
  })
  const closeRemove = () => {
    setRemoving(null)
    remove.reset()
  }

  return (
    <SettingsSection
      title={t('account.users')}
      description={t('account.usersHint')}
      actions={
        <button className="btn" onClick={() => setAdding(!adding)} aria-expanded={adding}>
          <Plus size={16} aria-hidden />
          {t('account.addUser')}
        </button>
      }
    >
      {error ? (
        <div className="card-block">
          <Notice kind="error">{errorText(error)}</Notice>
        </div>
      ) : null}
      {adding && (
        <form onSubmit={submitAdd} className="stack card-block" noValidate>
          {problem && <Notice kind="error">{problem}</Notice>}
          {add.isError && <Notice kind="error">{errorText(add.error)}</Notice>}
          <Field label={t('account.userName')} htmlFor={ids.name} hint={t('account.userNameHint')}>
            <input id={ids.name} type="text" autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} required />
          </Field>
          <Field label={t('account.new')} htmlFor={ids.pw} hint={t('account.newUserHint', { n: MIN_PASSWORD })}>
            <input id={ids.pw} type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
          </Field>
          <Field label={t('account.again')} htmlFor={ids.again}>
            <input id={ids.again} type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} required />
          </Field>
          <div className="row">
            <button className="btn primary" type="submit" disabled={add.isPending || !name.trim()}>
              {t('account.addUser')}
            </button>
            <button className="btn ghost" type="button" onClick={() => setAdding(false)}>
              {t('common.cancel')}
            </button>
          </div>
        </form>
      )}
      {setPassword.isSuccess && (
        <div className="card-block">
          <Notice kind="success">{t('account.passwordSet')}</Notice>
        </div>
      )}
      <ul className="toplist card-block">
        {users?.map((u) => (
          <li key={u.id} style={{ alignItems: 'center' }}>
            <span>
              {u.name}
              {u.name === me && <span className="muted small"> · {t('account.you')}</span>}
              {u.sso && <span className="muted small"> · {t('account.sso')}</span>}
            </span>
            <span className="row" style={{ gap: 4 }}>
              <span className="muted small">{t('account.since', { when: dateTime(u.created * 1000) })}</span>
              {u.name !== me && !u.sso && (
                <button className="btn ghost icon-btn" aria-label={t('account.setPasswordFor', { name: u.name })} title={t('account.setPassword')} onClick={() => setSetting(u)}>
                  <KeyRound size={15} aria-hidden />
                </button>
              )}
              {u.name !== me && (
                <button className="btn ghost icon-btn" aria-label={t('account.removeUser', { name: u.name })} title={t('common.remove')} onClick={() => setRemoving(u)}>
                  <Trash2 size={15} aria-hidden />
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>

      <Dialog open={setting !== null} onClose={closeSet} title={t('account.setPasswordFor', { name: setting?.name ?? '' })}>
        <form onSubmit={submitSet} className="stack" noValidate>
          <p>{t('account.setPasswordBody')}</p>
          {setProblemText && <Notice kind="error">{setProblemText}</Notice>}
          {setPassword.isError && <Notice kind="error">{errorText(setPassword.error)}</Notice>}
          <Field label={t('account.new')} htmlFor={ids.setPw} hint={t('account.newUserHint', { n: MIN_PASSWORD })}>
            <input id={ids.setPw} type="password" autoComplete="new-password" value={newPw} onChange={(e) => setNewPw(e.target.value)} required />
          </Field>
          <Field label={t('account.again')} htmlFor={ids.setAgain}>
            <input id={ids.setAgain} type="password" autoComplete="new-password" value={newAgain} onChange={(e) => setNewAgain(e.target.value)} required />
          </Field>
          <div className="actions">
            <button type="button" className="btn" onClick={closeSet}>
              {t('common.cancel')}
            </button>
            <button type="submit" className="btn primary" disabled={setPassword.isPending}>
              {t('account.setPassword')}
            </button>
          </div>
        </form>
      </Dialog>

      <Dialog open={removing !== null} onClose={closeRemove} title={t('account.removeUser', { name: removing?.name ?? '' })}>
        <p>{t(removing?.sso ? 'account.removeSsoBody' : 'account.removeBody', { name: removing?.name ?? '' })}</p>
        {remove.isError && <Notice kind="error">{errorText(remove.error)}</Notice>}
        <div className="actions">
          <button className="btn" onClick={closeRemove}>
            {t('common.cancel')}
          </button>
          <button className="btn danger" disabled={remove.isPending} onClick={() => removing && remove.mutate(removing)}>
            {t('common.remove')}
          </button>
        </div>
      </Dialog>
    </SettingsSection>
  )
}
