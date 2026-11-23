import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Shield } from 'lucide-react'
import { api } from '../api'
import { Notice, errorText } from '../components/ui'

export default function Login({ setupNeeded }: { setupNeeded: boolean }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const login = useMutation({
    mutationFn: () => api.login(username.trim(), password),
    onSuccess: () => client.invalidateQueries({ queryKey: ['auth'] }),
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    login.mutate()
  }

  return (
    <main className="login">
      <div className="card">
        <div className="brand" style={{ padding: 0 }}>
          <Shield size={24} aria-hidden />
          koru
        </div>
        <h1>{t('login.title')}</h1>
        {setupNeeded ? (
          <Notice kind="info">
            <p>{t('login.setup')}</p>
            <pre className="mono small">koru admin user add admin -c koru.toml</pre>
          </Notice>
        ) : (
          <form onSubmit={submit}>
            {login.isError && <Notice kind="error">{errorText(login.error)}</Notice>}
            <div className="field">
              <label htmlFor="username">{t('login.username')}</label>
              <input id="username" type="text" autoComplete="username" autoCapitalize="none" spellCheck={false} required value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
            </div>
            <div className="field">
              <label htmlFor="password">{t('login.password')}</label>
              <input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button className="btn primary" type="submit" disabled={login.isPending}>
              {login.isPending ? t('login.signingIn') : t('login.signIn')}
            </button>
          </form>
        )}
      </div>
    </main>
  )
}
