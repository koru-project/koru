import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { LogIn, Shield } from 'lucide-react'
import { api } from '../api'
import { Notice, errorText } from '../components/ui'

/** Why the identity provider's sign-in did not happen, from the address it sent us back to. */
function oidcError(): string | null {
  const code = new URLSearchParams(window.location.search).get('oidc_error')
  return code && ['denied', 'failed', 'unavailable'].includes(code) ? code : null
}

export default function Login({ setupNeeded, oidc }: { setupNeeded: boolean; oidc: string | null }) {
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
        {oidcError() && <Notice kind="error">{t(`login.oidc_${oidcError()}`)}</Notice>}
        {oidc && (
          <p>
            <a className="btn primary" href="/api/v1/auth/oidc/login">
              <LogIn size={16} aria-hidden />
              {t('login.oidc', { name: oidc })}
            </a>
          </p>
        )}
        {oidc && !setupNeeded && <p className="small muted">{t('login.orPassword')}</p>}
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
            <button className={oidc ? 'btn' : 'btn primary'} type="submit" disabled={login.isPending}>
              {login.isPending ? t('login.signingIn') : t('login.signIn')}
            </button>
          </form>
        )}
      </div>
    </main>
  )
}
