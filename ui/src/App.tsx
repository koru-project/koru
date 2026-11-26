import { useEffect } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from './api'
import Shell from './components/Shell'
import Login from './pages/Login'
import Overview from './pages/Overview'
import Events from './pages/Events'
import Requests from './pages/Requests'
import Sites from './pages/Sites'
import SiteEditor from './pages/SiteEditor'
import ConfigFile from './pages/ConfigFile'
import ServerSettings from './pages/ServerSettings'
import Activity from './pages/Activity'
import Certificates from './pages/Certificates'
import Account from './pages/Account'

export default function App() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const auth = useQuery({ queryKey: ['auth'], queryFn: api.authState, staleTime: 60_000 })

  // Any 401 from the API means the session is gone.
  useEffect(() => {
    const out = () => {
      client.clear()
      void client.invalidateQueries({ queryKey: ['auth'] })
    }
    window.addEventListener('koru:signed-out', out)
    return () => window.removeEventListener('koru:signed-out', out)
  }, [client])

  if (auth.isPending) return <p className="empty">{t('common.loading')}</p>
  if (auth.isError) return <p className="empty" role="alert">{t('common.unreachable')}</p>
  if (!auth.data.user) return <Login setupNeeded={auth.data.setup_needed} oidc={auth.data.oidc} />

  return (
    <Shell user={auth.data.user}>
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route path="/events" element={<Events />} />
        <Route path="/events/:id" element={<Events />} />
        <Route path="/requests" element={<Requests />} />
        <Route path="/sites" element={<Sites />} />
        <Route path="/sites/new" element={<SiteEditor />} />
        <Route path="/sites/:index" element={<SiteEditor />} />
        <Route path="/server" element={<ServerSettings />} />
        <Route path="/config" element={<ConfigFile />} />
        <Route path="/certificates" element={<Certificates />} />
        <Route path="/activity" element={<Activity />} />
        <Route path="/account" element={<Account />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Shell>
  )
}
