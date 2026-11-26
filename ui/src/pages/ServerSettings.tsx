import { useId, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api, type ConfigView, type ServerSettings as Settings } from '../api'
import { Empty, LinesInput, Notice, SettingRow, SettingsSection, errorText } from '../components/ui'

const KEYS = ['block_contact', 'trusted_proxies', 'proxy_protocol_from', 'health_path', 'geoip_db', 'event_log', 'access_log', 'max_connections', 'max_connections_per_client', 'handshake_timeout_secs', 'header_timeout_secs'] as const

function fromFile(config: ConfigView): Settings {
  const server = (config.parsed?.server ?? {}) as Record<string, unknown>
  const out: Settings = {}
  for (const k of KEYS) if (server[k] !== undefined) (out as Record<string, unknown>)[k] = server[k]
  return out
}

/** The server settings page: the file, read for the form below. */
export default function ServerSettingsPage() {
  const { t } = useTranslation()
  const config = useQuery({ queryKey: ['config'], queryFn: api.config })
  if (config.isError) return <Notice kind="error">{errorText(config.error)}</Notice>
  if (!config.data) return <Empty>{t('common.loading')}</Empty>
  return (
    <div className="settings">
      <div className="page-head">
        <div>
          <h1>{t('server.title')}</h1>
          <p>
            {t('server.sub')} <Link to="/config">{t('server.inFile')}</Link>
          </p>
        </div>
      </div>
      {!config.data.writable && <Notice kind="warning">{t('config.readOnly')}</Notice>}
      <ServerSettings config={config.data} />
    </div>
  )
}

/** The [server] settings a reload applies, as a form. The rest stays in the file. */
function ServerSettings({ config }: { config: ConfigView }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [draft, setDraft] = useState<Settings>(() => fromFile(config))
  const [from, setFrom] = useState(config.version)
  // The file changed (here or on disk): start again from it.
  if (from !== config.version) {
    setFrom(config.version)
    setDraft(fromFile(config))
  }
  const limitIds = { all: useId(), client: useId(), handshake: useId(), head: useId() }
  const ids = { contact: useId(), proxies: useId(), balancers: useId(), health: useId(), geo: useId(), events: useId(), access: useId() }
  const save = useMutation({
    mutationFn: () => {
      const body: Settings = {}
      for (const k of KEYS) {
        const v = draft[k]
        ;(body as Record<string, unknown>)[k] = Array.isArray(v) ? v.map((x) => x.trim()).filter(Boolean) : typeof v === 'string' ? v.trim() : typeof v === 'number' && !Number.isNaN(v) ? v : null
      }
      return api.saveServer(body, config.version)
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['config'] })
      void client.invalidateQueries({ queryKey: ['history'] })
    },
  })
  const text = (k: 'block_contact' | 'health_path' | 'geoip_db' | 'event_log' | 'access_log') => ({
    value: draft[k] ?? '',
    onChange: (e: { target: { value: string } }) => setDraft({ ...draft, [k]: e.target.value }),
  })
  const number = (k: 'max_connections' | 'max_connections_per_client' | 'handshake_timeout_secs' | 'header_timeout_secs') => ({
    value: draft[k] ?? '',
    onChange: (e: { target: { value: string } }) => setDraft({ ...draft, [k]: e.target.value === '' ? null : Number(e.target.value) }),
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate()
  }

  return (
    <form onSubmit={submit} noValidate>
      <fieldset disabled={!config.writable} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
        <SettingsSection title={t('server.groupVisitors')} description={t('server.groupVisitorsSub')}>
          <SettingRow label={t('site.blockContact')} htmlFor={ids.contact} hint={t('server.contactHint')}>
            <input id={ids.contact} type="text" autoComplete="off" placeholder="security@example.com" {...text('block_contact')} />
          </SettingRow>
          <SettingRow label={t('server.healthPath')} htmlFor={ids.health} hint={t('server.healthPathHint')}>
            <input id={ids.health} type="text" className="mono" spellCheck={false} placeholder="/healthz" {...text('health_path')} />
          </SettingRow>
        </SettingsSection>

        <SettingsSection title={t('server.groupInFront')} description={t('server.groupInFrontSub')}>
          <SettingRow label={t('server.trustedProxies')} htmlFor={ids.proxies} hint={t('server.trustedProxiesHint')}>
            <LinesInput id={ids.proxies} value={draft.trusted_proxies ?? []} onChange={(v) => setDraft({ ...draft, trusted_proxies: v })} placeholder="10.0.0.0/8" rows={3} />
          </SettingRow>
          <SettingRow label={t('server.balancers')} htmlFor={ids.balancers} hint={t('server.balancersHint')}>
            <LinesInput id={ids.balancers} value={draft.proxy_protocol_from ?? []} onChange={(v) => setDraft({ ...draft, proxy_protocol_from: v })} placeholder="10.0.0.5" rows={3} />
          </SettingRow>
        </SettingsSection>

        <SettingsSection title={t('server.groupLogs')} description={t('server.groupLogsSub')}>
          <SettingRow label={t('server.eventLog')} htmlFor={ids.events} hint={t('server.eventLogHint')}>
            <input id={ids.events} type="text" className="mono" spellCheck={false} placeholder="/var/log/koru/events.jsonl" {...text('event_log')} />
          </SettingRow>
          <SettingRow label={t('server.accessLog')} htmlFor={ids.access} hint={t('server.accessLogHint')}>
            <input id={ids.access} type="text" className="mono" spellCheck={false} placeholder="/var/log/koru/access.jsonl" {...text('access_log')} />
          </SettingRow>
          <SettingRow label={t('server.geoipDb')} htmlFor={ids.geo} hint={t('server.geoipDbHint')}>
            <input id={ids.geo} type="text" className="mono" spellCheck={false} placeholder="/var/lib/koru/country.mmdb" {...text('geoip_db')} />
          </SettingRow>
        </SettingsSection>

        <SettingsSection title={t('server.groupLimits')} description={t('server.groupLimitsSub')}>
          <SettingRow label={t('server.maxConnections')} htmlFor={limitIds.all} hint={t('server.maxConnectionsHint')}>
            <input id={limitIds.all} type="number" min={0} placeholder={t('server.noLimit')} {...number('max_connections')} style={{ maxWidth: 200 }} />
          </SettingRow>
          <SettingRow label={t('server.maxPerClient')} htmlFor={limitIds.client} hint={t('server.maxPerClientHint')}>
            <input id={limitIds.client} type="number" min={0} placeholder={t('server.noLimit')} {...number('max_connections_per_client')} style={{ maxWidth: 200 }} />
          </SettingRow>
          <SettingRow label={t('server.handshakeTimeout')} htmlFor={limitIds.handshake} hint={t('server.handshakeTimeoutHint')}>
            <input id={limitIds.handshake} type="number" min={0} placeholder="10" {...number('handshake_timeout_secs')} style={{ maxWidth: 200 }} />
          </SettingRow>
          <SettingRow label={t('server.headerTimeout')} htmlFor={limitIds.head} hint={t('server.headerTimeoutHint')}>
            <input id={limitIds.head} type="number" min={0} placeholder="30" {...number('header_timeout_secs')} style={{ maxWidth: 200 }} />
          </SettingRow>
        </SettingsSection>
      </fieldset>

      {config.writable && (
        <div className="savebar">
          {save.isError && (
            <div style={{ width: '100%' }}>
              <Notice kind="error">{errorText(save.error)}</Notice>
            </div>
          )}
          {save.data && (
            <div style={{ width: '100%' }}>
              <Notice kind={save.data.changed ? 'success' : 'info'}>{save.data.changed ? t('server.saved') : t('server.unchanged')}</Notice>
            </div>
          )}
          <span className="spacer" />
          <button className="btn primary" type="submit" disabled={save.isPending}>
            {save.isPending ? t('common.saving') : t('common.save')}
          </button>
        </div>
      )}
    </form>
  )
}
