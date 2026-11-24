import { useId, useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { api, type ConfigView, type StreamConfig } from '../api'
import { Dialog, Empty, Field, LinesInput, Notice, errorText } from '../components/ui'

/** A stream as the form edits it: only what is set is written back. */
function clean(s: StreamConfig): StreamConfig {
  const out: StreamConfig = { hosts: s.hosts.map((h) => h.trim()).filter(Boolean), upstream: s.upstream.trim() }
  if (s.tls === 'acme') out.tls = 'acme'
  else if (s.tls) out.tls = { cert: s.tls.cert.trim(), key: s.tls.key.trim() }
  if (s.proxy_protocol) out.proxy_protocol = s.proxy_protocol
  if (s.connect_timeout_secs !== undefined) out.connect_timeout_secs = s.connect_timeout_secs
  if (s.idle_timeout_secs !== undefined) out.idle_timeout_secs = s.idle_timeout_secs
  return out
}

/** `[[stream]]` sections: TLS connections passed through, unopened, by the server name they ask for. */
export default function Streams({ config }: { config: ConfigView }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const streams = (config.parsed?.stream as StreamConfig[] | undefined) ?? []
  const ids = { hosts: useId(), up: useId(), pp: useId(), ct: useId(), tls: useId(), cert: useId(), key: useId(), idle: useId() }

  // null: closed; -1: a new one; otherwise the stream's position.
  const [editing, setEditing] = useState<number | null>(null)
  const [draft, setDraft] = useState<StreamConfig>({ hosts: [], upstream: '' })
  const [removing, setRemoving] = useState<number | null>(null)
  const tlsKind = draft.tls === undefined ? 'through' : draft.tls === 'acme' ? 'acme' : 'files'
  const done = () => void client.invalidateQueries({ queryKey: ['config'] })

  const save = useMutation({
    mutationFn: () => (editing === -1 ? api.addEntry('streams', clean(draft), config.version) : api.saveEntry('streams', editing ?? 0, clean(draft), config.version)),
    onSuccess: () => {
      setEditing(null)
      done()
    },
  })
  const remove = useMutation({
    mutationFn: (i: number) => api.removeEntry('streams', i, config.version),
    onSuccess: () => {
      setRemoving(null)
      done()
    },
  })
  const open = (i: number) => {
    save.reset()
    setDraft(i === -1 ? { hosts: [], upstream: '', proxy_protocol: 'v2' } : { ...streams[i] })
    setEditing(i)
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate()
  }

  return (
    <section className="card">
      <div className="card-head">
        <div>
          <h2>{t('streams.title')}</h2>
          <p>{t('streams.sub')}</p>
        </div>
        {config.writable && (
          <button className="btn" onClick={() => open(-1)}>
            <Plus size={16} aria-hidden />
            {t('streams.add')}
          </button>
        )}
      </div>
      {streams.length === 0 ? (
        <Empty>{t('streams.none')}</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('sites.hosts')}</th>
                <th>{t('streams.upstream')}</th>
                <th>{t('streams.tls')}</th>
                <th>{t('streams.proxyProtocol')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {streams.map((s, i) => (
                <tr key={i}>
                  <td>{s.hosts.join(', ')}</td>
                  <td className="mono small">{s.upstream}</td>
                  <td className="small">{s.tls === undefined ? t('streams.tlsThrough') : s.tls === 'acme' ? t('streams.tlsAcme') : t('streams.tlsFiles')}</td>
                  <td>{s.proxy_protocol ? s.proxy_protocol.toUpperCase() : <span className="muted small">{t('streams.ppNone')}</span>}</td>
                  <td className="num">
                    {config.writable && (
                      <span className="row" style={{ gap: 4, justifyContent: 'flex-end' }}>
                        <button className="btn small" onClick={() => open(i)}>
                          <Pencil size={14} aria-hidden />
                          {t('sites.edit')}
                        </button>
                        <button className="btn ghost icon-btn" aria-label={t('streams.remove', { name: s.hosts[0] ?? '' })} title={t('common.remove')} onClick={() => setRemoving(i)}>
                          <Trash2 size={15} aria-hidden />
                        </button>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Dialog open={editing !== null} onClose={() => setEditing(null)} title={editing === -1 ? t('streams.add') : t('streams.editTitle')}>
        <form onSubmit={submit} className="stack" noValidate>
          {save.isError && <Notice kind="error">{errorText(save.error)}</Notice>}
          <Field label={t('sites.hosts')} htmlFor={ids.hosts} hint={t('streams.hostsHint')}>
            <LinesInput id={ids.hosts} value={draft.hosts} onChange={(v) => setDraft({ ...draft, hosts: v })} placeholder="turn.example.com" rows={2} />
          </Field>
          <Field label={t('streams.upstream')} htmlFor={ids.up} hint={t('streams.upstreamHint')}>
            <input id={ids.up} type="text" className="mono" spellCheck={false} placeholder="10.0.0.5:5349" value={draft.upstream} onChange={(e) => setDraft({ ...draft, upstream: e.target.value })} />
          </Field>
          <Field label={t('streams.tls')} htmlFor={ids.tls} hint={t('streams.tlsHint')}>
            <select
              id={ids.tls}
              value={tlsKind}
              onChange={(e) => setDraft({ ...draft, tls: e.target.value === 'through' ? undefined : e.target.value === 'acme' ? 'acme' : { cert: '', key: '' } })}
            >
              <option value="through">{t('streams.tlsThrough')}</option>
              <option value="acme">{t('streams.tlsAcme')}</option>
              <option value="files">{t('streams.tlsFiles')}</option>
            </select>
          </Field>
          {typeof draft.tls === 'object' && (
            <div className="grid-2">
              <Field label={t('site.certFile')} htmlFor={ids.cert}>
                <input id={ids.cert} type="text" className="mono" value={draft.tls.cert} onChange={(e) => setDraft({ ...draft, tls: { cert: e.target.value, key: (draft.tls as { key: string }).key } })} />
              </Field>
              <Field label={t('site.keyFile')} htmlFor={ids.key}>
                <input id={ids.key} type="text" className="mono" value={draft.tls.key} onChange={(e) => setDraft({ ...draft, tls: { cert: (draft.tls as { cert: string }).cert, key: e.target.value } })} />
              </Field>
            </div>
          )}
          <div className="grid-2">
            <Field label={t('streams.proxyProtocol')} htmlFor={ids.pp} hint={t('streams.proxyProtocolHint')}>
              <select id={ids.pp} value={draft.proxy_protocol ?? ''} onChange={(e) => setDraft({ ...draft, proxy_protocol: (e.target.value || undefined) as StreamConfig['proxy_protocol'] })}>
                <option value="">{t('streams.ppNone')}</option>
                <option value="v1">V1</option>
                <option value="v2">V2</option>
              </select>
            </Field>
            <Field label={t('streams.connectTimeout')} htmlFor={ids.ct}>
              <input
                id={ids.ct}
                type="number"
                min={1}
                placeholder="5"
                value={draft.connect_timeout_secs ?? ''}
                onChange={(e) => setDraft({ ...draft, connect_timeout_secs: e.target.value === '' ? undefined : Number(e.target.value) })}
              />
            </Field>
            <Field label={t('ports.idle')} htmlFor={ids.idle} hint={t('ports.idleTcp')}>
              <input
                id={ids.idle}
                type="number"
                min={1}
                value={draft.idle_timeout_secs ?? ''}
                onChange={(e) => setDraft({ ...draft, idle_timeout_secs: e.target.value === '' ? undefined : Number(e.target.value) })}
              />
            </Field>
          </div>
          <div className="actions">
            <button type="button" className="btn" onClick={() => setEditing(null)}>
              {t('common.cancel')}
            </button>
            <button type="submit" className="btn primary" disabled={save.isPending || !draft.upstream.trim() || !draft.hosts.some((h) => h.trim())}>
              {t('common.save')}
            </button>
          </div>
        </form>
      </Dialog>

      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title={t('streams.remove', { name: removing !== null ? (streams[removing]?.hosts[0] ?? '') : '' })}>
        <p>{t('streams.removeBody')}</p>
        {remove.isError && <Notice kind="error">{errorText(remove.error)}</Notice>}
        <div className="actions">
          <button className="btn" onClick={() => setRemoving(null)}>
            {t('common.cancel')}
          </button>
          <button className="btn danger" disabled={remove.isPending} onClick={() => removing !== null && remove.mutate(removing)}>
            {t('common.remove')}
          </button>
        </div>
      </Dialog>
    </section>
  )
}
