import { useId, useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { api, type ConfigView, type PortConfig } from '../api'
import { Dialog, Empty, Field, LinesInput, Notice, errorText } from '../components/ui'

type Kind = 'tcp' | 'udp'
interface Row {
  kind: Kind
  index: number
  port: PortConfig
}

/** Only what is set is written back. */
function clean(kind: Kind, p: PortConfig): PortConfig {
  const lines = (v?: string[]) => (v ?? []).map((x) => x.trim()).filter(Boolean)
  const out: PortConfig = { listen: p.listen.trim(), upstream: p.upstream.trim() }
  if (p.name?.trim()) out.name = p.name.trim()
  if (p.proxy_protocol && (kind === 'tcp' || p.proxy_protocol === 'v2')) out.proxy_protocol = p.proxy_protocol
  if (kind === 'udp' && out.proxy_protocol && p.proxy_protocol_framing === 'first-datagram') out.proxy_protocol_framing = p.proxy_protocol_framing
  if (p.connect_timeout_secs !== undefined) out.connect_timeout_secs = p.connect_timeout_secs
  if (p.idle_timeout_secs !== undefined) out.idle_timeout_secs = p.idle_timeout_secs
  if (kind === 'udp' && p.max_sessions !== undefined) out.max_sessions = p.max_sessions
  if (lines(p.ip_allow).length) out.ip_allow = lines(p.ip_allow)
  if (lines(p.ip_deny).length) out.ip_deny = lines(p.ip_deny)
  return out
}

function NumberField({ id, label, hint, placeholder, value, onChange }: { id: string; label: string; hint?: string; placeholder: string; value?: number; onChange: (v?: number) => void }) {
  return (
    <Field label={label} htmlFor={id} hint={hint}>
      <input id={id} type="number" min={1} placeholder={placeholder} value={value ?? ''} onChange={(e) => onChange(e.target.value === '' ? undefined : Number(e.target.value))} />
    </Field>
  )
}

/** `[[tcp]]` and `[[udp]]`: ports of their own, forwarded whole to an upstream. */
export default function Ports({ config }: { config: ConfigView }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const parsed = config.parsed as { tcp?: PortConfig[]; udp?: PortConfig[] } | null
  const rows: Row[] = [
    ...(parsed?.tcp ?? []).map((port, index) => ({ kind: 'tcp' as const, index, port })),
    ...(parsed?.udp ?? []).map((port, index) => ({ kind: 'udp' as const, index, port })),
  ]
  const ids = { kind: useId(), name: useId(), listen: useId(), up: useId(), pp: useId(), framing: useId(), ct: useId(), idle: useId(), max: useId(), allow: useId(), deny: useId() }

  // null: closed; index -1: a new one.
  const [editing, setEditing] = useState<{ kind: Kind; index: number } | null>(null)
  const [draft, setDraft] = useState<PortConfig>({ listen: '', upstream: '' })
  const [removing, setRemoving] = useState<Row | null>(null)
  const done = () => void client.invalidateQueries({ queryKey: ['config'] })

  const save = useMutation({
    mutationFn: () => {
      const { kind, index } = editing ?? { kind: 'tcp' as Kind, index: -1 }
      return index === -1 ? api.addEntry(kind, clean(kind, draft), config.version) : api.saveEntry(kind, index, clean(kind, draft), config.version)
    },
    onSuccess: () => {
      setEditing(null)
      done()
    },
  })
  const remove = useMutation({
    mutationFn: (r: Row) => api.removeEntry(r.kind, r.index, config.version),
    onSuccess: () => {
      setRemoving(null)
      done()
    },
  })
  const open = (kind: Kind, index: number) => {
    save.reset()
    setDraft(index === -1 ? { listen: '', upstream: '' } : { ...rows.find((r) => r.kind === kind && r.index === index)!.port })
    setEditing({ kind, index })
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate()
  }
  const kind = editing?.kind ?? 'tcp'

  return (
    <section className="card">
      <div className="card-head">
        <div>
          <h2>{t('ports.title')}</h2>
          <p>{t('ports.sub')}</p>
        </div>
        {config.writable && (
          <button className="btn" onClick={() => open('tcp', -1)}>
            <Plus size={16} aria-hidden />
            {t('ports.add')}
          </button>
        )}
      </div>
      {save.data?.warnings.length ? <Notice kind="warning">{save.data.warnings.join(' ')}</Notice> : null}
      {rows.length === 0 ? (
        <Empty>{t('ports.none')}</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('ports.protocol')}</th>
                <th>{t('ports.listen')}</th>
                <th>{t('streams.upstream')}</th>
                <th>{t('ports.name')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={`${r.kind}-${r.index}`}>
                  <td>
                    <span className="badge">{r.kind.toUpperCase()}</span>
                  </td>
                  <td className="mono small">{r.port.listen}</td>
                  <td className="mono small">{r.port.upstream}</td>
                  <td className="small">{r.port.name ?? ''}</td>
                  <td className="num">
                    {config.writable && (
                      <span className="row" style={{ gap: 4, justifyContent: 'flex-end' }}>
                        <button className="btn small" onClick={() => open(r.kind, r.index)}>
                          <Pencil size={14} aria-hidden />
                          {t('sites.edit')}
                        </button>
                        <button className="btn ghost icon-btn" aria-label={t('ports.remove', { name: r.port.name ?? r.port.listen })} title={t('common.remove')} onClick={() => setRemoving(r)}>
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

      <Dialog open={editing !== null} onClose={() => setEditing(null)} title={editing?.index === -1 ? t('ports.add') : t('ports.editTitle')}>
        <form onSubmit={submit} className="stack" noValidate>
          {save.isError && <Notice kind="error">{errorText(save.error)}</Notice>}
          <p className="small muted">{t('ports.restart')}</p>
          <div className="grid-2">
            <Field label={t('ports.protocol')} htmlFor={ids.kind}>
              <select id={ids.kind} value={kind} disabled={editing?.index !== -1} onChange={(e) => setEditing({ kind: e.target.value as Kind, index: -1 })}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </Field>
            <Field label={t('ports.name')} htmlFor={ids.name} hint={t('ports.nameHint')}>
              <input id={ids.name} type="text" autoComplete="off" placeholder="turn" value={draft.name ?? ''} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </Field>
            <Field label={t('ports.listen')} htmlFor={ids.listen} hint={t('ports.listenHint')}>
              <input id={ids.listen} type="text" className="mono" spellCheck={false} placeholder="0.0.0.0:3478" value={draft.listen} onChange={(e) => setDraft({ ...draft, listen: e.target.value })} />
            </Field>
            <Field label={t('streams.upstream')} htmlFor={ids.up} hint={t('ports.upstreamHint')}>
              <input id={ids.up} type="text" className="mono" spellCheck={false} placeholder="10.0.0.5:3478" value={draft.upstream} onChange={(e) => setDraft({ ...draft, upstream: e.target.value })} />
            </Field>
            <Field label={t('streams.proxyProtocol')} htmlFor={ids.pp} hint={kind === 'tcp' ? t('streams.proxyProtocolHint') : t('ports.ppUdpHint')}>
              <select id={ids.pp} value={draft.proxy_protocol ?? ''} onChange={(e) => setDraft({ ...draft, proxy_protocol: (e.target.value || undefined) as PortConfig['proxy_protocol'] })}>
                <option value="">{t('streams.ppNone')}</option>
                {kind === 'tcp' && <option value="v1">V1</option>}
                <option value="v2">V2</option>
              </select>
            </Field>
            {kind === 'udp' && draft.proxy_protocol === 'v2' ? (
              <Field label={t('ports.framing')} htmlFor={ids.framing} hint={t('ports.framingHint')}>
                <select id={ids.framing} value={draft.proxy_protocol_framing ?? 'every-datagram'} onChange={(e) => setDraft({ ...draft, proxy_protocol_framing: e.target.value as PortConfig['proxy_protocol_framing'] })}>
                  <option value="every-datagram">{t('ports.everyDatagram')}</option>
                  <option value="first-datagram">{t('ports.firstDatagram')}</option>
                </select>
              </Field>
            ) : (
              <span />
            )}
            {kind === 'udp' && <NumberField id={ids.max} label={t('ports.maxSessions')} hint={t('ports.maxSessionsHint')} placeholder="10000" value={draft.max_sessions} onChange={(v) => setDraft({ ...draft, max_sessions: v })} />}
            <NumberField id={ids.idle} label={t('ports.idle')} hint={kind === 'tcp' ? t('ports.idleTcp') : t('ports.idleUdp')} placeholder={kind === 'tcp' ? '' : '60'} value={draft.idle_timeout_secs} onChange={(v) => setDraft({ ...draft, idle_timeout_secs: v })} />
            <NumberField id={ids.ct} label={t('streams.connectTimeout')} placeholder="5" value={draft.connect_timeout_secs} onChange={(v) => setDraft({ ...draft, connect_timeout_secs: v })} />
            {kind === 'tcp' && <span />}
            <Field label={t('ports.allow')} htmlFor={ids.allow} hint={t('ports.allowHint')}>
              <LinesInput id={ids.allow} rows={2} placeholder="10.0.0.0/8" value={draft.ip_allow ?? []} onChange={(v) => setDraft({ ...draft, ip_allow: v })} />
            </Field>
            <Field label={t('ports.deny')} htmlFor={ids.deny}>
              <LinesInput id={ids.deny} rows={2} placeholder="203.0.113.0/24" value={draft.ip_deny ?? []} onChange={(v) => setDraft({ ...draft, ip_deny: v })} />
            </Field>
          </div>
          {kind === 'udp' && !draft.proxy_protocol && <p className="small muted">{t('ports.udpNote')}</p>}
          <div className="actions">
            <button type="button" className="btn" onClick={() => setEditing(null)}>
              {t('common.cancel')}
            </button>
            <button type="submit" className="btn primary" disabled={save.isPending || !draft.listen.trim() || !draft.upstream.trim()}>
              {t('common.save')}
            </button>
          </div>
        </form>
      </Dialog>

      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title={t('ports.remove', { name: removing?.port.name ?? removing?.port.listen ?? '' })}>
        <p>{t('ports.removeBody')}</p>
        {remove.isError && <Notice kind="error">{errorText(remove.error)}</Notice>}
        <div className="actions">
          <button className="btn" onClick={() => setRemoving(null)}>
            {t('common.cancel')}
          </button>
          <button className="btn danger" disabled={remove.isPending} onClick={() => removing && remove.mutate(removing)}>
            {t('common.remove')}
          </button>
        </div>
      </Dialog>
    </section>
  )
}
