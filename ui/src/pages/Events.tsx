import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Copy, Filter, RefreshCw, X } from 'lucide-react'
import { api, type CapturedRequest, type EventFilter, type Finding, type KoruEvent } from '../api'
import { ActionBadge, Country, Empty, Notice, errorText } from '../components/ui'
import { dateTime } from '../format'
import ExcludeDialog from './ExcludeDialog'

const FILTER_KEYS = ['site', 'action', 'detector', 'client', 'country', 'ja4', 'q'] as const
// Requests first, then bans and certificates.
const EVENT_ACTIONS = ['block', 'detect', 'pass', 'log', 'ban', 'tls-issued', 'tls-renewed', 'tls-failed', 'tls-refused', 'tls-rate-limited', 'tls-dropped']

export default function Events() {
  const { t } = useTranslation()
  const { id } = useParams()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const filter: EventFilter = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k) ?? undefined]))
  const [draft, setDraft] = useState({ client: filter.client ?? '', country: filter.country ?? '', q: filter.q ?? '' })

  const status = useQuery({ queryKey: ['status'], queryFn: api.status })
  const detectors = useQuery({ queryKey: ['detectors'], queryFn: api.detectors, staleTime: Infinity })
  const events = useInfiniteQuery({
    queryKey: ['events', filter],
    queryFn: ({ pageParam }) => api.events(filter, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next,
    refetchInterval: 15_000,
  })
  const rows = useMemo(() => events.data?.pages.flatMap((p) => p.events) ?? [], [events.data])
  const selected = useQuery({ queryKey: ['event', id], queryFn: () => api.event(id ?? ''), enabled: !!id })

  const set = (k: (typeof FILTER_KEYS)[number], v: string) => {
    const next = new URLSearchParams(params)
    if (v) next.set(k, v)
    else next.delete(k)
    setParams(next)
  }
  const anyFilter = FILTER_KEYS.some((k) => params.get(k))
  const search = params.toString()
  const close = () => navigate({ pathname: '/events', search })
  // The drawer takes the focus when it opens, and Escape closes it.
  const closeRef = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (!id) return
    closeRef.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !document.querySelector('dialog[open]')) navigate({ pathname: '/events', search })
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [id, navigate, search])
  const open = (e: KoruEvent) => navigate({ pathname: `/events/${e.id}`, search: params.toString() })

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('events.title')}</h1>
          <p>{t('events.sub')}</p>
        </div>
        <button className="btn" onClick={() => void events.refetch()} disabled={events.isFetching}>
          <RefreshCw size={16} aria-hidden />
          {t('common.refresh')}
        </button>
      </div>

      <form
        className="filters"
        role="search"
        aria-label={t('events.filters')}
        onSubmit={(e) => {
          e.preventDefault()
          const next = new URLSearchParams(params)
          for (const [k, v] of Object.entries(draft)) {
            if (v.trim()) next.set(k, v.trim())
            else next.delete(k)
          }
          setParams(next)
        }}
      >
        <div className="field">
          <label htmlFor="f-site">{t('events.site')}</label>
          <select id="f-site" value={filter.site ?? ''} onChange={(e) => set('site', e.target.value)}>
            <option value="">{t('events.any')}</option>
            {status.data?.sites.map((s) => (
              <option key={s.name} value={s.name}>
                {s.name}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-action">{t('events.action')}</label>
          <select id="f-action" value={filter.action ?? ''} onChange={(e) => set('action', e.target.value)}>
            <option value="">{t('events.any')}</option>
            {EVENT_ACTIONS.map((a) => (
              <option key={a} value={a}>
                {t(`action.${a}`)}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-detector">{t('events.detector')}</label>
          <select id="f-detector" value={filter.detector ?? ''} onChange={(e) => set('detector', e.target.value)}>
            <option value="">{t('events.any')}</option>
            {detectors.data?.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-client">{t('events.client')}</label>
          <input id="f-client" type="text" spellCheck={false} value={draft.client} onChange={(e) => setDraft({ ...draft, client: e.target.value })} />
        </div>
        {(status.data?.geoip || filter.country) && (
          <div className="field">
            <label htmlFor="f-country">{t('events.country')}</label>
            <input id="f-country" type="text" spellCheck={false} maxLength={2} placeholder="TR" value={draft.country} onChange={(e) => setDraft({ ...draft, country: e.target.value })} />
          </div>
        )}
        <div className="field">
          <label htmlFor="f-q">{t('events.search')}</label>
          <input id="f-q" type="search" spellCheck={false} placeholder={t('events.searchHint')} value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} />
        </div>
        <div className="row">
          <button className="btn" type="submit">
            <Filter size={16} aria-hidden />
            {t('events.apply')}
          </button>
          {anyFilter && (
            <button
              className="btn ghost"
              type="button"
              onClick={() => {
                setDraft({ client: '', country: '', q: '' })
                setParams(new URLSearchParams())
              }}
            >
              <X size={16} aria-hidden />
              {t('events.clear')}
            </button>
          )}
        </div>
      </form>

      {events.isError && <Notice kind="error">{errorText(events.error)}</Notice>}

      <div>
        <section className="card" aria-label={t('events.list')}>
          {events.isPending ? (
            <Empty>{t('common.loading')}</Empty>
          ) : rows.length === 0 ? (
            <Empty>{anyFilter ? t('events.noneFiltered') : t('events.none')}</Empty>
          ) : (
            <div className="table-wrap">
              <table className="log">
                <thead>
                  <tr>
                    <th>{t('events.time')}</th>
                    <th>{t('events.action')}</th>
                    <th>{t('events.request')}</th>
                    <th>{t('events.client')}</th>
                    <th>{t('events.detectors')}</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((e) => (
                    <tr key={e.id} className={`clickable${e.id === id ? ' selected' : ''}`} onClick={() => open(e)}>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <Link to={{ pathname: `/events/${e.id}`, search: params.toString() }} onClick={(ev) => ev.stopPropagation()}>
                          {dateTime(e.time, true)}
                        </Link>
                      </td>
                      <td>
                        <ActionBadge action={e.action} />
                      </td>
                      <td className="target">
                        <span className="muted">{e.method}</span> {e.target}
                        <div className="muted small">{e.host ?? e.site}</div>
                      </td>
                      <td className="mono small" style={{ whiteSpace: 'nowrap' }}>
                        {e.client ?? '—'} {e.country && <Country code={e.country} />}
                      </td>
                      <td className="small">{e.detectors.length ? e.detectors.join(', ') : <span className="muted">{e.reason}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {events.hasNextPage && (
            <div className="row" style={{ justifyContent: 'center', marginTop: 12 }}>
              <button className="btn" onClick={() => void events.fetchNextPage()} disabled={events.isFetchingNextPage}>
                {t('events.more')}
              </button>
            </div>
          )}
        </section>

        {id && (
          <aside className="drawer detail" aria-label={t('events.detail')}>
            <div className="card-head">
              <h2>{t('events.detail')}</h2>
              <button ref={closeRef} className="btn ghost icon-btn" aria-label={t('common.close')} onClick={close}>
                <X size={18} aria-hidden />
              </button>
            </div>
            {selected.isError ? <Notice kind="error">{errorText(selected.error)}</Notice> : selected.data ? <EventDetail e={selected.data} /> : <Empty>{t('common.loading')}</Empty>}
          </aside>
        )}
      </div>
    </>
  )
}

function EventDetail({ e }: { e: KoruEvent }) {
  const { t } = useTranslation()
  const [exclude, setExclude] = useState<Finding | null>(null)
  return (
    <>
      <dl>
        <dt>{t('events.time')}</dt>
        <dd>{dateTime(e.time, true)}</dd>
        <dt>{t('events.action')}</dt>
        <dd>
          <ActionBadge action={e.action} /> <span className="small muted">{e.reason}</span>
        </dd>
        <dt>{t('events.site')}</dt>
        <dd>{e.site}</dd>
        <dt>{t('events.host')}</dt>
        <dd>{e.host ?? '—'}</dd>
        <dt>{t('events.client')}</dt>
        <dd>
          {e.client ? (
            <Link className="mono" to={`/events?${new URLSearchParams({ client: e.client })}`}>
              {e.client}
            </Link>
          ) : (
            '—'
          )}
        </dd>
        {e.country && (
          <>
            <dt>{t('events.country')}</dt>
            <dd>
              <Link to={`/events?${new URLSearchParams({ country: e.country })}`}>
                <Country code={e.country} name />
              </Link>
            </dd>
          </>
        )}
        {e.ja4 && (
          <>
            <dt>{t('events.ja4')}</dt>
            <dd className="mono">
              <Link to={`/events?${new URLSearchParams({ ja4: e.ja4 })}`} title={t('events.ja4Hint')}>
                {e.ja4}
              </Link>
            </dd>
          </>
        )}
        <dt>{t('events.request')}</dt>
        <dd className="target">
          {e.method} {e.target}
        </dd>
        <dt>{t('events.score')}</dt>
        <dd>{e.score}</dd>
        <dt>{t('events.id')}</dt>
        <dd className="mono small">{e.id}</dd>
      </dl>
      {e.findings.length > 0 && <h3>{t('events.findings', { count: e.findings.length })}</h3>}
      {e.findings.map((f, i) => (
        <div className="finding" key={i}>
          <div className="row">
            <strong>{f.source}</strong>
            <span className="badge">{t('events.severity', { n: f.severity })}</span>
            <span className="spacer" />
            <button className="btn small" onClick={() => setExclude(f)}>
              {t('events.ignore')}
            </button>
          </div>
          <p style={{ margin: '6px 0 0' }}>{f.message}</p>
          <p className="small muted" style={{ margin: '4px 0 0' }}>
            {t('events.location')}: <span className="mono">{f.location}</span>
            {f.decoded_via.length > 0 && <> · {t('events.decodedVia', { chain: f.decoded_via.join(' → ') })}</>}
          </p>
          {f.evidence && <pre>{f.evidence}</pre>}
        </div>
      ))}
      {e.request && <Captured r={e.request} />}
      {exclude && <ExcludeDialog event={e} finding={exclude} onClose={() => setExclude(null)} />}
    </>
  )
}

/** The request as HTTP/1.1 text: what was sent, as it was kept. */
export function requestText(r: CapturedRequest): string {
  const head = [`${r.method} ${r.target} ${r.version === 'HTTP/2' || r.version === 'HTTP/3' ? 'HTTP/1.1' : r.version}`, ...r.headers.map(([n, v]) => `${n}: ${v}`)].join('\n')
  return r.body !== undefined && r.body_encoding !== 'base64' ? `${head}\n\n${r.body}` : `${head}\n`
}

function Captured({ r }: { r: CapturedRequest }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const text = requestText(r)
  const kept = r.body === undefined ? 0 : r.body_encoding === 'base64' ? Math.floor((r.body.length * 3) / 4) - (r.body.match(/=*$/)?.[0].length ?? 0) : new TextEncoder().encode(r.body).length
  return (
    <>
      <div className="row">
        <h3>{t('events.captured')}</h3>
        <span className="spacer" />
        <span className="small muted">{r.version}</span>
        <button
          type="button"
          className="btn ghost icon-btn"
          aria-label={t('events.copy')}
          title={copied ? t('events.copied') : t('events.copy')}
          onClick={() => {
            void navigator.clipboard?.writeText(text).then(() => setCopied(true))
          }}
        >
          <Copy size={15} aria-hidden />
        </button>
      </div>
      <pre className="captured">{text}</pre>
      {r.body !== undefined && r.body_encoding === 'base64' && (
        <>
          <p className="small muted">{t('events.bodyBase64')}</p>
          <pre className="captured">{r.body}</pre>
        </>
      )}
      {r.body_truncated &&
        (r.body === undefined ? (
          <p className="small muted">{t('events.bodyNotKept', { total: r.body_length })}</p>
        ) : (
          <p className="small muted">{t('events.bodyTruncated', { kept, total: r.body_length })}</p>
        ))}
    </>
  )
}
