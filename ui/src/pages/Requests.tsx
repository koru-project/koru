import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Filter, Pause, Play, X } from 'lucide-react'
import { api, type RequestFilter, type RequestRecord } from '../api'
import { Country, Empty, Notice, Pager, errorText } from '../components/ui'
import { bytes, dateTime, number } from '../format'

const FILTER_KEYS = ['site', 'status', 'country', 'q'] as const
const CLASSES = ['2xx', '3xx', '4xx', '5xx']

/** A status coloured by its class: fine, redirected, refused, failed. */
export function StatusBadge({ status }: { status: number }) {
  const { t } = useTranslation()
  if (status === 0) return <span className="badge">{t('requests.aborted')}</span>
  const cls = status >= 500 ? 'bad' : status >= 400 ? 'warn' : status >= 300 ? '' : 'good'
  return <span className={`badge ${cls}`}>{status}</span>
}

export default function Requests() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const filter: RequestFilter = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k) ?? undefined]))
  const [draft, setDraft] = useState({ q: filter.q ?? '', country: filter.country ?? '' })
  const [live, setLive] = useState(true)
  const [open, setOpen] = useState<number | null>(null)
  const status = useQuery({ queryKey: ['status'], queryFn: api.status })
  // Where each older page starts; empty on the newest page.
  const [cursors, setCursors] = useState<number[]>([])
  const [size, setSize] = useState(100)
  const before = cursors.at(-1)
  const newest = cursors.length === 0
  const requests = useQuery({
    queryKey: ['requests', filter, size, before ?? null],
    queryFn: () => api.requests(filter, size, before),
    // New requests would push an older page's rows around under the reader.
    refetchInterval: live && newest ? 3_000 : false,
    placeholderData: (previous) => previous,
  })
  const rows = requests.data?.requests ?? []
  const search = params.toString()
  useEffect(() => setCursors([]), [search, size])
  const geoip = status.data?.geoip ?? false

  const set = (k: (typeof FILTER_KEYS)[number], v: string) => {
    const next = new URLSearchParams(params)
    if (v) next.set(k, v)
    else next.delete(k)
    setParams(next)
  }
  const anyFilter = FILTER_KEYS.some((k) => params.get(k))
  const pagerProps = requests.data && {
    from: cursors.length * size + 1,
    to: cursors.length * size + rows.length,
    total: requests.data.total,
    size,
    sizes: [50, 100, 200, 500],
    onSize: setSize,
    onNewer: newest ? undefined : () => setCursors(cursors.slice(0, -1)),
    onOlder: requests.data.next === null ? undefined : () => setCursors([...cursors, requests.data.next as number]),
  }
  const pager = pagerProps && <Pager {...pagerProps} />
  const pagerTop = pagerProps && rows.length > 15 && <Pager {...pagerProps} top />

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('requests.title')}</h1>
          <p>{t('requests.sub', { count: requests.data?.kept ?? 0 })}</p>
        </div>
        <div className="row">
          {newest && live && (
            <span className="live small">
              <span className="live-dot" aria-hidden />
              {t('requests.live')}
            </span>
          )}
          <button className="btn" onClick={() => setLive(!live)} aria-pressed={live} disabled={!newest}>
            {live && newest ? <Pause size={16} aria-hidden /> : <Play size={16} aria-hidden />}
            {live && newest ? t('requests.pause') : t('requests.resume')}
          </button>
        </div>
      </div>

      <form
        className="filters"
        role="search"
        aria-label={t('requests.filters')}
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
          <label htmlFor="r-site">{t('events.site')}</label>
          <select id="r-site" value={filter.site ?? ''} onChange={(e) => set('site', e.target.value)}>
            <option value="">{t('events.any')}</option>
            {status.data?.sites.map((s) => (
              <option key={s.name} value={s.name}>
                {s.name}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="r-status">{t('requests.status')}</label>
          <select id="r-status" value={filter.status ?? ''} onChange={(e) => set('status', e.target.value)}>
            <option value="">{t('events.any')}</option>
            {CLASSES.map((c) => (
              <option key={c} value={c}>
                {t(`requests.class_${c}`)}
              </option>
            ))}
          </select>
        </div>
        {geoip && (
          <div className="field">
            <label htmlFor="r-country">{t('events.country')}</label>
            <input id="r-country" type="text" spellCheck={false} maxLength={2} placeholder="TR" style={{ width: '5em' }} value={draft.country} onChange={(e) => setDraft({ ...draft, country: e.target.value })} />
          </div>
        )}
        <div className="field">
          <label htmlFor="r-q">{t('events.search')}</label>
          <input id="r-q" type="search" spellCheck={false} placeholder={t('requests.searchHint')} value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} />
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
                setDraft({ q: '', country: '' })
                setParams(new URLSearchParams())
              }}
            >
              <X size={16} aria-hidden />
              {t('events.clear')}
            </button>
          )}
        </div>
      </form>

      {requests.isError && <Notice kind="error">{errorText(requests.error)}</Notice>}

      <section className="card" aria-label={t('requests.list')}>
        {pagerTop}
        {requests.isPending ? (
          <Empty>{t('common.loading')}</Empty>
        ) : rows.length === 0 ? (
          <Empty>{anyFilter ? t('requests.noneFiltered') : t('requests.none')}</Empty>
        ) : (
          <div className="table-wrap">
            <table className="log">
              <thead>
                <tr>
                  <th>{t('events.time')}</th>
                  <th>{t('requests.status')}</th>
                  <th>{t('events.request')}</th>
                  <th>{t('events.client')}</th>
                  <th className="num">{t('requests.duration')}</th>
                  <th className="num">{t('requests.size')}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <Row key={r.seq} r={r} open={open === r.seq} onToggle={() => setOpen(open === r.seq ? null : r.seq)} />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {pager}
      </section>
    </>
  )
}

function Row({ r, open, onToggle }: { r: RequestRecord; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation()
  return (
    <>
      <tr className={`clickable${open ? ' selected' : ''}`} onClick={onToggle}>
        <td style={{ whiteSpace: 'nowrap' }}>
          <button type="button" className="linklike" aria-expanded={open} onClick={(e) => (e.stopPropagation(), onToggle())}>
            {dateTime(Date.parse(r.time), true)}
          </button>
        </td>
        <td>
          <StatusBadge status={r.status} />
        </td>
        <td className="target">
          <span className="muted">{r.method}</span> {r.target}
          <div className="muted small">{r.host ?? r.site ?? '—'}</div>
        </td>
        <td className="mono small" style={{ whiteSpace: 'nowrap' }}>
          {r.client ?? '—'} {r.country && <Country code={r.country} />}
        </td>
        <td className="num" style={{ whiteSpace: 'nowrap' }}>
          {number(r.duration_ms)} ms
        </td>
        <td className="num" style={{ whiteSpace: 'nowrap' }}>
          {bytes(r.bytes)}
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={6}>
            <dl className="detail-grid">
              <dt>{t('events.site')}</dt>
              <dd>{r.site ?? '—'}</dd>
              <dt>{t('requests.upstream')}</dt>
              <dd className="mono">{r.upstream ?? t('requests.noUpstream')}</dd>
              <dt>{t('requests.protocol')}</dt>
              <dd>
                {r.protocol}
                {r.tls ? ' · TLS' : ''}
              </dd>
              <dt>{t('requests.userAgent')}</dt>
              <dd className="target">{r.user_agent ?? '—'}</dd>
              {r.ja4 && (
                <>
                  <dt>{t('events.ja4')}</dt>
                  <dd className="mono">{r.ja4}</dd>
                </>
              )}
              <dt>{t('requests.referer')}</dt>
              <dd className="target">{r.referer ?? '—'}</dd>
              {r.error && (
                <>
                  <dt>{t('requests.error')}</dt>
                  <dd className="target">{r.error}</dd>
                </>
              )}
            </dl>
          </td>
        </tr>
      )}
    </>
  )
}
