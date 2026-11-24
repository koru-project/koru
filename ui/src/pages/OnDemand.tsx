import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { Empty } from '../components/ui'
import { dateTime } from '../format'

/** On-demand certificates and the headroom under the issuance limits; nothing when on-demand TLS is off. */
export default function OnDemand() {
  const { t } = useTranslation()
  const state = useQuery({ queryKey: ['onDemand'], queryFn: api.onDemand, refetchInterval: 30_000 })
  const s = state.data
  if (!s) return null
  const near = s.orders_3h >= s.orders_3h_limit * 0.8 || s.orders_1h >= s.issue_per_hour || s.most_failures_1h >= s.failures_1h_limit - 1
  const issued = s.certificates.filter((c) => c.not_after !== null).length
  return (
    <section className="card">
      <h2 style={{ marginBottom: 4 }}>{t('onDemand.title')}</h2>
      <p className="muted small" style={{ marginTop: 0 }}>
        {t('onDemand.sub')}
      </p>
      <dl className="detail" style={{ display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '4px 16px', margin: '0 0 12px' }}>
        <dt className="muted small">{t('onDemand.certs')}</dt>
        <dd style={{ margin: 0 }}>
          {issued} / {s.max_certificates}
        </dd>
        <dt className="muted small">{t('onDemand.orders1h')}</dt>
        <dd style={{ margin: 0 }}>
          {s.orders_1h} / {s.issue_per_hour}
        </dd>
        <dt className="muted small">{t('onDemand.orders3h')}</dt>
        <dd style={{ margin: 0 }}>
          {s.orders_3h} / {s.orders_3h_limit}
        </dd>
        <dt className="muted small">{t('onDemand.failures')}</dt>
        <dd style={{ margin: 0 }}>
          {s.most_failures_1h} / {s.failures_1h_limit}
        </dd>
      </dl>
      {near && <p className="small" role="status">⚠ {t('onDemand.near')}</p>}
      {s.certificates.length === 0 ? (
        <Empty>{t('onDemand.none')}</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t('onDemand.name')}</th>
                <th>{t('onDemand.expires')}</th>
                <th>{t('onDemand.ask')}</th>
                <th>{t('onDemand.problem')}</th>
              </tr>
            </thead>
            <tbody>
              {s.certificates.map((c) => (
                <tr key={c.name}>
                  <td className="mono small">{c.name}</td>
                  <td className="small">{c.not_after ? dateTime(c.not_after * 1000) : '—'}</td>
                  <td className="small">{c.last_ask === null ? '—' : c.last_ask ? t('onDemand.allowed') : t('onDemand.refused')}</td>
                  <td className="small">
                    {c.last_error ?? ''}
                    {c.retry_at ? <span className="muted"> · {t('onDemand.retry', { when: dateTime(c.retry_at * 1000) })}</span> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
