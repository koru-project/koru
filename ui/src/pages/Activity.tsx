import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { Empty, Notice, errorText } from '../components/ui'
import { dateTime } from '../format'

export default function Activity() {
  const { t } = useTranslation()
  const audit = useQuery({ queryKey: ['audit'], queryFn: () => api.audit(200), refetchInterval: 30_000 })
  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('activity.title')}</h1>
          <p>{t('activity.sub')}</p>
        </div>
      </div>
      {audit.isError && <Notice kind="error">{errorText(audit.error)}</Notice>}
      <section className="card">
        {!audit.data ? (
          <Empty>{t('common.loading')}</Empty>
        ) : audit.data.length === 0 ? (
          <Empty>{t('activity.none')}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('events.time')}</th>
                  <th>{t('activity.user')}</th>
                  <th>{t('activity.what')}</th>
                  <th>{t('activity.detail')}</th>
                  <th>{t('activity.from')}</th>
                </tr>
              </thead>
              <tbody>
                {audit.data.map((a) => (
                  <tr key={a.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{dateTime(a.time * 1000, true)}</td>
                    <td>{a.user}</td>
                    <td>
                      <span className={`badge${a.action === 'login failed' ? ' bad' : ''}`}>{t(`audit.${a.action.replace(/ /g, '_')}`, { defaultValue: a.action })}</span>
                    </td>
                    <td>{a.detail}</td>
                    <td className="mono small">{a.client ?? t('activity.cli')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}
