import { useInfiniteQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { Empty, Notice, errorText } from '../components/ui'
import { dateTime } from '../format'

const PAGE = 100

export default function Activity() {
  const { t } = useTranslation()
  const audit = useInfiniteQuery({
    queryKey: ['audit'],
    queryFn: ({ pageParam }) => api.audit(PAGE, pageParam),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => (last.length === PAGE ? last[last.length - 1].id : null),
    refetchInterval: 30_000,
  })
  const rows = audit.data?.pages.flat() ?? []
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
        ) : rows.length === 0 ? (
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
                {rows.map((a) => (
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
        {audit.hasNextPage && (
          <div className="row" style={{ justifyContent: 'center', marginTop: 12 }}>
            <button className="btn" onClick={() => void audit.fetchNextPage()} disabled={audit.isFetchingNextPage}>
              {t('activity.more')}
            </button>
          </div>
        )}
      </section>
    </>
  )
}
