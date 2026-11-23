import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Lock, Plus } from 'lucide-react'
import { api } from '../api'
import { Empty, ModeBadge, Notice, errorText } from '../components/ui'

export default function Sites() {
  const { t } = useTranslation()
  const config = useQuery({ queryKey: ['config'], queryFn: api.config })
  const sites = config.data?.parsed?.site ?? []

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('sites.title')}</h1>
          <p>{t('sites.sub')}</p>
        </div>
        {config.data?.writable && (
          <Link className="btn primary" to="/sites/new">
            <Plus size={16} aria-hidden />
            {t('sites.add')}
          </Link>
        )}
      </div>
      {config.isError && <Notice kind="error">{errorText(config.error)}</Notice>}
      {config.data && !config.data.writable && <Notice kind="warning">{t('config.readOnly')}</Notice>}
      <section className="card">
        {config.isPending ? (
          <Empty>{t('common.loading')}</Empty>
        ) : sites.length === 0 ? (
          <Empty>{t('sites.none')}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('sites.hosts')}</th>
                  <th>{t('sites.upstreams')}</th>
                  <th>{t('sites.mode')}</th>
                  <th>{t('sites.tls')}</th>
                  <th className="num">{t('sites.rules')}</th>
                  <th className="num">{t('sites.exclusions')}</th>
                </tr>
              </thead>
              <tbody>
                {sites.map((s, i) => (
                  <tr key={i}>
                    <td>
                      <Link to={`/sites/${i}`}>{(s.hosts ?? []).join(', ')}</Link>
                    </td>
                    <td className="mono small">{(s.upstreams ?? []).join(', ')}</td>
                    <td>
                      <ModeBadge mode={s.mode ?? 'detect'} />
                    </td>
                    <td>
                      {s.tls ? (
                        <span className="badge good">
                          <Lock size={12} aria-hidden />
                          {s.tls === 'acme' ? t('sites.tlsAcme') : t('sites.tlsFiles')}
                        </span>
                      ) : (
                        <span className="muted small">{t('sites.tlsNone')}</span>
                      )}
                    </td>
                    <td className="num">{s.rule?.length ?? 0}</td>
                    <td className="num">{s.exclude?.length ?? 0}</td>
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
