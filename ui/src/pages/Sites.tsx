import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CornerUpRight, Folder, Lock, Pencil, Plus, ShieldAlert } from 'lucide-react'
import { api } from '../api'
import { Empty, ModeBadge, Notice, errorText } from '../components/ui'
import Streams from './Streams'
import Ports from './Ports'
import OnDemand from './OnDemand'
import { challengeOf, tidyChallenge, upstreamLines } from './siteModel'

export default function Sites() {
  const { t } = useTranslation()
  const config = useQuery({ queryKey: ['config'], queryFn: api.config })
  const sites = config.data?.parsed?.site ?? []
  const navigate = useNavigate()
  const client = useQueryClient()
  // "Under attack": every visitor of a site must pass the browser
  // challenge, switched on and off without opening the editor.
  const challenge = useMutation({
    mutationFn: ({ index, on }: { index: number; on: boolean }) => {
      const site = sites[index]
      return api.saveSite(index, { ...site, challenge: tidyChallenge({ ...challengeOf(site), mode: on ? 'always' : 'off' }) }, config.data?.version ?? '', on ? 'browser challenge for everyone' : 'browser challenge off')
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['config'] })
      void client.invalidateQueries({ queryKey: ['status'] })
    },
  })
  const [filter, setFilter] = useState('')
  const needle = filter.trim().toLowerCase()
  const shown = sites.map((s, i) => ({ s, i })).filter(({ s }) => !needle || [...(s.hosts ?? []), ...upstreamLines(s.upstreams), s.root ?? '', s.redirect ?? ''].some((v) => v.toLowerCase().includes(needle)))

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
      {challenge.isError && <Notice kind="error">{errorText(challenge.error)}</Notice>}
      {config.data && !config.data.writable && <Notice kind="warning">{t('config.readOnly')}</Notice>}
      {sites.length > 6 && (
        <div className="filters" role="search">
          <div className="field">
            <label htmlFor="sites-filter">{t('sites.filter')}</label>
            <input id="sites-filter" type="search" spellCheck={false} placeholder={t('sites.filterHint')} value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
        </div>
      )}
      <section className="card">
        {config.isPending ? (
          <Empty>{t('common.loading')}</Empty>
        ) : sites.length === 0 ? (
          <Empty>{t('sites.none')}</Empty>
        ) : shown.length === 0 ? (
          <Empty>{t('sites.noneFiltered')}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('sites.hosts')}</th>
                  <th>{t('sites.target')}</th>
                  <th>{t('sites.mode')}</th>
                  <th>{t('sites.tls')}</th>
                  <th className="num">{t('site.routes')}</th>
                  <th className="num">{t('sites.rules')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {shown.map(({ s, i }) => (
                  <tr key={i} className="clickable" onClick={() => navigate(`/sites/${i}`)}>
                    <td>
                      <Link to={`/sites/${i}`} onClick={(e) => e.stopPropagation()}>
                        {(s.hosts ?? []).join(', ')}
                      </Link>
                    </td>
                    <td className="mono small">
                      {s.redirect ? (
                        <>
                          <CornerUpRight size={13} aria-hidden /> {s.redirect}
                        </>
                      ) : s.root ? (
                        <>
                          <Folder size={13} aria-hidden /> {s.root}
                        </>
                      ) : (
                        upstreamLines(s.upstreams).join(', ')
                      )}
                    </td>
                    <td>
                      <ModeBadge mode={s.mode ?? 'detect'} />
                      {(challengeOf(s).mode ?? 'off') !== 'off' && (
                        <span className={`badge ${challengeOf(s).mode === 'always' ? 'warn' : ''}`} style={{ marginInlineStart: 6 }}>
                          <ShieldAlert size={13} aria-hidden />
                          {t(`site.challenge_${challengeOf(s).mode}`)}
                        </span>
                      )}
                    </td>
                    <td>
                      {s.tls ? (
                        <span className="badge good">
                          <Lock size={12} aria-hidden />
                          {s.tls === 'acme' ? t('sites.tlsAcme') : s.tls === 'on-demand' ? t('sites.tlsOnDemand') : t('sites.tlsFiles')}
                        </span>
                      ) : (
                        <span className="muted small">{t('sites.tlsNone')}</span>
                      )}
                    </td>
                    <td className="num">{s.route?.length ?? 0}</td>
                    <td className="num">{(s.rule?.length ?? 0) + (s.exclude?.length ?? 0)}</td>
                    <td className="num">
                      {config.data?.writable && !s.redirect && (
                        <button
                          type="button"
                          className="btn small"
                          style={{ marginInlineEnd: 6 }}
                          disabled={challenge.isPending}
                          title={t('sites.underAttackHint')}
                          onClick={(e) => {
                            e.stopPropagation()
                            challenge.mutate({ index: i, on: challengeOf(s).mode !== 'always' })
                          }}
                        >
                          <ShieldAlert size={14} aria-hidden />
                          {challengeOf(s).mode === 'always' ? t('sites.underAttackOff') : t('sites.underAttackOn')}
                        </button>
                      )}
                      <Link className="btn small" to={`/sites/${i}`} onClick={(e) => e.stopPropagation()}>
                        <Pencil size={14} aria-hidden />
                        {config.data?.writable ? t('sites.edit') : t('sites.view')}
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {config.data && <Streams config={config.data} />}
      {config.data && <Ports config={config.data} />}
      <OnDemand />
    </>
  )
}
