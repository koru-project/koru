import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api, type Certificate, type IpFeed, type SiteStatus, type Top } from '../api'
import { StackedBars } from '../components/StackedBars'
import { Country, Empty, ModeBadge, Notice, errorText } from '../components/ui'
import { dateTime, duration, number, time } from '../format'

function CertBadge({ c }: { c: Certificate }) {
  const { t } = useTranslation()
  if (c.expires_in === null) return <span className="badge bad">{c.acme ? t('overview.certPending') : t('overview.certMissing')}</span>
  if (c.expires_in <= 0) return <span className="badge bad">{t('overview.certExpired')}</span>
  const low = c.expires_in < 14 * 86400 || (c.lifetime !== null && c.expires_in * 3 < c.lifetime)
  return <span className={`badge ${low ? 'warn' : 'good'}`}>{t('overview.certLeft', { left: duration(c.expires_in) })}</span>
}

function TopList({ title, items, param, country = false }: { title: string; items: Top[]; param: string; country?: boolean }) {
  const { t } = useTranslation()
  return (
    <section className="card" aria-label={title}>
      <h3 style={{ marginBottom: 8 }}>{title}</h3>
      {items.length === 0 ? (
        <p className="muted small">{t('overview.noneYet')}</p>
      ) : (
        <ul className="toplist">
          {items.map((i) => (
            <li key={i.key}>
              <Link className="key" to={`/events?${new URLSearchParams({ [param]: i.key })}`}>
                {country && i.key ? <Country code={i.key} name /> : i.key || '—'}
              </Link>
              <span className="count">{number(i.count)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

/** How many of a site's upstreams are in use, and which are not. */
function UpstreamHealth({ site }: { site: SiteStatus }) {
  const { t } = useTranslation()
  const all = site.upstream_health ?? []
  if (all.length === 0) return <span className="muted small">—</span>
  const out = all.filter((u) => u.state !== 'up')
  const label = t('overview.upstreamsUp', { up: all.length - out.length, total: all.length })
  if (out.length === 0) return <span className="badge good">{label}</span>
  return (
    <>
      <span className={`badge ${out.length === all.length ? 'bad' : 'warn'}`}>{label}</span>
      <div className="muted small mono">{out.map((u) => `${u.upstream} (${t(`overview.upstream_${u.state}`)})`).join(', ')}</div>
    </>
  )
}

/** The clients banned now, each with a way out. Nothing when no one is. */
function Bans() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const bans = useQuery({ queryKey: ['bans'], queryFn: api.bans, refetchInterval: 15_000 })
  const lift = useMutation({
    mutationFn: (b: { site: string; client: string }) => api.liftBan(b.site, b.client),
    onSettled: () => client.invalidateQueries({ queryKey: ['bans'] }),
  })
  if (!bans.data?.length) return null
  return (
    <section className="card" style={{ marginTop: 16 }}>
      <div className="card-head">
        <div>
          <h2>{t('overview.bansTitle')}</h2>
          <p>{t('overview.bansSub')}</p>
        </div>
      </div>
      {lift.isError && <Notice kind="error">{errorText(lift.error)}</Notice>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('overview.banClient')}</th>
              <th>{t('overview.banSite')}</th>
              <th className="num">{t('overview.banLeft')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {bans.data.map((b) => (
              <tr key={`${b.site} ${b.client}`}>
                <td className="mono">
                  <Link to={`/events?${new URLSearchParams({ client: b.client.replace(/\/64$/, '') })}`}>{b.client}</Link>
                </td>
                <td>{b.site}</td>
                <td className="num">{duration(b.seconds_left)}</td>
                <td className="num">
                  <button type="button" className="btn small" disabled={lift.isPending} onClick={() => lift.mutate(b)}>
                    {t('overview.banLift')}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

/** The IP feeds: how many ranges each holds, how fresh, and what went wrong. */
function IpFeeds({ feeds, now }: { feeds: IpFeed[]; now: number }) {
  const { t } = useTranslation()
  if (!feeds.length) return null
  return (
    <section className="card" style={{ marginTop: 16 }}>
      <div className="card-head">
        <div>
          <h2>{t('overview.feedsTitle')}</h2>
          <p>{t('overview.feedsSub')}</p>
        </div>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('overview.feedName')}</th>
              <th className="num">{t('overview.feedRanges')}</th>
              <th>{t('overview.feedUpdated')}</th>
              <th>{t('overview.feedState')}</th>
            </tr>
          </thead>
          <tbody>
            {feeds.map((f) => (
              <tr key={f.name}>
                <td>
                  <strong>{f.name}</strong>
                  <div className="muted small mono">{f.source}</div>
                </td>
                <td className="num">{number(f.entries)}</td>
                <td>{f.updated ? t('overview.feedAgo', { time: duration(Math.max(0, now - f.updated)) }) : t('overview.feedNever')}</td>
                <td>{f.error ? <span className="badge bad" title={f.error}>{t('overview.feedFailing')}</span> : <span className="badge good">{t('overview.feedOk')}</span>}
                  {f.error && <div className="muted small">{f.error}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export default function Overview() {
  const { t } = useTranslation()
  const status = useQuery({ queryKey: ['status'], queryFn: api.status, refetchInterval: 15_000 })
  const traffic = useQuery({ queryKey: ['traffic', 60], queryFn: () => api.traffic(60), refetchInterval: 15_000 })
  const stats = useQuery({ queryKey: ['eventStats', 24], queryFn: () => api.eventStats(24), refetchInterval: 30_000 })

  if (status.isError) return <Notice kind="error">{errorText(status.error)}</Notice>
  const s = status.data
  const minutes = traffic.data?.minutes ?? []
  const requests = minutes.reduce((a, m) => a + m.requests, 0)
  const blocked = minutes.reduce((a, m) => a + m.blocked, 0)

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('overview.title')}</h1>
          {s && <p>{t('overview.uptime', { since: dateTime(s.started * 1000), uptime: duration(s.now - s.started) })}</p>}
        </div>
      </div>

      {s?.last_reload && !s.last_reload.ok && (
        <Notice kind="error">
          <p>
            {t('overview.reloadFailed', { when: dateTime(s.last_reload.at * 1000) })} <span className="mono">{s.last_reload.message}</span>
          </p>
        </Notice>
      )}

      <div className="tiles">
        <Link className="tile" to="/requests">
          <div className="tile-label">{t('overview.requestsHour')}</div>
          <div className="tile-value">{number(requests)}</div>
        </Link>
        <Link className="tile" to="/events?action=block">
          <div className="tile-label">{t('overview.blockedHour')}</div>
          <div className="tile-value">{number(blocked)}</div>
          <div className="tile-sub">{requests > 0 ? t('overview.share', { pct: ((blocked * 100) / requests).toFixed(1) }) : ' '}</div>
        </Link>
        <Link className="tile" to="/events">
          <div className="tile-label">{t('overview.attacksDay')}</div>
          <div className="tile-value">{stats.data ? number(stats.data.total) : '…'}</div>
        </Link>
        <Link className="tile" to="/sites">
          <div className="tile-label">{t('overview.sites')}</div>
          <div className="tile-value">{s ? number(s.sites.length) : '…'}</div>
        </Link>
      </div>

      <div className="cards">
        <section className="card">
          <div className="card-head">
            <div>
              <h2>{t('overview.trafficTitle')}</h2>
              <p>{t('overview.trafficSub')}</p>
            </div>
          </div>
          <StackedBars
            label={t('overview.trafficTitle')}
            data={minutes.map((m) => ({ at: m.at * 1000, values: [Math.max(0, m.requests - m.blocked), m.blocked] }))}
            series={[
              { key: 'passed', label: t('overview.passed'), color: 'var(--series-1)' },
              { key: 'blocked', label: t('overview.blocked'), color: 'var(--series-2)' },
            ]}
            formatX={time}
            tickEvery={10}
          />
        </section>
        <section className="card">
          <div className="card-head">
            <div>
              <h2>{t('overview.attacksTitle')}</h2>
              <p>{t('overview.attacksSub')}</p>
            </div>
          </div>
          <StackedBars
            label={t('overview.attacksTitle')}
            data={(stats.data?.hourly ?? []).map((b) => ({ at: b.at * 1000, values: [b.block, b.detect] }))}
            series={[
              { key: 'block', label: t('overview.blocked'), color: 'var(--series-2)' },
              { key: 'detect', label: t('overview.detected'), color: 'var(--series-3)' },
            ]}
            formatX={time}
            tickEvery={4}
          />
        </section>
      </div>

      <h2 style={{ margin: '24px 0 12px' }}>{t('overview.topTitle')}</h2>
      <div className="cards">
        <TopList title={t('overview.topDetectors')} items={stats.data?.detectors ?? []} param="detector" />
        <TopList title={t('overview.topClients')} items={stats.data?.clients ?? []} param="client" />
        {s?.geoip && <TopList title={t('overview.topCountries')} items={stats.data?.countries ?? []} param="country" country />}
        <TopList title={t('overview.topPaths')} items={stats.data?.paths ?? []} param="q" />
      </div>

      <section className="card" style={{ marginTop: 16 }}>
        <div className="card-head">
          <h2>{t('overview.sitesTitle')}</h2>
          <Link className="btn small" to="/sites">
            {t('overview.manageSites')}
          </Link>
        </div>
        {s && s.sites.length === 0 ? (
          <Empty>{t('sites.none')}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('sites.hosts')}</th>
                  <th>{t('sites.mode')}</th>
                  <th>{t('overview.upstreams')}</th>
                  <th className="num">{t('overview.requests')}</th>
                  <th className="num">{t('overview.blocked')}</th>
                  <th className="num">{t('overview.detected')}</th>
                </tr>
              </thead>
              <tbody>
                {s?.sites.map((site, i) => (
                  <tr key={site.name}>
                    <td>
                      <Link to={`/sites/${i}`}>{site.hosts.join(', ')}</Link>
                    </td>
                    <td>
                      <ModeBadge mode={site.mode} />
                    </td>
                    <td>
                      <UpstreamHealth site={site} />
                    </td>
                    <td className="num">{number(site.requests)}</td>
                    <td className="num">{number(site.blocked)}</td>
                    <td className="num">{number(site.detected)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="muted small">{t('overview.sinceStart')}</p>
          </div>
        )}
      </section>

      <Bans />

      {s && <IpFeeds feeds={s.ip_feeds ?? []} now={s.now} />}

      {s && s.certificates.length > 0 && (
        <section className="card" style={{ marginTop: 16 }}>
          <h2 style={{ marginBottom: 12 }}>{t('overview.certsTitle')}</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('sites.hosts')}</th>
                  <th>{t('overview.certSource')}</th>
                  <th>{t('overview.certState')}</th>
                </tr>
              </thead>
              <tbody>
                {s.certificates.map((c) => (
                  <tr key={c.file}>
                    <td>{c.hosts.join(', ')}</td>
                    <td>{c.acme ? t('overview.certAcme') : <span className="mono small">{c.file}</span>}</td>
                    <td>
                      <CertBadge c={c} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}
