import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api, type Exclusion, type Finding, type KoruEvent } from '../api'
import { Dialog, Notice, errorText } from '../components/ui'

/** Paths that koru never matches against a path pattern (see PathPattern). */
export function ambiguousPath(path: string): boolean {
  return /\.\.|\/\/|[%\\;*]/.test(path)
}

/** The exclusion that would stop this finding, given the user's choices. */
export function buildExclusion(target: string, finding: Finding, scope: 'exact' | 'prefix' | 'any', sameDetector: boolean, sameLocation: boolean): Exclusion {
  const path = target.split('?')[0] || '/'
  const ex: Exclusion = {}
  if (scope === 'exact') ex.path = path
  if (scope === 'prefix') ex.path = `${path.slice(0, path.lastIndexOf('/') + 1)}*`
  if (sameDetector) ex.detectors = [finding.source]
  if (sameLocation) ex.locations = [finding.location]
  return ex
}

/** "Ignore this finding here": add an exclusion to the event's site. */
export default function ExcludeDialog({ event, finding, onClose }: { event: KoruEvent; finding: Finding; onClose: () => void }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const config = useQuery({ queryKey: ['config'], queryFn: api.config })
  const path = event.target.split('?')[0] || '/'
  const [scope, setScope] = useState<'exact' | 'prefix' | 'any'>(ambiguousPath(path) ? 'any' : 'exact')
  const [sameDetector, setSameDetector] = useState(true)
  const [sameLocation, setSameLocation] = useState(true)

  const sites = config.data?.parsed?.site ?? []
  const index = sites.findIndex((s) => (s.hosts?.[0] ?? '') === event.site)
  const ex = buildExclusion(event.target, finding, scope, sameDetector, sameLocation)
  const empty = !ex.path && !ex.detectors && !ex.locations

  const save = useMutation({
    mutationFn: () => {
      if (!config.data || index < 0) throw new Error(t('exclude.noSite'))
      const site = sites[index]
      return api.saveSite(index, { ...site, exclude: [...(site.exclude ?? []), ex] }, config.data.version, t('exclude.note', { detector: finding.source, path: ex.path ?? '*' }))
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['config'] })
      void client.invalidateQueries({ queryKey: ['status'] })
    },
  })

  const preview = [
    '[[site.exclude]]',
    ex.path !== undefined ? `path = ${JSON.stringify(ex.path)}` : null,
    ex.detectors ? `detectors = ${JSON.stringify(ex.detectors)}` : null,
    ex.locations ? `locations = ${JSON.stringify(ex.locations)}` : null,
  ]
    .filter(Boolean)
    .join('\n')

  return (
    <Dialog open onClose={onClose} title={t('exclude.title')}>
      {save.isSuccess ? (
        <>
          <Notice kind="success">
            <p>{t('exclude.done', { site: event.site })}</p>
          </Notice>
          <div className="actions">
            <button className="btn primary" onClick={onClose}>
              {t('common.close')}
            </button>
          </div>
        </>
      ) : (
        <>
          <p className="muted">{t('exclude.explain', { site: event.site })}</p>
          {config.isError && <Notice kind="error">{errorText(config.error)}</Notice>}
          {config.data && index < 0 && <Notice kind="error">{t('exclude.noSite')}</Notice>}
          {config.data && !config.data.writable && <Notice kind="warning">{t('config.readOnly')}</Notice>}
          <fieldset style={{ border: 0, padding: 0, margin: '12px 0' }}>
            <legend className="label" style={{ fontWeight: 600, marginBottom: 4 }}>
              {t('exclude.where')}
            </legend>
            <label className="check">
              <input type="radio" name="scope" checked={scope === 'exact'} disabled={ambiguousPath(path)} onChange={() => setScope('exact')} />
              {t('exclude.exact')} <code>{path}</code>
            </label>
            <label className="check">
              <input type="radio" name="scope" checked={scope === 'prefix'} disabled={ambiguousPath(path)} onChange={() => setScope('prefix')} />
              {t('exclude.prefix')} <code>{`${path.slice(0, path.lastIndexOf('/') + 1)}*`}</code>
            </label>
            <label className="check">
              <input type="radio" name="scope" checked={scope === 'any'} onChange={() => setScope('any')} />
              {t('exclude.any')}
            </label>
            {ambiguousPath(path) && <p className="small muted">{t('exclude.ambiguous')}</p>}
          </fieldset>
          <label className="check">
            <input type="checkbox" checked={sameDetector} onChange={(e) => setSameDetector(e.target.checked)} />
            {t('exclude.detector')} <code>{finding.source}</code>
          </label>
          <label className="check">
            <input type="checkbox" checked={sameLocation} onChange={(e) => setSameLocation(e.target.checked)} />
            {t('exclude.location')} <code>{finding.location}</code>
          </label>
          {empty ? (
            <Notice kind="warning">{t('exclude.tooBroad')}</Notice>
          ) : (
            <>
              <p className="small muted" style={{ marginBottom: 4 }}>
                {t('exclude.preview')}
              </p>
              <pre className="mono small" style={{ background: 'var(--surface-2)', padding: 8, borderRadius: 4, margin: 0 }}>
                {preview}
              </pre>
            </>
          )}
          {save.isError && <Notice kind="error">{errorText(save.error)}</Notice>}
          <div className="actions">
            <button className="btn" onClick={onClose}>
              {t('common.cancel')}
            </button>
            <button className="btn primary" disabled={empty || index < 0 || !config.data?.writable || save.isPending} onClick={() => save.mutate()}>
              {t('exclude.save')}
            </button>
          </div>
        </>
      )}
    </Dialog>
  )
}
