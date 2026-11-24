import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, History, RotateCcw, Save, Upload } from 'lucide-react'
import { ApiError, api } from '../api'
import { Dialog, Empty, Notice, errorText } from '../components/ui'
import { dateTime } from '../format'
import ServerSettings from './ServerSettings'

export default function ConfigFile() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const config = useQuery({ queryKey: ['config'], queryFn: api.config })
  const status = useQuery({ queryKey: ['status'], queryFn: api.status })
  const history = useQuery({ queryKey: ['history'], queryFn: api.history })
  const [text, setText] = useState<string | null>(null)
  const [base, setBase] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [viewing, setViewing] = useState<number | null>(null)

  // The text as it was loaded, to tell the user's edits from a newer file.
  const [loaded, setLoaded] = useState<string | null>(null)
  // Start from the file. When it changes (a form on this page, another
  // admin, a hand edit) follow it, unless the user has edits of their own.
  useEffect(() => {
    if (config.data && (text === null || (text === loaded && base !== config.data.version))) {
      setText(config.data.text)
      setLoaded(config.data.text)
      setBase(config.data.version)
    }
  }, [config.data, text, loaded, base])

  const refresh = () => {
    void client.invalidateQueries({ queryKey: ['config'] })
    void client.invalidateQueries({ queryKey: ['status'] })
    void client.invalidateQueries({ queryKey: ['history'] })
  }
  const validate = useMutation({ mutationFn: () => api.validate(text ?? '') })
  const save = useMutation({
    mutationFn: () => api.saveConfig(text ?? '', base ?? '', note || undefined),
    onSuccess: (s) => {
      setBase(s.version)
      setLoaded(text)
      setNote('')
      refresh()
    },
  })
  const reload = useMutation({ mutationFn: api.reload, onSuccess: refresh })
  const old = useQuery({ queryKey: ['historyText', viewing], queryFn: () => api.historyText(viewing ?? 0), enabled: viewing !== null })

  if (config.isError) return <Notice kind="error">{errorText(config.error)}</Notice>
  if (!config.data || text === null) return <Empty>{t('common.loading')}</Empty>
  const dirty = text !== config.data.text || base !== config.data.version
  const behind = base !== config.data.version
  const conflict = save.error instanceof ApiError && save.error.status === 409

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{t('config.title')}</h1>
          <p>
            <span className="mono">{config.data.path}</span> · {t('config.sub')}
          </p>
        </div>
        {status.data?.pending_changes && (
          <button className="btn" onClick={() => reload.mutate()} disabled={reload.isPending}>
            <Upload size={16} aria-hidden />
            {t('config.applyFile')}
          </button>
        )}
      </div>

      {!config.data.writable && <Notice kind="warning">{t('config.readOnly')}</Notice>}
      <ServerSettings config={config.data} />
      {reload.data && (
        <Notice kind={reload.data.ok ? 'success' : 'error'}>
          <p>{reload.data.message}</p>
          {reload.data.warnings.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </Notice>
      )}
      {reload.isError && <Notice kind="error">{errorText(reload.error)}</Notice>}
      {behind && !save.isSuccess && (
        <Notice kind="warning">
          <p>{t('config.changedOnDisk')}</p>
          <button
            className="btn small"
            onClick={() => {
              setText(config.data.text)
              setLoaded(config.data.text)
              setBase(config.data.version)
              save.reset()
            }}
          >
            {t('config.discardAndLoad')}
          </button>
        </Notice>
      )}

      <section className="card">
        <label className="visually-hidden" htmlFor="config-text">
          {t('config.title')}
        </label>
        <textarea
          id="config-text"
          className="code-editor"
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          readOnly={!config.data.writable}
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            validate.reset()
          }}
        />
        <div className="savebar">
          {validate.data && (
            <div style={{ width: '100%' }}>
              <Notice kind={validate.data.ok ? 'success' : 'error'}>
                <p className="mono small" style={{ whiteSpace: 'pre-wrap' }}>
                  {validate.data.ok ? t('config.valid') : validate.data.error}
                </p>
              </Notice>
            </div>
          )}
          {save.isError && (
            <div style={{ width: '100%' }}>
              <Notice kind="error">
                <p className="small" style={{ whiteSpace: 'pre-wrap' }}>
                  {errorText(save.error)}
                </p>
                {conflict && <p>{t('config.conflictHint')}</p>}
              </Notice>
            </div>
          )}
          {save.isSuccess && !dirty && (
            <div style={{ width: '100%' }}>
              <Notice kind={save.data.warnings.length ? 'warning' : 'success'}>
                <p>{save.data.changed ? save.data.message : t('site.unchanged')}</p>
                {save.data.warnings.map((w) => (
                  <p key={w}>{w}</p>
                ))}
              </Notice>
            </div>
          )}
          {config.data.writable && (
            <>
              <label className="visually-hidden" htmlFor="config-note">
                {t('config.note')}
              </label>
              <input id="config-note" type="text" placeholder={t('config.notePlaceholder')} value={note} onChange={(e) => setNote(e.target.value)} style={{ flex: '1 1 240px', width: 'auto' }} />
            </>
          )}
          <button className="btn" onClick={() => validate.mutate()} disabled={validate.isPending}>
            <CheckCircle2 size={16} aria-hidden />
            {t('config.validate')}
          </button>
          {config.data.writable && (
            <button className="btn primary" onClick={() => save.mutate()} disabled={!dirty || save.isPending}>
              <Save size={16} aria-hidden />
              {save.isPending ? t('common.saving') : t('config.saveApply')}
            </button>
          )}
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <div>
            <h2>{t('config.history')}</h2>
            <p>{t('config.historySub')}</p>
          </div>
        </div>
        {!history.data?.length ? (
          <Empty>{t('config.noHistory')}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('events.time')}</th>
                  <th>{t('activity.user')}</th>
                  <th>{t('config.change')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {history.data.map((h) => (
                  <tr key={h.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{dateTime(h.time * 1000)}</td>
                    <td>{h.user}</td>
                    <td>{h.note}</td>
                    <td className="num">
                      <button className="btn small" onClick={() => setViewing(h.id)}>
                        <History size={14} aria-hidden />
                        {t('config.before')}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Dialog open={viewing !== null} onClose={() => setViewing(null)} title={t('config.beforeTitle')}>
        {old.isError && <Notice kind="error">{errorText(old.error)}</Notice>}
        <pre className="mono small" style={{ maxHeight: '55vh', overflow: 'auto', background: 'var(--surface-2)', padding: 10, borderRadius: 4 }}>
          {old.data?.text ?? t('common.loading')}
        </pre>
        <div className="actions">
          <button className="btn" onClick={() => setViewing(null)}>
            {t('common.close')}
          </button>
          {config.data.writable && old.data && (
            <button
              className="btn primary"
              onClick={() => {
                setText(old.data.text)
                setNote(t('config.restoreNote', { id: viewing }))
                setViewing(null)
              }}
            >
              <RotateCcw size={16} aria-hidden />
              {t('config.loadIntoEditor')}
            </button>
          )}
        </div>
      </Dialog>
    </>
  )
}
