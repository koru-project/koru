import { useEffect, useId, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { ApiError, api, type Condition, type Exclusion, type Rule, type SiteConfig, type Test } from '../api'
import { Dialog, Field, LinesInput, Notice, clean, errorText } from '../components/ui'

const TESTS: Test[] = ['contains', 'equals', 'prefix', 'suffix', 'regex', 'exists']
const NEW_SITE: SiteConfig = { hosts: [], upstreams: [], mode: 'detect' }

function NumberInput({ id, value, onChange, min, placeholder }: { id: string; value: number | undefined; onChange: (v: number | undefined) => void; min?: number; placeholder?: string }) {
  return (
    <input
      id={id}
      type="number"
      inputMode="numeric"
      min={min}
      placeholder={placeholder}
      value={value ?? ''}
      onChange={(e) => onChange(e.target.value === '' ? undefined : Number(e.target.value))}
    />
  )
}

function Section({ title, sub, children }: { title: string; sub?: string; children: ReactNode }) {
  return (
    <section className="card">
      <div className="card-head">
        <div>
          <h2>{title}</h2>
          {sub && <p>{sub}</p>}
        </div>
      </div>
      {children}
    </section>
  )
}

function testOf(c: Condition): Test {
  return TESTS.find((k) => c[k] !== undefined) ?? 'contains'
}

/** Remove empty values so the file only gets the keys that mean something. */
export function tidy(site: SiteConfig): SiteConfig {
  const out: SiteConfig = { ...site, hosts: clean(site.hosts), upstreams: clean(site.upstreams) }
  for (const k of ['allowed_methods', 'ip_deny', 'ip_allow', 'ip_trust', 'client_crl'] as const) {
    const v = clean(out[k])
    if (v.length) out[k] = k === 'allowed_methods' ? v.map((m) => m.toUpperCase()) : v
    else delete out[k]
  }
  for (const [k, v] of Object.entries(out)) if (v === undefined || v === '') delete out[k]
  out.rule = (site.rule ?? []).map((r) => {
    const rule: Rule = { name: r.name.trim(), action: r.action }
    if (r.action === 'block' && r.status !== undefined) rule.status = r.status
    if (r.path?.trim()) rule.path = r.path.trim()
    const methods = clean(r.methods).map((m) => m.toUpperCase())
    if (methods.length) rule.methods = methods
    if (clean(r.ip).length) rule.ip = clean(r.ip)
    if (clean(r.not_ip).length) rule.not_ip = clean(r.not_ip)
    if (r.when?.length) rule.when = r.when
    return rule
  })
  out.exclude = (site.exclude ?? []).map((e) => {
    const ex: Exclusion = {}
    if (e.path?.trim()) ex.path = e.path.trim()
    if (clean(e.detectors).length) ex.detectors = clean(e.detectors)
    if (clean(e.locations).length) ex.locations = clean(e.locations)
    return ex
  })
  return out
}

export default function SiteEditor() {
  const { t } = useTranslation()
  const { index: param } = useParams()
  const isNew = param === undefined
  const index = isNew ? -1 : Number(param)
  const navigate = useNavigate()
  const client = useQueryClient()
  const id = useId()
  const config = useQuery({ queryKey: ['config'], queryFn: api.config })
  const detectors = useQuery({ queryKey: ['detectors'], queryFn: api.detectors, staleTime: Infinity })
  const authorities = useQuery({ queryKey: ['authorities'], queryFn: api.authorities })
  const original = isNew ? NEW_SITE : config.data?.parsed?.site?.[index]
  const [draft, setDraft] = useState<SiteConfig | null>(null)
  const [note, setNote] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

  useEffect(() => {
    if (original && draft === null) setDraft(structuredClone(original))
  }, [original, draft])

  const done = () => {
    void client.invalidateQueries({ queryKey: ['config'] })
    void client.invalidateQueries({ queryKey: ['status'] })
  }
  const save = useMutation({
    mutationFn: () => {
      if (!draft || !config.data) throw new Error('not loaded')
      const site = tidy(draft)
      return isNew ? api.addSite(site, config.data.version, note || undefined) : api.saveSite(index, site, config.data.version, note || undefined)
    },
    onSuccess: (saved) => {
      done()
      if (isNew && saved.changed) navigate(`/sites/${config.data?.parsed?.site?.length ?? 0}`, { replace: true })
      setNote('')
    },
  })
  const remove = useMutation({
    mutationFn: () => api.removeSite(index, config.data?.version ?? ''),
    onSuccess: () => {
      done()
      navigate('/sites')
    },
  })

  if (config.isError) return <Notice kind="error">{errorText(config.error)}</Notice>
  if (config.isPending) return <p className="empty">{t('common.loading')}</p>
  if (!original) {
    return (
      <Notice kind="error">
        <p>
          {t('site.missing')} <Link to="/sites">{t('nav.sites')}</Link>
        </p>
      </Notice>
    )
  }
  if (!draft) return null

  const ro = !config.data.writable
  const set = (patch: Partial<SiteConfig>) => setDraft({ ...draft, ...patch })
  const rules = draft.rule ?? []
  const setRules = (r: Rule[]) => set({ rule: r })
  const excl = draft.exclude ?? []
  const setExcl = (e: Exclusion[]) => set({ exclude: e })
  const tlsKind = draft.tls === undefined ? 'none' : draft.tls === 'acme' ? 'acme' : 'files'
  const conflict = save.error instanceof ApiError && save.error.status === 409
  const title = isNew ? t('site.newTitle') : (original.hosts ?? []).join(', ')

  const move = <T,>(list: T[], i: number, by: number): T[] => {
    const next = [...list]
    const [item] = next.splice(i, 1)
    next.splice(i + by, 0, item)
    return next
  }

  return (
    <>
      <div className="page-head">
        <div>
          <p>
            <Link to="/sites">{t('nav.sites')}</Link>
          </p>
          <h1>{title}</h1>
        </div>
      </div>
      {ro && <Notice kind="warning">{t('config.readOnly')}</Notice>}

      <fieldset disabled={ro} style={{ border: 0, padding: 0, margin: 0 }} className="stack">
        <Section title={t('site.basics')}>
          <div className="grid-2">
            <Field label={t('sites.hosts')} htmlFor={`${id}-hosts`} hint={t('site.hostsHint')}>
              <LinesInput id={`${id}-hosts`} value={draft.hosts ?? []} onChange={(v) => set({ hosts: v })} placeholder="example.com" />
            </Field>
            <Field label={t('sites.upstreams')} htmlFor={`${id}-up`} hint={t('site.upstreamsHint')}>
              <LinesInput id={`${id}-up`} value={draft.upstreams ?? []} onChange={(v) => set({ upstreams: v })} placeholder="http://127.0.0.1:3000" />
            </Field>
            <Field label={t('sites.mode')} htmlFor={`${id}-mode`} hint={t(`site.modeHint_${draft.mode ?? 'detect'}`)}>
              <select id={`${id}-mode`} value={draft.mode ?? 'detect'} onChange={(e) => set({ mode: e.target.value as SiteConfig['mode'] })}>
                {(['off', 'detect', 'block'] as const).map((m) => (
                  <option key={m} value={m}>
                    {t(`mode.${m}`)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label={t('site.threshold')} htmlFor={`${id}-th`} hint={t('site.thresholdHint')}>
              <NumberInput id={`${id}-th`} min={1} placeholder="5" value={draft.threshold} onChange={(v) => set({ threshold: v })} />
            </Field>
            <Field label={t('site.blockStatus')} htmlFor={`${id}-bs`}>
              <NumberInput id={`${id}-bs`} min={400} placeholder="403" value={draft.block_status} onChange={(v) => set({ block_status: v })} />
            </Field>
            <Field label={t('site.onError')} htmlFor={`${id}-oe`} hint={t('site.onErrorHint')}>
              <select id={`${id}-oe`} value={draft.on_error ?? 'pass'} onChange={(e) => set({ on_error: e.target.value as 'pass' | 'block' })}>
                <option value="pass">{t('site.pass')}</option>
                <option value="block">{t('site.block')}</option>
              </select>
            </Field>
          </div>
        </Section>

        <Section title={t('site.tls')} sub={t('site.tlsSub')}>
          <div className="grid-2">
            <Field label={t('site.certificate')} htmlFor={`${id}-tls`}>
              <select
                id={`${id}-tls`}
                value={tlsKind}
                onChange={(e) => {
                  const v = e.target.value
                  set({ tls: v === 'none' ? undefined : v === 'acme' ? 'acme' : { cert: '', key: '' } })
                }}
              >
                <option value="none">{t('sites.tlsNone')}</option>
                <option value="acme">{t('sites.tlsAcme')}</option>
                <option value="files">{t('sites.tlsFiles')}</option>
              </select>
            </Field>
            {typeof draft.tls === 'object' && (
              <>
                <Field label={t('site.certFile')} htmlFor={`${id}-cert`}>
                  <input id={`${id}-cert`} type="text" className="mono" value={draft.tls.cert} onChange={(e) => set({ tls: { cert: e.target.value, key: (draft.tls as { key: string }).key } })} />
                </Field>
                <Field label={t('site.keyFile')} htmlFor={`${id}-key`}>
                  <input id={`${id}-key`} type="text" className="mono" value={draft.tls.key} onChange={(e) => set({ tls: { cert: (draft.tls as { cert: string }).cert, key: e.target.value } })} />
                </Field>
              </>
            )}
          </div>
          {tlsKind === 'acme' && <p className="small muted">{t('site.acmeHint')}</p>}
          {tlsKind !== 'none' && (
            <div className="grid-2" style={{ marginTop: 12 }}>
              <Field label={t('site.clientCa')} htmlFor={`${id}-cca`} hint={t('site.clientCaHint')}>
                <input
                  id={`${id}-cca`}
                  type="text"
                  className="mono"
                  list={`${id}-cas`}
                  placeholder="/etc/koru/staff-ca.pem"
                  value={draft.client_ca ?? ''}
                  onChange={(e) => {
                    // A koru authority brings its revocation list along.
                    const managed = authorities.data?.find((a) => a.ca_file === e.target.value)
                    const crl = managed && !(draft.client_crl ?? []).includes(managed.crl_file) ? [...clean(draft.client_crl), managed.crl_file] : draft.client_crl
                    set({ client_ca: e.target.value, client_crl: crl })
                  }}
                />
                <datalist id={`${id}-cas`}>
                  {authorities.data?.map((a) => (
                    <option key={a.dir} value={a.ca_file}>
                      {a.name}
                    </option>
                  ))}
                </datalist>
              </Field>
              {draft.client_ca && (
                <Field label={t('site.clientCrl')} htmlFor={`${id}-crl`} hint={t('site.clientCrlHint')}>
                  <LinesInput id={`${id}-crl`} rows={2} value={draft.client_crl ?? []} onChange={(v) => set({ client_crl: v })} />
                </Field>
              )}
            </div>
          )}
          <label className="check">
            <input type="checkbox" checked={draft.https_redirect ?? false} onChange={(e) => set({ https_redirect: e.target.checked || undefined })} />
            {t('site.httpsRedirect')}
          </label>
        </Section>

        <Section title={t('site.access')} sub={t('site.accessSub')}>
          <div className="grid-2">
            <Field label={t('site.methods')} htmlFor={`${id}-m`} hint={t('site.methodsHint')}>
              <LinesInput id={`${id}-m`} value={draft.allowed_methods ?? []} onChange={(v) => set({ allowed_methods: v })} placeholder={'GET\nPOST'} />
            </Field>
            <Field label={t('site.ipDeny')} htmlFor={`${id}-deny`} hint={t('site.ipHint')}>
              <LinesInput id={`${id}-deny`} value={draft.ip_deny ?? []} onChange={(v) => set({ ip_deny: v })} placeholder="203.0.113.0/24" />
            </Field>
            <Field label={t('site.ipAllow')} htmlFor={`${id}-allow`} hint={t('site.ipAllowHint')}>
              <LinesInput id={`${id}-allow`} value={draft.ip_allow ?? []} onChange={(v) => set({ ip_allow: v })} />
            </Field>
            <Field label={t('site.ipTrust')} htmlFor={`${id}-trust`} hint={t('site.ipTrustHint')}>
              <LinesInput id={`${id}-trust`} value={draft.ip_trust ?? []} onChange={(v) => set({ ip_trust: v })} />
            </Field>
          </div>
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!draft.rate_limit} onChange={(e) => set({ rate_limit: e.target.checked ? { requests: 300, window_secs: 60 } : undefined })} />
            {t('site.rateLimit')}
          </label>
          {draft.rate_limit && (
            <div className="grid-2">
              <Field label={t('site.rlRequests')} htmlFor={`${id}-rlr`}>
                <NumberInput id={`${id}-rlr`} min={1} value={draft.rate_limit.requests} onChange={(v) => set({ rate_limit: { ...draft.rate_limit!, requests: v ?? 0 } })} />
              </Field>
              <Field label={t('site.rlWindow')} htmlFor={`${id}-rlw`}>
                <NumberInput id={`${id}-rlw`} min={1} value={draft.rate_limit.window_secs} onChange={(v) => set({ rate_limit: { ...draft.rate_limit!, window_secs: v ?? 0 } })} />
              </Field>
            </div>
          )}
        </Section>

        <Section title={t('site.body')} sub={t('site.bodySub')}>
          <div className="grid-2">
            <Field label={t('site.bodyLimit')} htmlFor={`${id}-bl`}>
              <NumberInput id={`${id}-bl`} min={0} placeholder="1048576" value={draft.body_inspect_limit} onChange={(v) => set({ body_inspect_limit: v })} />
            </Field>
            <Field label={t('site.oversize')} htmlFor={`${id}-ov`}>
              <select id={`${id}-ov`} value={draft.oversize_body ?? 'pass'} onChange={(e) => set({ oversize_body: e.target.value as 'pass' | 'reject' })}>
                <option value="pass">{t('site.oversizePass')}</option>
                <option value="reject">{t('site.oversizeReject')}</option>
              </select>
            </Field>
            <Field label={t('site.bodyTimeout')} htmlFor={`${id}-bt`}>
              <NumberInput id={`${id}-bt`} min={1} placeholder="10" value={draft.body_timeout_secs} onChange={(v) => set({ body_timeout_secs: v })} />
            </Field>
          </div>
        </Section>

        <Section title={t('site.rules')} sub={t('site.rulesSub')}>
          <div className="list-editor">
            {rules.map((r, i) => {
              const upd = (patch: Partial<Rule>) => setRules(rules.map((x, j) => (j === i ? { ...x, ...patch } : x)))
              const conds = r.when ?? []
              const setConds = (c: Condition[]) => upd({ when: c })
              const rid = `${id}-r${i}`
              return (
                <div className="list-item" key={i}>
                  <div className="list-item-head">
                    <strong>{t('site.ruleN', { n: i + 1 })}</strong>
                    <span className="spacer" />
                    <button type="button" className="btn ghost icon-btn" aria-label={t('common.moveUp')} disabled={i === 0} onClick={() => setRules(move(rules, i, -1))}>
                      <ArrowUp size={16} aria-hidden />
                    </button>
                    <button type="button" className="btn ghost icon-btn" aria-label={t('common.moveDown')} disabled={i === rules.length - 1} onClick={() => setRules(move(rules, i, 1))}>
                      <ArrowDown size={16} aria-hidden />
                    </button>
                    <button type="button" className="btn ghost icon-btn" aria-label={t('common.remove')} onClick={() => setRules(rules.filter((_, j) => j !== i))}>
                      <Trash2 size={16} aria-hidden />
                    </button>
                  </div>
                  <div className="grid-2">
                    <Field label={t('site.ruleName')} htmlFor={`${rid}-n`}>
                      <input id={`${rid}-n`} type="text" value={r.name} onChange={(e) => upd({ name: e.target.value })} />
                    </Field>
                    <Field label={t('site.ruleAction')} htmlFor={`${rid}-a`}>
                      <select id={`${rid}-a`} value={r.action} onChange={(e) => upd({ action: e.target.value as Rule['action'] })}>
                        {(['block', 'allow', 'log'] as const).map((a) => (
                          <option key={a} value={a}>
                            {t(`site.action_${a}`)}
                          </option>
                        ))}
                      </select>
                    </Field>
                    {r.action === 'block' && (
                      <Field label={t('site.ruleStatus')} htmlFor={`${rid}-s`}>
                        <NumberInput id={`${rid}-s`} min={400} placeholder={String(draft.block_status ?? 403)} value={r.status} onChange={(v) => upd({ status: v })} />
                      </Field>
                    )}
                    <Field label={t('site.rulePath')} htmlFor={`${rid}-p`} hint={t('site.pathHint')}>
                      <input id={`${rid}-p`} type="text" className="mono" value={r.path ?? ''} onChange={(e) => upd({ path: e.target.value })} />
                    </Field>
                    <Field label={t('site.ruleMethods')} htmlFor={`${rid}-m`}>
                      <LinesInput id={`${rid}-m`} rows={2} value={r.methods ?? []} onChange={(v) => upd({ methods: v })} />
                    </Field>
                    <Field label={t('site.ruleIp')} htmlFor={`${rid}-ip`}>
                      <LinesInput id={`${rid}-ip`} rows={2} value={r.ip ?? []} onChange={(v) => upd({ ip: v })} />
                    </Field>
                    <Field label={t('site.ruleNotIp')} htmlFor={`${rid}-nip`}>
                      <LinesInput id={`${rid}-nip`} rows={2} value={r.not_ip ?? []} onChange={(v) => upd({ not_ip: v })} />
                    </Field>
                  </div>
                  <h3 style={{ margin: '14px 0 6px' }}>{t('site.conditions')}</h3>
                  {conds.length === 0 && <p className="small muted">{t('site.noConditions')}</p>}
                  {conds.map((c, k) => {
                    const test = testOf(c)
                    const cid = `${rid}-c${k}`
                    const updC = (next: Condition) => setConds(conds.map((x, j) => (j === k ? next : x)))
                    return (
                      <div className="row" key={k} style={{ marginBottom: 8, alignItems: 'end' }}>
                        <Field label={t('site.condField')} htmlFor={`${cid}-f`} hint={k === 0 ? t('site.fieldHint') : undefined}>
                          <input id={`${cid}-f`} type="text" className="mono" value={c.field} onChange={(e) => updC({ ...c, field: e.target.value })} placeholder="header:user-agent" />
                        </Field>
                        <Field label={t('site.condTest')} htmlFor={`${cid}-t`}>
                          <select
                            id={`${cid}-t`}
                            value={test}
                            onChange={(e) => {
                              const nt = e.target.value as Test
                              const value = test === 'exists' ? '' : (c[test] as string | undefined) ?? ''
                              updC({ field: c.field, not: c.not, [nt]: nt === 'exists' ? true : value })
                            }}
                          >
                            {TESTS.map((x) => (
                              <option key={x} value={x}>
                                {t(`site.test_${x}`)}
                              </option>
                            ))}
                          </select>
                        </Field>
                        {test !== 'exists' && (
                          <Field label={t('site.condValue')} htmlFor={`${cid}-v`}>
                            <input id={`${cid}-v`} type="text" className="mono" value={(c[test] as string) ?? ''} onChange={(e) => updC({ ...c, [test]: e.target.value })} />
                          </Field>
                        )}
                        <label className="check">
                          <input type="checkbox" checked={c.not ?? false} onChange={(e) => updC({ ...c, not: e.target.checked || undefined })} />
                          {t('site.condNot')}
                        </label>
                        <button type="button" className="btn ghost icon-btn" aria-label={t('common.remove')} onClick={() => setConds(conds.filter((_, j) => j !== k))}>
                          <Trash2 size={16} aria-hidden />
                        </button>
                      </div>
                    )
                  })}
                  <button type="button" className="btn small" onClick={() => setConds([...conds, { field: 'path', contains: '' }])}>
                    <Plus size={14} aria-hidden />
                    {t('site.addCondition')}
                  </button>
                </div>
              )
            })}
            <div>
              <button type="button" className="btn" onClick={() => setRules([...rules, { name: '', action: 'block' }])}>
                <Plus size={16} aria-hidden />
                {t('site.addRule')}
              </button>
            </div>
          </div>
        </Section>

        <Section title={t('site.exclusions')} sub={t('site.exclusionsSub')}>
          <div className="list-editor">
            {excl.map((e, i) => {
              const upd = (patch: Partial<Exclusion>) => setExcl(excl.map((x, j) => (j === i ? { ...x, ...patch } : x)))
              const eid = `${id}-e${i}`
              return (
                <div className="list-item" key={i}>
                  <div className="list-item-head">
                    <strong>{t('site.exclusionN', { n: i + 1 })}</strong>
                    <span className="spacer" />
                    <button type="button" className="btn ghost icon-btn" aria-label={t('common.remove')} onClick={() => setExcl(excl.filter((_, j) => j !== i))}>
                      <Trash2 size={16} aria-hidden />
                    </button>
                  </div>
                  <div className="grid-2">
                    <Field label={t('site.rulePath')} htmlFor={`${eid}-p`} hint={t('site.pathAnyHint')}>
                      <input id={`${eid}-p`} type="text" className="mono" value={e.path ?? ''} onChange={(ev) => upd({ path: ev.target.value })} />
                    </Field>
                    <Field label={t('site.exDetectors')} htmlFor={`${eid}-d`} hint={detectors.data ? t('site.known', { list: detectors.data.join(', ') }) : undefined}>
                      <LinesInput id={`${eid}-d`} rows={2} value={e.detectors ?? []} onChange={(v) => upd({ detectors: v })} />
                    </Field>
                    <Field label={t('site.exLocations')} htmlFor={`${eid}-l`} hint={t('site.locationsHint')}>
                      <LinesInput id={`${eid}-l`} rows={2} value={e.locations ?? []} onChange={(v) => upd({ locations: v })} />
                    </Field>
                  </div>
                </div>
              )
            })}
            <div>
              <button type="button" className="btn" onClick={() => setExcl([...excl, {}])}>
                <Plus size={16} aria-hidden />
                {t('site.addExclusion')}
              </button>
            </div>
          </div>
        </Section>
      </fieldset>

      {!ro && (
        <div className="savebar">
          {save.isError && (
            <div style={{ width: '100%' }}>
              <Notice kind="error">
                <p>{errorText(save.error)}</p>
                {conflict && (
                  <button
                    className="btn small"
                    onClick={() => {
                      setDraft(null)
                      save.reset()
                      void config.refetch()
                    }}
                  >
                    {t('site.reloadFile')}
                  </button>
                )}
              </Notice>
            </div>
          )}
          {save.isSuccess && (
            <div style={{ width: '100%' }}>
              <Notice kind={save.data.warnings.length ? 'warning' : 'success'}>
                <p>{save.data.changed ? t('site.saved') : t('site.unchanged')}</p>
                {save.data.warnings.map((w) => (
                  <p key={w}>{w}</p>
                ))}
              </Notice>
            </div>
          )}
          <label className="visually-hidden" htmlFor={`${id}-note`}>
            {t('config.note')}
          </label>
          <input id={`${id}-note`} type="text" placeholder={t('config.notePlaceholder')} value={note} onChange={(e) => setNote(e.target.value)} style={{ flex: '1 1 240px', width: 'auto' }} />
          <button className="btn primary" onClick={() => save.mutate()} disabled={save.isPending}>
            {save.isPending ? t('common.saving') : isNew ? t('site.create') : t('common.save')}
          </button>
          {!isNew && (
            <button className="btn danger" onClick={() => setConfirmDelete(true)}>
              <Trash2 size={16} aria-hidden />
              {t('site.delete')}
            </button>
          )}
        </div>
      )}

      <Dialog open={confirmDelete} onClose={() => setConfirmDelete(false)} title={t('site.deleteTitle')}>
        <p>{t('site.deleteBody', { site: (original.hosts ?? []).join(', ') })}</p>
        {remove.isError && <Notice kind="error">{errorText(remove.error)}</Notice>}
        <div className="actions">
          <button className="btn" onClick={() => setConfirmDelete(false)}>
            {t('common.cancel')}
          </button>
          <button className="btn danger" disabled={remove.isPending} onClick={() => remove.mutate()}>
            {t('site.delete')}
          </button>
        </div>
      </Dialog>
    </>
  )
}
