import { useEffect, useId, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Plus, Trash2, UserRound } from 'lucide-react'
import { ApiError, api, type BalancePolicy, type BasicAuth, type Challenge, type ChallengeMode, type Condition, type Exclusion, type Route, type Rule, type SiteConfig, type Test } from '../api'
import { KINDS, type Kind, challengeOf, forKind, kindOf, policyOf, retryCauses, retryText, tidy, upstreamCount, upstreamLines } from './siteModel'
import { Dialog, Field, HeadersInput, LinesInput, Notice, clean, errorText } from '../components/ui'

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

/** A section of the site editor: its heading above, then its settings as rows (see `.rows`). */
function Section({ title, sub, children }: { title: string; sub?: string; children: ReactNode }) {
  return (
    <section className="settings-section">
      <div className="settings-head">
        <div>
          <h2>{title}</h2>
          {sub && <p>{sub}</p>}
        </div>
      </div>
      <div className="settings-card rows">{children}</div>
    </section>
  )
}

function testOf(c: Condition): Test {
  return TESTS.find((k) => c[k] !== undefined) ?? 'contains'
}

/** Conditions on a request (a rule's, or a route's): field, test, value. */
function Conditions({ id, value, onChange, empty }: { id: string; value: Condition[]; onChange: (c: Condition[]) => void; empty?: string }) {
  const { t } = useTranslation()
  return (
    <>
      {value.length === 0 && <p className="small muted">{empty ?? t('site.noConditions')}</p>}
      {value.map((c, k) => {
        const test = testOf(c)
        const cid = `${id}-c${k}`
        const updC = (next: Condition) => onChange(value.map((x, j) => (j === k ? next : x)))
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
            <button type="button" className="btn ghost icon-btn" aria-label={t('common.remove')} onClick={() => onChange(value.filter((_, j) => j !== k))}>
              <Trash2 size={16} aria-hidden />
            </button>
          </div>
        )
      })}
      <button type="button" className="btn small" onClick={() => onChange([...value, { field: 'path', contains: '' }])}>
        <Plus size={14} aria-hidden />
        {t('site.addCondition')}
      </button>
    </>
  )
}

const REDIRECT_STATUSES = [301, 302, 303, 307, 308]

type Tab = 'general' | 'inspection' | 'access' | 'https' | 'forwarding' | 'routes'

/** Who may sign in: a list of users, and a form that adds one. */
function AuthEditor({ id, value, onChange }: { id: string; value: BasicAuth | undefined; onChange: (v: BasicAuth | undefined) => void }) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const users = value?.users ?? {}
  const add = useMutation({
    mutationFn: () => api.hashPassword(password),
    onSuccess: ({ hash }) => {
      onChange({ ...value, users: { ...users, [name.trim()]: hash } })
      setName('')
      setPassword('')
    },
  })
  return (
    <>
      <label className="check" style={{ marginTop: 12 }}>
        <input type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked ? { users: {} } : undefined)} />
        {t('site.basicAuth')}
      </label>
      {value && (
        <div className="stack" style={{ marginTop: 8 }}>
          {Object.keys(users).length === 0 ? (
            <p className="small muted">{t('site.authNoUsers')}</p>
          ) : (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
              {Object.keys(users).map((user) => (
                <li key={user} className="row" style={{ alignItems: 'center' }}>
                  <UserRound size={15} aria-hidden />
                  <span className="mono">{user}</span>
                  <button
                    type="button"
                    className="btn ghost icon-btn"
                    aria-label={t('site.authRemove', { user })}
                    onClick={() => onChange({ ...value, users: Object.fromEntries(Object.entries(users).filter(([u]) => u !== user)) })}
                  >
                    <Trash2 size={15} aria-hidden />
                  </button>
                </li>
              ))}
            </ul>
          )}
          {add.isError && <Notice kind="error">{errorText(add.error)}</Notice>}
          <div className="row" style={{ alignItems: 'end' }}>
            <Field label={t('site.authUser')} htmlFor={`${id}-au`}>
              <input id={`${id}-au`} type="text" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label={t('site.authPassword')} htmlFor={`${id}-ap`}>
              <input id={`${id}-ap`} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <button type="button" className="btn" disabled={add.isPending || !name.trim() || name.includes(':') || !password} onClick={() => add.mutate()}>
              <Plus size={16} aria-hidden />
              {t('site.authAdd')}
            </button>
          </div>
          <Field label={t('site.authRealm')} htmlFor={`${id}-ar`} hint={t('site.authRealmHint')}>
            <input id={`${id}-ar`} type="text" placeholder="Restricted" value={value.realm ?? ''} onChange={(e) => onChange({ ...value, realm: e.target.value })} />
          </Field>
        </div>
      )}
    </>
  )
}

/** `retry.on` as one text field: what is typed stays as typed until it is left. */
function RetryCauses({ id, value, onChange }: { id: string; value: (number | string)[]; onChange: (on: (number | string)[]) => void }) {
  const [text, setText] = useState(retryText(value))
  return <input id={id} type="text" className="mono" placeholder="502, 503, 504, timeout" value={text} onChange={(e) => { setText(e.target.value); onChange(retryCauses(e.target.value)) }} />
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
  const status = useQuery({ queryKey: ['status'], queryFn: api.status })
  const original = isNew ? NEW_SITE : config.data?.parsed?.site?.[index]
  const [draft, setDraft] = useState<SiteConfig | null>(null)
  const [note, setNote] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  // Bumped when routes are moved or removed, so their inputs are rebuilt in place.
  const [routesEpoch, setRoutesEpoch] = useState(0)
  const [tab, setTab] = useState<Tab>('general')
  const [chosenKind, setKind] = useState<Kind | null>(null)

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
      const site = tidy(forKind(draft, chosenKind ?? kindOf(draft)))
      return isNew ? api.addSite(site, config.data.version, note || undefined) : api.saveSite(index, site, config.data.version, note || undefined)
    },
    onSuccess: (saved) => {
      done()
      if (isNew && saved.changed) navigate(`/sites/${config.data?.parsed?.site?.length ?? 0}`, { replace: true })
      setNote('')
    },
  })
  const purge = useMutation({ mutationFn: () => api.purgeCache(original?.hosts?.[0] ?? '') })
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
  const geoip = status.data?.geoip ?? false
  const kind = chosenKind ?? kindOf(draft)
  const tabs: { key: Tab; label: string; count: number }[] = [
    { key: 'general', label: t('site.basics'), count: 0 },
    { key: 'inspection', label: t('site.inspection'), count: (draft.rule?.length ?? 0) + (draft.exclude?.length ?? 0) },
    { key: 'access', label: t('site.access'), count: 0 },
    { key: 'https', label: t('site.tls'), count: 0 },
    ...(kind === 'redirect' ? [] : [{ key: 'forwarding' as Tab, label: t('site.forwarding'), count: 0 }, { key: 'routes' as Tab, label: t('site.routes'), count: draft.route?.length ?? 0 }]),
  ]
  const set = (patch: Partial<SiteConfig>) => setDraft({ ...draft, ...patch })
  const rules = draft.rule ?? []
  const setRules = (r: Rule[]) => set({ rule: r })
  const routes = draft.route ?? []
  const setRoutes = (r: Route[], reordered = false) => {
    set({ route: r })
    if (reordered) setRoutesEpoch(routesEpoch + 1)
  }
  const check = draft.health_check
  const excl = draft.exclude ?? []
  const setExcl = (e: Exclusion[]) => set({ exclude: e })
  const tlsKind = draft.tls === undefined ? 'none' : draft.tls === 'acme' || draft.tls === 'on-demand' ? draft.tls : 'files'
  const conflict = save.error instanceof ApiError && save.error.status === 409
  const title = isNew ? t('site.newTitle') : (original.hosts ?? []).join(', ')

  const move = <T,>(list: T[], i: number, by: number): T[] => {
    const next = [...list]
    const [item] = next.splice(i, 1)
    next.splice(i + by, 0, item)
    return next
  }

  return (
    <div className="settings">
      <div className="page-head">
        <div>
          <p>
            <Link to="/sites">{t('nav.sites')}</Link>
          </p>
          <h1>{title}</h1>
        </div>
      </div>
      {ro && <Notice kind="warning">{t('config.readOnly')}</Notice>}

      <fieldset disabled={ro} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
        <div className="tabs sticky" role="tablist" aria-label={t('site.sections')}>
          {tabs.map((x) => (
            <button key={x.key} type="button" role="tab" id={`${id}-tab-${x.key}`} aria-selected={tab === x.key} aria-controls={`${id}-panel-${x.key}`} className="tab" onClick={() => setTab(x.key)}>
              {x.label}
              {x.count > 0 && <span className="tab-count">{x.count}</span>}
            </button>
          ))}
        </div>

        <div role="tabpanel" id={`${id}-panel-general`} aria-labelledby={`${id}-tab-general`} hidden={tab !== 'general'} className="stack">
        <Section title={t('site.basics')} sub={t('site.basicsSub')}>
          <div className="grid-2">
            <Field label={t('sites.hosts')} htmlFor={`${id}-hosts`} hint={t('site.hostsHint')}>
              <LinesInput id={`${id}-hosts`} value={draft.hosts ?? []} onChange={(v) => set({ hosts: v })} placeholder="example.com" />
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
          </div>
          <fieldset className="choice" disabled={ro}>
            <legend>{t('site.kind')}</legend>
            {KINDS.map((k) => (
              <label key={k} className={`choice-card${kind === k ? ' selected' : ''}`}>
                <input type="radio" name={`${id}-kind`} checked={kind === k} onChange={() => setKind(k)} />
                <span>
                  <strong>{t(`site.kind_${k}`)}</strong>
                  <span className="small muted">{t(`site.kind_${k}_hint`)}</span>
                </span>
              </label>
            ))}
          </fieldset>
          <div className="grid-2">
            {kind === 'proxy' && (
            <Field label={t('sites.upstreams')} htmlFor={`${id}-up`} hint={t('site.upstreamsHint')}>
              <LinesInput id={`${id}-up`} value={upstreamLines(draft.upstreams)} onChange={(v) => set({ upstreams: v })} placeholder="http://127.0.0.1:3000" />
            </Field>
            )}
            {kind === 'proxy' && upstreamCount(draft.upstreams) > 1 && (
            <Field label={t('site.balance')} htmlFor={`${id}-bal`} hint={t(`site.balanceHint_${policyOf(draft)}`)}>
              <select id={`${id}-bal`} value={policyOf(draft)} onChange={(e) => set({ balance: e.target.value as BalancePolicy })}>
                {(['round_robin', 'least_connections', 'random', 'first', 'client_ip', 'cookie'] as const).map((p) => (
                  <option key={p} value={p}>
                    {t(`site.balance_${p}`)}
                  </option>
                ))}
              </select>
            </Field>
            )}
            {kind === 'files' && (
              <>
            <Field label={t('site.root')} htmlFor={`${id}-root`} hint={t('site.rootHint')}>
              <input id={`${id}-root`} type="text" className="mono" placeholder="/var/www/site" value={draft.root ?? ''} onChange={(e) => set({ root: e.target.value })} />
            </Field>
              <Field label={t('site.fallback')} htmlFor={`${id}-fb`} hint={t('site.fallbackHint')}>
                <input id={`${id}-fb`} type="text" className="mono" placeholder="/index.html" value={draft.fallback ?? ''} onChange={(e) => set({ fallback: e.target.value })} />
              </Field>
              </>
            )}
            {kind !== 'redirect' && (
              <Field label={t('site.substitute')} htmlFor={`${id}-sub`} hint={t(kind === 'proxy' ? 'site.substituteProxyHint' : 'site.substituteHint')}>
                <HeadersInput id={`${id}-sub`} value={draft.substitute} onChange={(v) => set({ substitute: v })} placeholder={kind === 'proxy' ? 'http://internal.example: https://example.com' : '__CSP_NONCE__: {nonce}'} />
                <label className="check" style={{ marginTop: 6 }}>
                  <input type="checkbox" checked={draft.substitute_all ?? false} onChange={(e) => set({ substitute_all: e.target.checked || undefined })} />
                  {t('site.substituteAll')}
                </label>
              </Field>
            )}
            {kind === 'redirect' && (
              <>
            <Field label={t('site.redirect')} htmlFor={`${id}-rd`} hint={t('site.redirectHint')}>
              <input id={`${id}-rd`} type="text" className="mono" placeholder="https://example.com{uri}" value={draft.redirect ?? ''} onChange={(e) => set({ redirect: e.target.value })} />
            </Field>
              <Field label={t('site.redirectStatus')} htmlFor={`${id}-rs`}>
                <select id={`${id}-rs`} value={draft.redirect_status ?? 302} onChange={(e) => set({ redirect_status: Number(e.target.value) })}>
                  {REDIRECT_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {t(`site.status_${s}`)}
                    </option>
                  ))}
                </select>
              </Field>
              </>
            )}
          </div>
        </Section>
        </div>

        <div role="tabpanel" id={`${id}-panel-inspection`} aria-labelledby={`${id}-tab-inspection`} hidden={tab !== 'inspection'} className="stack">
        <Section title={t('site.inspection')} sub={t('site.inspectionSub')}>
          <div className="grid-2">
            <Field label={t('site.threshold')} htmlFor={`${id}-th`} hint={t('site.thresholdHint')}>
              <NumberInput id={`${id}-th`} min={1} placeholder="5" value={draft.threshold} onChange={(v) => set({ threshold: v })} />
            </Field>
            <Field label={t('site.blockStatus')} htmlFor={`${id}-bs`}>
              <NumberInput id={`${id}-bs`} min={400} placeholder="403" value={draft.block_status} onChange={(v) => set({ block_status: v })} />
            </Field>
            <Field label={t('site.blockContact')} htmlFor={`${id}-bc`} hint={t('site.blockContactHint')}>
              <input id={`${id}-bc`} type="text" autoComplete="off" placeholder="security@example.com" value={draft.block_contact ?? ''} onChange={(e) => set({ block_contact: e.target.value.trim() === '' ? undefined : e.target.value })} />
            </Field>
            <Field label={t('site.onError')} htmlFor={`${id}-oe`} hint={t('site.onErrorHint')}>
              <select id={`${id}-oe`} value={draft.on_error ?? 'pass'} onChange={(e) => set({ on_error: e.target.value as 'pass' | 'block' })}>
                <option value="pass">{t('site.pass')}</option>
                <option value="block">{t('site.block')}</option>
              </select>
            </Field>
            <Field label={t('site.capture')} htmlFor={`${id}-cap`} hint={t('site.captureHint')}>
              <select
                id={`${id}-cap`}
                value={typeof draft.capture === 'object' ? (draft.capture.when ?? 'detected') : (draft.capture ?? 'off')}
                onChange={(e) => {
                  const when = e.target.value as 'off' | 'detected'
                  // A table keeps its other settings.
                  if (typeof draft.capture === 'object') set({ capture: { ...draft.capture, when } })
                  else set({ capture: when === 'off' ? undefined : when })
                }}
              >
                <option value="off">{t('site.captureOff')}</option>
                <option value="detected">{t('site.captureDetected')}</option>
              </select>
            </Field>
          </div>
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
                    {(geoip || r.country?.length || r.not_country?.length) && (
                      <>
                        <Field label={t('site.ruleCountry')} htmlFor={`${rid}-co`} hint={t('site.countryHint')}>
                          <LinesInput id={`${rid}-co`} rows={2} value={r.country ?? []} onChange={(v) => upd({ country: v })} />
                        </Field>
                        <Field label={t('site.ruleNotCountry')} htmlFor={`${rid}-nco`}>
                          <LinesInput id={`${rid}-nco`} rows={2} value={r.not_country ?? []} onChange={(v) => upd({ not_country: v })} />
                        </Field>
                      </>
                    )}
                  </div>
                  <h3 style={{ margin: '14px 0 6px' }}>{t('site.conditions')}</h3>
                  <Conditions id={rid} value={conds} onChange={setConds} />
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
        </div>

        <div role="tabpanel" id={`${id}-panel-access`} aria-labelledby={`${id}-tab-access`} hidden={tab !== 'access'} className="stack">
        <Section title={t('site.access')} sub={t('site.accessSub')}>
          <div className="grid-2">
            <Field label={t('site.methods')} htmlFor={`${id}-m`} hint={t('site.methodsHint')}>
              <LinesInput id={`${id}-m`} value={draft.allowed_methods ?? []} onChange={(v) => set({ allowed_methods: v })} placeholder={'GET\nPOST'} />
            </Field>
            <Field label={t('site.ipDeny')} htmlFor={`${id}-deny`} hint={t('site.ipDenyHint')}>
              <LinesInput id={`${id}-deny`} value={draft.ip_deny ?? []} onChange={(v) => set({ ip_deny: v })} placeholder="203.0.113.0/24" />
            </Field>
            <Field label={t('site.ipAllow')} htmlFor={`${id}-allow`} hint={t('site.ipAllowHint')}>
              <LinesInput id={`${id}-allow`} value={draft.ip_allow ?? []} onChange={(v) => set({ ip_allow: v })} />
            </Field>
            <Field label={t('site.ipTrust')} htmlFor={`${id}-trust`} hint={t('site.ipTrustHint')}>
              <LinesInput id={`${id}-trust`} value={draft.ip_trust ?? []} onChange={(v) => set({ ip_trust: v })} />
            </Field>
            {(geoip || draft.country_deny?.length || draft.country_allow?.length) && (
              <>
                <Field label={t('site.countryDeny')} htmlFor={`${id}-cd`} hint={t('site.countryHint')}>
                  <LinesInput id={`${id}-cd`} value={draft.country_deny ?? []} onChange={(v) => set({ country_deny: v })} placeholder="RU" />
                </Field>
                <Field label={t('site.countryAllow')} htmlFor={`${id}-ca`} hint={t('site.countryAllowHint')}>
                  <LinesInput id={`${id}-ca`} value={draft.country_allow ?? []} onChange={(v) => set({ country_allow: v })} />
                </Field>
              </>
            )}
          </div>
          {!geoip && <p className="small muted">{t('site.countryNeedsDb')}</p>}
          {Array.isArray(draft.rate_limit) ? (
            <p className="small muted" style={{ marginTop: 12 }}>
              {t('site.rateLimitList', { count: draft.rate_limit.length })}
            </p>
          ) : (
            <>
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!draft.rate_limit} onChange={(e) => set({ rate_limit: e.target.checked ? { requests: 300, window_secs: 60 } : undefined })} />
            {t('site.rateLimit')}
          </label>
          {draft.rate_limit && (() => {
            const limit = draft.rate_limit
            return (
            <div className="grid-2">
              <Field label={t('site.rlRequests')} htmlFor={`${id}-rlr`}>
                <NumberInput id={`${id}-rlr`} min={1} value={limit.requests} onChange={(v) => set({ rate_limit: { ...limit, requests: v ?? 0 } })} />
              </Field>
              <Field label={t('site.rlWindow')} htmlFor={`${id}-rlw`}>
                <NumberInput id={`${id}-rlw`} min={1} value={limit.window_secs} onChange={(v) => set({ rate_limit: { ...limit, window_secs: v ?? 0 } })} />
              </Field>
              <Field label={t('site.rlBurst')} htmlFor={`${id}-rlb`} hint={t('site.rlBurstHint')}>
                <NumberInput id={`${id}-rlb`} min={1} value={limit.burst} onChange={(v) => set({ rate_limit: { ...limit, burst: v } })} />
              </Field>
              <Field label={t('site.rlZone')} htmlFor={`${id}-rlz`} hint={t('site.rlZoneHint')}>
                <input id={`${id}-rlz`} type="text" autoComplete="off" spellCheck={false} value={limit.zone ?? ''} onChange={(e) => set({ rate_limit: { ...limit, zone: e.target.value.trim() === '' ? undefined : e.target.value } })} />
              </Field>
              <Field label={t('site.rlKey')} htmlFor={`${id}-rlk`} hint={t('site.rlKeyHint')}>
                <input id={`${id}-rlk`} type="text" className="mono" autoComplete="off" spellCheck={false} placeholder="client" value={limit.key ?? ''} onChange={(e) => set({ rate_limit: { ...limit, key: e.target.value.trim() === '' || e.target.value.trim() === 'client' ? undefined : e.target.value.trim() } })} />
              </Field>
            </div>
            )
          })()}
            </>
          )}
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!draft.ban} onChange={(e) => set({ ban: e.target.checked ? { after: 20, within_secs: 60, for_secs: 600 } : undefined })} />
            {t('site.ban')}
          </label>
          {draft.ban && (
            <>
              <p className="small muted">{t('site.banHint')}</p>
              <div className="grid-2">
                <Field label={t('site.banAfter')} htmlFor={`${id}-bna`}>
                  <NumberInput id={`${id}-bna`} min={1} value={draft.ban.after} onChange={(v) => set({ ban: { ...draft.ban!, after: v ?? 0 } })} />
                </Field>
                <Field label={t('site.banWithin')} htmlFor={`${id}-bnw`}>
                  <NumberInput id={`${id}-bnw`} min={1} placeholder="60" value={draft.ban.within_secs} onChange={(v) => set({ ban: { ...draft.ban!, within_secs: v } })} />
                </Field>
                <Field label={t('site.banFor')} htmlFor={`${id}-bnf`}>
                  <NumberInput id={`${id}-bnf`} min={1} placeholder="600" value={draft.ban.for_secs} onChange={(v) => set({ ban: { ...draft.ban!, for_secs: v } })} />
                </Field>
              </div>
            </>
          )}
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!draft.trap} onChange={(e) => set({ trap: e.target.checked ? { common: true } : undefined })} />
            {t('site.trap')}
          </label>
          {draft.trap && (
            <>
              <p className="small muted">{t('site.trapHint')}</p>
              <label className="check">
                <input type="checkbox" checked={draft.trap.common !== undefined && draft.trap.common !== false} onChange={(e) => set({ trap: { ...draft.trap!, common: e.target.checked ? true : undefined } })} />
                {t('site.trapCommon')}
              </label>
              <div className="grid-2">
                <Field label={t('site.trapPaths')} htmlFor={`${id}-trp`} hint={t('site.trapPathsHint')}>
                  <LinesInput id={`${id}-trp`} rows={3} value={draft.trap.paths ?? []} onChange={(v) => set({ trap: { ...draft.trap!, paths: v.length ? v : undefined } })} placeholder="/api/internal/*" />
                </Field>
                <Field label={t('site.trapBait')} htmlFor={`${id}-trb`} hint={t('site.trapBaitHint')}>
                  <LinesInput id={`${id}-trb`} rows={3} value={draft.trap.bait ?? []} onChange={(v) => set({ trap: { ...draft.trap!, bait: v.length ? v : undefined } })} placeholder="/api/v1/keys" />
                </Field>
              </div>
            </>
          )}
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!draft.maze} onChange={(e) => set({ maze: e.target.checked ? { show: 'suspects' } : undefined })} />
            {t('site.maze')}
          </label>
          {draft.maze && (
            <>
              <p className="small muted">{t('site.mazeHint')}</p>
              <div className="grid-2">
                <Field label={t('site.mazeShow')} htmlFor={`${id}-mzs`} hint={t(`site.mazeShowHint_${draft.maze.show ?? 'suspects'}`)}>
                  <select id={`${id}-mzs`} value={draft.maze.show ?? 'suspects'} onChange={(e) => set({ maze: { ...draft.maze!, show: e.target.value as 'suspects' | 'everyone' } })}>
                    <option value="suspects">{t('site.mazeShow_suspects')}</option>
                    <option value="everyone">{t('site.mazeShow_everyone')}</option>
                  </select>
                </Field>
                <Field label={t('site.mazeDepth')} htmlFor={`${id}-mzd`}>
                  <NumberInput id={`${id}-mzd`} min={1} placeholder="4" value={draft.maze.depth} onChange={(v) => set({ maze: { ...draft.maze!, depth: v } })} />
                </Field>
              </div>
              <label className="check">
                <input type="checkbox" checked={draft.maze.robots !== false} onChange={(e) => set({ maze: { ...draft.maze!, robots: e.target.checked ? undefined : false } })} />
                {t('site.mazeRobots')}
              </label>
              <label className="check">
                <input type="checkbox" checked={!!draft.maze.ban} onChange={(e) => set({ maze: { ...draft.maze!, ban: e.target.checked ? true : undefined } })} />
                {t('site.mazeBan')}
              </label>
            </>
          )}
        </Section>

        <Section title={t('site.challenge')} sub={t('site.challengeSub')}>
          {(() => {
            const c = challengeOf(draft)
            const setC = (patch: Challenge) => set({ challenge: { ...c, ...patch } })
            const mode = c.mode ?? 'off'
            return (
              <>
                <div className="grid-2">
                  <Field label={t('site.challengeMode')} htmlFor={`${id}-ch-mode`} hint={t(`site.challengeHint_${mode}`)}>
                    <select id={`${id}-ch-mode`} value={mode} onChange={(e) => setC({ mode: e.target.value as ChallengeMode })}>
                      {(['off', 'suspicious', 'always'] as const).map((m) => (
                        <option key={m} value={m}>
                          {t(`site.challenge_${m}`)}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label={t('site.challengeKind')} htmlFor={`${id}-ch-kind`} hint={t(`site.challengeKindHint_${c.kind ?? 'pow'}`)}>
                    <select id={`${id}-ch-kind`} value={c.kind ?? 'pow'} onChange={(e) => setC({ kind: e.target.value as 'pow' | 'js' })}>
                      <option value="pow">{t('site.challengeKind_pow')}</option>
                      <option value="js">{t('site.challengeKind_js')}</option>
                    </select>
                  </Field>
                  {(c.kind ?? 'pow') === 'pow' && (
                    <Field label={t('site.challengeDifficulty')} htmlFor={`${id}-ch-diff`} hint={t('site.challengeDifficultyHint')}>
                      <input id={`${id}-ch-diff`} type="number" min={1} max={24} placeholder="16" value={c.difficulty ?? ''} onChange={(e) => setC({ difficulty: e.target.value === '' ? undefined : Number(e.target.value) })} />
                    </Field>
                  )}
                  <Field label={t('site.challengeRate')} htmlFor={`${id}-ch-rate`} hint={t('site.challengeRateHint')}>
                    <input id={`${id}-ch-rate`} type="number" min={0} placeholder="120" value={c.suspect_rate ?? ''} onChange={(e) => setC({ suspect_rate: e.target.value === '' ? undefined : Number(e.target.value) })} />
                  </Field>
                  <Field label={t('site.challengeJa4')} htmlFor={`${id}-ch-ja4`} hint={t('site.challengeJa4Hint')}>
                    <LinesInput id={`${id}-ch-ja4`} rows={2} value={c.suspect_ja4 ?? []} onChange={(v) => setC({ suspect_ja4: v })} placeholder="t13d1715h2_5b57614c22b0_3d5424432f57" />
                  </Field>
                </div>
                <label className="check" style={{ marginTop: 12 }}>
                  <input type="checkbox" checked={c.allow_crawlers !== false} onChange={(e) => setC({ allow_crawlers: e.target.checked ? undefined : false })} />
                  {t('site.challengeCrawlers')}
                </label>
              </>
            )
          })()}
        </Section>

        <Section title={t('site.signIn')} sub={t('site.signInSub')}>
          <AuthEditor id={`${id}-auth`} value={draft.basic_auth} onChange={(v) => set({ basic_auth: v })} />
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!draft.forward_auth} onChange={(e) => set({ forward_auth: e.target.checked ? { url: '' } : undefined })} />
            {t('site.forwardAuth')}
          </label>
          {draft.forward_auth && (
            <div className="grid-2">
              <Field label={t('site.gateUrl')} htmlFor={`${id}-gu`} hint={t('site.gateUrlHint')}>
                <input id={`${id}-gu`} type="text" className="mono" placeholder="http://auth:9091/check" value={draft.forward_auth.url} onChange={(e) => set({ forward_auth: { ...draft.forward_auth!, url: e.target.value } })} />
              </Field>
              <Field label={t('site.gateHeaders')} htmlFor={`${id}-gh`} hint={t('site.gateHeadersHint')}>
                <LinesInput id={`${id}-gh`} value={draft.forward_auth.copy_headers ?? []} onChange={(v) => set({ forward_auth: { ...draft.forward_auth!, copy_headers: v } })} placeholder={'Remote-User\nRemote-Groups'} />
              </Field>
              <Field label={t('site.gateTimeout')} htmlFor={`${id}-gt`}>
                <NumberInput id={`${id}-gt`} min={1} placeholder="5" value={draft.forward_auth.timeout_secs} onChange={(v) => set({ forward_auth: { ...draft.forward_auth!, timeout_secs: v } })} />
              </Field>
            </div>
          )}
        </Section>
        </div>

        <div role="tabpanel" id={`${id}-panel-https`} aria-labelledby={`${id}-tab-https`} hidden={tab !== 'https'} className="stack">
        <Section title={t('site.tls')} sub={t('site.tlsSub')}>
          <div className="grid-2">
            <Field label={t('site.certificate')} htmlFor={`${id}-tls`}>
              <select
                id={`${id}-tls`}
                value={tlsKind}
                onChange={(e) => {
                  const v = e.target.value
                  set({ tls: v === 'none' ? undefined : v === 'acme' || v === 'on-demand' ? v : { cert: '', key: '' } })
                }}
              >
                <option value="none">{t('sites.tlsNone')}</option>
                <option value="acme">{t('sites.tlsAcme')}</option>
                <option value="on-demand">{t('sites.tlsOnDemand')}</option>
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
          {tlsKind === 'on-demand' && <p className="small muted">{t('site.onDemandHint')}</p>}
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
        </div>

        <div role="tabpanel" id={`${id}-panel-forwarding`} aria-labelledby={`${id}-tab-forwarding`} hidden={tab !== 'forwarding'} className="stack">
        <Section title={t('site.forwarding')} sub={t('site.forwardingSub')}>
          <div className="grid-2">
            {kind === 'proxy' && (
              <>
            <Field label={t('site.connectTimeout')} htmlFor={`${id}-ct`}>
              <NumberInput id={`${id}-ct`} min={1} placeholder="5" value={draft.connect_timeout_secs} onChange={(v) => set({ connect_timeout_secs: v })} />
            </Field>
            <Field label={t('site.readTimeout')} htmlFor={`${id}-rt`} hint={t('site.readTimeoutHint')}>
              <NumberInput id={`${id}-rt`} min={0} value={draft.read_timeout_secs} onChange={(v) => set({ read_timeout_secs: v })} />
            </Field>
            <Field label={t('site.writeTimeout')} htmlFor={`${id}-wt`}>
              <NumberInput id={`${id}-wt`} min={0} value={draft.write_timeout_secs} onChange={(v) => set({ write_timeout_secs: v })} />
            </Field>
            <Field label={t('site.maxBody')} htmlFor={`${id}-mb`} hint={t('site.maxBodyHint')}>
              <input id={`${id}-mb`} type="text" placeholder="10MB" value={draft.max_body_size ?? ''} onChange={(e) => set({ max_body_size: e.target.value })} />
            </Field>
            <Field label={t('site.requestHeaders')} htmlFor={`${id}-qh`} hint={t('site.headersHint')}>
              <HeadersInput id={`${id}-qh`} value={draft.request_headers} onChange={(v) => set({ request_headers: v })} placeholder="X-Env: production" />
            </Field>
              </>
            )}
            <Field label={t('site.responseHeaders')} htmlFor={`${id}-sh`} hint={t('site.headersHint')}>
              <HeadersInput id={`${id}-sh`} value={draft.response_headers} onChange={(v) => set({ response_headers: v })} placeholder={'Strict-Transport-Security: max-age=31536000\nServer:'} />
            </Field>
            <Field label={t('site.errorPages')} htmlFor={`${id}-ep`} hint={t('site.errorPagesHint')}>
              <HeadersInput id={`${id}-ep`} value={draft.error_pages} onChange={(v) => set({ error_pages: v })} placeholder={'403: /etc/koru/pages/blocked.html\n502: /etc/koru/pages/down.html'} />
            </Field>
          </div>
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={draft.compress ?? false} onChange={(e) => set({ compress: e.target.checked || undefined })} />
            {t('site.compress')}
          </label>
          {kind === 'proxy' && (
            <div className="row" style={{ marginTop: 12, alignItems: 'center' }}>
              <label className="check">
                <input type="checkbox" checked={draft.cache ?? false} onChange={(e) => set({ cache: e.target.checked || undefined })} />
                {t('site.cache')}
              </label>
              {original?.cache && !isNew && (
                <button type="button" className="btn small" disabled={purge.isPending} onClick={() => purge.mutate()}>
                  {purge.isSuccess ? t('site.cachePurged') : t('site.cachePurge')}
                </button>
              )}
            </div>
          )}
          {kind === 'proxy' && <p className="small muted">{t('site.cacheHint')}</p>}
          {kind === 'files' && (
            <>
              <label className="check" style={{ marginTop: 12 }}>
                <input type="checkbox" checked={draft.precompressed ?? false} onChange={(e) => set({ precompressed: e.target.checked || undefined })} />
                {t('site.precompressed')}
              </label>
              <label className="check" style={{ marginTop: 12 }}>
                <input type="checkbox" checked={draft.browse ?? false} onChange={(e) => set({ browse: e.target.checked || undefined })} />
                {t('site.browse')}
              </label>
            </>
          )}
          {kind === 'proxy' && (
            <>
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={draft.upstream_tls_verify === false} onChange={(e) => set({ upstream_tls_verify: e.target.checked ? false : undefined })} />
            {t('site.upstreamNoVerify')}
          </label>
          {upstreamCount(draft.upstreams) > 1 && (
            <>
              <label className="check" style={{ marginTop: 12 }}>
                <input type="checkbox" checked={!!draft.retry} onChange={(e) => set({ retry: e.target.checked ? { on: [502, 503, 504] } : undefined })} />
                {t('site.retry')}
              </label>
              {draft.retry && (
                <div className="grid-2">
                  <Field label={t('site.retryOn')} htmlFor={`${id}-rto`} hint={t('site.retryOnHint')}>
                    <RetryCauses id={`${id}-rto`} value={draft.retry.on} onChange={(on) => set({ retry: { ...draft.retry!, on } })} />
                  </Field>
                  <label className="check">
                    <input type="checkbox" checked={!!draft.retry.non_idempotent} onChange={(e) => set({ retry: { ...draft.retry!, non_idempotent: e.target.checked || undefined } })} />
                    {t('site.retryAny')}
                  </label>
                </div>
              )}
            </>
          )}
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={!!check} onChange={(e) => set({ health_check: e.target.checked ? { path: '/' } : undefined })} />
            {t('site.healthCheck')}
          </label>
          {check && (
            <div className="grid-2">
              <Field label={t('site.hcPath')} htmlFor={`${id}-hp`} hint={t('site.hcPathHint')}>
                <input id={`${id}-hp`} type="text" className="mono" placeholder="/healthz" value={check.path} onChange={(e) => set({ health_check: { ...check, path: e.target.value } })} />
              </Field>
              <Field label={t('site.hcInterval')} htmlFor={`${id}-hi`}>
                <NumberInput id={`${id}-hi`} min={1} placeholder="10" value={check.interval_secs} onChange={(v) => set({ health_check: { ...check, interval_secs: v } })} />
              </Field>
              <Field label={t('site.hcTimeout')} htmlFor={`${id}-ht`}>
                <NumberInput id={`${id}-ht`} min={1} placeholder="3" value={check.timeout_secs} onChange={(v) => set({ health_check: { ...check, timeout_secs: v } })} />
              </Field>
              <Field label={t('site.hcUnhealthyAfter')} htmlFor={`${id}-hu`}>
                <NumberInput id={`${id}-hu`} min={1} placeholder="2" value={check.unhealthy_after} onChange={(v) => set({ health_check: { ...check, unhealthy_after: v } })} />
              </Field>
              <Field label={t('site.hcHealthyAfter')} htmlFor={`${id}-hh`}>
                <NumberInput id={`${id}-hh`} min={1} placeholder="1" value={check.healthy_after} onChange={(v) => set({ health_check: { ...check, healthy_after: v } })} />
              </Field>
            </div>
          )}
            </>
          )}
        </Section>
        </div>

        <div role="tabpanel" id={`${id}-panel-routes`} aria-labelledby={`${id}-tab-routes`} hidden={tab !== 'routes'} className="stack">
        <Section title={t('site.routes')} sub={t('site.routesSub')}>
          <div className="list-editor">
            {routes.map((r, i) => {
              const upd = (patch: Partial<Route>) => setRoutes(routes.map((x, j) => (j === i ? { ...x, ...patch } : x)))
              const rid = `${id}-rt${i}`
              return (
                <div className="list-item" key={`${routesEpoch}-${i}`}>
                  <div className="list-item-head">
                    <strong>{t('site.routeN', { n: i + 1 })}</strong>
                    <span className="spacer" />
                    <button type="button" className="btn ghost icon-btn" aria-label={t('common.moveUp')} disabled={i === 0} onClick={() => setRoutes(move(routes, i, -1), true)}>
                      <ArrowUp size={16} aria-hidden />
                    </button>
                    <button type="button" className="btn ghost icon-btn" aria-label={t('common.moveDown')} disabled={i === routes.length - 1} onClick={() => setRoutes(move(routes, i, 1), true)}>
                      <ArrowDown size={16} aria-hidden />
                    </button>
                    <button
                      type="button"
                      className="btn ghost icon-btn"
                      aria-label={t('common.remove')}
                      onClick={() =>
                        setRoutes(
                          routes.filter((_, j) => j !== i),
                          true,
                        )
                      }
                    >
                      <Trash2 size={16} aria-hidden />
                    </button>
                  </div>
                  <div className="grid-2">
                    <Field label={t('site.routePath')} htmlFor={`${rid}-p`} hint={t('site.routePathHint')}>
                      <input id={`${rid}-p`} type="text" className="mono" placeholder="/api/*" value={r.path ?? ''} disabled={!!r.path_regex} onChange={(e) => upd({ path: e.target.value })} />
                    </Field>
                    <Field label={t('site.routeRegex')} htmlFor={`${rid}-re`} hint={t('site.routeRegexHint')}>
                      <input
                        id={`${rid}-re`}
                        type="text"
                        className="mono"
                        spellCheck={false}
                        placeholder="^/api/v[0-9]+/files/[^/]+/ws$"
                        value={r.path_regex ?? ''}
                        onChange={(e) => upd(e.target.value === '' ? { path_regex: undefined } : { path_regex: e.target.value, path: '' })}
                      />
                    </Field>
                    <Field label={t('site.routeMethods')} htmlFor={`${rid}-me`} hint={t('site.routeMethodsHint')}>
                      <input
                        id={`${rid}-me`}
                        type="text"
                        className="mono"
                        spellCheck={false}
                        placeholder="POST PUT"
                        value={(r.methods ?? []).join(' ')}
                        onChange={(e) => upd({ methods: e.target.value.split(/[\s,]+/).filter(Boolean).map((m) => m.toUpperCase()) })}
                      />
                    </Field>
                    <Field label={t('site.routeMode')} htmlFor={`${rid}-mo`} hint={t('site.routeModeHint')}>
                      <select id={`${rid}-mo`} value={r.mode ?? ''} onChange={(e) => upd({ mode: (e.target.value || undefined) as Route['mode'] })}>
                        <option value="">{t('site.routeModeSite', { mode: t(`mode.${draft.mode ?? 'detect'}`) })}</option>
                        {(['off', 'detect', 'block'] as const).map((m) => (
                          <option key={m} value={m}>
                            {t(`mode.${m}`)}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label={t('site.routeRedirect')} htmlFor={`${rid}-rd`} hint={t('site.routeRedirectHint')}>
                      <input id={`${rid}-rd`} type="text" className="mono" placeholder="/new{path}" value={r.redirect ?? ''} onChange={(e) => upd({ redirect: e.target.value })} />
                    </Field>
                    {r.redirect ? (
                      <Field label={t('site.redirectStatus')} htmlFor={`${rid}-rs`}>
                        <select id={`${rid}-rs`} value={r.redirect_status ?? 302} onChange={(e) => upd({ redirect_status: Number(e.target.value) })}>
                          {REDIRECT_STATUSES.map((s) => (
                            <option key={s} value={s}>
                              {t(`site.status_${s}`)}
                            </option>
                          ))}
                        </select>
                      </Field>
                    ) : (
                      <>
                        <Field label={t('sites.upstreams')} htmlFor={`${rid}-u`} hint={t('site.routeUpstreamsHint')}>
                          <LinesInput id={`${rid}-u`} rows={2} value={upstreamLines(r.upstreams)} onChange={(v) => upd({ upstreams: v })} placeholder="http://127.0.0.1:4000" />
                        </Field>
                        {upstreamCount(r.upstreams) > 0 && (
                          <Field label={t('site.routeHealth')} htmlFor={`${rid}-hc`} hint={t('site.routeHealthHint')}>
                            <select
                              id={`${rid}-hc`}
                              value={r.health_check === false ? 'none' : r.health_check ? 'own' : 'site'}
                              onChange={(e) => upd({ health_check: e.target.value === 'none' ? false : e.target.value === 'own' ? { path: '/' } : undefined })}
                            >
                              <option value="site">{t('site.asSite')}</option>
                              <option value="own">{t('site.routeHealthOwn')}</option>
                              <option value="none">{t('site.routeHealthNone')}</option>
                            </select>
                          </Field>
                        )}
                        {upstreamCount(r.upstreams) > 0 && r.health_check && (
                          <Field label={t('site.hcPath')} htmlFor={`${rid}-hp`} hint={t('site.hcPathHint')}>
                            <input id={`${rid}-hp`} type="text" className="mono" placeholder="/healthz" value={r.health_check.path} onChange={(e) => upd({ health_check: { ...(r.health_check || { path: '' }), path: e.target.value } })} />
                          </Field>
                        )}
                        <Field label={t('site.root')} htmlFor={`${rid}-root`} hint={t('site.routeRootHint')}>
                          <input id={`${rid}-root`} type="text" className="mono" placeholder="/var/www/assets" value={r.root ?? ''} onChange={(e) => upd({ root: e.target.value })} />
                        </Field>
                        {r.root && (
                          <Field label={t('site.fallback')} htmlFor={`${rid}-fb`} hint={t('site.fallbackHint')}>
                            <input id={`${rid}-fb`} type="text" className="mono" placeholder="/index.html" value={r.fallback ?? ''} onChange={(e) => upd({ fallback: e.target.value })} />
                          </Field>
                        )}
                        <Field label={t('site.substitute')} htmlFor={`${rid}-sub`} hint={t(r.root ? 'site.substituteHint' : 'site.substituteProxyHint')}>
                          <HeadersInput id={`${rid}-sub`} value={r.substitute} onChange={(v) => upd({ substitute: v })} placeholder={r.root ? '__CSP_NONCE__: {nonce}' : 'http://internal.example: https://example.com'} />
                          <label className="check" style={{ marginTop: 6 }}>
                            <input type="checkbox" checked={r.substitute_all ?? false} onChange={(e) => upd({ substitute_all: e.target.checked || undefined })} />
                            {t('site.substituteAll')}
                          </label>
                        </Field>
                        <Field label={t('site.challenge')} htmlFor={`${rid}-ch`} hint={t('site.routeChallengeHint')}>
                          <select id={`${rid}-ch`} value={r.challenge ?? ''} onChange={(e) => upd({ challenge: (e.target.value || undefined) as ChallengeMode | undefined })}>
                            <option value="">{t('site.asSite')}</option>
                            {(['off', 'suspicious', 'always'] as const).map((m) => (
                              <option key={m} value={m}>
                                {t(`site.challenge_${m}`)}
                              </option>
                            ))}
                          </select>
                        </Field>
                        <Field label={t('site.routeCompress')} htmlFor={`${rid}-cmp`} hint={t('site.routeCompressHint')}>
                          <select id={`${rid}-cmp`} value={r.compress === undefined ? '' : r.compress ? 'on' : 'off'} onChange={(e) => upd({ compress: e.target.value === '' ? undefined : e.target.value === 'on' })}>
                            <option value="">{t('site.asSite')}</option>
                            <option value="on">{t('site.on')}</option>
                            <option value="off">{t('site.off')}</option>
                          </select>
                        </Field>
                        <Field label={t('site.routeCache')} htmlFor={`${rid}-cache`} hint={t('site.routeCacheHint')}>
                          <select id={`${rid}-cache`} value={r.cache === undefined ? '' : r.cache ? 'on' : 'off'} onChange={(e) => upd({ cache: e.target.value === '' ? undefined : e.target.value === 'on' })}>
                            <option value="">{t('site.asSite')}</option>
                            <option value="on">{t('site.on')}</option>
                            <option value="off">{t('site.off')}</option>
                          </select>
                        </Field>
                        <Field label={t('site.stripPrefix')} htmlFor={`${rid}-sp`} hint={t('site.stripPrefixHint')}>
                          <input id={`${rid}-sp`} type="text" className="mono" placeholder="/api" value={r.strip_prefix ?? ''} onChange={(e) => upd({ strip_prefix: e.target.value })} />
                        </Field>
                        <Field label={t('site.rewrite')} htmlFor={`${rid}-rw`} hint={t('site.rewriteHint')}>
                          <input id={`${rid}-rw`} type="text" className="mono" placeholder="/v2{path}" value={r.rewrite ?? ''} onChange={(e) => upd({ rewrite: e.target.value })} />
                        </Field>
                        <Field label={t('site.requestHeaders')} htmlFor={`${rid}-qh`} hint={t('site.headersHint')}>
                          <HeadersInput id={`${rid}-qh`} value={r.request_headers} onChange={(v) => upd({ request_headers: v })} />
                        </Field>
                        <Field label={t('site.responseHeaders')} htmlFor={`${rid}-sh`} hint={t('site.headersHint')}>
                          <HeadersInput id={`${rid}-sh`} value={r.response_headers} onChange={(v) => upd({ response_headers: v })} />
                        </Field>
                      </>
                    )}
                  </div>
                  {!r.redirect && r.root && (
                    <>
                      <label className="check" style={{ marginTop: 12 }}>
                        <input type="checkbox" checked={r.precompressed ?? false} onChange={(e) => upd({ precompressed: e.target.checked || undefined })} />
                        {t('site.precompressed')}
                      </label>
                      <label className="check" style={{ marginTop: 12 }}>
                        <input type="checkbox" checked={r.browse ?? false} onChange={(e) => upd({ browse: e.target.checked || undefined })} />
                        {t('site.browse')}
                      </label>
                    </>
                  )}
                  {!r.redirect && <AuthEditor id={`${rid}-auth`} value={r.basic_auth} onChange={(v) => upd({ basic_auth: v })} />}
                  {!r.redirect && (draft.forward_auth || r.forward_auth !== undefined) && (
                    <label className="check" style={{ marginTop: 12 }}>
                      <input type="checkbox" disabled={typeof r.forward_auth === 'object'} checked={r.forward_auth === false} onChange={(e) => upd({ forward_auth: e.target.checked ? false : undefined })} />
                      {typeof r.forward_auth === 'object' ? t('site.gateOwn') : t('site.gateSkip')}
                    </label>
                  )}
                  <h3 style={{ margin: '14px 0 6px' }}>{t('site.routeConditions')}</h3>
                  <Conditions id={rid} value={r.when ?? []} onChange={(c) => upd({ when: c })} empty={t('site.routeNoConditions')} />
                </div>
              )
            })}
            <div>
              <button type="button" className="btn" onClick={() => setRoutes([...routes, { path: '' }])}>
                <Plus size={16} aria-hidden />
                {t('site.addRoute')}
              </button>
            </div>
          </div>
        </Section>
        </div>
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
    </div>
  )
}
