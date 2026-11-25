// A site as the editor holds it, and as the file gets it: which kind of
// site it is, what belongs to each kind, and what is left out because it
// says nothing. No interface here; SiteEditor.tsx is the page.

import type { BalancePolicy, BasicAuth, Challenge, Exclusion, Headers, HealthCheck, Route, Rule, SiteConfig, UpstreamEntry } from '../api'
import { clean } from '../components/ui'

/** Upstreams as the editor shows them, one per line: `http://b:3000 weight=3`. */
export function upstreamLines(list: UpstreamEntry[] | undefined): string[] {
  return (list ?? []).map((u) => (typeof u === 'string' ? u : u.weight && u.weight !== 1 ? `${u.url} weight=${u.weight}` : u.url))
}

/** Lines back into upstreams: a weight other than 1 makes a table. A line
 *  that is not `address weight=N` stays as it is, for the server to judge. */
export function upstreamEntries(lines: UpstreamEntry[] | undefined): UpstreamEntry[] {
  return upstreamLines(lines)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const m = /^(\S+)\s+weight\s*=\s*(\d+)$/.exec(l)
      if (!m) return l
      const weight = Number(m[2])
      return weight === 1 ? m[1] : { url: m[1], weight }
    })
}

/** How many upstreams are filled in. */
export function upstreamCount(list: UpstreamEntry[] | undefined): number {
  return upstreamLines(list).filter((u) => u.trim()).length
}

/** A health check with its path, and only the settings given; none without a path. */
export function tidyHealth(from: HealthCheck | undefined): HealthCheck | undefined {
  if (!from) return undefined
  const check: HealthCheck = { path: from.path.trim() }
  for (const k of ['interval_secs', 'timeout_secs', 'unhealthy_after', 'healthy_after'] as const) if (from[k] !== undefined) check[k] = from[k]
  return check.path ? check : undefined
}

/** What a site does with a request: the three are alternatives. */
export type Kind = 'proxy' | 'files' | 'redirect'
export const KINDS: Kind[] = ['proxy', 'files', 'redirect']
export function kindOf(site: SiteConfig): Kind {
  return site.redirect ? 'redirect' : site.root ? 'files' : 'proxy'
}

/** Drop what belongs to the kinds the site is not, so a field filled in
 *  before changing one's mind does not end up in the file. */
export function forKind(site: SiteConfig, kind: Kind): SiteConfig {
  const out = { ...site }
  if (kind !== 'proxy') {
    for (const k of ['upstreams', 'balance', 'retry', 'health_check', 'cache', 'upstream_tls_verify', 'connect_timeout_secs', 'read_timeout_secs', 'write_timeout_secs', 'request_headers'] as const) delete out[k]
  }
  if (kind !== 'files') {
    for (const k of ['root', 'index', 'fallback', 'browse', 'precompressed'] as const) delete out[k]
  }
  if (kind !== 'redirect') {
    delete out.redirect
    delete out.redirect_status
  } else {
    delete out.route
    for (const k of ['substitute', 'substitute_all', 'substitute_types'] as const) delete out[k]
  }
  return out
}

/** A site's challenge as a table, whichever way the file writes it. */
export function challengeOf(site: Pick<SiteConfig, 'challenge'>): Challenge {
  return typeof site.challenge === 'string' ? { mode: site.challenge } : (site.challenge ?? {})
}

/** As the file should have it: nothing when off with nothing else set, the
 *  mode alone when that is all there is, else the table. */
export function tidyChallenge(c: Challenge): SiteConfig['challenge'] {
  const ja4 = clean(c.suspect_ja4)
  const entries: [string, unknown][] = Object.entries({ ...c, suspect_ja4: ja4.length ? ja4 : undefined })
  const out = Object.fromEntries(entries.filter(([, v]) => v !== undefined && v !== '' && !(typeof v === 'number' && Number.isNaN(v)))) as Challenge
  if ((out.mode ?? 'off') === 'off') delete out.mode
  if (out.kind === 'pow') delete out.kind
  const keys = Object.keys(out)
  if (keys.length === 0) return undefined
  if (keys.length === 1 && out.mode) return out.mode
  return out
}

export function tidyHeaders(headers: Headers | undefined): Headers | undefined {
  const entries = Object.entries(headers ?? {})
    .map(([name, value]) => [name.trim(), value.trim()])
    .filter(([name]) => name)
  return entries.length ? Object.fromEntries(entries) : undefined
}

export function tidyAuth(auth: BasicAuth | undefined): BasicAuth | undefined {
  if (!auth || Object.keys(auth.users ?? {}).length === 0) return undefined
  const realm = auth.realm?.trim()
  return realm ? { realm, users: auth.users } : { users: auth.users }
}

export function tidyRoute(r: Route): Route {
  // One or the other: a path, or a regular expression in its place.
  const regex = r.path_regex?.trim()
  const route = (regex ? { path_regex: regex } : { path: (r.path ?? '').trim() }) as Route
  // A route chosen by method or condition alone needs no path.
  const methods = clean(r.methods)
  if (methods.length) route.methods = methods
  if (r.when?.length) route.when = r.when
  if (!regex && !route.path && (methods.length || r.when?.length)) delete (route as Partial<Route>).path
  const upstreams = upstreamEntries(r.upstreams)
  if (upstreams.length) {
    route.upstreams = upstreams
    if (r.health_check === false) route.health_check = false
    else if (r.health_check) {
      const check = tidyHealth(r.health_check)
      if (check) route.health_check = check
    }
  }
  if (r.root?.trim()) {
    route.root = r.root.trim()
    if (clean(r.index).length) route.index = clean(r.index)
    if (r.fallback?.trim()) route.fallback = r.fallback.trim()
    if (r.browse) route.browse = true
    if (r.precompressed) route.precompressed = true
  }
  // Texts replaced in its files, or in what its upstream answers.
  const substitute = r.redirect?.trim() ? undefined : tidyHeaders(r.substitute)
  if (substitute) {
    route.substitute = substitute
    if (r.substitute_all) route.substitute_all = true
  }
  const auth = tidyAuth(r.basic_auth)
  if (auth) route.basic_auth = auth
  if (r.forward_auth !== undefined) route.forward_auth = r.forward_auth
  if (r.upstream_tls_verify !== undefined) route.upstream_tls_verify = r.upstream_tls_verify
  if (r.mode) route.mode = r.mode
  if (r.challenge) route.challenge = r.challenge
  // Settings the editor has no fields for yet are kept as they are.
  for (const k of ['inspect_body', 'compress', 'connect_timeout_secs', 'read_timeout_secs', 'write_timeout_secs', 'max_body_size', 'log_query', 'log_path', 'rate_limit', 'balance', 'retry', 'cache'] as const) {
    if (r[k] !== undefined) Object.assign(route, { [k]: r[k] })
  }
  if (r.strip_prefix?.trim()) route.strip_prefix = r.strip_prefix.trim()
  if (r.rewrite?.trim()) route.rewrite = r.rewrite.trim()
  if (r.redirect?.trim()) {
    route.redirect = r.redirect.trim()
    if (r.redirect_status !== undefined) route.redirect_status = r.redirect_status
  }
  const request = tidyHeaders(r.request_headers)
  if (request) route.request_headers = request
  const response = tidyHeaders(r.response_headers)
  if (response) route.response_headers = response
  return route
}

/** A site's balancing policy, whichever way the file writes it. */
export function policyOf(site: Pick<SiteConfig, 'balance'>): BalancePolicy {
  return (typeof site.balance === 'string' ? site.balance : site.balance?.policy) ?? 'round_robin'
}

/** What `retry.on` says, as the text of one field, and back. */
export function retryText(on: (number | string)[] | undefined): string {
  return (on ?? []).join(', ')
}
export function retryCauses(text: string): (number | string)[] {
  return text
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((w) => (/^\d+$/.test(w) ? Number(w) : w.toLowerCase()))
}

/** Remove empty values so the file only gets the keys that mean something. */
export function tidy(site: SiteConfig): SiteConfig {
  const out: SiteConfig = { ...site, hosts: clean(site.hosts), upstreams: upstreamEntries(site.upstreams) }
  if (!out.upstreams?.length) delete out.upstreams
  if (typeof out.root === 'string') out.root = out.root.trim()
  if (typeof out.fallback === 'string') out.fallback = out.fallback.trim()
  if (clean(out.index).length && out.root) out.index = clean(out.index)
  else delete out.index
  if (!out.root) delete out.fallback
  if (!out.compress) delete out.compress
  // One upstream has no one to share with, and no other to retry on.
  if ((out.upstreams?.length ?? 0) < 2 || policyOf(out) === 'round_robin') delete out.balance
  if ((out.upstreams?.length ?? 0) < 2 || !out.retry?.on.length) delete out.retry
  else if (!out.retry.non_idempotent) delete out.retry.non_idempotent
  if (!out.ban?.after) delete out.ban
  const challenge = tidyChallenge(challengeOf(out))
  if (challenge) out.challenge = challenge
  else delete out.challenge
  if (!out.root || !out.browse) delete out.browse
  if (!out.root || !out.precompressed) delete out.precompressed
  const substitute = out.redirect ? undefined : tidyHeaders(out.substitute)
  if (substitute) out.substitute = substitute
  else delete out.substitute
  if (!substitute || !out.substitute_all) delete out.substitute_all
  if (!substitute) delete out.substitute_types
  const pages = Object.entries(tidyHeaders(out.error_pages) ?? {}).filter(([, file]) => file)
  if (pages.length) out.error_pages = Object.fromEntries(pages)
  else delete out.error_pages
  const auth = tidyAuth(out.basic_auth)
  if (auth) out.basic_auth = auth
  else delete out.basic_auth
  if (out.forward_auth?.url.trim()) {
    const gate = { ...out.forward_auth, url: out.forward_auth.url.trim() }
    if (clean(gate.copy_headers).length) gate.copy_headers = clean(gate.copy_headers)
    else delete gate.copy_headers
    if (gate.timeout_secs === undefined) delete gate.timeout_secs
    out.forward_auth = gate
  } else delete out.forward_auth
  if (out.upstream_tls_verify !== false) delete out.upstream_tls_verify
  if (typeof out.redirect === 'string') out.redirect = out.redirect.trim()
  if (!out.redirect) delete out.redirect_status
  if (typeof out.max_body_size === 'string') {
    const size = out.max_body_size.trim()
    out.max_body_size = /^\d+$/.test(size) ? Number(size) : size
  }
  for (const k of ['request_headers', 'response_headers'] as const) {
    const headers = tidyHeaders(out[k])
    if (headers) out[k] = headers
    else delete out[k]
  }
  const check = tidyHealth(out.health_check)
  if (check) out.health_check = check
  else delete out.health_check
  if (site.route?.length) out.route = site.route.map(tidyRoute)
  else delete out.route
  for (const k of ['allowed_methods', 'ip_deny', 'ip_allow', 'ip_trust', 'country_deny', 'country_allow', 'client_crl'] as const) {
    const v = clean(out[k])
    if (v.length) out[k] = k === 'allowed_methods' || k.startsWith('country') ? v.map((m) => m.toUpperCase()) : v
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
    if (clean(r.country).length) rule.country = clean(r.country).map((c) => c.toUpperCase())
    if (clean(r.not_country).length) rule.not_country = clean(r.not_country).map((c) => c.toUpperCase())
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
