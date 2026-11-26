// Typed client for the koru admin API (/api/v1). The server describes it in
// full at /api/v1/openapi.json.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  if (method !== 'GET') headers['X-Koru'] = '1'
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  })
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const message = typeof data?.error === 'string' ? data.error : res.statusText
    if (res.status === 401) window.dispatchEvent(new Event('koru:signed-out'))
    throw new ApiError(res.status, message)
  }
  return data as T
}

function query(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  const s = q.toString()
  return s ? `?${s}` : ''
}

export interface User {
  id: number
  name: string
  created: number
  /** In the user list: signs in through the identity provider, with no password here. */
  sso?: boolean
}

export interface AuthState {
  setup_needed: boolean
  user: User | null
  /** What the identity provider is called, when signing in through one is possible. */
  oidc: string | null
}

export interface SiteStatus {
  name: string
  hosts: string[]
  upstreams: string[]
  upstream_health: { upstream: string; state: 'up' | 'resting' | 'down'; weight: number }[]
  mode: 'off' | 'detect' | 'block'
  tls: 'none' | 'files' | 'acme' | 'on-demand'
  requests: number
  blocked: number
  detected: number
  logged: number
}

export interface Certificate {
  hosts: string[]
  acme: boolean
  file: string
  expires_in: number | null
  lifetime: number | null
}

export interface Reload {
  at: number
  ok: boolean
  message: string
  warnings: string[]
}

export interface Status {
  version: string
  started: number
  now: number
  config_path: string | null
  pending_changes: boolean
  applied_at: number
  last_reload: Reload | null
  listen_http: string[]
  listen_https: string[]
  sites: SiteStatus[]
  certificates: Certificate[]
  events_dropped: number
  /** A GeoIP database is configured: events and requests carry a country. */
  geoip: boolean
  /** Address lists koru fetches and refreshes. */
  ip_feeds: IpFeed[]
}

export interface IpFeed {
  name: string
  source: string
  /** Address ranges in force. */
  entries: number
  skipped: number
  /** When the list in force was read, in seconds since 1970. */
  updated: number | null
  /** Why the last attempt failed; the list before stays in force. */
  error: string | null
}

export interface MinuteCounts {
  at: number
  requests: number
  blocked: number
  detected: number
  logged: number
}

export interface Finding {
  category: string
  severity: number
  source: string
  location: string
  decoded_via: string[]
  message: string
  evidence: string
}

export type Action = 'block' | 'detect' | 'pass' | 'log'

export interface Capture {
  when?: 'off' | 'detected'
  /** Bytes, or text such as "64KB". */
  body?: number | string
  /** Headers whose values are masked. */
  mask?: string[]
}

/** A request as kept with an event. */
export interface CapturedRequest {
  method: string
  target: string
  version: string
  headers: [string, string][]
  body_length: number
  body?: string
  body_encoding?: 'text' | 'base64'
  body_truncated?: boolean
}

export interface KoruEvent {
  id: string
  time: number
  site: string
  host: string | null
  action: Action
  reason: string
  score: number
  client: string | null
  /** Two-letter country code, when a GeoIP database is configured. */
  country: string | null
  /** The JA4 fingerprint of the client's TLS hello; none over plain HTTP. */
  ja4: string | null
  method: string
  target: string
  detectors: string[]
  findings: Finding[]
  /** The whole request was kept. */
  captured: boolean
  /** The request itself, on an event read on its own. */
  request?: CapturedRequest
}

export interface EventPage {
  events: KoruEvent[]
  next: string | null
}

/** One request, as the access log records it. */
export interface RequestRecord {
  seq: number
  time: string
  site: string | null
  host: string | null
  client: string | null
  country: string | null
  method: string
  target: string
  protocol: string
  tls: boolean
  status: number
  bytes: number
  duration_ms: number
  upstream: string | null
  user_agent: string | null
  /** The JA4 fingerprint of the client's TLS hello. */
  ja4?: string | null
  referer: string | null
  error: string | null
}

export interface RequestFilter {
  site?: string
  status?: string
  country?: string
  q?: string
}

export interface EventFilter {
  country?: string
  ja4?: string
  site?: string
  action?: string
  client?: string
  detector?: string
  q?: string
  since?: number
}

export interface Bucket {
  at: number
  block: number
  detect: number
  log: number
}

export interface Top {
  key: string
  count: number
}

export interface EventStats {
  hourly: Bucket[]
  detectors: Top[]
  sites: Top[]
  clients: Top[]
  countries: Top[]
  paths: Top[]
  total: number
}

/** How requests are shared among a site's upstreams. */
export type BalancePolicy = 'round_robin' | 'least_connections' | 'random' | 'first' | 'client_ip' | 'cookie'

/** When a request an upstream failed is sent to another. */
export interface Retry {
  /** Statuses (502), "5xx", and "timeout". */
  on: (number | string)[]
  /** Other upstreams tried at most; all of them when absent. */
  attempts?: number
  /** Also requests that may not be safe to send twice (POST, PATCH). */
  non_idempotent?: boolean
}

/** When a client refused too often is refused everything for a while. */
export interface BanConfig {
  after: number
  within_secs?: number
  for_secs?: number
  count?: ('block' | 'rate_limit' | 'auth' | 'trap')[]
}

/** Links people do not see, into pages koru writes itself. */
export interface MazeConfig {
  show?: 'suspects' | 'everyone'
  /** How deep a client goes before it is marked (4). */
  depth?: number
  /** Whether robots.txt forbids the maze (true). */
  robots?: boolean
  /** Whether pages at that depth count towards a ban. */
  ban?: boolean
}

/** Paths nothing real answers. */
export interface TrapConfig {
  /** What scanners ask for: all of the built-in list, or groups of it. */
  common?: boolean | string[]
  /** Answered 401. */
  paths?: string[]
  /** Answered with a key that opens nothing. */
  bait?: string[]
}

/** A ban in force. */
export interface Ban {
  site: string
  client: string
  seconds_left: number
}

/** When clients must pass the browser challenge. */
export type ChallengeMode = 'off' | 'suspicious' | 'always'

/** The browser challenge of a site, written out. */
export interface Challenge {
  mode?: ChallengeMode
  /** "pow": proof of work; "js": the script only has to run. */
  kind?: 'pow' | 'js'
  /** Zero bits of the hash (pow): each one doubles the work. */
  difficulty?: number
  valid_secs?: number
  /** Requests a minute from one client that make it suspect; 0: never. */
  suspect_rate?: number
  suspect_secs?: number
  allow_crawlers?: boolean
  /** TLS fingerprints (JA4, whole or a start ending in *) suspect from the first request. */
  suspect_ja4?: string[]
}

/** A site as written in the configuration file. */
/** One upstream: its address, or a table with its share of requests. */
export type UpstreamEntry = string | { url: string; weight?: number }

export interface SiteConfig {
  /** The browser challenge: its mode alone, or a table. */
  challenge?: ChallengeMode | Challenge
  hosts: string[]
  upstreams?: UpstreamEntry[]
  /** The policy alone, or a table (a cookie's name). */
  balance?: BalancePolicy | { policy: BalancePolicy; cookie?: string }
  retry?: Retry
  ban?: BanConfig
  trap?: TrapConfig
  maze?: MazeConfig
  /** A directory to serve instead of forwarding. */
  root?: string
  index?: string[]
  fallback?: string
  compress?: boolean
  /** List directories that have no index file. */
  browse?: boolean
  /** Serve file.br, file.zst or file.gz when it is there. */
  precompressed?: boolean
  /** Texts replaced in the HTML pages of root; a value may carry {nonce}. */
  substitute?: Record<string, string>
  /** Replace every occurrence, not only the first. */
  substitute_all?: boolean
  /** Media types of upstream answers that are rewritten; text/html when absent. */
  substitute_types?: string[]
  /** Keep answers the upstream marks cacheable (needs [server.cache]). */
  cache?: boolean
  /** Status to file, for the answers koru writes itself. */
  error_pages?: Record<string, string>
  basic_auth?: BasicAuth
  forward_auth?: ForwardAuth
  /** false: an HTTPS upstream's certificate is not checked. */
  upstream_tls_verify?: boolean
  inspect_body?: boolean
  /** false: query strings are kept out of logs. */
  log_query?: boolean
  /** "prefix": only the route a path fell under is logged. */
  log_path?: 'full' | 'prefix'
  redirect?: string
  redirect_status?: number
  connect_timeout_secs?: number
  read_timeout_secs?: number
  write_timeout_secs?: number
  /** Bytes, or text such as "10MB". */
  max_body_size?: number | string
  health_check?: HealthCheck
  request_headers?: Headers
  response_headers?: Headers
  route?: Route[]
  mode?: 'off' | 'detect' | 'block'
  threshold?: number
  block_status?: number
  block_contact?: string
  on_error?: 'pass' | 'block'
  body_inspect_limit?: number
  oversize_body?: 'pass' | 'reject'
  body_timeout_secs?: number
  /** Keep whole requests on events the engine found something in. */
  capture?: 'off' | 'detected' | Capture
  tls?: 'acme' | 'on-demand' | { cert: string; key: string }
  https_redirect?: boolean
  client_ca?: string
  client_crl?: string[]
  allowed_methods?: string[]
  ip_deny?: string[]
  ip_allow?: string[]
  ip_trust?: string[]
  /** Two-letter country codes; need a GeoIP database. */
  country_deny?: string[]
  country_allow?: string[]
  /** One limit, or several that all apply (edited in the file). */
  rate_limit?: RateLimitConfig | RateLimitConfig[]
  exclude?: Exclusion[]
  rule?: Rule[]
  [key: string]: unknown
}

/** Header name to value; an empty value removes the header. */
export type Headers = Record<string, string>

/** A service asked, per request, whether it may be served. */
export interface ForwardAuth {
  url: string
  copy_headers?: string[]
  timeout_secs?: number
  tls_verify?: boolean
}

export interface BasicAuth {
  realm?: string
  /** User name to password hash. */
  users: Record<string, string>
}

export interface HealthCheck {
  path: string
  interval_secs?: number
  timeout_secs?: number
  unhealthy_after?: number
  healthy_after?: number
}

/** Part of a site handled differently: its own upstreams, path or redirect. */
export interface Route {
  /** Exact, a prefix, or with * for part of one segment. Empty when path_regex is used. */
  path: string
  /** In place of path: a regular expression the path must match. */
  path_regex?: string
  /** Only these methods; any when absent. */
  methods?: string[]
  /** Only requests that meet every one: header, query, cookie or host. */
  when?: Condition[]
  compress?: boolean
  /** Serve file.br, file.zst or file.gz when it is there. */
  precompressed?: boolean
  /** Texts replaced in the HTML pages of root; a value may carry {nonce}. */
  substitute?: Record<string, string>
  /** Replace every occurrence, not only the first. */
  substitute_all?: boolean
  /** Cached or not; the site's choice when absent. */
  cache?: boolean
  browse?: boolean
  upstreams?: UpstreamEntry[]
  /** For the route's own upstreams: its own check, false for none, or the site's when absent. */
  health_check?: HealthCheck | false
  root?: string
  index?: string[]
  fallback?: string
  basic_auth?: BasicAuth
  /** Its own settings, or false to leave the route out of the site's. */
  forward_auth?: ForwardAuth | false
  upstream_tls_verify?: boolean
  /** Inspection on this route; the site's mode when absent. */
  mode?: 'off' | 'detect' | 'block'
  /** The browser challenge here; the site's when absent. */
  challenge?: ChallengeMode
  inspect_body?: boolean
  connect_timeout_secs?: number
  read_timeout_secs?: number
  write_timeout_secs?: number
  max_body_size?: number | string
  log_query?: boolean
  log_path?: 'full' | 'prefix'
  balance?: SiteConfig['balance']
  retry?: Retry
  /** One limit, or several that all apply (edited in the file). */
  rate_limit?: RateLimitConfig | RateLimitConfig[]
  strip_prefix?: string
  rewrite?: string
  redirect?: string
  redirect_status?: number
  request_headers?: Headers
  response_headers?: Headers
}

export interface Exclusion {
  path?: string
  detectors?: string[]
  locations?: string[]
}

export type Test = 'contains' | 'equals' | 'prefix' | 'suffix' | 'regex' | 'exists'

export interface Condition {
  field: string
  contains?: string
  equals?: string
  prefix?: string
  suffix?: string
  regex?: string
  exists?: boolean
  not?: boolean
}

export interface Rule {
  name: string
  action: 'block' | 'allow' | 'log'
  status?: number
  path?: string
  methods?: string[]
  ip?: string[]
  not_ip?: string[]
  country?: string[]
  not_country?: string[]
  when?: Condition[]
}

/** A `[[stream]]`: TLS connections passed through by server name. */
export interface StreamConfig {
  hosts: string[]
  /** host:port */
  upstream: string
  /** Set: koru ends the TLS and forwards plain TCP. */
  tls?: 'acme' | { cert: string; key: string }
  proxy_protocol?: 'v1' | 'v2'
  connect_timeout_secs?: number
  idle_timeout_secs?: number
}

/** The [server] settings the interface edits. */
export interface ServerSettings {
  block_contact?: string | null
  trusted_proxies?: string[] | null
  proxy_protocol_from?: string[] | null
  health_path?: string | null
  geoip_db?: string | null
  event_log?: string | null
  access_log?: string | null
  /** Connections open at once, in all and from one client; unset: no limit. */
  max_connections?: number | null
  max_connections_per_client?: number | null
  /** Seconds a client has for the TLS handshake, and for a request's head. */
  handshake_timeout_secs?: number | null
  header_timeout_secs?: number | null
}

/** On-demand TLS: certificates fetched for names as they are asked for. */
export interface OnDemandCert {
  name: string
  not_before: number | null
  not_after: number | null
  last_ask: boolean | null
  last_ask_at: number | null
  last_error: string | null
  retry_at: number | null
}

export interface OnDemandState {
  certificates: OnDemandCert[]
  max_certificates: number
  orders_3h: number
  orders_3h_limit: number
  orders_1h: number
  issue_per_hour: number
  failing_names: number
  most_failures_1h: number
  failures_1h_limit: number
}

/** A `[[tcp]]` or `[[udp]]`: a port of its own forwarded whole. */
export interface PortConfig {
  name?: string
  listen: string
  upstream: string
  proxy_protocol?: 'v1' | 'v2'
  /** UDP only. */
  proxy_protocol_framing?: 'every-datagram' | 'first-datagram'
  connect_timeout_secs?: number
  idle_timeout_secs?: number
  max_sessions?: number
  ip_allow?: string[]
  ip_deny?: string[]
}

export type EntryKind = 'streams' | 'tcp' | 'udp'

/** Without burst: a fixed window. With it: that many at once, then the steady rate. */
export interface RateLimitConfig {
  requests: number
  window_secs: number
  burst?: number
  /** Limits with the same zone share one counter. */
  zone?: string
  /** What is counted: "client" (default), "header:<name>", "cookie:<name>" or "query:<name>". */
  key?: string
}

export interface ConfigView {
  path: string
  text: string
  version: string
  writable: boolean
  parsed: { site?: SiteConfig[]; [key: string]: unknown } | null
}

export interface Saved {
  version: string
  changed: boolean
  message: string
  warnings: string[]
}

export interface HistoryEntry {
  id: number
  time: number
  user: string
  note: string
}

export interface AuditEntry {
  id: number
  time: number
  user: string
  client: string | null
  action: string
  detail: string
}

export interface CertRecord {
  serial: string
  name: string
  email: string | null
  issued: number
  not_after: number
  fingerprint: string
  revoked: number | null
  status: 'valid' | 'expired' | 'revoked'
}

export interface Authority {
  dir: string
  name: string
  ca_file: string
  crl_file: string
  not_after: number
  used_by: string[]
  missing_crl: string[]
  certs: CertRecord[]
}

export interface IssuedCert {
  record: CertRecord
  password: string | null
  p12: string
  filename: string
}

export const api = {
  authState: () => call<AuthState>('GET', '/auth/state'),
  login: (username: string, password: string) => call<User>('POST', '/auth/login', { username, password }),
  logout: () => call<void>('POST', '/auth/logout'),
  changePassword: (current: string, next: string) => call<void>('POST', '/auth/password', { current, new: next }),
  status: () => call<Status>('GET', '/status'),
  onDemand: () => call<OnDemandState | null>('GET', '/tls/on-demand'),
  bans: () => call<Ban[]>('GET', '/bans'),
  liftBan: (site: string, client: string) => call<{ lifted: boolean }>('POST', '/bans/lift', { site, client }),
  purgeCache: (site: string) => call<{ purged: boolean }>('POST', '/cache/purge', { site }),
  traffic: (minutes: number) => call<{ minutes: MinuteCounts[] }>('GET', `/traffic${query({ minutes })}`),
  events: (f: EventFilter, before?: string | null, limit = 50) => call<EventPage>('GET', `/events${query({ ...f, before, limit })}`),
  event: (id: string) => call<KoruEvent>('GET', `/events/${encodeURIComponent(id)}`),
  eventStats: (hours: number) => call<EventStats>('GET', `/events/stats${query({ hours })}`),
  detectors: () => call<string[]>('GET', '/detectors'),
  requests: (f: RequestFilter, limit = 100, before?: number) => call<{ requests: RequestRecord[]; kept: number; total: number; next: number | null }>('GET', `/requests${query({ ...f, limit, before })}`),
  hashPassword: (password: string) => call<{ hash: string }>('POST', '/config/hash-password', { password }),
  config: () => call<ConfigView>('GET', '/config'),
  validate: (text: string) => call<{ ok: boolean; error: string | null }>('POST', '/config/validate', { text }),
  saveConfig: (text: string, version: string, note?: string) => call<Saved>('PUT', '/config', { text, version, note }),
  reload: () => call<Reload>('POST', '/config/reload'),
  addSite: (site: SiteConfig, version: string, note?: string) => call<Saved>('POST', '/config/sites', { site, version, note }),
  saveSite: (index: number, site: SiteConfig, version: string, note?: string) => call<Saved>('PUT', `/config/sites/${index}`, { site, version, note }),
  saveServer: (server: ServerSettings, version: string) => call<Saved>('PUT', '/config/server', { server, version }),
  addEntry: (kind: EntryKind, entry: StreamConfig | PortConfig, version: string) => call<Saved>('POST', `/config/${kind}`, { entry, version }),
  saveEntry: (kind: EntryKind, index: number, entry: StreamConfig | PortConfig, version: string) => call<Saved>('PUT', `/config/${kind}/${index}`, { entry, version }),
  removeEntry: (kind: EntryKind, index: number, version: string) => call<Saved>('DELETE', `/config/${kind}/${index}${query({ version })}`),
  removeSite: (index: number, version: string) => call<Saved>('DELETE', `/config/sites/${index}${query({ version })}`),
  history: () => call<HistoryEntry[]>('GET', '/config/history'),
  historyText: (id: number) => call<{ text: string }>('GET', `/config/history/${id}`),
  users: () => call<User[]>('GET', '/users'),
  addUser: (name: string, password: string) => call<void>('POST', '/users', { name, password }),
  setUserPassword: (name: string, password: string) => call<void>('PUT', `/users/${encodeURIComponent(name)}/password`, { password }),
  removeUser: (name: string) => call<void>('DELETE', `/users/${encodeURIComponent(name)}`),
  authorities: () => call<Authority[]>('GET', '/ca'),
  createAuthority: (name: string, years?: number) => call<Authority>('POST', '/ca', { name, years }),
  issueCert: (r: { dir: string; name: string; email?: string; days?: number; legacy?: boolean; password?: string }) => call<IssuedCert>('POST', '/ca/issue', r),
  deleteAuthority: (dir: string, confirm: string) => call<void>('POST', '/ca/delete', { dir, confirm }),
  revokeCert: (dir: string, serial: string) => call<{ record: CertRecord; reload: Reload | null }>('POST', '/ca/revoke', { dir, serial }),
  audit: (limit = 100, before?: number | null) => call<AuditEntry[]>('GET', `/audit${query({ limit, before })}`),
}
