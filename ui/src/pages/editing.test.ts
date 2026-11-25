import { describe, expect, it } from 'vitest'
import { ambiguousPath, buildExclusion } from './ExcludeDialog'
import { challengeOf, forKind, kindOf, tidy, tidyChallenge, policyOf, retryCauses, retryText, tidyRoute, upstreamEntries, upstreamLines } from './siteModel'
import { formatHeaders, parseHeaders } from '../components/ui'
import type { CapturedRequest, Finding } from '../api'
import { requestText } from './Events'
import { bytes, countryName, flag } from '../format'

const finding: Finding = { category: 'xss', severity: 5, source: 'xss', location: 'json:/content', decoded_via: [], message: '', evidence: '' }

describe('exclusions from an event', () => {
  it('narrows by path, detector and location', () => {
    expect(buildExclusion('/api/notes/7?draft=1', finding, 'exact', true, true)).toEqual({ path: '/api/notes/7', detectors: ['xss'], locations: ['json:/content'] })
    expect(buildExclusion('/api/notes/7', finding, 'prefix', true, false)).toEqual({ path: '/api/notes/*', detectors: ['xss'] })
    expect(buildExclusion('/x', finding, 'any', false, false)).toEqual({})
  })

  it('knows the paths koru never matches', () => {
    expect(ambiguousPath('/a/../b')).toBe(true)
    expect(ambiguousPath('/a%2fb')).toBe(true)
    expect(ambiguousPath('/a/b')).toBe(false)
  })
})

describe('tidy', () => {
  it('drops blanks and empty optional keys', () => {
    const out = tidy({
      hosts: ['a.example', ' ', ''],
      upstreams: ['http://x '],
      allowed_methods: ['get', ''],
      ip_deny: [''],
      threshold: undefined,
      rule: [{ name: ' r ', action: 'allow', status: 404, path: ' ', methods: [''], when: [] }],
      exclude: [{ path: '/a/*', detectors: [''], locations: [] }],
    })
    expect(out).toEqual({
      hosts: ['a.example'],
      upstreams: ['http://x'],
      allowed_methods: ['GET'],
      rule: [{ name: 'r', action: 'allow' }],
      exclude: [{ path: '/a/*' }],
    })
  })

  it('keeps only the forwarding settings that say something', () => {
    const out = tidy({
      hosts: ['a.example'],
      upstreams: [''],
      redirect: ' https://b.example{uri} ',
      redirect_status: 301,
      max_body_size: ' 1048576 ',
      request_headers: { ' X-Env ': ' prod ', '': 'x' },
      response_headers: {},
      health_check: { path: ' ', interval_secs: 5 },
      route: [
        { path: ' /api/* ', upstreams: ['http://api ', ''], strip_prefix: ' /api ', rewrite: '', redirect_status: 301, response_headers: { Server: '' } },
        { path: '/old/*', redirect: '/new{path}', redirect_status: 308 },
      ],
    })
    expect(out).toEqual({
      hosts: ['a.example'],
      redirect: 'https://b.example{uri}',
      redirect_status: 301,
      max_body_size: 1048576,
      request_headers: { 'X-Env': 'prod' },
      route: [
        { path: '/api/*', upstreams: ['http://api'], strip_prefix: '/api', response_headers: { Server: '' } },
        { path: '/old/*', redirect: '/new{path}', redirect_status: 308 },
      ],
      rule: [],
      exclude: [],
    })
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], redirect: '', redirect_status: 301, max_body_size: '10MB', health_check: { path: '/healthz', timeout_secs: undefined } })).toEqual({
      hosts: ['a'],
      upstreams: ['http://x'],
      max_body_size: '10MB',
      health_check: { path: '/healthz' },
      rule: [],
      exclude: [],
    })
  })
})

describe('tidy: files and passwords', () => {
  it('keeps file settings only with a root, and users only when there are some', () => {
    const out = tidy({
      hosts: ['a'],
      root: ' /var/www ',
      index: ['index.html', ''],
      fallback: ' /index.html ',
      compress: true,
      error_pages: { '404': ' /pages/404.html ', '502': '' },
      basic_auth: { realm: ' Staff ', users: { alice: '$argon2id$x' } },
      route: [{ path: '/api/*', upstreams: ['http://api'], fallback: '/x', basic_auth: { users: {} } }],
    })
    expect(out).toEqual({
      hosts: ['a'],
      root: '/var/www',
      index: ['index.html'],
      fallback: '/index.html',
      compress: true,
      error_pages: { '404': '/pages/404.html' },
      basic_auth: { realm: 'Staff', users: { alice: '$argon2id$x' } },
      route: [{ path: '/api/*', upstreams: ['http://api'] }],
      rule: [],
      exclude: [],
    })
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], root: '', fallback: '/index.html', index: ['i.html'], compress: false, basic_auth: { users: {} } })).toEqual({
      hosts: ['a'],
      upstreams: ['http://x'],
      rule: [],
      exclude: [],
    })
  })
})

describe('tidy: countries', () => {
  it('writes country codes in upper case and drops empty lists', () => {
    const out = tidy({
      hosts: ['a'],
      upstreams: ['http://x'],
      country_deny: ['ru', ' kp ', ''],
      country_allow: [''],
      rule: [{ name: 'abroad', action: 'block', path: '/admin/*', not_country: ['tr'], country: [] }],
    })
    expect(out).toEqual({
      hosts: ['a'],
      upstreams: ['http://x'],
      country_deny: ['RU', 'KP'],
      rule: [{ name: 'abroad', action: 'block', path: '/admin/*', not_country: ['TR'] }],
      exclude: [],
    })
  })
})

describe('tidy: forward authentication', () => {
  it('keeps a gate only with an address, and a route opting out', () => {
    const out = tidy({
      hosts: ['a'],
      upstreams: ['https://omada'],
      upstream_tls_verify: false,
      forward_auth: { url: ' http://account/gate/check ', copy_headers: ['Remote-User', ''], timeout_secs: undefined },
      route: [{ path: '/.gate/*', upstreams: ['http://account'], forward_auth: false }],
    })
    expect(out).toEqual({
      hosts: ['a'],
      upstreams: ['https://omada'],
      upstream_tls_verify: false,
      forward_auth: { url: 'http://account/gate/check', copy_headers: ['Remote-User'] },
      route: [{ path: '/.gate/*', upstreams: ['http://account'], forward_auth: false }],
      rule: [],
      exclude: [],
    })
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], upstream_tls_verify: true, forward_auth: { url: ' ' } })).toEqual({ hosts: ['a'], upstreams: ['http://x'], rule: [], exclude: [] })
  })
})

describe('what a site does', () => {
  it('is read from the settings it has', () => {
    expect(kindOf({ hosts: ['a'], upstreams: ['http://x'] })).toBe('proxy')
    expect(kindOf({ hosts: ['a'], root: '/var/www' })).toBe('files')
    expect(kindOf({ hosts: ['a'], redirect: 'https://b{uri}' })).toBe('redirect')
    expect(kindOf({ hosts: [] })).toBe('proxy')
  })

  it('keeps only the settings of the kind that was chosen', () => {
    // Route settings without fields, and a regular expression in place of a path, survive a save.
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], route: [{ path: '/api/*', root: '/srv', compress: true, browse: true }, { path: '', path_regex: ' ^/f/[^/]+/ws$ ', read_timeout_secs: 3600 }] }).route).toEqual([
      { path: '/api/*', root: '/srv', compress: true, browse: true },
      { path_regex: '^/f/[^/]+/ws$', read_timeout_secs: 3600 },
    ])
    const filled = { hosts: ['a'], upstreams: ['http://x'], read_timeout_secs: 30, root: '/var/www', fallback: '/index.html', redirect: 'https://b{uri}', redirect_status: 301, compress: true, route: [{ path: '/api/*' }] }
    expect(tidy(forKind(filled, 'proxy'))).toEqual({ hosts: ['a'], upstreams: ['http://x'], read_timeout_secs: 30, compress: true, route: [{ path: '/api/*' }], rule: [], exclude: [] })
    expect(tidy(forKind(filled, 'files'))).toEqual({ hosts: ['a'], root: '/var/www', fallback: '/index.html', compress: true, route: [{ path: '/api/*' }], rule: [], exclude: [] })
    expect(tidy(forKind(filled, 'redirect'))).toEqual({ hosts: ['a'], redirect: 'https://b{uri}', redirect_status: 301, compress: true, rule: [], exclude: [] })
  })
})

describe('tidy: settings without fields', () => {
  it('keeps what the editor cannot show', () => {
    const route = { path: '/upload/*', inspect_body: false, read_timeout_secs: 3600, max_body_size: 0, log_query: false, log_path: 'prefix' as const }
    const out = tidy({ hosts: ['a'], upstreams: ['http://x'], log_query: false, inspect_body: false, route: [route] })
    expect(out.route).toEqual([route])
    expect(out.log_query).toBe(false)
    expect(out.inspect_body).toBe(false)
  })
})

describe('header lines', () => {
  it('reads Name: value lines; a name alone removes the header', () => {
    const headers = parseHeaders('X-Env: prod\nServer:\n\nX-Frame-Options:DENY\nVia')
    expect(headers).toEqual({ 'X-Env': 'prod', Server: '', 'X-Frame-Options': 'DENY', Via: '' })
    expect(formatHeaders(headers)).toBe('X-Env: prod\nServer:\nX-Frame-Options: DENY\nVia:')
    expect(formatHeaders(undefined)).toBe('')
  })
})

describe('countries and sizes', () => {
  it('turns a country code into a flag and a name', () => {
    expect(flag('tr')).toBe('\u{1F1F9}\u{1F1F7}')
    expect(flag('DE')).toBe('\u{1F1E9}\u{1F1EA}')
    expect(flag('x')).toBe('')
    expect(flag('T1')).toBe('')
    expect(countryName('DE')).toBe('Germany')
    expect(countryName('not a code')).toBe('not a code')
  })

  it('writes sizes in sensible units', () => {
    expect(bytes(512)).toBe('512 B')
    expect(bytes(3400)).toMatch(/^3\.4\skB$/)
    expect(bytes(1_200_000)).toMatch(/^1\.2\sMB$/)
  })
})

describe('tidy: files served as an app', () => {
  it('keeps what belongs to a root and drops it without one', () => {
    const out = tidy({
      hosts: ['app'],
      root: ' /srv/app ',
      precompressed: true,
      browse: false,
      substitute: { ' __NONCE__ ': ' {nonce} ', '': 'x' },
      route: [
        { path: '/assets/*', root: '/srv/app', precompressed: true, browse: true, compress: false, substitute: { __V__: '7' } },
        { path: '/api/*', upstreams: ['http://api'], precompressed: true, browse: true, substitute: { a: 'b' } },
      ],
    })
    expect(out.root).toBe('/srv/app')
    expect(out.precompressed).toBe(true)
    expect(out.browse).toBeUndefined()
    expect(out.substitute).toEqual({ __NONCE__: '{nonce}' })
    expect(out.route).toEqual([
      { path: '/assets/*', root: '/srv/app', precompressed: true, browse: true, compress: false, substitute: { __V__: '7' } },
      // A proxied route keeps its texts: they rewrite what its upstream answers.
      { path: '/api/*', upstreams: ['http://api'], substitute: { a: 'b' } },
    ])
    const proxied = tidy({ hosts: ['a'], upstreams: ['http://x'], precompressed: true, browse: true, substitute: { a: 'b' } })
    expect(proxied).toEqual({ hosts: ['a'], upstreams: ['http://x'], substitute: { a: 'b' }, rule: [], exclude: [] })
  })
})

describe('the browser challenge', () => {
  it('is written as briefly as it can be', () => {
    expect(tidyChallenge({})).toBeUndefined()
    expect(tidyChallenge({ mode: 'off' })).toBeUndefined()
    expect(tidyChallenge({ mode: 'always' })).toBe('always')
    expect(tidyChallenge({ mode: 'always', kind: 'pow', difficulty: undefined })).toBe('always')
    expect(tidyChallenge({ mode: 'suspicious', kind: 'js', suspect_rate: 30 })).toEqual({ mode: 'suspicious', kind: 'js', suspect_rate: 30 })
    // Switched off, the rest is kept for when it is switched on again.
    expect(tidyChallenge({ mode: 'off', difficulty: 20 })).toEqual({ difficulty: 20 })
    expect(challengeOf({ challenge: 'always' })).toEqual({ mode: 'always' })
    expect(challengeOf({})).toEqual({})
  })
  it('survives a save, on sites and routes', () => {
    const out = tidy({ hosts: ['a'], upstreams: ['http://x'], challenge: { mode: 'always', difficulty: 18 }, route: [{ path: '/api/*', challenge: 'off' }, { path: '/x' }] })
    expect(out.challenge).toEqual({ mode: 'always', difficulty: 18 })
    expect(out.route).toEqual([{ path: '/api/*', challenge: 'off' }, { path: '/x' }])
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], challenge: 'off' }).challenge).toBeUndefined()
  })
})

describe('several upstreams', () => {
  const two = ['http://a:1', 'http://b:1']

  it('keeps a policy, a retry and a ban that say something', () => {
    const site = tidy({ hosts: ['a.example'], upstreams: two, balance: 'cookie', retry: { on: [502, 'timeout'], non_idempotent: false }, ban: { after: 5, for_secs: 60 } })
    expect(site.balance).toBe('cookie')
    expect(site.retry).toEqual({ on: [502, 'timeout'] })
    expect(site.ban).toEqual({ after: 5, for_secs: 60 })
  })

  it('drops what says nothing: the default policy, a retry on nothing, a ban after no refusals', () => {
    const site = tidy({ hosts: ['a.example'], upstreams: two, balance: 'round_robin', retry: { on: [] }, ban: { after: 0 } })
    expect('balance' in site || 'retry' in site || 'ban' in site).toBe(false)
  })

  it('one upstream has no one to share with or to retry on', () => {
    const site = tidy({ hosts: ['a.example'], upstreams: ['http://a:1'], balance: 'cookie', retry: { on: [503] } })
    expect('balance' in site || 'retry' in site).toBe(false)
  })

  it('a named cookie is a table, and stays one', () => {
    const balance = { policy: 'cookie' as const, cookie: 'srv' }
    expect(policyOf({ balance })).toBe('cookie')
    expect(tidy({ hosts: ['a.example'], upstreams: two, balance }).balance).toEqual(balance)
    expect(policyOf({})).toBe('round_robin')
  })

  it('reads retry causes as typed', () => {
    expect(retryCauses('502, 503 TIMEOUT 5xx')).toEqual([502, 503, 'timeout', '5xx'])
    expect(retryText([502, 'timeout'])).toBe('502, timeout')
  })

  it('a site that serves files has neither', () => {
    const site = forKind({ hosts: ['a.example'], root: '/srv', balance: 'random', retry: { on: [503] } }, 'files')
    expect('balance' in site || 'retry' in site).toBe(false)
  })
})

describe('upstream weights', () => {
  it('shows a weight as `weight=N` after the address', () => {
    expect(upstreamLines(['http://a:1', { url: 'http://b:1', weight: 3 }, { url: 'http://c:1', weight: 1 }])).toEqual(['http://a:1', 'http://b:1 weight=3', 'http://c:1'])
  })
  it('writes a weight other than 1 as a table, and keeps lines it cannot read', () => {
    expect(upstreamEntries(['http://a:1', ' http://b:1  weight = 3 ', 'http://c:1 weight=1', '', 'http://d:1 weight=x'])).toEqual([
      'http://a:1',
      { url: 'http://b:1', weight: 3 },
      'http://c:1',
      'http://d:1 weight=x',
    ])
    expect(tidy({ hosts: ['a'], upstreams: ['http://a:1 weight=2', 'http://b:1'] }).upstreams).toEqual([{ url: 'http://a:1', weight: 2 }, 'http://b:1'])
  })
})

describe('a route with its own upstreams', () => {
  it('has the site’s health check, its own, or none', () => {
    const route = (health_check?: { path: string } | false) => tidyRoute({ path: '/api/*', upstreams: ['http://api:1'], health_check })
    expect(route().health_check).toBeUndefined()
    expect(route(false).health_check).toBe(false)
    expect(route({ path: ' /ping ' }).health_check).toEqual({ path: '/ping' })
    expect(route({ path: ' ' }).health_check).toBeUndefined()
    // Without upstreams of its own there is nothing to check.
    expect(tidyRoute({ path: '/x', root: '/srv', health_check: false }).health_check).toBeUndefined()
  })
})

describe('the challenge’s fingerprints', () => {
  it('keeps the lines filled in, and drops the list when none is', () => {
    expect(tidyChallenge({ mode: 'suspicious', suspect_ja4: [' t13d1715h2_* ', '', 't12i*'] })).toEqual({ mode: 'suspicious', suspect_ja4: ['t13d1715h2_*', 't12i*'] })
    expect(tidyChallenge({ mode: 'suspicious', suspect_ja4: ['', ' '] })).toBe('suspicious')
  })
})

describe('a route chosen by more than its path', () => {
  it('keeps its methods and conditions, and needs no path for them', () => {
    expect(tidyRoute({ path: '/api/*', methods: [' POST ', ''], when: [{ field: 'header:x-api-version', equals: '2' }], upstreams: ['http://v2:1'] })).toEqual({
      path: '/api/*',
      methods: ['POST'],
      when: [{ field: 'header:x-api-version', equals: '2' }],
      upstreams: ['http://v2:1'],
    })
    expect(tidyRoute({ path: '', when: [{ field: 'cookie:canary', equals: 'yes' }], upstreams: ['http://c:1'] })).toEqual({ when: [{ field: 'cookie:canary', equals: 'yes' }], upstreams: ['http://c:1'] })
  })
})

describe('substitute on a proxied site', () => {
  it('is kept for a site that forwards, with its every-time flag', () => {
    const out = tidy({ hosts: ['a'], upstreams: ['http://x'], substitute: { 'http://internal': 'https://example.com' }, substitute_all: true })
    expect(out.substitute).toEqual({ 'http://internal': 'https://example.com' })
    expect(out.substitute_all).toBe(true)
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], substitute_all: true }).substitute_all).toBeUndefined()
    expect(forKind({ hosts: ['a'], redirect: 'https://b', substitute: { a: 'b' } }, 'redirect').substitute).toBeUndefined()
    expect(tidyRoute({ path: '/api/*', upstreams: ['http://y'], substitute: { a: 'b' }, substitute_all: true })).toMatchObject({ substitute: { a: 'b' }, substitute_all: true })
  })
})

describe('the cache setting', () => {
  it('belongs to sites that forward, and routes keep their own', () => {
    expect(tidy({ hosts: ['a'], upstreams: ['http://x'], cache: true }).cache).toBe(true)
    expect(forKind({ hosts: ['a'], root: '/srv', cache: true }, 'files').cache).toBeUndefined()
    expect(tidyRoute({ path: '/api/*', cache: false })).toMatchObject({ cache: false })
  })
})

describe('whole requests', () => {
  it('are kept through tidy, as a mode or a table', () => {
    expect(tidy({ hosts: ['a.example'], upstreams: ['http://x'], capture: 'detected' }).capture).toBe('detected')
    expect(tidy({ hosts: ['a.example'], upstreams: ['http://x'], capture: { when: 'detected', body: '1MB', mask: [] } }).capture).toEqual({ when: 'detected', body: '1MB', mask: [] })
  })

  it('read as HTTP text', () => {
    const r: CapturedRequest = { method: 'POST', target: '/login', version: 'HTTP/2', headers: [['host', 'a.example'], ['cookie', 'sid=[masked]']], body_length: 9, body: "id=1' or", body_encoding: 'text', body_truncated: true }
    expect(requestText(r)).toBe("POST /login HTTP/1.1\nhost: a.example\ncookie: sid=[masked]\n\nid=1' or")
    expect(requestText({ ...r, body: '/wAB', body_encoding: 'base64' })).toBe('POST /login HTTP/1.1\nhost: a.example\ncookie: sid=[masked]\n')
  })
})
