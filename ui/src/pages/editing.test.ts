import { describe, expect, it } from 'vitest'
import { ambiguousPath, buildExclusion } from './ExcludeDialog'
import { tidy } from './SiteEditor'
import { formatHeaders, parseHeaders } from '../components/ui'
import type { Finding } from '../api'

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

describe('header lines', () => {
  it('reads Name: value lines; a name alone removes the header', () => {
    const headers = parseHeaders('X-Env: prod\nServer:\n\nX-Frame-Options:DENY\nVia')
    expect(headers).toEqual({ 'X-Env': 'prod', Server: '', 'X-Frame-Options': 'DENY', Via: '' })
    expect(formatHeaders(headers)).toBe('X-Env: prod\nServer:\nX-Frame-Options: DENY\nVia:')
    expect(formatHeaders(undefined)).toBe('')
  })
})
