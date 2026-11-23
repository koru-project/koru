import { describe, expect, it } from 'vitest'
import { ambiguousPath, buildExclusion } from './ExcludeDialog'
import { tidy } from './SiteEditor'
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
})
