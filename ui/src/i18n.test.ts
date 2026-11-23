import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import en from './locales/en.json'
import tr from './locales/tr.json'

function keys(o: object, prefix = ''): string[] {
  return Object.entries(o).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, `${prefix}${k}.`) : [`${prefix}${k}`]))
}

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f)
    return statSync(p).isDirectory() ? sources(p) : p.endsWith('.tsx') ? [p] : []
  })
}

describe('locales', () => {
  it('English and Turkish have the same keys', () => {
    expect(keys(tr).sort()).toEqual(keys(en).sort())
  })

  it('every literal key used in the code exists', () => {
    const known = new Set(keys(en).map((k) => k.replace(/_(one|other)$/, '')))
    const missing: string[] = []
    for (const file of sources(__dirname)) {
      const text = readFileSync(file, 'utf8')
      for (const m of text.matchAll(/\bt\(\s*'([a-zA-Z_.]+)'/g)) if (!known.has(m[1])) missing.push(`${file}: ${m[1]}`)
      for (const m of text.matchAll(/\bkey: '([a-zA-Z_]+\.[a-zA-Z_.]+)'/g)) if (!known.has(m[1])) missing.push(`${file}: ${m[1]}`)
    }
    expect(missing).toEqual([])
  })
})
