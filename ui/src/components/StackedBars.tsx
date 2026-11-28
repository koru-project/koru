import { useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { number } from '../format'

export interface Series {
  key: string
  label: string
  /** A CSS color, normally a `var(--series-n)` token. */
  color: string
}

export interface Point {
  at: number
  values: number[]
}

const W = 720
const H = 200
const PAD = { top: 8, right: 8, bottom: 22, left: 40 }

function niceMax(v: number): number {
  if (v <= 4) return 4
  const step = 10 ** Math.floor(Math.log10(v))
  for (const m of [1, 2, 4, 5, 10]) if (m * step >= v) return m * step
  return 10 * step
}

/** A bar path with its top corners rounded (the data end) and a square base. */
function bar(x: number, y: number, w: number, h: number, r: number): string {
  const rr = Math.min(r, w / 2, h)
  return `M${x},${y + h}V${y + rr}Q${x},${y} ${x + rr},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h}Z`
}

/**
 * Stacked bars over time, with a legend, a keyboard- and pointer-driven
 * tooltip, and the same numbers as a table.
 */
export function StackedBars({ data, series, label, formatX, tickEvery }: { data: Point[]; series: Series[]; label: string; formatX: (at: number) => string; tickEvery: number }) {
  const { t } = useTranslation()
  const [active, setActive] = useState<number | null>(null)
  const [view, setView] = useState<'chart' | 'table'>('chart')
  const ref = useRef<SVGSVGElement>(null)
  const totals = useMemo(() => data.map((d) => d.values.reduce((a, b) => a + b, 0)), [data])
  const max = niceMax(Math.max(0, ...totals))
  const plotW = W - PAD.left - PAD.right
  const plotH = H - PAD.top - PAD.bottom
  const slot = plotW / Math.max(1, data.length)
  const gap = slot > 6 ? 2 : slot > 3 ? 1 : 0
  const barW = Math.max(1, slot - gap)
  const y = (v: number) => PAD.top + plotH - (v / max) * plotH
  // Whole numbers only: counts have no fractions.
  const ticks = max % 4 === 0 ? [0, max / 4, max / 2, (3 * max) / 4, max] : [0, max / 2, max]

  const pick = (e: PointerEvent<SVGSVGElement>) => {
    const box = ref.current?.getBoundingClientRect()
    if (!box) return
    const x = ((e.clientX - box.left) / box.width) * W - PAD.left
    const i = Math.floor(x / slot)
    setActive(i >= 0 && i < data.length ? i : null)
  }
  const keys = (e: KeyboardEvent) => {
    if (!data.length) return
    const moves: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, Home: -Infinity, End: Infinity }
    if (!(e.key in moves)) return
    e.preventDefault()
    const cur = active ?? data.length - 1
    setActive(Math.min(data.length - 1, Math.max(0, cur + moves[e.key])))
  }

  const tip = active !== null ? data[active] : null
  const tipLeft = active !== null ? ((PAD.left + active * slot + slot / 2) / W) * 100 : 0

  return (
    <div className="chart">
      <div className="chart-bar">
        {series.length > 1 ? (
          <div className="legend" aria-hidden>
            {series.map((s) => (
              <span key={s.key}>
                <i style={{ background: s.color }} />
                {s.label}
              </span>
            ))}
          </div>
        ) : (
          <span />
        )}
        <div className="segmented" role="group" aria-label={t('chart.view')}>
          <button type="button" aria-pressed={view === 'chart'} onClick={() => setView('chart')}>
            {t('chart.chart')}
          </button>
          <button type="button" aria-pressed={view === 'table'} onClick={() => setView('table')}>
            {t('chart.tableShort')}
          </button>
        </div>
      </div>
      {view === 'chart' ? (
      <div className="chart-body">
      <svg
        ref={ref}
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={`${label}. ${t('chart.keys')}`}
        tabIndex={0}
        onPointerMove={pick}
        onPointerLeave={() => setActive(null)}
        onKeyDown={keys}
        onBlur={() => setActive(null)}
      >
        <g className="grid">
          {ticks.map((v) => (
            <line key={v} x1={PAD.left} x2={W - PAD.right} y1={y(v)} y2={y(v)} />
          ))}
        </g>
        <g className="axis">
          {ticks.map((v) => (
            <text key={v} x={PAD.left - 6} y={y(v) + 4} textAnchor="end">
              {number(v)}
            </text>
          ))}
          {data.map((d, i) =>
            i % tickEvery === 0 ? (
              <text key={d.at} x={PAD.left + i * slot + slot / 2} y={H - 6} textAnchor="middle">
                {formatX(d.at)}
              </text>
            ) : null,
          )}
        </g>
        {active !== null && <rect className="bar-hit" x={PAD.left + active * slot} y={PAD.top} width={slot} height={plotH} style={{ fill: 'var(--surface-2)' }} />}
        {data.map((d, i) => {
          let base = 0
          const top = d.values.reduce((last, v, s) => (v > 0 ? s : last), -1)
          return (
            <g key={d.at}>
              {d.values.map((v, s) => {
                if (v <= 0) return null
                const y0 = y(base)
                base += v
                const y1 = y(base)
                // A surface-colored gap separates stacked segments.
                const h = Math.max(1, y0 - y1 - (s === top ? 0 : gap > 0 ? 1 : 0))
                const x = PAD.left + i * slot + gap / 2
                return s === top ? <path key={s} d={bar(x, y0 - h, barW, h, barW > 8 ? 4 : barW / 2)} fill={series[s].color} /> : <rect key={s} x={x} y={y0 - h} width={barW} height={h} fill={series[s].color} />
              })}
            </g>
          )
        })}
      </svg>
      {tip && (
        <div className="tooltip" style={{ left: `clamp(0px, calc(${tipLeft}% - 70px), calc(100% - 160px))`, top: 0 }} role="status">
          <div className="tt-title">{formatX(tip.at)}</div>
          {series.map((s, i) => (
            <div className="tt-row" key={s.key}>
              <span className="tt-key" style={{ background: s.color }} />
              <b>{number(tip.values[i])}</b>
              <span className="muted">{s.label}</span>
            </div>
          ))}
        </div>
      )}
      </div>
      ) : (
        <div className="chart-body table-wrap chart-table" tabIndex={0} role="region" aria-label={label}>
          <table>
            <thead>
              <tr>
                <th>{t('chart.time')}</th>
                {series.map((s) => (
                  <th key={s.key} className="num">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data
                .filter((_, i) => totals[i] > 0)
                .reverse()
                .map((d) => (
                  <tr key={d.at}>
                    <td>{formatX(d.at)}</td>
                    {d.values.map((v, i) => (
                      <td key={series[i].key} className="num">
                        {number(v)}
                      </td>
                    ))}
                  </tr>
                ))}
            </tbody>
          </table>
          {totals.every((v) => v === 0) && <p className="muted small">{t('chart.nothing')}</p>}
        </div>
      )}
    </div>
  )
}
