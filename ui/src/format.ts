import i18n from './i18n'

const locale = () => (i18n.language === 'tr' ? 'tr-TR' : 'en-GB')

/** Date and time to the minute (seconds when asked), in the browser's zone. */
export function dateTime(ms: number, seconds = false): string {
  return new Intl.DateTimeFormat(locale(), {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: seconds ? '2-digit' : undefined,
  }).format(new Date(ms))
}

export function time(ms: number): string {
  return new Intl.DateTimeFormat(locale(), { hour: '2-digit', minute: '2-digit' }).format(new Date(ms))
}

export function number(n: number): string {
  return new Intl.NumberFormat(locale()).format(n)
}

/** A length of time in the largest sensible unit: "3 d", "5 h", "12 min". */
export function duration(seconds: number): string {
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ['day', 86400],
    ['hour', 3600],
    ['minute', 60],
  ]
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) {
      return new Intl.NumberFormat(locale(), { style: 'unit', unit, unitDisplay: 'long', maximumFractionDigits: 0 }).format(Math.floor(seconds / size))
    }
  }
  return new Intl.NumberFormat(locale(), { style: 'unit', unit: 'second', unitDisplay: 'long' }).format(Math.max(0, Math.floor(seconds)))
}
