import type { AuditEvent } from '../api/client'

/** Formats an RFC 3339 timestamp in the browser's time zone. */
export function formatDateTime(iso: string, locale: string): string {
  return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'medium' }).format(new Date(iso))
}

/** Formats the time of an RFC 3339 timestamp as hours and minutes in the browser's time zone and the locale's clock. */
/** Formats a byte count in GiB with one decimal (memory, plan M8d decision 9); null for 0 (not reported). */
export function formatGiB(bytes: number, locale: string): string | null {
  if (!bytes) return null
  return new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(bytes / 2 ** 30) + ' GiB'
}

/** Formats a byte count in GB with one decimal (disk size, plan M8d decision 9); null for 0 (not reported). */
export function formatGB(bytes: number, locale: string): string | null {
  if (!bytes) return null
  return new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(bytes / 1e9) + ' GB'
}

/** Formats a byte count in whole MiB (room in /boot, plan M8e amendment 2026-10-21 item 19), rounded by round: up for
 * what is needed and down for what is free, so the text never shows enough room where the device found too little. */
export function formatMiB(bytes: number, locale: string, round: (mib: number) => number): string {
  return new Intl.NumberFormat(locale, { maximumFractionDigits: 0 }).format(round(bytes / 2 ** 20)) + ' MiB'
}

export function formatTime(iso: string, locale: string): string {
  return new Intl.DateTimeFormat(locale, { timeStyle: 'short' }).format(new Date(iso))
}

type Translate = (key: string, values?: Record<string, unknown>) => string
type Exists = (key: string) => boolean

/**
 * Renders an audit event from the message key audit.<code> with its params. Events themselves are never
 * translated or rewritten; unknown codes or incomplete params fall back to a generic sentence naming the code. The device an event
 * concerns names it by its current hostname (resolved by the server at read time, plan M7c decision 32); the
 * target id is the last resort.
 */
export function auditText(t: Translate, te: Exists, ev: AuditEvent): string {
  const key = 'audit.' + ev.code
  const actor = ev.actor.display ?? ev.actor.type
  // The specific sentence needs parameters a denied or failed attempt never recorded, and a code newer than the
  // catalog has none; the stored code stays untouched and is only wrapped in a readable sentence.
  const generic = () => {
    const outcomeKey = 'audit.fallback.' + ev.outcome
    return t(te(outcomeKey) ? outcomeKey : 'audit.fallback.unknown', { actor, code: ev.code })
  }
  if (!te(key)) return generic()
  const hostname = ev.target?.display ? undefined : (ev.device?.hostname ?? undefined)
  const fallback = ev.target?.display || ev.target?.id || ''
  const deviceTarget = ev.target?.type === 'device' && ev.target.id === ev.device?.id
  const values: Record<string, unknown> = {
    ...ev.params,
    actor,
    target: (deviceTarget ? hostname : undefined) ?? fallback,
  }
  if (values.name === undefined) values.name = ev.target?.display ?? ''
  if (values.slug === undefined) values.slug = ev.target?.display ?? ''
  if (values.hostname === undefined) values.hostname = hostname ?? fallback
  try {
    return t(key, values)
  } catch {
    return generic()
  }
}

/** Converts a date input value (YYYY-MM-DD, local) to RFC 3339 at local midnight; end=true takes the next midnight. */
export function dateInputToRFC3339(value: string, end: boolean): string | undefined {
  if (!value) return undefined
  const [y, m, d] = value.split('-').map(Number)
  const date = new Date(y, m - 1, d + (end ? 1 : 0))
  return date.toISOString()
}

export function toDateInput(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}
