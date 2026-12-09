import type { RouteLocationRaw } from 'vue-router'
import { api, problemCode } from '../api/client'
import type { components } from '../api/schema'
import { toDateInput } from './format'
import type { KpiCell } from './overview'
import type { Page, ListParams } from './listQuery'

/** The numbers of one day (schema paddock.compliance.v1, plan M21 amendment 2026-12-08 a). */
export type ComplianceMetrics = components['schemas']['ComplianceMetrics']
/** A stored daily snapshot: the numbers, their hash and the audit event that sealed them. */
export type ComplianceSnapshot = components['schemas']['ComplianceSnapshot']
/** The counts of one baseline check on a day. */
export type ComplianceBaselineCheck = components['schemas']['ComplianceBaselineCheck']

/** The trend ranges in days. */
export const trendRanges = [30, 90, 365] as const
export type TrendRange = (typeof trendRanges)[number]

/** A count that stops at this value means "more than 10000" (ADR 0018). */
const cappedAt = 10001

/** The number as shown: the capped value reads "more than 10000". */
export function countText(n: number, locale: string): string {
  return n >= cappedAt ? '>' + (cappedAt - 1).toLocaleString(locale) : n.toLocaleString(locale)
}

/** Today as the UTC day the snapshots are named after. */
export function utcToday(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10)
}

/** The UTC day offset days before day. */
export function dayMinus(day: string, offset: number): string {
  const d = new Date(day + 'T00:00:00Z')
  d.setUTCDate(d.getUTCDate() - offset)
  return d.toISOString().slice(0, 10)
}

/** The live numbers; the problem code on failure. */
export async function getComplianceCurrent(): Promise<ComplianceMetrics | string> {
  const { data, error } = await api.GET('/api/v1/compliance/current')
  return data ?? problemCode(error)
}

/** The stored snapshot of a day; the problem code on failure (not_found for a day without one). */
export async function getComplianceSnapshot(day: string): Promise<ComplianceSnapshot | string> {
  const { data, error } = await api.GET('/api/v1/compliance/snapshots/{day}', { params: { path: { day } } })
  return data ?? problemCode(error)
}

/** The stored snapshots of the last range days up to day, oldest first, read page by page; the problem code on failure. */
export async function getComplianceTrend(day: string, range: TrendRange): Promise<ComplianceSnapshot[] | string> {
  const out: ComplianceSnapshot[] = []
  for (let page = 1; ; page++) {
    const { data, error } = await api.GET('/api/v1/compliance/snapshots', {
      params: { query: { from: dayMinus(day, range - 1), to: day, sort: 'day', page, page_size: 100 } },
    })
    if (!data) return problemCode(error)
    out.push(...data.items)
    if (out.length >= data.total || data.items.length === 0) return out
  }
}

/** The URL of an export; the browser fetches it with the session cookie and names the file after the response. */
export function complianceExportUrl(from: string, to: string, format: 'json' | 'csv'): string {
  return '/api/v1/compliance/snapshots/export?' + new URLSearchParams({ format, from, to }).toString()
}

/** One headline number: its message-key label, its value in the metrics and whether a higher value is worse. */
interface Headline {
  key: string
  label: string
  note: string
  value: (m: ComplianceMetrics) => number
  /** Rises are good (compliant devices) or bad (open findings). */
  good: boolean
  link?: RouteLocationRaw
}

/** The headline numbers of plan M21 amendment 2026-12-08 a point 2, in the order of the strip and the trends. */
export const headlines: Headline[] = [
  { key: 'devices-active', label: 'compliance.kpi.devicesActive', note: 'compliance.kpi.devicesActiveNote', good: true,
    value: (m) => m.devices.active, link: { path: '/devices', query: { state: 'active' } } },
  { key: 'encryption', label: 'compliance.kpi.encryption', note: 'compliance.kpi.encryptionNote', good: true,
    value: (m) => m.encryption.compliant },
  { key: 'agent', label: 'compliance.kpi.agent', note: 'compliance.kpi.agentNote', good: true, value: (m) => m.agent.current },
  { key: 'stale-critical', label: 'compliance.kpi.staleCritical', note: 'compliance.kpi.staleCriticalNote', good: false,
    value: (m) => m.contact.stale_critical },
  { key: 'security-overdue', label: 'compliance.kpi.securityOverdue', note: 'compliance.kpi.securityOverdueNote', good: false,
    value: (m) => m.updates.security_overdue },
  { key: 'past-sla', label: 'compliance.kpi.pastSla', note: 'compliance.kpi.pastSlaNote', good: false,
    value: (m) => m.vulnerabilities.devices_past_sla },
  { key: 'baseline', label: 'compliance.kpi.baseline', note: 'compliance.kpi.baselineNote', good: true,
    value: (m) => m.baseline.devices_all_passing },
  { key: 'tamper', label: 'compliance.kpi.tamper', note: 'compliance.kpi.tamperNote', good: false, value: (m) => m.findings.tamper_open },
]

/**
 * The strip of the chosen day. Vulnerabilities are CVEs, not devices, and say so in the note; the live view links
 * nowhere but the device list, a stored day has no list to link to.
 */
export function complianceCells(m: ComplianceMetrics, locale: string, live: boolean): KpiCell[] {
  return headlines.map((h) => {
    const n = h.value(m)
    const noteValues: Record<string, number> = { cves: m.vulnerabilities.cves_critical + m.vulnerabilities.cves_high, total: m.devices.active }
    return {
      key: h.key, label: h.label, value: countText(n, locale), note: h.note, noteValues,
      status: h.good ? 'neutral' : n > 0 ? 'warn' : 'ok',
      ...(live && h.link ? { to: h.link } : {}),
    }
  })
}

/** One trend: the stored values of a headline number, oldest first, and the days they belong to. */
export interface Trend {
  key: string
  label: string
  days: string[]
  values: number[]
  first: number
  last: number
  min: number
  max: number
}

/** A trend per headline number over the snapshots; the days without a snapshot have no point. */
export function trends(snapshots: ComplianceSnapshot[]): Trend[] {
  return headlines.map((h) => {
    const values = snapshots.map((s) => h.value(s.metrics))
    return {
      key: h.key, label: h.label, days: snapshots.map((s) => s.day), values,
      first: values[0] ?? 0, last: values[values.length - 1] ?? 0,
      min: values.length ? Math.min(...values) : 0, max: values.length ? Math.max(...values) : 0,
    }
  })
}

/** The baseline checks of a day for DataList: search, sort and paging run here, the API returns the day whole. */
export function pageOfDayChecks(checks: ComplianceBaselineCheck[], title: (key: string) => string, p: ListParams): Page<ComplianceBaselineCheck> {
  const q = (p.q ?? '').toLowerCase()
  const rows = checks.filter((c) => q === '' || title(c.key).toLowerCase().includes(q) || c.key.toLowerCase().includes(q))
  const desc = p.sort.startsWith('-')
  const field = desc ? p.sort.slice(1) : p.sort
  const value = (c: ComplianceBaselineCheck): number | string => {
    switch (field) {
      case 'failing': return c.failing
      case 'passing': return c.passing
      case 'unanswered': return c.unanswered
      default: return title(c.key).toLowerCase()
    }
  }
  rows.sort((a, b) => {
    const x = value(a)
    const y = value(b)
    const cmp = x < y ? -1 : x > y ? 1 : 0
    return (desc ? -cmp : cmp) || a.key.localeCompare(b.key)
  })
  const start = (p.page - 1) * p.page_size
  return {
    items: rows.slice(start, start + p.page_size), page: p.page, page_size: p.page_size, total: rows.length, total_capped: false, sort: p.sort,
  }
}

/** The audit log filtered to the sealing event of a snapshot: its code and the local day it was recorded on. */
export function sealingEventLink(s: ComplianceSnapshot): RouteLocationRaw {
  const taken = toDateInput(new Date(s.taken_at))
  return { name: 'audit', query: { code: 'compliance.snapshot_recorded', from: taken, to: taken } }
}
