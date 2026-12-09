import { api, listPage, problemCode } from '../api/client'
import type { components } from '../api/schema'
import type { ListFilter, ListParams, Page } from './listQuery'

/** The compliance baseline of the organization with the pass, fail and unanswered counts per check (plan M21). */
export type Baseline = components['schemas']['Baseline']
/** One baseline check with its counts and the organization's exception. */
export type BaselineCheck = components['schemas']['BaselineCheck']
/** A device of the list of one check. */
export type BaselineDevice = components['schemas']['BaselineDevice']
/** One check's result on a device. */
export type DeviceBaselineResult = components['schemas']['DeviceBaselineResult']
/** The result a device list of one check shows. */
export type BaselineResult = BaselineDevice['result']

const csrf = { 'X-Paddock-CSRF': '1' } as const

/** The bounds of an exception reason (the server's rule). */
export const reasonMin = 2
export const reasonMax = 500

/** The severity filter of the check list; the order is the scale, highest first. */
export const baselineSeverities = ['high', 'medium', 'low'] as const

/** The filter of the checks by severity. */
export const baselineSeverityFilter: ListFilter = {
  kind: 'enum', key: 'severity', label: 'baseline.severity',
  options: baselineSeverities.map((value) => ({ value, title: 'inventory.severities.' + value })),
}

/** The result filter of a check's device list; the server defaults to failing. */
export const baselineResultFilter: ListFilter = {
  kind: 'enum', key: 'result', label: 'baseline.result',
  options: (['failing', 'passing', 'unanswered'] as const).map((value) => ({ value, title: 'baseline.results.' + value })),
}

/** The baseline; the problem code on failure. */
export async function getBaseline(): Promise<Baseline | string> {
  const { data, error } = await api.GET('/api/v1/baseline')
  return data ?? problemCode(error)
}

/** Switches the baseline and replaces the exceptions; the problem code on failure, otherwise an empty string. */
export async function saveBaselineSettings(enabled: boolean, exceptions: { check_key: string; reason: string }[]): Promise<string> {
  const { data, error } = await api.PUT('/api/v1/settings/baseline', { params: { header: csrf }, body: { enabled, exceptions } })
  return data ? '' : problemCode(error)
}

/** The exceptions of the baseline as the settings body takes them. */
export function exceptionsOf(checks: BaselineCheck[]): { check_key: string; reason: string }[] {
  return checks.filter((c) => c.excepted).map((c) => ({ check_key: c.key, reason: c.exception_reason }))
}

const severityRank: Record<string, number> = { high: 0, medium: 1, low: 2 }

/** The sort values of the check list; "-" sorts descending. */
export const baselineSorts = ['title', 'severity', 'failing', 'passing', 'unanswered'] as const

/**
 * One page of the checks for DataList. The API returns the whole catalog (about twenty checks) in one answer, so
 * search, filter, sort and paging run here; the title is the translated one, which is what the user sees and searches.
 */
export function pageOfChecks(checks: BaselineCheck[], title: (key: string) => string, p: ListParams): Page<BaselineCheck> {
  const q = (p.q ?? '').toLowerCase()
  const severities = (p.severity as string[] | undefined) ?? []
  const rows = checks.filter(
    (c) =>
      (severities.length === 0 || severities.includes(c.severity)) &&
      (q === '' || title(c.key).toLowerCase().includes(q) || c.key.toLowerCase().includes(q)),
  )
  const desc = p.sort.startsWith('-')
  const field = desc ? p.sort.slice(1) : p.sort
  const value = (c: BaselineCheck): number | string => {
    switch (field) {
      case 'severity': return severityRank[c.severity] ?? 3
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

/** One page of the devices of a check by result for DataList. */
export function listBaselineCheckDevices(key: string): (p: ListParams) => Promise<Page<BaselineDevice>> {
  return async (p) => {
    const results = (p.result as BaselineResult[] | undefined) ?? []
    return listPage(
      await api.GET('/api/v1/baseline/{key}/devices', {
        params: {
          path: { key },
          query: {
            page: p.page, page_size: p.page_size, q: p.q, sort: p.sort as 'hostname' | '-hostname' | 'failing_since' | '-failing_since',
            result: results.length === 1 ? results[0] : undefined,
          },
        },
      }),
    )
  }
}

/** One page of a device's check results for DataList. */
export function listDeviceBaseline(id: string): (p: ListParams) => Promise<Page<DeviceBaselineResult>> {
  return async (p) =>
    listPage(
      await api.GET('/api/v1/devices/{id}/baseline', {
        params: {
          path: { id },
          query: {
            page: p.page, page_size: p.page_size, q: p.q,
            sort: p.sort as 'key' | '-key' | 'severity' | '-severity' | 'failing_since' | '-failing_since',
          },
        },
      }),
    )
}
