import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import ComplianceView from '../views/Compliance.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'
import {
  complianceCells, complianceExportUrl, countText, dayMinus, pageOfDayChecks, trends, utcToday, type ComplianceMetrics,
  type ComplianceSnapshot, type TrendRange,
} from '../lib/compliance'
import { navigationGroups } from '../lib/navigation'

const today = utcToday()
const yesterday = dayMinus(today, 1)

function metrics(active: number, overrides: Partial<ComplianceMetrics> = {}): ComplianceMetrics {
  return {
    devices: { active, pending: 0, quarantined: 0, report_only: 0 },
    encryption: { compliant: active - 1, not_encrypted: 1, partial: 0, not_reported: 0 },
    agent: { current: active, outdated: 0 },
    contact: { stale_warning: 0, stale_critical: 2 },
    updates: { security_overdue: 3, reboot_pending: 0 },
    vulnerabilities: { cves_critical: 4, cves_high: 5, devices_past_sla: 1 },
    baseline: {
      enabled: 1, devices_evaluated: active, devices_all_passing: active - 2,
      checks: [
        { key: 'bl_aslr_enabled', excepted: 0, passing: active - 1, failing: 1, unanswered: 0 },
        { key: 'bl_secure_boot_enabled', excepted: 1, passing: 0, failing: 0, unanswered: 0 },
      ],
    },
    findings: { tamper_open: 0, tamper_open_older_7d: 0 },
    configuration: { devices_failed: 0 },
    access: { org_admins: 1, org_operators: 1, org_auditors: 1, api_tokens_active: 2 },
    ...overrides,
  }
}

function snapshot(day: string, active: number): ComplianceSnapshot {
  return {
    day, taken_at: day + 'T00:05:00Z', schema: 'paddock.compliance.v1', metrics_sha256: 'ab'.repeat(32),
    sealed_event_id: '0192a0b0-0000-7000-8000-000000000001', metrics: metrics(active),
  }
}

let stored: ComplianceSnapshot[]
let problem: Record<string, string>
const getCurrent = vi.fn<() => Promise<ComplianceMetrics | string>>()
const getDay = vi.fn<(day: string) => Promise<ComplianceSnapshot | string>>()
const getTrend = vi.fn<(day: string, range: TrendRange) => Promise<ComplianceSnapshot[] | string>>()

vi.mock('../lib/compliance', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/compliance')>()),
  getComplianceCurrent: () => getCurrent(),
  getComplianceSnapshot: (day: string) => getDay(day),
  getComplianceTrend: (day: string, range: TrendRange) => getTrend(day, range),
}))

let wrapper: VueWrapper | null = null
let router: Router

beforeEach(() => {
  stored = [snapshot(dayMinus(today, 2), 8), snapshot(yesterday, 9)]
  problem = {}
  getCurrent.mockReset()
  getCurrent.mockImplementation(() => Promise.resolve(problem.current ?? metrics(10)))
  getDay.mockReset()
  getDay.mockImplementation((day) => Promise.resolve(problem.day ?? stored.find((s) => s.day === day) ?? 'not_found'))
  getTrend.mockReset()
  getTrend.mockImplementation(() => Promise.resolve(problem.trend ?? stored))
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

async function mountPage(path: string, role = 'org_auditor'): Promise<VueWrapper> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/compliance', name: 'compliance', component: ComplianceView },
      { path: '/audit', name: 'audit', component: { render: () => h('div') } },
    ],
  })
  await router.push(path)
  await router.isReady()
  wrapper = mount(() => h(VApp, null, { default: () => h(RouterView) }), {
    global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body,
  })
  await flushPromises()
  return wrapper
}

describe('compliance helpers (plan M21 §3.5)', () => {
  it('shows the capped count as more than 10000', () => {
    expect(countText(10001, 'en')).toBe('>10,000')
    expect(countText(42, 'en')).toBe('42')
  })

  it('computes UTC days', () => {
    expect(utcToday(new Date('2026-12-09T23:59:59Z'))).toBe('2026-12-09')
    expect(dayMinus('2026-12-01', 1)).toBe('2026-11-30')
    expect(dayMinus('2026-12-09', 364)).toBe('2025-12-10')
  })

  it('gives the eight headline numbers, warning only for the bad ones above zero, linked only when live', () => {
    const cells = complianceCells(metrics(10), 'en', true)
    expect(cells.map((c) => [c.key, c.value])).toEqual([
      ['devices-active', '10'], ['encryption', '9'], ['agent', '10'], ['stale-critical', '2'], ['security-overdue', '3'],
      ['past-sla', '1'], ['baseline', '8'], ['tamper', '0'],
    ])
    expect(cells.find((c) => c.key === 'tamper')?.status).toBe('ok')
    expect(cells.find((c) => c.key === 'security-overdue')?.status).toBe('warn')
    expect(cells[0].to).toEqual({ path: '/devices', query: { state: 'active' } })
    expect(complianceCells(metrics(10), 'en', false)[0].to).toBeUndefined()
  })

  it('builds a trend per headline number from the stored days, oldest first', () => {
    const t = trends(stored).find((x) => x.key === 'devices-active')!
    expect(t.values).toEqual([8, 9])
    expect([t.first, t.last, t.min, t.max]).toEqual([8, 9, 8, 9])
    expect(trends([]).every((x) => x.values.length === 0 && x.max === 0)).toBe(true)
  })

  it('searches, sorts and pages the checks of a day', () => {
    const checks = metrics(10).baseline.checks
    const title = (k: string) => k
    const page = (p: object) => pageOfDayChecks(checks, title, { page: 1, page_size: 10, sort: 'title', ...p })
    expect(page({}).items.map((c) => c.key)).toEqual(['bl_aslr_enabled', 'bl_secure_boot_enabled'])
    expect(page({ sort: '-title' }).items[0].key).toBe('bl_secure_boot_enabled')
    expect(page({ sort: '-failing' }).items[0].key).toBe('bl_aslr_enabled')
    expect(page({ q: 'secure' }).total).toBe(1)
    expect(page({ page: 2, page_size: 10 }).items).toEqual([])
  })

  it('builds the export URL with the range and the format', () => {
    expect(complianceExportUrl('2026-11-10', '2026-12-09', 'csv')).toBe('/api/v1/compliance/snapshots/export?format=csv&from=2026-11-10&to=2026-12-09')
  })

  it('is in the navigation for the organization roles that read it', () => {
    const item = navigationGroups.flatMap((g) => g.items).find((i) => i.to === '/compliance')!
    expect(item.label).toBe('nav.compliance')
    expect(item.testid).toBe('nav-compliance')
  })
})

describe('Compliance page (plan M21 §3.5)', () => {
  it('shows the sentence about what the numbers prove and the live numbers of today', async () => {
    const w = await mountPage('/compliance')
    expect(w.find('h1').text()).toBe('Compliance')
    expect(w.find('[data-testid="compliance-statement"]').text()).toContain('can be falsified by someone with administrator rights')
    expect(w.find('[data-testid="compliance-statement"]').text()).toContain('the hash shown here must equal the hash in the linked audit event')
    expect(w.find('[data-testid="compliance-live-note"]').exists()).toBe(true)
    expect(w.find('[data-testid="compliance-seal"]').exists()).toBe(false)
    expect(w.find('[data-testid="kpi-devices-active"]').text()).toContain('10')
    expect(w.find('[data-testid="compliance-cves"]').text()).toContain('4 critical and 5 high')
    expect(getCurrent).toHaveBeenCalledTimes(1)
    expect(getDay).not.toHaveBeenCalled()
  })

  it('shows a capped CVE count as >10000, as the other capped numbers', async () => {
    getCurrent.mockResolvedValueOnce(metrics(10, { vulnerabilities: { cves_critical: 10001, cves_high: 5, devices_past_sla: 1 } }))
    const w = await mountPage('/compliance')
    expect(w.find('[data-testid="compliance-cves"]').text()).toContain('>10,000 critical and 5 high')
    expect(w.find('[data-testid="compliance-cves"]').text()).toContain('shows as >10000')
  })

  it('shows the date hint as a plain hint, not as an alert', async () => {
    const w = await mountPage('/compliance')
    expect(w.find('[data-testid="compliance-day-hint"]').text()).toBe('Empty shows today, live')
    expect(w.findAll('[role="alert"]').some((a) => a.text().includes('Empty shows today, live'))).toBe(false)
    expect(w.find('input[type="date"]').attributes('aria-describedby')).toBe('compliance-day-hint')
    expect(w.find('[data-testid="compliance-day-hint"]').attributes('role')).toBeUndefined()
  })

  it('shows the stored numbers, the hash and the link to the audit event of a past day', async () => {
    const w = await mountPage('/compliance?day=' + yesterday)
    expect(getDay).toHaveBeenCalledWith(yesterday)
    expect(getCurrent).not.toHaveBeenCalled()
    expect(w.find('[data-testid="kpi-devices-active"]').text()).toContain('9')
    expect(w.find('[data-testid="compliance-hash"]').text()).toBe('ab'.repeat(32))
    expect(w.find('[data-testid="compliance-seal-event"]').text()).toBe('0192a0b0-0000-7000-8000-000000000001')
    const link = w.find('[data-testid="compliance-seal-link"]')
    expect(link.attributes('href')).toContain('code=compliance.snapshot_recorded')
    expect(w.find('[data-testid="compliance-live-note"]').exists()).toBe(false)
  })

  it('offers no audit link to a role that cannot read the audit log', async () => {
    const w = await mountPage('/compliance?day=' + yesterday, 'org_operator')
    expect(w.find('[data-testid="compliance-hash"]').exists()).toBe(true)
    expect(w.find('[data-testid="compliance-seal-link"]').exists()).toBe(false)
  })

  it('says so when a day has no snapshot', async () => {
    const w = await mountPage('/compliance?day=2020-01-01')
    expect(w.find('[data-testid="compliance-no-snapshot"]').text()).toContain('No snapshot for this day')
    expect(w.find('[data-testid="kpi-devices-active"]').exists()).toBe(false)
  })

  it('treats a future or malformed day as today', async () => {
    await mountPage('/compliance?day=2999-01-01')
    expect(getCurrent).toHaveBeenCalledTimes(1)
    wrapper?.unmount()
    getCurrent.mockClear()
    await mountPage('/compliance?day=garbage')
    expect(getCurrent).toHaveBeenCalledTimes(1)
  })

  it('labels an excepted check as excepted instead of showing zero devices', async () => {
    const w = await mountPage('/compliance')
    expect(w.find('[data-testid="compliance-excepted-bl_secure_boot_enabled"]').text()).toBe('Excepted')
    expect(w.find('[data-testid="compliance-excepted-bl_aslr_enabled"]').exists()).toBe(false)
    expect(w.find('[data-testid="compliance-checks"]').text()).toContain('–')
  })

  it('draws a trend per headline number over the chosen range', async () => {
    const w = await mountPage('/compliance')
    expect(getTrend).toHaveBeenCalledWith(today, 30)
    expect(w.findAll('[data-testid^="trend-"]')).toHaveLength(8)
    expect(w.find('[data-testid="trend-devices-active"] svg').exists()).toBe(true)
    expect(w.find('[data-testid="compliance-trend-count"]').text()).toBe('2 stored days in this range')
    await w.find('[data-testid="compliance-range-90"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query.range).toBe('90'))
    await flushPromises()
    expect(getTrend).toHaveBeenLastCalledWith(today, 90)
  })

  it('needs two stored days for a trend line', async () => {
    stored = [snapshot(yesterday, 9)]
    const w = await mountPage('/compliance')
    expect(w.find('[data-testid="trend-devices-active"] svg').exists()).toBe(false)
    expect(w.find('[data-testid="trend-devices-active"]').text()).toContain('At least two stored days')
  })

  it('exports the trend range as JSON and CSV', async () => {
    const w = await mountPage('/compliance')
    expect(w.find('[data-testid="compliance-export-csv"]').attributes('href')).toBe(
      complianceExportUrl(dayMinus(today, 29), today, 'csv'),
    )
    expect(w.find('[data-testid="compliance-export-json"]').attributes('href')).toContain('format=json')
  })

  it('answers a role without access and a failure in words', async () => {
    problem.current = 'forbidden'
    const w = await mountPage('/compliance')
    expect(w.find('[data-testid="compliance-forbidden"]').exists()).toBe(true)
    wrapper?.unmount()
    problem.current = 'internal'
    const w2 = await mountPage('/compliance')
    expect(w2.find('[role="alert"]').exists()).toBe(true)
  })
})
