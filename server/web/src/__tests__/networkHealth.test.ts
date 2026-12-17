import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { defineComponent, h, provide, ref } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { VApp } from 'vuetify/components'
import { createPinia, setActivePinia } from 'pinia'
import type { AuditEvent, DeviceResourceStatus } from '../api/client'
import AuditEventList from '../components/AuditEventList.vue'
import { createPortalI18n } from '../i18n'
import { deviceDetailKey, type DevicePage } from '../lib/deviceDetailPage'
import { parseNetworkHealth } from '../lib/networkHealth'
import { compileWarningMessage } from '../lib/software'
import { vuetify } from '../plugins/vuetify'
import DeviceApplyStatus from '../views/DeviceApplyStatus.vue'

const get = vi.hoisted(() => vi.fn())
vi.mock('../api/client', async (original) => ({
  ...(await original<typeof import('../api/client')>()),
  api: { GET: get },
}))

const wireGuardID = '0199c0a0-0000-7000-8000-00000000a001'
const wifiID = '0199c0a0-0000-7000-8000-00000000a002'
const page = <T>(items: T[]) => ({ data: { items, page: 1, page_size: 100, total: items.length, total_capped: false, sort: 'name' } })

function status(message: string): DeviceResourceStatus {
  return { resource_id: 'network', type: 'network', status: 'failed', message, changes: [], bundle_version: 7, occurred_at: '2026-12-17T10:00:00Z', report_mode: 'enforce' }
}

let wrapper: VueWrapper | null = null
beforeEach(() => {
  get.mockReset()
})
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

async function mountTab(resources: DeviceResourceStatus[], locale: 'en' | 'de' = 'en'): Promise<void> {
  get.mockImplementation((path: string) => {
    if (path === '/api/v1/network/wireguard-profiles') return Promise.resolve(page([{ id: wireGuardID, name: 'office-vpn' }]))
    if (path === '/api/v1/network/wifi-profiles') return Promise.resolve(page([{ id: wifiID, name: 'office' }]))
    if (path === '/api/v1/network/ca-certificates') return Promise.resolve(page([]))
    if (path.endsWith('/bundles')) return Promise.resolve(page([]))
    return Promise.resolve({ data: { items: resources, page: 1, page_size: 25, total: resources.length, total_capped: false, sort: 'resource_id' } })
  })
  const pinia = createPinia()
  setActivePinia(pinia)
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/devices/:id/apply-status', name: 'device-apply-status', component: DeviceApplyStatus }] })
  await router.push('/devices/d1/apply-status')
  const devicePage = { device: ref({ id: 'd1', config_status: { applied: 0, failed: 1, pending: 0, drift_corrected: 0, plan_errors: 0 } }) } as unknown as DevicePage
  const Frame = defineComponent({
    setup() {
      provide(deviceDetailKey, devicePage)
      return () => h(VApp, null, { default: () => h(DeviceApplyStatus) })
    },
  })
  wrapper = mount(Frame, { global: { plugins: [createPortalI18n(locale), vuetify, pinia, router] }, attachTo: document.body })
  await flushPromises()
}

describe('parseNetworkHealth', () => {
  it('splits the lines of the agent message and keeps an unknown line as reported', () => {
    expect(parseNetworkHealth(`name_conflict: ${wifiID}\nreactivate_failed: ${wireGuardID}; something new: x`)).toEqual([
      { code: 'name_conflict', subject: wifiID, text: `name_conflict: ${wifiID}` },
      { code: 'reactivate_failed', subject: wireGuardID, text: `reactivate_failed: ${wireGuardID}` },
      { code: null, subject: '', text: 'something new: x' },
    ])
  })
})

describe('network health on the device apply status (PDK-1188)', () => {
  it('names the held profile and the reason instead of the agent code', async () => {
    await mountTab([status(`name_conflict: ${wifiID}\nreactivate_failed: ${wireGuardID}`)])
    const lines = [...document.querySelectorAll('[data-testid="network-health"] li')].map((li) => li.textContent?.trim())
    expect(lines).toEqual([
      'office is kept as it is: another profile of the device would write the same connection name.',
      'The VPN connection of office-vpn could not be brought up again with its new key. The device tries again and gives up after the fourth attempt.',
    ])
    expect(document.body.textContent).not.toContain('name_conflict')
  })

  it('falls back to the profile ID when the name cannot be read, and speaks German', async () => {
    get.mockReset()
    await mountTab([status('secret_unreadable: 0199c0a0-0000-7000-8000-00000000ffff')], 'de')
    const text = document.querySelector('[data-testid="network-health"]')?.textContent ?? ''
    expect(text).toContain('0199c0a0-0000-7000-8000-00000000ffff bleibt unverändert')
    expect(text).toContain('lässt sich mit dem Schlüssel des Geräts nicht öffnen')
  })

  it('leaves the message of every other resource as reported', async () => {
    await mountTab([{ ...status('unit not found'), resource_id: 'unit:foo.service', type: 'unit' }])
    expect(document.querySelector('[data-testid="network-health"]')).toBeNull()
    expect(document.body.textContent).toContain('unit not found')
  })
})

describe('uninstall steps in the audit details (plan M22 decision 100)', () => {
  it('shows after_report as "Runs after the report" in both locales and a failure as stored', async () => {
    const event = {
      event_id: 'e1', occurred_at: '2026-12-17T12:00:05Z', recorded_at: '2026-12-17T12:00:05Z', code: 'device.uninstalled', outcome: 'success',
      source: 'device-api', correlation_id: 'c1', actor: { type: 'device', step_up: false }, target: { type: 'device', id: 'd1', display: '' },
      params: { mode: 'leave', outcome: 'ok', steps: { managed_files: 'skipped', network_profiles: 'after_report', packages: 'failed: apt busy' } },
      device: { id: 'd1', hostname: 'lap-1' },
    } as unknown as AuditEvent
    for (const [locale, label] of [['en', 'Runs after the report'], ['de', 'Läuft nach dem Bericht']] as const) {
      const pinia = createPinia()
      setActivePinia(pinia)
      const stub = { render: () => null }
      const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/audit', component: stub }, { path: '/devices/:id', name: 'device', component: stub }] })
      await router.push('/audit')
      const fetch = () => Promise.resolve({ items: [event], page: 1, page_size: 25, total: 1, total_capped: false, sort: '-occurred_at' })
      const w = mount(() => h(VApp, null, { default: () => h(AuditEventList, { fetch }) }), {
        global: { plugins: [createPortalI18n(locale), vuetify, router, pinia] }, attachTo: document.body,
      })
      await flushPromises()
      await w.find('button[aria-expanded]').trigger('click')
      const details = w.find('[data-testid="audit-details"]').text()
      expect(details).toContain('params.steps.network_profiles')
      expect(details).toContain(label)
      expect(details).not.toContain('after_report')
      expect(details).toContain('failed: apt busy')
      w.unmount()
    }
  })
})

describe('steps of other audit events stay one stored row', () => {
  it('does not split the steps array of an offboarding event', async () => {
    const event = {
      event_id: 'e2', occurred_at: '2026-12-17T12:00:05Z', recorded_at: '2026-12-17T12:00:05Z', code: 'user.offboarding_started', outcome: 'success',
      source: 'admin-api', correlation_id: 'c2', actor: { type: 'admin', display: 'alice', step_up: true }, target: { type: 'user', id: 'u1', display: '' },
      params: { steps: ['lock_user', 'delete_user'] },
    } as unknown as AuditEvent
    const pinia = createPinia()
    setActivePinia(pinia)
    const stub = { render: () => null }
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/audit', component: stub }] })
    await router.push('/audit')
    const fetch = () => Promise.resolve({ items: [event], page: 1, page_size: 25, total: 1, total_capped: false, sort: '-occurred_at' })
    const w = mount(() => h(VApp, null, { default: () => h(AuditEventList, { fetch }) }), { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
    await flushPromises()
    await w.find('button[aria-expanded]').trigger('click')
    const details = w.find('[data-testid="audit-details"]').text()
    expect(details).toContain('params.steps')
    expect(details).toContain('["lock_user","delete_user"]')
    expect(details).not.toContain('params.steps.0')
    w.unmount()
  })
})

describe('compile warnings for an older agent (PDK-1426, decision 104)', () => {
  const names = new Map([[wifiID, 'office'], [wireGuardID, 'office-vpn'], ['ca1', 'corp-ca']])
  for (const locale of ['en', 'de'] as const) {
    const { t, te } = createPortalI18n(locale).global
    const text = (code: string, params: Record<string, unknown>) => {
      const m = compileWarningMessage({ code, params }, names)
      expect(te(m.key)).toBe(true)
      return t(m.key, m.args)
    }

    it(`names a network item by its name and the desktop policy as such in ${locale}`, () => {
      const need = { required_version: '0.1.0-alpha.13' }
      expect(text('agent_too_old', { resource: `network:wireguard:${wireGuardID}`, ...need })).toContain('office-vpn')
      expect(text('agent_too_old', { resource: `network:wifi:${wifiID}`, ...need })).toContain('office')
      expect(text('agent_too_old', { resource: 'network:ca_certificate:ca1', ...need })).toContain('corp-ca')
      const desktop = text('agent_too_old', { resource: 'desktop', ...need })
      expect(desktop).toContain(locale === 'en' ? 'The desktop policy' : 'Die Desktop-Richtlinie')
      expect(desktop).toContain('0.1.0-alpha.13')
      expect(desktop).not.toMatch(/\bdesktop is\b|^desktop /)
      const named = compileWarningMessage({ code: 'agent_too_old', params: { resource: 'network:wifi:wd', ...need } }, new Map([['wd', 'desktop']]))
      expect(t(named.key, named.args)).not.toContain(locale === 'en' ? 'The desktop policy' : 'Die Desktop-Richtlinie')
      expect(t(named.key, named.args)).toContain('desktop')
    })

    it(`does not blame a missing key alone for secrets_unsupported in ${locale}`, () => {
      const t1 = text('secrets_unsupported', { resource_id: `network:wifi:${wifiID}` })
      expect(t1).toContain('office')
      expect(t1).toMatch(locale === 'en' ? /agent is too old/ : /Agent .* zu alt/)
      expect(t1).toMatch(locale === 'en' ? /no encryption key/ : /keinen Verschlüsselungsschlüssel/)
    })
  }
})
