import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp, VSelect } from 'vuetify/components'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import BaselineView from '../views/Baseline.vue'
import BaselineCheckDevicesView from '../views/BaselineCheckDevices.vue'
import DeviceBaselineView from '../views/DeviceBaseline.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { useSessionStore } from '../stores/session'
import { exceptionsOf, pageOfChecks, type Baseline, type BaselineCheck, type BaselineDevice, type DeviceBaselineResult } from '../lib/baseline'
import type { ListParams, Page } from '../lib/listQuery'
import { navigationGroups } from '../lib/navigation'
import en from '../locales/en.json'
import de from '../locales/de.json'

const getBaseline = vi.fn<() => Promise<Baseline | string>>()
const save = vi.fn<(enabled: boolean, exceptions: { check_key: string; reason: string }[]) => Promise<string>>()
const deviceList = vi.fn<(p: ListParams) => Promise<Page<BaselineDevice>>>()
const deviceResults = vi.fn<(p: ListParams) => Promise<Page<DeviceBaselineResult>>>()

vi.mock('../lib/baseline', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/baseline')>()),
  getBaseline: () => getBaseline(),
  saveBaselineSettings: (enabled: boolean, exceptions: { check_key: string; reason: string }[]) => save(enabled, exceptions),
  listBaselineCheckDevices: () => (p: ListParams) => deviceList(p),
  listDeviceBaseline: () => (p: ListParams) => deviceResults(p),
}))

const keys = Object.keys(en.baseline).filter((k) => k.startsWith('bl_') || k === 'disk_encrypted')

function check(key: string, extra: Partial<BaselineCheck> = {}): BaselineCheck {
  return {
    key, title: key, severity: 'medium', iso: 'A.8.7', cis: '-', bsi: '-', sets: '-', excepted: false, exception_reason: '',
    passing: 1, failing: 0, unanswered: 0, ...extra,
  }
}

function fullBaseline(enabled = true): Baseline {
  return {
    enabled,
    checks: keys.map((key, i) => check(key, {
      severity: (['high', 'medium', 'low'] as const)[i % 3], failing: i === 0 ? 3 : 0, sets: i === 1 ? 'sudo' : '-',
      excepted: i === 2, exception_reason: i === 2 ? 'virtual machines' : '',
    })),
  }
}

function pageOf<T>(items: T[]): Page<T> {
  return { items, page: 1, page_size: 25, total: items.length, total_capped: false, sort: '' }
}

const params = (extra: Partial<ListParams> = {}): ListParams => ({ page: 1, page_size: 25, sort: 'title', ...extra })

describe('baseline catalog messages', () => {
  it('has a title and help for all 20 checks in both locales', () => {
    expect(keys).toHaveLength(20)
    for (const catalog of [en, de]) {
      for (const k of keys) {
        const entry = (catalog.baseline as unknown as Record<string, { title: string; help: string }>)[k]
        expect(entry.title.length).toBeGreaterThan(0)
        expect(entry.help.length).toBeGreaterThan(0)
      }
    }
  })

  it('has the binding disclaimer of plan 6.6 in English', () => {
    expect(en.baseline.disclaimer).toBe(
      'CIS- and BSI-oriented baseline checks. This is not a CIS benchmark assessment and not a BSI certification.',
    )
  })
})

describe('pageOfChecks', () => {
  const checks = [
    check('b', { severity: 'low', failing: 2 }), check('a', { severity: 'high', failing: 5 }), check('c', { severity: 'medium', failing: 2 }),
  ]
  const title = (k: string) => 'Check ' + k

  it('sorts by translated title and by severity scale, descending with "-"', () => {
    expect(pageOfChecks(checks, title, params()).items.map((c) => c.key)).toEqual(['a', 'b', 'c'])
    expect(pageOfChecks(checks, title, params({ sort: '-title' })).items.map((c) => c.key)).toEqual(['c', 'b', 'a'])
    expect(pageOfChecks(checks, title, params({ sort: 'severity' })).items.map((c) => c.key)).toEqual(['a', 'c', 'b'])
    expect(pageOfChecks(checks, title, params({ sort: '-failing' })).items.map((c) => c.key)).toEqual(['a', 'b', 'c'])
  })

  it('filters by severity and searches the title and the key', () => {
    expect(pageOfChecks(checks, title, params({ severity: ['high', 'low'] })).items.map((c) => c.key)).toEqual(['a', 'b'])
    expect(pageOfChecks(checks, title, params({ q: 'check c' })).items.map((c) => c.key)).toEqual(['c'])
    expect(pageOfChecks(checks, title, params({ q: 'zzz' })).total).toBe(0)
  })

  it('pages the result', () => {
    const p = pageOfChecks(checks, title, params({ page: 2, page_size: 10 }))
    expect(p.items).toEqual([])
    expect(p.total).toBe(3)
    expect(pageOfChecks(checks, title, params({ page_size: 10 })).total_capped).toBe(false)
  })

  it('keeps the exceptions of the checks for the settings body', () => {
    expect(exceptionsOf([check('a'), check('b', { excepted: true, exception_reason: 'vm' })])).toEqual([{ check_key: 'b', reason: 'vm' }])
  })

  it('is in the navigation for every organization role', () => {
    const item = navigationGroups.flatMap((g) => g.items).find((i) => i.to === '/compliance/baseline')
    expect(item?.label).toBe('nav.baseline')
    expect(item?.visible({ isPlatform: false, canWrite: false, canDelete: false, canReadAudit: true, canReadGroups: true })).toBe(true)
  })
})

/** Hosts the confirmation dialog like App.vue does. */
const Host = defineComponent({
  setup: () => () => h(VApp, null, {
    default: () => [
      h(RouterView),
      pendingConfirm.value
        ? h(ConfirmDialog, {
          key: pendingConfirm.value.id, modelValue: true, ...pendingConfirm.value.options,
          onConfirm: (a: { reason: string }) => settleConfirm(a), onCancel: () => settleConfirm(false),
        })
        : null,
    ],
  }),
})

let wrapper: VueWrapper | null = null
let router: Router

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

async function mountPage(path: string, role = 'org_admin'): Promise<VueWrapper> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/compliance/baseline', name: 'baseline', component: BaselineView },
      { path: '/compliance/baseline/:key', name: 'baseline-check', component: BaselineCheckDevicesView },
      { path: '/devices/:id/baseline', name: 'device-baseline', component: DeviceBaselineView },
    ],
  })
  await router.push(path)
  await router.isReady()
  wrapper = mount(Host, { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  getBaseline.mockReset()
  getBaseline.mockImplementation(() => Promise.resolve(fullBaseline()))
  save.mockReset()
  save.mockResolvedValue('')
  deviceList.mockReset()
  deviceResults.mockReset()
})

describe('Baseline page', () => {
  it('shows the disclaimer verbatim and the checks with severity, references, sets hint and counts', async () => {
    const w = await mountPage('/compliance/baseline')
    expect(w.get('h1').text()).toBe('Baseline')
    expect(w.get('[data-testid="baseline-disclaimer"]').text()).toBe(en.baseline.disclaimer)
    const text = w.get('[data-testid="baseline-list"]').text()
    expect(text).toContain('AppArmor enforces at least one profile')
    expect(text).toContain('sudo')
    expect(w.get('[data-testid="baseline-failing-bl_apparmor_enforcing"]').text()).toBe('3')
    expect(w.find('[data-testid="baseline-excepted-bl_auto_updates_active"]').exists()).toBe(true)
  })

  it('links a failing count to the device list of that check', async () => {
    const w = await mountPage('/compliance/baseline')
    expect(w.get('[data-testid="baseline-failing-bl_apparmor_enforcing"]').attributes('href')).toBe(
      '/compliance/baseline/bl_apparmor_enforcing?result=failing',
    )
  })

  it('keeps the search in the URL and filters the list', async () => {
    const w = await mountPage('/compliance/baseline?q=firewall')
    const rows = w.get('[data-testid="baseline-list"]').text()
    expect(rows).toContain('Host firewall is enabled')
    expect(rows).not.toContain('AppArmor enforces')
  })

  it('gives an administrator the switch and the exception actions', async () => {
    const w = await mountPage('/compliance/baseline')
    expect(w.find('[data-testid="baseline-switch"]').exists()).toBe(true)
    expect(w.find('[data-testid="baseline-add-bl_apparmor_enforcing"]').exists()).toBe(true)
    expect(w.find('[data-testid="baseline-remove-bl_auto_updates_active"]').exists()).toBe(true)
  })

  it.each(['org_operator', 'org_auditor'])('shows %s neither the switch nor an exception action', async (role) => {
    const w = await mountPage('/compliance/baseline', role)
    expect(w.find('[data-testid="baseline-switch"]').exists()).toBe(false)
    expect(w.find('[data-testid="baseline-state"]').text()).toBe('The baseline is on.')
    expect(w.find('[data-testid^="baseline-add-"]').exists()).toBe(false)
    expect(w.find('[data-testid^="baseline-remove-"]').exists()).toBe(false)
    expect(w.find('[data-testid="baseline-disclaimer"]').exists()).toBe(true)
  })

  it('adds an exception only with a reason of at least two characters', async () => {
    const w = await mountPage('/compliance/baseline')
    await w.get('[data-testid="baseline-add-bl_apparmor_enforcing"]').trigger('click')
    await flushPromises()
    const accept = document.querySelector('[data-testid="confirm-accept"]') as HTMLButtonElement
    expect(accept.disabled).toBe(true)
    const reason = document.querySelector('[data-testid="confirm-reason"] textarea') as HTMLTextAreaElement
    reason.value = 'x'
    reason.dispatchEvent(new Event('input'))
    await flushPromises()
    expect(accept.disabled).toBe(true)
    reason.value = 'No AppArmor on this fleet'
    reason.dispatchEvent(new Event('input'))
    await flushPromises()
    accept.click()
    await flushPromises()
    expect(save).toHaveBeenCalledWith(true, [
      { check_key: 'bl_auto_updates_active', reason: 'virtual machines' },
      { check_key: 'bl_apparmor_enforcing', reason: 'No AppArmor on this fleet' },
    ])
  })

  it('does not save a cancelled exception', async () => {
    const w = await mountPage('/compliance/baseline')
    await w.get('[data-testid="baseline-add-bl_apparmor_enforcing"]').trigger('click')
    await flushPromises()
    ;(document.querySelector('[data-testid="confirm-cancel"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(save).not.toHaveBeenCalled()
  })

  it('removes an exception after a confirmation and keeps the others', async () => {
    const w = await mountPage('/compliance/baseline')
    await w.get('[data-testid="baseline-remove-bl_auto_updates_active"]').trigger('click')
    await flushPromises()
    ;(document.querySelector('[data-testid="confirm-accept"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(save).toHaveBeenCalledWith(true, [])
  })

  it('shows the problem of a failed save inline', async () => {
    save.mockResolvedValue('invalid_request')
    const w = await mountPage('/compliance/baseline')
    await w.get('[data-testid="baseline-remove-bl_auto_updates_active"]').trigger('click')
    await flushPromises()
    ;(document.querySelector('[data-testid="confirm-accept"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(w.get('[role="alert"]').text()).not.toBe('')
  })

  it('says that the baseline is off', async () => {
    getBaseline.mockResolvedValue(fullBaseline(false))
    const w = await mountPage('/compliance/baseline', 'org_auditor')
    expect(w.get('[data-testid="baseline-off"]').text()).toContain('The baseline is off')
  })
})

describe('Baseline device list of a check', () => {
  it('lists the devices with their result and failing-since', async () => {
    deviceList.mockResolvedValue(pageOf<BaselineDevice>([
      { device_id: 'd-1', hostname: 'laptop-1', result: 'failing', failing_since: '2026-12-01T08:00:00Z' },
    ]))
    const w = await mountPage('/compliance/baseline/bl_apparmor_enforcing?result=failing')
    expect(w.get('h1').text()).toBe('AppArmor enforces at least one profile')
    const list = w.get('[data-testid="baseline-device-list"]')
    expect(list.text()).toContain('laptop-1')
    expect(list.text()).toContain('Failing')
    expect(list.find('time').attributes('datetime')).toBe('2026-12-01T08:00:00Z')
    expect(deviceList.mock.calls[0][0].result).toEqual(['failing'])
  })
})

describe('Result filter of a check (single choice)', () => {
  const empty = () => Promise.resolve(pageOf<BaselineDevice>([]))

  it('asks the server for the one result chosen, never two at once', async () => {
    deviceList.mockImplementation(empty)
    await mountPage('/compliance/baseline/bl_apparmor_enforcing?result=passing&result=failing')
    expect(deviceList.mock.calls[0][0].result).toEqual(['passing'])
  })

  it('shows passing devices after choosing Passing in the filter', async () => {
    deviceList.mockImplementation(empty)
    const w = await mountPage('/compliance/baseline/bl_apparmor_enforcing?result=failing')
    const select = w.findAllComponents(VSelect).find((c) => c.attributes('data-testid') === 'list-filter-result')!
    expect(select.props('multiple')).toBe(false)
    select.vm.$emit('update:modelValue', 'passing')
    await flushPromises()
    await vi.waitFor(() => expect(router.currentRoute.value.query.result).toEqual(['passing']))
    await vi.waitFor(() => expect(deviceList.mock.calls.at(-1)?.[0].result).toEqual(['passing']))
  })
})

describe('Device tab Baseline', () => {
  it('lists each check with its result and failing-since', async () => {
    deviceResults.mockResolvedValue(pageOf<DeviceBaselineResult>([
      { key: 'bl_firewall_enabled', title: 'Host firewall is enabled', severity: 'high', result: 'failing', failing_since: '2026-12-02T08:00:00Z' },
      { key: 'bl_aslr_enabled', title: 'x', severity: 'medium', result: 'passing', failing_since: null },
      { key: 'bl_unknown_new', title: 'A check from a newer server', severity: 'low', result: 'unanswered', failing_since: null },
    ]))
    const w = await mountPage('/devices/d-1/baseline', 'org_auditor')
    const text = w.get('[data-testid="device-baseline-list"]').text()
    expect(text).toContain('Host firewall is enabled')
    expect(text).toContain('Address space layout randomization is enabled')
    expect(text).toContain('A check from a newer server')
    expect(text).toContain('Failing')
    expect(text).toContain('Passing')
    expect(text).toContain('No answer')
    expect(w.findAll('time')).toHaveLength(1)
  })
})
