import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import DeviceGroupForm from '../components/DeviceGroupForm.vue'
import RebootSettingsView from '../views/RebootSettings.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { defaultRebootPolicy, needsEnforceConfirm, validateReboot } from '../lib/reboot'
import { navigationGroups } from '../lib/navigation'
import { useSessionStore } from '../stores/session'

type Handler = (path: string, init?: { body?: unknown; params?: { query?: Record<string, unknown> } }) => unknown
const get = vi.fn<Handler>()
const put = vi.fn<Handler>()

vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  api: { GET: (p: string, i?: never) => get(p, i), PUT: (p: string, i?: never) => put(p, i) },
}))

const stored = { mode: 'off', notify_after_days: 1, deadline_days: 7, max_deferrals: 3, deferral_hours: 24 }
let storedMode = 'off'

beforeEach(() => {
  storedMode = 'off'
  get.mockReset()
  put.mockReset()
  get.mockImplementation((path, init) => {
    if (path === '/api/v1/settings/reboot') return Promise.resolve({ data: { ...stored, mode: storedMode, updated_at: '2026-12-01T08:00:00Z' } })
    if (path === '/api/v1/devices') {
      expect(init?.params?.query?.reboot_pending).toBe(true)
      return Promise.resolve({ data: { items: [], page: 1, page_size: 10, total: 4, total_capped: false, sort: 'hostname' } })
    }
    return Promise.reject(new Error('unexpected ' + path))
  })
  put.mockImplementation((_path, init) => Promise.resolve({ data: { ...(init?.body as object), updated_at: '2026-12-09T08:00:00Z' } }))
})

let wrapper: VueWrapper | null = null
afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
})

async function mountPage(role = 'org_admin'): Promise<VueWrapper> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  wrapper = mount(() => h(VApp, null, { default: () => h(RebootSettingsView) }), {
    global: { plugins: [createPortalI18n(), vuetify, pinia] }, attachTo: document.body,
  })
  await flushPromises()
  return wrapper
}

async function chooseMode(w: VueWrapper, mode: string): Promise<void> {
  w.findComponent({ name: 'VSelect' }).vm.$emit('update:modelValue', mode)
  await flushPromises()
}

describe('reboot policy helpers (plan M20 decision 22)', () => {
  it('validates the ranges and that the deadline is after the notice', () => {
    expect(validateReboot(defaultRebootPolicy)).toEqual({})
    expect(validateReboot({ ...defaultRebootPolicy, notify_after_days: 31 })).toEqual({ notify_after_days: 'reboot.range' })
    expect(validateReboot({ ...defaultRebootPolicy, deadline_days: 61 })).toEqual({ deadline_days: 'reboot.range' })
    expect(validateReboot({ ...defaultRebootPolicy, max_deferrals: 11 })).toEqual({ max_deferrals: 'reboot.range' })
    expect(validateReboot({ ...defaultRebootPolicy, deferral_hours: 0 })).toEqual({ deferral_hours: 'reboot.range' })
    expect(validateReboot({ ...defaultRebootPolicy, notify_after_days: 7 })).toEqual({ deadline_days: 'reboot.deadlineAfterNotify' })
    expect(validateReboot({ ...defaultRebootPolicy, deferral_hours: Number.NaN })).toEqual({ deferral_hours: 'reboot.range' })
  })

  it('asks only when enforce replaces another stored mode', () => {
    expect(needsEnforceConfirm('off', 'enforce')).toBe(true)
    expect(needsEnforceConfirm('notify', 'enforce')).toBe(true)
    expect(needsEnforceConfirm(null, 'enforce')).toBe(true)
    expect(needsEnforceConfirm('enforce', 'enforce')).toBe(false)
    expect(needsEnforceConfirm('enforce', 'notify')).toBe(false)
    expect(needsEnforceConfirm('off', 'notify')).toBe(false)
  })

  it('is in the navigation', () => {
    expect(navigationGroups.flatMap((g) => g.items).find((i) => i.to === '/settings/reboot')?.label).toBe('nav.rebootSettings')
  })
})

describe('Restarts settings page', () => {
  it('loads the policy and saves a change that needs no confirmation', async () => {
    const w = await mountPage()
    expect(w.find('h1').text()).toBe('Restarts')
    expect(w.find('[data-testid="reboot-notice"]').text()).toContain('a device restarts on its own after the deadline')
    await chooseMode(w, 'notify')
    await w.find('[data-testid="save-reboot"]').trigger('click')
    await flushPromises()
    expect(pendingConfirm.value).toBeNull()
    expect(put).toHaveBeenCalledTimes(1)
    expect(put.mock.calls[0][1]?.body).toEqual({ ...stored, mode: 'notify' })
    expect(document.querySelector('[data-testid="reboot-saved"]')).not.toBeNull()
  })

  it('confirms switching to enforce with the notice and the waiting devices, and saves nothing on cancel', async () => {
    const w = await mountPage()
    await chooseMode(w, 'enforce')
    await w.find('[data-testid="save-reboot"]').trigger('click')
    await flushPromises()
    const options = pendingConfirm.value?.options
    expect(options?.message).toContain('also while it cannot reach the server')
    expect(options?.warning).toBe('4 devices wait for a restart and restart after the deadline.')
    expect(options?.destructive).toBe(true)
    expect(put).not.toHaveBeenCalled()
    settleConfirm(false)
    await flushPromises()
    expect(put).not.toHaveBeenCalled()
    expect(pendingConfirm.value).toBeNull()
  })

  it('saves enforce once confirmed', async () => {
    const w = await mountPage()
    await chooseMode(w, 'enforce')
    await w.find('[data-testid="save-reboot"]').trigger('click')
    await flushPromises()
    settleConfirm({ reason: '' })
    await flushPromises()
    expect(put).toHaveBeenCalledTimes(1)
    expect(put.mock.calls[0][1]?.body).toEqual({ ...stored, mode: 'enforce' })
  })

  it('does not ask again while the stored mode already is enforce', async () => {
    storedMode = 'enforce'
    const w = await mountPage()
    await w.find('#reboot-max_deferrals').setValue('2')
    await w.find('[data-testid="save-reboot"]').trigger('click')
    await flushPromises()
    expect(pendingConfirm.value).toBeNull()
    expect(put).toHaveBeenCalledTimes(1)
    expect(put.mock.calls[0][1]?.body).toEqual({ ...stored, mode: 'enforce', max_deferrals: 2 })
  })

  it('does not save an invalid policy', async () => {
    const w = await mountPage()
    await w.find('#reboot-deadline_days').setValue('0')
    await w.find('[data-testid="save-reboot"]').trigger('click')
    await flushPromises()
    expect(put).not.toHaveBeenCalled()
    expect(w.text()).toContain('Enter a whole number from 1 to 60.')
  })

  it('is read-only for an auditor', async () => {
    const w = await mountPage('org_auditor')
    expect(w.find('[data-testid="save-reboot"]').exists()).toBe(false)
    expect(w.find('[data-testid="reboot-read-only"]').exists()).toBe(true)
  })
})

describe('DeviceGroupForm restart override', () => {
  function mountForm(props: Record<string, unknown>): VueWrapper {
    wrapper = mount(DeviceGroupForm, { props: { submitLabel: 'Save', initialName: 'Laptops', ...props }, global: { plugins: [createPortalI18n(), vuetify] } })
    return wrapper
  }

  it('shows no override on the create form', () => {
    expect(mountForm({}).find('[data-testid="group-reboot"]').exists()).toBe(false)
  })

  it('submits no override, the override, or null to remove it', async () => {
    const w = mountForm({ showReboot: true })
    await w.find('form').trigger('submit')
    expect(w.emitted('submit')?.[0][0]).toMatchObject({ reboot_policy: null })
    await w.find('[data-testid="group-reboot-override"] input').setValue(true)
    await w.find('form').trigger('submit')
    expect(w.emitted('submit')?.[1][0]).toMatchObject({ reboot_policy: defaultRebootPolicy })
  })

  it('prefills an existing override', () => {
    const w = mountForm({
      showReboot: true,
      initialRebootPolicy: { device_group_id: 'g', mode: 'notify', notify_after_days: 2, deadline_days: 14, max_deferrals: 1, deferral_hours: 12, updated_at: '2026-12-01T00:00:00Z' },
    })
    expect((w.find('#device-group-reboot-deadline_days').element as HTMLInputElement).value).toBe('14')
  })
})
