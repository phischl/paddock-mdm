import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import DeviceGroupForm from '../components/DeviceGroupForm.vue'
import { createPortalI18n } from '../i18n'
import { useDeviceGroupPage, type DeviceGroupInput } from '../lib/deviceGroupPage'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'
import DesktopSettings from '../views/DesktopSettings.vue'
import type { DesktopSettings as Settings, DeviceGroup, GroupDesktopPolicy } from '../api/client'

type Handler = (path: string, init?: { body?: unknown }) => unknown
const get = vi.fn<Handler>()
const put = vi.fn<Handler>()
const del = vi.fn<Handler>()
const update = vi.fn<(id: string, form: DeviceGroupInput) => Promise<string | null>>()

vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  api: { GET: (p: string, i?: never) => get(p, i), PUT: (p: string, i?: never) => put(p, i), DELETE: (p: string, i?: never) => del(p, i) },
}))
vi.mock('../lib/deviceGroups', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/deviceGroups')>()),
  updateDeviceGroup: (id: string, form: DeviceGroupInput) => update(id, form),
}))

const settings: Settings = {
  enabled: true, idle_lock_minutes: 10, lock_on_suspend: true, hide_lock_screen_notifications: false, disable_automount: true,
  removable_media_read_only: false, disable_location: false, disable_telemetry: true, hide_user_list: false, updated_at: '2026-12-01T00:00:00Z',
}
const groupPolicy: GroupDesktopPolicy = { ...settings, device_group_id: 'g1', updated_at: '2026-12-01T00:00:00Z' }
let storedGroup: GroupDesktopPolicy | null
let wrapper: VueWrapper | null = null

beforeEach(() => {
  storedGroup = groupPolicy
  for (const m of [get, put, del, update]) m.mockReset()
  get.mockImplementation((path) => {
    if (path === '/api/v1/settings/desktop') return Promise.resolve({ data: settings, response: { status: 200 } })
    if (path === '/api/v1/device-groups/{id}/desktop-policy') {
      return Promise.resolve(storedGroup ? { data: storedGroup, response: { status: 200 } } : { error: { code: 'not_found' }, response: { status: 404 } })
    }
    return Promise.resolve({ error: { code: 'not_found' }, response: { status: 404 } })
  })
  put.mockImplementation((_p, init) => Promise.resolve({ data: { ...settings, ...(init?.body as object) } }))
  del.mockResolvedValue({})
  update.mockResolvedValue(null)
})
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

async function mountSettings(role: string): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  wrapper = mount(() => h(VApp, null, { default: () => h(DesktopSettings) }), { global: { plugins: [createPortalI18n(), vuetify, pinia] }, attachTo: document.body })
  await flushPromises()
}

const el = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)

describe('Desktop policy page (plan M22 decision 44)', () => {
  it('shows every setting with what the user notices and saves it', async () => {
    await mountSettings('org_operator')
    const text = document.body.textContent ?? ''
    expect(text).toContain('Lock the screen after idle time')
    expect(text).toContain('The user notices: files on USB sticks and memory cards can be read but not saved or deleted.')
    expect(text).toContain('The user notices: the login screen asks for the user name instead of listing accounts.')
    expect(document.body.querySelector<HTMLInputElement>('#desktop-idle-lock')!.value).toBe('10')
    document.body.querySelector<HTMLInputElement>('[data-testid="desktop-hide_user_list"] input')!.click()
    await flushPromises()
    el('save-desktop')!.click()
    await flushPromises()
    expect(put).toHaveBeenCalledWith('/api/v1/settings/desktop', expect.objectContaining({ body: expect.objectContaining({ hide_user_list: true, idle_lock_minutes: 10 }) }))
  })

  it('refuses an idle lock outside 1 to 60 minutes before any request', async () => {
    await mountSettings('org_admin')
    const idle = document.body.querySelector<HTMLInputElement>('#desktop-idle-lock')!
    idle.value = '90'
    idle.dispatchEvent(new Event('input'))
    await flushPromises()
    el('save-desktop')!.click()
    await flushPromises()
    expect(put).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('Between 1 and 60 minutes, or empty.')
  })

  it('keeps every notice outside the disabled fields while the policy is off, linked to its field', async () => {
    get.mockImplementation((path) => Promise.resolve(path === '/api/v1/settings/desktop' ? { data: { ...settings, enabled: false }, response: { status: 200 } } : { error: { code: 'not_found' }, response: { status: 404 } }))
    await mountSettings('org_admin')
    const notice = document.getElementById('desktop-hide_user_list-notice')!
    expect(notice.textContent).toContain('The user notices: the login screen asks for the user name')
    expect(notice.closest('.v-input--disabled')).toBeNull()
    expect(document.body.querySelector('[data-testid="desktop-hide_user_list"] input')!.hasAttribute('disabled')).toBe(true)
    expect(document.body.querySelector('[aria-describedby="desktop-hide_user_list-notice"]')).not.toBeNull()
  })

  it('is read-only for an auditor', async () => {
    await mountSettings('org_auditor')
    expect(el('save-desktop')).toBeNull()
    expect(el('desktop-read-only')).not.toBeNull()
  })
})

describe('device group desktop override (plan M22 decision 44)', () => {
  function page() {
    const Host = defineComponent({ setup: () => useDeviceGroupPage(() => undefined), render: () => null })
    wrapper = mount(Host, { global: { plugins: [createPortalI18n()] } })
    return wrapper.vm as unknown as ReturnType<typeof useDeviceGroupPage>
  }
  const group = { id: 'g1', name: 'Laptops' } as DeviceGroup
  const base: DeviceGroupInput = { name: 'Laptops', description: '', staleness: null, agent_update_policy: null, disk_unlock_mode: null }
  const input = { enabled: true, idle_lock_minutes: 5, lock_on_suspend: true, hide_lock_screen_notifications: true, disable_automount: true, removable_media_read_only: true, disable_location: true, disable_telemetry: true, hide_user_list: true }

  it('loads the override, sets it and removes it', async () => {
    const p = page()
    await p.openEdit(group)
    expect(p.editDesktop).toEqual(groupPolicy)
    await p.onEdit({ ...base, desktop_policy: input })
    expect(put).toHaveBeenCalledWith('/api/v1/device-groups/{id}/desktop-policy', expect.objectContaining({ body: input }))
    await p.openEdit(group)
    await p.onEdit({ ...base, desktop_policy: null })
    expect(del).toHaveBeenCalledWith('/api/v1/device-groups/{id}/desktop-policy', expect.anything())
  })

  it('neither sets nor removes anything for a group without an override that keeps none', async () => {
    storedGroup = null
    const p = page()
    await p.openEdit(group)
    expect(p.editDesktop).toBeNull()
    await p.onEdit({ ...base, desktop_policy: null })
    expect(put).not.toHaveBeenCalledWith('/api/v1/device-groups/{id}/desktop-policy', expect.anything())
    expect(del).not.toHaveBeenCalledWith('/api/v1/device-groups/{id}/desktop-policy', expect.anything())
  })

  it('shows the override switch in the edit form and submits the policy', async () => {
    const submitted: DeviceGroupInput[] = []
    wrapper = mount(() => h(VApp, null, {
      default: () => h(DeviceGroupForm, { submitLabel: 'Save', initialName: 'Laptops', showDesktop: true, initialDesktopPolicy: null, onSubmit: (f: DeviceGroupInput) => submitted.push(f) }),
    }), { global: { plugins: [createPortalI18n(), vuetify] }, attachTo: document.body })
    await flushPromises()
    expect(el('group-desktop')?.textContent).toContain('Own desktop policy for this group')
    document.body.querySelector<HTMLInputElement>('[data-testid="group-desktop-override"] input')!.click()
    await flushPromises()
    expect(el('edit-group-desktop-enabled') ?? el('device-group-desktop-enabled')).not.toBeNull()
    document.body.querySelector<HTMLFormElement>('form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    expect(submitted[0].desktop_policy).toMatchObject({ enabled: true, lock_on_suspend: true })
  })
})
