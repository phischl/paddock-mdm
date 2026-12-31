import { afterEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import { createPinia, setActivePinia } from 'pinia'
import { api } from '../api/client'
import InUseAlert from '../components/InUseAlert.vue'
import { createPortalI18n } from '../i18n'
import type { ListParams } from '../lib/listQuery'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'
import Devices from '../views/Devices.vue'

const mocks = vi.hoisted(() => ({ listDevices: vi.fn(), blockingDevices: vi.fn() }))

vi.mock('../lib/devices', async (original) => ({
  ...(await original<typeof import('../lib/devices')>()),
  allGroups: () => Promise.resolve([]),
  listDevices: (p: ListParams) => mocks.listDevices(p),
}))
vi.mock('../lib/users', async (original) => ({ ...(await original<typeof import('../lib/users')>()), allUsers: () => Promise.resolve([]) }))
vi.mock('../lib/configSecrets', async (original) => ({
  ...(await original<typeof import('../lib/configSecrets')>()),
  allConfigSecrets: () => Promise.resolve([{ id: 's1', name: 'office-wifi', version: 1, created_at: '', updated_at: '' }]),
  blockingDevices: mocks.blockingDevices,
}))
vi.mock('../lib/network', async (original) => ({
  ...(await original<typeof import('../lib/network')>()),
  allCACertificates: () => Promise.resolve([{ id: 'c1', name: 'corp-ca' }]),
}))

let wrapper: VueWrapper | null = null
let router: Router
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  vi.restoreAllMocks()
  mocks.listDevices.mockReset()
  mocks.blockingDevices.mockReset()
})

async function mountAt(path: string, component: unknown = null): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role: 'org_admin', locale: 'en', organization: null } as never
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/devices', name: 'devices', component: Devices },
      { path: '/devices/:id', name: 'device', component: { render: () => null } },
      { path: '/enrollment-tokens', name: 'enrollment-tokens', component: { render: () => null } },
      { path: '/alert', component: { render: () => (component ? h(component as never) : null) } },
    ],
  })
  await router.push(path)
  await router.isReady()
  wrapper = mount(() => h(VApp, null, { default: () => h(RouterView) }), { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
}

describe('device list filters of the in-use alert (plan M22 decisions 89 and 89a)', () => {
  it('lists the devices of a secret from the URL and names the secret in the filter', async () => {
    mocks.listDevices.mockResolvedValue({ items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: 'hostname' })
    await mountAt('/devices?config_secret_id=s1')
    expect(mocks.listDevices).toHaveBeenLastCalledWith(expect.objectContaining({ config_secret_id: ['s1'] }))
    expect(document.body.querySelector('[data-testid="device-carried-filter"]')?.textContent).toContain('Devices whose configuration still names the secret office-wifi')
    expect(router.currentRoute.value.query.config_secret_id).toBe('s1')
    expect(document.body.textContent).not.toContain('Configuration secret')
    expect(document.body.textContent).not.toContain('s1Configuration')
  })

  it('lists the devices of a CA certificate from the URL', async () => {
    mocks.listDevices.mockResolvedValue({ items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: 'hostname' })
    await mountAt('/devices?ca_certificate_id=c1')
    expect(mocks.listDevices).toHaveBeenLastCalledWith(expect.objectContaining({ ca_certificate_id: ['c1'] }))
    expect(document.body.querySelector('[data-testid="device-carried-filter"]')?.textContent).toContain('the CA certificate corp-ca')
  })

  it('closing the chip lists every device again', async () => {
    mocks.listDevices.mockResolvedValue({ items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: 'hostname' })
    await mountAt('/devices?config_secret_id=s1')
    document.body.querySelector<HTMLElement>('[data-testid="device-carried-filter"] button')!.click()
    await flushPromises()
    expect(router.currentRoute.value.query.config_secret_id).toBeUndefined()
    expect(document.body.querySelector('[data-testid="device-carried-filter"]')).toBeNull()
    expect(mocks.listDevices).toHaveBeenLastCalledWith(expect.not.objectContaining({ config_secret_id: expect.anything() }))
  })

  it('links every blocking device from the in-use alert', async () => {
    mocks.blockingDevices.mockResolvedValue({ total: 12, devices: [{ id: 'd1', hostname: 'lap-1' }] })
    const Alert = { render: () => h(InUseAlert, { filter: { config_secret_id: 's1' }, name: 'office-wifi', profileMessage: '' }) }
    await mountAt('/alert', Alert)
    const link = document.body.querySelector<HTMLAnchorElement>('[data-testid="in-use-all"]')!
    expect(link.textContent).toContain('Show all 12 devices')
    expect(link.getAttribute('href')).toBe('/devices?config_secret_id=s1')
  })

  it('sends both filters to the API', async () => {
    const get = vi.spyOn(api, 'GET').mockResolvedValue({ data: { items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: 'hostname' }, response: new Response() } as never)
    const { listDevices: realListDevices } = await vi.importActual<typeof import('../lib/devices')>('../lib/devices')
    await realListDevices({ page: 1, page_size: 25, sort: 'hostname', config_secret_id: ['s1'], ca_certificate_id: ['c1'] })
    const query = (get.mock.calls[0][1] as { params: { query: Record<string, unknown> } }).params.query
    expect(query).toMatchObject({ config_secret_id: 's1', ca_certificate_id: 'c1' })
  })
})
