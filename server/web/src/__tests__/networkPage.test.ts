import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import Network from '../views/Network.vue'
import { useSessionStore } from '../stores/session'
import type { NetworkCACertificate, NetworkWiFiProfile, NetworkWireGuardProfile } from '../api/client'

const ca: NetworkCACertificate = {
  id: 'c1', name: 'corp-ca', device_group_id: null, pem: '-----BEGIN CERTIFICATE-----', fingerprint_sha256: 'ab'.repeat(32),
  not_after: '2030-01-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
}
const wifi: NetworkWiFiProfile = {
  id: 'w1', name: 'office', device_group_id: null, ssid: 'Office', hidden: false, autoconnect: true, security: 'wpa_psk', psk_secret_id: 's1',
  updated_at: '2026-12-01T00:00:00Z',
}
const vpn: NetworkWireGuardProfile = {
  id: 'g1', name: 'office-vpn', device_group_id: null, address_pool: '10.99.0.0/24', dns: [], autoconnect: false,
  peer: { public_key: 'A'.repeat(43) + '=', endpoint: 'vpn.example.com:51820', allowed_ips: ['10.20.0.0/16'], persistent_keepalive: 0 },
  updated_at: '2026-12-01T00:00:00Z',
}
const page = <T>(items: T[]) => Promise.resolve({ items, page: 1, page_size: 25, total: items.length, total_capped: false, sort: 'name' })

const mocks = vi.hoisted(() => ({
  createConfigSecret: vi.fn(),
  saveWiFiProfile: vi.fn(),
  deleteNetworkItem: vi.fn(),
  blockingDevices: vi.fn(),
  startStepUp: vi.fn(),
  resumeStepUp: vi.fn(),
}))

vi.mock('../lib/network', async (original) => ({
  ...(await original<typeof import('../lib/network')>()),
  listCACertificates: () => page([ca]),
  listWiFiProfiles: () => page([wifi]),
  listWireGuardProfiles: () => page([vpn]),
  allCACertificates: () => Promise.resolve([ca]),
  saveWiFiProfile: mocks.saveWiFiProfile,
  deleteNetworkItem: mocks.deleteNetworkItem,
}))
vi.mock('../lib/configSecrets', async (original) => ({
  ...(await original<typeof import('../lib/configSecrets')>()),
  allConfigSecrets: () => Promise.resolve([]),
  createConfigSecret: mocks.createConfigSecret,
  blockingDevices: mocks.blockingDevices,
}))
vi.mock('../lib/devices', async (original) => ({ ...(await original<typeof import('../lib/devices')>()), allGroups: () => Promise.resolve([]) }))
vi.mock('../lib/stepUp', async (original) => ({
  ...(await original<typeof import('../lib/stepUp')>()),
  startStepUp: mocks.startStepUp,
  resumeStepUp: mocks.resumeStepUp,
}))

const Host = defineComponent({
  setup: () => () => h(VApp, null, {
    default: () => [
      h(RouterView),
      pendingConfirm.value
        ? h(ConfirmDialog, {
          key: pendingConfirm.value.id, modelValue: true, ...pendingConfirm.value.options,
          onConfirm: (answer: { reason: string }) => settleConfirm(answer), onCancel: () => settleConfirm(false),
        })
        : null,
    ],
  }),
})

let wrapper: VueWrapper | null = null

beforeEach(() => {
  vi.resetAllMocks()
  mocks.resumeStepUp.mockReturnValue(null)
})

afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
})

async function mountPage(role: string, tab?: string): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/network', name: 'network', component: Network },
      { path: '/network/wireguard/:id', name: 'network-wireguard', component: { render: () => null } },
      { path: '/devices', name: 'devices', component: { render: () => null } },
      { path: '/devices/:id', name: 'device', component: { render: () => null } },
    ],
  })
  const url = tab ? `/network?tab=${tab}` : '/network'
  // The step-up resume replaces the route with the browser's URL, which is the page's own in the portal.
  window.history.replaceState({}, '', url)
  await router.push(url)
  await router.isReady()
  wrapper = mount(Host, { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
}

const el = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)
const byLabel = (label: string) => document.body.querySelector<HTMLElement>(`[aria-label="${label}"]`)

async function type(sel: string, value: string): Promise<void> {
  const input = document.body.querySelector<HTMLInputElement>(sel)!
  input.value = value
  input.dispatchEvent(new Event('input'))
  await flushPromises()
}

describe('Network page (plan M22 decision 43)', () => {
  it('lists each kind on its own tab, the VPN names linking to their detail', async () => {
    await mountPage('org_admin')
    expect(el('network-list')?.textContent).toContain('corp-ca')
    wrapper!.unmount()
    await mountPage('org_admin', 'wireguard')
    const link = el('network-list')!.querySelector('a[href="/network/wireguard/g1"]')
    expect(link?.textContent).toContain('office-vpn')
  })

  it('shows operators and auditors the profiles read-only', async () => {
    for (const role of ['org_operator', 'org_auditor']) {
      await mountPage(role, 'wifi')
      expect(el('network-list')?.textContent).toContain('office')
      expect(el('create-network')).toBeNull()
      expect(byLabel('Edit office')).toBeNull()
      expect(byLabel('Delete office')).toBeNull()
      wrapper!.unmount()
      wrapper = null
    }
  })

  it('deletes a VPN profile after the typed name and names the gateway clean-up', async () => {
    mocks.deleteNetworkItem.mockResolvedValue(null)
    await mountPage('org_admin', 'wireguard')
    byLabel('Delete office-vpn')!.click()
    await flushPromises()
    expect(el('confirm-dialog')?.textContent).toContain('Remove the profile\'s peers from the gateway\'s configuration as well')
    expect((el('confirm-accept') as HTMLButtonElement).disabled).toBe(true)
    await type('[data-testid="confirm-typed"] input', 'office-vpn')
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(mocks.deleteNetworkItem).toHaveBeenCalledWith('wireguard', 'g1')
  })

  it('names the devices that hold a CA certificate on a 409 in_use', async () => {
    mocks.deleteNetworkItem.mockResolvedValue({ problem: 'in_use' })
    mocks.blockingDevices.mockResolvedValue({ total: 1, devices: [{ id: 'd1', hostname: 'lap-1' }] })
    await mountPage('org_admin')
    byLabel('Delete corp-ca')!.click()
    await flushPromises()
    await type('[data-testid="confirm-typed"] input', 'corp-ca')
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(mocks.blockingDevices).toHaveBeenCalledWith({ ca_certificate_id: 'c1' })
    expect(el('in-use')?.textContent).toContain('corp-ca is still in the published configuration of one device')
    expect(el('in-use')?.querySelector('a[href="/devices/d1"]')?.textContent).toContain('lap-1')
    expect(el('in-use-all')?.getAttribute('href')).toBe('/devices?ca_certificate_id=c1')
  })

  it('creates an inline secret first and names it in the Wi-Fi profile', async () => {
    mocks.createConfigSecret.mockResolvedValue({ id: 's9', name: 'guest-psk', version: 1, created_at: '', updated_at: '' })
    mocks.saveWiFiProfile.mockResolvedValue(null)
    await mountPage('org_admin', 'wifi')
    el('create-network')!.click()
    await flushPromises()
    await type('#wifi-name', 'guest')
    await type('#wifi-ssid', 'Guest')
    document.body.querySelector<HTMLInputElement>('[data-testid="wifi-psk-new"] input')!.click()
    await flushPromises()
    await type('#wifi-psk-name', 'guest-psk')
    await type('#wifi-psk-value', 'welcome-guest')
    document.body.querySelector<HTMLFormElement>('.v-dialog form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    expect(mocks.createConfigSecret).toHaveBeenCalledWith('guest-psk', 'welcome-guest')
    expect(mocks.saveWiFiProfile).toHaveBeenCalledWith(null, expect.objectContaining({ name: 'guest', psk_secret_id: 's9' }))
  })

  it('starts the step-up without the secret value and reopens the form with the note', async () => {
    mocks.createConfigSecret.mockResolvedValue({ problem: 'step_up_required' })
    await mountPage('org_admin', 'wifi')
    el('create-network')!.click()
    await flushPromises()
    await type('#wifi-name', 'guest')
    await type('#wifi-ssid', 'Guest')
    document.body.querySelector<HTMLInputElement>('[data-testid="wifi-psk-new"] input')!.click()
    await flushPromises()
    await type('#wifi-psk-name', 'guest-psk')
    await type('#wifi-psk-value', 'welcome-guest')
    document.body.querySelector<HTMLFormElement>('.v-dialog form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    expect(mocks.startStepUp).toHaveBeenCalledTimes(1)
    expect(JSON.stringify(mocks.startStepUp.mock.calls)).not.toContain('welcome-guest')
    const payload = mocks.startStepUp.mock.calls[0][2]
    wrapper!.unmount()
    mocks.resumeStepUp.mockImplementation((action: string) => (action === 'network.save' ? { failed: false, payload } : null))
    await mountPage('org_admin', 'wifi')
    expect(el('network-reenter')?.textContent).toContain('enter it again')
    expect(document.body.querySelector<HTMLInputElement>('#wifi-name')!.value).toBe('guest')
    expect(document.body.querySelector<HTMLInputElement>('#wifi-psk-name')!.value).toBe('guest-psk')
    expect(document.body.querySelector<HTMLInputElement>('#wifi-psk-value')!.value).toBe('')
  })
})
