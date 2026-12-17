import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import NetworkWireGuardDetail from '../views/NetworkWireGuardDetail.vue'
import { useSessionStore } from '../stores/session'
import type { NetworkWireGuardDevicePeer, NetworkWireGuardProfile, RevocationRequest } from '../api/client'
import type { ListParams } from '../lib/listQuery'
import { reinstateBlockedReason } from '../lib/network'

const profile: NetworkWireGuardProfile = {
  id: 'g1', name: 'office-vpn', device_group_id: null, address_pool: '10.99.0.0/24', dns: [], autoconnect: false,
  peer: { public_key: 'A'.repeat(43) + '=', endpoint: 'vpn.example.com:51820', allowed_ips: ['10.20.0.0/16'], persistent_keepalive: 0 },
  updated_at: '2026-12-01T00:00:00Z', peers_etag: 'e2', exported_etag: null, exported_at: null, gateway_current: false,
}
const peer = (patch: Partial<NetworkWireGuardDevicePeer>): NetworkWireGuardDevicePeer => ({
  device_id: 'd1', hostname: 'lap-1', address: '10.99.0.2', public_key: 'pubkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', key_epoch: 1,
  key_updated_at: '2026-12-10T00:00:00Z', admin_revoked_at: null, admin_revoked_reason: null, blocking_revocation_id: null, status: 'active',
  ...patch,
})

const mocks = vi.hoisted(() => ({
  getWireGuardProfile: vi.fn(),
  peers: vi.fn(),
  runPeerAction: vi.fn(),
  rotateAllKeys: vi.fn(),
  deviceRevocations: vi.fn(),
  startStepUp: vi.fn(),
  resumeStepUp: vi.fn(),
}))

vi.mock('../lib/network', async (original) => ({
  ...(await original<typeof import('../lib/network')>()),
  getWireGuardProfile: mocks.getWireGuardProfile,
  listWireGuardPeers: () => (p: ListParams) => mocks.peers(p),
  runPeerAction: mocks.runPeerAction,
  rotateAllKeys: mocks.rotateAllKeys,
  deviceRevocations: mocks.deviceRevocations,
}))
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
let router: Router

function servePeers(items: NetworkWireGuardDevicePeer[]): void {
  mocks.peers.mockImplementation(() => Promise.resolve({ items, page: 1, page_size: 25, total: items.length, total_capped: false, sort: 'address' }))
}

beforeEach(() => {
  vi.resetAllMocks()
  mocks.resumeStepUp.mockReturnValue(null)
  mocks.getWireGuardProfile.mockResolvedValue(profile)
  mocks.deviceRevocations.mockResolvedValue([])
  servePeers([peer({})])
})

afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
})

async function mountPage(role = 'org_admin', locale: 'en' | 'de' = 'en', query = ''): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale, organization: null } as never
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/network/wireguard/:id', name: 'network-wireguard', component: NetworkWireGuardDetail },
      { path: '/network', name: 'network', component: { render: () => null } },
      { path: '/devices/:id', name: 'device', component: { render: () => null } },
      { path: '/revocations', name: 'revocations', component: { render: () => null } },
    ],
  })
  await router.push('/network/wireguard/g1' + query)
  await router.isReady()
  wrapper = mount(Host, { global: { plugins: [createPortalI18n(locale), vuetify, router, pinia] }, attachTo: document.body })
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

describe('WireGuard detail: the gateway (plan M22 decisions 43 and 51)', () => {
  it('warns while the gateway has not fetched the current list, with "never"', async () => {
    await mountPage()
    expect(el('gateway-current')).toBeNull()
    const alert = el('gateway-behind')!
    expect(alert.textContent).toContain('The gateway has not fetched the current list of peers. Last fetch: never.')
    expect(alert.textContent).toContain('Paddock sees the download, not the gateway\'s configuration.')
    expect(alert.textContent).not.toMatch(/applied/i)
    expect(el('export-link')!.getAttribute('href')).toBe('/api/v1/network/wireguard-profiles/g1/peers/export')
    expect(el('pull-url')!.textContent).toContain('/api/v1/network/wireguard-profiles/g1/peers/export')
  })

  it('shows the neutral state after an export, in German as well', async () => {
    mocks.getWireGuardProfile.mockResolvedValue({ ...profile, exported_etag: 'e2', exported_at: '2026-12-16T09:00:00Z', gateway_current: true })
    await mountPage('org_admin', 'de')
    expect(el('gateway-behind')).toBeNull()
    const alert = el('gateway-current')!
    expect(alert.textContent).toContain('Das Gateway hat die aktuelle Peer-Liste abgerufen.')
  })
})

describe('WireGuard detail: the peers (plan M22 decisions 52, 54 and 98)', () => {
  it('shows hostname, address, fingerprint, status and last key change, each status with a text', async () => {
    servePeers([peer({}), peer({ device_id: 'd2', hostname: 'lap-2', address: '10.99.0.3', public_key: null, key_updated_at: null, status: 'awaiting_key' })])
    await mountPage()
    const list = el('peer-list')!.textContent!
    expect(list).toContain('lap-1')
    expect(list).toContain('10.99.0.2')
    expect(list).toContain('pubkeyAAAAAA…')
    expect(list).toContain('Active')
    expect(list).toContain('Waiting for the key')
    expect(list).toContain('no key yet')
  })

  it('keeps the list state in the URL query', async () => {
    await mountPage('org_admin', 'en', '?status=revoked&sort=-hostname&page_size=10')
    expect(mocks.peers).toHaveBeenCalledWith(expect.objectContaining({ status: ['revoked'], sort: '-hostname', page_size: 10 }))
  })

  it('names a Lock or Destroy request and links to it and to the device instead of Reinstate', async () => {
    servePeers([peer({ status: 'lock_requested', blocking_revocation_id: 'r1' })])
    await mountPage()
    const note = el('peer-lock-requested')!
    expect(note.textContent).toContain('A Lock or Destroy of this device was requested.')
    expect(note.querySelector('a')!.getAttribute('href')).toBe('/revocations?q=lap-1')
    expect(el('peer-device-reinstate')!.getAttribute('href')).toBe('/devices/d1')
    expect(byLabel('Reinstate lap-1')).toBeNull()
  })

  it('disables Reinstate of a revoked peer with the reason while its request is open, and enables it after a finished Lock', async () => {
    servePeers([peer({ status: 'revoked', blocking_revocation_id: 'r1', admin_revoked_reason: 'stolen' })])
    mocks.deviceRevocations.mockResolvedValue([{ id: 'r1', action: 'lock', status: 'approved' }])
    await mountPage()
    expect((byLabel('Reinstate lap-1') as HTMLButtonElement).disabled).toBe(true)
    expect(el('reinstate-blocked')!.textContent).toContain('still under way')
    expect(byLabel('Revoke lap-1')).toBeNull()

    wrapper!.unmount()
    mocks.deviceRevocations.mockResolvedValue([{ id: 'r1', action: 'lock', status: 'confirmed' }])
    await mountPage()
    expect((byLabel('Reinstate lap-1') as HTMLButtonElement).disabled).toBe(false)
  })

  it('revokes only after the typed hostname and a reason', async () => {
    mocks.runPeerAction.mockResolvedValue(null)
    await mountPage()
    byLabel('Revoke lap-1')!.click()
    await flushPromises()
    expect(el('confirm-warning')!.textContent).toContain('interrupted until the gateway fetched the new list')
    const accept = () => el('confirm-accept') as HTMLButtonElement
    await type('[data-testid="confirm-typed"] input', 'lap-1')
    expect(accept().disabled).toBe(true)
    await type('[data-testid="confirm-reason"] textarea, [data-testid="confirm-reason"] input', 'laptop stolen')
    expect(accept().disabled).toBe(false)
    accept().click()
    await flushPromises()
    expect(mocks.runPeerAction).toHaveBeenCalledWith('g1', 'd1', { verb: 'revoke', reason: 'laptop stolen' })
  })

  it('shows a 409 invalid_state inline', async () => {
    mocks.runPeerAction.mockResolvedValue({ problem: 'invalid_state' })
    await mountPage()
    byLabel('New key for lap-1')!.click()
    await flushPromises()
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(el('peer-problem')!.textContent).toContain('not possible for the peer in its current state')
  })

  it('asks for a new key "at once" when chosen', async () => {
    mocks.runPeerAction.mockResolvedValue(null)
    await mountPage()
    byLabel('New key for lap-1')!.click()
    await flushPromises()
    document.body.querySelector<HTMLInputElement>('[data-testid="rotate-immediate"] input')!.click()
    await flushPromises()
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(mocks.runPeerAction).toHaveBeenCalledWith('g1', 'd1', { verb: 'rotate-key', immediate: true })
  })

  it('shows step_up_required inline and starts the step-up', async () => {
    mocks.rotateAllKeys.mockResolvedValue({ problem: 'step_up_required' })
    await mountPage()
    el('rotate-all')!.click()
    await flushPromises()
    expect((el('confirm-accept') as HTMLButtonElement).disabled).toBe(true)
    await type('[data-testid="confirm-typed"] input', 'office-vpn')
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(el('peer-problem')!.textContent).toContain('Confirm your identity to continue.')
    expect(mocks.startStepUp).toHaveBeenCalledWith('wireguard-peer', 'g1', { deviceID: null, hostname: '', action: { verb: 'rotate-all' } })
  })

  it('shows operators and auditors the peers without actions', async () => {
    for (const role of ['org_operator', 'org_auditor']) {
      await mountPage(role)
      expect(el('peer-list')!.textContent).toContain('lap-1')
      expect(byLabel('Revoke lap-1')).toBeNull()
      expect(byLabel('New key for lap-1')).toBeNull()
      expect(el('rotate-all')).toBeNull()
      wrapper!.unmount()
      wrapper = null
    }
  })
})

describe('reinstateBlockedReason', () => {
  const req = (action: RevocationRequest['action'], status: RevocationRequest['status']) => ({ action, status })
  it('holds Reinstate while a request is under way or a Destroy is confirmed', () => {
    for (const s of ['requested', 'approved', 'issued', 'delivered'] as const) expect(reinstateBlockedReason(req('lock', s))).toBe('network.peers.reinstateBlocked.open')
    expect(reinstateBlockedReason(req('destroy', 'confirmed'))).toBe('network.peers.reinstateBlocked.destroyed')
    for (const s of ['confirmed', 'rejected', 'failed', 'expired'] as const) expect(reinstateBlockedReason(req('lock', s))).toBe('')
    expect(reinstateBlockedReason(null)).toBe('')
  })
})
