import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { defineComponent, h, provide, ref } from 'vue'
import { createRouter, createMemoryHistory } from 'vue-router'
import { VApp } from 'vuetify/components'
import { createPinia, setActivePinia } from 'pinia'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import DeviceVpnBlock from '../components/DeviceVpnBlock.vue'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { deviceDetailKey, type DevicePage } from '../lib/deviceDetailPage'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'

const mocks = vi.hoisted(() => ({ reinstateDeviceVPN: vi.fn(), startStepUp: vi.fn(), resumeStepUp: vi.fn() }))
vi.mock('../lib/network', async (original) => ({ ...(await original<typeof import('../lib/network')>()), reinstateDeviceVPN: mocks.reinstateDeviceVPN }))
vi.mock('../lib/stepUp', async (original) => ({
  ...(await original<typeof import('../lib/stepUp')>()),
  startStepUp: mocks.startStepUp,
  resumeStepUp: mocks.resumeStepUp,
}))

let wrapper: VueWrapper | null = null
let changed = vi.fn()

beforeEach(() => {
  vi.resetAllMocks()
  mocks.resumeStepUp.mockReturnValue(null)
  changed = vi.fn()
})

afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
})

async function render(role: string, blocking: string | null = 'r1'): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  const page = { device: ref({ id: 'd1', hostname: 'lap-1', vpn_blocking_revocation_id: blocking }), changed } as unknown as DevicePage
  const Frame = defineComponent({
    setup() {
      provide(deviceDetailKey, page)
      return () => h(VApp, null, {
        default: () => [
          h(DeviceVpnBlock),
          pendingConfirm.value
            ? h(ConfirmDialog, {
              key: pendingConfirm.value.id, modelValue: true, ...pendingConfirm.value.options,
              onConfirm: (answer: { reason: string }) => settleConfirm(answer), onCancel: () => settleConfirm(false),
            })
            : null,
        ],
      })
    },
  })
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', component: { render: () => null } }, { path: '/revocations', name: 'revocations', component: { render: () => null } }],
  })
  await router.push('/')
  wrapper = mount(Frame, { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
}

const el = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)

async function confirmTyped(text: string): Promise<void> {
  const input = document.body.querySelector<HTMLInputElement>('[data-testid="confirm-typed"] input')!
  input.value = text
  input.dispatchEvent(new Event('input'))
  await flushPromises()
  ;(el('confirm-accept') as HTMLButtonElement).click()
  await flushPromises()
}

describe('Device VPN block (plan M22 decision 98)', () => {
  it('shows nothing while no Lock or Destroy blocks the VPN access', async () => {
    await render('org_admin', null)
    expect(el('vpn-blocked')).toBeNull()
  })

  it('names the block with a link to the request and offers Reinstate to an administrator after the typed hostname', async () => {
    mocks.reinstateDeviceVPN.mockResolvedValue({ cleared: 1, peers: 2 })
    await render('org_admin')
    const alert = el('vpn-blocked')!
    expect(alert.textContent).toContain('VPN access is blocked')
    expect(alert.querySelector('a')!.getAttribute('href')).toBe('/revocations?q=lap-1')
    el('vpn-reinstate')!.click()
    await flushPromises()
    expect((el('confirm-accept') as HTMLButtonElement).disabled).toBe(true)
    await confirmTyped('lap-1')
    expect(mocks.reinstateDeviceVPN).toHaveBeenCalledWith('d1')
    expect(el('vpn-notice')?.textContent ?? document.body.textContent).toContain('2 profiles renew their keys')
    expect(changed).toHaveBeenCalled()
  })

  it('shows a 409 invalid_state inline with the three cases', async () => {
    mocks.reinstateDeviceVPN.mockResolvedValue({ problem: 'invalid_state' })
    await render('org_admin')
    el('vpn-reinstate')!.click()
    await flushPromises()
    await confirmTyped('lap-1')
    const problem = el('vpn-problem')!.textContent!
    expect(problem).toContain('still under way')
    expect(problem).toContain('a Destroy was confirmed')
    expect(problem).toContain('nothing blocks its VPN access')
  })

  it('starts the step-up on 403 step_up_required and repeats on return', async () => {
    mocks.reinstateDeviceVPN.mockResolvedValue({ problem: 'step_up_required' })
    await render('org_admin')
    el('vpn-reinstate')!.click()
    await flushPromises()
    await confirmTyped('lap-1')
    expect(mocks.startStepUp).toHaveBeenCalledWith('device-vpn-reinstate', 'd1')
    expect(el('vpn-problem')!.textContent).toContain('Confirm your identity to continue.')

    wrapper!.unmount()
    mocks.reinstateDeviceVPN.mockResolvedValue({ cleared: 1, peers: 1 })
    mocks.resumeStepUp.mockReturnValue({ failed: false, payload: null })
    await render('org_admin')
    expect(mocks.reinstateDeviceVPN).toHaveBeenCalledTimes(2)
  })

  it('shows operators and auditors the alert without the action', async () => {
    for (const role of ['org_operator', 'org_auditor']) {
      await render(role)
      expect(el('vpn-blocked')).not.toBeNull()
      expect(el('vpn-reinstate')).toBeNull()
      wrapper!.unmount()
      wrapper = null
    }
  })
})
