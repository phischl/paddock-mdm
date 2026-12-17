import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { VApp } from 'vuetify/components'
import DeviceHandovers from '../components/DeviceHandovers.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import type { DeviceHandover } from '../api/client'

const handOver = vi.hoisted(() => vi.fn())
const setChecklist = vi.hoisted(() => vi.fn())
const records = vi.hoisted(() => ({ items: [] as unknown[] }))

vi.mock('../lib/handovers', async (original) => ({
  ...(await original<typeof import('../lib/handovers')>()),
  listHandovers: () => () => Promise.resolve({ items: records.items, page: 1, pageSize: 25, total: records.items.length, totalCapped: false, sort: '-created_at' }),
  handOverDevice: handOver,
  setHandoverChecklist: setChecklist,
}))
vi.mock('../lib/users', async (original) => ({
  ...(await original<typeof import('../lib/users')>()),
  allUsers: () => Promise.resolve([{ id: 'u1', username: 'alice@acme.test' }]),
}))

const record: DeviceHandover = {
  id: 'h1', device_id: 'd1', previous_owners: [{ id: 'u0', username: 'old@acme.test' }], new_owners: [{ id: 'u1', username: 'alice@acme.test' }],
  reason: 'moved', moved_login_assignments: true, rotated_local_admin: true, rotated_vpn_keys: true, boot_pin_changed: false, previous_user_data_handled: false,
  created_by_name: 'Op', created_at: '2026-12-08T10:00:00Z',
}
let wrapper: VueWrapper | null = null

async function render(props: { active: boolean; canWrite: boolean }): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: { render: () => null } }] })
  await router.push('/')
  wrapper = mount(() => h(VApp, null, { default: () => h(DeviceHandovers, { deviceId: 'd1', hostname: 'lap-1', ...props }) }), {
    global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body,
  })
  await flushPromises()
}

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  handOver.mockReset()
  setChecklist.mockReset()
  records.items = []
})

describe('device hand-overs section (PDK-1171)', () => {
  it('shows the binding notice and lists the hand-overs with their unticked checklist', async () => {
    records.items = [record]
    await render({ active: true, canWrite: true })
    const section = document.querySelector('[data-testid="device-handovers"]')
    expect(section?.textContent).toContain('It does not delete anything on the device')
    expect(section?.textContent).toContain('reinstall the device')
    expect(section?.textContent).toContain('old@acme.test')
    expect(section?.textContent).toContain('alice@acme.test')
    const boxes = [...document.querySelectorAll<HTMLInputElement>('[data-testid="handover-list"] input[type="checkbox"]')]
    expect(boxes).toHaveLength(2)
    expect(boxes.every((b) => !b.checked)).toBe(true)
  })

  it('offers no action to a reader and disables it for a device that is not active', async () => {
    await render({ active: true, canWrite: false })
    expect(document.querySelector('[data-testid="hand-over-device"]')).toBeNull()
    wrapper?.unmount()
    await render({ active: false, canWrite: true })
    expect((document.querySelector('[data-testid="hand-over-device"]') as HTMLButtonElement).disabled).toBe(true)
  })

  it('needs the typed hostname and a reason before it hands the device over, with both switches on', async () => {
    handOver.mockResolvedValue(null)
    await render({ active: true, canWrite: true })
    ;(document.querySelector('[data-testid="hand-over-device"]') as HTMLButtonElement).click()
    await flushPromises()
    const accept = (): HTMLButtonElement => document.querySelector('[data-testid="confirm-accept"]') as HTMLButtonElement
    expect(accept().disabled).toBe(true)
    expect((document.querySelector('[data-testid="handover-move-logins"] input') as HTMLInputElement).checked).toBe(true)
    expect((document.querySelector('[data-testid="handover-rotate-admin"] input') as HTMLInputElement).checked).toBe(true)
    expect((document.querySelector('[data-testid="handover-rotate-vpn"] input') as HTMLInputElement).checked).toBe(true)
    const reason = document.querySelector('[data-testid="confirm-reason"] textarea') as HTMLTextAreaElement
    reason.value = 'laptop moves to a colleague'
    reason.dispatchEvent(new Event('input'))
    const typed = document.querySelector('[data-testid="confirm-typed"] input') as HTMLInputElement
    typed.value = 'lap-1'
    typed.dispatchEvent(new Event('input'))
    await flushPromises()
    expect(accept().disabled).toBe(false)
    accept().click()
    await flushPromises()
    expect(handOver).toHaveBeenCalledWith('d1', {
      newOwnerIDs: [], reason: 'laptop moves to a colleague', confirmHostname: 'lap-1', moveLoginAssignments: true, rotateLocalAdmin: true,
      rotateVpnKeys: true,
    })
    expect(wrapper?.findComponent(DeviceHandovers).emitted('changed')).toHaveLength(1)
  })

  it('sends rotate_vpn_keys false only when New VPN keys is switched off (plan M22 decision 55)', async () => {
    handOver.mockResolvedValue(null)
    await render({ active: true, canWrite: true })
    ;(document.querySelector('[data-testid="hand-over-device"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(document.querySelector('[data-testid="handover-rotate-vpn"]')?.textContent).toContain('New VPN keys')
    ;(document.querySelector('[data-testid="handover-rotate-vpn"] input') as HTMLInputElement).click()
    const reason = document.querySelector('[data-testid="confirm-reason"] textarea') as HTMLTextAreaElement
    reason.value = 'laptop moves to a colleague'
    reason.dispatchEvent(new Event('input'))
    const typed = document.querySelector('[data-testid="confirm-typed"] input') as HTMLInputElement
    typed.value = 'lap-1'
    typed.dispatchEvent(new Event('input'))
    await flushPromises()
    ;(document.querySelector('[data-testid="confirm-accept"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(handOver).toHaveBeenCalledWith('d1', expect.objectContaining({ rotateVpnKeys: false, rotateLocalAdmin: true }))
  })

  it('records a ticked checklist item with the other one unchanged', async () => {
    records.items = [record]
    setChecklist.mockResolvedValue(null)
    await render({ active: true, canWrite: true })
    const pin = document.querySelector('[data-testid="handover-boot-pin"] input') as HTMLInputElement
    pin.click()
    await flushPromises()
    expect(setChecklist).toHaveBeenCalledWith('d1', 'h1', { boot_pin_changed: true, previous_user_data_handled: false })
  })

  it('shows the problem of a refused hand-over', async () => {
    handOver.mockResolvedValue('invalid_state')
    await render({ active: true, canWrite: true })
    ;(document.querySelector('[data-testid="hand-over-device"]') as HTMLButtonElement).click()
    await flushPromises()
    const reason = document.querySelector('[data-testid="confirm-reason"] textarea') as HTMLTextAreaElement
    reason.value = 'moved on'
    reason.dispatchEvent(new Event('input'))
    const typed = document.querySelector('[data-testid="confirm-typed"] input') as HTMLInputElement
    typed.value = 'lap-1'
    typed.dispatchEvent(new Event('input'))
    await flushPromises()
    ;(document.querySelector('[data-testid="confirm-accept"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(document.querySelector('[data-testid="device-handovers"] [role="alert"]')).not.toBeNull()
    expect(wrapper?.findComponent(DeviceHandovers).emitted('changed')).toBeUndefined()
  })
})
