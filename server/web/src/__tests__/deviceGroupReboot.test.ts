import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent } from 'vue'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPortalI18n } from '../i18n'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { useDeviceGroupPage, type DeviceGroupInput } from '../lib/deviceGroupPage'
import type { DeviceGroup } from '../api/client'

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

const group = { id: 'g1', name: 'Laptops' } as DeviceGroup
const policy = { device_group_id: 'g1', mode: 'notify', notify_after_days: 1, deadline_days: 7, max_deferrals: 3, deferral_hours: 24, updated_at: '2026-12-01T00:00:00Z' }
const base: DeviceGroupInput = { name: 'Laptops', description: '', staleness: null, agent_update_policy: null, disk_unlock_mode: null }
const enforce = { mode: 'enforce' as const, notify_after_days: 1, deadline_days: 7, max_deferrals: 3, deferral_hours: 24 }

let stored: typeof policy | null
let wrapper: VueWrapper | null = null

function page() {
  const Host = defineComponent({ setup: () => useDeviceGroupPage(() => undefined), render: () => null })
  wrapper = mount(Host, { global: { plugins: [createPortalI18n()] } })
  return wrapper.vm as unknown as ReturnType<typeof useDeviceGroupPage>
}

beforeEach(() => {
  stored = policy
  for (const m of [get, put, del, update]) m.mockReset()
  get.mockImplementation((path) => {
    if (path === '/api/v1/device-groups/{id}/reboot-policy') {
      return Promise.resolve(stored ? { data: stored, response: { status: 200 } } : { error: { code: 'not_found' }, response: { status: 404 } })
    }
    return Promise.resolve({ data: { items: [], page: 1, page_size: 10, total: 2, total_capped: false, sort: 'hostname' } })
  })
  put.mockResolvedValue({ data: {} })
  del.mockResolvedValue({})
  update.mockResolvedValue(null)
})
afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
})

describe('device group restart override (plan M20 decision 22)', () => {
  it('asks before a group switches to enforce and saves neither the group nor the policy on cancel', async () => {
    const p = page()
    await p.openEdit(group)
    const done = p.onEdit({ ...base, reboot_policy: enforce })
    await flushPromises()
    expect(pendingConfirm.value?.options.warning).toBe('2 devices wait for a restart and restart after the deadline.')
    settleConfirm(false)
    await done
    expect(update).not.toHaveBeenCalled()
    expect(put).not.toHaveBeenCalled()
  })

  it('saves the group and then the policy once confirmed', async () => {
    const p = page()
    await p.openEdit(group)
    const done = p.onEdit({ ...base, reboot_policy: enforce })
    await flushPromises()
    settleConfirm({ reason: '' })
    await done
    expect(update).toHaveBeenCalledTimes(1)
    expect(put).toHaveBeenCalledTimes(1)
    expect(put.mock.calls[0][1]).toMatchObject({ body: enforce })
  })

  it('does not ask for a group that is already enforcing', async () => {
    stored = { ...policy, mode: 'enforce' }
    const p = page()
    await p.openEdit(group)
    await p.onEdit({ ...base, reboot_policy: { ...enforce, max_deferrals: 1 } })
    expect(pendingConfirm.value).toBeNull()
    expect(put).toHaveBeenCalledTimes(1)
  })

  it('removes the override when the form clears it, and touches nothing when there was none', async () => {
    const p = page()
    await p.openEdit(group)
    await p.onEdit({ ...base, reboot_policy: null })
    expect(del).toHaveBeenCalledTimes(1)
    stored = null
    del.mockClear()
    await p.openEdit(group)
    await p.onEdit({ ...base, reboot_policy: null })
    expect(del).not.toHaveBeenCalled()
  })

  it('shows a failed load of the policy on the page instead of closing silently', async () => {
    get.mockImplementation(() => Promise.resolve({ error: { code: 'internal' }, response: { status: 500 } }))
    const p = page()
    await p.openEdit(group)
    expect(p.pageProblem).toBe('internal')
    expect(p.editTarget).toBeNull()
  })
})
