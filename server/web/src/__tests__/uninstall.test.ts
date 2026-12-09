import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { h } from 'vue'
import { createRouter, createMemoryHistory } from 'vue-router'
import { VApp } from 'vuetify/components'
import { createPinia, setActivePinia } from 'pinia'
import type { DeviceUninstall } from '../api/client'
import DangerZone from '../components/DangerZone.vue'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { diskUsesTpm, uninstallCancellable, uninstallRunning } from '../lib/uninstall'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'

const started: string[] = []
const requested: unknown[] = []
const cancelled: string[] = []
const saved: string[] = []
let releaseAnswer: string | { blob: Blob; filename: string; expiresAt: string } = 'step_up_required'
let resumeFor: string | null = null
vi.mock('../lib/revocations', async (original) => ({
  ...(await original<typeof import('../lib/revocations')>()),
  listRevocations: () => () => Promise.resolve({ items: [], page: 1, page_size: 10, total: 0, total_capped: false, sort: '-requested_at' }),
  requestRevocation: (_id: string, action: string) => Promise.resolve({
    id: 'r1', device_id: 'd1', hostname: 'lt-1', action, status: 'approved', requested_at: '2026-10-18T10:00:00Z', reason: 'stolen',
    approvals: [], uninstall_cancelled: 'after_delivery',
  }),
}))
vi.mock('../lib/stepUp', async (original) => ({
  ...(await original<typeof import('../lib/stepUp')>()),
  startStepUp: (action: string) => started.push(action),
  resumeStepUp: (action: string) => (resumeFor === action ? { payload: {}, failed: false } : null),
  withoutStepUpParam: () => '/devices/d1',
}))
vi.mock('../lib/uninstall', async (original) => ({
  ...(await original<typeof import('../lib/uninstall')>()),
  requestUninstall: (...args: unknown[]) => {
    requested.push(args)
    return Promise.resolve(null)
  },
  cancelUninstall: (id: string) => {
    cancelled.push(id)
    return Promise.resolve(null)
  },
  downloadReleaseFile: () => Promise.resolve(releaseAnswer),
}))
vi.mock('../lib/disk', async (original) => ({
  ...(await original<typeof import('../lib/disk')>()),
  saveFile: (f: { filename: string }) => saved.push(f.filename),
}))

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  settleConfirm(false)
  started.length = 0
  requested.length = 0
  cancelled.length = 0
  saved.length = 0
  releaseAnswer = 'step_up_required'
  resumeFor = null
})

async function mountZone(props: Record<string, unknown> = {}, onChanged?: () => void): Promise<VueWrapper> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = {
    id: 'a', username: 'alice', display_name: 'Alice', role: 'org_admin', locale: 'en', theme: 'system', organization: null,
    revocation_enabled: true,
  } as never
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/devices/:id', component: { render: () => null } }] })
  await router.push('/devices/d1')
  const App = () => h(VApp, null, {
    default: () => h(DangerZone, {
      deviceId: 'd1', hostname: 'lt-1', revocable: true, presumedSelfLockedAt: null, retirable: false,
      uninstallable: true, uninstall: null, diskTpm: false, onChanged, ...props,
    }),
  })
  wrapper = mount(App, { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
  return wrapper
}

const el = (testid: string) => document.querySelector<HTMLElement>(`[data-testid="${testid}"]`)
const text = (testid: string) => el(testid)?.textContent?.replace(/\s+/g, ' ').trim()

async function type(testid: string, value: string): Promise<void> {
  const input = el(testid)!.querySelector<HTMLInputElement | HTMLTextAreaElement>('input, textarea')!
  input.value = value
  input.dispatchEvent(new Event('input'))
  await flushPromises()
}

const pending: DeviceUninstall = {
  mode: 'leave', requested_at: '2026-10-18T09:00:00Z', command_id: 'c1', command_status: 'pending', uninstalled_at: null,
  local_admin: null, tpm: null, report_overdue: false, refused_reason: null, reason: null, delivery: 'online',
}

describe('remove Paddock (plan M8d decision 42)', () => {
  it('offers the row to organization administrators of active devices and starts with a step-up', async () => {
    const w = await mountZone()
    expect(text('danger-uninstall')).toContain('Remove Paddock')
    expect(text('danger-uninstall')).toContain('User data is never deleted.')
    await w.find('[data-testid="device-uninstall"]').trigger('click')
    expect(started).toEqual(['uninstall'])
  })

  it('labels the removal of an organization deletion and offers no cancel', async () => {
    await mountZone({ uninstall: { ...pending, reason: 'organization_offboarding' } })
    expect(text('uninstall-offboarding')).toContain("Removal for the organization's deletion")
    expect(el('uninstall-cancel-request')).toBeNull()
  })

  it('shows no offboarding label and still offers cancel for an own uninstall', async () => {
    await mountZone({ uninstall: pending })
    expect(el('uninstall-offboarding')).toBeNull()
    expect(el('uninstall-cancel-request')).not.toBeNull()
  })

  it('hides the row for a device that is not active', async () => {
    await mountZone({ uninstallable: false })
    expect(el('danger-uninstall')).toBeNull()
  })

  it('after the step-up asks for mode, reason and the typed hostname; leave sends no reset options', async () => {
    resumeFor = 'uninstall'
    const onChanged = vi.fn()
    await mountZone({}, onChanged)
    expect(el('uninstall-dialog')).not.toBeNull()
    expect(text('uninstall-explanation')).toContain('Keeps every local account')
    expect(el('uninstall-clear-tpm')).toBeNull()
    const accept = el('uninstall-accept') as HTMLButtonElement
    await type('uninstall-reason', 'returned')
    expect(accept.disabled).toBe(true)
    await type('uninstall-typed', 'lt-2')
    expect(accept.disabled).toBe(true)
    await type('uninstall-typed', 'lt-1')
    expect(accept.disabled).toBe(false)
    accept.click()
    await flushPromises()
    expect(requested).toEqual([['d1', 'lt-1', { mode: 'leave', clearTpm: false, keepLocalAdmin: false, delivery: 'online', reason: 'returned' }]])
    expect(onChanged).toHaveBeenCalledTimes(1)
  })

  it('offers the reset options and disables clearing the TPM while the disk unlocks with it', async () => {
    resumeFor = 'uninstall'
    await mountZone({ diskTpm: true })
    ;(el('uninstall-mode-reset')!.querySelector('input') as HTMLInputElement).click()
    await flushPromises()
    expect(text('uninstall-explanation')).toContain('Himmelblau and its configuration are removed')
    expect((el('uninstall-clear-tpm')!.querySelector('input') as HTMLInputElement).disabled).toBe(true)
    // Browser check M8d defect 3: the reason sits outside the disabled control so it keeps its contrast.
    const hint = el('uninstall-clear-tpm-hint')!
    expect(hint.textContent).toContain('Not available: the disk of this device unlocks with the TPM.')
    expect(el('uninstall-clear-tpm')!.contains(hint)).toBe(false)
    expect((el('uninstall-clear-tpm')!.querySelector('input') as HTMLInputElement).getAttribute('aria-describedby')).toBe(hint.id)
    ;(el('uninstall-keep-local-admin')!.querySelector('input') as HTMLInputElement).click()
    await type('uninstall-reason', 'reissue')
    await type('uninstall-typed', 'lt-1')
    ;(el('uninstall-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(requested).toEqual([['d1', 'lt-1', { mode: 'reset', clearTpm: false, keepLocalAdmin: true, delivery: 'online', reason: 'reissue' }]])
  })

  it('requests the removal with a release file when the administrator chooses it (plan M20 decision 35)', async () => {
    resumeFor = 'uninstall'
    await mountZone()
    expect(text('uninstall-delivery-explanation')).toContain('receives the command when it contacts the server')
    ;(el('uninstall-delivery-release_file')!.querySelector('input') as HTMLInputElement).click()
    await flushPromises()
    expect(text('uninstall-delivery-explanation')).toContain('A downloaded file cannot be recalled')
    await type('uninstall-reason', 'sold')
    await type('uninstall-typed', 'lt-1')
    ;(el('uninstall-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(requested).toEqual([['d1', 'lt-1', { mode: 'leave', clearTpm: false, keepLocalAdmin: false, delivery: 'release_file', reason: 'sold' }]])
  })

  it('offers the release file of a pending removal and downloads it after a step-up (plan M20 decision 37)', async () => {
    const w = await mountZone({ uninstall: { ...pending, delivery: 'release_file' } })
    expect(text('uninstall-release-file')).toContain('sudo paddockd unenroll --release')
    await w.find('[data-testid="uninstall-release-file-download"]').trigger('click')
    await flushPromises()
    expect(pendingConfirm.value?.options).toMatchObject({
      title: 'Download the release file of lt-1', confirmLabel: 'Download release file', destructive: true, requireTypedText: 'lt-1',
    })
    expect(pendingConfirm.value?.options.message).toContain('cannot be recalled')
    expect(started).toEqual([])
    settleConfirm({ reason: '' })
    await flushPromises()
    expect(started).toEqual(['release-file'])
    expect(saved).toEqual([])
    w.unmount()
    wrapper = null

    resumeFor = 'release-file'
    releaseAnswer = { blob: new Blob(['{}']), filename: 'paddock-release-lt-1.json', expiresAt: '2026-10-25T09:00:00Z' }
    await mountZone({ uninstall: { ...pending, delivery: 'release_file' } })
    expect(saved).toEqual(['paddock-release-lt-1.json'])
    expect(text('uninstall-release-file-downloaded')).toContain('It removes Paddock only from lt-1')
  })

  it('downloads nothing when the administrator does not confirm the release file', async () => {
    releaseAnswer = { blob: new Blob(['{}']), filename: 'paddock-release-lt-1.json', expiresAt: '2026-10-25T09:00:00Z' }
    const w = await mountZone({ uninstall: { ...pending, delivery: 'release_file' } })
    await w.find('[data-testid="uninstall-release-file-download"]').trigger('click')
    await flushPromises()
    settleConfirm(false)
    await flushPromises()
    expect(saved).toEqual([])
    expect(started).toEqual([])
    await w.find('[data-testid="uninstall-release-file-download"]').trigger('click')
    await flushPromises()
    settleConfirm({ reason: '' })
    await flushPromises()
    expect(saved).toEqual(['paddock-release-lt-1.json'])
  })

  it('shows why a release file cannot be downloaded', async () => {
    resumeFor = 'release-file'
    releaseAnswer = 'invalid_state'
    await mountZone({ uninstall: { ...pending, delivery: 'release_file' } })
    expect(saved).toEqual([])
    expect(el('uninstall-release-file-downloaded')).toBeNull()
    expect(document.querySelector('[role="alert"]')?.textContent?.trim()).toBeTruthy()
  })

  it('offers no release file for an online removal or a removal that no longer runs', async () => {
    await mountZone({ uninstall: pending })
    expect(el('uninstall-release-file-download')).toBeNull()
    wrapper?.unmount()
    wrapper = null
    await mountZone({ uninstall: { ...pending, delivery: 'release_file', command_status: 'expired' } })
    expect(el('uninstall-release-file-download')).toBeNull()
  })

  it('shows a pending removal with its mode and command status and cancels it after a confirmation', async () => {
    const onChanged = vi.fn()
    const w = await mountZone({ uninstall: pending }, onChanged)
    expect(el('danger-uninstall')).toBeNull()
    expect(text('danger-uninstall-pending')).toContain('Removal requested (leave as is) — Pending. The device removes Paddock at its next check-in')
    expect(el('uninstall-stopped')).toBeNull()
    await w.find('[data-testid="uninstall-cancel-request"]').trigger('click')
    expect(pendingConfirm.value?.options).toMatchObject({ title: 'Cancel the removal', confirmLabel: 'Cancel request' })
    settleConfirm({ reason: '' })
    await flushPromises()
    expect(cancelled).toEqual(['d1'])
    expect(onChanged).toHaveBeenCalledTimes(1)
  })

  it('offers no cancel once the device received the command', async () => {
    await mountZone({ uninstall: { ...pending, command_status: 'delivered' } })
    expect(text('danger-uninstall-pending')).toContain('Delivered. The device removes Paddock at its next check-in')
    expect(el('uninstall-cancel-request')).toBeNull()
  })

  it('keeps Lock and Destroy while a removal is pending and warns when the lock cancelled a delivered removal', async () => {
    const onChanged = vi.fn()
    resumeFor = 'revocation-lock'
    await mountZone({ uninstall: { ...pending, command_status: 'delivered' } }, onChanged)
    expect(el('revocation-lock')).not.toBeNull()
    expect(el('revocation-destroy')).not.toBeNull()
    settleConfirm({ reason: 'stolen' })
    await flushPromises()
    expect(text('revocation-uninstall-cancelled')).toContain('It may already have removed the revocation module')
    expect(onChanged).toHaveBeenCalledTimes(1)
  })

  it('shows why the device refused the removal and offers the cancel (PDK-403)', async () => {
    await mountZone({ uninstall: { ...pending, command_status: 'failed', refused_reason: 'conversion_pending' } })
    expect(text('uninstall-refused')).toContain('The device refused the removal: an in-place encryption of its disk is pending.')
    expect(el('uninstall-cancel-request')).not.toBeNull()
  })

  it('does not promise the removal at the next check-in once the device refused it (PDK-563)', async () => {
    await mountZone({ uninstall: { ...pending, command_status: 'failed', refused_reason: 'conversion_pending' } })
    expect(text('danger-uninstall-pending')).toContain('Removal requested (leave as is) — Failed.')
    expect(text('danger-uninstall-pending')).not.toContain('removes Paddock at its next check-in')
    expect(text('uninstall-refused')).toContain('Cancel the request and request it again once the cause is resolved.')
    expect(el('uninstall-stopped')).toBeNull()
  })

  it.each([['failed', 'Failed'], ['expired', 'Expired']])('says a %s command will not run any more and offers the cancel (PDK-563)', async (status, label) => {
    await mountZone({ uninstall: { ...pending, command_status: status } })
    expect(text('danger-uninstall-pending')).toContain(`Removal requested (leave as is) — ${label}.`)
    expect(text('danger-uninstall-pending')).not.toContain('removes Paddock at its next check-in')
    expect(text('uninstall-stopped')).toBe('The command will not run any more. Cancel the request and request it again.')
    expect(el('uninstall-cancel-request')).not.toBeNull()
  })

  it('shows a refusal reason the catalog does not know as the device reported it', async () => {
    await mountZone({ uninstall: { ...pending, command_status: 'failed', refused_reason: 'helper_failed' } })
    expect(text('uninstall-refused')).toContain('The device refused the removal: helper_failed.')
  })

  it('shows no refusal while the device has not refused', async () => {
    await mountZone({ uninstall: { ...pending, command_status: 'delivered' } })
    expect(el('uninstall-refused')).toBeNull()
  })

  it('offers the cancel again once the removal report is overdue', async () => {
    await mountZone({ uninstall: { ...pending, command_status: 'succeeded', report_overdue: true } })
    expect(el('uninstall-cancel-request')).not.toBeNull()
  })

  it('knows when a pending removal can be cancelled and when a disk uses the TPM', () => {
    expect(uninstallCancellable(pending)).toBe(true)
    expect(uninstallCancellable({ ...pending, command_status: 'failed' })).toBe(true)
    expect(uninstallCancellable({ ...pending, command_status: 'delivered' })).toBe(false)
    expect(uninstallCancellable({ ...pending, command_status: 'delivered', report_overdue: true })).toBe(true)
    expect(uninstallCancellable({ ...pending, uninstalled_at: '2026-10-18T10:00:00Z' })).toBe(false)
    expect(uninstallCancellable({ ...pending, reason: 'organization_offboarding' })).toBe(false)
    expect(uninstallCancellable(null)).toBe(false)
    expect(uninstallRunning(pending)).toBe(true)
    expect(uninstallRunning({ ...pending, command_status: 'delivered' })).toBe(true)
    expect(uninstallRunning({ ...pending, command_status: 'succeeded' })).toBe(true)
    expect(uninstallRunning({ ...pending, command_status: 'failed', refused_reason: 'conversion_pending' })).toBe(false)
    expect(uninstallRunning({ ...pending, command_status: 'expired' })).toBe(false)
    expect(uninstallRunning({ ...pending, uninstalled_at: '2026-10-18T10:00:00Z' })).toBe(false)
    expect(diskUsesTpm({ tokens: ['recovery', 'tpm2+pin'], volumes: [] })).toBe(true)
    expect(diskUsesTpm({ tokens: ['password'], volumes: [{ tokens: ['tpm2'] }] })).toBe(true)
    expect(diskUsesTpm({ tokens: ['password', 'recovery'], volumes: [{}] })).toBe(false)
    expect(diskUsesTpm(null)).toBe(false)
  })
})
