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
import { useSessionStore } from '../stores/session'
import ApprovalDetail from '../views/ApprovalDetail.vue'
import ApprovalSettings from '../views/ApprovalSettings.vue'
import Approvals from '../views/Approvals.vue'
import type { ChangeRequest } from '../api/client'

const lib = vi.hoisted(() => ({
  getApproval: vi.fn(), decideApproval: vi.fn(), listApprovals: vi.fn(), getApprovalSettings: vi.fn(), saveApprovalSettings: vi.fn(),
}))
const stepUp = vi.hoisted(() => ({ start: vi.fn() }))
vi.mock('../lib/approvals', async (original) => ({
  ...(await original<typeof import('../lib/approvals')>()),
  getApproval: lib.getApproval, decideApproval: lib.decideApproval, listApprovals: lib.listApprovals,
  getApprovalSettings: lib.getApprovalSettings, saveApprovalSettings: lib.saveApprovalSettings,
}))
vi.mock('../lib/stepUp', async (original) => ({ ...(await original<typeof import('../lib/stepUp')>()), startStepUp: stepUp.start }))

const request = (over: Partial<ChangeRequest> = {}): ChangeRequest => ({
  id: 'r1', operation: 'updateManagedFile', path_params: { id: 'f1' }, body: { path: '/etc/sudoers.d/x', content: '<img src=x onerror=alert(1)>\nroot ALL=(ALL) ALL' },
  reason: 'Rotate the file <b>now</b>', change_ref: 'CHG-42', state: 'requested', requested_by_id: 'u-alice', requested_by_name: 'Same Name',
  requested_at: '2026-12-09T10:00:00Z', expires_at: '2026-12-16T10:00:00Z', decided_by_name: null, decided_at: null, decision_reason: null,
  result_code: null, executed_event_id: null, ...over,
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
let testRouter: ReturnType<typeof createRouter>
beforeEach(() => {
  for (const fn of Object.values(lib)) fn.mockReset()
  stepUp.start.mockReset()
  sessionStorage.clear()
})
afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
})

async function mountAt(path: string, role: string, meId = 'u-bob'): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: meId, username: 'bob', display_name: 'Same Name', role, locale: 'en', organization: null } as never
  const stub = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/approvals', name: 'approvals', component: Approvals },
      { path: '/approvals/:id', name: 'approval', component: ApprovalDetail },
      { path: '/settings/approvals', name: 'approval-settings', component: ApprovalSettings },
      { path: '/devices/:id', name: 'device', component: stub },
    ],
  })
  testRouter = router
  await router.push(path)
  await router.isReady()
  wrapper = mount(Host, { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
}

const byId = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)
const text = () => document.body.textContent ?? ''

describe('Approvals page', () => {
  const emptyPage = { items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: '-requested_at' }

  it('offers the three tabs to an administrator, starting with the requests waiting for them', async () => {
    lib.listApprovals.mockReturnValue(() => Promise.resolve({ ...emptyPage, items: [request()], total: 1 }))
    await mountAt('/approvals', 'org_admin')
    expect(byId('approval-tab-waiting')?.textContent).toContain('Waiting for me')
    expect(byId('approval-tab-mine')?.textContent).toContain('My requests')
    expect(byId('approval-tab-all')?.textContent).toContain('All')
    expect(lib.listApprovals).toHaveBeenCalledWith('waiting', 'u-bob')
    expect(text()).toContain('Change a managed file')
  })

  it('switches the tab through the URL query', async () => {
    lib.listApprovals.mockReturnValue(() => Promise.resolve(emptyPage))
    await mountAt('/approvals?view=mine', 'org_admin')
    expect(lib.listApprovals).toHaveBeenCalledWith('mine', 'u-bob')
    await testRouter.replace('/approvals?view=all')
    await flushPromises()
    expect(lib.listApprovals).toHaveBeenLastCalledWith('all', 'u-bob')
  })

  it('shows an auditor the list of all requests without the personal tabs', async () => {
    lib.listApprovals.mockReturnValue(() => Promise.resolve({ ...emptyPage, items: [request()], total: 1 }))
    await mountAt('/approvals?view=waiting', 'org_auditor')
    expect(lib.listApprovals).toHaveBeenCalledWith('all', 'u-bob')
    expect(byId('approval-tabs')).toBeNull()
    expect(text()).toContain('Change a managed file')
  })
})

describe('Approval detail', () => {
  it('shows the managed-file content as text and never as HTML', async () => {
    lib.getApproval.mockResolvedValue(request())
    await mountAt('/approvals/r1', 'org_admin')
    const summary = byId('approval-summary') as HTMLElement
    expect(summary.textContent).toContain('<img src=x onerror=alert(1)>')
    expect(summary.textContent).toContain('root ALL=(ALL) ALL')
    expect(document.body.querySelector('img')).toBeNull()
    expect(byId('approval-reason')?.textContent).toContain('<b>now</b>')
    expect(byId('approval-reason')?.querySelector('b')).toBeNull()
    expect(text()).toContain('CHG-42')
  })

  it('disables Approve for the requester and explains why, though another administrator has the same display name', async () => {
    lib.getApproval.mockResolvedValue(request())
    await mountAt('/approvals/r1', 'org_admin', 'u-alice')
    expect((byId('approval-approve') as HTMLButtonElement).disabled).toBe(true)
    expect((byId('approval-reject') as HTMLButtonElement).disabled).toBe(true)
    expect(byId('approval-self-hint')?.textContent).toContain('You made this request')
    expect(byId('approval-cancel')).not.toBeNull()
  })

  it('shows an auditor no decision controls', async () => {
    lib.getApproval.mockResolvedValue(request())
    await mountAt('/approvals/r1', 'org_auditor')
    expect(byId('approval-approve')).toBeNull()
    expect(byId('approval-reject')).toBeNull()
    expect(byId('approval-cancel')).toBeNull()
    expect(text()).toContain('Change a managed file')
  })

  it('shows the binding notice in the Approve dialog and sends nothing on cancel', async () => {
    lib.getApproval.mockResolvedValue(request())
    await mountAt('/approvals/r1', 'org_admin')
    byId('approval-approve')?.click()
    await flushPromises()
    const dialog = byId('confirm-dialog') as HTMLElement
    expect(dialog.textContent).toContain(
      'Approving carries out this change now, with the profiles, assignments and groups as they are at this moment – not as they were when it was requested. Open the profiles and groups it names before you approve.',
    )
    byId('confirm-cancel')?.click()
    await flushPromises()
    expect(lib.decideApproval).not.toHaveBeenCalled()
  })

  it('approves after the confirmation and shows the executed result', async () => {
    lib.getApproval.mockResolvedValue(request())
    lib.decideApproval.mockResolvedValue(request({ state: 'executed', decided_by_name: 'Bob Admin' }))
    await mountAt('/approvals/r1', 'org_admin')
    byId('approval-approve')?.click()
    await flushPromises()
    byId('confirm-accept')?.click()
    await flushPromises()
    expect(lib.decideApproval).toHaveBeenCalledWith('r1', 'approve', '')
    expect(byId('approval-result')?.textContent).toContain('The change was carried out.')
  })

  for (const role of ['org_admin', 'org_auditor']) {
    it(`shows ${role} the chip of a request whose outcome is unknown in the list`, async () => {
      const item = request({ state: 'failed', result_code: 'outcome_unknown', decided_by_name: 'Bob Admin' })
      lib.listApprovals.mockReturnValue(() => Promise.resolve({ items: [item], page: 1, page_size: 25, total: 1, total_capped: false, sort: '-requested_at' }))
      await mountAt(role === 'org_admin' ? '/approvals?view=all' : '/approvals', role)
      expect(byId('approval-list')?.textContent).toContain('Outcome unknown')
    })

    it(`shows ${role} a warning instead of the failure for a request whose outcome is unknown`, async () => {
      lib.getApproval.mockResolvedValue(request({ state: 'failed', result_code: 'outcome_unknown', decided_by_name: 'Bob Admin' }))
      await mountAt('/approvals/r1', role)
      const result = byId('approval-result')
      expect(result?.textContent).toContain('its outcome was not recorded: it may be in effect')
      expect(result?.textContent).not.toContain('approved but not carried out')
      expect(text()).toContain('Outcome unknown')
    })
  }

  it('shows the code of a failed change', async () => {
    lib.getApproval.mockResolvedValue(request({ state: 'failed', result_code: 'stale_request' }))
    await mountAt('/approvals/r1', 'org_admin')
    expect(byId('approval-result')?.textContent).toContain('stale_request')
    expect(byId('approval-result')?.textContent).toContain('The target changed after the request was made')
    expect(byId('approval-result')?.textContent).toContain('approved but not carried out')
  })

  it('goes through the step-up when the server asks for it, keeping the typed reason', async () => {
    lib.getApproval.mockResolvedValue(request())
    lib.decideApproval.mockResolvedValue('step_up_required')
    await mountAt('/approvals/r1', 'org_admin')
    byId('approval-reject')?.click()
    await flushPromises()
    const reason = byId('confirm-reason')?.querySelector('textarea') as HTMLTextAreaElement
    reason.value = 'Not needed'
    reason.dispatchEvent(new Event('input'))
    await flushPromises()
    byId('confirm-accept')?.click()
    await flushPromises()
    expect(lib.decideApproval).toHaveBeenCalledWith('r1', 'reject', 'Not needed')
    expect(stepUp.start).toHaveBeenCalledWith('approval-reject', 'change-request', { id: 'r1', reason: 'Not needed' })
  })

  it('hints at the setup link of an executed createUser request, and only then', async () => {
    lib.getApproval.mockResolvedValue(request({ operation: 'createUser', state: 'executed', body: { username: 'carol@acme.test' } }))
    await mountAt('/approvals/r1', 'org_admin')
    expect(byId('approval-setup-link-hint')?.textContent).toContain('The user was created without a setup link being shown. Issue one on the user')
    wrapper?.unmount()
    lib.getApproval.mockResolvedValue(request({ operation: 'createUser', state: 'requested', body: { username: 'carol@acme.test' } }))
    await mountAt('/approvals/r1', 'org_admin')
    expect(byId('approval-setup-link-hint')).toBeNull()
  })
})

describe('Approval settings', () => {
  it('shows the binding notice and saves the switch', async () => {
    lib.getApprovalSettings.mockResolvedValue({ four_eyes_enabled: false, updated_at: null })
    lib.saveApprovalSettings.mockResolvedValue({ four_eyes_enabled: true, updated_at: '2026-12-09T10:00:00Z' })
    await mountAt('/settings/approvals', 'org_admin')
    expect(byId('approval-settings-notice')?.textContent).toContain(
      'With four-eyes approval, a change that grants administrator rights on devices or writes a sensitive file takes effect only after a second organization administrator approved it. Requests expire after 7 days. If your organization loses its second administrator, the platform operator can switch this off.',
    )
    ;(byId('approval-enabled')?.querySelector('input') as HTMLInputElement).click()
    await flushPromises()
    expect(lib.saveApprovalSettings).toHaveBeenCalledWith(true)
    expect(byId('approval-settings-saved')).not.toBeNull()
  })

  it('shows the refusal when there is no second administrator', async () => {
    lib.getApprovalSettings.mockResolvedValue({ four_eyes_enabled: false, updated_at: null })
    lib.saveApprovalSettings.mockResolvedValue('second_admin_required')
    await mountAt('/settings/approvals', 'org_admin')
    ;(byId('approval-enabled')?.querySelector('input') as HTMLInputElement).click()
    await flushPromises()
    expect(document.body.querySelector('.form-error')?.textContent).toContain('at least two active organization administrators')
    expect((byId('approval-enabled')?.querySelector('input') as HTMLInputElement).checked).toBe(false)
  })

  it('tells that a request was sent when switching off is held back', async () => {
    lib.getApprovalSettings.mockResolvedValue({ four_eyes_enabled: true, updated_at: '2026-12-01T10:00:00Z' })
    lib.saveApprovalSettings.mockResolvedValue('approval_requested')
    await mountAt('/settings/approvals', 'org_admin')
    ;(byId('approval-enabled')?.querySelector('input') as HTMLInputElement).click()
    await flushPromises()
    expect(byId('approval-settings-requested')?.textContent).toContain('sent for approval')
    expect((byId('approval-enabled')?.querySelector('input') as HTMLInputElement).checked).toBe(true)
  })

  it('is read-only for an auditor', async () => {
    lib.getApprovalSettings.mockResolvedValue({ four_eyes_enabled: true, updated_at: null })
    await mountAt('/settings/approvals', 'org_auditor')
    expect((byId('approval-enabled')?.querySelector('input') as HTMLInputElement).matches(':disabled')).toBe(true)
    expect(text()).toContain('Only organization administrators can change this setting.')
  })
})
