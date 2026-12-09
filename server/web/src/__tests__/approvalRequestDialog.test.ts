import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import ApprovalRequestHost from '../components/ApprovalRequestHost.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { approvalNotice } from '../lib/approvalRequest'
import { approvalMiddleware, setApprovalHandler } from '../api/approvals'
import createClient from 'openapi-fetch'
import type { paths } from '../api/schema'

const post = vi.hoisted(() => vi.fn())
const stepUp = vi.hoisted(() => ({ start: vi.fn() }))
vi.mock('../api/client', async (original) => ({
  ...(await original<typeof import('../api/client')>()),
  api: { POST: post },
}))
vi.mock('../lib/stepUp', async (original) => ({ ...(await original<typeof import('../lib/stepUp')>()), startStepUp: stepUp.start }))

const Host = defineComponent({
  setup: () => () => h(VApp, null, {
    default: () => [
      h(ApprovalRequestHost),
      pendingConfirm.value
        ? h(ConfirmDialog, {
          key: pendingConfirm.value.id, modelValue: true, ...pendingConfirm.value.options,
          onConfirm: (a: { reason: string }) => settleConfirm(a), onCancel: () => settleConfirm(false),
        })
        : null,
    ],
  }),
})

const problem = () => new Response(JSON.stringify({ status: 409, code: 'approval_required' }), { status: 409, headers: { 'Content-Type': 'application/problem+json' } })
const client = createClient<paths>({ baseUrl: 'http://portal.test', fetch: () => Promise.resolve(problem()) })
client.use(approvalMiddleware)
const saveProfile = () =>
  client.PATCH('/api/v1/permission-profiles/{id}', { params: { path: { id: 'p-1' }, header: { 'X-Paddock-CSRF': '1' } }, body: { description: 'Full' } as never })

let wrapper: VueWrapper | null = null
beforeEach(async () => {
  post.mockReset()
  stepUp.start.mockReset()
  approvalNotice.value = null
  const pinia = createPinia()
  setActivePinia(pinia)
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/', component: { render: () => null } }, { path: '/approvals/:id', name: 'approval', component: { render: () => null } },
  ] })
  await router.push('/')
  wrapper = mount(Host, { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
})
afterEach(() => {
  settleConfirm(false)
  wrapper?.unmount()
  wrapper = null
  setApprovalHandler(null)
  document.body.innerHTML = ''
})

const byId = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)

async function fill(testid: string, value: string): Promise<void> {
  const input = byId(testid)?.querySelector('textarea, input') as HTMLInputElement
  input.value = value
  input.dispatchEvent(new Event('input'))
  await flushPromises()
}

describe('Request approval dialog (plan M21 decision 37)', () => {
  it('opens on a held-back save, creates the request from the same call and links to it', async () => {
    post.mockResolvedValue({ data: { id: 'cr-9' } })
    const saved = saveProfile()
    await flushPromises()
    expect(byId('confirm-dialog')?.textContent).toContain('Request approval')
    expect(byId('confirm-dialog')?.textContent).toContain('Change a permission profile')
    await fill('confirm-reason', 'Break glass access for the on-call team')
    await fill('confirm-reference', 'CHG-7')
    byId('confirm-accept')?.click()
    const res = await saved
    await flushPromises()
    expect(post).toHaveBeenCalledWith('/api/v1/change-requests', expect.objectContaining({
      body: { operation: 'updatePermissionProfile', path_params: { id: 'p-1' }, body: { description: 'Full' }, reason: 'Break glass access for the on-call team', change_ref: 'CHG-7' },
    }))
    expect(res.error).toMatchObject({ code: 'approval_requested' })
    expect(document.body.querySelector('[data-testid="approval-notice-link"]')?.getAttribute('href')).toBe('/approvals/cr-9')
  })

  it('needs a reason of at least two characters and leaves the reference out when blank', async () => {
    post.mockResolvedValue({ data: { id: 'cr-9' } })
    const saved = saveProfile()
    await flushPromises()
    expect((byId('confirm-accept') as HTMLButtonElement).disabled).toBe(true)
    await fill('confirm-reason', 'ok')
    expect((byId('confirm-accept') as HTMLButtonElement).disabled).toBe(false)
    byId('confirm-accept')?.click()
    await saved
    expect(post.mock.calls[0][1].body.change_ref).toBeUndefined()
  })

  it('creates nothing when the user cancels', async () => {
    const saved = saveProfile()
    await flushPromises()
    byId('confirm-cancel')?.click()
    const res = await saved
    expect(post).not.toHaveBeenCalled()
    expect(res.error).toMatchObject({ code: 'approval_required' })
  })

  it('goes through the step-up when the server asks for one', async () => {
    post.mockResolvedValue({ error: { code: 'step_up_required' } })
    const saved = saveProfile()
    await flushPromises()
    await fill('confirm-reason', 'Break glass')
    byId('confirm-accept')?.click()
    await saved
    expect(stepUp.start).toHaveBeenCalledWith('approval-request', 'organization', expect.objectContaining({ operation: 'updatePermissionProfile', reason: 'Break glass' }))
  })

  it('tells the problem when the request cannot be made', async () => {
    post.mockResolvedValue({ error: { code: 'forbidden' } })
    const saved = saveProfile()
    await flushPromises()
    await fill('confirm-reason', 'Break glass')
    byId('confirm-accept')?.click()
    const res = await saved
    await flushPromises()
    expect(res.error).toMatchObject({ code: 'forbidden' })
    expect(document.body.textContent).toContain('You are not allowed to do this.')
  })
})
