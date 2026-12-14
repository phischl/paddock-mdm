import { afterEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import UserDetail from '../views/UserDetail.vue'
import UserOffboardings from '../views/UserOffboardings.vue'
import UserOffboardingDetail from '../views/UserOffboardingDetail.vue'
import { visibleNavigation, type NavigationAccess } from '../lib/navigation'
import type { OffboardingPlan, OffboardingStep, UserOffboarding } from '../api/client'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'

const allSteps: OffboardingStep[] = [
  'lock_user', 'remove_group_memberships', 'remove_login_assignments', 'remove_profile_assignments', 'remove_device_ownership',
  'rotate_local_admin', 'revoke_api_tokens', 'delete_user',
]
const plan: OffboardingPlan = {
  user: { id: 'u1', username: 'dave@acme.test', source: 'local', locked: false },
  owned_devices: [{ id: 'd1', hostname: 'lt-7', status: 'active' }],
  owned_devices_count: 1, seen_devices_count: 2, login_assignments_count: 0, profile_assignments_count: 0,
  group_memberships: [{ id: 'g1', name: 'Designers', owned_upstream: false }],
  portal_roles: ['org_admin'], api_tokens_count: 0,
  steps: allSteps.map((step) => ({
    step, available: step !== 'remove_login_assignments', ...(step === 'remove_login_assignments' ? { reason: 'nothing_attached' } : {}),
  })),
}
const failedRecord: UserOffboarding = {
  id: 'o1', user_id: 'u1', username: 'dave@acme.test', reason: 'Left the company', state: 'completed_with_errors',
  steps: [
    { step: 'lock_user', status: 'done', count: 1 },
    { step: 'remove_group_memberships', status: 'skipped', detail: 'owned_upstream', count: 0 },
    { step: 'rotate_local_admin', status: 'failed', detail: 'upstream_unavailable', count: 0 },
  ],
  requested_by_name: 'alice', correlation_id: 'c1', created_at: '2026-12-08T10:00:00Z', finished_at: '2026-12-08T10:00:05Z',
}
const doneRecord: UserOffboarding = { ...failedRecord, state: 'completed', steps: failedRecord.steps.filter((s) => s.status !== 'failed') }

const calls = vi.hoisted(() => ({ offboard: [] as unknown[], retry: [] as string[], list: [] as Record<string, unknown>[] }))
const results = vi.hoisted(() => ({ offboard: null as unknown, retry: null as unknown, get: null as unknown }))

vi.mock('../lib/userOffboardings', async (original) => ({
  ...(await original<typeof import('../lib/userOffboardings')>()),
  getOffboardingPlan: () => Promise.resolve(plan),
  offboardUser: (_id: string, body: unknown) => {
    calls.offboard.push(body)
    return Promise.resolve(results.offboard)
  },
  getUserOffboarding: () => Promise.resolve(results.get),
  retryUserOffboarding: (id: string) => {
    calls.retry.push(id)
    return Promise.resolve(results.retry)
  },
  listUserOffboardings: (p: Record<string, unknown>) => {
    calls.list.push(p)
    return Promise.resolve({ items: [failedRecord], page: 1, page_size: 25, total: 1, total_capped: false, sort: '-created_at' })
  },
}))
vi.mock('../lib/users', async (original) => ({
  ...(await original<typeof import('../lib/users')>()),
  getUser: () => Promise.resolve({
    id: 'u1', username: 'dave@acme.test', display_name: 'Dave', email: '', source: 'local', locked: false, lock_incomplete: false,
    locked_at: null, domain_match: true, groups: [], created_at: '2026-10-01T00:00:00Z', updated_at: '2026-10-01T00:00:00Z',
  }),
  getEffectiveProfile: () => Promise.resolve('not_found'),
  listOwnedDevices: () => () => Promise.resolve({ items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: 'hostname' }),
}))
vi.mock('../lib/software', async (original) => ({
  ...(await original<typeof import('../lib/software')>()),
  listUserSoftware: () => () => Promise.resolve({ items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: 'name' }),
}))
vi.mock('../lib/devices', async (original) => ({ ...(await original<typeof import('../lib/devices')>()), allDevices: () => Promise.resolve([]) }))
vi.mock('../lib/userGroups', async (original) => ({ ...(await original<typeof import('../lib/userGroups')>()), allUserGroups: () => Promise.resolve([]) }))

let wrapper: VueWrapper | null = null

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  calls.offboard.length = 0
  calls.retry.length = 0
  calls.list.length = 0
})

async function mountAt(path: string, role: string) {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  const stub = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/users/:id', name: 'user', component: UserDetail },
      { path: '/users', name: 'users', component: stub },
      { path: '/user-groups/:id', name: 'user-group', component: stub },
      { path: '/devices/:id', name: 'device', component: stub },
      { path: '/user-offboardings', name: 'user-offboardings', component: UserOffboardings },
      { path: '/user-offboardings/:id', name: 'user-offboarding', component: UserOffboardingDetail },
    ],
  })
  await router.push(path)
  await router.isReady()
  wrapper = mount(() => h(VApp, null, { default: () => h(RouterView) }), { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
  return router
}

const q = <T extends HTMLElement>(selector: string) => document.body.querySelector<T>(selector)
const button = (testid: string) => q<HTMLButtonElement>(`[data-testid="${testid}"]`)

async function typeInto(selector: string, value: string): Promise<void> {
  const el = q<HTMLInputElement>(selector)!
  el.value = value
  el.dispatchEvent(new Event('input', { bubbles: true }))
  await flushPromises()
}

async function openDialog(): Promise<void> {
  await mountAt('/users/u1', 'org_admin')
  button('offboard-user')!.click()
  await flushPromises()
}

describe('Offboard user on the user page (plan M20 decision 29)', () => {
  it('is offered to administrators only', async () => {
    await mountAt('/users/u1', 'org_admin')
    expect(button('offboard-user')?.textContent).toContain('Offboard user')
    wrapper?.unmount()
    for (const role of ['org_operator', 'org_auditor']) {
      await mountAt('/users/u1', role)
      expect(button('offboard-user')).toBeNull()
      wrapper?.unmount()
    }
  })

  it('shows the plan with a checkbox per step, all checked except Delete the user', async () => {
    await openDialog()
    const boxes = [...document.body.querySelectorAll<HTMLInputElement>('[data-testid="offboard-plan"] input[type="checkbox"]')]
    expect(boxes).toHaveLength(8)
    const checkedLabels = boxes.filter((b) => b.checked).map((b) => b.closest('[data-testid]')?.getAttribute('data-testid'))
    expect(checkedLabels).not.toContain('offboard-step-delete_user')
    expect(checkedLabels).not.toContain('offboard-step-remove_login_assignments')
    expect(checkedLabels).toHaveLength(6)
    expect(q('[data-testid="offboard-step-delete_user"] input')?.hasAttribute('disabled')).toBe(false)
  })

  it('shows an unavailable step disabled with its reason', async () => {
    await openDialog()
    const step = q('[data-testid="offboard-step-remove_login_assignments"]')!
    expect(step.querySelector('input')?.hasAttribute('disabled')).toBe(true)
    expect(step.textContent).toContain('nothing attached')
  })

  it('lists the owned devices with a link to each and the portal-role notice', async () => {
    await openDialog()
    expect(q('[data-testid="offboard-devices"] a[href="/devices/d1"]')?.textContent?.trim()).toBe('lt-7')
    expect(q('[data-testid="offboard-portal-roles"]')?.textContent).toContain('removed in the identity provider')
  })

  it('keeps the confirm button disabled until the typed name equals the user name', async () => {
    await openDialog()
    await typeInto('[data-testid="confirm-reason"] textarea', 'Left the company')
    expect(button('confirm-accept')!.disabled).toBe(true)
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme')
    expect(button('confirm-accept')!.disabled).toBe(true)
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme.test')
    expect(button('confirm-accept')!.disabled).toBe(false)
  })

  it('sends the checked steps in plan order with the reason and the typed name', async () => {
    results.offboard = doneRecord
    await openDialog()
    await typeInto('[data-testid="confirm-reason"] textarea', 'Left the company')
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme.test')
    button('confirm-accept')!.click()
    await flushPromises()
    expect(calls.offboard).toEqual([{
      steps: allSteps.filter((s) => s !== 'delete_user' && s !== 'remove_login_assignments'),
      reason: 'Left the company', confirm_username: 'dave@acme.test',
    }])
  })

  it('shows done, failed and skipped per step and offers Retry failed steps only with a failed step', async () => {
    results.offboard = failedRecord
    await openDialog()
    await typeInto('[data-testid="confirm-reason"] textarea', 'Left the company')
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme.test')
    button('confirm-accept')!.click()
    await flushPromises()
    expect(q('[data-testid="offboarding-step-lock_user"]')?.textContent).toContain('Done')
    expect(q('[data-testid="offboarding-step-remove_group_memberships"]')?.textContent).toContain('Skipped')
    expect(q('[data-testid="offboarding-step-rotate_local_admin"]')?.textContent).toContain('Failed')
    expect(button('offboard-retry')).not.toBeNull()

    results.retry = doneRecord
    button('offboard-retry')!.click()
    await flushPromises()
    expect(calls.retry).toEqual(['o1'])
    expect(button('offboard-retry')).toBeNull()
    expect(q('[data-testid="offboard-state"]')?.textContent).toContain('Completed')
  })

  it('shows no retry when no step failed', async () => {
    results.offboard = doneRecord
    await openDialog()
    await typeInto('[data-testid="confirm-reason"] textarea', 'Left the company')
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme.test')
    button('confirm-accept')!.click()
    await flushPromises()
    expect(button('offboard-retry')).toBeNull()
  })

  it('shows the problem and keeps the plan when the server refuses', async () => {
    results.offboard = 'invalid_state'
    await openDialog()
    await typeInto('[data-testid="confirm-reason"] textarea', 'Left the company')
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme.test')
    button('confirm-accept')!.click()
    await flushPromises()
    expect(q('.form-error')?.textContent).toContain('not possible in the current state')
    expect(q('[data-testid="offboard-plan"]')).not.toBeNull()
  })
})

describe('refusals and guards of the dialog', () => {
  async function fillAndConfirm(): Promise<void> {
    await typeInto('[data-testid="confirm-reason"] textarea', 'Left the company')
    await typeInto('[data-testid="confirm-typed"] input', 'dave@acme.test')
    button('confirm-accept')!.click()
    await flushPromises()
  }

  it('keeps the typed name and the reason after a refusal', async () => {
    results.offboard = 'invalid_state'
    await openDialog()
    await fillAndConfirm()
    expect(q('.form-error')).not.toBeNull()
    expect(q<HTMLInputElement>('[data-testid="confirm-typed"] input')?.value).toBe('dave@acme.test')
    expect(q<HTMLTextAreaElement>('[data-testid="confirm-reason"] textarea')?.value).toBe('Left the company')
    expect(button('confirm-accept')!.disabled).toBe(false)
  })

  it('refuses an empty step selection without calling the server', async () => {
    await openDialog()
    for (const box of document.body.querySelectorAll<HTMLInputElement>('[data-testid="offboard-plan"] input:checked')) box.click()
    await flushPromises()
    await fillAndConfirm()
    expect(calls.offboard).toEqual([])
    expect(q('.form-error')?.textContent).toContain('Choose at least one step')
  })

  it('shows the problem and keeps Retry when the retry fails', async () => {
    results.offboard = failedRecord
    results.retry = 'upstream_unavailable'
    await openDialog()
    await fillAndConfirm()
    button('offboard-retry')!.click()
    await flushPromises()
    expect(q('.form-error')?.textContent).toContain('identity provider')
    expect(button('offboard-retry')).not.toBeNull()
    expect(q('[data-testid="offboarding-step-rotate_local_admin"]')?.textContent).toContain('Failed')
  })
})

describe('the offboarding record page', () => {
  it('offers the retry to an administrator when a step failed', async () => {
    results.get = failedRecord
    results.retry = doneRecord
    await mountAt('/user-offboardings/o1', 'org_admin')
    expect(q('[data-testid="offboarding-step-rotate_local_admin"]')?.textContent).toContain('Failed')
    button('offboard-retry')!.click()
    await flushPromises()
    expect(calls.retry).toEqual(['o1'])
    expect(button('offboard-retry')).toBeNull()
  })

  it('offers no retry to an auditor, or without a failed step', async () => {
    results.get = failedRecord
    await mountAt('/user-offboardings/o1', 'org_auditor')
    expect(button('offboard-retry')).toBeNull()
    wrapper?.unmount()
    results.get = doneRecord
    await mountAt('/user-offboardings/o1', 'org_admin')
    expect(button('offboard-retry')).toBeNull()
  })

  it('shows the problem when the record cannot be loaded', async () => {
    results.get = 'not_found'
    await mountAt('/user-offboardings/o1', 'org_admin')
    expect(q('.form-error')).not.toBeNull()
  })
})

describe('the navigation entry', () => {
  const access = (over: Partial<NavigationAccess>): NavigationAccess =>
    ({ isPlatform: false, canWrite: false, canDelete: false, canReadAudit: false, canReadGroups: true, ...over })
  const has = (a: NavigationAccess) => visibleNavigation(a).some((g) => g.items.some((i) => i.to === '/user-offboardings'))

  it('is shown to administrators and auditors, not to operators', () => {
    expect(has(access({ canWrite: true, canDelete: true, canReadAudit: true }))).toBe(true)
    expect(has(access({ canReadAudit: true }))).toBe(true)
    expect(has(access({ canWrite: true }))).toBe(false)
  })
})

describe('the User offboardings list', () => {
  it('lists the records with the list state in the URL query', async () => {
    const router = await mountAt('/user-offboardings?state=completed_with_errors&q=da', 'org_auditor')
    expect(calls.list.at(-1)).toMatchObject({ sort: '-created_at', state: ['completed_with_errors'], q: 'da' })
    const row = q('[data-testid="user-offboardings"] tbody tr')!
    expect(row.textContent).toContain('dave@acme.test')
    expect(row.textContent).toContain('Completed with errors')
    expect(row.querySelector('a[href="/user-offboardings/o1"]')).not.toBeNull()
    expect(router.currentRoute.value.query.state).toBe('completed_with_errors')
  })
})
