import { afterEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import EnrollmentTokens from '../views/EnrollmentTokens.vue'
import { pendingConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'

const create = vi.hoisted(() => vi.fn())
vi.mock('../lib/enrollmentTokens', async (original) => ({
  ...(await original<typeof import('../lib/enrollmentTokens')>()),
  listEnrollmentTokens: () => Promise.resolve({ items: [], page: 1, page_size: 25, total: 0, total_capped: false, sort: '-created_at' }),
  createEnrollmentToken: create,
}))
vi.mock('../lib/devices', async (original) => ({
  ...(await original<typeof import('../lib/devices')>()),
  allGroups: () => Promise.resolve([]),
}))
vi.mock('../lib/loginSettings', async (original) => ({
  ...(await original<typeof import('../lib/loginSettings')>()),
  getLoginSettings: () => Promise.resolve({ local_admin_username: 'paddock-admin' }),
}))

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
})

describe('approval_unavailable (plan M21 amendment 2026-12-09 b, point 10)', () => {
  it('shows an enrollment token refused under four-eyes as an inline alert and opens no request dialog', async () => {
    create.mockResolvedValue('approval_unavailable')
    const pinia = createPinia()
    setActivePinia(pinia)
    useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role: 'org_admin', locale: 'en',
      organization: { id: 'o', slug: 'acme', name: 'Acme', domains: ['acme.test'] } } as never
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/enrollment-tokens', component: EnrollmentTokens }] })
    await router.push('/enrollment-tokens')
    await router.isReady()
    wrapper = mount(() => h(VApp, null, { default: () => h(RouterView) }),
      { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
    await flushPromises()
    ;(document.querySelector('[data-testid="create-token"]') as HTMLElement).click()
    await flushPromises()
    const name = document.querySelector('#token-name') as HTMLInputElement
    name.value = 'Laptops'
    name.dispatchEvent(new Event('input'))
    await flushPromises()
    document.querySelector('form')?.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()
    const alert = document.querySelector('p.form-error[role="alert"]')
    expect(alert?.textContent).toContain('Four-eyes approval is on')
    expect(alert?.textContent).toContain('Create the token without that group')
    expect(pendingConfirm.value).toBeNull()
  })
})
