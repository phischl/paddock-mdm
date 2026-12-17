import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { pendingConfirm, settleConfirm } from '../composables/useConfirm'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import ConfigSecrets from '../views/ConfigSecrets.vue'
import { useSessionStore } from '../stores/session'
import type { ConfigSecret } from '../api/client'
import { nameContainsVisibleText } from './labelInName'

const wifi: ConfigSecret = { id: 's1', name: 'office-wifi', version: 2, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-02T00:00:00Z' }

const mocks = vi.hoisted(() => ({
  createConfigSecret: vi.fn(),
  replaceConfigSecretValue: vi.fn(),
  deleteConfigSecret: vi.fn(),
  blockingDevices: vi.fn(),
  startStepUp: vi.fn(),
  resumeStepUp: vi.fn(),
}))

vi.mock('../lib/configSecrets', async (original) => ({
  ...(await original<typeof import('../lib/configSecrets')>()),
  listConfigSecrets: () => Promise.resolve({ items: [wifi], page: 1, page_size: 25, total: 1, total_capped: false, sort: 'name' }),
  createConfigSecret: mocks.createConfigSecret,
  replaceConfigSecretValue: mocks.replaceConfigSecretValue,
  deleteConfigSecret: mocks.deleteConfigSecret,
  blockingDevices: mocks.blockingDevices,
}))
vi.mock('../lib/stepUp', async (original) => ({
  ...(await original<typeof import('../lib/stepUp')>()),
  startStepUp: mocks.startStepUp,
  resumeStepUp: mocks.resumeStepUp,
}))

const Host = defineComponent({
  setup: () => () => h(VApp, null, {
    default: () => [
      h(ConfigSecrets),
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

async function mountPage(role: string, locale: 'en' | 'de' = 'en'): Promise<void> {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role, locale: 'en', organization: null } as never
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/devices', name: 'devices', component: { render: () => null } }, { path: '/devices/:id', name: 'device', component: { render: () => null } }, { path: '/:p(.*)', component: { render: () => null } }] })
  await router.push('/settings/secrets')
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

async function submitDialog(): Promise<void> {
  document.body.querySelector<HTMLFormElement>('.v-dialog form')!.dispatchEvent(new Event('submit'))
  await flushPromises()
}

describe('ConfigSecrets: a value is entered, never read (plan M22 decision 43)', () => {
  it('shows a password field that is empty when replacing, and sends only the new value', async () => {
    mocks.replaceConfigSecretValue.mockResolvedValue(null)
    await mountPage('org_admin')
    expect(document.body.textContent).toContain('office-wifi')
    byLabel('Replace value: office-wifi')!.click()
    await flushPromises()
    const value = document.body.querySelector<HTMLInputElement>('#secret-value')!
    expect(value.type).toBe('password')
    expect(value.value).toBe('')
    expect(document.body.querySelector<HTMLInputElement>('#secret-name')!.disabled).toBe(true)
    await type('#secret-value', 'new passphrase')
    await submitDialog()
    expect(mocks.replaceConfigSecretValue).toHaveBeenCalledWith('s1', 'new passphrase')
    expect(el('secret-saved')?.textContent ?? document.body.textContent).toContain('The value of office-wifi was replaced')
  })

  it('creates a secret and refuses an empty value before any request', async () => {
    mocks.createConfigSecret.mockResolvedValue({ ...wifi, id: 's2', name: 'vpn-psk', version: 1 })
    await mountPage('org_admin')
    el('create-secret')!.click()
    await flushPromises()
    await type('#secret-name', 'vpn-psk')
    await submitDialog()
    expect(mocks.createConfigSecret).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('Enter a value of 1 to 4096 bytes.')
    await type('#secret-value', 'k3y')
    await submitDialog()
    expect(mocks.createConfigSecret).toHaveBeenCalledWith('vpn-psk', 'k3y')
  })

  it('never hands the value to the step-up and asks for it again on return', async () => {
    mocks.createConfigSecret.mockResolvedValue({ problem: 'step_up_required' })
    await mountPage('org_admin')
    el('create-secret')!.click()
    await flushPromises()
    await type('#secret-name', 'vpn-psk')
    await type('#secret-value', 'very-private')
    await submitDialog()
    expect(mocks.startStepUp).toHaveBeenCalledWith('config-secret.save', 'list', { id: null, name: 'vpn-psk' })
    expect(JSON.stringify(mocks.startStepUp.mock.calls)).not.toContain('very-private')

    wrapper!.unmount()
    mocks.resumeStepUp.mockImplementation((action: string) => (action === 'config-secret.save' ? { failed: false, payload: { id: null, name: 'vpn-psk' } } : null))
    await mountPage('org_admin')
    expect(el('secret-reenter')?.textContent).toContain('enter it again')
    expect(document.body.querySelector<HTMLInputElement>('#secret-name')!.value).toBe('vpn-psk')
    expect(document.body.querySelector<HTMLInputElement>('#secret-value')!.value).toBe('')
  })

  it('deletes after the typed name and names the blocking devices of a 409 in_use', async () => {
    mocks.deleteConfigSecret.mockResolvedValue({ problem: 'in_use', detail: 'configuration secret "office-wifi" is still …' })
    mocks.blockingDevices.mockResolvedValue({ total: 12, devices: [{ id: 'd1', hostname: 'lap-1' }, { id: 'd2', hostname: 'lap-2' }] })
    await mountPage('org_admin')
    byLabel('Delete office-wifi')!.click()
    await flushPromises()
    const confirmButton = el('confirm-accept') as HTMLButtonElement
    expect(confirmButton.disabled).toBe(true)
    await type('[data-testid="confirm-typed"] input', 'office-wifi')
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(mocks.deleteConfigSecret).toHaveBeenCalledWith('s1')
    expect(mocks.blockingDevices).toHaveBeenCalledWith({ config_secret_id: 's1' })
    const alert = el('in-use')!
    expect(alert.textContent).toContain('office-wifi is still in the published configuration of 12 devices')
    expect(alert.textContent).toContain('lap-1')
    expect(alert.textContent).toContain('and 10 more')
    expect(el('in-use-all')?.getAttribute('href')).toBe('/devices?config_secret_id=s1')
    expect(alert.textContent).toContain('These devices hold this value in their current or an earlier configuration')
    expect(alert.textContent).toContain('fix the devices that hold an earlier version (their encryption key or agent)')
  })

  it('says a profile still names the secret when no device holds it', async () => {
    mocks.deleteConfigSecret.mockResolvedValue({ problem: 'in_use' })
    mocks.blockingDevices.mockResolvedValue({ total: 0, devices: [] })
    await mountPage('org_admin')
    byLabel('Delete office-wifi')!.click()
    await flushPromises()
    await type('[data-testid="confirm-typed"] input', 'office-wifi')
    ;(el('confirm-accept') as HTMLButtonElement).click()
    await flushPromises()
    expect(el('in-use')?.textContent).toContain('still named by a network profile')
  })

  it('names each row action with its visible label first (WCAG 2.5.3), in both locales', async () => {
    for (const locale of ['en', 'de'] as const) {
      await mountPage('org_admin', locale)
      const actions = [...document.body.querySelectorAll<HTMLElement>('[data-testid="secret-list"] button[aria-label]')]
      expect(actions.length).toBeGreaterThanOrEqual(2)
      for (const b of actions) expect(nameContainsVisibleText(b), b.getAttribute('aria-label') ?? '').toBe(true)
      wrapper!.unmount()
      wrapper = null
    }
  })

  it('offers no actions to an auditor', async () => {
    await mountPage('org_auditor')
    expect(el('create-secret')).toBeNull()
    expect(byLabel('Replace value: office-wifi')).toBeNull()
    expect(byLabel('Delete office-wifi')).toBeNull()
  })
})
