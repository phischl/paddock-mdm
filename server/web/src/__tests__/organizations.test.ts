import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import Organizations from '../views/Organizations.vue'
import type { Organization } from '../api/client'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import { parseDomains, validateDomains } from '../lib/validation'

const acme: Organization = {
  id: 'o1', slug: 'acme', name: 'Acme', status: 'active', domains: ['acme.test'], created_at: '2026-10-01T00:00:00Z', deletion: null,
}
const createOrganization = vi.fn<(slug: string, name: string) => Promise<Organization | string>>()
const updateOrganizationDomains = vi.fn<(id: string, domains: string[]) => Promise<string | null>>()
const listed = vi.fn()
let items: Organization[] = [acme]

vi.mock('../lib/organizations', async (original) => ({
  ...(await original<typeof import('../lib/organizations')>()),
  listOrganizations: () => {
    listed()
    return Promise.resolve({ items, page: 1, page_size: 25, total: items.length, total_capped: false, sort: 'slug' })
  },
  createOrganization: (slug: string, name: string) => createOrganization(slug, name),
  updateOrganizationDomains: (id: string, domains: string[]) => updateOrganizationDomains(id, domains),
}))

let wrapper: VueWrapper | null = null

beforeEach(() => {
  createOrganization.mockReset()
  updateOrganizationDomains.mockReset()
  listed.mockReset()
  items = [acme]
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

async function mountView(): Promise<VueWrapper> {
  const pinia = createPinia()
  setActivePinia(pinia)
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/platform/organizations', component: Organizations }] })
  await router.push('/platform/organizations')
  await router.isReady()
  wrapper = mount(() => h(VApp, null, { default: () => h(RouterView) }),
    { global: { plugins: [createPortalI18n(), vuetify, router, pinia] }, attachTo: document.body })
  await flushPromises()
  return wrapper
}

function fill(selector: string, value: string): void {
  const el = document.querySelector(selector) as HTMLInputElement | HTMLTextAreaElement
  el.value = value
  el.dispatchEvent(new Event('input'))
}

async function submit(selector: string): Promise<void> {
  ;(document.querySelector(selector)?.closest('form') as HTMLFormElement).dispatchEvent(new Event('submit'))
  await flushPromises()
}

async function openCreate(w: VueWrapper, domains: string): Promise<void> {
  await w.get('[data-testid="create-organization"]').trigger('click')
  await flushPromises()
  fill('#org-slug', 'example')
  fill('#org-name', 'Example')
  fill('#org-domains', domains)
  await flushPromises()
}

describe('organization domains (plan M8x decisions 21–24)', () => {
  it('creates the organization, then saves its trimmed, lower-cased domains', async () => {
    createOrganization.mockResolvedValue({ ...acme, id: 'new', slug: 'example', domains: [] })
    updateOrganizationDomains.mockResolvedValue(null)
    const w = await mountView()
    await openCreate(w, '  Example.ORG \n\nmail.example.org')
    await submit('#org-domains')
    expect(createOrganization).toHaveBeenCalledWith('example', 'Example')
    expect(updateOrganizationDomains).toHaveBeenCalledWith('new', ['example.org', 'mail.example.org'])
    expect(document.querySelector('.v-overlay--active #org-domains')).toBeNull()
  })

  it('shows the identity provider progress hint while the create runs (PDK-407)', async () => {
    let resolve: (org: Organization) => void = () => {}
    createOrganization.mockReturnValue(new Promise((r) => { resolve = r }))
    const w = await mountView()
    await openCreate(w, '')
    await submit('#org-domains')
    expect(document.body.textContent).toContain('Setting up the identity provider… This can take up to a minute.')
    const button = Array.from(document.querySelectorAll('.v-overlay--active button[type="submit"]'))[0] as HTMLButtonElement
    expect(button.disabled).toBe(true)
    resolve({ ...acme, id: 'new', slug: 'example', domains: [] })
    await flushPromises()
    expect(document.body.textContent).not.toContain('Setting up the identity provider')
    expect(document.querySelector('.v-overlay--active #org-domains')).toBeNull()
  })

  it('removes the progress hint when the create fails', async () => {
    createOrganization.mockResolvedValue('upstream_unavailable')
    const w = await mountView()
    await openCreate(w, '')
    await submit('#org-domains')
    expect(document.body.textContent).not.toContain('Setting up the identity provider')
    expect(document.querySelector('.form-error[role="alert"]')?.textContent).toContain('The identity provider is not reachable.')
  })

  it('creates an organization without domains without a PATCH', async () => {
    createOrganization.mockResolvedValue({ ...acme, id: 'new', slug: 'example', domains: [] })
    const w = await mountView()
    await openCreate(w, '')
    await submit('#org-domains')
    expect(createOrganization).toHaveBeenCalledOnce()
    expect(updateOrganizationDomains).not.toHaveBeenCalled()
  })

  it('keeps the dialog open with both texts when the domains are not saved', async () => {
    createOrganization.mockResolvedValue({ ...acme, id: 'new', slug: 'example', domains: [] })
    updateOrganizationDomains.mockResolvedValue('domain_taken')
    const w = await mountView()
    const before = listed.mock.calls.length
    await openCreate(w, 'acme.test')
    await submit('#org-domains')
    const alert = document.querySelector('.form-error[role="alert"]')?.textContent ?? ''
    expect(alert).toContain('One of these domains belongs to another organization.')
    expect(alert).toContain('The organization was created, but its domains were not saved.')
    expect(document.querySelector('.v-overlay--active #org-domains')).not.toBeNull()
    expect(listed.mock.calls.length).toBeGreaterThan(before)
  })

  it('refuses invalid domains before submitting', async () => {
    const w = await mountView()
    await openCreate(w, 'foo')
    await submit('#org-domains')
    expect(createOrganization).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('Enter lowercase DNS names, one per line, at most 20 without duplicates.')
  })

  it('edits the domains of a row', async () => {
    updateOrganizationDomains.mockResolvedValue(null)
    const w = await mountView()
    expect(w.get('[data-testid="org-domains-text-acme"]').text()).toBe('acme.test')
    await w.get('[data-testid="org-domains-acme"]').trigger('click')
    await flushPromises()
    const area = document.querySelector('#org-edit-domains') as HTMLTextAreaElement
    expect(area.value).toBe('acme.test')
    fill('#org-edit-domains', 'acme.test\nACME.example')
    await submit('#org-edit-domains')
    expect(updateOrganizationDomains).toHaveBeenCalledWith('o1', ['acme.test', 'acme.example'])
    expect(document.querySelector('#org-edit-domains')).toBeNull()
  })

  it('shows the domain_taken text in the edit dialog', async () => {
    updateOrganizationDomains.mockResolvedValue('domain_taken')
    const w = await mountView()
    await w.get('[data-testid="org-domains-acme"]').trigger('click')
    await flushPromises()
    await submit('#org-edit-domains')
    expect(document.querySelector('.form-error[role="alert"]')?.textContent).toContain('One of these domains belongs to another organization.')
    expect(document.querySelector('#org-edit-domains')).not.toBeNull()
  })
})

describe('recovery export row action (plan M17 amendments g and h)', () => {
  const deletion = {
    requested_at: '2026-11-14T10:00:00Z', requested_by: 'root', reason: 'contract ended', delete_after: '2099-12-14T10:00:00Z',
    recovery_export_until: '2099-12-14T09:40:00Z', step: null, last_error_code: null, deleted_at: null, uninstalls_issued: 2,
    uninstalls_skipped: 0, uninstalls_issued_at: '2026-11-14T10:00:30Z', audit_final_verified_at: null, audit_final_outcome: null,
  }

  it('shows the issuing chip with the count until the uninstalls are issued, then the dated chip (plan M17 amendment x)', async () => {
    items = [
      { ...acme, slug: 'issuing', deletion: { ...deletion, uninstalls_issued: 1200, uninstalls_issued_at: null } },
      { ...acme, id: 'o2', slug: 'issued', deletion },
    ]
    await mountView()
    expect(document.querySelector('[data-testid="org-deletion-issuing-issuing"]')?.textContent)
      .toContain('Deletion requested; uninstalling devices (1200 so far)')
    expect(document.querySelector('[data-testid="org-deletion-pending-issuing"]')).toBeNull()
    expect(document.querySelector('[data-testid="org-deletion-issuing-issued"]')).toBeNull()
    expect(document.querySelector('[data-testid="org-deletion-pending-issued"]')?.textContent).toContain('Deletion on')
  })

  it('offers the export for a pending deletion of an active or provisioning_failed organization only', async () => {
    items = [
      { ...acme, slug: 'pending', deletion },
      { ...acme, id: 'o2', slug: 'failed', status: 'provisioning_failed', deletion },
      { ...acme, id: 'o3', slug: 'plain' },
    ]
    await mountView()
    expect(document.querySelector('[data-testid="recovery-export-pending"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="recovery-export-failed"]')).not.toBeNull()
    expect(document.querySelector('[data-testid="recovery-export-plain"]')).toBeNull()
    expect(document.body.textContent).toContain('Recovery export available until')
  })
})

describe('validateDomains', () => {
  it('accepts lowercase DNS names after trimming and lower-casing', () => {
    expect(validateDomains(' Example.ORG \n\nsub.example.org\n')).toBe('')
    expect(parseDomains(' Example.ORG \n\nsub.example.org\n')).toEqual(['example.org', 'sub.example.org'])
    expect(validateDomains('')).toBe('')
  })

  it('refuses invalid names, duplicates and more than 20 names', () => {
    expect(validateDomains('foo')).toBe('validation.domainsInvalid')
    expect(validateDomains('-a.example')).toBe('validation.domainsInvalid')
    expect(validateDomains('a.example\nA.example')).toBe('validation.domainsInvalid')
    const many = Array.from({ length: 21 }, (_, i) => `d${i}.example`).join('\n')
    expect(validateDomains(many)).toBe('validation.domainsInvalid')
    expect(validateDomains(Array.from({ length: 20 }, (_, i) => `d${i}.example`).join('\n'))).toBe('')
    expect(validateDomains('a'.repeat(63) + '.' + 'b'.repeat(63) + '.' + 'c'.repeat(63) + '.' + 'd'.repeat(62) + '.org'))
      .toBe('validation.domainsInvalid')
  })
})
