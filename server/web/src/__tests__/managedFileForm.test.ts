import { afterEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import ManagedFileForm from '../components/ManagedFileForm.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import type { ManagedFile } from '../api/client'
import { base64Size, bytesToBase64 } from '../lib/encoding'
import { validateFile, type FileInput } from '../lib/managedConfig'

const fetchSpy = vi.spyOn(globalThis, 'fetch')
let wrapper: VueWrapper | null = null

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  fetchSpy.mockClear()
})

function mountForm(initial: ManagedFile | null = null, locale: 'en' | 'de' = 'en'): { submitted: FileInput[] } {
  const submitted: FileInput[] = []
  const i18n = createPortalI18n(locale)
  wrapper = mount(() => h(VApp, null, { default: () => h(ManagedFileForm, { groups: [], initial, onSubmit: (f: FileInput) => submitted.push(f) }) }), {
    global: { plugins: [i18n, vuetify] }, attachTo: document.body,
  })
  return { submitted }
}

const q = <T extends HTMLElement = HTMLElement>(sel: string) => document.body.querySelector<T>(sel)
const testid = (id: string) => q(`[data-testid="${id}"]`)

async function type(sel: string, value: string): Promise<void> {
  const el = q<HTMLInputElement>(sel)!
  el.value = value
  el.dispatchEvent(new Event('input'))
  await flushPromises()
}

async function check(id: string): Promise<void> {
  q<HTMLInputElement>(`[data-testid="${id}"] input`)!.click()
  await flushPromises()
}

async function chooseBinary(): Promise<void> {
  wrapper!.findComponent({ name: 'VSelect' }).vm.$emit('update:modelValue', 'base64')
  await flushPromises()
}

async function upload(bytes: number, name = 'blob.bin'): Promise<void> {
  const file = new File([new Uint8Array(bytes).fill(7)], name)
  wrapper!.findComponent({ name: 'VFileInput' }).vm.$emit('update:modelValue', file)
  await flushPromises()
}

async function submit(): Promise<void> {
  q<HTMLFormElement>('form')!.dispatchEvent(new Event('submit'))
  await flushPromises()
}

describe('ManagedFileForm: encoding and upload (plan M22 decision 42)', () => {
  it('gives the encoding select and the content textarea distinct accessible names', () => {
    mountForm()
    const name = (sel: string) => q(`#${q(sel)!.getAttribute('aria-labelledby')}`)?.textContent?.trim()
    expect(name('#file-encoding')).toBe('Content type')
    expect(name('#file-content')).toBe('Content')
  })

  it('refuses a 600 KiB file before any request', async () => {
    const { submitted } = mountForm()
    await type('#file-path', '/etc/app/blob.bin')
    await chooseBinary()
    await upload(600 * 1024)
    expect(document.body.textContent).toContain('The file is larger than 512 KiB')
    await submit()
    expect(submitted).toHaveLength(0)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('sends an uploaded file as base64 with its size shown', async () => {
    const { submitted } = mountForm()
    await type('#file-path', '/etc/app/blob.bin')
    await chooseBinary()
    await upload(1000)
    expect(testid('file-size')?.textContent).toContain('blob.bin: 1,000 bytes')
    await submit()
    expect(submitted).toHaveLength(1)
    expect(submitted[0].encoding).toBe('base64')
    expect(base64Size(submitted[0].content)).toBe(1000)
  })

  it('names the administrator and the step-up for a sensitive file', async () => {
    mountForm()
    await type('#file-path', '/etc/app/a.conf')
    expect(testid('file-tier-note')).toBeNull()
    await check('trigger-dconf_update')
    expect(testid('file-tier-note')?.textContent).toContain('need an organization administrator and a fresh identity confirmation')
  })
})

describe('ManagedFileForm: triggers (plan M22 decision 42)', () => {
  it('offers exactly the five kinds and a unit field only for the two unit kinds', async () => {
    const { submitted } = mountForm()
    const boxes = document.body.querySelectorAll('[data-testid="file-triggers"] input[type="checkbox"]')
    expect(boxes).toHaveLength(5)
    await check('trigger-systemd_daemon_reload')
    expect(testid('trigger-reload_unit-unit')).toBeNull()
    await check('trigger-restart_unit')
    expect(testid('trigger-restart_unit-unit')).not.toBeNull()
    expect(testid('trigger-reload_unit-unit')).toBeNull()
    await type('[data-testid="trigger-restart_unit-unit"] input', 'nginx.service')
    await type('#file-path', '/etc/nginx/nginx.conf')
    await submit()
    expect(submitted[0].triggers).toEqual(['systemd_daemon_reload', 'restart_unit:nginx.service'])
  })

  it('refuses a unit trigger without a service unit', async () => {
    const { submitted } = mountForm()
    await type('#file-path', '/etc/nginx/nginx.conf')
    await check('trigger-reload_unit')
    await submit()
    expect(submitted).toHaveLength(0)
    expect(document.body.textContent).toContain('Name a service unit')
  })
})

describe('ManagedFileForm: CA root (plan M22 decision 42a)', () => {
  it('pre-selects the trust store rebuild for a path below the CA root and warns when it is unselected', async () => {
    const { submitted } = mountForm()
    await type('#file-path', '/usr/local/share/ca-certificates/paddock/corp.crt')
    expect(q<HTMLInputElement>('[data-testid="trigger-update_ca_certificates"] input')!.checked).toBe(true)
    expect(testid('ca-untrusted')).toBeNull()
    await check('trigger-update_ca_certificates')
    expect(testid('ca-untrusted')?.textContent).toContain('written but not trusted')
    await type('#file-content', '-----BEGIN CERTIFICATE-----')
    await submit()
    expect(submitted).toHaveLength(1)
    expect(submitted[0].triggers).toEqual([])
  })

  it('pre-selects it when an edit moves the path into the CA root, and keeps a stored choice there', async () => {
    const stored: ManagedFile = {
      id: 'f1', device_group_id: null, path: '/etc/ssl/corp.crt', mode: '0644', owner: 'root', group: 'root', content: 'x',
      content_encoding: 'text', triggers: [], tier: 'sensitive', sensitive_confirmed_at: null, created_at: '', updated_at: '',
    }
    mountForm(stored)
    expect(q<HTMLInputElement>('[data-testid="trigger-update_ca_certificates"] input')!.checked).toBe(false)
    await type('#file-path', '/usr/local/share/ca-certificates/paddock/corp.crt')
    expect(q<HTMLInputElement>('[data-testid="trigger-update_ca_certificates"] input')!.checked).toBe(true)
    wrapper!.unmount()
    mountForm({ ...stored, path: '/usr/local/share/ca-certificates/paddock/corp.crt' }, 'de')
    expect(q<HTMLInputElement>('[data-testid="trigger-update_ca_certificates"] input')!.checked).toBe(false)
    expect(testid('ca-untrusted')?.textContent).toContain('geschrieben, aber nicht vertraut')
  })
})

describe('validateFile with encodings and triggers', () => {
  const file = (patch: Partial<FileInput>): FileInput => ({
    groupID: null, path: '/etc/a', mode: '0644', owner: 'root', group: 'root', content: 'x', encoding: 'text', triggers: [], ...patch,
  })
  it('bounds a binary file at 512 KiB and needs one', () => {
    expect(validateFile(file({ encoding: 'base64', content: bytesToBase64(new Uint8Array(512 * 1024)) })).content).toBeUndefined()
    expect(validateFile(file({ encoding: 'base64', content: bytesToBase64(new Uint8Array(512 * 1024 + 1)) })).content).toBe('validation.fileTooLarge')
    expect(validateFile(file({ encoding: 'base64', content: '' })).content).toBe('validation.fileMissing')
  })
  it('allows the CA root and at most four triggers', () => {
    expect(validateFile(file({ path: '/usr/local/share/ca-certificates/paddock/x.crt' })).path).toBeUndefined()
    expect(validateFile(file({ triggers: ['a', 'b', 'c', 'd', 'e'] })).triggers).toBe('validation.triggersTooMany')
    expect(validateFile(file({ triggers: ['reload_unit:ssh.service'] })).triggers).toBeUndefined()
    expect(validateFile(file({ triggers: ['reload_unit:'] })).triggers).toBe('validation.triggerUnitInvalid')
  })
})
