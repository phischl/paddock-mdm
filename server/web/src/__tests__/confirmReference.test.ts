import { afterEach, describe, expect, it } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  document.body.innerHTML = ''
})

const el = (testid: string) => document.body.querySelector<HTMLElement>(`[data-testid="${testid}"]`)

describe('ConfirmDialog reference field', () => {
  it('returns the trimmed reference with the reason and shows no field without the option', async () => {
    wrapper = mount(ConfirmDialog, {
      props: {
        modelValue: true, title: 'Request approval', message: 'Request?', confirmLabel: 'Request',
        reason: { label: 'Reason', required: true, maxLength: 500 }, reference: { label: 'Reference (optional)', maxLength: 200 },
      },
      global: { plugins: [createPortalI18n(), vuetify] }, attachTo: document.body,
    })
    await flushPromises()
    for (const [id, value] of [['confirm-reason', ' Because '], ['confirm-reference', ' CHG-1 ']]) {
      const input = el(id)?.querySelector('textarea, input') as HTMLInputElement
      input.value = value
      input.dispatchEvent(new Event('input'))
    }
    await flushPromises()
    el('confirm-accept')?.click()
    expect(wrapper.emitted('confirm')?.[0]).toEqual([{ reason: 'Because', reference: 'CHG-1' }])
  })

  it('shows no reference field by default', async () => {
    wrapper = mount(ConfirmDialog, {
      props: { modelValue: true, title: 'Delete', message: 'Delete?', confirmLabel: 'Delete' },
      global: { plugins: [createPortalI18n(), vuetify] }, attachTo: document.body,
    })
    await flushPromises()
    expect(el('confirm-reference')).toBeNull()
  })
})
