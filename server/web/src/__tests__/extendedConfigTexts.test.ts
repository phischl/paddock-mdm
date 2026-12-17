import { afterEach, describe, expect, it, vi } from 'vitest'
import { h } from 'vue'
import { mount } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import { api } from '../api/client'
import AttentionChips from '../components/AttentionChips.vue'
import { createPortalI18n } from '../i18n'
import { handOverDevice } from '../lib/handovers'
import { compileWarningMessage } from '../lib/software'
import { vuetify } from '../plugins/vuetify'

afterEach(() => {
  vi.restoreAllMocks()
})

describe('hand-over request (plan M22 decision 55)', () => {
  it('carries the New VPN keys choice as rotate_vpn_keys', async () => {
    const post = vi.spyOn(api, 'POST').mockResolvedValue({ data: {}, error: undefined, response: new Response() } as never)
    const base = { newOwnerIDs: [], reason: 'moves', confirmHostname: 'lap-1', moveLoginAssignments: true, rotateLocalAdmin: true }
    await handOverDevice('d1', { ...base, rotateVpnKeys: true })
    await handOverDevice('d1', { ...base, rotateVpnKeys: false })
    const bodies = post.mock.calls.map((c) => (c[1] as { body: { rotate_vpn_keys: boolean } }).body.rotate_vpn_keys)
    expect(bodies).toEqual([true, false])
  })
})

describe('compile warnings of the extended configuration (PDK-1183c, PDK-1184d)', () => {
  for (const locale of ['en', 'de'] as const) {
    const { t, te } = createPortalI18n(locale).global
    const text = (code: string, params: Record<string, unknown>) => {
      const m = compileWarningMessage({ code, params })
      expect(te(m.key)).toBe(true)
      expect(m.key).not.toContain('unknown')
      return t(m.key, m.args)
    }

    it(`names each new code in ${locale}`, () => {
      for (const code of ['agent_too_old', 'secrets_unsupported', 'secrets_key_invalid', 'secrets_unavailable', 'secrets_truncated', 'secrets_carried',
        'address_pool_exhausted', 'network_profile_conflict', 'network_ca_missing']) {
        expect(te('software.compileWarnings.codes.' + code)).toBe(true)
      }
      expect(text('agent_too_old', { resource: 'file:/etc/a', required_version: '0.1.0-alpha.13' })).toContain('0.1.0-alpha.13')
      expect(text('secrets_unavailable', { resource_id: 'wifi:office' })).toContain('wifi:office')
    })

    it(`explains a carried profile by its reason in ${locale}`, () => {
      const changed = text('secrets_carried', { resource_id: 'wifi:office', reason: 'key_changed' })
      const missing = text('secrets_carried', { resource_id: 'wifi:office', reason: 'secrets_unsupported' })
      expect(changed).toContain('wifi:office')
      expect(changed).not.toBe(missing)
      expect(changed).toMatch(locale === 'en' ? /replaced its key/ : /Schlüssel ersetzt/)
    })
  }
})

describe('network names in compile warnings', () => {
  const names = new Map([['w1', 'office'], ['g1', 'office-vpn'], ['c1', 'corp-ca']])
  it('shows the profile or CA name for bundle resources and bare IDs, the ID when unknown', () => {
    expect(compileWarningMessage({ code: 'secrets_carried', params: { resource_id: 'network:wifi:w1', reason: 'key_changed' } }, names).args.resource_id).toBe('office')
    expect(compileWarningMessage({ code: 'secrets_unavailable', params: { resource_id: 'network:wireguard:g1' } }, names).args.resource_id).toBe('office-vpn')
    expect(compileWarningMessage({ code: 'network_ca_missing', params: { resource_id: 'w1', ca_certificate_id: 'c1' } }, names).args).toMatchObject({ resource_id: 'office', ca_certificate_id: 'corp-ca' })
    expect(compileWarningMessage({ code: 'address_pool_exhausted', params: { profile_id: 'g1' } }, names).args.profile_id).toBe('office-vpn')
    expect(compileWarningMessage({ code: 'secrets_carried', params: { resource_id: 'network:wifi:zz' } }, names).args.resource_id).toBe('network:wifi:zz')
    expect(compileWarningMessage({ code: 'secrets_carried', params: { resource_id: 'network:wifi:w1' } }).args.resource_id).toBe('network:wifi:w1')
  })
})

describe('German texts of the extended configuration use the formal address', () => {
  it('has no informal imperative or pronoun', async () => {
    const de = (await import('../locales/de.json')).default as Record<string, unknown>
    const pick = (o: unknown): string => (typeof o === 'string' ? o : Object.values(o as object).map(pick).join('\n'))
    const text = [de.network, de.secrets, de.desktop].map(pick).join('\n')
    expect(text).not.toMatch(/\b(Wähle|Gib|Füge|Repariere|Prüfe|Lade|Setze|Stelle|Entferne|nimm|Deine|deine|deines|speichere|gib)\b/)
  })
})

describe('attention chip of an oversized bundle', () => {
  it('formats the byte count for the locale', () => {
    for (const [locale, expected] of [['en', '13,000,000 bytes'], ['de', '13.000.000 Byte']] as const) {
      const w = mount(() => h(VApp, null, { default: () => h(AttentionChips, { conditions: [{ kind: 'bundle_too_large', detail: '13000000' }] as never }) }), {
        global: { plugins: [createPortalI18n(locale), vuetify] },
      })
      expect(w.html()).toContain(expected)
      expect(w.html()).not.toContain('title="13000000"')
      w.unmount()
    }
  })
})
