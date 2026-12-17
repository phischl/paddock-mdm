import { afterEach, describe, expect, it } from 'vitest'
import { h, type Component } from 'vue'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { VApp } from 'vuetify/components'
import NetworkWiFiForm from '../components/NetworkWiFiForm.vue'
import NetworkWireGuardForm from '../components/NetworkWireGuardForm.vue'
import { createPortalI18n } from '../i18n'
import { vuetify } from '../plugins/vuetify'
import type { NetworkWireGuardProfileWrite } from '../api/client'
import { requestProblem } from '../lib/configSecrets'
import { coversDefaultRoute } from '../lib/network'

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

function mountForm(component: Component, props: Record<string, unknown>, locale: 'en' | 'de' = 'en'): unknown[] {
  const submitted: unknown[] = []
  wrapper = mount(() => h(VApp, null, { default: () => h(component, { groups: [], secrets: [], caCertificates: [], ...props, onSubmit: (d: unknown) => submitted.push(d) }) }), {
    global: { plugins: [createPortalI18n(locale), vuetify] }, attachTo: document.body,
  })
  return submitted
}

const q = <T extends HTMLElement = HTMLElement>(sel: string) => document.body.querySelector<T>(sel)
const text = () => document.body.textContent ?? ''

async function type(sel: string, value: string): Promise<void> {
  const el = q<HTMLInputElement>(sel)!
  el.value = value
  el.dispatchEvent(new Event('input'))
  await flushPromises()
}

const stored: NetworkWireGuardProfileWrite = {
  name: 'office-vpn', device_group_id: null, address_pool: '10.99.0.0/24', dns: ['10.99.0.1'], autoconnect: true,
  peer: { public_key: 'A'.repeat(43) + '=', endpoint: 'vpn.example.com:51820', allowed_ips: ['10.20.0.0/16'], persistent_keepalive: 25 },
}

describe('name_taken at the name field (plan M22 decision 95)', () => {
  it('Wi-Fi names the shared name space of Wi-Fi and VPN profiles', async () => {
    mountForm(NetworkWiFiForm, { problem: { problem: 'name_taken', detail: 'ignored detail' } })
    await flushPromises()
    const alert = q('[data-testid="name-taken"]')!
    expect(alert.textContent).toContain('This name is already used by a Wi-Fi profile of the same scope or by a VPN profile.')
    expect(text()).not.toContain('ignored detail')
  })

  it('WireGuard names the other VPN profiles and the Wi-Fi profiles, also in German', async () => {
    mountForm(NetworkWireGuardForm, { problem: { problem: 'name_taken' } })
    await flushPromises()
    expect(q('[data-testid="name-taken"]')!.textContent).toContain('This name is already used by another VPN profile or by a Wi-Fi profile.')
    wrapper!.unmount()
    mountForm(NetworkWireGuardForm, { problem: { problem: 'name_taken' } }, 'de')
    await flushPromises()
    expect(q('[data-testid="name-taken"]')!.textContent).toContain('anderen VPN-Profil oder von einem WLAN-Profil')
  })
})

describe('name_taken across kinds with the server answers (PDK-1187a)', () => {
  // The problem bodies as server/internal/app/networkprofiles.go writes them: the code is the same within a kind and
  // across kinds, only the English detail differs, and the portal must not parse it.
  const sameKind = { code: 'name_taken', status: 409, detail: 'a network profile of this kind with this name exists in the same scope' }
  const otherIsWireGuard = { code: 'name_taken', status: 409, detail: 'a WireGuard profile with this name exists; Wi-Fi and WireGuard profiles share their names' }
  const otherIsWiFi = { code: 'name_taken', status: 409, detail: 'a Wi-Fi profile with this name exists; Wi-Fi and WireGuard profiles share their names' }

  it('shows the shared-name text at the Wi-Fi name field for a VPN profile of that name, and for its own kind', async () => {
    for (const body of [otherIsWireGuard, sameKind]) {
      mountForm(NetworkWiFiForm, { problem: requestProblem(body) })
      await flushPromises()
      expect(q('[data-testid="name-taken"]')!.textContent).toContain('already used by a Wi-Fi profile of the same scope or by a VPN profile')
      expect(text()).not.toContain('share their names')
      expect(text()).not.toContain('exists in the same scope')
      wrapper!.unmount()
    }
  })

  it('shows the shared-name text at the VPN name field for a Wi-Fi profile of that name, in German too', async () => {
    mountForm(NetworkWireGuardForm, { problem: requestProblem(otherIsWiFi) })
    await flushPromises()
    expect(q('[data-testid="name-taken"]')!.textContent).toContain('already used by another VPN profile or by a Wi-Fi profile')
    expect(text()).not.toContain('share their names')
    wrapper!.unmount()
    mountForm(NetworkWireGuardForm, { problem: requestProblem(otherIsWiFi) }, 'de')
    await flushPromises()
    expect(q('[data-testid="name-taken"]')!.textContent).toContain('anderen VPN-Profil oder von einem WLAN-Profil')
    expect(text()).not.toContain('share their names')
  })
})

describe('NetworkWireGuardForm (plan M22 decisions 43, 96, 97 and 99)', () => {
  it('shows the topology note with the runbook on create, in both locales, and not when editing', async () => {
    mountForm(NetworkWireGuardForm, {})
    await flushPromises()
    const alert = q('[data-testid="wireguard-topology"]')!
    expect(alert.textContent).toContain('Paddock\'s server must be reachable for the devices without this VPN')
    expect(alert.textContent).toContain('not supported')
    expect(alert.querySelector('a')!.getAttribute('href')).toContain('docs/operations/network-profiles.md')
    wrapper!.unmount()
    mountForm(NetworkWireGuardForm, {}, 'de')
    await flushPromises()
    expect(q('[data-testid="wireguard-topology"]')!.textContent).toContain('ohne dieses VPN erreichbar')
    wrapper!.unmount()
    mountForm(NetworkWireGuardForm, { initial: stored, existing: true })
    await flushPromises()
    expect(q('[data-testid="wireguard-topology"]')).toBeNull()
  })

  it('shows the DNS, allowed-IPs and keepalive hints', async () => {
    mountForm(NetworkWireGuardForm, {})
    await flushPromises()
    expect(text()).toContain('IPv4 addresses only. The VPN tunnel carries IPv4.')
    expect(text()).toContain('IPv4 networks in CIDR form, for example 10.20.0.0/16. IPv6 networks are not supported: the VPN tunnel carries IPv4 only.')
    expect(text()).toContain('0 = off. Set 25 if devices must be reachable from the network behind the gateway, also right after a key change.')
  })

  it('shows a 422 invalid_request of an IPv6 DNS server inline at the form', async () => {
    mountForm(NetworkWireGuardForm, { problem: { problem: 'invalid_request', detail: 'dns: IPv4 addresses only' } })
    await flushPromises()
    const alert = q('[data-testid="form-problem"]')!
    expect(alert.getAttribute('role')).toBe('alert')
    expect(alert.textContent).toContain('The request was not valid.')
    expect(alert.textContent).toContain('dns: IPv4 addresses only')
  })

  it('disables Connect automatically with the reason while a default route is listed', async () => {
    const submitted = mountForm(NetworkWireGuardForm, { initial: stored, existing: true })
    await flushPromises()
    const box = () => q<HTMLInputElement>('[data-testid="wg-autoconnect"] input')!
    expect(box().disabled).toBe(false)
    expect(box().checked).toBe(true)
    await type('#wg-allowed-ips', '0.0.0.0/1\n128.0.0.0/1')
    expect(box().disabled).toBe(true)
    expect(box().checked).toBe(false)
    expect(text()).toContain('Not available while the allowed IPs route every address through the tunnel')
    q<HTMLFormElement>('form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    expect((submitted[0] as { body: NetworkWireGuardProfileWrite }).body.autoconnect).toBe(false)
  })

  it('keeps device group and address pool read-only for an existing profile', async () => {
    mountForm(NetworkWireGuardForm, { initial: stored, existing: true })
    await flushPromises()
    expect(q<HTMLInputElement>('#wg-pool')!.disabled).toBe(true)
    expect(q<HTMLInputElement>('#wg-scope')!.disabled).toBe(true)
    wrapper!.unmount()
    mountForm(NetworkWireGuardForm, {})
    await flushPromises()
    expect(q<HTMLInputElement>('#wg-pool')!.disabled).toBe(false)
  })
})

describe('NetworkWiFiForm with an inline secret', () => {
  it('collects a new secret write-only and submits it next to the profile', async () => {
    const submitted = mountForm(NetworkWiFiForm, {})
    await flushPromises()
    await type('#wifi-name', 'office')
    await type('#wifi-ssid', 'Office')
    q<HTMLInputElement>('[data-testid="wifi-psk-new"] input')!.click()
    await flushPromises()
    const value = q<HTMLInputElement>('#wifi-psk-value')!
    expect(value.type).toBe('password')
    expect(value.value).toBe('')
    await type('#wifi-psk-name', 'office-psk')
    await type('#wifi-psk-value', 'correct horse')
    q<HTMLFormElement>('form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    expect(submitted).toEqual([{
      body: { name: 'office', device_group_id: null, ssid: 'Office', hidden: false, autoconnect: true, security: 'wpa_psk' },
      newSecret: { name: 'office-psk', value: 'correct horse' },
    }])
  })
})

describe('coversDefaultRoute', () => {
  it('detects every address of a family, also in halves', () => {
    expect(coversDefaultRoute(['0.0.0.0/0'])).toBe(true)
    expect(coversDefaultRoute(['0.0.0.0/1', '128.0.0.0/1'])).toBe(true)
    expect(coversDefaultRoute(['::/0'])).toBe(true)
    expect(coversDefaultRoute(['::/1', '8000::/1'])).toBe(true)
    expect(coversDefaultRoute(['10.0.0.0/8', '0.0.0.0/1'])).toBe(false)
    expect(coversDefaultRoute(['10.20.0.0/16'])).toBe(false)
    expect(coversDefaultRoute(['nonsense'])).toBe(false)
  })
})
