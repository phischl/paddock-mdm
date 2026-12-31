import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { defineComponent, h, provide, ref } from 'vue'
import { createRouter, createMemoryHistory } from 'vue-router'
import { VApp } from 'vuetify/components'
import { createPinia, setActivePinia } from 'pinia'
import type { AttentionCondition, DeviceDetail } from '../api/client'
import { createPortalI18n, type PortalLocale } from '../i18n'
import { deviceDetailKey, type DevicePage } from '../lib/deviceDetailPage'
import { vuetify } from '../plugins/vuetify'
import { useSessionStore } from '../stores/session'
import DeviceOverview from '../views/DeviceOverview.vue'

const setDeviceName = vi.hoisted(() => vi.fn())
vi.mock('../lib/devices', async (original) => ({
  ...(await original<typeof import('../lib/devices')>()),
  setDeviceName,
}))

vi.mock('../lib/inventory', async (original) => ({
  ...(await original<typeof import('../lib/inventory')>()),
  listDeviceVulnerabilities: () => () => Promise.resolve({ items: [], total: 0 }),
}))

const now = '2026-10-10T12:00:00Z'
const device = {
  id: 'd1', hostname: 'acme-lt-0142', name: null, name_state: 'unmanaged', state: 'active', contact: 'ok',
  hardware_uuid: null, machine_id: null,
  os_release: { id: 'ubuntu', version_id: '24.04' }, enrollment_token_id: null, enrolled_at: now, state_changed_at: now, bundle_version: 3,
  last_contact_at: now, applied_bundle_version: 3, agent_version: '1.9.1', groups: [], identity_keys: [], logins_suspended: false,
  login_assignment: { users: [], groups: [] }, schema_versions: [], login_management: true, login_status: { login: null, sudo: null },
  sudo_flavor: null, presumed_self_locked_at: null, presumed_lost_at: null, vpn_blocking_revocation_id: null, config_status: { applied: 0, failed: 0, pending: 0, drift_corrected: 0, plan_errors: 0 }, owners: [], hardware: null, components: [], components_outdated: [],
  enrollment_method: 'unknown', config_mode: 'enforce', config_mode_changed_at: null,
  reboot_pending_since: null, reboot_due_at: null, reboot_deferrals_used: null,
} as DeviceDetail

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  setDeviceName.mockReset()
})

async function mountOverview(opts: { device?: Partial<DeviceDetail>; role?: string; locale?: PortalLocale; findingConditions?: AttentionCondition[]; updates?: unknown } = {}) {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().me = { id: 'a', username: 'alice', display_name: 'Alice', role: opts.role ?? 'org_admin', locale: 'en', theme: 'system', organization: null, revocation_enabled: true } as never
  const selectedGroups = ref<string[]>(['g1'])
  const saved = ref(false)
  const savedSelections: string[][] = []
  const saveGroups = vi.fn(async () => {
    savedSelections.push([...selectedGroups.value])
    saved.value = true
  })
  const page = {
    device: ref({ ...device, ...opts.device }), groups: ref([{ id: 'g1', name: 'Laptops' }, { id: 'g2', name: 'Finance' }]), selectedGroups, saved,
    diskState: ref(null), diskTpm: ref(false), updates: ref(opts.updates ?? null), conditions: ref([]), findingConditions: ref(opts.findingConditions ?? []), refresh: ref(0), actions: ref([]), saveGroups, changed: vi.fn(),
    run: vi.fn(),
  } as unknown as DevicePage
  const Frame = defineComponent({
    setup() {
      provide(deviceDetailKey, page)
      return () => h(VApp, null, { default: () => h(DeviceOverview) })
    },
  })
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: { render: () => null } }, { path: '/findings', name: 'findings', component: { render: () => null } }] })
  await router.push('/')
  wrapper = mount(Frame, {
    global: {
      plugins: [createPortalI18n(opts.locale), vuetify, router, pinia],
      stubs: { DiskEncryptionCard: true, UpdatesCard: true, LocalAdminCard: true, DangerZone: true },
    },
    attachTo: document.body,
  })
  await flushPromises()
  return { saveGroups, savedSelections, page }
}

describe('device overview hardware (PDK-221)', () => {
  it('shows the hardware facts in the identity panel with GiB and GB', async () => {
    await mountOverview({ device: {
      hardware: { vendor: 'LENOVO', model: '21HD003LGE', serial: 'PF4XK2QZ', cpu_brand: 'i7-1365U', cpu_cores: 10,
        memory_bytes: 33328349184, disk_total_bytes: 510440000000 },
    } })
    const value = (key: string) => document.querySelector(`[data-testid="hardware-${key}"] dd`)?.textContent?.trim()
    expect(value('manufacturer')).toBe('LENOVO')
    expect(value('serial')).toBe('PF4XK2QZ')
    expect(value('cpu')).toBe('i7-1365U (10 cores)')
    expect(value('memory')).toBe('31.0 GiB')
    expect(value('disk')).toBe('510.4 GB')
  })

  it('shows a dash while the inventory has not reported the device', async () => {
    await mountOverview()
    const cell = document.querySelector('[data-testid="hardware-serial"] dd')
    expect(cell?.textContent?.trim()).toBe('–')
    expect(cell?.getAttribute('title')).toBe('Not reported by the inventory yet')
  })

  it('shows the pretty name from the lowercase os-release keys the agent reports', async () => {
    await mountOverview({ device: { os_release: { id: 'ubuntu', version_id: '24.04', pretty_name: 'Ubuntu 24.04.5 LTS' } } })
    const row = [...document.querySelectorAll('dt')].find((dt) => dt.textContent?.trim() === 'Operating system')?.parentElement
    expect(row?.querySelector('dd')?.textContent?.trim()).toBe('Ubuntu 24.04.5 LTS')
  })
})

describe('device overview findings (plan M9 decision 35)', () => {
  it('lists the conditions that have a finding with the finding status and links to the findings', async () => {
    await mountOverview({ findingConditions: [
      { kind: 'stale_critical', since: '2026-10-08T10:00:00Z', detail: '', finding: { id: 'f1', status: 'acknowledged', assignee_display: null } },
    ] })
    const row = document.querySelector('[data-testid="device-finding-stale_critical"]')
    expect(row?.textContent).toContain('Silent (critical)')
    expect(row?.textContent).toContain('Acknowledged')
    expect(document.querySelector('[data-testid="device-attention-findings"] a')?.getAttribute('href')).toBe('/findings?q=' + device.hostname)
  })

  it('shows no findings panel without a finding', async () => {
    await mountOverview()
    expect(document.querySelector('[data-testid="device-attention-findings"]')).toBeNull()
  })
})

describe('device overview groups', () => {
  it('saves the group picked last when Save is clicked right after picking it, without leaving the field', async () => {
    const { saveGroups, savedSelections } = await mountOverview()
    const field = document.querySelector('[data-testid="device-groups"] input[role="combobox"]') as HTMLInputElement
    field.focus()
    field.value = 'Fin'
    field.dispatchEvent(new Event('input'))
    const finance = () => [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((o) => o.textContent?.includes('Finance'))
    await vi.waitFor(() => expect(finance()).toBeTruthy())
    const option = finance()!
    option.click()
    await flushPromises()
    ;(document.querySelector('[data-testid="save-device-groups"]') as HTMLButtonElement).click()
    await flushPromises()
    expect(saveGroups).toHaveBeenCalledTimes(1)
    expect(savedSelections).toEqual([['g1', 'g2']])
    expect(document.querySelector('[role="status"]')?.textContent).toBe('Device groups saved.')
  })
})

describe('device overview components (PDK-236)', () => {
  it('lists every component with installed and expected version, its status and the hint', async () => {
    await mountOverview({ device: {
      components: [
        { name: 'paddockd', installed: '0.1.0', expected: '0.1.0', status: 'ok' },
        { name: 'paddock_supervisor', installed: '0.1.0', expected: '0.1.0', status: 'ok' },
        { name: 'paddock_revoke', installed: '', expected: null, status: 'missing' },
        { name: 'himmelblau', installed: '4.0.3-1', expected: '4.0.4', status: 'outdated' },
        { name: 'fleetd', installed: '', expected: '1.43.0', status: 'missing' },
      ],
    } })
    const cells = (name: string) => {
      const item = document.querySelector(`[data-testid="component-${name}"]`)
      const text = (id: string) => item?.querySelector(`[data-testid="${id}"]`)?.textContent?.trim()
      return [text('component-name'), text('component-installed'), text('component-expected'), item?.querySelector('.pd-chip')?.textContent?.trim()]
    }
    expect(cells('paddockd')).toEqual(['Agent (paddockd)', '0.1.0', '0.1.0', 'Up to date'])
    expect(cells('paddock_revoke')).toEqual(['Revocation module (paddock-revoke)', '–', '–', 'Not installed'])
    expect(cells('himmelblau')).toEqual(['Himmelblau', '4.0.3-1', '4.0.4', 'Outdated'])
    expect(cells('fleetd')).toEqual(['fleetd (osquery)', '–', '1.43.0', 'Not installed'])
    const labels = [...document.querySelectorAll('[data-testid="component-himmelblau"] dt')].map((dt) => dt.textContent?.trim())
    expect(labels).toEqual(['Installed', 'Expected'])
    expect(document.querySelector('[data-testid="device-components"]')?.textContent)
      .toContain('Expected versions come from the current agent release')
    expect(document.querySelector('[data-testid="components-target-hint"]')?.textContent)
      .toContain('a component newer than its target counts as up to date')
  })

  it('shows Not reported for an agent that reports no components', async () => {
    await mountOverview({ device: {
      components: ['paddockd', 'paddock_supervisor', 'paddock_revoke', 'himmelblau', 'fleetd'].map((name) => ({
        name: name as 'paddockd', installed: '', expected: null, status: 'unknown' as const,
      })),
    } })
    const statuses = [...document.querySelectorAll('[data-testid="device-components"] li .pd-chip')].map((c) => c.textContent?.trim())
    expect(statuses).toEqual(['Not reported', 'Not reported', 'Not reported', 'Not reported', 'Not reported'])
  })

  // Browser check M8d defect 1: the four-column table overflowed the side column and needed a focusable scroll region.
  it('renders the components as a list without a table, a scroll region or a repeated panel title', async () => {
    await mountOverview({ device: {
      components: [{ name: 'himmelblau', installed: '4.0.3-1', expected: '4.0.4', status: 'outdated' }],
    } })
    const panel = document.querySelector('[data-testid="device-components"]')!
    expect(panel.querySelector('table, .v-table, .v-table__wrapper, [role="table"], th')).toBeNull()
    expect(panel.querySelectorAll('ul.pd-components > li')).toHaveLength(1)
    const titles = [...panel.querySelectorAll('*')].filter((el) => el.children.length === 0 && el.textContent?.trim() === 'Components')
    expect(titles).toHaveLength(1)
    expect(titles[0].tagName).toBe('H2')
  })
})

const panel = () => document.querySelector('[data-testid="device-name-panel"]') as HTMLElement
const nameField = () => panel().querySelector('input') as HTMLInputElement | null
const stateLine = () => panel().querySelector('[data-testid="device-name-state"]')?.textContent?.trim()
const button = (testid: string) => panel().querySelector(`[data-testid="${testid}"]`) as HTMLButtonElement | null
const fieldMessage = () => document.getElementById(nameField()!.getAttribute('aria-describedby') ?? '')?.textContent?.trim()
const hint = 'One lowercase label of 1–63 letters, digits or hyphens. The device uses it as its hostname at its next check-in.'

async function type(value: string): Promise<void> {
  const field = nameField()!
  field.value = value
  field.dispatchEvent(new Event('input'))
  await flushPromises()
}

describe('device name panel', () => {
  it('names an unmanaged device and shows it as pending', async () => {
    const { page } = await mountOverview()
    expect(stateLine()).toBe('Not managed: the device keeps its own hostname.')
    expect(nameField()!.value).toBe('')
    expect(nameField()!.getAttribute('autocapitalize')).toBe('off')
    expect(nameField()!.getAttribute('maxlength')).toBe('63')
    expect(button('save-device-name')!.disabled).toBe(true)
    expect(button('clear-device-name')).toBeNull()
    await type('lap-0421')
    expect(button('save-device-name')!.disabled).toBe(false)
    setDeviceName.mockResolvedValue({ ...device, name: 'lap-0421', name_state: 'pending' })
    button('save-device-name')!.click()
    await flushPromises()
    expect(setDeviceName).toHaveBeenCalledWith('d1', 'lap-0421')
    expect(page.device.value?.name).toBe('lap-0421')
    expect(nameField()!.value).toBe('lap-0421')
    expect(stateLine()).toBe('Pending: the device still reports acme-lt-0142.')
    expect(panel().querySelector('[role="status"]')?.textContent).toBe('Device name saved.')
  })

  it('clears an applied name without a confirmation', async () => {
    await mountOverview({ device: { hostname: 'lap-0421', name: 'lap-0421', name_state: 'applied' } })
    expect(stateLine()).toBe('Applied: the device reports this name.')
    setDeviceName.mockResolvedValue({ ...device, hostname: 'lap-0421', name: null, name_state: 'unmanaged' })
    button('clear-device-name')!.click()
    await flushPromises()
    expect(setDeviceName).toHaveBeenCalledWith('d1', null)
    expect(document.querySelector('[role="dialog"]')).toBeNull()
    expect(stateLine()).toBe('Not managed: the device keeps its own hostname.')
    expect(button('clear-device-name')).toBeNull()
  })

  const invalidNames = [
    ['LAP-0421', 'Use lowercase letters only.', 'Nur Kleinbuchstaben verwenden.'],
    ['bad_label!', 'Use only lowercase letters, digits and hyphens.', 'Nur Kleinbuchstaben, Ziffern und Bindestriche verwenden.'],
    ['-lap', 'The name must not start or end with a hyphen.', 'Der Name darf nicht mit einem Bindestrich beginnen oder enden.'],
    ['lap-', 'The name must not start or end with a hyphen.', 'Der Name darf nicht mit einem Bindestrich beginnen oder enden.'],
    ['a'.repeat(64), 'The name can have at most 63 characters.', 'Der Name darf höchstens 63 Zeichen lang sein.'],
    ['localhost', '“localhost” cannot be used as a device name.', '„localhost“ ist als Gerätename nicht zulässig.'],
    ['lap.example.com', 'Enter only the host name, without a domain: no dots.', 'Nur den Hostnamen ohne Domain eingeben: keine Punkte.'],
  ]

  it.each(invalidNames)('names the broken rule of %s on save in English and German without asking the server', async (name, en, de) => {
    for (const [locale, message] of [['en', en], ['de', de]] as const) {
      await mountOverview({ locale })
      await type(name)
      button('save-device-name')!.click()
      await flushPromises()
      expect(setDeviceName).not.toHaveBeenCalled()
      expect(fieldMessage()).toBe(message)
      expect(nameField()!.getAttribute('aria-invalid')).toBe('true')
      expect(nameField()!.value).toBe(name)
      wrapper?.unmount()
      wrapper = null
    }
  })

  it('checks the name from the first blur on, and the error clears once the name is valid', async () => {
    await mountOverview()
    await type('lap-')
    expect(fieldMessage()).toBe(hint)
    expect(nameField()!.hasAttribute('aria-invalid')).toBe(false)
    nameField()!.dispatchEvent(new FocusEvent('blur'))
    await flushPromises()
    expect(fieldMessage()).toBe('The name must not start or end with a hyphen.')
    await type('lap-0421')
    expect(fieldMessage()).toBe(hint)
    expect(nameField()!.hasAttribute('aria-invalid')).toBe(false)
  })

  it('translates a 400 the client did not catch and shows the conflict message of a 409, keeping the typed value', async () => {
    for (const [locale, message] of [
      ['en', 'Not a valid device name. Use one lowercase label of 1–63 letters, digits or hyphens that does not start or end with a hyphen and is not “localhost”.'],
      ['de', 'Kein gültiger Gerätename. Erlaubt ist ein kleingeschriebenes Label aus 1–63 Buchstaben, Ziffern oder Bindestrichen, das nicht mit einem Bindestrich beginnt oder endet und nicht „localhost“ lautet.'],
    ] as const) {
      await mountOverview({ locale })
      await type('lap-0420')
      setDeviceName.mockResolvedValue({ problem: 'invalid_request' })
      button('save-device-name')!.click()
      await flushPromises()
      expect(fieldMessage()).toBe(message)
      expect(nameField()!.getAttribute('aria-invalid')).toBe('true')
      expect(nameField()!.value).toBe('lap-0420')
      wrapper?.unmount()
      wrapper = null
    }
    await mountOverview()
    await type('lap-0421')
    setDeviceName.mockResolvedValue({ problem: 'conflict' })
    button('save-device-name')!.click()
    await flushPromises()
    expect(panel().textContent).toContain('Another device of this organization already has this name.')
    expect(nameField()!.value).toBe('lap-0421')
    expect(panel().querySelector('[role="status"]')).toBeNull()
  })

  it('shows the state without a form to an auditor', async () => {
    await mountOverview({ role: 'org_auditor', device: { name: 'lap-0421', name_state: 'pending' } })
    expect(stateLine()).toBe('Pending: the device still reports acme-lt-0142.')
    expect(nameField()).toBeNull()
    expect(button('save-device-name')).toBeNull()
    expect(button('clear-device-name')).toBeNull()
  })
})

describe('restart wording of the health row (PDK-1331)', () => {
  const rebootRow = () => document.querySelector('[data-testid="health-reboot"]')?.textContent?.replace(/\s+/g, ' ').trim()

  it.each([
    ['en', true, 'RestartRestart required'],
    ['en', false, 'RestartNo restart required'],
    ['de', true, 'NeustartNeustart erforderlich'],
    ['de', false, 'NeustartKein Neustart erforderlich'],
  ] as const)('uses one term in %s when a restart is required: %s', async (locale, required, text) => {
    await mountOverview({ locale, updates: { reboot_required: required } })
    expect(rebootRow()).toBe(text)
    expect(rebootRow()).not.toMatch(/reboot/i)
  })

  it('shows the pending box with the same term next to the health row', async () => {
    await mountOverview({ updates: { reboot_required: true }, device: { reboot_pending_since: now, reboot_due_at: null } })
    expect(document.querySelector('[data-testid="device-reboot"]')?.textContent).toContain('Restart pending since')
  })
})
