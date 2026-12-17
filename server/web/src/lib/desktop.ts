import { api, problemCode, type DesktopSettings, type DesktopSettingsInput, type GroupDesktopPolicy } from '../api/client'

const csrf = { 'X-Paddock-CSRF': '1' } as const

/** The restrictions of the GNOME desktop policy (ADR 0062), in the order the forms show them. */
export const desktopSwitches = [
  'lock_on_suspend', 'hide_lock_screen_notifications', 'disable_automount', 'removable_media_read_only', 'disable_location',
  'disable_telemetry', 'hide_user_list',
] as const

export type DesktopSwitch = (typeof desktopSwitches)[number]

/** The server's range of the idle lock (422 invalid_request outside it). */
export const idleLockRange = { min: 1, max: 60 } as const

/** What the server stores for an organization without a policy: off, every restriction off, lock on suspend on. */
export const defaultDesktopPolicy: DesktopSettingsInput = {
  enabled: false, idle_lock_minutes: null, lock_on_suspend: true, hide_lock_screen_notifications: false, disable_automount: false,
  removable_media_read_only: false, disable_location: false, disable_telemetry: false, hide_user_list: false,
}

/** The input of a stored policy (organization or device group). */
export function desktopInput(s: DesktopSettings | GroupDesktopPolicy): DesktopSettingsInput {
  const out: DesktopSettingsInput = { enabled: s.enabled, idle_lock_minutes: s.idle_lock_minutes ?? null }
  for (const k of desktopSwitches) out[k] = s[k]
  return out
}

/** Message key of an idle lock outside the range, or undefined; empty means unmanaged. */
export function idleLockError(p: DesktopSettingsInput): 'desktop.idleLockRange' | undefined {
  const v = p.idle_lock_minutes
  if (v === null || v === undefined) return undefined
  return Number.isInteger(v) && v >= idleLockRange.min && v <= idleLockRange.max ? undefined : 'desktop.idleLockRange'
}

export async function getDesktopSettings(): Promise<DesktopSettings | string> {
  const { data, error } = await api.GET('/api/v1/settings/desktop')
  return data ?? problemCode(error)
}

export async function saveDesktopSettings(body: DesktopSettingsInput): Promise<DesktopSettings | string> {
  const { data, error } = await api.PUT('/api/v1/settings/desktop', { params: { header: csrf }, body })
  return data ?? problemCode(error)
}

/** A device group's override; null when it has none, the problem code on any other failure. */
export async function getGroupDesktopPolicy(id: string): Promise<GroupDesktopPolicy | null | string> {
  const { data, error, response } = await api.GET('/api/v1/device-groups/{id}/desktop-policy', { params: { path: { id } } })
  if (data) return data
  return response.status === 404 ? null : problemCode(error)
}

export async function setGroupDesktopPolicy(id: string, body: DesktopSettingsInput): Promise<string | null> {
  const { error } = await api.PUT('/api/v1/device-groups/{id}/desktop-policy', { params: { path: { id }, header: csrf }, body })
  return error ? problemCode(error) : null
}

export async function deleteGroupDesktopPolicy(id: string): Promise<string | null> {
  const { error } = await api.DELETE('/api/v1/device-groups/{id}/desktop-policy', { params: { path: { id }, header: csrf } })
  return error ? problemCode(error) : null
}
