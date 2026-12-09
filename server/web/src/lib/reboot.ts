import { useI18n } from 'vue-i18n'
import { api, problemCode, type GroupRebootPolicy, type RebootSettings, type RebootSettingsInput } from '../api/client'
import { useConfirm } from '../composables/useConfirm'

const csrf = { 'X-Paddock-CSRF': '1' } as const

/** The modes of a reboot policy, from the least to the most intrusive (ADR 0058 decision 1). */
export const rebootModes: RebootSettingsInput['mode'][] = ['off', 'notify', 'enforce']

/** The server's ranges (ADR 0058 decision 1); the server stays authoritative and answers 422 invalid_request. */
export const rebootRanges = {
  notify_after_days: { min: 0, max: 30 },
  deadline_days: { min: 1, max: 60 },
  max_deferrals: { min: 0, max: 10 },
  deferral_hours: { min: 1, max: 72 },
} as const

export type RebootNumberField = keyof typeof rebootRanges

export const rebootNumberFields = Object.keys(rebootRanges) as RebootNumberField[]

/** The defaults the server stores for an organization without settings (migration 00167). */
export const defaultRebootPolicy: RebootSettingsInput = {
  mode: 'off', notify_after_days: 1, deadline_days: 7, max_deferrals: 3, deferral_hours: 24,
}

/** Message keys of the invalid fields of a policy. */
export type RebootErrors = Partial<Record<RebootNumberField, 'reboot.range' | 'reboot.deadlineAfterNotify'>>

/** Checks the ranges and that the deadline is after the notice, as the server does. */
export function validateReboot(p: RebootSettingsInput): RebootErrors {
  const errors: RebootErrors = {}
  for (const f of rebootNumberFields) {
    const { min, max } = rebootRanges[f]
    if (!Number.isInteger(p[f]) || p[f] < min || p[f] > max) errors[f] = 'reboot.range'
  }
  if (!errors.deadline_days && !errors.notify_after_days && p.deadline_days <= p.notify_after_days) errors.deadline_days = 'reboot.deadlineAfterNotify'
  return errors
}

/** Whether a save switches to enforce from another stored mode: the only change that asks for confirmation (decision 22). */
export function needsEnforceConfirm(storedMode: string | null, mode: string): boolean {
  return mode === 'enforce' && storedMode !== 'enforce'
}

/** The organization's reboot policy; the problem code on failure. */
export async function getRebootSettings(): Promise<RebootSettings | string> {
  const { data, error } = await api.GET('/api/v1/settings/reboot')
  return data ?? problemCode(error)
}

/** Replaces the organization's reboot policy; the saved policy or the problem code. */
export async function saveRebootSettings(body: RebootSettingsInput): Promise<RebootSettings | string> {
  const { data, error } = await api.PUT('/api/v1/settings/reboot', { params: { header: csrf }, body })
  return data ?? problemCode(error)
}

/** A device group's override; null when it has none, the problem code on any other failure. */
export async function getGroupRebootPolicy(id: string): Promise<GroupRebootPolicy | null | string> {
  const { data, error, response } = await api.GET('/api/v1/device-groups/{id}/reboot-policy', { params: { path: { id } } })
  if (data) return data
  return response.status === 404 ? null : problemCode(error)
}

/** Sets a device group's override; null on success, otherwise the problem code. */
export async function setGroupRebootPolicy(id: string, body: RebootSettingsInput): Promise<string | null> {
  const { error } = await api.PUT('/api/v1/device-groups/{id}/reboot-policy', { params: { path: { id }, header: csrf }, body })
  return error ? problemCode(error) : null
}

/** Removes a device group's override; null on success, otherwise the problem code. */
export async function deleteGroupRebootPolicy(id: string): Promise<string | null> {
  const { error } = await api.DELETE('/api/v1/device-groups/{id}/reboot-policy', { params: { path: { id }, header: csrf } })
  return error ? problemCode(error) : null
}

/** How many devices wait for a restart (in a device group when given); null when it cannot be read. */
export async function countRebootPending(groupId?: string): Promise<number | null> {
  const { data } = await api.GET('/api/v1/devices', {
    params: { query: { reboot_pending: true, page: 1, page_size: 10, device_group_id: groupId } },
  })
  return data ? data.total : null
}

/**
 * Asks in a modal before a policy that enforces restarts replaces one that does not (plan M20 decision 22): the
 * setting notice and how many devices wait for a restart now. Resolves true when nothing needs asking.
 */
export function useEnforceConfirm(): (storedMode: string | null, mode: string, groupId?: string) => Promise<boolean> {
  const { t } = useI18n()
  const confirm = useConfirm()
  return async (storedMode, mode, groupId) => {
    if (!needsEnforceConfirm(storedMode, mode)) return true
    const waiting = await countRebootPending(groupId)
    return confirm({
      title: t('reboot.enforceConfirm.title'),
      message: t('reboot.notice'),
      warning: waiting === null ? undefined : t('reboot.enforceConfirm.waiting', { count: waiting }),
      confirmLabel: t('reboot.enforceConfirm.confirm'),
      destructive: true,
    })
  }
}
