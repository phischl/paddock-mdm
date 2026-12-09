import { api, problemCode, type DeviceUninstall, type DeviceUninstallRequest } from '../api/client'

/** The modes of an uninstall (plan M8d decision 35). */
export type UninstallMode = DeviceUninstallRequest['mode']
export const uninstallModes: UninstallMode[] = ['leave', 'reset']

/** The deliveries of an uninstall (plan M20 decision 35): online, or also as a release file. */
export type UninstallDelivery = NonNullable<DeviceUninstallRequest['delivery']>
export const uninstallDeliveries: UninstallDelivery[] = ['online', 'release_file']

/** The answer of the uninstall dialog. */
export interface UninstallAnswer {
  mode: UninstallMode
  clearTpm: boolean
  keepLocalAdmin: boolean
  delivery: UninstallDelivery
  reason: string
}

/** Statuses of the uninstall command while the request can still be cancelled (plan M8d decision 38). */
const cancellable = ['pending', 'failed', 'expired']

/** Whether an uninstall is requested and not reported yet. */
export function uninstallPending(u: DeviceUninstall | null | undefined): u is DeviceUninstall {
  return !!u && !u.uninstalled_at
}

/** Statuses of the uninstall command that end it without a removal: the request stays open until it is cancelled (PDK-403). */
const stopped = ['failed', 'expired', 'cancelled']

/** Whether the command of a pending uninstall can still remove Paddock: it was not refused, did not fail and did not expire. */
export function uninstallRunning(u: DeviceUninstall | null | undefined): boolean {
  return uninstallPending(u) && !stopped.includes(u.command_status)
}

/** Whether a pending uninstall can be cancelled: its command has not reached the device, or its removal report is overdue. */
export function uninstallCancellable(u: DeviceUninstall | null | undefined): boolean {
  // Only cancelling the organization's deletion withdraws an offboarding uninstall; the server answers 409 on the device.
  return uninstallPending(u) && u.reason !== 'organization_offboarding' && (cancellable.includes(u.command_status) || u.report_overdue)
}

/** Whether a disk report lists a TPM keyslot on any volume: then the TPM cannot be cleared. */
export function diskUsesTpm(disk: { tokens: string[]; volumes: { tokens?: string[] }[] } | null): boolean {
  if (!disk) return false
  const tpm = (tokens: string[] | undefined) => (tokens ?? []).some((k) => k === 'tpm2' || k === 'tpm2+pin')
  return tpm(disk.tokens) || disk.volumes.some((v) => tpm(v.tokens))
}

/** Requests the removal of Paddock from a device (step-up, typed hostname); null on success, else the problem code. */
export async function requestUninstall(id: string, hostname: string, answer: UninstallAnswer): Promise<string | null> {
  const reset = answer.mode === 'reset'
  const body: DeviceUninstallRequest = {
    mode: answer.mode, confirm_hostname: hostname, reason: answer.reason,
    clear_tpm: reset && answer.clearTpm, keep_local_admin: reset && answer.keepLocalAdmin, delivery: answer.delivery,
  }
  const { error } = await api.POST('/api/v1/devices/{id}/uninstall', {
    params: { path: { id }, header: { 'X-Paddock-CSRF': '1' } }, body,
  })
  return error ? problemCode(error) : null
}

/** Cancels a pending uninstall; null on success, else the problem code. */
export async function cancelUninstall(id: string): Promise<string | null> {
  const { error } = await api.POST('/api/v1/devices/{id}/uninstall/cancel', { params: { path: { id }, header: { 'X-Paddock-CSRF': '1' } } })
  return error ? problemCode(error) : null
}

/** Whether a pending uninstall offers a release file to download: requested with delivery release_file, still running. */
export function releaseFileOffered(u: DeviceUninstall | null | undefined): boolean {
  return !!u && uninstallRunning(u) && u.delivery === 'release_file'
}

/** A downloaded release file. */
export interface ReleaseFile {
  blob: Blob
  filename: string
  expiresAt: string
}

/** Downloads the release file of a device's open uninstall (step-up, plan M20 decision 37); the file or the problem code. */
export async function downloadReleaseFile(id: string, hostname: string): Promise<ReleaseFile | string> {
  const { data, error, response } = await api.GET('/api/v1/devices/{id}/uninstall/release-file', {
    params: { path: { id } }, parseAs: 'text',
  })
  if (error || data === undefined) return problemCode(error)
  const text = data as unknown as string
  const match = /filename="?([^";]+)"?/.exec(response.headers.get('Content-Disposition') ?? '')
  let expiresAt = ''
  try {
    expiresAt = (JSON.parse(text) as { expires_at?: string }).expires_at ?? ''
  } catch {
    // The file is served as the server signed it; a body that does not parse is still saved unchanged.
  }
  return { blob: new Blob([text], { type: 'application/json' }), filename: match?.[1] ?? 'paddock-release-' + hostname + '.json', expiresAt }
}
