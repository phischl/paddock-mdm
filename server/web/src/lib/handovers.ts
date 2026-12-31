import { api, listPage, problemCode, type DeviceHandover, type DeviceHandoverSort } from '../api/client'
import type { ListParams, Page } from './listQuery'

/** What the hand-over dialog collects (plan M20 decisions 30 and 33). */
export interface HandOverAnswer {
  newOwnerIDs: string[]
  reason: string
  confirmHostname: string
  moveLoginAssignments: boolean
  rotateLocalAdmin: boolean
  /** New keys for every WireGuard profile of the device; on by default (plan M22 decision 55). */
  rotateVpnKeys: boolean
}

/** One page of the hand-overs of a device for DataList. */
export function listHandovers(deviceID: string): (p: ListParams) => Promise<Page<DeviceHandover>> {
  return async (p) =>
    listPage(
      await api.GET('/api/v1/devices/{id}/handovers', {
        params: { path: { id: deviceID }, query: { page: p.page, page_size: p.page_size, sort: p.sort as DeviceHandoverSort, q: p.q } },
      }),
    )
}

/** Hands the device over; null on success, otherwise the problem code. */
export async function handOverDevice(deviceID: string, a: HandOverAnswer): Promise<string | null> {
  const { error } = await api.POST('/api/v1/devices/{id}/hand-over', {
    params: { path: { id: deviceID }, header: { 'X-Paddock-CSRF': '1' } },
    body: {
      new_owner_ids: a.newOwnerIDs, reason: a.reason, confirm_hostname: a.confirmHostname,
      move_login_assignments: a.moveLoginAssignments, rotate_local_admin: a.rotateLocalAdmin, rotate_vpn_keys: a.rotateVpnKeys,
    },
  })
  return error ? problemCode(error) : null
}

/** Records the manual checklist of a hand-over; null on success, otherwise the problem code. */
export async function setHandoverChecklist(
  deviceID: string, handoverID: string, checklist: { boot_pin_changed: boolean; previous_user_data_handled: boolean },
): Promise<string | null> {
  const { error } = await api.PUT('/api/v1/devices/{id}/handovers/{handover_id}/checklist', {
    params: { path: { id: deviceID, handover_id: handoverID }, header: { 'X-Paddock-CSRF': '1' } },
    body: checklist,
  })
  return error ? problemCode(error) : null
}
