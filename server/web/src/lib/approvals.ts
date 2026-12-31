import {
  api, listPage, problemCode, type ApprovalSettings, type ChangeRequest, type ChangeRequestSort, type ChangeRequestState,
} from '../api/client'
import type { ListFilter, ListParams, Page } from './listQuery'
import type { StatusView } from './status'

const csrf = { 'X-Paddock-CSRF': '1' } as const

/** The tabs of the approvals page: requests waiting for the viewer, the viewer's own, all of them. */
export const approvalViews = ['waiting', 'mine', 'all'] as const
export type ApprovalView = (typeof approvalViews)[number]

/** The tab named by the URL query; unknown values fall back to the first. */
export function approvalView(value: unknown): ApprovalView {
  return approvalViews.find((v) => v === value) ?? 'waiting'
}

export const changeRequestStates: ChangeRequestState[] = ['requested', 'executed', 'failed', 'rejected', 'cancelled', 'expired']

/** Operations a change request can carry; the filter of the list. */
export const approvalOperations = [
  'createPermissionProfile', 'updatePermissionProfile', 'createProfileAssignment', 'updateProfileAssignment', 'createUser',
  'createUserGroup', 'addUserGroupMember', 'setDeviceGroups', 'approveDevice', 'releaseDeviceQuarantine',
  'createManagedFile', 'updateManagedFile', 'updateDMSSettings', 'createSoftwareSource', 'updateSoftwareSource',
  'updateManagedFileSettings', 'updateApprovalSettings',
] as const

/** Filters of the all-requests tab. */
export const approvalFilters: ListFilter[] = [
  {
    kind: 'enum', key: 'state', label: 'approvals.state',
    options: changeRequestStates.map((value) => ({ value, title: 'approvals.states.' + value })),
  },
  {
    kind: 'enum', key: 'operation', label: 'approvals.operation',
    options: approvalOperations.map((value) => ({ value, title: 'approvals.operations.' + value })),
  },
]

/**
 * The chip of a state: an open request waits for someone, a failed one needs a look. A failed request whose outcome was
 * not recorded may be in effect (result code outcome_unknown) and gets a chip of its own.
 */
export function changeRequestStatus(state: ChangeRequestState, resultCode?: string | null): StatusView {
  if (state === 'failed' && resultCode === 'outcome_unknown') {
    return { status: 'warn', label: 'approvals.result.outcomeUnknownChip' }
  }
  const label = 'approvals.states.' + state
  switch (state) {
    case 'requested':
      return { status: 'warn', label }
    case 'executed':
      return { status: 'ok', label }
    case 'failed':
      return { status: 'critical', label }
    default:
      return { status: 'neutral', label }
  }
}

/** Longest reason and reference the server stores. */
export const reasonMax = 500
export const referenceMax = 200

/** Whether the viewer made the request; the IDs are compared, never the display names (two administrators can share one). */
export function isOwnRequest(r: Pick<ChangeRequest, 'requested_by_id'>, meId: string | undefined): boolean {
  return !!meId && r.requested_by_id === meId
}

/** What the viewer can do with a request: only an open one, and never approve or reject one of their own. */
export function reviewVerbs(r: ChangeRequest, orgAdmin: boolean, meId: string | undefined): ('approve' | 'reject' | 'cancel')[] {
  if (!orgAdmin || r.state !== 'requested') return []
  return isOwnRequest(r, meId) ? ['cancel'] : ['approve', 'reject']
}

/**
 * One server page of the tab (ADR 0018): waiting is the filter waiting_for_me, mine the requester's ID, all neither.
 */
export function listApprovals(view: ApprovalView, meId: string | undefined): (p: ListParams) => Promise<Page<ChangeRequest>> {
  return async (p) =>
    listPage(
      await api.GET('/api/v1/change-requests', {
        params: {
          query: {
            page: p.page, page_size: p.page_size, sort: (p.sort || '-requested_at') as ChangeRequestSort, q: p.q,
            state: p.state as ChangeRequestState[], operation: p.operation as string[],
            waiting_for_me: view === 'waiting' ? true : undefined, requested_by_id: view === 'mine' ? meId : undefined,
          },
        },
      }),
    )
}

/** The number of requests the viewer can approve now (navigation badge); 0 when the list cannot be read. */
export async function waitingApprovals(): Promise<number> {
  try {
    const { data } = await api.GET('/api/v1/change-requests', { params: { query: { page: 1, page_size: 10, waiting_for_me: true } } })
    return data?.total ?? 0
  } catch {
    // The badge is a hint; a network failure must not break the navigation.
    return 0
  }
}

/** One change request, or the problem code. */
export async function getApproval(id: string): Promise<ChangeRequest | string> {
  const { data, error } = await api.GET('/api/v1/change-requests/{id}', { params: { path: { id } } })
  return data ?? problemCode(error)
}

/** What an administrator can do with an open request. */
export type ApprovalVerb = 'approve' | 'reject' | 'cancel'

/** Approves, rejects or cancels a request; the request in its new state, or the problem code. */
export async function decideApproval(id: string, verb: ApprovalVerb, reason: string): Promise<ChangeRequest | string> {
  const init = { params: { path: { id }, header: csrf } }
  let res
  switch (verb) {
    case 'approve':
      res = await api.POST('/api/v1/change-requests/{id}/approve', init)
      break
    case 'reject':
      res = await api.POST('/api/v1/change-requests/{id}/reject', { ...init, body: { reason } })
      break
    default:
      res = await api.POST('/api/v1/change-requests/{id}/cancel', init)
  }
  return res.data ?? problemCode(res.error)
}

/** The approval setting, or the problem code. */
export async function getApprovalSettings(): Promise<ApprovalSettings | string> {
  const { data, error } = await api.GET('/api/v1/settings/approvals')
  return data ?? problemCode(error)
}

/** Switches four-eyes on or off; the stored setting, or the problem code (step_up_required without a fresh step-up). */
export async function saveApprovalSettings(enabled: boolean): Promise<ApprovalSettings | string> {
  const { data, error } = await api.PUT('/api/v1/settings/approvals', { params: { header: csrf }, body: { four_eyes_enabled: enabled } })
  return data ?? problemCode(error)
}

/** One line of a request's summary: a key and its value; block marks text shown as a block (file content). */
export interface SummaryLine {
  key: string
  value: string
  block: boolean
}

/** Text with line breaks or longer than this is shown as a block, not on the line of its key. */
const blockLength = 80

/**
 * The key and value lines of a request's body, nested objects with dotted keys and lists by index. Every value is
 * text: the portal renders it as text, never as HTML (managed-file content is untrusted).
 */
export function summarize(value: unknown, prefix = ''): SummaryLine[] {
  if (value === null || value === undefined) return prefix ? [{ key: prefix, value: '', block: false }] : []
  if (Array.isArray(value)) {
    if (value.length === 0) return prefix ? [{ key: prefix, value: '[]', block: false }] : []
    return value.flatMap((v, i) => summarize(v, prefix + '[' + i + ']'))
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
    if (entries.length === 0) return prefix ? [{ key: prefix, value: '{}', block: false }] : []
    return entries.flatMap(([k, v]) => summarize(v, prefix ? prefix + '.' + k : k))
  }
  const text = String(value)
  return [{ key: prefix, value: text, block: typeof value === 'string' && (text.includes('\n') || text.length > blockLength) }]
}
