import {
  api, listPage, problemCode, type ApprovalSettings, type ChangeRequest, type ChangeRequestSort, type ChangeRequestState,
} from '../api/client'
import type { ListFilter, ListParams, Page } from './listQuery'
import { pageSizes } from './listQuery'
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

/** The chip of a state: an open request waits for someone, a failed one needs a look. */
export function changeRequestStatus(state: ChangeRequestState): StatusView {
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

/**
 * Whether the viewer made the request. The API names the requester by display name only; the server refuses a
 * self-approval by identity, so a namesake who is blocked here is the only wrong outcome and the safe one.
 */
export function isOwnRequest(r: Pick<ChangeRequest, 'requested_by_name'>, displayName: string | undefined): boolean {
  return !!displayName && r.requested_by_name === displayName
}

/** What the viewer can do with a request: only an open one, and never approve or reject one of their own. */
export function reviewVerbs(r: ChangeRequest, orgAdmin: boolean, displayName: string | undefined): ('approve' | 'reject' | 'cancel')[] {
  if (!orgAdmin || r.state !== 'requested') return []
  return isOwnRequest(r, displayName) ? ['cancel'] : ['approve', 'reject']
}

type ListQuery = {
  page: number; page_size: ListParams['page_size']; sort: ChangeRequestSort; q?: string; state?: ChangeRequestState[]; operation?: string[]
}

async function fetchPage(query: ListQuery): Promise<Page<ChangeRequest>> {
  return listPage(await api.GET('/api/v1/change-requests', { params: { query } }))
}

/** The most requests the filtering tabs read; requests expire after 7 days, so this is never reached in practice. */
const maxScanned = 1000

/**
 * One page of the tab. The API cannot filter by requester, so the tabs of the viewer read the requests of the state
 * they need (up to maxScanned) and cut the page here; the all tab pages on the server.
 */
export function listApprovals(view: ApprovalView, displayName: string | undefined): (p: ListParams) => Promise<Page<ChangeRequest>> {
  return async (p) => {
    const sort = (p.sort || '-requested_at') as ChangeRequestSort
    const q = p.q
    if (view === 'all') {
      return fetchPage({ page: p.page, page_size: p.page_size, sort, q, state: p.state as ChangeRequestState[], operation: p.operation as string[] })
    }
    const state: ChangeRequestState[] | undefined = view === 'waiting' ? ['requested'] : undefined
    const all: ChangeRequest[] = []
    const size = pageSizes[pageSizes.length - 1]
    for (let page = 1; all.length < maxScanned; page++) {
      const got = await fetchPage({ page, page_size: size, sort, q, state })
      all.push(...got.items)
      if (page * size >= got.total || got.items.length === 0) break
    }
    const own = (r: ChangeRequest) => isOwnRequest(r, displayName)
    const kept = all.filter((r) => (view === 'mine' ? own(r) : !own(r)))
    const start = (p.page - 1) * p.page_size
    return { items: kept.slice(start, start + p.page_size), page: p.page, page_size: p.page_size, total: kept.length, total_capped: false, sort }
  }
}

/** The number of requests the viewer can approve now (navigation badge); 0 when the list cannot be read. */
export async function waitingApprovals(displayName: string | undefined): Promise<number> {
  try {
    const { data } = await api.GET('/api/v1/change-requests', { params: { query: { page: 1, page_size: 100, state: ['requested'] } } })
    return data ? data.items.filter((r) => !isOwnRequest(r, displayName)).length : 0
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
