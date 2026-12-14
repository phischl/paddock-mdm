import type { Middleware } from 'openapi-fetch'
import type { paths } from './schema'

/** The operations whose use cases can reach the four-eyes gate; the server's registry holds the same set (ADR 0061). */
type Method = 'post' | 'put' | 'patch'
const registered: { [P in keyof paths]?: { [M in Method]?: string } } = {
  '/api/v1/permission-profiles': { post: 'createPermissionProfile' },
  '/api/v1/permission-profiles/{id}': { patch: 'updatePermissionProfile' },
  '/api/v1/profile-assignments': { post: 'createProfileAssignment' },
  '/api/v1/profile-assignments/{id}': { patch: 'updateProfileAssignment' },
  '/api/v1/users': { post: 'createUser' },
  '/api/v1/user-groups': { post: 'createUserGroup' },
  '/api/v1/user-groups/{id}/members': { post: 'addUserGroupMember' },
  '/api/v1/devices/{id}/groups': { put: 'setDeviceGroups' },
  '/api/v1/devices/{id}/approve': { post: 'approveDevice' },
  '/api/v1/devices/{id}/release-quarantine': { post: 'releaseDeviceQuarantine' },
  '/api/v1/managed-files': { post: 'createManagedFile' },
  '/api/v1/managed-files/{id}': { patch: 'updateManagedFile' },
  '/api/v1/settings/dms': { put: 'updateDMSSettings' },
  '/api/v1/software-sources': { post: 'createSoftwareSource' },
  '/api/v1/software-sources/{id}': { patch: 'updateSoftwareSource' },
  '/api/v1/settings/managed-files': { put: 'updateManagedFileSettings' },
  '/api/v1/settings/approvals': { put: 'updateApprovalSettings' },
}

/** The operation ID of a registered call, or undefined for every other call. */
export function approvalOperation(method: string, schemaPath: string): string | undefined {
  const methods = (registered as Record<string, { [M in Method]?: string } | undefined>)[schemaPath]
  return methods?.[method.toLowerCase() as Method]
}

/** The operation IDs the portal answers a held-back save for. */
export function registeredOperations(): string[] {
  return Object.values(registered).flatMap((methods) => Object.values(methods ?? {}))
}

/** The call a four-eyes gate held back: what the change request must repeat. */
export interface ApprovalCall {
  operation: string
  pathParams: Record<string, string>
  body: Record<string, unknown>
}

/** What became of the held-back call: a request exists, the user declined or left for a step-up, or it failed. */
export type ApprovalOutcome = { kind: 'requested' } | { kind: 'declined' } | { kind: 'problem'; code: string }

export type ApprovalHandler = (call: ApprovalCall) => Promise<ApprovalOutcome>

let handler: ApprovalHandler | null = null

/** Installs (or with null removes) the handler the portal shell provides; without one a 409 reaches the page as is. */
export function setApprovalHandler(next: ApprovalHandler | null): void {
  handler = next
}

/** The answer a page sees in place of the 409: nothing was saved, and the code tells why. */
function replaced(problem: Record<string, unknown>, code: string): Response {
  return new Response(JSON.stringify({ ...problem, code }), {
    status: 409,
    headers: { 'Content-Type': 'application/problem+json' },
  })
}

/** The request bodies of registered calls, by call ID: the body is consumed by the time the answer arrives. */
const bodies = new Map<string, string>()

/**
 * Opens the approval request for every registered operation in one place (plan M21 decision 37): a 409
 * approval_required is answered with the dialog and the change request made from the same operation, path parameters
 * and body. Only approval_required does this; approval_unavailable reaches the page as an ordinary problem.
 */
export const approvalMiddleware: Middleware = {
  async onRequest({ request, schemaPath, id }) {
    if (!approvalOperation(request.method, schemaPath)) return undefined
    bodies.set(id, await request.clone().text())
    return undefined
  },
  async onResponse({ request, response, schemaPath, params, id }) {
    const raw = bodies.get(id)
    bodies.delete(id)
    const operation = approvalOperation(request.method, schemaPath)
    if (!operation || response.status !== 409 || !handler) return undefined
    const problem = (await response.clone().json().catch(() => null)) as Record<string, unknown> | null
    if (problem?.code !== 'approval_required') return undefined
    let body: Record<string, unknown> = {}
    try {
      if (raw) body = JSON.parse(raw) as Record<string, unknown>
    } catch {
      return undefined
    }
    const pathParams: Record<string, string> = {}
    for (const [name, value] of Object.entries((params.path ?? {}) as Record<string, unknown>)) pathParams[name] = String(value)
    const outcome = await handler({ operation, pathParams, body })
    if (outcome.kind === 'requested') return replaced(problem, 'approval_requested')
    if (outcome.kind === 'problem') return replaced(problem, outcome.code)
    return undefined
  },
}
