import { afterEach, describe, expect, it, vi } from 'vitest'
import createClient from 'openapi-fetch'
import type { paths } from '../api/schema'
import { approvalMiddleware, approvalOperation, setApprovalHandler, type ApprovalCall } from '../api/approvals'

const problem = (code: string) => new Response(JSON.stringify({ type: 'about:blank', title: code, status: 409, code }), {
  status: 409, headers: { 'Content-Type': 'application/problem+json' },
})

/** A client whose server answers every call with the given response and records what it was asked. */
function clientAnswering(respond: () => Response) {
  const seen: { url: string; method: string; body: string }[] = []
  const fetch = async (request: Request): Promise<Response> => {
    seen.push({ url: request.url, method: request.method, body: await request.text() })
    return respond()
  }
  const client = createClient<paths>({ baseUrl: 'http://portal.test', fetch })
  client.use(approvalMiddleware)
  return { client, seen }
}

const patchProfile = (client: ReturnType<typeof clientAnswering>['client']) =>
  client.PATCH('/api/v1/permission-profiles/{id}', {
    params: { path: { id: 'p-1' }, header: { 'X-Paddock-CSRF': '1' } },
    body: { description: 'Full access' } as never,
  })

afterEach(() => setApprovalHandler(null))

describe('approval request from the client layer (plan M21 decision 37)', () => {
  it('hands the operation, path parameters and body of a held-back save to the handler', async () => {
    const calls: ApprovalCall[] = []
    setApprovalHandler((call) => {
      calls.push(call)
      return Promise.resolve({ kind: 'requested' })
    })
    const { client } = clientAnswering(() => problem('approval_required'))
    const res = await patchProfile(client)
    expect(calls).toEqual([{ operation: 'updatePermissionProfile', pathParams: { id: 'p-1' }, body: { description: 'Full access' } }])
    expect(res.error).toMatchObject({ code: 'approval_requested' })
  })

  it('works for a create without path parameters and for a PUT', async () => {
    const calls: ApprovalCall[] = []
    setApprovalHandler((call) => {
      calls.push(call)
      return Promise.resolve({ kind: 'declined' })
    })
    const { client } = clientAnswering(() => problem('approval_required'))
    await client.POST('/api/v1/user-groups', { params: { header: { 'X-Paddock-CSRF': '1' } }, body: { name: 'ops' } as never })
    await client.PUT('/api/v1/settings/approvals', { params: { header: { 'X-Paddock-CSRF': '1' } }, body: { four_eyes_enabled: false } })
    expect(calls.map((c) => [c.operation, c.pathParams, c.body])).toEqual([
      ['createUserGroup', {}, { name: 'ops' }],
      ['updateApprovalSettings', {}, { four_eyes_enabled: false }],
    ])
  })

  it('leaves the original answer when the user declines', async () => {
    setApprovalHandler(() => Promise.resolve({ kind: 'declined' }))
    const { client } = clientAnswering(() => problem('approval_required'))
    const res = await patchProfile(client)
    expect(res.error).toMatchObject({ code: 'approval_required' })
  })

  it('shows the problem code when the request itself failed', async () => {
    setApprovalHandler(() => Promise.resolve({ kind: 'problem', code: 'invalid_state' }))
    const { client } = clientAnswering(() => problem('approval_required'))
    const res = await patchProfile(client)
    expect(res.error).toMatchObject({ code: 'invalid_state' })
  })

  it('does not open the dialog for approval_unavailable or any other problem', async () => {
    const handler = vi.fn()
    setApprovalHandler(handler)
    for (const code of ['approval_unavailable', 'step_up_required', 'conflict']) {
      const { client } = clientAnswering(() => problem(code))
      const res = await patchProfile(client)
      expect(res.error).toMatchObject({ code })
    }
    expect(handler).not.toHaveBeenCalled()
  })

  it('does not act on an operation outside the registry', async () => {
    const handler = vi.fn()
    setApprovalHandler(handler)
    const { client } = clientAnswering(() => problem('approval_required'))
    const res = await client.POST('/api/v1/api-tokens', { params: { header: { 'X-Paddock-CSRF': '1' } }, body: {} as never })
    expect(res.error).toMatchObject({ code: 'approval_required' })
    expect(handler).not.toHaveBeenCalled()
  })

  it('still sends the original body to the server', async () => {
    setApprovalHandler(() => Promise.resolve({ kind: 'declined' }))
    const { client, seen } = clientAnswering(() => problem('approval_required'))
    await patchProfile(client)
    expect(seen).toHaveLength(1)
    expect(seen[0].body).toBe('{"description":"Full access"}')
  })

  it('names every registered call by method and path', () => {
    expect(approvalOperation('PATCH', '/api/v1/managed-files/{id}')).toBe('updateManagedFile')
    expect(approvalOperation('POST', '/api/v1/devices/{id}/approve')).toBe('approveDevice')
    expect(approvalOperation('GET', '/api/v1/managed-files/{id}')).toBeUndefined()
    expect(approvalOperation('DELETE', '/api/v1/managed-files/{id}')).toBeUndefined()
  })
})
