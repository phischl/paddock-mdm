import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { ChangeRequest } from '../api/client'
import { approvalOperations, approvalView, changeRequestStatus, isOwnRequest, listApprovals, reviewVerbs, summarize, waitingApprovals } from '../lib/approvals'
import { registeredOperations } from '../api/approvals'
import en from '../locales/en.json'
import de from '../locales/de.json'

const get = vi.hoisted(() => vi.fn())
vi.mock('../api/client', async (original) => ({
  ...(await original<typeof import('../api/client')>()),
  api: { GET: get },
}))

const request = (over: Partial<ChangeRequest>): ChangeRequest => ({
  id: 'r1', operation: 'updatePermissionProfile', path_params: { id: 'p1' }, body: {}, reason: 'Needed', change_ref: null, state: 'requested',
  requested_by_name: 'Alice Admin', requested_at: '2026-12-09T10:00:00Z', expires_at: '2026-12-16T10:00:00Z', decided_by_name: null,
  decided_at: null, decision_reason: null, result_code: null, executed_event_id: null, ...over,
})

const page = (items: ChangeRequest[], total = items.length) => ({ data: { items, page: 1, page_size: 100, total, total_capped: false, sort: '-requested_at' } })

beforeEach(() => get.mockReset())

describe('approval vocabulary', () => {
  it('names every operation and state in both languages', () => {
    for (const op of approvalOperations) {
      expect(en.approvals.operations[op]).toBeTruthy()
      expect(de.approvals.operations[op]).toBeTruthy()
    }
    for (const state of ['requested', 'executed', 'failed', 'rejected', 'cancelled', 'expired'] as const) {
      expect(en.approvals.states[state]).toBeTruthy()
      expect(de.approvals.states[state]).toBeTruthy()
      expect(changeRequestStatus(state).label).toBe('approvals.states.' + state)
    }
  })

  it('has the call table and the filter list name the same operations', () => {
    expect([...registeredOperations()].sort()).toEqual([...approvalOperations].sort())
  })

  it('falls back to the waiting tab for an unknown view', () => {
    expect(approvalView('mine')).toBe('mine')
    expect(approvalView('nope')).toBe('waiting')
    expect(approvalView(undefined)).toBe('waiting')
  })
})

describe('who may do what with a request', () => {
  it('lets another administrator approve and reject, and the requester only cancel', () => {
    const r = request({})
    expect(reviewVerbs(r, true, 'Bob Admin')).toEqual(['approve', 'reject'])
    expect(reviewVerbs(r, true, 'Alice Admin')).toEqual(['cancel'])
    expect(isOwnRequest(r, 'Alice Admin')).toBe(true)
  })

  it('offers nothing to an auditor or on a decided request', () => {
    expect(reviewVerbs(request({}), false, 'Bob Admin')).toEqual([])
    expect(reviewVerbs(request({ state: 'executed' }), true, 'Bob Admin')).toEqual([])
  })
})

describe('readable summary', () => {
  it('lists keys and values, nested keys dotted and lists by index', () => {
    expect(summarize({ name: 'ops', privilege: { class: 'full' }, commands: ['/bin/a', '/bin/b'] })).toEqual([
      { key: 'name', value: 'ops', block: false },
      { key: 'privilege.class', value: 'full', block: false },
      { key: 'commands[0]', value: '/bin/a', block: false },
      { key: 'commands[1]', value: '/bin/b', block: false },
    ])
  })

  it('marks multi-line and long text as a block and keeps markup as text', () => {
    const lines = summarize({ content: '<script>alert(1)</script>\nroot ALL=(ALL) ALL', path: '/etc/x', enabled: true })
    expect(lines.find((l) => l.key === 'content')).toMatchObject({ block: true, value: '<script>alert(1)</script>\nroot ALL=(ALL) ALL' })
    expect(lines.find((l) => l.key === 'path')?.block).toBe(false)
    expect(lines.find((l) => l.key === 'enabled')?.value).toBe('true')
  })
})

describe('lists and the badge', () => {
  it('counts only requests the administrator can approve', async () => {
    get.mockResolvedValue(page([request({ id: 'a' }), request({ id: 'b', requested_by_name: 'Bob Admin' }), request({ id: 'c', requested_by_name: 'Bob Admin' })]))
    expect(await waitingApprovals('Alice Admin')).toBe(2)
    expect(get.mock.calls[0][1].params.query.state).toEqual(['requested'])
  })

  it('counts nothing when the list cannot be read', async () => {
    get.mockResolvedValue({ error: { code: 'forbidden' } })
    expect(await waitingApprovals('Alice Admin')).toBe(0)
  })

  it('shows the others requests on the waiting tab and the own on the mine tab, paged here', async () => {
    const items = [request({ id: 'a' }), request({ id: 'b', requested_by_name: 'Bob Admin' }), request({ id: 'c', requested_by_name: 'Bob Admin' })]
    get.mockResolvedValue(page(items))
    const params = { page: 1, page_size: 10 as const, sort: '-requested_at' }
    const waiting = await listApprovals('waiting', 'Alice Admin')(params)
    expect(waiting.items.map((r) => r.id)).toEqual(['b', 'c'])
    expect(waiting.total).toBe(2)
    expect(get.mock.calls[0][1].params.query.state).toEqual(['requested'])
    const mine = await listApprovals('mine', 'Alice Admin')(params)
    expect(mine.items.map((r) => r.id)).toEqual(['a'])
    const second = await listApprovals('waiting', 'Alice Admin')({ ...params, page: 2 })
    expect(second.items).toEqual([])
  })

  it('pages the all tab on the server with its filters', async () => {
    get.mockResolvedValue(page([request({})], 41))
    const res = await listApprovals('all', 'Alice Admin')({ page: 2, page_size: 25, sort: 'requested_at', q: 'root', state: ['failed'], operation: ['createUser'] })
    expect(res.total).toBe(41)
    expect(get.mock.calls[0][1].params.query).toEqual({ page: 2, page_size: 25, sort: 'requested_at', q: 'root', state: ['failed'], operation: ['createUser'] })
  })
})
