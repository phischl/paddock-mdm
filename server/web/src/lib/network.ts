import {
  api, listPage, problemCode, type NetworkCACertificate, type NetworkCACertificateSort, type NetworkCACertificateWrite,
  type NetworkWiFiProfile, type NetworkWiFiProfileSort, type NetworkWiFiProfileWrite, type NetworkWireGuardDevicePeer,
  type NetworkWireGuardPeerSort, type NetworkWireGuardPeerStatus, type NetworkWireGuardProfile, type NetworkWireGuardProfileSort,
  type NetworkWireGuardProfileWrite, type RevocationRequest,
} from '../api/client'
import { requestProblem, type RequestProblem } from './configSecrets'
import { maxListDepth, type ListFilter, type ListParams, type Page } from './listQuery'

const csrf = { 'X-Paddock-CSRF': '1' } as const

/** The three kinds of network items of the Network page (plan M22 decision 43). */
export type NetworkKind = 'ca' | 'wifi' | 'wireguard'

/** The operations guide the WireGuard create form links to (ADR 0066 decision 11). */
export const networkRunbook = 'https://github.com/phischl/paddock-mdm/blob/main/docs/operations/network-profiles.md'

function groupParam(p: ListParams): string | undefined {
  return ((p.device_group_id as string[] | undefined) ?? [])[0]
}

export async function listCACertificates(p: ListParams): Promise<Page<NetworkCACertificate>> {
  return listPage(
    await api.GET('/api/v1/network/ca-certificates', {
      params: { query: { page: p.page, page_size: p.page_size, sort: p.sort as NetworkCACertificateSort, q: p.q, device_group_id: groupParam(p) } },
    }),
  )
}

export async function listWiFiProfiles(p: ListParams): Promise<Page<NetworkWiFiProfile>> {
  return listPage(
    await api.GET('/api/v1/network/wifi-profiles', {
      params: { query: { page: p.page, page_size: p.page_size, sort: p.sort as NetworkWiFiProfileSort, q: p.q, device_group_id: groupParam(p) } },
    }),
  )
}

export async function listWireGuardProfiles(p: ListParams): Promise<Page<NetworkWireGuardProfile>> {
  return listPage(
    await api.GET('/api/v1/network/wireguard-profiles', {
      params: { query: { page: p.page, page_size: p.page_size, sort: p.sort as NetworkWireGuardProfileSort, q: p.q } },
    }),
  )
}

/** Every CA certificate of the organization, for the EAP form; empty when they cannot be read. */
export async function allCACertificates(): Promise<NetworkCACertificate[]> {
  const out: NetworkCACertificate[] = []
  for (let page = 1; page * 100 <= maxListDepth; page++) {
    const { data } = await api.GET('/api/v1/network/ca-certificates', { params: { query: { page, page_size: 100, sort: 'name' } } })
    out.push(...(data?.items ?? []))
    if (!data || page * data.page_size >= data.total) break
  }
  return out
}

export async function saveCACertificate(id: string | null, body: NetworkCACertificateWrite): Promise<RequestProblem | null> {
  const { error } = id
    ? await api.PUT('/api/v1/network/ca-certificates/{id}', { params: { path: { id }, header: csrf }, body })
    : await api.POST('/api/v1/network/ca-certificates', { params: { header: csrf }, body })
  return error ? requestProblem(error) : null
}

export async function saveWiFiProfile(id: string | null, body: NetworkWiFiProfileWrite): Promise<RequestProblem | null> {
  const { error } = id
    ? await api.PUT('/api/v1/network/wifi-profiles/{id}', { params: { path: { id }, header: csrf }, body })
    : await api.POST('/api/v1/network/wifi-profiles', { params: { header: csrf }, body })
  return error ? requestProblem(error) : null
}

export async function saveWireGuardProfile(id: string | null, body: NetworkWireGuardProfileWrite): Promise<RequestProblem | null> {
  const { error } = id
    ? await api.PUT('/api/v1/network/wireguard-profiles/{id}', { params: { path: { id }, header: csrf }, body })
    : await api.POST('/api/v1/network/wireguard-profiles', { params: { header: csrf }, body })
  return error ? requestProblem(error) : null
}

/** Deletes a network item of any kind; null on success. */
export async function deleteNetworkItem(kind: NetworkKind, id: string): Promise<RequestProblem | null> {
  const init = { params: { path: { id }, header: csrf } }
  let res
  switch (kind) {
    case 'ca':
      res = await api.DELETE('/api/v1/network/ca-certificates/{id}', init)
      break
    case 'wifi':
      res = await api.DELETE('/api/v1/network/wifi-profiles/{id}', init)
      break
    default:
      res = await api.DELETE('/api/v1/network/wireguard-profiles/{id}', init)
  }
  return res.error ? requestProblem(res.error) : null
}

/** A WireGuard profile with its gateway state; the problem code on failure. */
export async function getWireGuardProfile(id: string): Promise<NetworkWireGuardProfile | string> {
  const { data, error } = await api.GET('/api/v1/network/wireguard-profiles/{id}', { params: { path: { id } } })
  return data ?? problemCode(error)
}

/** The peer statuses in the server's precedence (plan M22 decision 52). */
export const peerStatuses: NetworkWireGuardPeerStatus[] = ['revoked', 'lock_requested', 'device_inactive', 'outside_audience', 'awaiting_key', 'active']

export const peerStatusFilter: ListFilter = {
  kind: 'enum', key: 'status', label: 'network.peers.status',
  options: peerStatuses.map((value) => ({ value, title: 'network.peers.statuses.' + value })),
}

/** One page of the peers of a WireGuard profile for DataList. */
export function listWireGuardPeers(profileID: string): (p: ListParams) => Promise<Page<NetworkWireGuardDevicePeer>> {
  return async (p) =>
    listPage(
      await api.GET('/api/v1/network/wireguard-profiles/{id}/peers', {
        params: {
          path: { id: profileID },
          query: { page: p.page, page_size: p.page_size, sort: p.sort as NetworkWireGuardPeerSort, q: p.q, status: p.status as NetworkWireGuardPeerStatus[] },
        },
      }),
    )
}

/** The path of the gateway's list of a profile (plan M22 decision 51); the portal links it, the gateway pulls it. */
export function peersExportPath(profileID: string): string {
  return `/api/v1/network/wireguard-profiles/${encodeURIComponent(profileID)}/peers/export`
}

/** What an administrator does with one peer (plan M22 decision 54). */
export type PeerAction = { verb: 'revoke'; reason: string } | { verb: 'reinstate' } | { verb: 'rotate-key'; immediate: boolean }

/** Runs a peer action; null on success. */
export async function runPeerAction(profileID: string, deviceID: string, action: PeerAction): Promise<RequestProblem | null> {
  const path = { id: profileID, device_id: deviceID }
  let res
  switch (action.verb) {
    case 'revoke':
      res = await api.POST('/api/v1/network/wireguard-profiles/{id}/peers/{device_id}/revoke', {
        params: { path, header: csrf }, body: { reason: action.reason },
      })
      break
    case 'reinstate':
      res = await api.POST('/api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate', { params: { path, header: csrf } })
      break
    default:
      res = await api.POST('/api/v1/network/wireguard-profiles/{id}/peers/{device_id}/rotate-key', {
        params: { path, header: csrf }, body: { immediate: action.immediate },
      })
  }
  return res.error ? requestProblem(res.error) : null
}

/** Asks every device of the profile for a new key; the number of peers or the problem. */
export async function rotateAllKeys(profileID: string): Promise<number | RequestProblem> {
  const { data, error } = await api.POST('/api/v1/network/wireguard-profiles/{id}/rotate-keys', {
    params: { path: { id: profileID }, header: csrf },
  })
  return data ? data.peers : requestProblem(error)
}

/** Reinstates a device's VPN access after a finished Lock or Destroy (plan M22 decision 98); the counts or the problem. */
export async function reinstateDeviceVPN(deviceID: string): Promise<{ cleared: number; peers: number } | RequestProblem> {
  const { data, error } = await api.POST('/api/v1/devices/{id}/reinstate-vpn', { params: { path: { id: deviceID }, header: csrf } })
  return data ?? requestProblem(error)
}

/** The revocation statuses of a request that is still under way. */
const openRevocation: RevocationRequest['status'][] = ['requested', 'approved', 'issued', 'delivered']

/**
 * Why Reinstate of a revoked peer waits, as a message key, or '' when it may run: the Lock or Destroy that blocks the
 * device is still under way, or a Destroy was confirmed (the device returns only by a new enrollment). A finished
 * Lock (confirmed, rejected, failed, expired) and a cancelled request do not hold it.
 */
export function reinstateBlockedReason(request: Pick<RevocationRequest, 'action' | 'status'> | null | undefined): string {
  if (!request) return ''
  if (openRevocation.includes(request.status)) return 'network.peers.reinstateBlocked.open'
  if (request.action === 'destroy' && request.status === 'confirmed') return 'network.peers.reinstateBlocked.destroyed'
  return ''
}

/** The Lock and Destroy requests of a device, newest first, to look up a blocking request; empty when unreadable. */
export async function deviceRevocations(deviceID: string): Promise<RevocationRequest[]> {
  const { data } = await api.GET('/api/v1/revocation-requests', {
    params: { query: { device_id: deviceID, page: 1, page_size: 25, sort: '-requested_at' } },
  })
  return data?.items ?? []
}

/** Whether the routes cover every IPv4 or every IPv6 address together, so autoconnect is refused (API rule). */
export function coversDefaultRoute(cidrs: string[]): boolean {
  return coversAll(cidrs, 4) || coversAll(cidrs, 6)
}

function coversAll(cidrs: string[], family: 4 | 6): boolean {
  const bits = family === 4 ? 32 : 128
  const ranges: [bigint, bigint][] = []
  for (const c of cidrs) {
    const parsed = parseCIDR(c.trim(), family)
    if (!parsed) continue
    const size = 1n << BigInt(bits - parsed.prefix)
    const start = parsed.addr & ~(size - 1n)
    ranges.push([start, start + size])
  }
  ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  let next = 0n
  for (const [start, end] of ranges) {
    if (start > next) return false
    if (end > next) next = end
  }
  return next >= 1n << BigInt(bits)
}

function parseCIDR(c: string, family: 4 | 6): { addr: bigint; prefix: number } | null {
  const [ip, len] = c.split('/')
  if (!ip || len === undefined || !/^\d+$/.test(len)) return null
  const prefix = Number(len)
  if (family === 4) {
    const parts = ip.split('.')
    if (parts.length !== 4 || parts.some((x) => !/^\d+$/.test(x) || Number(x) > 255) || prefix > 32) return null
    return { addr: parts.reduce((a, x) => (a << 8n) | BigInt(Number(x)), 0n), prefix }
  }
  if (!ip.includes(':') || prefix > 128) return null
  const halves = ip.split('::')
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(':') : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - head.length - tail.length
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null
  const groups = [...head, ...Array<string>(missing).fill('0'), ...tail]
  if (groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null
  return { addr: groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n), prefix }
}

/** Splits a list typed one per line or comma-separated. */
export function splitList(text: string): string[] {
  return text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
}

/** A secret the form creates before it saves the profile; the value never leaves this request (plan M22 decision 43). */
export interface NewSecret {
  name: string
  value: string
}

/** What a Wi-Fi or WireGuard form submits: the profile, and a secret to create first for its passphrase or key. */
export interface ProfileDraft<B> {
  body: B
  newSecret?: NewSecret
}
