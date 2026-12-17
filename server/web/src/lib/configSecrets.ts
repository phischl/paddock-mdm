import { api, listPage, problemCode, type ConfigSecret, type ConfigSecretSort } from '../api/client'
import { textToBase64 } from './encoding'
import { maxListDepth, type ListParams, type Page } from './listQuery'

const csrf = { 'X-Paddock-CSRF': '1' } as const

/** A refused request: the problem code and the server's detail (English, for administrators). */
export interface RequestProblem {
  problem: string
  detail?: string
}

/** The problem of an error body. */
export function requestProblem(error: unknown): RequestProblem {
  const detail = (error as { detail?: unknown } | undefined)?.detail
  return { problem: problemCode(error), ...(typeof detail === 'string' && detail ? { detail } : {}) }
}

/** The name rule of configuration secrets, CA certificates and network profiles (API pattern). */
export const resourceNamePattern = /^[a-z0-9][a-z0-9-]{0,62}$/

/** The decoded size bounds of a secret's value (plan M22 decision 20). */
export const secretValueMaxBytes = 4096

/** Message key of an invalid secret value, or undefined. */
export function secretValueError(value: string): 'secrets.valueInvalid' | undefined {
  const size = new TextEncoder().encode(value).length
  return size < 1 || size > secretValueMaxBytes ? 'secrets.valueInvalid' : undefined
}

/** One page of the organization's configuration secrets for DataList; never with values. */
export async function listConfigSecrets(p: ListParams): Promise<Page<ConfigSecret>> {
  return listPage(
    await api.GET('/api/v1/config-secrets', {
      params: { query: { page: p.page, page_size: p.page_size, sort: p.sort as ConfigSecretSort, q: p.q } },
    }),
  )
}

/** Every configuration secret for the pickers of the network forms; empty when they cannot be read. */
export async function allConfigSecrets(): Promise<ConfigSecret[]> {
  const out: ConfigSecret[] = []
  for (let page = 1; page * 100 <= maxListDepth; page++) {
    const { data } = await api.GET('/api/v1/config-secrets', { params: { query: { page, page_size: 100, sort: 'name' } } })
    out.push(...(data?.items ?? []))
    if (!data || page * data.page_size >= data.total) break
  }
  return out
}

/** Stores a new secret; its value travels once, base64, and is never kept by the portal. */
export async function createConfigSecret(name: string, value: string): Promise<ConfigSecret | RequestProblem> {
  const { data, error } = await api.POST('/api/v1/config-secrets', {
    params: { header: csrf }, body: { name: name.trim(), value: textToBase64(value) },
  })
  return data ?? requestProblem(error)
}

/** Replaces a secret's value; null on success. */
export async function replaceConfigSecretValue(id: string, value: string): Promise<RequestProblem | null> {
  const { error } = await api.PUT('/api/v1/config-secrets/{id}', {
    params: { path: { id }, header: csrf }, body: { value: textToBase64(value) },
  })
  return error ? requestProblem(error) : null
}

/** Deletes a secret; null on success. */
export async function deleteConfigSecret(id: string): Promise<RequestProblem | null> {
  const { error } = await api.DELETE('/api/v1/config-secrets/{id}', { params: { path: { id }, header: csrf } })
  return error ? requestProblem(error) : null
}

/** What keeps a secret or a CA certificate from being deleted (plan M22 decisions 89 and 89a). */
export type BlockingFilter = { config_secret_id: string } | { ca_certificate_id: string }

/** The devices whose published configuration still names the item: their number and the first of them. */
export async function blockingDevices(filter: BlockingFilter): Promise<{ total: number; devices: { id: string; hostname: string }[] } | null> {
  const { data } = await api.GET('/api/v1/devices', { params: { query: { page: 1, page_size: 10, sort: 'hostname', ...filter } } })
  if (!data) return null
  return { total: data.total, devices: data.items.map((d) => ({ id: d.id, hostname: d.hostname })) }
}

/** A secret named by ID, or one created with the form; its value is write-only and never prefilled (plan M22 decision 43). */
export type SecretChoice = { mode: 'existing'; id: string | null } | { mode: 'new'; name: string; value: string }

/** Message keys of an incomplete choice; empty when it can be saved. */
export function secretChoiceErrors(c: SecretChoice, required: boolean): { id?: string; name?: string; value?: string } {
  if (c.mode === 'existing') return required && !c.id ? { id: 'network.secret.required' } : {}
  const out: { name?: string; value?: string } = {}
  if (!resourceNamePattern.test(c.name.trim())) out.name = 'validation.resourceName'
  const v = secretValueError(c.value)
  if (v) out.value = v
  return out
}
