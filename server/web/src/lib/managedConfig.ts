import {
  api, listPage, problemCode, type ManagedFile, type ManagedFileContentEncoding, type ManagedFileSort, type ManagedUnit, type ManagedUnitSort,
} from '../api/client'
import { base64Size } from './encoding'
import { urgentQuery, type UrgentInput } from './configRollouts'
import type { ListParams, Page } from './listQuery'

function groupParam(p: ListParams): string | undefined {
  return ((p.device_group_id as string[] | undefined) ?? [])[0]
}

/** One page of managed files for DataList. */
export async function listManagedFiles(p: ListParams): Promise<Page<ManagedFile>> {
  return listPage(
    await api.GET('/api/v1/managed-files', {
      params: { query: { page: p.page, page_size: p.page_size, sort: p.sort as ManagedFileSort, q: p.q, device_group_id: groupParam(p) } },
    }),
  )
}

/** One page of managed units for DataList. */
export async function listManagedUnits(p: ListParams): Promise<Page<ManagedUnit>> {
  return listPage(
    await api.GET('/api/v1/managed-units', {
      params: { query: { page: p.page, page_size: p.page_size, sort: p.sort as ManagedUnitSort, q: p.q, device_group_id: groupParam(p) } },
    }),
  )
}

export interface FileInput {
  groupID: string | null
  path: string
  mode: string
  owner: string
  group: string
  /** The text, or the standard base64 of the uploaded bytes (encoding base64). */
  content: string
  encoding: ManagedFileContentEncoding
  /** The reactions after a change (plan M22 decision 2): the plain kinds and reload_unit:/restart_unit:<unit>. */
  triggers: string[]
  urgent?: UrgentInput
}

/** Files below this root are CA certificates the trust store takes up (plan M22 decision 42a). */
export const caRoot = '/usr/local/share/ca-certificates/paddock/'

export function belowCARoot(path: string): boolean {
  return path.trim().startsWith(caRoot)
}

/** The trigger kinds a file may name, the last two with a unit (plan M22 decision 2). */
export const triggerKinds = ['systemd_daemon_reload', 'update_ca_certificates', 'dconf_update', 'reload_unit', 'restart_unit'] as const
export type TriggerKind = (typeof triggerKinds)[number]
export const unitTriggerKinds: readonly TriggerKind[] = ['reload_unit', 'restart_unit']

/** The API's bounds: at most four triggers; text up to 64 KiB, an uploaded file up to 512 KiB. */
export const maxTriggers = 4
export const maxTextBytes = 64 * 1024
export const maxBinaryBytes = 512 * 1024

/** Whether the file needs an administrator with a step-up whatever its path (ADR 0034, plan M22 decision 42). */
export function fileIsSensitive(f: Pick<FileInput, 'path' | 'encoding' | 'triggers'>): boolean {
  return f.encoding === 'base64' || f.triggers.length > 0 || belowCARoot(f.path)
}

/** Creates (no id) or updates a managed file; null on success, otherwise the problem code. */
export async function saveManagedFile(id: string | null, f: FileInput): Promise<string | null> {
  const fields = {
    path: f.path.trim(), mode: f.mode.trim(), owner: f.owner.trim(), group: f.group.trim(), content: f.content,
    content_encoding: f.encoding, triggers: f.triggers,
  }
  const header = { 'X-Paddock-CSRF': '1' as const }
  const { error } = id
    ? await api.PATCH('/api/v1/managed-files/{id}', { params: { path: { id }, header, query: urgentQuery(f.urgent) }, body: fields })
    : await api.POST('/api/v1/managed-files', {
      params: { header, query: urgentQuery(f.urgent) }, body: { ...fields, ...(f.groupID ? { device_group_id: f.groupID } : {}) },
    })
  return error ? problemCode(error) : null
}

export async function deleteManagedFile(id: string, urgent?: UrgentInput): Promise<string | null> {
  const { error } = await api.DELETE('/api/v1/managed-files/{id}', {
    params: { path: { id }, header: { 'X-Paddock-CSRF': '1' }, query: urgentQuery(urgent) },
  })
  return error ? problemCode(error) : null
}

export interface UnitInput {
  groupID: string | null
  unit: string
  enabled: boolean
  active: boolean
  urgent?: UrgentInput
}

/** Creates (no id) or updates a managed unit; null on success, otherwise the problem code. */
export async function saveManagedUnit(id: string | null, u: UnitInput): Promise<string | null> {
  const fields = { unit: u.unit.trim(), enabled: u.enabled, active: u.active }
  const header = { 'X-Paddock-CSRF': '1' as const }
  const { error } = id
    ? await api.PATCH('/api/v1/managed-units/{id}', { params: { path: { id }, header, query: urgentQuery(u.urgent) }, body: fields })
    : await api.POST('/api/v1/managed-units', {
      params: { header, query: urgentQuery(u.urgent) }, body: { ...fields, ...(u.groupID ? { device_group_id: u.groupID } : {}) },
    })
  return error ? problemCode(error) : null
}

export async function deleteManagedUnit(id: string, urgent?: UrgentInput): Promise<string | null> {
  const { error } = await api.DELETE('/api/v1/managed-units/{id}', {
    params: { path: { id }, header: { 'X-Paddock-CSRF': '1' }, query: urgentQuery(urgent) },
  })
  return error ? problemCode(error) : null
}

/** Client-side checks mirroring the API (plan M2a decision 8); the server enforces the full path policy. */
export interface FileErrors {
  path?: 'validation.pathInvalid'
  mode?: 'validation.modeInvalid'
  owner?: 'validation.ownerInvalid'
  content?: 'validation.contentTooLarge' | 'validation.fileTooLarge' | 'validation.fileMissing'
  triggers?: 'validation.triggersTooMany' | 'validation.triggerUnitInvalid'
}

const modePattern = /^0[0-7]{3}$/
const ownerPattern = /^[a-z_][a-z0-9_-]{0,31}$/
const triggerUnitPattern = /^[a-zA-Z0-9@._:-]+\.service$/
const unitPattern = /^[a-zA-Z0-9@._-]+\.(service|timer|socket|path)$/

export function validateFile(f: FileInput): FileErrors {
  const errors: FileErrors = {}
  const path = f.path.trim()
  if (!/^\/(etc|usr\/local\/etc|opt|usr\/local\/share\/ca-certificates\/paddock)\/./.test(path) || path.includes('..')) errors.path = 'validation.pathInvalid'
  if (!modePattern.test(f.mode.trim())) errors.mode = 'validation.modeInvalid'
  if (!ownerPattern.test(f.owner.trim()) || !ownerPattern.test(f.group.trim())) errors.owner = 'validation.ownerInvalid'
  if (f.encoding === 'base64') {
    if (!f.content) errors.content = 'validation.fileMissing'
    else if (base64Size(f.content) > maxBinaryBytes) errors.content = 'validation.fileTooLarge'
  } else if (new TextEncoder().encode(f.content).length > maxTextBytes) {
    errors.content = 'validation.contentTooLarge'
  }
  if (f.triggers.length > maxTriggers) errors.triggers = 'validation.triggersTooMany'
  else if (f.triggers.some((tr) => /^(reload|restart)_unit:/.test(tr) && !triggerUnitPattern.test(tr.slice(tr.indexOf(':') + 1)))) {
    errors.triggers = 'validation.triggerUnitInvalid'
  }
  return errors
}

export function validateUnit(u: UnitInput): { unit?: 'validation.unitInvalid' } {
  return unitPattern.test(u.unit.trim()) ? {} : { unit: 'validation.unitInvalid' }
}

/** The operator roots of the managed files (ADR 0034 amendment 2026-10-16); a problem code when they cannot be read. */
export async function getOperatorRoots(): Promise<string[] | string> {
  const { data, error } = await api.GET('/api/v1/settings/managed-files')
  return data ? data.operator_roots : problemCode(error)
}

/** Replaces the operator roots (organization administrator with a step-up); null or a problem code. */
export async function setOperatorRoots(roots: string[]): Promise<string | null> {
  const { error } = await api.PUT('/api/v1/settings/managed-files', {
    params: { header: { 'X-Paddock-CSRF': '1' } }, body: { operator_roots: roots },
  })
  return error ? problemCode(error) : null
}
