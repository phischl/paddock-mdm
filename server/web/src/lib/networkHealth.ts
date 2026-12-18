/** The reasons of a held network profile that the agent reports in the message of the `network` resource (plan M22). */
export const networkHealthCodes = [
  'secret_unreadable', 'secret_invalid', 'ca_certificate_missing', 'name_conflict', 'reactivate_failed', 'record_path_refused',
] as const

export interface NetworkHealthEntry {
  /** A code the portal names, else null and `text` carries the line as reported. */
  code: (typeof networkHealthCodes)[number] | null
  /** The profile ID the code concerns, or what the agent named after the colon. */
  subject: string
  text: string
}

/**
 * Splits the message of the agent's `network` resource into its lines (`<code>: <profile id>`, one per held profile
 * or failed reactivation). A line the portal does not know stays readable as reported, because the agent's list of
 * reasons may grow.
 */
export function parseNetworkHealth(message: string): NetworkHealthEntry[] {
  const entries: NetworkHealthEntry[] = []
  for (const raw of message.split(/[;\n]+/)) {
    const text = raw.trim()
    if (!text) continue
    const m = /^([a-z_]+):\s*(.+)$/.exec(text)
    const code = m ? networkHealthCodes.find((c) => c === m[1]) : undefined
    entries.push({ code: code ?? null, subject: code && m ? m[2] : '', text })
  }
  return entries
}
