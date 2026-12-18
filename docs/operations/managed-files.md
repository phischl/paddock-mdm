# Managed files: change triggers, binary files and CA certificates

Managed files (*Configuration* → *Files*, `/api/v1/managed-files`) can carry binary content and name commands the
agent runs after the file changed (plan M22 decisions 1–14 and 70–83, ADR 0062). Both make a file **sensitive**: only
an `org_admin` with a step-up can save it, an operator gets 403 and an API token is refused.

## Binary content

`content_encoding: base64` stores the decoded bytes (at most 512 KiB; at most 32 such files per organization, 409
`limit_reached` beyond). Text files stay at 64 KiB. The agent writes the decoded bytes; `content_sha256` is over them.

## Change triggers

A file names up to four triggers from a closed list:

| Trigger | Command (120 s timeout, no shell) |
| --- | --- |
| `systemd_daemon_reload` | `systemctl daemon-reload` |
| `update_ca_certificates` | `update-ca-certificates` |
| `dconf_update` | `dconf update` |
| `reload_unit:<unit>.service` | `systemctl reload <unit>` |
| `restart_unit:<unit>.service` | `systemctl try-restart <unit>` |

A unit trigger names a `.service` that Paddock may manage; `reload_unit:ssh.service`,
`restart_unit:systemd-resolved.service` and `restart_unit:systemd-timesyncd.service` are the only exceptions.

After the files of a pass were written, the agent runs every trigger of a file that was created, changed or removed
once, in this order: daemon-reload, CA store, dconf, reloads, restarts (a unit named by both is restarted only). In
report-only mode it plans the line `trigger <trigger>` and runs nothing.

**Pending and retry.** A trigger is pending from the moment its file changed until its command exits 0; an agent
restart does not lose it, and a trigger interrupted by a restart runs again. A failed trigger marks every file that
names it `failed` with `trigger_failed: <trigger>` (attention kind `trigger_failed`) and is retried: in every apply
pass, and in drift passes after 5, 10, 20 … minutes, at most every 24 hours. A trigger stays pending while a file of the
current bundle names it. A pending trigger that no file names any more is dropped by the next **apply pass** (a new
bundle), never by a drift pass; this also holds for a pending trigger without any source, as a tampered or
hand-edited `managed.json` leaves it (plan M22 decision 76, clarified 2026-12-15).

**Removed files.** Removing a file runs its triggers too. `systemd_daemon_reload`, `update_ca_certificates` and
`dconf_update` are retried until they succeed, so a withdrawn certificate or a removed drop-in never stays in force; a
unit trigger of a removed file is dropped after ten failures in a row or when its unit no longer exists
(`trigger_dropped: …` on `file:<path>`).

## CA certificates

Files below `/usr/local/share/ca-certificates/paddock/` must be PEM certificates, named `<name>.crt` (lower case,
digits, `-`), mode `0644`, owner and group `root`. The form preselects `update_ca_certificates` for them and warns when
it is unselected; removing the last of them rebuilds the store as well. The names `net-*.crt` belong to the network
profiles ([network-profiles.md](network-profiles.md)) and cannot be managed files.

Agents older than 0.1.0-alpha.13 do not get a file with binary content, triggers or a CA path: the compile leaves it out
and records the warning `agent_too_old`.
