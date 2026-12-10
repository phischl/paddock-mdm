# 0032 — Retention and deletion
Status: Accepted (architect, 2026-10-15)

## Context

Paddock stores personal data in several places: audit events with administrator names and client addresses
(index and WORM store), login traces of employees (`device_user_seen`), the software inventory of devices that are
personal laptops, administrator accounts, escrowed secrets, backups and logs. Today only the WORM store has a
retention (`PADDOCK_AUDIT_RETENTION_DAYS`, at least 400 days, platform-wide) and only the outbox is purged
(published rows after 7 days). The concept and `docs/architecture.md` §14.4 promise per-organization retention and
automatic deletion that the code does not deliver (roadmap finding G5, auditor items AUD-07 and AUD-10/11).

GDPR Art. 5(1)(e) (storage limitation), Art. 17 (erasure) and Art. 25 (data protection by design) require a
retention schedule per data class with a legal basis, and deletion that actually runs and leaves evidence
(ISO/IEC 27001:2022 A.5.33, A.5.34, A.8.10). Two constraints shape the decision:

- **Object Lock retention can never be shortened.** Audit objects and manifests are COMPLIANCE-locked for
  `PADDOCK_AUDIT_RETENTION_DAYS`; Paddock itself never deletes audit objects; expiry is a lifecycle rule the operator
  adds once the period is final (`docs/operations/audit-bucket.md`). Every index purge must run **after**, never
  ahead of, the WORM retention, otherwise the portal hides what is still evidence.
- **`device_user_seen` is not only a convenience.** `app.SeenWindow` (365 days, plan M3a decision 10) makes a user
  who logged in on a device within that window an *affected user* of a lock on that device, because Himmelblau
  caches credentials. Purging earlier would weaken user locks. The auditor's suggestion of 90 days is therefore
  rejected; the retention is bound to the constant.

Related: ADR 0002 (RLS, scheduler role iterates organizations), ADR 0010 (audit pipeline, recording day),
ADR 0017 (object store), ADR 0030 (M8b: evidence integrity, `audit_verification_run`, role-group snapshots),
ADR 0033 (M11: safe configuration changes, `change_set.before`). Plan: `docs/plans/M10-evidence-privacy.md`.

## Options

**Where the retention lives**

- **A. Platform-wide settings only (environment variables).** + Simple, one truth. − Different organizations have
  different contractual periods; the works council of one organization cannot shorten the inventory retention of
  its own devices.
- **B. Per-organization settings for every period, including WORM.** + Matches the concept. − Per-object WORM
  retention needs per-object `PutObjectRetention` at write time and extend-only semantics in the portal; the first
  production customers do not need it yet; it doubles the surface of this milestone.
- **C. Platform-wide for evidence (WORM, index), per organization for the stores that are purely the
  organization's business (retired-device inventory, read-access recording), fixed by code where a security
  property depends on it (`device_user_seen`).** + Honest about what can be configured today; small surface;
  per-organization WORM retention stays open as a later, extend-only setting. − The concept's "retention per
  organization" is only partly true until the later step.

**Who purges**

- **A. One cron job with the platform role across all tables.** + Simple. − Bypasses RLS for organization data;
  the audit index lives in another database on another host.
- **B. The worker purges control-plane tables organization by organization through `OrgPool.InOrg`; the audit
  writer purges the audit index and the exports on the audit host.** + RLS-safe, separation of duties kept (the
  control plane never gets delete rights in the audit domain), each role already has the credentials it needs.
  − Two jobs, two metrics.
- **C. PostgreSQL-side jobs (pg_cron).** − New dependency, no audit event.

**How a purge is audited**

- **A. Not audited; counts in logs only.** − No deletion evidence (A.8.10, A.5.33 "disposed").
- **B. One audit event per purge run and store with the counts, as a system action; per device for the inventory
  of retired devices.** + Deletion evidence in the same WORM chain as everything else; per-device traceability where
  a person is affected. − The audit writer must be able to record its own events (it has no `ActionRunner`).

**Evidence export placement**

- **A. The api role builds and serves the package.** − Needs a WORM read credential and the `audit-chain`
  signing key in the control plane; signing a package with the chain key outside the audit domain weakens the
  separation of duties.
- **B. The audit writer builds and signs the package in the audit domain; the api only stores the request and
  streams the result from the audit index database.** + No new credential, no new network path, the chain key
  never leaves the audit domain, large ranges run on the audit host. − The reader role gets `INSERT` on one request
  table and the package travels through PostgreSQL in chunks.

## Decision

### 1. Retention matrix

Periods are in days unless stated; "WORM retention" is `PADDOCK_AUDIT_RETENTION_DAYS` (≥ 400). "Purge" names the
job that deletes and the audit event that proves it. "Now" means configurable per organization in this milestone.

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| WORM bucket `paddock-audit`: objects, manifests | Evidence | Audit events: actor display name, IP, step-up; usernames, hostnames; never secrets | WORM retention from recording day; Object Lock COMPLIANCE; expiry by the operator's lifecycle rule | Art. 6(1)(c) with A.5.33/A.8.15 duties, Art. 6(1)(f); Art. 17(3)(b) and (e): erasure requests are answered by **restriction**, not deletion | Never by Paddock (lifecycle rule of the operator) | Platform-wide now; per-organization extend-only **later** |
| Audit index `paddock_audit.audit_event` (monthly partitions by `occurred_at`) | Evidence (copy) | Same as WORM | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` (default = WORM retention; must be ≥ it); a partition is dropped only when **every** event in it was recorded more than that many days ago | As above | Audit writer, nightly 00:45 UTC; `retention.purged` (store `audit_index`, platform pseudo-organization) | Platform-wide |
| `paddock_audit.audit_object`, `audit_manifest`, `audit_signing_key` | Evidence metadata | Object keys, hashes, signatures; no personal data | Unlimited (the chain index) | — | None | — |
| Audit evidence exports (`audit_export`, `audit_export_chunk`) | Evidence (derived copy) | Package with events, objects, manifests; requester identity, purpose | 7 days after `ready`; failed and expired rows keep metadata (no package) for the WORM retention | Art. 6(1)(c)/(f) (A.5.28 evidence collection) | Audit writer, nightly; `retention.purged` (store `audit_exports`) | — |
| `device_user_seen` | Employee login trace | Username, device, last login | **365 days** after the last login = `app.SeenWindow`; deletion is per row | Art. 6(1)(f): lock coverage of cached credentials (plan M3a decision 10); Art. 32 | Worker, every 6 h; `retention.purged` (store `device_user_seen`, per organization, only when rows were deleted) | Fixed by code |
| Inventory of **retired** devices: `device_inventory_ref`, `installed_software`, `vulnerability_finding`, `inventory_policy_result`, and the host in Fleet | Device data of a person's laptop | Packages, CVEs, OS version, Fleet host | `retired_inventory_days` after retirement (default 30, 1–365) | Art. 6(1)(f), Art. 5(1)(c) | Worker, every 6 h; `device.inventory_purged` per device (target: the device) | **Now** (`settings.privacy`) |
| Inventory of active and quarantined devices | Device data | As above | While the device is active; replaced by every sync round ("what the host no longer reports is deleted") | Art. 6(1)(f) (A.8.8) | Sync round | — |
| Device record (`device`, `device_status`, `device_identity_key`, `bundle`, `device_event_seen`, `device_group_member`, `device_login_assignment`) | Device data | Hostname, hardware UUID, machine ID, state, applied versions | Lifetime of the organization; a retired device stays as the anchor of its audit trail | Art. 6(1)(c)/(f) | None in this milestone | — |
| Escrowed secrets (`escrow_secret`, bucket `paddock-escrow`) of retired devices | Secrets | Encrypted recovery keys, LUKS headers, admin passwords | Until a Destroy (`device.escrow_destroyed`) or until the device row is deleted | Art. 6(1)(f): data recovery of a device the organization still owns | None in this milestone (open question 1 of the plan) | — |
| `device_command`, `device_alert`, `revocation_request` and approvals, `change_set` (metadata and plan) | Operational history | Actor references, hostnames, reasons | WORM retention (they explain audit events and feed M11 revert) | Art. 6(1)(f) (A.8.9, A.8.32) | None in this milestone; follow-up ticket | — |
| `change_set.before` (M11, ADR 0033: managed file contents before a change) | Configuration history (may hold personal data of the file contents) | Full managed file contents | **90 days** after `applied_at`; then the column is set to NULL and `before_purged_at` stamped; the change set itself stays | Art. 6(1)(f) (A.8.32 revert) | Worker, every 6 h; `retention.purged` (store `change_set_before`, per organization) | Fixed by code |
| `device_bundle_report`, `device_resource_status` (M11) | Apply status per device | Resource IDs, error messages (may name local users and paths) | Current state only: replaced by the device's next report; rows of a retired device stay with the device record | Art. 6(1)(f) (A.8.9) | None (overwritten); retired devices: follow-up with the device record | — |
| `organization_role_member`, `platform_role_member` (M8b, ADR 0030: snapshots of portal role groups) | Administrator data | Account identities per role | WORM retention (the diff events reference them) | Art. 6(1)(c)/(f) (A.5.18) | None in this milestone; follow-up ticket | — |
| `device_event_dropped`, `device_event_gap` (M8b) | Evidence metadata | Device IDs, sequence ranges; no names | WORM retention | Art. 6(1)(f) | None in this milestone; follow-up ticket | — |
| `paddock_audit.audit_verification_run` (M8b) | Evidence metadata | Verification results per range; no personal data | Unlimited (part of the chain's evidence) | — | None | — |
| `action` (control-plane origin of audit events) | Evidence (origin copy) | As audit events | WORM retention | As audit events | None in this milestone; follow-up ticket | — |
| `outbox` | Transport | Audit payloads, state changes | 7 days after publication (existing) | — | Outbox relay (existing, not audited: transport only) | — |
| `read_audit_window` | Coalescing keys of read-access events | Actor ID, code, target ID, window | 48 hours | Art. 6(1)(f) | Worker, every 6 h; `retention.purged` (store `read_audit_window`) | — |
| Administrator accounts (`admin_account`), API tokens (`api_token`) | Administrator data | Name, display, role, token hash and metadata | Account: follows Authentik (synced); token: until revoked or expired, then kept as metadata for `api_token.use_denied` | Art. 6(1)(b)/(f) | None (operator removes the person in Authentik; the audit trail keeps the name) | — |
| Organization settings, profiles, groups, managed files/units | Configuration | Usernames in profiles and groups | Lifetime of the organization | Art. 6(1)(f) | None | — |
| Authentik database | Identity | Accounts, groups, sessions, Authentik events | Authentik's own settings | Operator's processing | Operator | — |
| Fleet MySQL | Device data | Hosts, software, policies; hosts of **retired** devices | Active hosts: as the inventory; retired hosts: deleted by the inventory purge (same job, same event, `fleet_host_deleted`) | Art. 6(1)(f) | Worker | — |
| RabbitMQ | Transport | Audit events in flight, device messages | Until consumed; quorum queues capped at 256 MiB; dead-letter queues until the operator acts | — | — | — |
| Valkey | Cache | Device keys, sequence numbers, step-up windows | Rebuilt from PostgreSQL; TTLs per key | — | — | — |
| Container logs (Caddy access log, `slog` of the roles) | Operational | Client IPs, hostnames, usernames in messages; never secrets | Docker `json-file` rotation: 50 MiB × 10 files per container (`x-paddock-logging` anchor, this milestone) | Art. 6(1)(f) | Docker | Operator may shorten |
| Prometheus | Metrics | No organization or person labels | 30 days (existing) | — | Prometheus | — |
| Backups (pgBackRest, OpenBao snapshots, Fleet dumps, backup bucket) | Copies of the above | Everything above except WORM | 14 full backups (14 days) plus WAL; bucket noncurrent versions and `openbao/`, `fleet/` objects 30 days (`docs/operations/restore.md`) | Art. 6(1)(c)/(f), Art. 32 | Backup lifecycle (existing) | Operator |

**Deletion lag.** A purged row survives in backups for up to 30 days (dump and version expiry) and in the audit
index copy of the event that proves its deletion. The privacy documents state this lag; it is accepted
(residual risk RR-35).

### 2. Per-organization settings

`organization_privacy_settings` (`GET`/`PUT /api/v1/settings/privacy`, section `settings.privacy` of
`paddock.yml`, audited as `settings.privacy_changed`, role `org_admin`): `retired_inventory_days` (1–365, default
30), `audit_search_recorded` (default false), `inventory_view_recorded` (default false). Everything else in the
matrix is platform-wide or fixed by code. **Per-organization WORM retention** (extend-only, per object at write
time, step-up, audited) is a later decision; `docs/architecture.md` §14.4 is amended to say so.

### 3. Purge jobs

- The **worker** runs a retention round every `PADDOCK_RETENTION_INTERVAL` (default 6 h, leader lock) that iterates
  the organizations (`OrgPool.OrganizationIDs`) and deletes inside `OrgPool.InOrg` in batches of at most 1 000 rows
  per statement: `device_user_seen` rows older than `app.SeenWindow`, `read_audit_window` rows older than 48 h, and
  the inventory of devices retired longer than `retired_inventory_days` ago (plus the host in Fleet through a new
  `ports.InventoryAdmin.DeleteHost`), and the before-states of change sets older than 90 days (`change_set.before`
  of M11, set to NULL with `before_purged_at`). Every deletion is recorded through `app.ActionRunner` with a system
  principal: `retention.purged` per organization and store when at least one row was deleted (or on failure), and
  `device.inventory_purged` per device. In development `PADDOCK_RETENTION_UNIT=seconds` counts days as seconds
  (gate speed), refused by `prod-check` like `PADDOCK_STALENESS_UNIT`.
- The **audit writer** drops index partitions nightly at 00:45 UTC through the `SECURITY DEFINER` function
  `audit_purge_partition` (owner-executed like `audit_ensure_partition`; the writer role keeps no `DELETE` on
  `audit_event`) and expires exports; it records `retention.purged` through the audit writer's own event recorder
  (`auditwriter.Recorder`, ADR 0030 / M8b), which writes one system event through the normal writer path (index and
  WORM), in the platform pseudo-organization for the index, in the organization for its exports.
- Purges never touch the WORM bucket, `audit_object`, `audit_manifest` or the revocation path.

### 4. Read-access recording (AUD-10)

Reads of sensitive views are recorded through `ActionRunner.RecordReadOnce`: the first read per actor and window
records one event, later reads in the window record nothing (`read_audit_window` claim with
`ON CONFLICT DO NOTHING` in the action transaction). Always recorded: `audit.export_requested` (step-up),
`audit.export_downloaded`. Recorded only when the organization switched it on: `audit.searched` (per actor and
clock hour; filters, never results or the search text) and `device.inventory_viewed` (per actor, device and UTC
day). Escrow reveals and header downloads stay audited as today. The default is off so that the works council
agreement, not the tool, decides whether administrators are monitored.

### 5. Evidence export (AUD-01, G6)

`POST /api/v1/audit/exports` (roles `org_admin`, `org_auditor`, step-up, audited) requests a package for a range of
**sealed recording days**; the audit writer builds it in the audit domain: the raw WORM objects and signed daily
manifests of the range, `events.jsonl` reproduced from the objects, the verifier's report for the range plus the
nightly verification runs of M8b (`audit_verification_run`, ADR 0030) that covered it, the `audit-chain` public
keys, and `export.json` signed with `audit-chain`. The package is stored in 8 MiB chunks in the audit index
database (`audit_export_chunk`), streamed by the api (`GET /api/v1/audit/exports/{id}/download`, audited) and
expires after 7 days. The offline verifier is `paddockctl audit verify-export`; it needs no Paddock access. The
`paddock_audit_reader` role receives `INSERT` on `audit_export` and `SELECT` on `audit_manifest`, `audit_object`,
`audit_signing_key`, `audit_export` and `audit_export_chunk` (all organization-scoped tables under RLS); it keeps
no `UPDATE` or `DELETE` anywhere.

### 6. Dependencies

The `cli` module adds `github.com/klauspost/compress` (v1.20.1, the version the `server` module already pins;
BSD-3-Clause/MIT/Apache-2.0, in the license allow list) for zstd decoding in the offline verifier, and the
workspace module `github.com/phischl/paddock-mdm/pkg` for the shared export types (`pkg/auditevidence`). `pkg`
keeps its import allow list (standard library and `jcs` only). No other dependency.

## Consequences

- Positive: a retention schedule with legal basis and deletion evidence exists for every store; the two purge jobs
  are RLS-safe and keep the audit domain separate; `device_user_seen` keeps the lock guarantee; the auditor obtains
  verifiable evidence without a platform operator; read access becomes auditable where a works council wants it.
- Negative: deletion lag in backups (RR-35); the reader role is no longer read-only in the strict sense (one
  insert table); exports of several gigabytes travel through PostgreSQL; purges of `action`, commands, alerts,
  change sets and escrow of retired devices are documented as "not yet" and need follow-up tickets; the concept's
  "retention per organization" is only true for the organization's own stores until per-organization WORM
  retention exists.
- Follow-ups: per-organization WORM retention (extend-only); purge of `action` and operational history after the
  WORM retention; escrow of retired devices (open question 1 of the plan); on-device self-information file
  (`/usr/share/doc/paddock/what-is-collected`, AUD-11 e); legal hold (AUD-18) would suspend the purges per
  organization. Re-evaluate when the first customer's contractual period differs from 400 days or when an
  erasure request cannot be answered by restriction.

## Amendment 2026-10-17 (ADR 0037, plan M8d) — login history and hardware facts

Two rows join the retention matrix of decision 1:

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| `device_login_event` (ADR 0037 decision 6) | Employee login history | Username, device, time of every session start | `login_history_days` (7–365, default 90) after the login; **off by default** (`login_history_enabled`); disabling deletes every row at once | Art. 6(1)(f) with the organization's works council agreement; Art. 88 | Worker, every 6 h; `retention.purged` (store `device_login_event`, per organization, only when rows were deleted); until M10's retention round exists, its own round with the same lock pattern | **Now** (`settings.login`) |
| Hardware facts in `device_inventory_ref` (ADR 0037 decision 7) | Device data (asset) | Vendor, model, serial number, CPU, memory size, disk size | As the inventory of the device: while active, and `retired_inventory_days` after retirement (same row as the inventory reference) | Art. 6(1)(f) (asset management, theft reports) | The inventory purge of retired devices (M10, `device.inventory_purged`) | With `retired_inventory_days` |

`device_user_seen` is unchanged (fixed 365 days, lock coverage). An uninstall (ADR 0037 decision 4) retires the
device; the escrowed secrets of the retired device stay as in the row "Escrowed secrets of retired devices".

## Amendment 2026-10-18 (M8f, PDK-180) — periods of the remaining control-plane tables
Decided now, implemented after the worker's retention round (plan M10, PDK-137) and the M8b tables exist; PDK-180
holds the implementation. The rows marked "follow-up ticket" in decision 1 become:

| Store | Retention | Purge (role, event) |
| --- | --- | --- |
| `action` | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `occurred_at` (never ahead of the audit index) | Worker retention round, per organization, batches of 1 000; `retention.purged` (store `action`) |
| `device_command` (finished rows: `done`, `failed`, `expired`, `cancelled`) | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `finished_at` | Worker; `retention.purged` (store `device_command`) |
| `device_alert` (cleared rows) | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `cleared_at`; open alerts never | Worker; `retention.purged` (store `device_alert`) |
| `revocation_request` with its `revocation_approval` rows (finished: `completed`, `rejected`, `cancelled`, `expired`, `failed`) | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `finished_at`; unfinished requests never | Worker; `retention.purged` (store `revocation_request`) |
| `organization_role_member`, `platform_role_member` (M8b snapshots) | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after the snapshot's `taken_at`, keeping the newest snapshot of every group | Worker; `retention.purged` (store `role_member_snapshot`) |
| `device_event_dropped`, `device_event_gap` (M8b) | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `recorded_at` | Worker; `retention.purged` (store `device_event_gap`) |

The period equals the audit index retention (≥ the WORM retention): these rows explain audit events and must not
disappear while the index still shows them. The escrow of retired devices stays open (question 1 of plan M10).

## Amendment 2026-10-29 (plan M10 refresh for alpha.7)

- Decision 1, "Deletion lag": the residual risk is **RR-94**, not RR-35 (RR-35 was taken by M8s on 2026-10-16;
  `docs/compliance/residual-risks.md` on main ends at RR-93). The evidence-export egress is RR-95 and the
  index-purge-equals-WORM-expiry risk is RR-96 (plan M10 decision 4, amendment A4).
- Decision 3, second bullet: the audit writer records `retention.purged` and its export events through **its own
  write path, `auditwriter.Writer.WriteBatch`** — the same path `auditwriter.Recorder.Record` (ADR 0030, M8b)
  uses for the chain-verification events. `Recorder` itself is specific to verification runs; the thin helper
  `RecordSelf` of plan M10 (amendment A1) builds the system event and hands it to `WriteBatch`. There is still
  exactly one write path for the writer's own events.
- Decision 3, first bullet: the `change_set.before` pass joins the worker's retention round with the M11 ticket
  that creates the column (PDK-154), not with plan M10 (plan M10 amendment A3; plan M11 amendment 2026-10-29).
  The period (90 days) and the event (`retention.purged`, store `change_set_before`) are unchanged.
- Decision 6: "the version the `server` module already pins" is binding, not the number quoted (v1.20.3 on
  2026-10-29).

## Amendment 2026-10-30 (plan M10, index purge time)

- Decision 1, row "Audit index" and decision 3: the audit writer drops index partitions nightly at **01:15 UTC**, not
  00:45 UTC. Plan M10 decision 23 schedules the purge after the seal (00:15 UTC) and the nightly chain verification
  (00:45 UTC); that later decision is binding.
  `docs/compliance/retention.md` and `docs/operations/audit-bucket.md` state 01:15 UTC.

## Amendment 2026-10-31 (architect-authorised, PDK-180)

The table of the amendment 2026-10-18 does not match the schema in six places. Decided for PDK-180:

1. **Role members are not purged.** `organization_role_member` and `platform_role_member` (migrations 00070/00071)
   hold the current baseline of every role group, one row per current member; a revoked member is already deleted by
   the sync, and the snapshot time lives in `*_role_snapshot`. Deleting rows by age would drop current members and
   make the next sync record false `admin.role_granted`. The store `role_member_snapshot` is dropped.
2. **Event gaps by `filled_at`.** `device_event_gap` rows are purged `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after
   `filled_at`; unfilled gaps are kept, like open alerts. `device_event_dropped` has no timestamp and leaves this
   ticket (follow-up ticket).
3. **`action` by `finished_at`.** Rows with status `started` (the outbox reaper's input) are never purged; rows of the
   platform pseudo-organization go through the platform pool, once per round, with their `retention.purged` event in
   the pseudo-organization.
4. **Referenced rows are skipped.** A finished `device_command` that `device_disk_conversion.command_id` or
   `abort_command_id`, or `device.uninstall_command_id` still references stays; it explains that row.
5. **Status names.** The final statuses of `device_command` are `succeeded`, `failed`, `expired` and `cancelled`
   (the table's `done` is a typo).
6. **Revocation tables are excluded.** `revocation_request` and `revocation_approval` belong to the revocation domain
   (ADR 0014); giving the worker `DELETE` on them widens that domain's writers. They leave this ticket (follow-up
   ticket that names the ADR 0014 boundary).

**Cutoff never ahead of the index, for all four stores** (`action`, `device_command`, `device_alert`,
`device_event_gap`). The index drops whole UTC months only, a month once it ended more than
`PADDOCK_AUDIT_INDEX_RETENTION_DAYS` ago, so the oldest month it may still show is the one containing
now − that period. The cutoff is the start of the UTC month containing now − that period − 7 days, and never later
than one hour before now, so a development installation that counts retention days in seconds does not delete rows
a running session still reads; the store's own period equals the index retention and no longer enters the cutoff.
The worker computes it from its own clock and the shared variable and reads nothing from the audit database (no new
boundary); every `retention.purged` event of these stores records the index retention as `index_days`. Residual:
when the index purge lags (the audit writer down, a partition kept after a lock timeout), the portal shows fewer
rows than the index shows events; the failure direction is keeping data longer, never deleting it early.
The margin is 7 days, not the 2 a late index purge and clock skew alone would need: after an outage of the audit
pipeline (the audit writer, the broker or the audit host down for days), the backlog of audit events reaches the index
late, and these late events keep their month in the index longer than the month's end plus the index retention; the
margin covers an outage of about a week. The cost: in the first seven days of a month instead of two, the cutoff stays
one month further back, so these rows are kept at most one month longer, never deleted earlier.

The worker reads the audit writer's variables `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` and `PADDOCK_AUDIT_RETENTION_DAYS`,
which the Compose files pass to both from the same `.env` values; it has no default of its own for the index
retention and refuses to start when that variable is missing or empty, not a number, below the bucket default of 400
days (`auditwriter.MinRetentionDays`) or below `PADDOCK_AUDIT_RETENTION_DAYS`, and a retention configured below the
bucket default deletes nothing. Compose passes a missing variable as an empty one instead of failing, so every other
`./paddock` command of an installation whose `.env` predates the variable keeps working; `./paddock check` reports
it. Whether the control plane's value equals the audit host's is not checked across hosts (follow-up ticket).
Migration `00080` grants the worker `DELETE` on `device_command`, `device_alert` and `device_event_gap`;
migration `00081` grants `DELETE` on `action` to the worker and the platform role, limited by restrictive policies to
finished actions and, for the platform role, to the platform pseudo-organization's. Migration `00082` makes a
finished action read-only for every runtime role with `UPDATE` on `action` (`paddock_api`, `paddock_platform`,
`paddock_relay`, `paddock_worker`, `paddock_compiler`, `paddock_revocation`): a restrictive `FOR UPDATE` policy with
`USING (status = 'started')` and `WITH CHECK (status IN ('started', 'finished'))`, so no role can move an
organization's finished action into the pseudo-organization, or rewrite its params or outcome, and then delete it.
No runtime role has `BYPASSRLS`; only the table owner `paddock_owner` does. Migration `00083` closes the started
window: a `BEFORE UPDATE` trigger rejects every change of `organization_id` for every role, except out of the platform
pseudo-organization (nil UUID), where organization creation starts its action and finishes it in the new
organization; and the restrictive policies become `TO PUBLIC` with the same expressions (`finished_immutable` for
`UPDATE`; `delete_finished`, `USING (status = 'finished')`, replaces the worker's `DELETE` policy; the platform role's
`platform_delete` stays), so a role added later with `UPDATE` or `DELETE` on `action` (M9's `paddock_notifier`) is
bound without naming it. Migration `00084` (PDK-635) replaces that trigger with `action_integrity`, which runs before
every `INSERT` and `UPDATE`, for every role. The finish time, on `started` → `finished` and on an insert as
`finished`, is `GREATEST(clock_timestamp(), LEAST(finished_at, clock_timestamp() + 5 minutes))`: no role can backdate
a finish to have the next retention round delete the row, and the application's time, which the use case and the
outbox reaper also write as the audit event's `occurred_at`, stays when the database clock lags behind it, so the row,
purged by `finished_at`, stays at least as long as the index, purged by `occurred_at`, shows its event. Only an
application clock more than five minutes ahead of the database's loses its time to the cap; within that month-boundary
window its row can go before its event, accepted. A started action is inserted without a finish time and with a
`started_at` within five minutes of the database's time (an application clock further off fails the action instead),
and `CHECK ((status = 'finished') = (finished_at IS NOT NULL))` ties the finish time to the status. On `UPDATE`, `id`,
`code`, `actor`, `source`, `correlation_id` and `started_at` never change, and every update that leaves an action
`started` is refused: a started action changes only by finishing, so no role rewrites its start time to have the
outbox reaper close it as unknown, or its target, params, error code or organization, which the reaper copies into the
event it writes. `organization_id` never changes, for every role and in every status, so an action stays in its
organization without exception; this drops the exception of `00083` out of the platform pseudo-organization, which no
code path uses: organization creation inserts its started action in the new organization already. The table owner
`paddock_owner` is out of scope: it runs the migrations only, bypasses row-level security and may disable the trigger,
and no service connects as it. Residual: a role with `UPDATE` can still finish a started action of an organization it may update,
with another outcome or params, before its use case does; the action stays in that organization with a finish time
the database bounds, so the retention round keeps it for the full period, but its use case's finish then fails and
the original outcome never reaches the outbox. And `paddock_relay` holds `DELETE` on `outbox`, so it can remove an
audit event before it is published (follow-up PDK-642). And the restrictive `DELETE` policies on `action`
(`platform_delete`, `delete_finished`) have no time bound: a finished action can be deleted before the retention cutoff.
The platform role deletes only finished actions of the pseudo-organization, and the worker is an internal role whose
only `DELETE` on `action` is the retention round (follow-up PDK-643).

## Amendment 2026-11-01 (plan M11, PDK-151) — apply history per bundle version

Architect-authorised 2026-11-01. The §1 row "device_bundle_report, device_resource_status: current state only" is
split. `device_resource_status` stays current state only: replaced by the device's next report; rows of a retired
device stay with the device record. `device_bundle_report` is the apply history of plan M11 decision 12: one row per
bundle version the server compiled for the device (a report of an unknown version is not stored). A later applied
report of the same version replaces the row, an applied report replaces a rejection of the same version whatever its
time, and a rejection never replaces an applied report. It is kept with the device record, because `bundle` rows are
never purged, and has no purge job in this milestone. Growth is bounded by the number of compiled bundle versions per device; a purge
together with superseded bundles is a follow-up. Legal basis unchanged: Art. 6(1)(f) (A.8.9).

## Amendment 2026-11-01 (plan M11, PDK-157) — before-state of an open rollout

(architect, 2026-11-01) An open (running or halted) configuration rollout pins the before-state of its change set
until it is completed or reverted: the purge of `change_set.before` after 90 days skips that change set.

## Amendment 2026-11-04 (architect, M11/M13a stores)

Authorised for the architect role on 2026-11-04 (PDK-723). Plan M11 (migrations `00090`–`00094`) and plan M13a
(`00095`–`00099`) added stores and columns the matrix of decision 1 does not name; plan M13a amendment 2026-10-31
(R5.2, R6.2) waits for this amendment. The rows state what the code does, not what the plans intended: every retention,
cascade and event below was read from the migrations, the queries and the audit registry. A purge that does not exist
is a residual risk with the ticket that will add it; this amendment invents none. "Kept while referenced" means the
rows live and die with the named parent and no job deletes them on its own. Column meanings as in decision 1.

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| `change_set` columns `reverts_change_set_id`, `rollout`, `urgent_reason`, `reason` (M11, `00091`) | Operational history | Rollout kind, the reverted change set, free-text reasons an administrator typed (may name people) | As the row "`change_set` (metadata and plan)" of decision 1: WORM retention; `reverts_change_set_id` references `change_set` without a cascade | Art. 6(1)(f) (A.8.9, A.8.32) | None: no code deletes `change_set` rows; follow-up PDK-725 (with `config_rollout`) | — |
| `change_set.before`, `before_purged_at` (M11, `00091`) | Configuration history | Full managed file contents | Unchanged: 90 days after `applied_at` (`app.ChangeSetBeforeDays`); the change set of an open rollout (running or halted) keeps it (amendment 2026-11-01) | Art. 6(1)(f) (A.8.32 revert) | Implemented: worker retention round, every 6 h, batches of 1 000, `before` set to NULL and `before_purged_at` stamped (`app.Retention.PurgeChangeSetBefore`); `retention.purged` (store `change_set_before`, per organization, only when rows were cleared) | Fixed by code |
| `organization_rollout_settings` (M11, `00092`) | Configuration | Waves, wave duration, failure threshold, canary group, `updated_by` (administrator account) | Lifetime of the organization: one row per organization, overwritten by every change; deleting the canary group sets `canary_device_group_id` to NULL (`ON DELETE SET NULL`) | Art. 6(1)(f) | None; every change is `settings.rollout_changed` | — |
| `config_rollout` (M11, `00093`) | Operational history | `started_by` (actor), `halted_reason` and `ended_reason` (free text), waves, wave times, status | Kept while referenced: parent `change_set` (`change_set_id`, unique, no cascade); `bundle.config_rollout_id` points at it with `ON DELETE SET NULL` as a safety net only, because no code deletes a rollout. Lives and dies with its change set: WORM retention | Art. 6(1)(f) (A.8.9, A.8.32) | None; the transitions are proven by `config_rollout.advanced`, `config_rollout.halted`, `config_rollout.resumed`, `config_rollout.completed` and by `config.applied` / `config.reverted` with `rollout_id`; follow-up PDK-725 (with `change_set`) | — |
| `bundle.config_rollout_id` (M11, `00093`) | Device data | Which rollout a compiled bundle belongs to; no personal data | As the `bundle` row (device record: lifetime of the organization) | Art. 6(1)(c)/(f) | None | — |
| `device.enrollment_method`, `config_mode`, `config_mode_changed_at` (M11, `00094`) | Device data | How the device enrolled and whether its configuration is enforced or report-only; no personal data | As the `device` row (device record) | Art. 6(1)(c)/(f) | None; `device.enrolled` records `enrollment_method` and `config_mode`, `device.enforcement_enabled` the switch to enforce | — |
| `device_bundle_report`, `device_resource_status` (M11, `00090`) | Apply status per device | As decision 1 | Unchanged: decision 1 and amendment 2026-11-01 (PDK-151). `device_resource_status`: a device's report deletes the rows of resources that left the bundle and upserts the rest (rows of a newer report stay); `device_bundle_report`: one row per bundle version the server compiled, kept with the `bundle` row | Art. 6(1)(f) (A.8.9) | None (overwritten or kept with the device record). Residual risk: the history of superseded bundle versions grows without bound, PDK-673 (existing) | — |
| `software_source` (M13a, `00095`) | Configuration | Repository URIs, the vendor's public signing key and its fingerprint, `created_by` (administrator account); no data of employees | Until an administrator deletes it; the deletion is refused with `in_use` while a catalog entry references the source (`ON DELETE RESTRICT`) | Art. 6(1)(f) | The administrator (step-up); `software_source.deleted` | — |
| `software_catalog_entry` with `icon` (M13a, `00096`) | Configuration | Application name, description, package names, icon (≤ 64 KiB), `created_by` | Until an administrator deletes it; the deletion cascades to the entry's `software_assignment` rows and to its `device_software_status` rows on every device | Art. 6(1)(f) | The administrator; `software_catalog_entry.deleted` (param `assignment_count`; the cascaded status rows are not counted). A replaced or removed icon is `software_catalog_entry.updated` (`fields` names `icon`) | — |
| `software_assignment` (M13a, `00096`) | Configuration | Intent, update rule, version, free-text `reason`, `created_by` | Kept while referenced: parent `software_catalog_entry` and, for a group assignment, parent `device_group` (both `ON DELETE CASCADE`); otherwise until an administrator deletes it | Art. 6(1)(f) | The administrator: `software_assignment.deleted`; with its entry: `software_catalog_entry.deleted`; with its group: `device_group.deleted` (the event does not count the assignments) | — |
| `device_software_status` (M13a, `00098`) | Device data of a person's laptop (as the inventory) | Per device and catalog entry: package name, intent, state, installed version, reason, error text (≤ 200 characters, may name paths), `reported_at` | Current state only while the device is active: the next check-in that carries items deletes the rows of entries it no longer names and upserts the rest (rows a newer report wrote stay). Kept while referenced: parent `software_catalog_entry` (`ON DELETE CASCADE`) and parent `device` (no cascade; device rows are never deleted). **Rows of a retired device freeze**: the ingest ignores a device that is not active, and the retired-inventory purge deletes `installed_software`, `vulnerability_finding`, `inventory_policy_result` and `device_inventory_ref` only | Art. 6(1)(f), Art. 5(1)(c) | None of its own; with the entry: `software_catalog_entry.deleted`. **Residual risk**: the software status of a retired device outlives `retired_inventory_days`; PDK-724 adds the table to the retired-inventory purge (`device.inventory_purged`) | — (PDK-724: with `retired_inventory_days`) |
| `device_status.software_digest` (`00098`), `software_truncated` (`00099`) (M13a) | Device data | Digest of the last stored software report and whether it left items out; no personal data | As the `device_status` row (device record); replaced by every check-in that changes them | Art. 6(1)(c)/(f) | None | — |
| `device.compiled_arch`, `compiled_os_id`, `compiled_os_version_id` (M13a, `00097`) | Device data | Architecture and os-release the device's last compile saw; no personal data | As the `device` row (device record); the compiler overwrites them with every recompile that saw other values | Art. 6(1)(c)/(f) | None | — |
| `device.os_release` (since `00003`; refreshed on check-in by M13a, PDK-695) | Device data | Distribution `id` and `version_id` as last reported; `pretty_name` and `version_codename` of the enrollment are dropped at the first refresh; no personal data | As the `device` row (device record): the current value only; the check-in of an active device replaces it | Art. 6(1)(c)/(f) | None; every change is `device.os_release_changed` (old and new values), so the history lives in the audit trail under the WORM retention | — |

**Cascades.** Three deletions remove rows of other stores through foreign keys, and the proving event is the parent's:
deleting a catalog entry removes its assignments (counted in `software_catalog_entry.deleted` as `assignment_count`)
and its `device_software_status` rows on every device (not counted); deleting a device group removes the group's
assignments (`device_group.deleted` carries the group's name only) and clears the canary group of the rollout settings
and of every rollout that named it; deleting a software source is refused while an entry uses it. No cascade reaches
`change_set`, `config_rollout`, `bundle` or the device record.

**Residual risks and follow-ups.** No job purges the following; nothing here invents one:

- PDK-724 — `device_software_status` of retired devices stays after `retired_inventory_days`, frozen at the last
  report before retirement. Decided: it joins the retired-inventory purge of decision 3 (same job, same event
  `device.inventory_purged`, a new count parameter); PDK-724 also checks whether `device_resource_status` of retired
  devices, "with the device record" in decision 1, joins the same pass.
- PDK-725 — `change_set` (metadata, plan and the M11 columns) and `config_rollout` have no purge. Decision 1 named a
  follow-up ticket for `change_set`; amendment 2026-10-18 left it out. The period is the audit index retention after
  `applied_at` with the cutoff rule of amendment 2026-10-31, never a change set that an open rollout, a later change
  set (`reverts_change_set_id`) or a `bundle` still references; the rollout goes with its change set. PDK-725 decides
  the details with the architect.
- PDK-673 (existing) — `device_bundle_report` with superseded `bundle` rows (amendment 2026-11-01).
- PDK-726 — the description of `retention.purged` in the audit registry (`server/internal/domain/audit/codes.go`,
  rendered into `docs/compliance/audit-codes.md`) does not list the store `change_set_before` the worker emits. The
  event is recorded and valid; the registry text is incomplete.

`docs/compliance/retention.md` carries the rows above; `docs/compliance/privacy.md` already describes the software
status (plan M13a amendment 2026-10-31, PDK-414).

## Amendment 2026-11-06 (plan M12, PDK-756) — diagnostics bundles

Authorised by the plan M12 §7 for the architect role. Plan M12 (ADR 0048) adds the store `device_diagnostics` (migration
`00103`) and an object per bundle in the escrow bucket. The row states what the code does; column meanings as in
decision 1.

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| `device_diagnostics` (M12, `00103`; the object in the escrow bucket) | Device data of a person's laptop | Metadata per request: who asked (`requested_by`), when, the reason text, the device, the state, size and SHA-256 of the sealed bundle, file count, truncated entries, sessions notified, download count and last download time. The bundle itself (Paddock's own logs and configuration, which name users, RR-108) is an encrypted object whose key material is in the row | The object, its key material (`nonce`, `wrapped_dek`) and `object_key` go **7 days after `stored_at`**; a bundle that failed or expired unstored loses them at its `expires_at` (the upload window), a purged one at once (the object once more when its upload window ends). The row stays until the audit index retention has passed since `requested_at` and its object is gone, then the worker deletes it | Art. 6(1)(f), Art. 5(1)(c) | Worker (retention round); `retention.purged`, store `device_diagnostics`, once for the objects (`cutoff`) and once for the rows (`index_days`); an administrator's early purge is `device.diagnostics_purged` | 7 days fixed; the row follows `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` |

The object holds Paddock's own logs and managed configuration of one device and names its users (residual risk RR-108);
the audit trail and the WORM store hold only its SHA-256. The 7 days of the bundle are fixed by ADR 0048 decision 5,
not configurable per organization. `docs/compliance/retention.md` carries the row; `docs/compliance/privacy.md` describes
the bundle.

## Amendment 2026-11-06 (plan M15, PDK-739) — platform backup and recovery

Authorised by the plan M15 §7 for the architect role. Plan M15 (ADR 0046, migrations `00100`, `00108`) adds platform
data without an organization column and moves the backups from one S3 bucket to the local set `backup-repo` and the
targets a platform administrator configures. The rows state what the code does. `backup_run` and `backup_restore_plan`
are operational evidence with the retention class of 400 days; **no job deletes them yet** (the follow-up is the
purge by the backup role with `retention.purged` and the store names `backup_run` and `backup_restore_plan`), which is
the residual risk RR-125. Column meanings as in decision 1.

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| `backup_run` (M15, `00100`) | Operational evidence | Kind, the label an administrator typed (at most 64 characters, may name people), who requested it (administrator or host operator), times, bytes, error class, per target the ID and result; never a key or credential | 400 days (operational evidence); the row is kept until the purge exists | Art. 6(1)(f), Art. 32 (A.8.13) | Planned: backup role, `retention.purged` store `backup_run`; none today (RR-125). Every run is also an audit event (`platform.backup_completed`, `platform.backup_failed`) | — |
| `backup_restore_plan` (M15, `00100`, `00108`) | Operational evidence | Kind, source, point in time, components, the approving administrator, state, expiry, the host's failed step as free text, `abandoned by <administrator>` | 400 days (operational evidence); the row is kept until the purge exists | Art. 6(1)(f), Art. 32 | Planned: backup role, `retention.purged` store `backup_restore_plan`; none today (RR-125). Every planning, start, end, cancellation and abandonment is also an audit event (`platform.restore_*`) | — |
| `backup_target_status` (M15, `00100`) | State | Per target and kind the last success, last error class and bytes; no personal data | Lifetime of the target: removed with it (`ON DELETE CASCADE`); overwritten by every mirror | Art. 6(1)(f) | None (state) | — |
| `backup_key`, `backup_target`, `backup_schedule` (M15, `00100`) | State | The Transit-encrypted key and its challenge hash (never the key), the targets' settings and Transit-encrypted credentials, the schedule, the names of the administrators who changed them | Lifetime of the installation: a retired key is never deleted (a set made with it stays readable); a deleted target's row stays (`deleted_at`) until `./paddock backup-target apply` removed its volume and then deletes it | Art. 6(1)(f), Art. 32 | None (state); `./paddock backup-target apply` removes deleted targets | Schedule (`PUT /api/platform/v1/backup/schedule`) |
| The backup set (`backup-repo` and every target, replacing the row "Backups" of decision 1) | Copies of the above and of the escrowed LUKS headers | Everything above except WORM | `retention_full` full backups (default 14) plus the WAL they need; OpenBao snapshots and Fleet dumps `openbao_keep_days` and `fleet_keep_days` (default 30, 7–365); escrowed headers until a recorded Destroy and the retention window after it; a retired key's repository until its retention has passed (`docs/operations/backup.md`) | Art. 6(1)(c)/(f), Art. 32 | Backup role (local expire and the mirror's rules, `docs/operations/backup.md`); pgBackRest | Schedule: all four periods |

**Deletion lag.** The sentence of decision 1 stands with the new periods: a row that a retention purge deletes survives
in the backup set until the full backups, snapshots and dumps that hold it have expired (up to 30 days with the
defaults, longer with a longer schedule), and a restore brings it back until the next purge run (residual risk RR-94).

## Amendment 2026-11-17 (ADR 0057, PDK-1123) — Fleet host of a retired device

The host in Fleet of a retired device is removed by the next inventory round (`device.inventory_host_removed`, reason
`retired`), not at the end of `retired_inventory_days`. Paddock's copy of the inventory keeps the retention period
above. The inventory purge then finds the host deleted. Retirement is final: a retired device cannot become active
again, and a machine that enrolls again becomes a new device with a new host.

## Amendment 2026-12-09 (plan M20, ADR 0058 and ADR 0059, PDK-1173) — device lifecycle stores

Authorised by the plan M20 §6.6 for the architect role (decision 34, decision 36, §3.5 decision 28). Plan M20 adds three
organization-scoped stores. The rows state what the code does. Column meanings as in decision 1.

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| `user_offboarding` (M20, the record of an offboarded user) | Operational evidence | User name, the reason an administrator typed (may name people), who requested it, per step the outcome, detail and count | **400 days** after `finished_at` (`app.UserOffboardingDays`); a running record is never purged, and one still running 60 minutes after its start is closed first as `completed_with_errors` | Art. 6(1)(f) (A.5.18, A.6.5) | Worker (retention round, every 6 h), per organization, batches of 1 000; `retention.purged` (store `user_offboarding`, only when rows were deleted); an interrupted run is closed with `user.offboarding_completed` (actor: the system) | Fixed by code |
| `device_handover` (M20, the record of a hand-over with its checklist) | Operational evidence | User names of the previous and the new owners, the reason, who handed over, the checklist | As the device record: the row follows its device (`ON DELETE CASCADE`); no code deletes a device, so it stays for the lifetime of the organization and goes with it | Art. 6(1)(f) (A.5.9, A.7.14) | None | — |
| `device_release_file` (M20, the signed uninstall command of a release file) | Operational record | The signed command of one device, the number of downloads and the last download; no personal data | Until its command is no longer open (finished, expired, cancelled or withdrawn); it also goes with the command row | Art. 6(1)(f) | Worker command round, every 60 s (logged, not audited as retention) | Fixed by code |

The 400 days of `user_offboarding` are plan M20 decision 28; the audit events the record is built from outlive it in
the WORM store. The hand-over record is not purged because it
answers who had a device at which time, and a retired device stays as the anchor of its audit trail. The reboot policy
(`organization_reboot_settings`, `device_group_reboot_policy`, ADR 0058) is configuration without personal data and
follows the lifetime of the organization. `docs/compliance/retention.md` carries the rows; `docs/compliance/privacy.md`
describes the data.

## Amendment 2026-12-09 (plan M21, PDK-1182) — compliance snapshots and change requests

Plan M21 (ADR 0060, ADR 0061; migrations `00180` and `00183`) adds two organization stores with a retention period. The
rows state what the code does; column meanings as in decision 1. Both are purged by the retention round (every 6 hours,
per organization, batches of 1 000) and record `retention.purged` only when rows were deleted; both are registered in
`offboarding_table`, so an organization's deletion removes them (ADR 0052).

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| `compliance_snapshot` | Evidence (aggregates) | Counts per UTC day (devices, checks, findings, role members, API tokens), the SHA-256 of their canonical JSON and the ID of the sealing audit event; no device, hostname, user name or serial number | **1095 days** after the snapshot's day (`app.ComplianceSnapshotRetentionDays`); the row is never updated | Art. 6(1)(f) (A.5.35, A.5.36: the state on a past day); no personal data | Worker, `retention.purged` (store `compliance_snapshot`) | No |
| `change_request` | Operational history | Operation, path parameters, the stored request body (a managed file's full content included; never a secret), reason and change reference (free text), requester and decider (account reference, display name), decision reason, state, result code, executed event ID | **400 days** after the decision (`changerequest.RetentionDays`); a request that is still `requested` is never deleted | Art. 6(1)(f) (A.8.32, A.5.3) | Worker, `retention.purged` (store `change_request`) | No |

The 1095 days of the snapshot are not tied to the audit index or the WORM retention: the snapshot is the organization's
own history of its numbers, and the audit event that seals it (`compliance.snapshot_recorded`) stays for the WORM
retention, so a snapshot older than 1095 days is gone from the portal while its hash is still provable from the audit
chain. A change request is kept 400 days, the least a WORM retention can be, because the audit events (`change_request.*` and the
executed change's own event, which name the request and its requester) are the evidence; the row is a convenience for the
portal. The stored body is the one thing the row holds that the events do not (they carry its SHA-256 only), which is why
no operation whose body carries a secret is requestable (ADR 0061 decision 5).

**Deletion lag.** As for every row in decision 1: a deleted row survives in the backup set until the backups that hold it
have expired, and a restore brings it back until the next purge run (residual risk RR-94).
