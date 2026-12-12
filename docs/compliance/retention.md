# Retention schedule

How long Paddock keeps each store, on which legal basis, and which job deletes it with which evidence (ADR 0032
decision 1 and its amendments 2026-10-17, 2026-10-18, 2026-10-31, 2026-11-01, 2026-11-04 and 2026-12-09; plan M10). The schedule answers GDPR Art. 5(1)(e) (storage
limitation) and ISO/IEC 27001:2022 A.5.33, A.5.34 and A.8.10 ([iso27001-mapping.md](iso27001-mapping.md)). What
Paddock collects in the first place: [privacy.md](privacy.md).

## Retention matrix

Periods are in days unless stated; "WORM retention" is `PADDOCK_AUDIT_RETENTION_DAYS` (≥ 400). "Purge" names the
job that deletes and the audit event that proves it. "Now" means configurable per organization in this milestone.

| Store | Data class | Content (personal data) | Retention | Legal basis (GDPR) | Purge (role, event) | Configurable |
| --- | --- | --- | --- | --- | --- | --- |
| WORM bucket `paddock-audit`: objects, manifests | Evidence | Audit events: actor display name, IP, step-up; usernames, hostnames; never secrets | WORM retention from recording day; Object Lock COMPLIANCE; expiry by the operator's lifecycle rule | Art. 6(1)(c) with A.5.33/A.8.15 duties, Art. 6(1)(f); Art. 17(3)(b) and (e): erasure requests are answered by **restriction**, not deletion | Never by Paddock (lifecycle rule of the operator) | Platform-wide now; per-organization extend-only **later** |
| Audit index `paddock_audit.audit_event` (monthly partitions by `occurred_at`) | Evidence (copy) | Same as WORM | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` (default = WORM retention; must be ≥ it); a partition is dropped only when **every** event in it was recorded more than that many days ago | As above | Audit writer, nightly 01:15 UTC; `retention.purged` (store `audit_index`, platform pseudo-organization) | Platform-wide |
| `paddock_audit.audit_object`, `audit_manifest`, `audit_signing_key` | Evidence metadata | Object keys, hashes, signatures; no personal data | Unlimited (the chain index) | — | None | — |
| Audit evidence exports (`audit_export`, `audit_export_chunk`) | Evidence (derived copy) | Package with events, objects, manifests; requester identity, purpose | 7 days after `ready`; failed and expired rows keep metadata (no package) for the WORM retention | Art. 6(1)(c)/(f) (A.5.28 evidence collection) | Audit writer, nightly; `retention.purged` (store `audit_exports`) | — |
| `device_user_seen` | Employee login trace | Username, device, last login | **365 days** after the last login = `app.SeenWindow`; deletion is per row | Art. 6(1)(f): lock coverage of cached credentials (plan M3a decision 10); Art. 32 | Worker, every 6 h; `retention.purged` (store `device_user_seen`, per organization, only when rows were deleted) | Fixed by code |
| `device_login_event` (ADR 0037 decision 6) | Employee login history | Username, device, time of every session start | `login_history_days` (7–365, default 90) after the login; **off by default** (`login_history_enabled`); disabling deletes every row at once | Art. 6(1)(f) with the organization's works council agreement; Art. 88 | Worker, every 6 h; `retention.purged` (store `device_login_event`, per organization, only when rows were deleted); until M10's retention round exists, its own round with the same lock pattern | **Now** (`settings.login`) |
| Inventory of **retired** devices: `device_inventory_ref`, `installed_software`, `vulnerability_finding`, `inventory_policy_result`, and the host in Fleet | Device data of a person's laptop | Packages, CVEs, OS version, Fleet host | `retired_inventory_days` after retirement (default 30, 1–365) | Art. 6(1)(f), Art. 5(1)(c) | Worker, every 6 h; `device.inventory_purged` per device (target: the device) | **Now** (`settings.privacy`) |
| Hardware facts in `device_inventory_ref` (ADR 0037 decision 7) | Device data (asset) | Vendor, model, serial number, CPU, memory size, disk size | As the inventory of the device: while active, and `retired_inventory_days` after retirement (same row as the inventory reference) | Art. 6(1)(f) (asset management, theft reports) | The inventory purge of retired devices (M10, `device.inventory_purged`) | With `retired_inventory_days` |
| Inventory of active and quarantined devices | Device data | As above | While the device is active; replaced by every sync round ("what the host no longer reports is deleted") | Art. 6(1)(f) (A.8.8) | Sync round | — |
| Device record (`device`, `device_status`, `device_identity_key`, `bundle`, `device_event_seen`, `device_group_member`, `device_login_assignment`, `escrow_refusal` — refused escrow IDs without key material, PDK-794) | Device data | Hostname, hardware UUID, machine ID, state, applied versions | Lifetime of the organization; a retired device stays as the anchor of its audit trail | Art. 6(1)(c)/(f) | None in this milestone | — |
| Escrowed secrets (`escrow_secret`, bucket `paddock-escrow`) of retired devices | Secrets | Encrypted recovery keys, LUKS headers, admin passwords | Until a Destroy (`device.escrow_destroyed`) or until the device row is deleted | Art. 6(1)(f): data recovery of a device the organization still owns | None in this milestone (open question 1 of the plan) | — |
| `device_command` (finished rows: `succeeded`, `failed`, `expired`, `cancelled`) | Operational history | Actor references, hostnames, reasons | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `finished_at`; unfinished commands never; a command a disk conversion or a device's uninstall still references stays with that row | Art. 6(1)(f) (A.8.9, A.8.32) | Worker, every 6 h, per organization, batches of 1 000; `retention.purged` (store `device_command`, only when rows were deleted) | — |
| `user_offboarding` (M20, ADR 0059: the record of an offboarded user) | Operational evidence | User name, the reason an administrator typed (may name people), who requested it, per step the outcome, detail and count | **400 days** after `finished_at` (`app.UserOffboardingDays`); a running record is never purged, and one still running 60 minutes after its start is closed first as `completed_with_errors` (its unfinished steps `failed` with `interrupted`) | Art. 6(1)(f) (A.5.18, A.6.5) | Worker, every 6 h, per organization, batches of 1 000; `retention.purged` (store `user_offboarding`, only when rows were deleted). The closing of an interrupted run is `user.offboarding_completed` (actor: the system, `interrupted: true`) | Fixed by code |
| `device_handover` (M20, ADR 0059: the record of a device hand-over with its checklist) | Operational evidence | User names of the previous and the new owners, the reason, who handed over, the two flags, the checklist | As the device record (the row follows its device, `ON DELETE CASCADE`; no code deletes a device, so in practice the lifetime of the organization); it is deleted with the organization | Art. 6(1)(f) (A.5.9, A.7.14) | None; the changes are `device.handed_over` and `device.handover_checklist_changed` | — |
| `device_release_file` (M20, ADR 0059: the signed uninstall command of a release file) | Operational record | The signed command of one device (a bearer instruction, no personal data), the number of downloads and the last download | Until its command is no longer open: finished, expired, cancelled or withdrawn (at most the command's 7 days plus one round of 60 s); it also goes with the command row | Art. 6(1)(f) | Worker command round, every 60 s (logged, not audited as retention); every download is `device.release_file_downloaded` | Fixed by code |
| `device_alert` (cleared rows) | Operational history | Actor references, hostnames, reasons | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `cleared_at`; open alerts never | Art. 6(1)(f) (A.8.9, A.8.32) | Worker, every 6 h, per organization, batches of 1 000; `retention.purged` (store `device_alert`, only when rows were deleted) | — |
| `revocation_request` with its `revocation_approval` rows | Operational history | Actor references, hostnames, reasons | Lifetime of the organization (revocation domain, ADR 0014; ADR 0032 amendment 2026-10-31) | Art. 6(1)(f) (A.8.9, A.8.32) | None yet; follow-up ticket | — |
| `change_set` (metadata and plan; since M11 also `rollout`, `urgent_reason`, `reason`, `reverts_change_set_id`) | Operational history | Actor references, hostnames, free-text reasons (may name people), rollout kind, the reverted change set | WORM retention (they explain audit events and feed M11 revert) | Art. 6(1)(f) (A.8.9, A.8.32) | None (no code deletes change sets); follow-up PDK-725 (ADR 0032 amendment 2026-11-04) | — |
| `change_set.before` (M11, ADR 0033: managed file contents before a change) | Configuration history (may hold personal data of the file contents) | Full managed file contents | **90 days** after `applied_at`; then the column is set to NULL and `before_purged_at` stamped; the change set itself stays; the change set of an open rollout (running or halted) keeps it until the rollout is completed or reverted (ADR 0032 amendment 2026-11-01) | Art. 6(1)(f) (A.8.32 revert) | Worker, every 6 h, batches of 1 000; `retention.purged` (store `change_set_before`, per organization, only when rows were cleared) | Fixed by code |
| `device_resource_status` (M11) | Apply status per device | Resource IDs, error messages (may name local users and paths) | Current state only: replaced by the device's next report; rows of a retired device stay with the device record | Art. 6(1)(f) (A.8.9) | None (overwritten); retired devices: follow-up with the device record | — |
| `device_bundle_report` (M11) | Apply history per device | Outcome, mode, change and error counts, rejection reason per bundle version | One row per bundle version the server compiled for the device, kept as long as that `bundle` row (device record); a later report of the same version replaces it | Art. 6(1)(f) (A.8.9) | None in this milestone; follows the device record; residual risk: the history of superseded bundles, follow-up PDK-673 | — |
| `organization_rollout_settings` (M11) | Configuration | Waves, wave duration, failure threshold, canary group, who last changed it | Lifetime of the organization: one row per organization, overwritten by every change; deleting the canary group clears the reference | Art. 6(1)(f) | None; every change is `settings.rollout_changed` | — |
| `config_rollout` (M11: staged configuration rollouts) | Operational history | Who started it, the halt and end reasons (free text), waves, wave times, status | Kept while referenced: it lives and dies with its `change_set` (one rollout per staged change set; no code deletes a rollout; a `bundle` that names it keeps only a reference) | Art. 6(1)(f) (A.8.9, A.8.32) | None; the transitions are proven by `config_rollout.advanced`, `config_rollout.halted`, `config_rollout.resumed`, `config_rollout.completed` and by `config.applied` / `config.reverted` with `rollout_id`; follow-up PDK-725 with `change_set` | — |
| `bundle.config_rollout_id` (M11) | Device data | Which rollout a compiled bundle belongs to; no personal data | As the `bundle` row (device record: lifetime of the organization) | Art. 6(1)(c)/(f) | None | — |
| `device.enrollment_method`, `config_mode`, `config_mode_changed_at` (M11) | Device data | How the device enrolled and whether its configuration is enforced or report-only; no personal data | As the `device` row (device record) | Art. 6(1)(c)/(f) | None; `device.enrolled` records `enrollment_method` and `config_mode`, `device.enforcement_enabled` the switch to enforce | — |
| `device_status.software_digest`, `software_truncated` (M13a) | Device data | Digest of the last stored software report and whether it left items out; no personal data | As the `device_status` row (device record); replaced by every check-in that changes them | Art. 6(1)(c)/(f) | None | — |
| `device.compiled_arch`, `compiled_os_id`, `compiled_os_version_id` (M13a) | Device data | Architecture and os-release the device's last compile saw; no personal data | As the `device` row (device record); the compiler overwrites them with every recompile that saw other values | Art. 6(1)(c)/(f) | None | — |
| `device.os_release` (refreshed on check-in since M13a) | Device data | Distribution `id` and `version_id` as last reported; no personal data | As the device record: the current value only; an active device's check-in replaces it | Art. 6(1)(c)/(f) | None; every change is `device.os_release_changed` (old and new values), so the history lives in the audit trail | — |
| `software_source` (M13a) | Configuration | Repository URIs, the vendor's public signing key and fingerprint, who created it; no data of employees | Until an administrator deletes it; refused with `in_use` while a catalog entry references the source | Art. 6(1)(f) | The administrator (step-up); `software_source.deleted` | — |
| `software_catalog_entry` with its icon (M13a) | Configuration | Application name, description, package names, icon (≤ 64 KiB), who created it | Until an administrator deletes it; the deletion removes the entry's assignments and its `device_software_status` rows on every device | Art. 6(1)(f) | The administrator; `software_catalog_entry.deleted` (`assignment_count`; the removed status rows are not counted); a replaced or removed icon is `software_catalog_entry.updated` | — |
| `software_assignment` (M13a) | Configuration | Intent, update rule, version, free-text reason, who created it | Kept while referenced: it goes with its catalog entry and, for a group assignment, with its device group; otherwise until an administrator deletes it | Art. 6(1)(f) | The administrator: `software_assignment.deleted`; with the entry: `software_catalog_entry.deleted`; with the group: `device_group.deleted` (the event does not count the assignments) | — |
| `device_software_status` (M13a: what a device reports about its managed applications) | Device data of a person's laptop (as the inventory) | Per device and catalog entry: package name, intent, state, installed version, reason, error text (may name paths), report time | Current state only while the device is active: the next check-in that carries items deletes the rows of entries it no longer names and replaces the rest. Goes with its catalog entry. **Rows of a retired device freeze**: the check-in of a retired device is ignored and the retired-inventory purge does not touch this table | Art. 6(1)(f), Art. 5(1)(c) | None of its own; with the entry: `software_catalog_entry.deleted`. Residual risk: the status of retired devices outlives `retired_inventory_days`; follow-up PDK-724 adds it to the retired-inventory purge (`device.inventory_purged`) | — (PDK-724: with `retired_inventory_days`) |
| `device_diagnostics` (M12, `00103`; the object in the escrow bucket) | Device data of a person's laptop | Metadata per request: who asked (`requested_by`), when, the reason text, the device, the state, size and SHA-256 of the sealed bundle, file count, truncated entries, sessions notified, download count and last download time. The bundle itself (Paddock's own logs and configuration, which name users, RR-108) is an encrypted object whose key material is in the row | The object, its key material (`nonce`, `wrapped_dek`) and `object_key` go **7 days after `stored_at`**; a bundle that failed or expired unstored loses them at its `expires_at` (the upload window), a purged one at once (the object once more when its upload window ends). The row stays until the audit index retention has passed since `requested_at` and its object is gone, then the worker deletes it | Art. 6(1)(f), Art. 5(1)(c) | Worker (retention round); `retention.purged`, store `device_diagnostics`, once for the objects (`cutoff`) and once for the rows (`index_days`); an administrator's early purge is `device.diagnostics_purged` | 7 days fixed; the row follows `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` |
| `organization_role_member`, `platform_role_member` (M8b, ADR 0030: current members of portal role groups) | Administrator data | Account identities per role | Current state only: a revoked member is deleted by the identity sync (ADR 0032 amendment 2026-10-31) | Art. 6(1)(c)/(f) (A.5.18) | Identity sync (`admin.role_revoked`) | — |
| `device_event_gap` (M8b) | Evidence metadata | Device IDs, sequence ranges; no names | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `filled_at`; unfilled gaps never | Art. 6(1)(f) | Worker, every 6 h, per organization, batches of 1 000; `retention.purged` (store `device_event_gap`, only when rows were deleted) | — |
| `device_event_dropped` (M8b) | Evidence metadata | Device IDs, sequence ranges; no names | Lifetime of the device (no timestamp; ADR 0032 amendment 2026-10-31) | Art. 6(1)(f) | None yet; follow-up ticket | — |
| `paddock_audit.audit_verification_run` (M8b) | Evidence metadata | Verification results per range; no personal data | Unlimited (part of the chain's evidence) | — | None | — |
| `finding` (M9: tamper events and attention conditions with their triage) | Operational history | Device ID, code, subject (file, group, volume or unit names), the assignee (account reference), the closing reason and external reference (free text), who closed it | Lifetime of the organization; planned: `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `closed_at` (tamper) or `cleared_at` (attention), open findings never | Art. 6(1)(f) (A.5.25, A.5.26, A.8.16) | Worker retention round (follow-up PDK-612); until then none | — |
| `notification_destination`, `notification_destination_state` (M9) | Configuration | Name, recipients (e-mail addresses), who created it, the webhook URL and signing secret encrypted (Transit), delivery state | Until an administrator deletes the destination (`notification.destination_deleted`; state and deliveries go with it) | Art. 6(1)(f) (A.8.16) | The administrator, in the portal or API | — |
| `notification_delivery`, `notification_delivery_event` (M9) | Operational history | Delivery kind, time, attempts, error class, event IDs and commit sequences of the forwarded events; no event content; the display name of the administrator who requested a test | Until the destination is deleted; planned: `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `delivered_at` | Art. 6(1)(f) (A.8.15, A.8.16) | Worker retention round (follow-up PDK-612); until then none | — |
| `notification_pseudonym_key` (M9) | Key material | The organization's pseudonym key, wrapped by OpenBao Transit | Lifetime of the organization: an older pseudonym stays resolvable only while the key exists | Art. 6(1)(f), Art. 32 (pseudonymization) | None | — |
| `notification_pseudonym_lookup` (M9) | Transient request | The pseudonym asked for, the requesting administrator, and the user name once resolved | 10 minutes: a read deletes the resolved row at once, the notifier deletes every row older than 10 minutes in each round | Art. 6(1)(f) | Notifier, every round (not audited: transport) | — |
| `vulnerability_summary` (M9: claim rows of the daily critical summary) | Operational record | Organization, UTC day and the summary's time window; no personal data | Lifetime of the organization; planned: `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `day` | Art. 6(1)(f) | Worker retention round (follow-up PDK-612); until then none | — |
| `compliance_snapshot` (M21, PDK-1177: the daily compliance numbers of an organization) | Evidence (aggregates) | Counts of devices, checks, findings, role members and API tokens per UTC day, the SHA-256 of their canonical JSON and the ID of the sealing `compliance.snapshot_recorded` event; no device, hostname, user name or serial number | **1095 days** after the snapshot's day; never updated | Art. 6(1)(f) (A.5.35, A.5.36: evidence of the state on a past day); no personal data | Worker (retention round), batches of 1 000; `retention.purged` (store `compliance_snapshot`, per organization, only when rows were deleted) | Fixed by code |
| `change_request` (M21, PDK-1179: a four-eyes request for a gated change, ADR 0061) | Operational history (evidence is the audit event) | The operation and its path parameters, the **stored request body** (for a managed file its full content; never a secret), the reason and optional change reference (free text, may name people), the requester's and the decider's account reference and display name, the decision reason, state and result code, the ID of the executed change's audit event | **400 days** after the decision (`decided_at`; `change_request.RetentionDays`); a request that is still `requested` is never deleted, the worker ends it first (expiry after 7 days; a claimed request after one hour) | Art. 6(1)(f) (A.8.32, A.5.3: who asked for and who approved a change) | Worker (retention round, every 6 h), per organization, batches of 1 000; `retention.purged` (store `change_request`, only when rows were deleted). The audit events (`change_request.*`) carry the body's SHA-256 only and stay for the WORM retention | Fixed by code |
| `organization_baseline`, `organization_baseline_exception`, `organization_approval_settings` (M21) | Configuration | Whether the baseline is on, the checks excepted with their reason (free text) and who changed them; whether four-eyes approval is on and who last changed it | Lifetime of the organization; changed by an administrator (`settings.baseline_changed`, `settings.approvals_changed`); the platform switch-off of four-eyes is `organization.four_eyes_disabled_by_platform` | Art. 6(1)(f) (A.8.9, A.8.32) | None (the administrator edits them) | Per organization |
| `watched_unit` (M9: the presence policy) | Configuration | Names of third-party systemd services | Lifetime of the organization; changed by an administrator (`settings.watched_units_changed`) | Art. 6(1)(f) (A.8.16) | None (the administrator edits the list) | — |
| `action` (control-plane origin of audit events) | Evidence (origin copy) | As audit events | `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after `finished_at`, never before the start of the UTC month containing now − that period − 7 days; started actions never; a finished action is read-only for every role and no action leaves the organization it was started in (ADR 0032 amendment 2026-10-31) | As audit events | Worker, every 6 h, per organization and once for the platform pseudo-organization, batches of 1 000; `retention.purged` (store `action`, only when rows were deleted) | — |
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
| `backup_run` (M15, `00100`) | Operational evidence | Kind, the label an administrator typed (at most 64 characters, may name people), who requested it (administrator or host operator), times, bytes, error class, per target the ID and result; never a key or credential | 400 days (operational evidence); the row is kept until the purge exists | Art. 6(1)(f), Art. 32 (A.8.13) | Planned: backup role, `retention.purged` store `backup_run`; none today (RR-125). Every run is also an audit event (`platform.backup_completed`, `platform.backup_failed`) | — |
| `backup_restore_plan` (M15, `00100`, `00108`) | Operational evidence | Kind, source, point in time, components, the approving administrator, state, expiry, the host's failed step as free text, `abandoned by <administrator>` | 400 days (operational evidence); the row is kept until the purge exists | Art. 6(1)(f), Art. 32 | Planned: backup role, `retention.purged` store `backup_restore_plan`; none today (RR-125). Every planning, start, end, cancellation and abandonment is also an audit event (`platform.restore_*`) | — |
| `backup_target_status` (M15, `00100`) | State | Per target and kind the last success, last error class and bytes; no personal data | Lifetime of the target: removed with it (`ON DELETE CASCADE`); overwritten by every mirror | Art. 6(1)(f) | None (state) | — |
| `backup_key`, `backup_target`, `backup_schedule` (M15, `00100`) | State | The Transit-encrypted key and its challenge hash (never the key), the targets' settings and Transit-encrypted credentials, the schedule, the names of the administrators who changed them | Lifetime of the installation: a retired key is never deleted (a set made with it stays readable); a deleted target's row stays (`deleted_at`) until `./paddock backup-target apply` removed its volume and then deletes it | Art. 6(1)(f), Art. 32 | None (state); `./paddock backup-target apply` removes deleted targets | Schedule (`PUT /api/platform/v1/backup/schedule`) |
| The backup set (`backup-repo` and every target; ADR 0032 amendment 2026-11-06) | Copies of the above and of the escrowed LUKS headers | Everything above except WORM | `retention_full` full backups (default 14) plus the WAL they need; OpenBao snapshots and Fleet dumps `openbao_keep_days` and `fleet_keep_days` (default 30, 7–365); escrowed headers until a recorded Destroy and the retention window after it; a retired key's repository until its retention has passed (`docs/operations/backup.md`) | Art. 6(1)(c)/(f), Art. 32 | Backup role (local expire and the mirror's rules, `docs/operations/backup.md`); pgBackRest | Schedule: all four periods |

The per-organization settings are *Privacy settings* (`GET`/`PUT /api/v1/settings/privacy`, section
`settings.privacy` of `paddock.yml`: `retired_inventory_days`, `audit_search_recorded`, `inventory_view_recorded`)
and *Login & privileges* → *Login history* (`settings.login`). Every other period is platform-wide or fixed by code.
The periods of `action`, `device_command`, `device_alert` and the filled device event gaps equal the audit index
retention (≥ the WORM retention): these rows explain audit events and must not disappear while the index still shows
them (ADR 0032 amendments 2026-10-18 and 2026-10-31). The index drops whole UTC months, so the worker deletes such a row
only once it lies before the start of the UTC month containing now − `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` − 7 days, the
oldest month the index may still show plus a margin for a late index purge, audit events indexed late after an outage
and clock skew, and never a row younger than one hour (which only a development installation counting days in seconds
reaches). When the index purge lags (the audit writer down, a partition kept after a lock timeout), the portal briefly
shows fewer of these rows than the index shows events; the failure direction is
keeping data longer, never deleting it early. The worker reads the audit writer's variable
`PADDOCK_AUDIT_INDEX_RETENTION_DAYS` without a default of its own and does not start when it is missing, not a
number, below 400 days or below `PADDOCK_AUDIT_RETENTION_DAYS`; set it, and `PADDOCK_AUDIT_RETENTION_DAYS`, to the same values on the control-plane and the audit host.

## Deletion evidence

Every purge leaves an audit event in the same WORM chain as every other event, recorded as a system action:

- **`retention.purged`**: one event per run, organization and store when at least one row was deleted (or when the
  purge failed). Parameters: `store` (`device_login_event`, `device_user_seen`, `read_audit_window`, `audit_index`,
  `audit_exports`, `device_command`, `device_alert`, `device_event_gap`, `device_diagnostics`, `action` (ADR 0032
  amendments 2026-10-18 and 2026-10-31; the platform pseudo-organization's actions in that pseudo-organization),
  `change_set_before`, `change_request`, `user_offboarding`, `compliance_snapshot`, `offboarded_device` (platform
  pseudo-organization), `retired_inventory` (only as a failure; the evidence of a purged retired device is
  `device.inventory_purged`)), `deleted` (number of rows), `cutoff` (RFC 3339;
  rows older than it were deleted) and, for the audit index, `partition` (one event per dropped partition, recorded in the
  platform pseudo-organization); an expired export carries `export_id` and is recorded in its organization.
- **`device.inventory_purged`**: one event per retired device whose inventory was deleted, in Paddock and in Fleet
  (target: the device; parameters `hostname`, `retired_at`, `software`, `findings`, `policy_results`,
  `fleet_host_deleted`). A `failure` with `upstream_unavailable` leaves the Paddock rows in place; the device is
  retried in the next round.

List them in the portal (*Audit log*, filter by code) or through the admin API:

```
GET /api/v1/audit-events?code=retention.purged
GET /api/v1/audit-events?code=device.inventory_purged
```

The meaning and parameters of both codes are in [audit-codes.md](audit-codes.md). Keep the events with your ISMS
records as evidence for A.8.10 (information deletion).

## Deletion lag

A purged row survives in the backup set until its full backups, snapshots and dumps have expired (up to 30 days with
the default schedule, and on a versioned S3 target up to 30 days more (its noncurrent-version window; 60 days with the
recommended rule), `docs/operations/backup.md`, "Schedule and retention", "S3 targets") and in the
audit index copy of the event that proves its deletion. State this lag in your privacy notice; it is accepted as
residual risk RR-94 ([residual-risks.md](residual-risks.md)). If you lengthen the retention of the schedule, the lag grows
accordingly; document the value you chose.

## Erasure requests

- **Audit evidence** (WORM bucket, audit index, `action`, evidence exports) is not erased on request. Art. 17(3)(b)
  (legal obligation) and (e) (establishment, exercise or defence of legal claims) apply; the request is answered by
  **restriction**: the events stay until their retention ends, and only the organization's administrators and
  auditors can read them. Object Lock COMPLIANCE makes earlier deletion technically impossible.
- **Stores with a period** are deleted by their job when the period ends. An organization shortens the inventory of
  retired devices with `retired_inventory_days` and deletes the login history at once by switching it off.
  `device_user_seen` is fixed at 365 days because a shorter period would weaken user locks on devices that cache the
  user's credentials (ADR 0032).
- **Administrator accounts** follow Authentik: remove the person there; the audit trail keeps the name.

Record each request, the stores it concerns and the answer in your ISMS.

## Organization offboarding

When a platform administrator deletes an organization (ADR 0052, plan M17, runbook
[organization-offboarding.md](../operations/organization-offboarding.md)), everything of the organization is deleted
after a grace period except what the table names as kept. The basis is GDPR Art. 28(3)(g): at the end of the service
the processor deletes the controller's personal data, unless Union or Member State law requires storage. What is kept is
kept under Art. 17(3)(b) (a legal obligation to keep records, here the audit evidence with the retention you set for
ISO/IEC 27001 A.5.33 and A.5.28) and Art. 17(3)(e) (establishment, exercise or defence of legal claims). ISO/IEC
27001:2022 A.8.10 (information deletion) is met by the deletion events below; A.5.33 (protection of records) by
the kept evidence.

| Data class | Where | Fate at offboarding | Kept until | Basis | Evidence |
| --- | --- | --- | --- | --- | --- |
| Organization rows: devices, groups, users' login traces, inventory, software, configuration and change history, commands, alerts, findings, notifications and their destinations, enrollment tokens and requests, domains, settings, finished actions and the outbox (every table with `organization_id`, 74 at the time of ADR 0052) | PostgreSQL `paddock` | **Deleted** by the step `database`, in batches, only after the organization is `deleting` | The tombstone (below) | Art. 28(3)(g) | `organization.deletion_step_completed` (step `database`, `count`), `organization.deleted` (`rows_deleted`) |
| Portal and MCP sessions of the organization's administrators, API tokens | Valkey `sess:*`, `api_token` | **Ended and revoked** by the step `sessions` | Not kept | Art. 28(3)(g) | `organization.deletion_step_completed` (step `sessions`) |
| Directory objects: groups `paddock.<slug>` and `paddock.<slug>.*`, users created by Paddock (path `paddock/<slug>`), the scope mapping, OAuth provider, application and access policy of the device login | Authentik | **Deleted** by the step `authentik`; synced users are not deleted, they lose their memberships with the groups | Not kept | Art. 28(3)(g) | step `authentik`, `organization.deleted` (`authentik_objects_deleted`) |
| Inventory hosts of the organization's devices | Fleet | **Deleted** by the step `fleet`, unless a device of another organization still uses the host | Not kept | Art. 28(3)(g) | step `fleet`, `organization.deleted` (`fleet_hosts_deleted`) |
| Configuration bundles, icons, the organization's APT repository | Bundles bucket `org/<id>/`, `apt/<id>/` | **Deleted** by the step `objects` | Not kept | Art. 28(3)(g) | step `objects`, `organization.deleted` (`objects_deleted`) |
| Escrowed LUKS headers and diagnostics bundles | Escrow bucket `org/<id>/` | **Deleted** by the step `objects` | Not kept | Art. 28(3)(g) | as above |
| Escrowed recovery keys, local administrator passwords, repository and notification secrets (ciphertexts) | PostgreSQL, object storage | **Deleted** with the rows and objects; OpenBao holds no per-organization path, so deleting the ciphertexts is the deletion (the Transit keys are platform-wide and stay) | Not kept | Art. 28(3)(g) | the steps above |
| Device and organization keys: `dk:`, `cmd:`, `seq:`, `sd:`, `bp:`, `hb:`, `au:`, `tt:<org>`, `et:`, `enr:`, `esc:` | Valkey | **Deleted** by the step `valkey` | Keys of an offboarded device (see below) | Art. 28(3)(g) | step `valkey` |
| Short-lived Valkey keys outside the worker's rights: `nonce:` (10 minutes), `diag:` (24 hours), `cres:` (30 days) | Valkey | **Expire by themselves**; they hold IDs and a status, no personal data | At most 30 days after the deletion | Art. 28(3)(g), Art. 5(1)(e) | none (expiry) |
| A rejected enrollment's `enr:<id>` (no device was created) | Valkey | Can **remain up to 7 days** after the deletion (the enrollment lifetime, `EnrollmentTTL`); it holds the organization ID, the key ID, the public key and the reason, no secret | At most 7 days | Art. 28(3)(g), Art. 5(1)(e) | none (expiry) |
| Tombstone: `id`, `slug`, `name`, the deletion columns and the uninstall counts; slug and domains become free for reuse | `organization` | **Kept** | Unlimited (the anchor of the retained evidence) | Art. 17(3)(b) and (e) | `organization.deleted` |
| Audit evidence: audit index rows, `audit_object`, `audit_manifest`, `audit_org_seq`, `audit_verification_run` and the WORM objects of the organization | `paddock_audit`, WORM bucket `org/<id>/` | **Kept**, readable only by platform administrators (an evidence export for auditors, verified offline) | WORM retention (`PADDOCK_AUDIT_RETENTION_DAYS`, ≥ 400); index retention is at least as long (ADR 0032). One final chain verification is recorded, then the organization is no longer verified or written to | Art. 17(3)(b) and (e); A.5.33, A.5.28 | `audit.chain_verified` with `final: true`, reads recorded as `platform.deleted_organization_audit_read` |
| Platform events about the deletion (`organization.deletion_*`, `organization.deleted`, `organization.inactive_denied`, `platform.offboarded_device_uninstalled`) | Platform pseudo-organization | **Kept** | As the audit evidence | Art. 17(3)(b) and (e) | the events themselves |
| `offboarded_device`: device ID, key IDs with public keys, the signed removal and disarm commands, the tombstone's ID. No personal data | Platform table | **Kept** so that a device that was offline still removes Paddock at its next contact | Until the device reports its removal, at most **365 days** (`OffboardedDeviceRetention`); then `retention.purged` (store `offboarded_device`). A row can also remain for a device whose removal report arrived while the deletion started; `devices_offboarded` is an upper bound | Art. 6(1)(f); no personal data | `platform.offboarded_device_uninstalled`, `retention.purged` |
| Backup sets taken before the deletion | Backup repository and mirrors | **Kept, never edited** | Their own retention (`docs/operations/backup.md`, default 30 days; on a versioned S3 target up to 30 days more, 60 days with the recommended rule) | Art. 17(3)(b); RR-138 | the backup manifest |
| Recovery export (encrypted to the requester's key or passphrase) | Nowhere | **Not stored**: built in memory and streamed to the requester | The requester's copy | Art. 28(3)(g) | `organization.recovery_exported` in the organization's log |

Who can read what stays: a deleted organization's audit log only for platform administrators, in the platform portal
and with the evidence export; organization administrators get 404 (ADR 0052 decision 7).

Deleting is not instantaneous for the operator's own copies: after the deletion the data lives on in backup sets until
they expire, and a restore to a point before the deletion brings it back (RR-138, runbook section "Restore to a point
before a deletion").

## What is not purged yet

These rows of the matrix still read "None in this milestone"; their data stays for the period named in the matrix
until a later decision adds a purge:

- the device record (`device`, `device_status`, `device_identity_key`, `bundle`, `device_event_seen`,
  `device_group_member`, `device_login_assignment`): the anchor of a retired device's audit trail;
- escrowed secrets of retired devices (`escrow_secret`, bucket `paddock-escrow`): until a Destroy or until the device
  row is deleted;
- `change_set` (metadata and plan) with its `config_rollout` rows: they grow with every configuration write and stay
  until follow-up PDK-725 purges them after the audit index retention (ADR 0032 amendment 2026-11-04);
- `device_bundle_report` (all devices; the history of superseded bundles is follow-up PDK-673) and
  `device_resource_status` of retired devices: they stay with the device record;
- `device_software_status` of retired devices: frozen at the last report before retirement until follow-up PDK-724
  adds the table to the retired-inventory purge (ADR 0032 amendment 2026-11-04); the software sources, catalog entries
  and assignments stay as long as an administrator keeps them;
- administrator accounts and API tokens (`admin_account`, `api_token`): they follow Authentik;
- the chain metadata (`audit_object`, `audit_manifest`, `audit_signing_key`, `audit_verification_run`): unlimited by
  design;
- `revocation_request` with its approvals and `device_event_dropped`: excluded by ADR 0032 amendment 2026-10-31,
  follow-up tickets.
- `finding`, `notification_delivery`, `notification_delivery_event` and `vulnerability_summary` (M9): they grow with
  the number of events and findings and stay until the worker retention round of follow-up PDK-612 purges them
  (planned: `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` after closing, delivery or day, with `retention.purged`); the
  destinations, the pseudonym key and `watched_unit` stay as long as the organization keeps them.

Finished commands, cleared alerts, filled event gaps and finished actions are purged by the worker's retention round (PDK-180). The purge of `change_set.before` runs in the same round (PDK-154).
