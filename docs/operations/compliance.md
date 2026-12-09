# Compliance baseline and daily snapshots

How an organization switches on the CIS- and BSI-oriented baseline checks, documents an exception, and reads and
exports the compliance numbers of any past day. The checks and their references are in
[baseline.md](../compliance/baseline.md); the data they read in [privacy.md](../compliance/privacy.md); retention in
[retention.md](../compliance/retention.md). Decisions: ADR 0060 and plan M21.

The baseline is a report, not a remedy. Paddock changes nothing on a device because a check fails; the catalog names,
per check, the Paddock feature that can set the state, where one exists. A check is only as honest as the device: a
user with administrator rights on a device can falsify the answer (residual risk RR-01).

## 1. The baseline

### Switching it on and off

The baseline is **off** for every organization until an organization administrator switches it on (portal: *Baseline*,
`/compliance/baseline`, the switch *Use the compliance baseline*; API: `PUT /api/v1/settings/baseline`). The call
replaces the whole selection (`enabled` and the list of exceptions); it needs the role `org_admin` and no step-up, and
every change is the audit event `settings.baseline_changed`. The portal asks for confirmation before it switches the
baseline off. Everyone in the organization with a portal role reads the selection
(`GET /api/v1/settings/baseline`).

Fleet evaluates the `bl_*` policies on every host, because Fleet policies are global; Paddock **stores** a result only
for an organization that has the baseline on, and only for the checks that have no exception ([privacy.md](../compliance/privacy.md),
*Policies*). The worker enforces this in its inventory round (default every 5 minutes):

- Switch the baseline on: results appear as Fleet reports them, one inventory cycle after a device answered.
- Switch it off, or add an exception: the stored results that no longer qualify are deleted in the next inventory
  round, and the counts drop to zero (for an exception: the counts of that check).
- Until a device has answered a check, the check counts as *no answer* (unanswered) for that device. An unanswered check
  never counts as passing.

The catalog has **17 checks**: 16 `bl_*` checks and `disk_encrypted` (an existing policy that is always evaluated and
stored; the baseline shows it as a member without a second policy). The three SSH checks of the plan are not part of
the catalog yet: they wait for a released fleetd that carries the table `fleetd_sshd_config`
([baseline.md](../compliance/baseline.md), *SSH checks follow later*).

### Exceptions

A check that does not apply to the organization is documented as an exception: a check key of the catalog and a
**reason of 2 to 500 characters** that an auditor reads. In the portal an exception is added from the check's row (a
confirmation dialog with the reason) and removed the same way. An exception is a recorded decision: the audit event
`settings.baseline_changed` carries `exceptions_added` and `exceptions_removed` with key and reason of each (a changed
reason counts as added). An unknown key, a reason outside the bounds or a repeated key is refused with 422
`invalid_request`.

An excepted check is not evaluated for the organization, its stored results are deleted, and it stays out of every
count, of the *all checks passing* number and of the daily snapshot until the exception is removed. The snapshot of a
day shows, per check, whether it was excepted that day.

`disk_encrypted` can be excepted like any check, but the policy itself keeps running and its result stays visible on the
device page; the exception removes it from the baseline counts.

### What an operator sees

| Where | What |
| --- | --- |
| *Baseline* (`/compliance/baseline`), `GET /api/v1/baseline` | Per check: title, severity, references (ISO 27001, CIS, BSI), the Paddock feature that sets it, exception and reason, and how many active devices pass, fail or have not answered. A click on a failing count opens the device list of that check. |
| `GET /api/v1/baseline/{key}/devices` | The active devices by result of one check (`result=failing`, `passing` or `unanswered`, default `failing`); list contract with sort `hostname` or `failing_since`, `q` on the hostname. An unknown key is 404. Empty while the baseline is off and for an excepted check. |
| Device page, tab *Baseline*, `GET /api/v1/devices/{id}/baseline` | Every check that applies to the organization with this device's result: passing, failing (since when) or no answer. Empty while the baseline is off. |
| *Attention* | The kind `baseline_failed`: an active device with at least one stored baseline check failing for **more than 24 hours** (`detail` is the number of such checks). A check that just failed does not raise it. |

The roles `org_admin`, `org_operator` and `org_auditor` read all of this; only `org_admin` changes the selection.
Counts are over the organization's **active** devices; pending, quarantined and retired devices are not counted.

Why a check fails and how to fix it is written per check in the portal (the *What it checks and how to fix it* text of
each row). Where the Paddock feature in the *Set by* column exists (a managed file and unit, sudo, updates, the time
settings, the software catalog's *forbid* assignment), use it, so that the fix is also in the organization's
configuration and the audit trail.

## 2. Daily compliance snapshots

The worker's compliance round runs every 15 minutes. For each organization that has no snapshot of the current UTC day
it computes the numbers below, stores them as one row of `compliance_snapshot` and records the audit event
`compliance.snapshot_recorded` in the same transaction. In practice a day's snapshot exists within about 15 minutes
after midnight UTC, or after the worker is running again. Two worker replicas never store the same day twice, and a row
is never updated.

Every organization gets a snapshot, also one with the baseline off (the baseline numbers are then zero). A day on which
no worker ran at all has **no snapshot and is not recomputed afterwards**: the numbers of a past day cannot be
reconstructed, which is why they are stored.

### What a snapshot holds

The schema is `paddock.compliance.v1`: integers only, **aggregates only**. A snapshot contains no device ID, hostname,
user name, serial number, and no list of devices or people.

| Group | Keys |
| --- | --- |
| `devices` | `active`, `pending`, `quarantined`, `report_only` (active devices in report-only mode) |
| `encryption` | `compliant`, `not_encrypted`, `partial`, `not_reported` (active devices, by disk state) |
| `agent` | `current`, `outdated` (active devices on the current agent release or not) |
| `contact` | `stale_warning`, `stale_critical` (active devices silent beyond the warning limit, and beyond the critical limit; a device counts in one of them) |
| `updates` | `security_overdue` (active devices with overdue security updates), `reboot_pending` |
| `vulnerabilities` | `cves_critical`, `cves_high` (counted as CVEs, each by its highest severity), `devices_past_sla` (devices with a finding open longer than the patch SLA) |
| `baseline` | `enabled` (1 or 0), `devices_evaluated`, `devices_all_passing`, and per check `key`, `excepted`, `passing`, `failing`, `unanswered` |
| `findings` | `tamper_open`, `tamper_open_older_7d` (live tamper findings, on devices of any state; the second counts those opened more than 168 hours ago) |
| `configuration` | `devices_failed` (active devices whose configuration failed) |
| `access` | `org_admins`, `org_operators`, `org_auditors`, `api_tokens_active` |

`baseline.devices_all_passing` counts active devices that have a stored result for every applicable check and pass all
of them (no 24-hour grace period, unlike *Attention*); a device that has not answered one check counts in neither
`devices_evaluated` nor `devices_all_passing`. A count that comes from a list (`updates.security_overdue`, the CVE
counts, the tamper counts and `access.api_tokens_active`) stops at 10001, which means "more than 10000".

The **headline numbers** are `devices.active`, `encryption.compliant`, `agent.current`, `contact.stale_critical`,
`updates.security_overdue`, `vulnerabilities.devices_past_sla`, `baseline.devices_all_passing` and
`findings.tamper_open`. They are copied into the sealing audit event and into the CSV export.

Each number is computed by the same function that serves the live view, from the same sources as the matching portal
page (the overview, the patch compliance report, the access review, the findings list), so a number on a past day can
be checked against the page it comes from. A change of a key or a definition would use a new schema id
(`paddock.compliance.v2`); it never changes what an old snapshot means.

### How a snapshot is sealed

A table row is not evidence; an audit event is. `compliance.snapshot_recorded` is recorded once per organization and UTC
day by the system actor, in the transaction that stores the snapshot, and carries `day`, `schema`, the headline numbers
and `metrics_sha256`: the SHA-256 of the RFC 8785 canonical JSON of the stored metrics. The row names the event as
`sealed_event_id`. The event goes into the audit chain like every other event ([audit-bucket.md](audit-bucket.md): WORM
objects, signed daily manifests), so a later change to the row is detected by comparing both hashes.

To verify a day, an auditor:

1. opens the day in *Compliance* (or `GET /api/v1/compliance/snapshots/{day}`) and notes `metrics_sha256` and
   `sealed_event_id`;
2. opens that event in the audit log (the page offers the link *Open the sealing audit events*) and compares its
   `metrics_sha256`: the two must be equal;
3. checks the chain itself with `paddock-server audit verify` for that day ([audit-bucket.md](audit-bucket.md)).

What this proves: the numbers are the numbers Paddock computed from what the devices and Paddock reported that day, and
nobody changed them afterwards. What it does not prove: that a device told the truth (RR-01), or that a check which
Paddock cannot read (a dconf setting, for example) is met. The portal says the same under the numbers.

### Retention

A snapshot is kept **1095 days** after its day and then deleted by the worker's retention round (every 6 hours, batches
of 1 000), which records `retention.purged` with the store `compliance_snapshot` ([retention.md](../compliance/retention.md)).
The sealing audit event stays in the audit store for the WORM retention.

## 3. The Compliance page and the export

The page *Compliance* (`/compliance`) is for `org_admin`, `org_operator` and `org_auditor`; another role does not see it.

- **Today, live:** with no day chosen, the page shows `GET /api/v1/compliance/current`: the same numbers, computed now
  by the same function as the snapshot. They are not stored and not sealed.
- **A past day:** the date picker shows that day's stored snapshot: the headline numbers, the baseline checks with their
  counts that day, the snapshot's hash and the link to its sealing event. A day without a snapshot is shown as such
  (404 `not_found` from `GET /api/v1/compliance/snapshots/{day}`).
- **Trends:** one line per headline number over 30, 90 or 365 days. A trend needs at least two stored days in the range.
- The page states what the numbers prove (the sentence above).

### API

| Request | Result |
| --- | --- |
| `GET /api/v1/compliance/current` | The metrics now, in the shape of a snapshot. |
| `GET /api/v1/compliance/snapshots` | The stored days, newest first by default: `day`, `taken_at`, `schema`, `metrics_sha256`, `sealed_event_id`, `metrics`. List contract; sort `day` (`-day` default); filters `from` and `to` (inclusive dates); `q` matches the start or any part of the hash. |
| `GET /api/v1/compliance/snapshots/{day}` | One day (`YYYY-MM-DD`, UTC). |
| `GET /api/v1/compliance/snapshots/export?from=&to=&format=csv\|json` | The stored days of the range as a download. |

All four are readable by `org_admin`, `org_operator` and `org_auditor` (and by an API token with such a role).

### Export

`GET /api/v1/compliance/snapshots/export` returns the stored days from `from` to `to`, both inclusive:

- **`format=json`**: an object with `from`, `to` and the snapshots as the single-day call returns them.
- **`format=csv`**: a header and one line per stored day with `day`, `taken_at`, `schema`, `metrics_sha256`,
  `sealed_event_id` and the headline numbers (`devices_active`, `encryption_compliant`, `agent_current`,
  `contact_stale_critical`, `updates_security_overdue`, `vulnerabilities_devices_past_sla`,
  `baseline_devices_all_passing`, `findings_tamper_open`). Cells that a spreadsheet could read as a formula are
  neutralized.
- The file is named `paddock-compliance-<organization slug>-<from>-<to>.<json|csv>`.
- **At most 400 days per request.** A longer range is 422 `invalid_request`; a range that ends before it starts and an
  unknown format are 400. To export three years, make one request per period of up to 400 days.
- A day without a snapshot has no line. The export does not fill gaps.

Every export is recorded as the audit event `compliance.exported` with `from`, `to`, `format` and the number of
snapshots; the event holds the range, not the numbers. An export that fails (a range above 400 days, an unknown format)
is recorded as a failure.

## 4. Settings and defaults

| Setting | Default | Where |
| --- | --- | --- |
| Baseline | off, no exceptions | *Baseline* page, `PUT /api/v1/settings/baseline` |
| Snapshots | always on, one per organization and UTC day | fixed |
| Snapshot retention | 1095 days | fixed by code |
| Export range | at most 400 days per request | fixed by code |
| Attention `baseline_failed` | a check failing for more than 24 hours | fixed |

There is no environment variable. A snapshot cannot be switched off or taken again for a past day.

## 5. Records for the auditor

| Evidence | Where |
| --- | --- |
| Which baseline was in force, who excepted which check and why | `settings.baseline_changed` events |
| The numbers of a past day and their seal | *Compliance* page, `compliance_snapshot`, `compliance.snapshot_recorded` |
| Who took numbers out of Paddock | `compliance.exported` events |
| The audit chain around them | `paddock-server audit verify`, [audit-bucket.md](audit-bucket.md) |
| ISO 27001 mapping | A.8.9 and clause 9.1 in [iso27001-mapping.md](../compliance/iso27001-mapping.md) |
