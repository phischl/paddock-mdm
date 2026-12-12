# 0060 — Configuration baseline checks and dated compliance snapshots
Status: Accepted (proposed by the architect and accepted by the maintainer on 2026-12-08: CIS and BSI section
numbers are shown as references with the disclaimer of plan M21 §6.6, and snapshots are aggregates kept 1095 days;
plan `docs/plans/M21-compliance-baseline.md`)

## Context

An auditor asks two questions Paddock cannot answer today: "do your Linux clients meet a hardening baseline?"
(roadmap F-23 / AUD-12; ISO 27001 A.8.9, A.8.1; BSI IT-Grundschutz SYS.2.3) and "what was your state on 31 March?"
(AUD-13; clause 9.1). Paddock proves its own areas (sudo, disk encryption, login, updates) per device and shows live
numbers on the overview, but it checks no generic hardening state and keeps no history of its numbers.

Facts that bound the design (checked 2026-12-08, `main` at `3466f843`):

- Pass/fail policies exist end to end: SQL files in `server/internal/inventory/policies/`, pushed to Fleet with
  `ports.Inventory.ApplyPolicies`, results copied by the worker into `inventory_policy_result` (`passing`,
  `failing_since`), read under RLS. Fleet free has global policies only; organization rules are evaluated in Paddock
  (architecture §15).
- `docs/compliance/privacy.md` binds: Paddock defines **policies only**; the rows of a policy query never leave the
  device; process lists, network connections, application data and user files are never collected.
- The worker already claims one record per organization and UTC day (`vulnerability_sla_summary`, plan M13c).
- Audit events are sealed in the WORM chain with signed daily manifests (ADR 0010, ADR 0030); an event recorded
  through `app.ActionRunner` is evidence, a table row is not.
- A root user on the device can fake any local check (residual risk RR-01).

## Options

### A. Where baseline checks are evaluated
- **A1 — OpenSCAP with SCAP Security Guide content on every device.** + The real CIS/BSI profiles. − Two new
  packages on every device and a new dependency class; result files carry details far beyond pass/fail; long scans on
  laptops; a parser for XCCDF results on a trust boundary. Rejected.
- **A2 — Checks in the Paddock agent.** + No lag, no dependence on Fleet. − A second check engine next to osquery;
  every check is agent code that ships in waves. Rejected for now; it stays possible per check.
- **A3 — A curated catalog of osquery pass/fail policies in Fleet, each with a title, a severity and its references
  (ISO 27001 control, CIS section, BSI requirement).** + The pipeline, the privacy rule and the gates exist; a check
  is one SQL file. − Results lag one inventory cycle; what osquery cannot read (dconf settings) cannot be checked
  this way. **Chosen.**

### B. Per-organization selection with global Fleet policies
- **B1 — Fleet teams per organization.** − Not in Fleet free.
- **B2 — Policies are global in Fleet; Paddock stores and shows baseline results only for organizations that switched
  the baseline on, and only for the checks they left enabled; switching a check off needs a reason and is audited.**
  + Data minimization; the exception is the organization's documented decision. **Chosen.**

### C. Remediation
- **C1 — Paddock corrects what fails.** − Most checks concern state Paddock does not own; correcting it would fight
  the local administrator. Rejected.
- **C2 — Report only; the catalog names, per check, the Paddock feature that sets the state (a managed file, the
  desktop policy of plan M22) where one exists.** **Chosen.**

### D. History of the numbers
- **D1 — Recompute past states from the audit log.** − Not possible for most numbers; a recomputation is not
  evidence.
- **D2 — A daily snapshot of aggregates per organization in a table, with its SHA-256 recorded as an audit event the
  same day.** + The history is in PostgreSQL for charts, and the WORM chain proves no row was changed later.
  − One audit event per organization and day. **Chosen.**
- **D3 — Store the whole snapshot in audit params.** − Kilobytes per event; audit params are not a data store.

## Decision

1. **Catalog.** `server/internal/inventory/policies/baseline/*.sql`, keys `bl_<name>`, each file with a fixed comment
   header (`title`, `severity`, `iso`, `cis`, `bsi`, `sets`). The first catalog has 20 checks (plan M21 §6.1). A
   query MUST read only the tables the plan lists, MUST return at most a constant row, and MUST NOT read below
   `/home`, the process table, sockets or browser data. The catalog is described as *CIS- and BSI-oriented checks*,
   never as a CIS benchmark assessment or a BSI certification.
2. **Selection.** `organization_baseline` (`enabled`, default false) and `organization_baseline_exception`
   (`check_key`, `reason`). The worker stores `bl_*` results only for organizations with the baseline on and removes
   them when it is switched off or a check is excepted.
3. **Surface.** `GET /api/v1/baseline` (catalog, selection, counts), `GET /api/v1/baseline/{key}/devices`,
   `GET /api/v1/devices/{id}/baseline`, `GET`/`PUT /api/v1/settings/baseline`; attention kind `baseline_failed`
   (a device with an enabled check failing for more than 24 hours). Audit: `settings.baseline_changed`.
4. **Snapshots.** `compliance_snapshot` (organization, UTC day, `metrics` in the schema `paddock.compliance.v1`,
   `metrics_sha256` over the canonical JSON). The worker writes one per organization and day and records
   `compliance.snapshot_recorded` (day, schema, hash, the headline numbers) through `ActionRunner`. Metrics are
   aggregates only: no device ID, no user name, no ranking. Kept 1095 days (ADR 0032 matrix), purged by the
   retention round.
5. **Dashboard.** `GET /api/v1/compliance/current`, `GET /api/v1/compliance/snapshots` (list contract),
   `GET /api/v1/compliance/snapshots/export`; portal page *Compliance* for `org_admin`, `org_operator` and
   `org_auditor`, with trends drawn by Vuetify's own sparkline component.
6. **No new dependency.** OpenSCAP is rejected; no chart library is added.

## Consequences

+ The hardening state of the fleet is visible per device and per check, an exception is a recorded decision, and a
  past state can be shown and verified against the audit chain.
− Checks are only as good as osquery's tables on the device and as honest as the device (RR-01): the posture is
  evidence of the normal case. Results lag by one inventory cycle. The catalog is a maintained list: a new Ubuntu
  release needs a pass over every query (system gate per check on both test VMs).
Follow-ups: plan M21 tickets PDK-1174 to PDK-1178 and PDK-1182; `docs/compliance/baseline.md`; `privacy.md` policy
table; `iso27001-mapping.md` rows A.8.9 and 9.1; retention matrix entry.

## Amendment 2026-12-09 (architect, PDK-1182) — the first catalog ships 17 checks

Decision 1 says the first catalog has 20 checks. It ships with 17: 16 `bl_*` checks and `disk_encrypted`. The three
SSH checks of plan M21 §6.1 (`bl_ssh_root_login_disabled`, `bl_ssh_password_auth_disabled`,
`bl_ssh_empty_passwords_disabled`) must read the effective sshd configuration from fleetd's table
`fleetd_sshd_config`, and no released fleetd carries that table yet. Plan M21 §11 therefore let the catalog ship
without them; osquery's `sshd_config` and `augeas` on `/etc/ssh/` stay refused, because both report a pass while a
drop-in overrides the main file.

The three checks follow with PDK-1196 once a released fleetd has `fleetd_sshd_config`; that release is their minimum
fleetd version. Plan M21 amendment 2026-12-09 e binds the system gate to the shipped catalog: it fails when a check
has no gate case, so the SSH checks cannot be added without their drop-in case. Nothing else of this ADR changes.
