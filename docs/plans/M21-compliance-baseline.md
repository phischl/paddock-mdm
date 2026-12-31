# Implementierungsplan: M21 — Compliance baseline: baseline checks, dated compliance snapshots, four-eyes approval

Status: Ready for implementation · 2026-12-08 · Author: architect · Revised 2026-12-08 after the design review:
decisions 2, 2a, 10, 25, 33, 35a, 36, 40, 41–43, §6.1, §7, §8, §11, §12 (tickets affected: PDK-1174, PDK-1175,
PDK-1177, PDK-1179, PDK-1180, PDK-1182).
Basis: ADR 0060 (baseline checks and compliance snapshots; **Accepted** 2026-12-08) and ADR 0061 (four-eyes
approval; **Accepted** 2026-12-08); ADR 0009
(Fleet integration depth); ADR 0010 and ADR 0030 (audit pipeline, evidence integrity); ADR 0018 (lists and
dialogs); ADR 0031 (notifications, security preset); ADR 0032 (retention); ADR 0034 (step-up); ADR 0052
(`offboarding_table`); `docs/compliance/privacy.md` (policies only, negative list).

Binding language: **MUST** / **MUST NOT** / **SHOULD** / **MAY**.

This plan is written against `main` at `3466f843` (release 0.1.0-alpha.11). §11 names what to do when the code
differs. Tickets: PDK-1174 to PDK-1182 (§7). Roadmap items: F-23 / AUD-12, AUD-13, AUD-15.

## 1. Goal

After M21 an organization switches on a baseline of 20 hardening checks and sees per device and per check what
passes and fails, with documented exceptions; auditors, operators and administrators see the organization's
compliance numbers for any past day of the last three years and can verify each day against the audit chain; and an
organization can require that a second administrator approves every change that grants root in effect or writes a
sensitive path.

## 2. Context (verified in the code on 2026-12-08)

- **Policies.** `server/internal/inventory/inventory.go::Policies` embeds `policies/*.sql` (key = file name,
  description = leading comment) and `AgentBinaryPolicy` builds one more; the worker pushes them with
  `ports.Inventory.ApplyPolicies` (`server/internal/worker/inventory.go::RunSettings`) and copies results into
  `inventory_policy_result` (`passing`, `failing_since`; migrations `00024`, `00161`, `00162`) in `Round`.
  `ports.InventoryHost.UnansweredPolicies` names policies without an answer. Existing keys: `disk_encrypted`,
  `paddock_agent_running`, `paddock_agent_binary_known`.
- **Attention and findings.** View `attention_condition` (newest: `00130_patch_sla.sql`); the worker's findings
  round turns attention rows into findings (`server/internal/worker/findings.go`).
- **Daily claim.** `vulnerability_sla_summary` is the precedent of "one record per organization and UTC day" claimed
  by the worker (`00130`, `server/internal/app/slasummary.go`).
- **Numbers that exist live.** `server/internal/app/overview.go::Get`, `patchcompliance.go`, `accessreview.go`,
  `findings.go`, `configstatus.go`.
- **Gate functions.** `server/internal/app/rootgrant.go::requireRootGrant` (called from `privileges.go`,
  `usergroups.go`, `users.go`, `devices.go`, `enrollmenttokens.go`, `declarative_exec.go` directly or through
  `grantGuard.check`, `subjectGuard.check`, `requireTokenGroups`), `managedconfig.go::requireSensitiveFile`,
  `dms.go` (`rec.RequireStepUp()` when enabling), `softwaresources.go` and `managedfilesettings.go`
  (`RequiresStepUp` in the spec). `Recorder.RequireStepUp` and `ActionSpec.RequiresStepUp` are in `action.go`.
- **Role snapshot.** `server/internal/app/rolemembership.go` keeps the members of `paddock.<slug>.admins`.
- **Portal.** Vuetify 4 (`server/web/package.json`); no chart library. `KpiStrip.vue`, `DataList.vue`,
  `ConfirmDialog.vue` exist.
- **Canonical JSON.** `pkg/canonicaljson`.

## 3. Binding decisions

### 3.1 Baseline catalog (PDK-1174)

1. New directory `server/internal/inventory/policies/baseline/`, one file per check of §6.1, name `<key>.sql`.
   Each file starts with exactly these comment lines, in this order, then the query:
   `-- title: …`, `-- severity: high|medium|low`, `-- iso: …`, `-- cis: …`, `-- bsi: …`, `-- sets: …`.
   `inventory.Baseline() ([]BaselineCheck, error)` parses them (§6.2); a missing or misordered line is an error that
   fails the server start and a unit test.
2. A baseline query MUST be a single `SELECT 1 …` that returns a row when the host passes; it MUST read only the
   osquery tables `augeas`, `apparmor_profiles`, `deb_packages`, `disk_encryption`, `file`, `kernel_modules`,
   `mounts`, `secureboot`, `shadow`, `system_controls`, `systemd_units` and the fleetd table `fleetd_sshd_config`;
   a `file` or `augeas` constraint MUST be a literal path outside `/home`, `/root`, `/var/lib/paddock` and
   `/etc/ssh/`. A unit test enforces the table list and the path rule on the embedded SQL text.
2a. SSH server settings are read only from `fleetd_sshd_config` (columns `connection_spec`, `keyword`, `value`):
   fleetd runs `sshd -G` (OpenSSH ≥ 9.3; `sshd -T` before) and returns the **effective** configuration, with the
   compiled-in defaults and every `Include`d file (`/etc/ssh/sshd_config.d/*.conf`, where cloud-init writes
   `50-cloud-init.conf`); keywords are lower case. A query uses only rows with `connection_spec = ''` and compares
   `lower(value)`. osquery's built-in `sshd_config` table (osquery ≥ 5.25: one file as written, no `Include`, no
   defaults) and `augeas` on `/etc/ssh/` MUST NOT be used: both report a pass while a drop-in overrides the main
   file. Reason: design review 2026-12-08. Where fleetd lacks the table, the query fails and the check stays
   unanswered, never passing.
3. The `iso` reference is binding as listed in §6.1. The `cis` and `bsi` references MUST be taken from the published
   sources (CIS Ubuntu Linux 24.04 LTS Benchmark; BSI IT-Grundschutz-Kompendium, module SYS.2.3) and listed in
   `docs/compliance/baseline.md`; a reference that cannot be confirmed in the source is written `-`, never guessed.
4. The worker pushes the baseline checks together with the existing policies. The existing three policies and their
   keys are unchanged; `disk_encrypted` is shown as a member of the baseline without a second policy.
5. Wording everywhere: "CIS- and BSI-oriented baseline checks". The strings "CIS compliant", "CIS certified" and
   "BSI certified" MUST NOT appear in the portal, the API or the documents.

### 3.2 Selection, storage, API (PDK-1175)

6. Tables `organization_baseline` and `organization_baseline_exception` (§6.3), RLS, `offboarding_table` rows.
7. `GET /api/v1/settings/baseline` (every organization role) and `PUT` (`org_admin`; body `{enabled,
   exceptions: [{check_key, reason}]}`; `reason` 2–500 characters; unknown key → 422; audit
   `settings.baseline_changed` with `enabled`, the added and the removed exception keys and their reasons).
8. The worker's inventory round stores a `bl_*` result only when the device's organization has `enabled = true` and
   no exception for the key, and deletes stored `bl_*` rows that no longer qualify, in the same round.
   `disk_encrypted` is stored as today.
9. Read endpoints (roles `org_admin`, `org_operator`, `org_auditor`):
   - `GET /api/v1/baseline` → `{enabled, checks: [{key, title, severity, iso, cis, bsi, sets, excepted,
     exception_reason, passing, failing, unanswered}]}` (counts over active devices; zeros while disabled).
   - `GET /api/v1/baseline/{key}/devices` (list contract; filter `result=failing|passing|unanswered`, default
     `failing`; sort `hostname`, `failing_since`; `q` on hostname).
   - `GET /api/v1/devices/{id}/baseline` (list contract; items `{key, title, severity, result, failing_since}`;
     sort `key`, `severity`, `failing_since`).
10. Attention kind `baseline_failed`: one row per active device with at least one stored `bl_*` result that has
    `passing = false` and `failing_since < now() − interval '24 hours'`; `detail` = the number of such checks. The
    migration recreates `attention_condition` from the newest definition in `server/migrations/paddock/` at
    implementation time (as of this plan `00130_patch_sla.sql`; plan M20 PDK-1168 adds `reboot_overdue` in
    parallel) with every existing branch unchanged plus this one.
11. No remediation: M21 changes nothing on a device.

### 3.3 Baseline in the portal (PDK-1176)

12. Page *Baseline* (route `/compliance/baseline`): the switch (administrators), one `DataList` of checks with
    counts, severity, references and the *sets* hint; an exception is added in a `ConfirmDialog` with a reason
    field; a click on a failing count opens the device list of that check. Device page: tab *Baseline* with the
    device's results. The attention page shows `baseline_failed` with message key `attention.baseline_failed`.
13. Every check has the message keys `baseline.<key>.title` and `baseline.<key>.help` (what it checks, how to fix
    it) in both locales.

### 3.4 Compliance snapshots (PDK-1177)

14. Table `compliance_snapshot` (§6.3). The worker gains a round `compliance` (every 15 minutes): for each active
    organization without a row for the current UTC day it computes the metrics of §6.4, inserts the row and records
    `compliance.snapshot_recorded` (actor system; params `day`, `schema`, `metrics_sha256` and the headline numbers
    named in §6.4) with `ActionRunner.RecordOnce` keyed by organization and day, in one transaction with the insert.
15. `metrics_sha256` is the SHA-256 of `canonicaljson` of `metrics`. The row is never updated.
16. Metrics are aggregates only. They MUST NOT contain a device ID, hostname, user name, serial number or any list
    of devices or people.
17. Rows older than 1095 days are deleted by the retention round (store `compliance_snapshot`, `retention.purged`).
18. `paddock_api` gets `SELECT` only on `compliance_snapshot`.

### 3.5 Compliance dashboard (PDK-1178)

19. `GET /api/v1/compliance/current` computes the same metrics live (not stored).
    `GET /api/v1/compliance/snapshots` (list contract: sort `day`, `-day` default; filters `from`, `to` as dates;
    items `{day, taken_at, metrics_sha256, sealed_event_id, metrics}`); `GET /api/v1/compliance/snapshots/{day}`;
    `GET /api/v1/compliance/snapshots/export?from=&to=&format=csv|json` (at most 400 days per request, audit
    `compliance.exported` with the range and format). Roles: `org_admin`, `org_operator`, `org_auditor`.
20. Portal page *Compliance* (route `/compliance`): a date picker (default today = live), a `KpiStrip` of the
    headline numbers for the chosen day, one trend per headline number over 30, 90 or 365 days drawn with Vuetify's
    `v-sparkline`, a table of the baseline checks with their counts on that day, the snapshot's hash with the link
    to its audit event, and the export. No new npm package.
21. The page shows the sentence of §6.6 about what the numbers prove.

### 3.6 Four-eyes: setting, gate, change requests (PDK-1179)

22. Tables `organization_approval_settings` and `change_request` (§6.3), RLS, `offboarding_table` rows.
23. `problem.ApprovalRequired = &Error{Code: "approval_required", Status: 409}`.
24. `app.Approvals` with `Gate(ctx context.Context, q *pgstore.Queries, rec Recorder) error`: nil when the
    organization's `four_eyes_enabled` is false, when the principal is the system, or when `ctx` carries the marker
    of an executing change request (then it calls `rec.SetParam("change_request_id", …)` and
    `rec.SetParam("requested_by", …)`); otherwise `problem.ApprovalRequired`. `Gate` is called **after** the
    existing role and step-up checks at exactly these places: `requireRootGrant`, `requireSensitiveFile`, the
    enable branch of the dead man's switch settings, the software-source create and update, the managed-file
    settings change, and the approval settings change that sets `four_eyes_enabled` to false.
25. `GET /api/v1/settings/approvals` (every organization role), `PUT` (`org_admin`, step-up; audit
    `settings.approvals_changed`): enabling needs at least two **active** organization administrators, else 409
    `second_admin_required`. The count is taken at the request from the identity provider: the members of
    `paddock.<slug>.admins` listed through `ports.UserDirectory.RoleGroupsMembers` with `IdentityUser.Active = true`
    (a deactivated or locked account does not count; the worker's role snapshot has no active flag and is not
    used). A failing listing → 502 `upstream_unavailable`, nothing changes. Disabling passes `Gate`.
26. `paddock-server admin four-eyes disable --org <slug> --reason <text>` (platform scope, on the control-plane
    host): sets the flag to false, audit `organization.four_eyes_disabled_by_platform` in the organization's log.
27. Change-request endpoints (§6.5): create (`org_admin`, step-up; API tokens refused by the step-up rule; 409
    `invalid_state` when four-eyes is off; 422 for an unknown operation or a body the operation's decoder refuses),
    list and detail (`org_admin`, `org_auditor`; list contract: sort `requested_at`, `-requested_at` default;
    filters `state`, `operation`; `q` on reason and requester), approve (`org_admin`, step-up; 403 `self_approval`
    when the caller is the requester; 409 `invalid_state` unless `requested`), reject (`org_admin` other than the
    requester, reason 2–500), cancel (the requester).
28. Approve, in this order: record `change_request.approved`; compare the stored fingerprint with the current one
    (different → state `failed`, `result_code: stale_request`); execute the registry's executor with the approver's
    context plus the marker; state `executed` (with the executed action's event ID) or `failed` (with the problem
    code). The HTTP answer is 200 with the change request in both cases.
29. The worker expires `requested` rows after 7 days (`change_request.expired`, actor system).
30. `PUT /api/v1/config` (declarative): a plan that reaches `Gate` answers 409 `approval_required`; nothing is
    applied (the gate runs inside the apply transaction, which rolls back).
31. `change_request.requested` is added to the security preset of notification destinations.
32. `change_request` rows are deleted 400 days after they left `requested` (retention round, store
    `change_request`).

### 3.7 Four-eyes: operation registry (PDK-1180)

33. `server/internal/transport/http/admin/changerequests.go` holds `var operations = map[string]operation{…}` (the type,
    the map and one reference entry, `updatePermissionProfile`, are built by PDK-1179, so that its create, approve and
    execute path is testable end to end; PDK-1180 adds every other entry and the test of decision 35) with
    `Decode(pathParams map[string]string, body json.RawMessage) (any, error)` (strict: unknown fields refused),
    `Fingerprint(ctx, input) (string, error)` (the target's `updated_at` or `""` for a create) and `Execute(ctx, input)
    error` (calls the same use-case method as the HTTP handler of the operation).
34. The registry MUST contain every admin API operation whose use case can reach `Approvals.Gate`. Starting set,
    derived from the call sites of §2: create and update of permission profiles; create and update of profile
    assignments; create of a user; create of a user group and adding a member; `PUT /devices/{id}/groups`,
    `POST /devices/{id}/approve` and `POST /devices/{id}/release-quarantine` (`Devices.transition` runs
    `subjectGuard`; `PUT /devices/{id}/owners` has no guard and is not in the set); create of an enrollment token; create and update of managed files; `PUT
    /settings/dms`; create and update of software sources; `PUT /settings/managed-files`; `PUT
    /settings/approvals`. The ticket verifies the list against the code and extends it where a call site is missing
    here.
35. A test (`changerequests_registry_test.go`) fails when a use case reaches `Gate` under an operation ID that has
    no registry entry: it runs every admin operation that needs a step-up in the role-matrix fixture with four-eyes
    on and asserts that each 409 `approval_required` operation is a key of `operations`.
35a. No operation whose request body carries a secret value enters the registry: the stored `body` would keep it
    for the organization's retention. A unit test fails when the request schema of a registered operation in
    `api/openapi/admin.yaml` has a property with `writeOnly: true`. If such an operation reaches `Gate`, stop
    (§11).
36. A change request for device hand-over, user offboarding or any operation outside the registry is refused (422).
    Hand-over and offboarding never need one: the hand-over has no root-grant guard (plan M20 decision 30) and the
    offboarding steps only remove rights, so neither reaches `Gate`; with four-eyes on they behave as with it off
    (tested in `four_eyes_test.go`).

### 3.8 Four-eyes in the portal (PDK-1181)

37. When a save answers 409 `approval_required`, the portal opens the dialog *Request approval* (`ConfirmDialog`
    with reason and optional reference) and creates the change request from the same operation, path parameters and
    body. This is implemented once, in the API client layer, for every operation of the registry.
38. Page *Approvals* (route `/approvals`, `DataList`): tabs *Waiting for me*, *My requests*, *All*; detail with the
    operation, a readable summary of the body (key and value lines; managed-file content as a text block), reason,
    reference, requester, state and result. *Approve* and *Reject* open a `ConfirmDialog`; *Approve* is disabled for
    the requester with the explanation. The navigation shows the number of requests waiting for the signed-in
    administrator.
39. Settings page *Approvals* with the switch and the notice of §6.6.

### 3.9 Gates and documents (PDK-1182)

40. Gates of §8; `docs/compliance/baseline.md` (catalog with references), `docs/operations/compliance.md`,
    `docs/operations/approvals.md`; amendments to `privacy.md` (policy table: one row per check with "passes when";
    the sentence "There is no time synchronization policy: …" is replaced, because `bl_time_sync_active` is one,
    by a sentence that names it and keeps the drift measurement from the check-in; and the statement that Fleet
    evaluates and keeps the `bl_*` results of every host, also of organizations that did not switch the baseline
    on, because Fleet policies are global, while Paddock stores them only for organizations that did),
    `retention.md`, `audit-codes.md`, `iso27001-mapping.md` (A.8.9, A.8.1, clause 9.1, A.8.32, A.5.3),
    `residual-risks.md`, `architecture.md` (§9.6, §15, §16.1, §17.1).

### 3.10 Every ticket of this plan

41. Every ticket with a change an operator, administrator or auditor can see adds its fragment
    `changelog.d/<ticket-id>.<section>.md` in the same commit (not only PDK-1182).
42. The ticket that adds an audit code to `server/internal/domain/audit/codes.go` adds the message key
    `audit.<code>` to `server/web/src/locales/en.json` and `de.json` in the same change (the web catalog check
    `server/web/src/lib/catalogCheck.ts` fails otherwise).
43. Every new organization table is registered in `offboarding_table` with a free `delete_order`; the tables of
    §6.3 reference only `organization`, so no lower bound applies.

## 4. Non-goals

- No OpenSCAP, no SCAP content, no agent-side checks, no remediation, no scoring formula beyond counts.
- No per-device-group baseline selection; exceptions are per organization.
- No snapshot of anything personal; no per-user or per-device history; no backfill of days before the release.
- No approval flow for Lock or Destroy (unchanged), platform actions, reveals, or the urgent rollout opt-out.
- No approval through pull-request evidence; no change requests from API tokens or the MCP.
- No chart library.

## 5. Affected files

| Path | Action | Purpose |
| --- | --- | --- |
| `server/internal/inventory/policies/baseline/*.sql` | new | 19 check files (`disk_encrypted` exists) |
| `server/internal/inventory/baseline.go` | new | `Baseline`, `BaselineCheck`, header parser |
| `server/internal/worker/inventory.go`, `compliance.go` (new), `retention.go`, `findings.go` | change | push, filter, snapshots, purge, expiry |
| `server/migrations/paddock/<next>_baseline.sql`, `<next>_compliance_snapshot.sql`, `<next>_change_request.sql` | new | §6.3 |
| `server/internal/domain/compliance/`, `server/internal/domain/changerequest/` | new | metrics schema, states |
| `server/internal/app/baseline.go`, `compliance.go`, `approvals.go`, `changerequests.go` | new | use cases |
| `server/internal/app/rootgrant.go`, `managedconfig.go`, `dms.go`, `softwaresources.go`, `managedfilesettings.go` | change | `Gate` calls only |
| `server/internal/problem/problem.go`, `server/internal/domain/audit/codes.go` | change | code, audit codes |
| `server/internal/transport/http/admin/handlers_baseline.go`, `handlers_compliance.go`, `handlers_approvals.go`, `changerequests.go` | new | handlers, registry |
| `server/cmd/paddock-server/admin.go` | change | `admin four-eyes disable` |
| `api/openapi/admin.yaml` | change | contracts |
| `server/web/src/views/Baseline.vue`, `Compliance.vue`, `Approvals.vue`, `ApprovalSettings.vue`, `DeviceBaseline.vue`; `router.ts`; `locales/`; API client wrapper | new/change | portal |
| `test/acceptance/baseline_test.go`, `compliance_snapshot_test.go`, `four_eyes_test.go` | new | gates |
| `test/system/baseline_test.go`, `suites.txt` | new/change | VM gate |
| `docs/compliance/*.md`, `docs/operations/*.md`, `docs/architecture.md`, `changelog.d/` | change | §3.9 |

MUST NOT be touched: the three existing policy files and their keys; the logic of the gate functions other than the
added `Gate` call; `agent/` (M21 has no agent change); existing migrations.

## 6. Interfaces and data model

### 6.1 Check catalog (binding keys, intent and `iso`; the SQL is written by PDK-1174 within decision 2)

| Key | Passes when | Table | Severity | ISO 27001:2022 | Sets (Paddock feature) |
| --- | --- | --- | --- | --- | --- |
| `disk_encrypted` (existing) | the root file system is on dm-crypt | `mounts`, `disk_encryption` | high | A.8.24 | disk encryption |
| `bl_firewall_enabled` | `ufw.service` is active and `/etc/ufw/ufw.conf` has `ENABLED=yes` | `systemd_units`, `augeas` | high | A.8.20 | managed file + unit |
| `bl_ssh_root_login_disabled` | `openssh-server` is not installed, or the effective `permitrootlogin` is `no` | `deb_packages`, `fleetd_sshd_config` | high | A.8.2, A.8.5 | managed file |
| `bl_ssh_password_auth_disabled` | `openssh-server` is not installed, or the effective `passwordauthentication` is `no` | `deb_packages`, `fleetd_sshd_config` | medium | A.8.5 | managed file |
| `bl_ssh_empty_passwords_disabled` | `openssh-server` is not installed, or the effective `permitemptypasswords` is `no` | `deb_packages`, `fleetd_sshd_config` | high | A.8.5 | managed file |
| `bl_apparmor_enforcing` | at least one AppArmor profile is in enforce mode | `apparmor_profiles` | medium | A.8.7 | — |
| `bl_secure_boot_enabled` | Secure Boot is on | `secureboot` | medium | A.8.1 | — |
| `bl_root_account_locked` | the root account has no usable password | `shadow` | high | A.8.2 | — |
| `bl_no_empty_passwords` | no local account has an empty password | `shadow` | high | A.5.17 | — |
| `bl_auto_updates_active` | `apt-daily-upgrade.timer` is active and `unattended-upgrades` is installed | `systemd_units`, `deb_packages` | high | A.8.8 | updates |
| `bl_time_sync_active` | `systemd-timesyncd.service` or `chrony.service` is active | `systemd_units` | low | A.8.17 | time |
| `bl_no_reboot_pending` | `/var/run/reboot-required` does not exist | `file` | medium | A.8.8 | reboot policy (M20) |
| `bl_core_dumps_restricted` | `fs.suid_dumpable` is `0` | `system_controls` | low | A.8.12 | — |
| `bl_aslr_enabled` | `kernel.randomize_va_space` is `2` | `system_controls` | medium | A.8.7 | — |
| `bl_ptrace_restricted` | `kernel.yama.ptrace_scope` is at least `1` | `system_controls` | low | A.8.7 | — |
| `bl_dmesg_restricted` | `kernel.dmesg_restrict` is `1` | `system_controls` | low | A.8.12 | — |
| `bl_ip_forwarding_disabled` | `net.ipv4.ip_forward` is `0` | `system_controls` | medium | A.8.20 | — |
| `bl_shadow_permissions` | `/etc/shadow` is owned by root and not readable or writable by others | `file` | high | A.8.3 | — |
| `bl_sudoers_permissions` | `/etc/sudoers` is owned by root with mode `0440` | `file` | high | A.8.2 | sudo |
| `bl_legacy_services_absent` | none of `telnetd`, `rsh-server`, `nis`, `tftpd-hpa` is installed | `deb_packages` | medium | A.8.9 | software catalog (forbid) |

### 6.2 Go signatures

```go
// server/internal/inventory/baseline.go
type BaselineCheck struct {
	Key, Title, Severity, ISO, CIS, BSI, Sets, Query string
}
func Baseline() ([]BaselineCheck, error)            // sorted by Key; includes disk_encrypted's metadata
const BaselinePrefix = "bl_"

// server/internal/domain/compliance
const Schema = "paddock.compliance.v1"
type Metrics struct { /* fields of §6.4, json tags as written there */ }
func (m Metrics) SHA256() (string, error)           // over pkg/canonicaljson

// server/internal/app
func (a *Approvals) Gate(ctx context.Context, q *pgstore.Queries, rec Recorder) error
func WithChangeRequest(ctx context.Context, id uuid.UUID, requestedBy string) context.Context
```

### 6.3 Migrations (forward-only; RLS `ENABLE` + `FORCE`; each new table registered in `offboarding_table`)

```sql
CREATE TABLE organization_baseline (
  organization_id uuid PRIMARY KEY REFERENCES organization(id),
  enabled boolean NOT NULL DEFAULT false, updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid
);  -- grants: paddock_api SELECT/INSERT/UPDATE; paddock_worker SELECT
CREATE TABLE organization_baseline_exception (
  organization_id uuid NOT NULL REFERENCES organization(id), check_key text NOT NULL,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  created_at timestamptz NOT NULL DEFAULT now(), created_by uuid,
  PRIMARY KEY (organization_id, check_key)
);
CREATE TABLE compliance_snapshot (
  organization_id uuid NOT NULL REFERENCES organization(id), day date NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT now(), schema text NOT NULL,
  metrics jsonb NOT NULL, metrics_sha256 text NOT NULL CHECK (metrics_sha256 ~ '^[0-9a-f]{64}$'),
  sealed_event_id uuid NOT NULL,
  PRIMARY KEY (organization_id, day)
);  -- grants: paddock_worker SELECT/INSERT/DELETE; paddock_api SELECT
CREATE TABLE organization_approval_settings (
  organization_id uuid PRIMARY KEY REFERENCES organization(id),
  four_eyes_enabled boolean NOT NULL DEFAULT false, updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid
);
CREATE TABLE change_request (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organization(id),
  operation text NOT NULL, path_params jsonb NOT NULL DEFAULT '{}', body jsonb NOT NULL,
  fingerprint text NOT NULL DEFAULT '',
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  change_ref text CHECK (char_length(change_ref) <= 200),
  state text NOT NULL CHECK (state IN ('requested','executed','failed','rejected','cancelled','expired')),
  requested_by uuid NOT NULL, requested_by_name text NOT NULL, requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_by uuid, decided_by_name text, decided_at timestamptz, decision_reason text,
  result_code text, executed_event_id uuid
);
CREATE INDEX change_request_org_state_idx ON change_request (organization_id, state, requested_at DESC);
```

### 6.4 Snapshot metrics `paddock.compliance.v1` (all integers; headline numbers marked *)

```json
{
  "devices":        {"active*": 0, "pending": 0, "quarantined": 0, "report_only": 0},
  "encryption":     {"compliant*": 0, "managed": 0},
  "agent":          {"current*": 0, "outdated": 0},
  "contact":        {"stale_warning": 0, "stale_critical*": 0},
  "updates":        {"security_overdue*": 0, "reboot_pending": 0},
  "vulnerabilities": {"critical_open": 0, "high_open": 0, "devices_past_sla*": 0},
  "baseline":       {"enabled": 0, "devices_evaluated": 0, "devices_all_passing*": 0,
                     "checks": [{"key": "bl_firewall_enabled", "passing": 0, "failing": 0, "unanswered": 0}]},
  "findings":       {"tamper_open*": 0, "tamper_open_older_7d": 0},
  "configuration":  {"devices_failed": 0},
  "access":         {"org_admins": 0, "org_operators": 0, "org_auditors": 0, "api_tokens_active": 0}
}
```

Each number has the definition of the live view it comes from (`overview.go`, `patchcompliance.go`,
`accessreview.go`, `findings.go`, `configstatus.go`); `updates.reboot_pending` counts `reboot_required` from the
health report and does not depend on M20.

*Amended: the amendment "2026-12-08 a" at the end of this plan replaces this schema and gives the binding source of
every number.*

### 6.5 Change-request API

```
POST /api/v1/change-requests                 {operation, path_params, body, reason, change_ref?}  → 201 ChangeRequest
GET  /api/v1/change-requests                 list contract
GET  /api/v1/change-requests/{id}            ChangeRequest
POST /api/v1/change-requests/{id}/approve    {}                 → 200 ChangeRequest (state executed | failed)
POST /api/v1/change-requests/{id}/reject     {reason}           → 200
POST /api/v1/change-requests/{id}/cancel     {}                 → 200
ChangeRequest: {id, operation, path_params, body, reason, change_ref, state, requested_by_name, requested_at,
                expires_at, decided_by_name, decided_at, decision_reason, result_code, executed_event_id}
```

Problem codes: `approval_required` (409, new), `second_admin_required` (409, new), `self_approval` (403, new),
`stale_request` (as `result_code` only), `invalid_state` (409), `invalid_request` (422), `step_up_required` (403),
`not_found` (404; also across organizations).

Audit codes (new): `settings.baseline_changed`, `compliance.snapshot_recorded`, `compliance.exported`,
`settings.approvals_changed`, `organization.four_eyes_disabled_by_platform`, `change_request.requested`,
`change_request.approved`, `change_request.rejected`, `change_request.cancelled`, `change_request.expired`.
Audit params MUST NOT contain a change request's `body`; they carry `operation`, `reason`, `change_ref` and the
SHA-256 of the canonical body.

### 6.6 Binding texts (English; German complete, wording free)

- Compliance page: `These numbers describe what the devices and Paddock reported on that day. A check on a device
  can be falsified by someone with administrator rights on that device. Each day's numbers are sealed in the audit
  log; the hash shown here must equal the hash in the linked audit event.`
- Baseline page: `CIS- and BSI-oriented baseline checks. This is not a CIS benchmark assessment and not a BSI
  certification.`
- Approval setting: `With four-eyes approval, a change that grants administrator rights on devices or writes a
  sensitive file takes effect only after a second organization administrator approved it. Requests expire after 7
  days. If your organization loses its second administrator, the platform operator can switch this off.`

## 7. Steps (tickets, in order)

| # | Ticket | Content | Depends on | Risk |
| --- | --- | --- | --- | --- |
| 1 | PDK-1174 | §3.1 catalog, parser, push | — | medium |
| 2 | PDK-1175 | §3.2 selection, storage filter, API, attention | 1174 | medium |
| 3 | PDK-1176 | §3.3 baseline portal | 1175 | low |
| 4 | PDK-1177 | §3.4 snapshots, sealing, retention | 1175 (baseline numbers) | high |
| 5 | PDK-1178 | §3.5 dashboard API and portal | 1177 | medium |
| 6 | PDK-1179 | §3.6 setting, gate, change requests; registry type and the reference entry `updatePermissionProfile` (decision 33) | — | high |
| 7 | PDK-1180 | §3.7 every other registry entry, decisions 35 and 35a | 1179 | high |
| 8 | PDK-1181 | §3.8 approvals portal | 1180 | medium |
| 9 | PDK-1182 | §3.9 gates and documents | all | medium |

Lanes: {1174 → 1175 → 1176, 1177 → 1178} and {1179 → 1180 → 1181} are independent. PDK-1179 MUST NOT ship in a release
without PDK-1180: between the two, a gated operation answers 409 that cannot yet be requested. Result and check of each
step are the acceptance criteria of its ticket; every step is verified with the Go tests of the touched packages and the
gate named in §8, and leaves `make lint test` green.

## 8. Tests and gates

- **Unit:** header parser (missing, misordered, unknown severity); the table and path rule over every embedded
  query (osquery `sshd_config` and `augeas` on `/etc/ssh/` refused); decision 35a's `writeOnly` rule;
  `Metrics.SHA256` stability; change-request state machine; registry decoders refuse unknown fields.
- **Integration:** worker stores `bl_*` only for enabled organizations and deletes on disable and on exception;
  attention branch after 24 hours (`failing_since` backdated); enabling four-eyes with two administrators of whom one is
  deactivated in the directory fake → 409 `second_admin_required`; snapshot claimed once per day under two concurrent
  workers; snapshot row and audit event in one transaction; `Gate` at each call site with four-eyes on and off; approve
  with a changed fingerprint; expiry; RLS: a second organization gets 404 for every new resource.
- **Acceptance:** `baseline_test.go` (settings, exceptions with reasons, counts, per-device list, auditor reads,
  operator cannot write); `compliance_snapshot_test.go` (a snapshot exists after the round, its hash equals the audit
  event's, export, range limit); `four_eyes_test.go` (enable needs two administrators; a root-granting profile change
  answers 409; request, self-approval 403, approval by a second administrator executes it and the profile's audit event
  names the change request; reject; cancel; expiry with `expires_at` backdated; declarative apply 409; API token
  refused; platform CLI disables; with four-eyes on, a hand-over by an operator succeeds). Time is never scaled: gates
  backdate rows as `test/acceptance/inventory_test.go` does; no clock hook is added. Role-matrix and list-contract gates
  cover every new operation.
- **System (`test/system/baseline_test.go`, both VMs, suite `misc`):** `TestBaselineGates`: every check of §6.1
  returns an answer (none stays unanswered after two inventory cycles), and for each check the test puts the VM
  into a failing state and back and sees fail and pass (checks that cannot be toggled on a VM — Secure Boot — are
  asserted to answer consistently with `mokutil --sb-state`). For the SSH checks the failing state is set **only**
  by a drop-in `/etc/ssh/sshd_config.d/00-paddock-gate.conf` (for example `PasswordAuthentication yes`) while
  `/etc/ssh/sshd_config` says `no`; the check MUST fail.

## 9. Acceptance criteria

- **AUD-12-1** Given an organization with the baseline on, then an operator sees per check how many devices pass,
  fail and have not answered, and per device every check's result; an auditor sees the same and cannot change it.
- **AUD-12-2** Given an exception with a reason, then the check no longer counts, no result of it is stored for the
  organization, and the audit log shows who excepted it and why.
- **AUD-12-3** Given an organization with the baseline off, then no `bl_*` result of its devices is stored.
- **AUD-13-1** Given a day in the past with a snapshot, when an auditor picks that day, then the auditor sees that
  day's numbers and a hash that equals the hash in `compliance.snapshot_recorded` of that day.
- **AUD-13-2** A snapshot contains no device or user identifier (schema test over every key and value type).
- **AUD-15-1** Given four-eyes on, when an administrator saves a change that grants root in effect, then nothing
  changes, the administrator is offered to request approval, a second administrator sees the request with its
  content and reason, and after approval the change is in force and three audit events exist (requested, approved,
  the change itself naming the request).
- **AUD-15-2** The requester cannot approve the own request (403); an operator and an API token can neither request
  nor approve; an auditor can read requests.
- **AUD-15-3** Given four-eyes off, every operation behaves exactly as before M21 (existing gates unchanged).

## 10. Freedoms

The SQL text of each check within decision 2 and the "passes when" column; internal names; query shapes; the layout
of the pages within `DataList`, `KpiStrip`, `ConfirmDialog` and `v-sparkline`; the German texts; how the role-matrix
fixture enumerates step-up operations for decision 35.

## 11. Stop conditions

Stop and report when: a check of §6.1 cannot be written with the allowed tables on one of the two test VMs (do not drop
or weaken it silently); `fleetd_sshd_config` is not a released fleetd table yet (fleetd 1.64.0 shipped it as `sshd_config`; the
rename is merged upstream but unreleased, and on osquery ≥ 5.25 osquery's own `sshd_config` shadows the old name). This
is not a stop: when the fleetd that `make fleetd-deb` packages for the test VMs has no `fleetd_sshd_config`, PDK-1174
ships the catalog without the three `bl_ssh_*` checks and the lead opens a follow-up ticket that adds them once a
released fleetd carries the table; `docs/compliance/baseline.md` names that minimum fleetd version. Never fall back to
osquery's `sshd_config` or `augeas`; a registry operation's body carries a secret (decision 35a); Fleet free refuses the number of
policies; a metric of §6.4 has no existing live definition; a use case reaches a gate without passing through a function
listed in decision 24; executing an operation from the registry would need a code path other than the use-case method
the handler calls; a new npm package or Go module would be needed; the role snapshot is not readable from the api role.

## 12. Risks and open points

- A wrong query reports a compliant fleet as failing (or the reverse): the system gate toggles every check.
- A gate call site is missed and a root grant bypasses four-eyes: decision 35's test, and the gate lives in the
  shared functions.
- Replay against a moved target: fingerprint and `stale_request`.
- Fleet policies are global: every host evaluates the `bl_*` queries and Fleet keeps their results, also for
  organizations that left the baseline off; Paddock filters at storage (decision 8). `privacy.md` says so
  (decision 40). Evaluating only opted-in hosts would need Fleet team policies, which this plan does not use.
- Settled by the maintainer on 2026-12-08: CIS and BSI section numbers are shown as references with the disclaimer
  of §6.6; snapshots are aggregates and are kept 1095 days; a pull-request review does not count as approval and the
  declarative path answers 409 while four-eyes is on; only administrators create change requests; the platform
  switch-off is the audited operator command of decision 1 of ADR 0061. The new data of this plan (snapshot metrics,
  baseline results, change requests) is approved for `privacy.md`.
- Release fit: if 0.1.0-alpha.12 runs late, the four-eyes tickets (PDK-1179 to PDK-1181 and their part of PDK-1182)
  move to 0.1.0-alpha.13 first.

## Amendment 2026-12-08 a (architect, PDK-1177) — snapshot metric definitions

Status: Accepted (architect, 2026-12-08). Binding; where it contradicts §6.4 or decision 14, it wins. Trigger: the
PDK-1177 implementer stopped at the §11 condition "a metric of §6.4 has no existing live definition"
(`encryption.managed`, `baseline.devices_evaluated`, `baseline.devices_all_passing`, `findings.tamper_open_older_7d`)
and found three live candidates for `vulnerabilities.critical_open`/`high_open` and a period count, not a current
count, for `access.api_tokens_active`. This amendment gives every number of the schema one source. Verified against
`origin/cluster/alpha12-features` at `6448f7c5` and the PDK-1175 branch (`origin/PDK-1175-baseline-selection-api`,
PR #762) on 2026-12-08.

1. **Schema id stays `paddock.compliance.v1`.** No `compliance_snapshot` row exists anywhere yet: PDK-1177 writes the
   first one, and this amendment lands before it. `v1` is the schema of point 2. Any change to a key or a definition
   after PDK-1177 is merged MUST use a new schema id (`paddock.compliance.v2`).
2. **Schema** (replaces the JSON of §6.4; `*` marks a headline number and is not part of the key; all values are
   integers except `baseline.checks[].key`; `baseline.checks` lists every check of `inventory.Baseline()` in its
   order, sorted by key):
   ```json
   {
     "devices":         {"active*": 0, "pending": 0, "quarantined": 0, "report_only": 0},
     "encryption":      {"compliant*": 0, "not_encrypted": 0, "partial": 0, "not_reported": 0},
     "agent":           {"current*": 0, "outdated": 0},
     "contact":         {"stale_warning": 0, "stale_critical*": 0},
     "updates":         {"security_overdue*": 0, "reboot_pending": 0},
     "vulnerabilities": {"cves_critical": 0, "cves_high": 0, "devices_past_sla*": 0},
     "baseline":        {"enabled": 0, "devices_evaluated": 0, "devices_all_passing*": 0,
                         "checks": [{"key": "bl_aslr_enabled", "excepted": 0, "passing": 0, "failing": 0, "unanswered": 0}]},
     "findings":        {"tamper_open*": 0, "tamper_open_older_7d": 0},
     "configuration":   {"devices_failed": 0},
     "access":          {"org_admins": 0, "org_operators": 0, "org_auditors": 0, "api_tokens_active": 0}
   }
   ```
   Changes against §6.4: `encryption.managed` is dropped and replaced by the three remaining overview buckets;
   `vulnerabilities.critical_open`/`high_open` are renamed `cves_critical`/`cves_high` (the unit is a CVE, not a
   device); `baseline.checks[]` gains `excepted`. The headline numbers (and so the params of
   `compliance.snapshot_recorded`) are unchanged: `devices.active`, `encryption.compliant`, `agent.current`,
   `contact.stale_critical`, `updates.security_overdue`, `vulnerabilities.devices_past_sla`,
   `baseline.devices_all_passing`, `findings.tamper_open`.
3. **One computation, one transaction, one instant.** `server/internal/app/compliance.go` MUST contain
   `func complianceMetricsIn(ctx context.Context, q *pgstore.Queries, now time.Time) (compliance.Metrics, error)`.
   The worker round calls it inside the organization transaction that inserts the `compliance_snapshot` row (decision
   14), and `GET /api/v1/compliance/current` (PDK-1178) MUST call the same function inside its own `InOrg`
   transaction; no second implementation of any number exists. `now` is the reference instant of every
   time-dependent number below. Where a source below is the body of an app method that opens its own transaction
   (`Baseline.Overview`), PDK-1177 MUST move that body into a function taking `(ctx, q)` and let the method call it,
   with no change of behaviour.
   Sources that use the database's `now()` (the contact buckets of `OverviewDevices`, the security-overdue count of
   `CountDevices`, the `api_token_listed` view) share the transaction's `now()`, which may differ from `now` by the
   transaction's age; tests build their fixtures relative to the database time for those numbers and pin `now` only
   for the numbers computed from it (the 168-hour tamper count, patch SLA).
4. **Capped counts.** A number whose source is a list's count query passes `CountLimit: countLimit`
   (`server/internal/app/app.go`, `ListMaxRows + 1` = 10001), exactly as `Overview.Get` and the lists do, so the
   number equals the list total. A stored 10001 means "more than 10000". This applies to `updates.security_overdue`,
   `vulnerabilities.cves_critical`, `vulnerabilities.cves_high`, `findings.tamper_open`,
   `findings.tamper_open_older_7d` and `access.api_tokens_active`.
5. **Sources** (queries in `server/internal/adapters/postgres/queries/`; "active" = `device.state = 'active'`):

   | Metric | Source and filter | Devices |
   | --- | --- | --- |
   | `devices.active`, `.pending`, `.quarantined` | `OverviewDevices` columns `active`, `pending`, `quarantined` | by state |
   | `devices.report_only` | `OverviewConfiguration.report_only_devices` | active |
   | `encryption.compliant` | `OverviewEncryption.encrypted` (`health.disk.state = 'compliant'`) | active |
   | `encryption.not_encrypted` | `OverviewEncryption.not_encrypted` | active |
   | `encryption.partial` | `OverviewEncryption.partial` (states `unmanaged`, `tpm_missing`, `tpm_pin_missing`, `unlock_mode_mismatch`, `escrow_pending`) | active |
   | `encryption.not_reported` | `OverviewEncryption.not_reported` (no disk state) | active |
   | `agent.current`, `.outdated` | `OverviewUpdates.agent_on_current`, `.agent_outdated` | active |
   | `contact.stale_warning`, `.stale_critical` | `OverviewDevices.silent`, `.silent_critical` | active |
   | `updates.security_overdue` | `CountDevices{States: ["active"], SecurityOverdueWindow: securityOverdueInterval(), CountLimit: countLimit}` (as `Overview.Get`) | active |
   | `updates.reboot_pending` | `OverviewUpdates.reboot_required` | active |
   | `vulnerabilities.cves_critical` | `CountVulnerabilities{Severities: ["critical"], CountLimit: countLimit}`, `QPattern` nil | findings on active and quarantined devices |
   | `vulnerabilities.cves_high` | `CountVulnerabilities{Severities: ["high"], CountLimit: countLimit}`, `QPattern` nil | as above |
   | `vulnerabilities.devices_past_sla` | `patchsla.Compute(in).Summary.Breached`, `in` from `patchComplianceInput(ctx, q, uuid.NullUUID{}, now)` (all groups) | as the patch report |
   | `baseline.enabled` | `loadBaselineSelection(ctx, q).Enabled` (PDK-1175): 1 or 0 | — |
   | `baseline.checks[]` | the transaction body of `Baseline.Overview` (point 3): `key`, `passing`, `failing`, `unanswered`; `excepted` = 1 when the check has a row in `organization_baseline_exception`, else 0 | active |
   | `baseline.devices_evaluated`, `.devices_all_passing` | new query `BaselineDeviceTotals` (point 6) | active |
   | `findings.tamper_open` | `CountFindings{Kind: "tamper", Statuses: ["open", "acknowledged", "in_progress"], Cleared: false, CountLimit: countLimit}`, all other filters nil | every device state (as the findings list) |
   | `findings.tamper_open_older_7d` | new query `CountLiveTamperFindingsOpenedBefore` (point 7) | as `tamper_open` |
   | `configuration.devices_failed` | `OverviewConfiguration.failed_devices` | active |
   | `access.org_admins`, `.org_operators`, `.org_auditors` | number of rows of `ListOrganizationRoleMembers` with `role` = `principal.RoleOrgAdmin`, `RoleOrgOperator`, `RoleOrgAuditor` (the access review's `Roles[].Members.Total`) | — |
   | `access.api_tokens_active` | `CountApiTokens{Statuses: ["active"], CountLimit: countLimit}`, `QPattern` nil (view `api_token_listed`: `revoked_at IS NULL AND expires_at > now()`) | — |

   Reasons for the two ambiguous ones. `cves_*` uses the vulnerability list's own count: each CVE is classed once by
   the highest severity any of its findings carries, the number equals the total of the vulnerability list filtered
   by that severity, and `cves_critical + cves_high` equals the overview's `CriticalHighCVEs` below the cap. The
   overview's device buckets were not taken because a device counts only in its worst bucket (a device with a
   critical CVE hides its high ones), and the patch report's `BySeverity` was not taken because it counts only
   findings with a fix. `api_tokens_active` is the API token list's `status=active` total at `now()`; it includes a
   token whose creator is disabled (the list shows it as active, authentication refuses it). The access review's
   period count (`CountAccessReviewTokens`) is not used.
6. **Baseline device totals.** Let *A* be the applicable checks: the keys of `inventory.Baseline()` (which includes
   `disk_encrypted`) minus the keys in `organization_baseline_exception` — the same set `Baseline.DeviceResults`
   builds. When the baseline is off or *A* is empty, both numbers are 0 and the query is not called. Otherwise:
   - `devices_evaluated` = active devices that have a stored `inventory_policy_result` row for **every** key in *A*;
   - `devices_all_passing` = active devices that have a stored row for every key in *A* **and** `passing = true` in
     every one of them.
   No 24-hour grace applies (unlike the attention kind `baseline_failed`): a single stored `passing = false` excludes
   the device. A device without a row for one key in *A* (unanswered) counts in neither number. Query, added to
   `server/internal/adapters/postgres/queries/baseline.sql` (the primary key `(device_id, policy_key)` makes each
   pair one row; the caller passes *A* without duplicates):
   ```sql
   -- name: BaselineDeviceTotals :one
   -- Active devices with a stored result for every applicable check, and those of them whose every such result passes
   -- (plan M21 amendment 2026-12-08 a). @keys are the applicable checks, distinct and not empty.
   SELECT count(*) FILTER (WHERE t.answered = cardinality(@keys::text[]))::int AS evaluated,
          count(*) FILTER (WHERE t.answered = cardinality(@keys::text[]) AND t.passed = t.answered)::int AS all_passing
   FROM (SELECT r.device_id, count(*) AS answered, count(*) FILTER (WHERE r.passing) AS passed
         FROM inventory_policy_result r JOIN device d ON d.id = r.device_id AND d.state = 'active'
         WHERE r.policy_key = ANY(@keys::text[])
         GROUP BY r.device_id) t;
   ```
   Invariants (tested): `devices_all_passing ≤ devices_evaluated ≤ devices.active`; while the baseline is on, for
   every non-excepted check `passing + failing + unanswered = devices.active` and `devices_evaluated ≤ passing +
   failing`, and `devices_all_passing ≤ passing`.
7. **Tamper findings older than 7 days.** `tamper_open_older_7d` = the findings counted by `tamper_open` whose
   `opened_at < now − 168 hours` (`now` of point 3; 168 hours, not calendar days). `opened_at` is kept when a
   finding is reopened, so a reopened finding counts from its first opening. An auditor checks the number in the
   findings list (kind tamper, the three live statuses, sorted by `opened_at`). Query, added to
   `server/internal/adapters/postgres/queries/findings.sql`:
   ```sql
   -- name: CountLiveTamperFindingsOpenedBefore :one
   -- The live tamper findings opened before @opened_before (plan M21 amendment 2026-12-08 a); the same rows as
   -- CountFindings with kind tamper, the live statuses and cleared false.
   SELECT count(*) FROM (
     SELECT 1 FROM finding f JOIN device d ON d.id = f.device_id
     WHERE f.kind = 'tamper' AND f.status IN ('open', 'acknowledged', 'in_progress') AND f.cleared_at IS NULL
       AND f.opened_at < @opened_before::timestamptz
     LIMIT @count_limit
   ) matching;
   ```
   called with `OpenedBefore: now.Add(-168 * time.Hour)`, `CountLimit: countLimit`.
8. **Privacy.** Every number is an aggregate; `baseline.checks[].key` is a catalog key and `excepted` an organization
   setting. No device ID, hostname, user name, serial number, list of devices or people, or ranking is added. ADR 0060
   decision 4 ("metrics in the schema `paddock.compliance.v1` … the headline numbers … aggregates only") stays
   correct as written; the ADR is not amended.
9. **Tests (PDK-1177, in addition to §8).** Integration, one fixture organization, `now` fixed:
   - every number with a source in point 5 equals that source called in the same transaction (the overview numbers
     equal `Overview.Get`, `cves_critical + cves_high` equals `CriticalHighCVEs`, `api_tokens_active` equals the
     token list's `status=active` total, the role counts equal the access review's totals);
   - baseline: devices D1 (all applicable passing), D2 (one failing), D3 (one key unanswered), D4 quarantined with all
     passing → `devices_evaluated = 2`, `devices_all_passing = 1`; a failing result of an excepted check on D1 keeps D1
     passing; a failing stored `disk_encrypted` on D1 without an exception removes D1; baseline off → both 0 and every
     check's counts 0; every check excepted → both 0; `excepted = 1` exactly for the excepted keys;
   - tamper: live findings with `opened_at = now − 169 h`, `now − 167 h`, and a resolved one at `now − 200 h` →
     `tamper_open = 2`, `tamper_open_older_7d = 1`; a reopened finding with an old `opened_at` counts;
   - the invariants of point 6;
   - the schema test of the ticket walks the keys of point 2 exactly (no missing, no extra key).

## Amendment 2026-12-08 b (architect, PDK-1177) — worker access for `api_tokens_active`

Status: Accepted (architect, 2026-12-08). Binding; where it contradicts amendment 2026-12-08 a point 5 or decision 14,
it wins. Trigger: the snapshot runs in the worker role (`paddock_worker`), which has no policy and no grant on
`api_token`, so `CountApiTokens` would return 0 there. A table policy plus a column grant for the worker was proposed
and is **rejected**: migration `00134_offboarding_job.sql` chose "a function instead of a grant on api_token … the
worker never reads token rows", and a column grant would give the worker every token's name, role, prefix and creator
for a single number.

1. The worker gets **no** policy on `api_token`, **no** grant on `api_token` (no column grant either) and **no** grant
   on `api_token_listed`. The migration of PDK-1177 (`00180_compliance_snapshot.sql`) MUST NOT contain them.
2. The same migration adds one SECURITY DEFINER function, following the definer conventions of `00034` and `00134`
   (schema-qualified tables, `search_path = pg_catalog, public, pg_temp`, `REVOKE ALL … FROM PUBLIC`, execute for the
   worker only). It reads the organization only from `paddock.org_id` (no `missing_ok`, so a missing context fails):
   ```sql
   -- The active API tokens of the context organization for the compliance snapshot (plan M21 amendment 2026-12-08 b):
   -- the same rows as api_token_listed with status active. A function instead of a grant: the worker never reads
   -- token rows.
   -- +goose StatementBegin
   CREATE FUNCTION paddock_compliance_active_api_tokens(count_limit integer) RETURNS bigint
     LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
     SELECT count(*) FROM (
       SELECT 1 FROM public.api_token t
       WHERE t.organization_id = current_setting('paddock.org_id')::uuid
         AND t.revoked_at IS NULL AND t.expires_at > now()
       LIMIT count_limit
     ) matching
   $$;
   -- +goose StatementEnd
   REVOKE ALL ON FUNCTION paddock_compliance_active_api_tokens(integer) FROM PUBLIC;
   GRANT EXECUTE ON FUNCTION paddock_compliance_active_api_tokens(integer) TO paddock_worker;
   ```
3. The source of `access.api_tokens_active` in amendment a point 5 becomes the new query
   below, added to `server/internal/adapters/postgres/queries/api_token.sql`:
   ```sql
   -- name: ComplianceActiveApiTokens :one
   SELECT paddock_compliance_active_api_tokens(@count_limit::int)::bigint AS active;
   ```
   called with `countLimit`. The definition is unchanged (the list's `status=active` total at the transaction's
   `now()`), so the schema id stays `paddock.compliance.v1`.
4. Tests (in addition to amendment a point 9): the equality test of `api_tokens_active` against the token list's
   `status=active` total stays and runs the function in the worker role; tokens revoked, expired and of another
   organization are not counted; a worker-role `SELECT` on `api_token` and on `api_token_listed` fails with
   `insufficient_privilege`; the function without `paddock.org_id` set fails.

## Amendment 2026-12-09 a (architect, PDK-1178) — api access for the live `api_tokens_active`

Status: Accepted (architect, 2026-12-09). Binding; it extends amendment 2026-12-08 b point 2 ("execute for the worker
only") and changes nothing else of amendments a and b. Trigger: `GET /api/v1/compliance/current` runs in the api role
(`paddock_api`) and MUST call `complianceMetricsIn` (amendment 2026-12-08 a point 3), which reads
`access.api_tokens_active` through `ComplianceActiveApiTokens`, that is through
`paddock_compliance_active_api_tokens(integer)`. `paddock_api` has no EXECUTE on that function, so the live view would
fail with `insufficient_privilege`. Verified against `origin/cluster/alpha12-features` at `4f551316` on 2026-12-09.

Options considered:

- (a) `GRANT EXECUTE` on the function to `paddock_api` — **chosen**.
- (b) Another source in the api role (`CountApiTokens` on `api_token_listed`), chosen by a parameter or a branch in
  `complianceMetricsIn` — rejected: it is a second implementation of one number, which amendment 2026-12-08 a point 3
  forbids, and the live number and the stored number could drift apart unnoticed.
- (c) Leave `api_tokens_active` out of the live view or copy it from the latest snapshot — rejected: `current` would
  no longer return the `Metrics` shape "computed live" (decision 19), and a number up to 24 hours old would stand next
  to live numbers without a mark.

Why (a) adds no access. `paddock_api` already holds `SELECT, INSERT, UPDATE` on `api_token` under the policy `tenant`
(`organization_id = current_setting('paddock.org_id')::uuid`, migration `00030_api_tokens.sql`). The function returns
one count of rows the api role can already read in the same transaction; it takes no organization parameter and reads
the organization only from `paddock.org_id` without `missing_ok`, which `db.OrgPool.InOrg` sets from the authenticated
principal. The scoping under the api role is therefore the scoping of the `tenant` policy, and a transaction without
an organization context fails. The function runs as `paddock_owner` (BYPASSRLS), so its `WHERE` clause is the only
filter; the function body MUST NOT be changed by PDK-1178.

1. **Migration.** PDK-1178 adds one forward-only migration with the provisional name
   `server/migrations/paddock/00183_compliance_tokens_api_execute.sql` (the lead renumbers it to the cluster tip + 1
   at merge). Exact content:
   ```sql
   -- The live compliance view (GET /api/v1/compliance/current, plan M21 amendment 2026-12-09 a) computes the same
   -- metrics as the snapshot in the api role, so the api role may run the count of active API tokens. It adds no
   -- access: paddock_api already reads api_token under its tenant policy, and the function reads the organization
   -- only from paddock.org_id. Forward-only: there is no Down migration.
   -- +goose Up
   GRANT EXECUTE ON FUNCTION paddock_compliance_active_api_tokens(integer) TO paddock_api;

   -- +goose Down
   ```
   The migration MUST NOT contain anything else. `00180_compliance_snapshot.sql` MUST NOT be edited (it is applied).
2. **No other grant.** No role gets a new grant or policy on `api_token` or `api_token_listed`. No role other than
   `paddock_worker` and `paddock_api` gets EXECUTE on the function. Amendment 2026-12-08 b point 1 (nothing on
   `api_token` for the worker) stays.
3. **No code branch.** `complianceMetricsIn`, `ComplianceActiveApiTokens` and the function stay unchanged.
   `complianceMetricsIn` MUST NOT learn which role runs it. The handler of `current` calls it inside one `InOrg`
   transaction with `now` = the server's current time.
4. **Who sees the number.** `access.api_tokens_active` is shown in the live view to `org_admin`, `org_operator` and
   `org_auditor`, exactly as in the stored snapshots these roles already read (decision 19). It is a count; no token
   name, prefix, role or creator is returned.
5. **Tests (PDK-1178, in addition to §8),** integration in `server/internal/app/compliance_integration_test.go`,
   new test `TestComplianceAPITokenCount`:
   - role `paddock_api` with `paddock.org_id` = organization A: `SELECT paddock_compliance_active_api_tokens(10001)`
     equals `SELECT count(*) FROM api_token_listed WHERE status = 'active'` in the same transaction, with one active,
     one revoked and one expired token in A and one active token in organization B (expected: 1);
   - the same statement with `paddock.org_id` = B returns B's count (1) and not A's;
   - role `paddock_api` without `paddock.org_id`: the statement fails;
   - the grantees are closed: the roles returned by
     `SELECT r.rolname FROM pg_roles r JOIN pg_proc p ON p.oid = 'paddock_compliance_active_api_tokens(integer)'::regprocedure WHERE r.rolname LIKE 'paddock\_%' AND NOT r.rolsuper AND r.oid <> p.proowner AND has_function_privilege(r.oid, p.oid, 'EXECUTE')`
     are exactly `paddock_api` and `paddock_worker` (the query covers every role the test database has, including a
     grant to PUBLIC), and role `paddock_platform` with `paddock.org_id` = A fails on the statement with
     `insufficient_privilege` (42501);
   - `TestComplianceWorkerTokenRead` stays unchanged and green.
   The use-case test of `current` runs through the organization pool in the api role (not the superuser pool) and
   asserts `access.api_tokens_active` equals the token list's `status=active` total.
6. **Stop condition (added to §11).** `current` needs any further grant, policy or definer function for the api role
   beyond point 1 → stop and report; do not add it.
7. **ADRs.** ADR 0060 is not amended: its decision 4 names the schema and the aggregates-only rule, not database
   grants. No changelog entry beyond the ticket's `changelog.d/PDK-1178.added.md`.

## Amendment 2026-12-09 b (architect, PDK-1180) — enrollment tokens and one-time secrets under four-eyes

Status: Accepted (architect, 2026-12-09). Binding; where it contradicts decisions 34, 35 or 37, it wins. ADR 0061 is
amended on the same day (its decision 5). Trigger: `createEnrollmentToken` returns the token secret and the enrollment
configuration only in its own 201 response (`app.CreatedToken`; the server stores only `secret_sha256`). Decision 28
executes an approved operation inside the approver's `approve` request and answers with the change request, so the
secret of a token created that way would reach nobody and the token could never be used.

Options weighed:

- **(a) Keep `createEnrollmentToken` out of the registry.** + No secret takes a new path; no stored secret; the
  second administrator approves a named device entering a root-granting device group instead of a token that can
  enroll up to 1000 unknown devices into it. − With four-eyes on, a device cannot be enrolled straight into a
  root-granting device group; each device needs one change request. **Chosen**, with a problem code of its own
  (point 2), so the administrator sees the way forward.
- **(b) Return the secret in the approve response.** − The approver, not the requester, holds the secret and has to
  pass it on outside Paddock; `ChangeRequest` (a resource that the list, the detail and auditors read) would get a
  field that is filled in exactly one response; every later operation with a one-time secret would follow the
  pattern. Rejected.
- **(c) Gate only tokens that approve automatically.** − Splits `requireRootGrant` (step-up and gate are one function
  by decision 24 and plan M8s decision 7g-ter); the auto-approve token stays unusable; for the other tokens it
  saves nothing against (a), because approving the pending device is gated as well (one change request per device
  either way). Rejected.
- **(d1) Keep the secret until the requester fetches it once.** − The server would store a usable enrollment secret
  (today: a hash only), in a new column with its own encryption, expiry and retention. Rejected.
- **(d2) A requestable token whose secret is issued after approval by a separate operation** (new `POST
  /enrollment-tokens/{id}/…` that replaces `secret_sha256` and returns the secret once, as `POST
  /users/{id}/enrolment-link` does for a user). + Keeps enrollment straight into a root-granting group. − A new
  public operation, a new audit code, a token state without a secret, invalidation of the old hash in the gateway
  cache and portal work: a feature of its own, not a registry entry. Not part of this plan; open point below.

Decisions:

1. `createEnrollmentToken` MUST NOT be an entry of `operations`. Decision 34's starting set no longer contains
   "create of an enrollment token".
2. New problem code in `server/internal/problem/problem.go`:
   `ApprovalUnavailable = &Error{Code: "approval_unavailable", Status: http.StatusConflict}` — the change needs a
   second administrator's approval and cannot be requested.
3. `EnrollmentTokens.Create` (`server/internal/app/enrollmenttokens.go`) maps the result of `requireTokenGroups`:
   when `errors.Is(err, problem.ApprovalRequired)`, it returns
   `problem.ApprovalUnavailable.WithDetail("four-eyes approval is on: an enrollment token cannot put devices into a device group that grants administrator rights; create the token without that group and add the enrolled device to the group afterwards")`.
   Every other error passes unchanged. `requireTokenGroups`, `requireRootGrant` and `approvalGate` MUST NOT change;
   the order role → step-up → gate stays, so a caller without a fresh step-up still gets 403 `step_up_required`
   first. No token row is written; `ActionRunner` records the attempt once with `error_code: approval_unavailable`.
   With four-eyes off, and for a token without a device group or with a device group that gives no root grant,
   `Create` behaves exactly as before.
4. The way forward, which every text below names: create the token without the root-granting device group (not
   gated), enroll the device, then `PUT /devices/{id}/groups` — that operation is in the registry and is requested
   and approved per device.
5. `server/internal/transport/http/admin/changerequests.go` gets, beside `operations`,
   `var unrequestable = map[string]string{"createEnrollmentToken": "its answer carries the token secret, which is shown once to the caller and never stored; create the token without the root-granting device group and request the change of the device's groups"}`.
   `resolveOperation` answers a name in `unrequestable` with `problem.InvalidRequestUnprocessed` (422) and the
   detail `"operation <name> cannot be requested: <value>"`; a name in neither map keeps the existing detail.
6. Decision 35's test stays as written (every operation that answers 409 `approval_required` is a key of
   `operations`; `createEnrollmentToken` no longer answers that code) and gains three assertions in
   `changerequests_registry_test.go`: no key is in both maps; every operation of the role-matrix run that answers
   409 `approval_unavailable` is a key of `unrequestable`; every key of `unrequestable` answers 409
   `approval_unavailable` in that run (for `createEnrollmentToken`: with a device group that has a Full profile
   assignment). A negative test on a copy of `unrequestable` without the key fails the second assertion.
7. Rule for every later registry entry (joins decision 35a): an operation whose success response carries a value
   that is shown once and not stored MUST NOT enter `operations` unless another admin operation issues that value
   again. `createUser` meets the rule and stays in the registry: its recovery link is discarded at execution, and
   `POST /api/v1/users/{id}/enrolment-link` (`org_admin`, step-up, not gated) issues a new link, which ends the
   discarded one. The `Execute` of `createUser` MUST NOT log, store or return the recovery link.
8. `api/openapi/admin.yaml`, operation `createEnrollmentToken`: add the response
   `"409": { $ref: "#/components/responses/Problem" }` and append to the description: `While four-eyes approval is
   on, such a token is refused (409 approval_unavailable; it cannot be requested, because the secret is shown only
   in this response): create the token without that device group and change the device's groups afterwards.` Then
   `make gen`. `ChangeRequest` and the approve response MUST NOT change.
9. Portal texts, added by PDK-1180 in the same change (`server/web/src/locales/en.json` binding, `de.json` complete,
   wording free), key `problems.approval_unavailable`: `Four-eyes approval is on: an enrollment token cannot put
   devices into a group that grants administrator rights. Create the token without that group and add the device
   to the group afterwards – that change can be requested for approval.` The enrollment token page shows it through
   its existing problem display; PDK-1180 changes no Vue component.
10. PDK-1181 (decision 37): the *Request approval* dialog opens only on `approval_required`; `approval_unavailable`
    is shown as an ordinary problem. In the detail of a change request with operation `createUser` and state
    `executed` the page shows the hint (key `approvals.userSetupLinkHint`): `The user was created without a setup
    link being shown. Issue one on the user's page.`
11. PDK-1182: `docs/operations/approvals.md` describes point 4 and the `createUser` hint; `changelog.d/PDK-1180.added.md`
    names the refusal and the way forward in one sentence.

Tests (in addition to §8):

- **Integration, `server/internal/app`:** four-eyes on, fresh step-up, token with a device group that has a Full
  assignment → `approval_unavailable`, no row in `enrollment_token`, exactly one audit event `enrollment_token.created`
  with that error code; same call without step-up → `step_up_required`; four-eyes on, token without a device group
  and token with a device group without root grant → created, secret returned; four-eyes off, root-granting group,
  step-up → created (unchanged).
- **Unit, `server/internal/transport/http/admin`:** point 6; `resolveOperation("createEnrollmentToken", …)` → 422 with
  the detail of point 5.
- **Acceptance, `four_eyes_test.go`:** with four-eyes on, `POST /api/v1/enrollment-tokens` with a root-granting
  device group → 409 `approval_unavailable`; the same body without `device_group_id` → 201 with a secret; `POST
  /api/v1/change-requests` with `operation: createEnrollmentToken` → 422; a user created through an approved change
  request gets a link from `POST /api/v1/users/{id}/enrolment-link` (201).

Acceptance criterion **AUD-15-4**: Given four-eyes on, when an organization administrator creates an enrollment
token for a device group that grants administrator rights, then no token exists, the administrator sees in the
portal why and what to do instead, and an auditor finds the refused attempt in the audit log; a token without such
a group is created as before and its secret is shown to the administrator who created it.

Stop condition (joins §11): another operation that reaches `Gate` returns a value in its success response that is
shown once and that no other operation can issue again.

Open point for the maintainer (default: not built): option (d2), for organizations that want four-eyes and
enrollment of many devices straight into a root-granting device group. Until then such organizations request one
change of device groups per device.

## Amendment 2026-12-09 c (architect, PDK-1285) — what a fingerprint covers; decision 35's test

Status: Accepted (architect, 2026-12-09). Binding; where it contradicts decisions 33 or 35 or point 6 of amendment
2026-12-09 b, it wins. ADR 0061 does not change: its decisions 3 and 5 speak of the *target's* fingerprint and of "a
test" for the registry, and both still hold. Trigger: review 1 of PDK-1180 (out-of-scope find PDK-1285 and finding L4).

### Question

A change request's fingerprint covers the operation's target only. For `setDeviceGroups`, `addUserGroupMember`,
`createUser`, `approveDevice`, `releaseDeviceQuarantine`, `createProfileAssignment` and `updateProfileAssignment`,
what the executed change grants also depends on profiles, assignments and groups that the body only refers to. Can an
administrator request such a change while it grants nothing, then alone make the referenced group root-granting, so
that the approver approves a root grant unseen?

### Findings (code at `c8274615`, branch `PDK-1180-four-eyes-operation-registry`; checked with a throw-away test against `subjectsGain`)

1. **The sequence of the stub is refused.** Assigning a profile that is effectively Full (class `full`, or
   `restricted` with a command that is root-equivalent on its own or a writer/runner pair inside the profile) calls
   `requireRootGrant` unconditionally, whoever is or is not in the group: `Privileges.CreateAssignment` and
   `Privileges.UpdateAssignmentScope` (`full := privilege.RequiresStepUp(profileOf(profile))`), and so do
   `Privileges.CreateProfile` and `Privileges.UpdateProfile` for a profile that is or becomes effectively Full, also
   while it has no assignment (`profileChangeNeedsStepUp`). In addition `subjectsGain` judges a stand-in device in
   every device group an assignment names and a stand-in member of every user group an assignment names (plan M8s
   decision 7g-sexies). With four-eyes on, each of these steps answers 409 `approval_required`. Removing an
   assignment, a profile or a group never adds a grant (class = maximum, commands = union).
2. **What one administrator can still change alone** is the placement of restricted profiles that are harmless on
   their own: a writer command for one group and the runner of the written path for another, when that pair is
   already held by someone in the organization (otherwise the union check of plan M8s decision 7g-quater refuses the
   second assignment). Neither assignment gives any real or stand-in subject a root witness, so neither is gated. The
   change that brings the two together for a user on a device — the device entering both device groups, or the user
   entering the second user group — is gated at execution by `subjectGuard`. This is the design of plan M8s decision
   7g-quinquies ("a later membership change in Paddock is caught by (b)") and it is independent of four-eyes and of
   the order of the steps.
3. **Therefore no root grant takes effect without a second administrator approving a gated operation.** This is not a
   bypass of ADR 0061 decision 2. What remains is a weakness of the approver's information: Paddock does not show
   what a change grants, and what it grants is decided at approval, not at the request. The weakness is the same
   whether the administrator rearranges the profiles before or after making the request, so binding the request to
   the state at request time does not remove it.

### Options weighed

- **(a) Add the referenced grants to the fingerprint** (class or witnesses of the referenced profile or group, or
  the assignments that name the group). − Not exact: the grant belongs to a combination of user groups, device
  groups, assignments and profile commands, not to one referenced object; a digest of the group's assignments
  misses the case of finding 2 with two user groups and two device groups, a digest of everything that matters
  includes every membership. − A fingerprint that covers memberships ends every other open request whenever one
  device or user moves, and amendment 2026-12-09 b asks for one request per enrolled device. Rejected.
- **(b) Evaluate "grants root in effect" at the request, again at execution, and refuse when it rose.** − Needs a
  dry run of every registry operation at the request (the guards run inside the use case's transaction after the
  write; `ActionRunner` has no mode without an audit event and a commit, and `createUser` calls the identity
  provider). − Gains nothing against finding 2: the administrator rearranges first and requests afterwards, and the
  request is root-granting from the start. Rejected for this plan.
- **(c) An organization-wide revision of the privilege configuration in the fingerprint.** − Same objections as (a):
  either it leaves memberships out and is incomplete, or it includes them and no request survives a working day.
  Rejected.
- **(d) Keep the fingerprint on the target; pin the two properties of findings 1 and 2 with tests; tell the approver
  that the change is carried out against the configuration of this moment; record the rest as a residual risk.**
  + Exact about what is guaranteed; no new mechanism in the gate. − The approver still judges the effect without a
  preview. **Chosen.**

### Decisions

1. **Decision 33, replaced sentence.** `Fingerprint(ctx, input) (string, error)` returns the state of the operation's
   **target only**: its `updated_at`; for a target without that column the state the operation replaces (the
   device's sorted device-group IDs for `setDeviceGroups`, the assignment's scope for `updateProfileAssignment`,
   state and `state_changed_at` for `approveDevice` and `releaseDeviceQuarantine`); `""` for a create and for
   `addUserGroupMember`. Profiles, user groups and device groups that the path parameters or the body refer to MUST
   NOT be part of a fingerprint. The registry entries of PDK-1180 already follow this; PDK-1180 changes nothing for
   this amendment.
2. **What an approval covers.** An approval approves the operation as it takes effect at the moment of approval. The
   root-grant guards and `Approvals.Gate` run in the executing transaction (decision 28) and are the only judgement
   of what the change grants; nothing is evaluated or stored about the effect at the request.
3. **PDK-1285 adds no production logic.** It MUST NOT change `server/internal/app/rootgrant.go`,
   `server/internal/app/approvals.go`, `server/internal/app/privileges.go`, any registry entry, any migration or
   `api/openapi/admin.yaml`. Its only change to a non-test Go file is the doc comment of the field `Fingerprint` of
   `type operation` in `server/internal/transport/http/admin/changerequests.go`, which MUST read:
   `// Fingerprint is the state of the operation's target only ("" for a create): its updated_at or, without one, the
   state the operation replaces. Profiles and groups the request refers to are not part of it; the root-grant guards
   judge them when the request is executed (plan M21 amendment 2026-12-09 c).`
4. **Tests that pin finding 1** — new file `server/internal/app/approvals_pending_integration_test.go`, package
   `app_test`, test `TestFourEyesReferencedGroupCannotBeRaisedAlone`, fixtures `newCombinationWorld` and
   `tokenHarness.switchFourEyes` (`rootgrant_integration_test.go`, `approvals_gates_integration_test.go`). Setup with
   four-eyes off: a class `full` profile F with one assignment to a user; a device group G and a user group UG with
   no member and no assignment; a second device group G0 with an assignment of F to everyone. Then four-eyes on, and
   as an organization administrator with a fresh step-up each of these calls MUST return an error for which
   `errors.Is(err, problem.ApprovalRequired)` holds, and the table it would write MUST be unchanged (row count, and
   for the updates the row's values):
   a. `Privileges.CreateAssignment` of F to everyone, scoped to G;
   b. `Privileges.CreateAssignment` of F to the user group UG, unscoped;
   c. `Privileges.UpdateAssignmentScope` of the G0 assignment to G;
   d. `Privileges.CreateAssignment`, to everyone scoped to G, of a `restricted` profile whose only command is
      `/usr/bin/vim` (created with four-eyes off);
   e. `Privileges.UpdateProfile` of a profile without any assignment from class `none` to class `full`;
   f. `Privileges.UpdateProfile` that gives a `restricted` profile without any assignment the command `/usr/bin/vim`.
5. **Tests that pin finding 2 and the stub's sequence over the API** — new file
   `server/internal/transport/http/admin/changerequests_pending_test.go`, package `admin_test`, fixture `newEnv`
   (`handlers_test.go`) and the request helpers of `changerequests_operations_test.go`; two administrators A and B,
   four-eyes on:
   a. `TestChangeRequestPendingGroupRaisedOnlyWithApproval`: A creates a change request `setDeviceGroups` for device
      D with the empty device group G (201). A's `POST /api/v1/profile-assignments` of a class `full` profile, to
      everyone scoped to G, answers 409 `approval_required` and no assignment row is added. B approves the first
      request: state `executed`, D is in G. For a user of the fixture organization without any assignment,
      `GET /api/v1/users/{id}/effective-profile?device_id=<D>` reports the class `none`.
   b. `TestChangeRequestCompletingAPairNeedsTheSecondAdministrator`: setup with four-eyes off: a writer profile
      (`/usr/bin/tee /opt/x/run.sh`) and a runner profile (`/opt/x/run.sh`), both `restricted`,
      and a third `restricted` profile with both commands assigned to A's user, so the pair is in the union; device
      groups G and H without assignments; device D in neither. Four-eyes on. A creates a change request
      `setDeviceGroups` for D with G and H (201). A assigns the writer profile to everyone scoped to G and the runner
      profile to everyone scoped to H: both 201 (not gated; this is finding 2). A's direct `PUT
      /api/v1/devices/{id}/groups` with G and H answers 409 `approval_required` and D's groups are unchanged. A's
      `POST …/approve` of the request answers 403 `self_approval`. B's approve answers 200 with state `executed`;
      the audit event of the executed group change has the params `change_request_id` (the request's ID) and
      `requested_by` (A's display name) and the actor B.
   A failing assertion of point 4 or 5 MUST NOT be met by changing the assertion (stop condition below).
6. **Residual risk** — PDK-1285 adds one row to `docs/compliance/residual-risks.md`, directly below the row `RR-39`,
   with the ID `RR-153` (if `RR-153` exists on the target branch when the ticket is implemented: the lowest unused
   number above the highest existing one, and the same number in `docs/operations/approvals.md`):
   - Risk: `**An approval covers what the change grants when it is approved.** With four-eyes approval on, a change
     request stores the operation, not its effect. A change of a device's groups, a user's group membership or a
     profile assignment grants what the named profiles and groups grant at the moment a second administrator
     approves it. One administrator alone can still assign restricted profiles that are harmless on their own to
     different groups; a request that brings two of them together for a user on a device then grants administrator
     rights although neither assignment needed an approval. Paddock does not show the approver what a request will
     grant.`
   - Mitigation in Paddock: `Assigning a profile that grants administrator rights on its own, and changing a profile
     so that it does, always needs an approval, also for a group without members. The change that completes a
     combination is always the one that needs the approval, and it is executed by the approver. The approval dialog
     says that the change is carried out against the current configuration; the executed change's audit event names
     the request and the requester, and every assignment and membership change is in the audit log.`
   - Record in the ISMS: `Instruct approvers to open the named profiles and groups before approving a change of
     groups, memberships or assignments, and to reject a request whose reason does not explain the administrator
     rights it grants.`
7. **PDK-1181** (joins decision 38): the `ConfirmDialog` of *Approve* MUST show, above its buttons, the text of key
   `approvals.approveNotice` (`en.json` binding, `de.json` complete, wording free): `Approving carries out this
   change now, with the profiles, assignments and groups as they are at this moment – not as they were when it was
   requested. Open the profiles and groups it names before you approve.` A component test asserts the text is
   visible in the dialog.
8. **PDK-1182**: `docs/operations/approvals.md` gets a section `What an approval covers` with three statements: the
   change is executed at approval against the current configuration; which changes one administrator can still
   make alone (the text of the risk in point 6, in the runbook's own words) and that the completing change always
   needs the approval; the approver's check from the ISMS column of point 6. It names the residual risk by its ID.
9. **Decision 35, replaced** (review 1 of PDK-1180, finding L4; the lead approved the deviation during PDK-1180, this
   point records it). The role-matrix run of decision 35 and of point 6 of amendment 2026-12-09 b is not built. A
   role-matrix run sees only the operations and the inputs its fixture happens to drive into the gate; an operation
   that reaches the gate only for a particular body would pass it unseen. In its place, all in PDK-1180:
   a. **Fail closed at run time.** The admin API names every request's operation for the gate
      (`app.WithGateOperation`, set by `gateOperations` in `changerequests.go`). `approvalGate` answers 409
      `approval_required` only for an operation that is a key of `operations`, `unrequestable` or
      `answersWithoutRequest` (`applyConfig`, `revertChangeSet`: decision 30); any other operation that reaches the
      gate with four-eyes on is refused with 409 `approval_unavailable` and an error log line, and changes nothing.
      Test: `TestGateRefusesUnregisteredOperation` (`server/internal/app/approvals_gates_integration_test.go`).
   b. **Static completeness.** `TestRegistryComplete` (`changerequests_registry_test.go`) parses the `app` package,
      walks the call graph from every admin handler's use-case call to `approvalGate`, and fails when an operation
      that reaches it is in none of the three maps and not in the test's `outsideRegistry` list with its reason, when
      a key is in two maps, or when a key no longer reaches the gate. `TestRegistryCompleteFailsOnGaps` proves the
      check fails on a copy without an entry. The call graph is name-based and can miss a path through a function
      value; (a) is the guarantee, (b) the early warning.
   c. **Names.** `TestGateOperationNames` asserts that the names the generated strict handler passes are the
      contract's operation IDs, so (a) cannot be defeated by a spelling difference.
   d. **Behaviour of every entry.** `TestChangeRequestOperations` (`changerequests_operations_test.go`) runs every
      key of `operations`: direct call with four-eyes on → 409 `approval_required` and no change; request and
      approval → the same state as the direct call with four-eyes off.
   The three assertions of point 6 of amendment 2026-12-09 b hold in this form: no key in two maps (b);
   `createEnrollmentToken` answers `approval_unavailable` (`TestChangeRequestEnrollmentToken`); an operation that is
   in no map can never answer `approval_required` (a). §10's freedom "how the role-matrix fixture enumerates step-up
   operations for decision 35" is void. A new entry in `outsideRegistry` or `answersWithoutRequest` is an architect
   decision (stop condition).

### Acceptance criterion

**AUD-15-5** Given four-eyes on and an open request that puts a device into a device group (or a user into a user
group) that grants nothing, when the requesting administrator tries to give that group a profile with administrator
rights, then the attempt is refused with the offer to request approval and nothing changes; and when a request
grants administrator rights only because of profiles that were assigned after it was made, then it still takes
effect only through a second administrator, who is told in the approval dialog that the change is carried out
against the current configuration, and an auditor finds the executed change with the request and both names in the
audit log.

### Order and release

- PDK-1180 is **not blocked** and does not change for points 1 to 8. PDK-1285 starts after PDK-1180 is merged
  (it uses its registry and test helpers) and is independent of PDK-1181 and PDK-1182; it belongs to
  0.1.0-alpha.12 and moves with the four-eyes tickets if they move (§12, release fit). It does not block the
  release: without it the behaviour is the same, only the pinning tests and the risk entry are missing.
- This amendment is written on `cluster/alpha12-features`, which does not yet contain amendment 2026-12-09 a
  (PDK-1178) and amendment 2026-12-09 b (PDK-1180); at the merge the three amendments are kept in the order a, b, c.

### Stop conditions (join §11)

- An assertion of point 4 or of point 5 fails: a step that raises a group's grant to administrator rights is not
  gated, or a completing change executes without the gate. Stop and report it as a security finding; do not change
  the assertion and do not change the guards.
- A fixture named in points 4 and 5 does not exist under that name after PDK-1180 is merged.
- An operation has to be added to `outsideRegistry` or `answersWithoutRequest`.

### Open point for the maintainer (default: not built)

A preview of what a change request grants (which users gain administrator rights on which devices, and why), shown
to the approver and bound to the approval, so that an approval fails when the effect differs from the one shown. It
removes the residual risk of point 6 and needs a dry-run mode for every registry operation — a plan of its own.

## Amendment 2026-12-09 d (architect, PDK-1181) — the requester's ID and two list filters for change requests

Status: Accepted (architect, 2026-12-09). Binding; where it contradicts §6.5, decision 38 or the scope line
"Server changes" of ticket PDK-1181, it wins. No ADR changes: ADR 0061 decision 3 ("list contract") and ADR 0018 are
applied, not altered. The API is new in 0.1.0-alpha.12 and unreleased, so the contract change needs no compatibility
step.

### Trigger (review 1 of PDK-1181, code at `d502789f`, branch `PDK-1181-approvals-portal`)

`ChangeRequest` carries only `requested_by_name`. The portal therefore decides "my request" by comparing display names
(`isOwnRequest` in `server/web/src/lib/approvals.ts`), which is wrong when two administrators share a name: the
wrong one of *Approve* and *Cancel* is offered and the badge miscounts (the server still enforces the identity, so
this is a display fault, not an authorization fault). The tabs *Waiting for me* and *My requests* page in the
browser over up to 1000 requests (`maxScanned`), against ADR 0018.

### Options weighed

- **Requester in the response: (a) `requested_by_id`, the stored `change_request.requested_by`.** It is
  `principal.ID` of the requester, the same value `GET /api/v1/me` answers as `id`. **Chosen.** (b) a computed
  boolean `mine` per item — rejected: the response would differ per caller, and an auditor cannot tell two
  requesters of the same name apart.
- **"My requests": (a) filter `requested_by_id=<uuid>`** — a plain attribute filter like `owner_id` of the device
  list, also useful to an auditor. **Chosen.** (b) `mine=true` or the value `me` — rejected: a second spelling for
  an ID the portal already holds.
- **"Waiting for me": (a) server-side filter `waiting_for_me`** — the rule "what this caller can approve" has four
  conditions (open, not claimed, not expired, not the caller's own, caller is `org_admin`) and already lives in
  `requireOpen` and `Approve`; the server answers it and the badge is one `total`. **Chosen.** (b) generic
  `state=requested` plus a negated requester filter — rejected: needs a negation syntax the list contract does not
  have, and misses the claimed and the expired request, so the badge would count requests whose *Approve* answers
  409.

### Decisions

1. **Field.** `ChangeRequest` gets `requested_by_id` (`string`, `format: uuid`, required, never null), filled from
   `change_request.requested_by`. `requested_by_name` stays. No `decided_by_id` (nothing reads it).
2. **Filter `requested_by_id`** on `GET /api/v1/change-requests`: one UUID, not repeatable; only requests whose
   requester has this ID. An ID that matches nothing answers an empty page (200), a value that is no UUID answers
   400 like every malformed list parameter.
3. **Filter `waiting_for_me`** on the same endpoint: boolean. `true` answers exactly the requests the caller could
   approve now, apart from the step-up: `state = 'requested' AND decided_by IS NULL AND expires_at > now AND
   requested_by <> caller` when the caller's role is `org_admin`, and no request for every other role
   (`org_auditor`). `false` answers the complement, absent does not filter (the semantics of `component_outdated`).
   `now` is the use case's clock (`c.now()`), passed as a query parameter, not the database's `now()`. The caller
   is `principal.From(ctx)` inside `app.ChangeRequests.List` — never a request parameter.
4. Both filters combine with `q`, `state`, `operation` and each other by AND; sort, paging and `total` are
   unchanged.
5. **No migration and no index.** `waiting_for_me=true` is served by `change_request_org_state_idx
   (organization_id, state, requested_at DESC)`; `requested_by_id` filters the organization's rows, which are few
   (gated changes of one organization, deleted 400 days after the decision, counted up to 10000).
   `00183_four_eyes.sql` MUST NOT be edited.
6. **Portal.** Own request: `request.requested_by_id === me.id`; `display_name` MUST NOT be compared anywhere. Tab
   *Waiting for me* = `waiting_for_me=true`, *My requests* = `requested_by_id=<me.id>`, *All* = neither; every tab
   is one server page per `DataList` page. The badge is `total` of `GET
   /api/v1/change-requests?waiting_for_me=true&page=1&page_size=10`. `maxScanned` and the client-side paging and
   filtering of `listApprovals` and `waitingApprovals` are removed.
7. **Carrier.** Server and portal part go together in PR #793 (branch `PDK-1181-approvals-portal`), after PR #791
   (PDK-1180) is merged into `cluster/alpha12-features` and #793 is updated onto it. PDK-1180 does not change.

### Contract (`api/openapi/admin.yaml`, operation `listChangeRequests`, schema `ChangeRequest`)

```yaml
x-paddock-list:
  sort: [requested_at]
  default_sort: -requested_at
  search: [reason, requested_by_name]
  filters: [state, operation, requested_by_id, waiting_for_me]
parameters:   # appended after operation
  - name: requested_by_id
    in: query
    description: Only requests of the administrator with this ID (the id of GET /api/v1/me).
    schema: { type: string, format: uuid }
  - name: waiting_for_me
    in: query
    description: >-
      true lists the requests the caller can approve: open, not being executed, not expired and requested by
      another administrator; none for a caller who is not org_admin. false lists the others.
    schema: { type: boolean }
# ChangeRequest: add to required and properties, after state
requested_by_id: { type: string, format: uuid, description: The requesting administrator; the id of GET /api/v1/me. }
```

```go
// server/internal/app/changerequests.go
type ChangeRequestQuery struct {
	Page          ListPage
	States        []string
	Operations    []string
	RequestedBy   uuid.NullUUID
	WaitingForMe  *bool
}
```

```sql
-- server/internal/adapters/postgres/queries/change_request.sql: the same two lines in ListChangeRequests and
-- CountChangeRequests, after the operations line
  AND (sqlc.narg(requested_by)::uuid IS NULL OR requested_by = sqlc.narg(requested_by)::uuid)
  AND (sqlc.narg(waiting_for_me)::boolean IS NULL
       OR (@caller_can_approve::boolean AND state = 'requested' AND decided_by IS NULL
           AND expires_at > @now::timestamptz AND requested_by <> @caller::uuid) = sqlc.narg(waiting_for_me)::boolean)
```

`caller_can_approve` is `p.Role == principal.RoleOrgAdmin`; `caller` is `p.ID`; `now` is `c.now()`.

### Steps (PR #793, in order; each leaves `make typecheck` green)

1. `api/openapi/admin.yaml` as above; `make gen`. Check: `make gen` leaves no further diff.
2. Queries, `ChangeRequestQuery`, `ChangeRequests.List`, `ListChangeRequests` handler (pass both parameters),
   `toChangeRequest` (`RequestedById: r.RequestedBy`). Check: `GOTOOLCHAIN=auto go test -count=1
   ./server/internal/app/ ./server/internal/transport/http/admin/`.
3. Portal per decision 6: `server/web/src/lib/approvals.ts` (`isOwnRequest(r, meId)`, `reviewVerbs`,
   `listApprovals`, `waitingApprovals`), `views/Approvals.vue`, `views/ApprovalDetail.vue`, `App.vue`, and their
   tests. Check: web unit tests, `make typecheck`, skill `frontend-verify`.

Files outside these, `server/migrations/`, `docs/adr/` and the revocation path MUST NOT be touched.

### Tests

- Integration (`server/internal/app/approvals_integration_test.go`, new `TestChangeRequestListFilters`): admins A
  and B **with the same display name**, an auditor; A has one open, one cancelled, one claimed (`decided_by` set,
  state `requested`) and one request past `expires_at`; B has one open. Assert: `WaitingForMe=true` as B = A's
  open one only, as A = B's open one only, as the auditor = none; `WaitingForMe=false` as B = the complement, and
  the two counts add up to the unfiltered count; `RequestedBy=A` = A's four; combined with `States`; `Count`
  equals the item count in every case; another organization's requests never appear.
- HTTP (`changerequests_test.go`): `requested_by_id` in list, detail, create and approve responses;
  `requested_by_id=not-a-uuid` and `waiting_for_me=maybe` answer 400; `TestListSpecsMatchContract` green.
- Acceptance (`test/acceptance/four_eyes_test.go`, extend `TestFourEyes`, do not weaken an assertion): after A's
  request, `waiting_for_me=true&page_size=10` has `total` 1 for B and 0 for A; `requested_by_id=<A>` has it.
- Portal (`approvals.test.ts`, `approvals.page.test.ts`, `navigation.test.ts`): two administrators with the same
  display name — the requester sees *Cancel* and a disabled *Approve*, the other sees *Approve*; each tab sends
  the query of decision 6 and exactly one request per page; the badge shows `total`.

### Acceptance criterion

**AUD-15-6** Given four-eyes on and two organization administrators with the same display name, when one of them
requests a change, then that administrator sees it under *My requests* with *Cancel* and without a usable
*Approve* and no badge count for it, the other administrator sees it under *Waiting for me* with *Approve* and
*Reject* and the navigation badge counts it, and an auditor sees it under *All* with no action and no badge.

### Freedoms

Go parameter and helper names, how the badge renders a capped total, when the badge refreshes (as built in
`d502789f`).

### Stop conditions (join §11)

- `Me.id` and `change_request.requested_by` differ for the same signed-in administrator (also after a role switch,
  ADR 0045).
- `TestListSpecsMatchContract` or the list contract cannot express a boolean or caller-relative filter without
  changing the test or `listing`.
- A migration, an index or a change on the PDK-1180 branch turns out to be needed.

### Open point (default chosen)

An API token of role `org_admin` gets the same `waiting_for_me` rows as an administrator although it cannot
satisfy the step-up of *Approve*; the filter answers by role and requester, not by step-up ability. Default: kept
(a pipeline may watch for waiting requests).

## Amendment 2026-12-09 e (architect, PDK-1182) — the system gate follows the shipped catalog; SSH checks

Status: Accepted (architect, 2026-12-09). Binding for PDK-1182 and PDK-1196. It narrows §8 (*System*) and decision 40
to the catalog that is shipped, and it changes no decision about the SSH checks themselves (decisions 2 and 2a, §6.1
and §11 stand).

### Trigger

§11 let PDK-1174 ship the catalog without the three `bl_ssh_*` checks, because no released fleetd carries
`fleetd_sshd_config`. The catalog therefore has 17 checks: 16 `bl_*` checks and `disk_encrypted`. §8 still asks
`TestBaselineGates` for "every check of §6.1" and for the drop-in case of the SSH checks, and decision 40 asks
`privacy.md` for one row per check. Both cannot be met for checks that do not exist.

### Options weighed

1. **Add the SSH checks now on another table** (osquery's `sshd_config`, `augeas`). Refused by decision 2a: both
   report a pass while a drop-in overrides the main file.
2. **Add the SSH checks now on `fleetd_sshd_config`.** The query fails on every fleetd that is released today, the
   checks stay unanswered on every device, and the gate rule "none stays unanswered" could only be met by an
   exemption list in the gate. Rejected: a permanently unanswered check is noise for the auditor, and an exemption
   list is a weakened gate.
3. **The gate covers the shipped catalog and fails when the catalog and the gate drift apart; the SSH case moves to
   the ticket that adds the checks.** Chosen: nothing is asserted about checks that do not exist, and the SSH checks
   cannot be added later without their drop-in case.

### Decisions

1. In §8 (*System*) and in decision 40, "every check of §6.1" means every check of the shipped catalog: the checks
   that `listDeviceBaseline` (`GET /api/v1/devices/{id}/baseline`, `page_size=100`) returns for a device of an
   organization with the baseline on and without exceptions.
2. `TestBaselineGates` MUST hold one gate case per check key, written out in `test/system/baseline_test.go`. A case
   is either a *toggle case* (the test puts the VM into the failing state and back and sees `failing`, then
   `passing`) or a *consistency case* (the answer is compared with the state of the VM). Consistency cases are
   exactly `bl_secure_boot_enabled` (against `mokutil --sb-state`) and `disk_encrypted` (against whether the device
   of `/` is on a dm-crypt mapping); every other check is a toggle case.
3. Before the first case runs, the gate MUST compare the set of keys returned by `listDeviceBaseline` with the set
   of gate case keys and fail on any difference in either direction, naming the keys. The gate MUST NOT contain a
   skip list, an expected count or a case for a `bl_ssh_*` key. Reason: the day PDK-1196 adds a check, the gate is
   red until its case exists; and a `bl_ssh_*` check that reaches the catalog by another way is reported as a
   check without a gate case.
4. The last sentence of §8 (*System*) — the SSH failing state set only by the drop-in
   `/etc/ssh/sshd_config.d/00-paddock-gate.conf` while `/etc/ssh/sshd_config` says `no` — binds PDK-1196, not
   PDK-1182. PDK-1196 adds the three checks and their three toggle cases in one change.
5. "None stays unanswered after two inventory cycles" holds for every check of the shipped catalog on both VMs,
   without exception.
6. The documents of decision 40 state the shipped catalog: 17 checks, and that the three SSH checks follow with the
   first released fleetd that carries `fleetd_sshd_config`. `docs/architecture.md` §15 (amendment of 2026-12-08)
   says "20 checks" and MUST be corrected by PDK-1182 to 17 with that sentence. PDK-1196 adds the three rows to
   `privacy.md` (policy table) and `docs/compliance/baseline.md` and raises every stated count to 20.

### Acceptance criterion

- **AUD-12-4** Given both test VMs with the baseline on, when `TestBaselineGates` runs, then a maintainer reads in
  its log one line per check of the shipped catalog with the observed answers, and the gate is red when the catalog
  holds a check without a gate case or the gate holds a case without a check.

### Stop conditions (join §11)

- A check of the shipped catalog other than the two consistency cases cannot be toggled on a VM.
- `listDeviceBaseline` returns a `bl_ssh_*` key before PDK-1196 is done.

## Amendment 2026-12-10 a (architect, PDK-1334) — firewall check reads the loaded ruleset

Status: Accepted (architect, 2026-12-10; source chosen by the coordinator, §F16). Binding; where it contradicts
decision 2, the `bl_firewall_enabled` row of §6.1 or the firewall part of §8, it wins.

### Trigger

The system gate `TestBaselineGates` (PDK-1182) found on both test VMs (Ubuntu 24.04 and 26.04) that
`bl_firewall_enabled` never passes: osquery's `augeas` table returns no row for `/etc/ufw/ufw.conf`, also with the
lens directory given, so the second half of the query of PDK-1174 is never true. Every device showed the check as
failing.

### Findings (probes on both VMs, 2026-12-09, identical on both)

- ufw runs on the nftables backend (`iptables v1.8.10 (nf_tables)`); `iptables-legacy` holds no ufw rule.
- `systemd_units` carries no signal: `ufw.service` is a one-shot unit and stays `active`/`exited` after
  `ufw disable`. osquery's `iptables` and `kernel_modules` tables do not separate the states either.
- `parse_ini` on `/etc/ufw/ufw.conf` follows the file only: it answers "enabled" for `ENABLED=yes` while no rule is
  loaded.
- fleetd's table `nftables` separates the real state. fleetd runs `nft -jat list ruleset` (it looks for `nft` in
  `/usr/bin` and `/usr/sbin`) and flattens the JSON to one row per value with the columns `fullkey`, `parent`, `key`,
  `value`, `query`. With ufw enabled there is exactly one row `key = 'name'`, `value = 'ufw-user-input'`,
  `parent = 'nftables/29/chain'` (the number is the position in the ruleset and not stable); with ufw disabled, and
  with `ENABLED=yes` in the file but no rules loaded, there is none. Two more rows carry the value
  `ufw-user-input` (a jump target and a rule's chain reference); the query does not match them.
- The table exists only in the running fleetd (orbit extension), which is where Fleet evaluates policies. A
  stand-alone `osqueryd -S` does not have it.

### Options weighed

1. **Keep `augeas`, ship a lens.** − No lens of fleetd's osquery maps the file; shipping one is a new artifact on
   every device, and the result would still follow the file, not the packet filter.
2. **`parse_ini` on `ufw.conf`.** + A core osquery table. − Passes with `ENABLED=yes` and no rule loaded: the check
   would report a firewall that filters nothing.
3. **Remove the check, or report it as not evaluated.** − The catalog loses its only A.8.20 firewall check; needs a
   migration for stored results and exceptions.
4. **fleetd's `nftables` table, match ufw's chain.** + Reads what the kernel enforces; the key, stored results and
   exceptions stay. − Recognizes ufw on nftables only; needs the `nft` command on the device. **Chosen.**

### Decisions

1. `server/internal/inventory/policies/baseline/bl_firewall_enabled.sql` keeps its six header lines unchanged; its
   query is exactly:

   ```sql
   SELECT 1 WHERE EXISTS (SELECT 1 FROM nftables WHERE key = 'name' AND value = 'ufw-user-input' AND parent LIKE '%/chain');
   ```

   The check passes when the loaded nftables ruleset has a chain named `ufw-user-input`. It matches the chain's name
   row only, never any row with that value.
2. The `systemd_units` condition on `ufw.service` is dropped. Reason: the unit's state does not follow the firewall
   (it stays active after `ufw disable`), so it never turns a wrong pass into a fail, while a unit that is inactive
   although the rules are loaded (`ufw enable` on a device whose unit did not start at boot) would turn a right pass
   into a fail. The file `/etc/ufw/ufw.conf` is not read any more. The query reads one table.
3. Decision 2's table list gains the fleetd table `nftables`. `augeas` and `systemd_units` stay in the list
   (`systemd_units` is used by other checks; no shipped query uses `augeas` after this change, and removing it from
   the list is not part of this amendment). The unit test of decision 2 allows `nftables` and pins the query of
   decision 1.
4. §6.1, row `bl_firewall_enabled`: *Passes when* = "the loaded nftables ruleset has ufw's chain `ufw-user-input`
   (ufw is enabled and its rules are loaded)"; *Table* = `nftables` (fleetd). Severity, `iso` and the key are
   unchanged.
5. The `sets` line stays `managed file + unit`: `ENABLED=yes` in the managed file `/etc/ufw/ufw.conf` together with
   a (re)start of the managed unit `ufw.service` loads the ruleset, which is what the check now reads. The file alone
   no longer makes the check pass; the documents say so.
6. Limitation, to be stated in `docs/compliance/baseline.md`, the portal help text of the check and
   `privacy.md`'s "passes when" row: the check recognizes **ufw on the nftables backend** only (Ubuntu's default).
   It fails on a device that is protected by ufw on `iptables-legacy`, by firewalld, or by nftables rules written
   without ufw, and on a device without the `nft` command (package `nftables`). An organization with such devices
   records an exception for the check. Recognizing other firewalls is PDK-1336 (0.1.0-alpha.13).
7. Stored data: none changes. The key is unchanged, so `inventory_policy_result` rows, exceptions
   (`organization_baseline_exception`), snapshots and audit events stay valid; there is no migration. The worker's
   existing policy push updates the query of the Fleet policy of the same name; results turn to the real state with
   the next inventory cycle. No released version carries the check.
8. ADR 0060 needs no amendment. Its decision 1 binds a query to "the tables the plan lists", which this amendment
   extends; a fleetd table is already part of that list (`fleetd_sshd_config`); the query returns at most a constant
   row and reads nothing below `/home`, no process table, no sockets and no browser data. fleetd reads the whole
   ruleset on the device to answer one yes/no question; no rule leaves the device.

### System gate (`test/system/baseline_test.go`, case `bl_firewall_enabled`; adjusted on the PDK-1182 branch)

The toggle stays; no assertion is dropped. The case MUST be:

- **save:** fail when `ufw` or `nft` is missing; record whether `ufw status` says `Status: active`, whether
  `ufw show added` lists `ufw allow 22/tcp`, a copy of `/etc/ufw/ufw.conf`, and whether the package `ufw` is held;
  hold the package; then run `ufw allow 22/tcp`. The rule is added before the first state so that no state of the
  case, and no restart of `ufw.service` during it, can cut the gate's SSH connection.
- **fail:** `ufw disable`, then set `ENABLED=yes` in `/etc/ufw/ufw.conf` by `sed`. This is the file-only state: the
  file claims a firewall and no rule is loaded. The check MUST answer failing; this is what separates the new source
  from the old one.
- **pass:** `ufw --force enable` (the `22/tcp` rule of *save* is loaded with it). The check MUST answer passing.
- **restore:** delete the `22/tcp` rule unless it was there before; `ufw --force enable` or `ufw disable` according
  to the saved status; copy the saved `ufw.conf` back last (`ufw enable` and `ufw disable` rewrite `ENABLED`);
  release the hold unless the package was held before.
- **verify:** in both states, read
  `SELECT value AS v FROM nftables WHERE key = 'name' AND value = 'ufw-user-input' AND parent LIKE '%/chain';`
  and expect exactly one row while passing and none while failing. The query MUST go through the running fleetd:
  `osqueryd -S --json --connect <socket>`, the socket taken from `--extensions_socket=` of the running `osqueryd`
  (the helper `osqueryShell` starts a stand-alone shell, which has no `nftables` table). The assertion on the
  `augeas` mapping is replaced by this one.

The gate still fails when the check stays unanswered. Decision 2 of amendment 2026-12-09 e (every shipped check has
a gate case) is unaffected.

### Acceptance criterion

**AUD-12-5** Given a device of an organization with the baseline on, when ufw is enabled on it (nftables backend),
then an organization administrator, operator or auditor sees *Host firewall is enabled* as passing for that device
in the portal after the next inventory cycle; when ufw is disabled, also while `/etc/ufw/ufw.conf` says
`ENABLED=yes`, they see it as failing.

### Stop conditions (join §11)

- The query of decision 1 errors or stays unanswered on a test VM whose fleetd is running.
- The query passes on a test VM in the file-only state, or fails with ufw enabled.
- A change outside the files of the PDK-1334 brief, a migration or a new dependency turns out to be needed.

### Risks and open points

- A fleetd release may change the flattening or drop the table: the system gate on both VMs catches it (ADR 0060,
  consequences: every query is re-checked per Ubuntu release).
- The check tests that ufw's chain is loaded, not what the rules allow; an enabled ufw with an `allow` default
  passes. That is the scope of "firewall is enabled" and unchanged from PDK-1174.
- Only the IPv4 chain is matched (`ufw6-user-input` is ufw's IPv6 chain); ufw loads both together.
- Open (default chosen): whether `nft` is present on every supported installation was verified on the two test VMs
  only. Default: documented as a requirement of the check; PDK-1336 covers a fallback.

## Amendment 2026-12-15 a (architect, PDK-1291) — a truthful end for a change request whose outcome was not recorded

Changes decisions 28 and 29 and §6.3; closes PDK-1180 review 1 finding L2 and narrows RR-164. Code read at
`cluster/alpha13-features` 324ff4d1.

### Context
An approved operation whose use case runs through `ActionRunner.RunExternal` and reaches the gate in the prepare
transaction commits its change in transaction 1, calls the identity provider and ends the request in transaction 2
(`finishDeferredChangeRequest`). These are `createUser` (`Users.Create`, `guard.check` in prepare) and
`addUserGroupMember` (`UserGroups.changeMember`, `recordMembershipChange` in prepare). `createUserGroup` is not one
of them (correction 2026-12-15 b below). Two paths end the request
with a false statement today, while the change of transaction 1 is in force:
- the process stops after transaction 1 commits: the round ends the request an hour later as `failed` /
  `interrupted` and records `change_request.expired`, whose text says the change was not executed;
- transaction 2 fails (after a successful or a failed identity-provider call): `Approve` ends the request as `failed`
  with a problem code (`internal`), and the portal says "approved but not carried out".

### Options
- **(a) Reuse `interrupted` and reword it to "may be in force".** + No migration. − Every interrupted request then
  reads as possibly in force, also the large majority whose change provably did not commit; the transaction-2 path
  stays wrong. Rejected.
- **(b) Mark the request in transaction 1 with the existing column `executed_event_id`.** + No migration. − The
  column means "the audit event of the executed change" in the API; a request that is still `requested` or ends
  `failed` would carry it. Rejected.
- **(c) A marker column written in transaction 1, a result code `outcome_unknown`, an audit code of its own; state
  stays `failed`.** + The marker commits exactly when the change commits, so both paths are told apart without a
  guess; no new state, so the state check, the list filters and the API enum stay. − One migration, one audit code.
  **Chosen.** It follows the pattern decided for organizations stuck in `provisioning` (PDK-1340): a guarded update
  plus exactly one event through `RecordOnceInScope`, recorded only when the row changed; the original action's
  event is never rewritten.
- **(d) A new state `outcome_unknown`.** − Changes the state check, the API enum, the list filter and every client
  for a rare case. Rejected.

### Decisions (P1 to P7; the numbers are local to this amendment)
P1. **Marker.** `change_request.attempt_action_id uuid NULL` (migration `00193_change_request_attempt.sql`; the
    number is provisional and becomes the next free one at merge). `passApproved` MUST set it to the executing
    action's ID in the deferred branch (context value `externalPrepareKey` present), after the fingerprint check and
    before `m.deferred = true`, with `MarkChangeRequestAttempt`; a row count other than 1 is an error and rolls
    transaction 1 back. The column is never cleared and is not part of the API.
P2. **Result code.** `changerequest.ResultOutcomeUnknown = "outcome_unknown"`; state `failed`, `executed_event_id`
    NULL. A request ends this way exactly when its marker is set and transaction 2 of `RunExternal` did not commit.
    A request without a marker keeps decision 28 and `interrupted` unchanged: its change did not commit.
P3. **Transaction 2 failed (the process lives).** `RunExternal` MUST call `markDeferredOutcomeUnknown(ctx)` as the
    first statement of its branch for a failed transaction 2, whatever the identity provider answered. `Approve`
    MUST then end the request through `endOutcomeUnknown` (P5) instead of `FinishChangeRequest` and answer
    200 with the request. If that recording fails, `Approve` returns the error as today and the round ends the
    request (P4). When `endOutcomeUnknown` reports `ended == false` (the round ended the row first), `Approve`
    MUST read the request with `GetChangeRequest` in an `InOrg` transaction and answer 200 with it. A transaction 2
    that arrives after the round ended the request rolls back as a whole: `FinishChangeRequest` in
    `finishDeferredChangeRequest` matches no row and returns an error, so `RunExternal` takes the branch above and
    the request keeps `outcome_unknown`.
P4. **Round.** The one-hour rule of the interruption sweep stays. A claimed request older than an hour with a marker
    MUST end through `endOutcomeUnknown` and MUST NOT record `change_request.expired`; `ExpireChangeRequest` gets the
    guard `attempt_action_id IS NULL` for claimed rows. No earlier sweep for marked rows: the worker gets no read
    access to `action`, and one rule is enough for a rare case.
P5. **End event.** New audit code `change_request.outcome_unknown` (closed registry), actor system, outcome
    `success` only, target the change request, params `change_request_id`, `operation`, `reason`, `change_ref`,
    `body_sha256`, `requested_by`, `approved_by` (the stored `decided_by_name`), `attempt_event_id` (the marker).
    Recorded exactly once per request, in the transaction of the guarded update, on both paths (P3 and P4). The
    event of the attempted action keeps its own outcome (`unknown` from the reaper, or `failure`). Notification
    preset: P7 (it replaces the sentence of this amendment's first version that the code joins no preset).
P6. **Portal.** A `failed` request with `result_code` `outcome_unknown` MUST show the state chip "Outcome unknown"
    with status `warn` in the list and the detail, and in the detail a warning alert (not the error alert, not the
    text "approved but not carried out") that says the change may be in effect and tells the reader to check the
    target before requesting again. The audit log shows the new code through `audit.change_request.outcome_unknown`.

P7. **Notification.** `change_request.outcome_unknown` MUST join the security preset of notification destinations
    (maintainer decision 2026-12-15): one line `"change_request.outcome_unknown",` in `securityExplicit` in
    `server/internal/domain/outbound/presets.go`, next to `change_request.requested`. An approved change of
    administrator rights or of a sensitive file whose effect is unknown is what the security destination must see;
    the request itself already goes there, and the event is rare. `change_request.expired` stays outside the preset.
    `TestSecurityCodesContent` in `server/internal/domain/outbound/presets_test.go` lists the new code among the
    members and `change_request.expired` among the non-members; a `TestMatches` case asserts that
    `outbound.Matches(outbound.FilterSecurity, nil, ev)` is true for an event with this code and outcome `success`.
    `docs/operations/approvals.md` and the preset list in `docs/operations/notifications.md` name the code.

### Data model and signatures
```sql
-- 00193_change_request_attempt.sql (forward-only, no Down)
ALTER TABLE change_request ADD COLUMN attempt_action_id uuid;

-- name: MarkChangeRequestAttempt :execrows
UPDATE change_request SET attempt_action_id = @attempt_action_id
WHERE id = @id AND state = 'requested' AND decided_by IS NOT NULL;

-- name: EndChangeRequestOutcomeUnknown :one
UPDATE change_request SET state = 'failed', result_code = @result_code
WHERE id = @id AND state = 'requested' AND decided_by IS NOT NULL AND attempt_action_id IS NOT NULL
  AND (sqlc.narg(claimed_before)::timestamptz IS NULL OR decided_at < sqlc.narg(claimed_before)::timestamptz)
RETURNING *;

-- ExpireChangeRequest: the claimed branch of the WHERE clause becomes
--   (decided_by IS NOT NULL AND attempt_action_id IS NULL AND decided_at < @claimed_before::timestamptz)
```
```go
// server/internal/domain/changerequest
const ResultOutcomeUnknown = "outcome_unknown"

// server/internal/domain/audit
CodeChangeRequestOutcomeUnknown Code = "change_request.outcome_unknown"

// server/internal/app/approvals.go
// changeRequestMarker gains: outcomeUnknown bool
func markDeferredOutcomeUnknown(ctx context.Context) // sets outcomeUnknown when ctx carries a marker with deferred

// server/internal/app/changerequests.go
var SpecChangeRequestOutcomeUnknown = ActionSpec{Code: audit.CodeChangeRequestOutcomeUnknown}
// endOutcomeUnknown needs a system principal of the request's organization in ctx. claimedBefore is nil on the
// Approve path and now minus one hour in the round. ended is false when the row was not in the guarded state.
func (c *ChangeRequests) endOutcomeUnknown(ctx context.Context, r pgstore.ChangeRequest,
	claimedBefore *time.Time) (out pgstore.ChangeRequest, ended bool, err error)
```
On the Approve path the system principal has `Kind: principal.KindSystem`, `Display: "api"` and as
`OrganizationID` the organization of the caller's principal.
No new grant: `paddock_api` and `paddock_worker` hold `UPDATE` on `change_request`.

### Accepted residue (RR-164, reworded by the implementing ticket)
- A request with a marker whose identity-provider call failed and whose compensation committed, followed by a failed
  bookkeeping in `Approve`, ends `outcome_unknown` although nothing is in force: conservative, never the reverse.
- An approved operation that no longer reaches the gate at execution commits on its own and is ended by `Approve`
  afterwards; a process stop in the milliseconds between ends it `interrupted` although the change is in force.
- Not part of this amendment: `RunExternal` records the action itself as `failure` when transaction 2 failed after a
  successful external call, for every use case. A separate ticket decides that.

### Correction 2026-12-15 b (architect, after the independent review) — `createUserGroup`
The first version of this amendment listed `createUserGroup` among the operations of P1. That was wrong.
`UserGroups.Create` has no gate in its prepare transaction; its only gate is `guard.check` in finalize
(transaction 2, `usergroups.go`), for the members a mirror group imports. There the context has no
`externalPrepareKey`, so `passApproved` ends the request `executed` in transaction 2, together with the memberships
and the action's success. Consequences:
- P1 writes no marker for `createUserGroup`, and none is added. The gated part of this operation (the memberships
  that give users root) commits in the same transaction as the request's end, or not at all; `executed` is
  therefore always true, and `failed` / `interrupted` never hides a root grant.
- **Third accepted residue.** Transaction 1 of `createUserGroup` commits the group row without members, and the
  identity provider may hold the group. After a failed transaction 2 or a process stop the request ends `failed`
  with a problem code or `interrupted`, while the empty group exists in Paddock and possibly at the identity
  provider. It grants nothing; a new request for the same slug answers `slug_taken` until the group is deleted. This
  is how `UserGroups.Create` behaves without four-eyes as well and is not changed here. RR-164 and
  `docs/operations/approvals.md` MUST name it: after a `failed` or `interrupted` `createUserGroup` request, look at
  the user groups and delete the empty group before requesting again.
- The regression tests of the implementing ticket use `addUserGroupMember`; one more test asserts that an approved
  `createUserGroup` of a mirror group whose members gain root ends `executed` with `attempt_action_id` NULL.
