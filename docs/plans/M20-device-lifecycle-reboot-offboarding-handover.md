# Implementierungsplan: M20 — Device lifecycle: reboot management, user offboarding, device hand-over and offline release

Status: Ready for implementation · 2026-12-08 · Author: architect · Revised 2026-12-08 after the design review:
decisions 5, 8, 8a, 9, 10, 11, 13, 15, 18, 20, 22, 24, 28a, 30, 31, 42–44, §6.1, §6.2, §6.4, §8, §9, §11, §12
(tickets affected: PDK-1165, PDK-1166, PDK-1167, PDK-1168, PDK-1169, PDK-1171, PDK-1172, PDK-1173).
Basis: ADR 0058 (reboot management; **Accepted** 2026-12-08) and ADR 0059 (user offboarding, hand-over, offline
release; **Accepted** 2026-12-08); ADR 0013
(additive protocol changes); ADR 0018 (lists and dialogs); ADR 0024 with ADR 0033 amendment 2026-11-11 (new event
types only in answer to a bundle section; unknown types are skipped); ADR 0032 (retention matrix); ADR 0034
(step-up); ADR 0037 (uninstall, owners); ADR 0049 (self-service socket); ADR 0052 (`offboarding_table` registry of
organization tables).

Binding language: **MUST** / **MUST NOT** / **SHOULD** / **MAY**.

This plan is written against `main` at `3466f843` (release 0.1.0-alpha.11). §11 names what to do when the code
differs. Tickets: PDK-1165 to PDK-1173 (§7). Roadmap items: F-07, F-20, F-21.

## 1. Goal

After M20 an organization decides what happens when a device needs a restart: nothing (as today), a notice to the
user, or a deadline that the user can defer a limited number of times before the device restarts in its maintenance
window; every device shows since when its restart is pending. An administrator offboards a leaving user in one
recorded workflow, hands a device over to another person in one audited action, and releases a device that cannot
reach the server with a signed release file.

## 2. Context (verified in the code on 2026-12-08)

- **Restart flag.** `agent/internal/osupdates/osupdates.go::RebootRequired` reads `paths.Layout.RebootRequired()`
  (`/var/run/reboot-required`); `agent/internal/agent/osupdates.go::refreshRebootRequired` copies it into
  `health.Report.RebootRequired`. The server reads `device_status.health ->> 'reboot_required'`
  (`server/internal/adapters/postgres/queries/overview.sql`). No column, no timestamp, no action.
- **Notifications and sessions.** `agent/internal/desktop/notify.go::Notify`/`NotifyUser` run `notify-send` in each
  graphical session through `reconcile.System.SystemdRun`; `desktop.Language` picks `de` or `en`.
  `agent/internal/sessions/sessions.go::List` lists logind sessions.
- **Self-service socket.** `agent/internal/selfservice/server.go::Handler` serves `/v1/status`, `/v1/apps…`,
  `/v1/operations/{id}` on `/run/paddock/selfservice.sock`; callers are identified by `SO_PEERCRED` (`authed`,
  `limited`). `agent/internal/agent/agent.go` starts it next to the health socket. The desktop app is
  `selfservice/paddock_self_service/` (Python, GTK 4).
- **Bundle and compiler.** Optional top-level sections on `pkg/bundle.Bundle` (`Updates`, `Software`, `Hostname`,
  `Watch`, …); maintenance windows as `bundle.SoftwareWindow` in `software.windows`
  (`server/internal/app/maintenancewindows.go`, table `device_group_maintenance_window`). The compiler withholds
  fields by agent release with constants like `server/internal/compiler/software.go::approvalAgent`.
- **Status ingest.** `server/internal/app/devicereports.go::RecordStatus` upserts `device_status` from the heartbeat.
  Attention kinds are branches of the view `attention_condition` (newest definition:
  `server/migrations/paddock/00130_patch_sla.sql`).
- **Users.** `server/internal/app/users.go`: `Lock` (Authentik first-class, device lock on the priority lane),
  `Delete` (local users only; `removeUser` deletes login and profile assignments), `ListOwnedDevices`.
  `device_user_seen`, `device_owner`, `app.Devices.SetOwners`, `app.Logins.SetAssignment` (with the Authentik
  group sync through `ActionRunner.RunExternal`), `app.LocalAdmin.Rotate`, `app.APITokens.Revoke`.
- **Uninstall.** `server/internal/app/uninstall.go::Request` inserts a `device_command` of type `uninstall`
  (7 days); the worker signs and publishes it (`server/internal/worker/commands.go::publish`); the agent handles it
  in `agent/internal/agent/uninstall.go::uninstallCommand` and `launchUninstall`. `paddockd uninstall`
  (`agent/cmd/paddockd/main.go::runUninstall`) is the detached helper, not a user command. `device_command` has no
  column for the signed envelope.
- **Organization deletion.** Every organization table is registered in `offboarding_table` (migration `00126`,
  architecture §16.2); a table that is missing there fails the offboarding gate.

## 3. Binding decisions

### 3.1 Reboot policy on the server (PDK-1165)

1. Tables `organization_reboot_settings` and `device_group_reboot_policy` as in §6.1, with RLS as migration
   `00025_updates.sql` and a row in `offboarding_table` each. Reason: same shape as the update settings.
2. `GET`/`PUT /api/v1/settings/reboot` (read: every organization role; write: `org_admin`, `org_operator`; audit
   `settings.reboot_changed` with the old and new values) and `PUT`/`DELETE
   /api/v1/device-groups/{id}/reboot-policy` (audit `device_group.reboot_policy_changed` / `_removed`). Validation:
   §6.1 ranges; `deadline_days` MUST be greater than `notify_after_days`. Both writes record a change set like the
   update settings do and queue `StateChanged`.
3. Resolution per device (`domain/updates` or a new package `domain/reboot`, function
   `Resolve(org Settings, groups []Settings) Settings`): mode = the least intrusive of the overrides
   (`off` < `notify` < `enforce`); each number = the maximum over the overrides; no override → the organization.
   Reason: a false restart costs more than a late one (ADR 0058 decision 1).
4. The compiler renders `bundle.Reboot` (§6.2) only when the resolved mode is not `off` **and** the device's agent
   version is at least `rebootAgent = "0.1.0-alpha.12"` (a development build counts as current, as for
   `approvalAgent`). `windows` is the same slice the compiler renders into `software.windows`.

### 3.2 Reboot manager in the agent (PDK-1166)

5. New package `agent/internal/reboot` with the state file `/var/lib/paddock/state/reboot.json`
   (`{pending_since, deferrals_used, deferred_until, warned{target, levels[]}, final_warned_at, inhibited_since,
   inhibit_reason, restart_boot_id, restart_requested_at, last_notified{uid: time}}`), written atomically. The
   manager loads it at agent start and evaluates once per agent loop tick after `refreshRebootRequired`.
6. `pending_since` is set when the flag file is first seen and cleared (with the whole state) when the flag is
   gone. Without a `reboot` section in the applied bundle the manager only tracks `pending_since`.
7. Mode `notify` and `enforce`: from `pending_since + notify_after_days` the agent notifies each graphical session
   at most once per 24 hours (texts §6.5).
8. Mode `enforce` (design review 2026-12-08: a device that slept or was off across its deadline MUST still be warned
   15 minutes ahead). Terms: `deadline = pending_since + deadline_days·24h`; `target = max(deadline,
   deferred_until)` (`deferred_until` is zero until the first deferral, decision 15), moved to the start of the next
   window when `windows` is not empty and `target` lies outside every window or `now` is past `target` outside every
   window; warning levels `24h`, `1h`, `15m` before `target`, each shown at most once per `target` value (`warned`).
   `warned` and `final_warned_at` belong to one `target` value and are reset when `target` changes.
   At each tick, in this order:
   1. Let L be the levels with `now ≥ target − level` that were not shown for this `target`. When L is not empty
      the agent shows only the smallest level of L and marks every level of L as shown (missed warnings collapse
      into one; a device resumed after `target` shows the `15m` warning at once). Showing `15m` sets
      `final_warned_at = now`.
   2. When `final_warned_at` is set and `now > final_warned_at + 60 min` (the device slept or the restart was
      blocked), the agent shows the `15m` warning again and sets `final_warned_at = now` (so at most one warning
      per hour while a restart is blocked).
   3. The restart moment is the first tick with `final_warned_at` set, `now ≥ max(target, final_warned_at + 15 min)`,
      `now ≤ final_warned_at + 60 min` and `now` inside one of `windows` (no windows: any time).
   The `15m` warning names the time `max(target, final_warned_at + 15 min)`; the other warnings name `target`. The
   restart is carried out by decision 8a. The agent MUST NOT pass `--force`, `-f`, `-i` or
   `--check-inhibitors=yes`.
8a. Restart. The agent lists logind's inhibitors with `org.freedesktop.login1.Manager.ListInhibitors` on the system
   bus through `github.com/godbus/dbus/v5` (already in `agent/go.mod`; reply `a(ssssuu)`: what, who, why, mode, uid,
   pid). An inhibitor blocks when its `mode` is `block` or `block-weak` and its colon-separated `what` contains
   `shutdown`; `delay` inhibitors are ignored. A blocking inhibitor → decision 10. A failed D-Bus call → no restart
   at this tick (state `blocked`). Otherwise the agent writes `restart_boot_id` (the content of
   `/proc/sys/kernel/random/boot_id`) and `restart_requested_at` to the state file (synced) and runs
   `systemctl reboot --check-inhibitors=no` through `reconcile.System.Systemctl`. Reason for `=no`: systemctl's own
   check also refuses while any session of another UID is signed in, and the agent runs as root, so a signed-in
   laptop would never restart; the agent's own check replaces it for inhibitors.
9. The restart is skipped at this tick (state `blocked`, retried next tick, no event) while any of these holds: a
   disk conversion is prepared or running; an agent update is on probation; an uninstall preparation exists; a
   revocation token was handed to `paddock-revoke` in the last 24 hours; `reconcile.PackageTimeout` work is running
   or the dpkg lock is held; the applied bundle has `mode: report_only`; `CLOCK_BOOTTIME` is below 10 minutes (time
   since boot; a resume from suspend is covered by decision 8 steps 2 and 3, not by this guard).
10. A blocking inhibitor at the restart moment, or a non-zero exit of `systemctl reboot` (then `restart_boot_id` and
    `restart_requested_at` are cleared), sets `inhibited_since` (first time) and `inhibit_reason` (`inhibited` or
    `command_failed`, the latest cause) and retries every 15 minutes. After 24 hours the agent emits
    `reboot.failed{reason: <inhibit_reason>}`, clears `inhibited_since` and sets `deferred_until = now + 24h` (not
    counted as a user deferral).
11. `reboot.performed` is emitted after the restart, never before: when the manager loads its state at agent start
    and `restart_boot_id` is set and differs from the current boot ID, it emits
    `reboot.performed{pending_since, deferrals_used}` with the values of the state and clears `restart_boot_id` and
    `restart_requested_at`; only after that does decision 6 clear the state because the flag is gone. When the boot
    ID is unchanged, the two fields are cleared without an event.
12. Events are emitted only while the applied bundle carries a `reboot` section (ADR 0024 sender rule).
13. Health gains `reboot` (§6.2, wire type `protocol.RebootStatus` from PDK-1165). The agent's package comment in
    `agent/internal/agent/agent.go` and the comment in `osupdates.go` are changed to the wording of ADR 0058
    decision 6.

### 3.3 Deferral (PDK-1167)

14. Socket endpoints (§6.3) on the self-service socket. The socket MUST be served whenever the applied bundle has a
    `software` section with self-service **or** a `reboot` section. A caller may defer when its peer UID owns a
    logind session on the device (`sessions.List`); other callers get 403 `forbidden`.
15. A deferral is accepted only in mode `enforce`, while a restart is pending, when a warning for the current
    `target` was shown or `now ≥ target − 24h`, and `deferrals_used < max_deferrals`. It increments
    `deferrals_used`, sets `deferred_until = max(target, now) + deferral_hours`, clears `warned` and
    `final_warned_at`, emits `reboot.deferred{deferrals_used, max_deferrals}` (no user name, no UID) and returns the
    new state.
16. The warnings of decision 8 are sent with `notify-send --wait --action=defer=<label>` (new function
    `desktop.NotifyUserAction(ctx, sys, uid, summary, body, actions map[string]string, wait time.Duration) (action
    string, err error)`), one waiting call per session, ended after 10 minutes. The answer `defer` calls the same
    deferral function as the socket. Any other answer does nothing.
17. The desktop app shows a banner on its main window while `GET /v1/reboot` reports `state: scheduled`, with the
    restart time and a *Later* button (`POST /v1/reboot/defer`) that is disabled when `can_defer` is false. Texts in
    `selfservice/po/de.po`.

### 3.4 Reboot status in the server and portal (PDK-1168)

18. `device_status` gains `reboot_pending_since timestamptz`, `reboot_due_at timestamptz` and
    `reboot_deferrals_used int` (§6.1). `RecordStatus` parses the health object `reboot` with
    `protocol.RebootStatus` and sets `reboot_pending_since` to its `pending_since` when present; else to the heartbeat
    time when `reboot_required` is true and the column is NULL; and to NULL when `reboot_required` is false.
    `reboot_due_at` is `reboot.due_at` or NULL; `reboot_deferrals_used` is `reboot.deferrals_used` when the object is
    present, else NULL. When `reboot_required` is false all three are NULL.
19. Device list (`GET /api/v1/devices`): filter `reboot_pending` (boolean), sort key `reboot_pending_since`; `Device`
    gains `reboot_pending_since`, `reboot_due_at`, `reboot_deferrals_used`. Both documented in `x-paddock-list`.
20. Attention kind `reboot_overdue`: active devices with `reboot_pending_since < now() − d days`, where `d` is the
    device's resolved deadline: the maximum `deadline_days` over the `device_group_reboot_policy` rows of the
    device's groups; without such a row the organization's `deadline_days`; without a settings row 7 (the deadline
    rule of `reboot.Resolve`, decision 3); detail = whole days pending. The migration recreates
    `attention_condition` from the newest definition in `server/migrations/paddock/` at implementation time (as of
    this plan `00130_patch_sla.sql`; plan M21 PDK-1175 adds a branch in parallel) with every existing branch
    unchanged plus this one.
21. The worker records `reboot.deferred`, `reboot.performed`, `reboot.failed` as `device.reboot_deferred`,
    `device.reboot_performed`, `device.reboot_failed` (actor the device) through the existing event path.
22. Portal: settings page *Restarts* (route `/settings/reboot`) with the mode, the four numbers and the notice of
    §6.5; saving a mode `enforce` where the stored mode is not `enforce` (organization or group override) first
    opens a `ConfirmDialog` with the setting notice and the number of devices with a pending restart
    (`GET /api/v1/devices?reboot_pending=true`, `total`); the device-group form gains the override; the device
    list gains the column *Restart pending since* and the filter; the device overview shows pending since, due
    time and deferrals used.

### 3.5 User offboarding (PDK-1169, PDK-1170)

23. `GET /api/v1/users/{id}/offboarding-plan` (`org_admin`) returns §6.4 `OffboardingPlan`. It is a read; no audit
    event.
24. `POST /api/v1/users/{id}/offboard` (`org_admin`; body `{steps[], reason, confirm_username}`): 422 unless
    `confirm_username` equals the user's name and `reason` has 2–500 characters; 409 `invalid_state` while an
    offboarding of this user is `running`. It records `user.offboarding_started` (params `steps`, `reason`), inserts
    a `user_offboarding` row and runs the chosen steps **in the fixed order of §6.4**, each by calling the existing
    use case with the request's principal. Every audit event of the run carries the same correlation ID (the
    request's, stored in `user_offboarding.correlation_id`); each step's events are recorded by its own use case
    (one per affected object, for example one `device.owners_changed` per device). After each step the row's
    `steps` entry is written in its own transaction, conditional on `state = 'running' AND run_started_at = <this
    run's start>`; a write that changes no row (decision 28a closed the run, or a retry started a new one) ends the
    run without further steps or events. A failed step does not stop the following steps, except that
    `delete_user` runs only when every other chosen step succeeded. After the last step it sets the final state with
    `UPDATE … WHERE state = 'running'` and records `user.offboarding_completed` (params: `offboarding_id`, per step
    `done|failed|skipped`); when that update changes no row (decision 28a closed the run), it records nothing
    more.
25. Step semantics (binding):
    - `lock_user`: `app.Users.Lock`. Already locked and complete → `skipped`.
    - `remove_group_memberships`: every membership in a **local** user group; memberships owned upstream are
      `skipped` with detail `owned_upstream`.
    - `remove_login_assignments`: the user's direct login assignments on every device (through the same path as
      `app.Logins.SetAssignment`, Authentik group sync included).
    - `remove_profile_assignments`: the user's direct profile assignments.
    - `remove_device_ownership`: the user leaves `device_owner` of every device (`device.owners_changed` per
      device).
    - `rotate_local_admin`: `app.LocalAdmin.Rotate` for every **active** device the user owns (before the previous
      step) or was seen on in the last 365 days (`device_user_seen`), at most 500 devices; more are `skipped` with
      the count.
    - `revoke_api_tokens`: `app.APITokens.Revoke` for every live token whose creator is the administrator account
      with the user's Authentik identity; no such account → `skipped`.
    - `delete_user`: `app.Users.Delete`; refused (`failed`, detail `still_attached`) while the user owns a device or
      holds a direct login assignment; a synced user → `skipped` with `owned_upstream`.
26. Offboarding MUST NOT lock, destroy, suspend, retire or uninstall a device, and MUST NOT change portal role
    groups (the plan lists them as information: "remove in the identity provider").
27. `POST /api/v1/user-offboardings/{id}/retry` runs the `failed` steps again (same rules, audit
    `user.offboarding_retried`; the retry's events carry the retry request's correlation ID, and
    `user.offboarding_retried` and the following `user.offboarding_completed` carry `offboarding_id`); `GET
    /api/v1/user-offboardings` (list contract: sort `created_at`, `-created_at` default; filter `state`; `q` on the user
    name) and `GET /api/v1/user-offboardings/{id}`. Read roles: `org_admin`, `org_auditor`.
28. `user_offboarding` rows are deleted 400 days after `finished_at` by the worker's retention round (store
    `user_offboarding`, audited `retention.purged`).
28a. A run that ends without its final update (server crash, restart, request cancelled) MUST NOT block a new run or
    a retry. The worker's retention round closes every row with `state = 'running'` and `run_started_at < now() −
    interval '60 minutes'`: state `completed_with_errors`, every step with status `pending` becomes `failed` with
    detail `interrupted`, `finished_at = now()`, and it records
    `user.offboarding_completed` (actor system, params `offboarding_id`, per-step outcome, `interrupted: true`)
    through `ActionRunner`. A retry (decision 27) sets `state = 'running'` and `run_started_at = now()` again.
29. Portal: *Offboard user* on the user page opens a `ConfirmDialog` (typed user name) that shows the plan with one
    checkbox per step (all checked except `delete_user`), the list of owned devices with a link to each device's
    hand-over, and the portal-role notice; afterwards the result per step with *Retry failed steps*. A list page
    *User offboardings* uses `DataList`.

### 3.6 Device hand-over (PDK-1171)

30. `POST /api/v1/devices/{id}/hand-over` (`org_admin`, `org_operator`; body §6.4). 409 `invalid_state` unless the
    device is `active` and has no open uninstall and no open revocation request; 422 unless `confirm_hostname`
    equals the hostname. In one action (`device.handed_over`, params `previous_owners`, `new_owners` (user names),
    the three flags, `handover_id`):
    replace `device_owner`; when `move_login_assignments` is true remove the previous owners' direct login
    assignments and add the new owners' (group assignments untouched; Authentik sync as `Logins.SetAssignment`);
    when `rotate_local_admin` is true issue `rotate_admin_password` (`rec.CommandIssued`); insert `device_handover`.
    The hand-over MUST NOT call a root-grant guard (`beginSubjectGuard`, `requireRootGrant`): like
    `Devices.SetOwners` and `Logins.SetAssignment` today it changes owners (no login or sudo rights, ADR 0037
    decision 5) and login assignments, which the root-grant guards do not evaluate (`loadGuardIdentity`). It
    therefore needs no step-up, is open to `org_operator`, never reaches `Approvals.Gate` of plan M21 and behaves
    the same with four-eyes on. The OpenAPI description says so.
31. `PUT /api/v1/devices/{id}/handovers/{handover_id}/checklist` (`org_admin`, `org_operator`; body
    `{boot_pin_changed, previous_user_data_handled}`; audit `device.handover_checklist_changed`; 404 when the
    hand-over does not belong to the device), `GET /api/v1/devices/{id}/handovers` (list contract, sort
    `-created_at`).
32. A hand-over MUST NOT delete, move or change any file on the device and issues no command other than
    `rotate_admin_password`.
33. Portal: *Hand over* on the device page (`ConfirmDialog`, typed hostname) with the user picker, the two
    switches, and the binding notice of §6.5; a *Hand-overs* section on the device's access tab with the checklist.
34. `device_handover` rows are kept as long as the device row and deleted with it (retention matrix entry).

### 3.7 Offline release (PDK-1172)

35. `UninstallInput` gains `Delivery` (`online` default | `release_file`), stored in the command's `params`
    (`delivery`). Preconditions, step-up, audit code (`device.uninstall_requested`, new param `delivery`) and the
    command lifetime are unchanged.
36. Table `device_release_file` (§6.1). The worker's command publisher stores the signed DSSE envelope there in the
    same step that publishes an `uninstall` command with `delivery: release_file`. It is deleted when the command
    reaches a final state or is withdrawn.
37. `GET /api/v1/devices/{id}/uninstall/release-file` (`org_admin`, step-up, `x-paddock-step-up: true`; API tokens
    refused): 409 `invalid_state` when no open uninstall with `release_file` exists or the envelope is not stored
    yet; 200 `application/json` `{"paddock_release": 1, "device_id", "hostname", "expires_at", "command":
    "<base64 DSSE envelope>"}` with `Content-Disposition: attachment; filename="paddock-release-<hostname>.json"`.
    Audit `device.release_file_downloaded` (params `command_id`, `expires_at`). Not offered to the MCP.
38. `paddockd unenroll --release <file>` (root only): parses the file, verifies the envelope with the
    `keys.command_signing` keys of the applied bundle through the same function the check-in path uses, and hands
    the command to the same code path as a delivered `uninstall` (`uninstallCommand` → `launchUninstall`). It prints
    one line per check and exits 0 when the removal was started, 1 on a refusal (reason printed), 2 on a usage
    error. It MUST refuse a command of another type, device or organization, an expired command, and a command ID
    the agent already executed.
39. The result and the final event go to the server as for an online command when it is reachable; otherwise the
    existing "report never arrived" handling applies unchanged.
40. `agent/internal/revoke/`, `agent/cmd/paddock-revoke/` and `pkg/revocation` MUST NOT be changed.

### 3.8 Gates and documents (PDK-1173)

41. Acceptance and system gates of §8 (time is never scaled: gates backdate database rows and the agent's state file,
    §8); runbooks `docs/operations/reboots.md`, `user-offboarding.md`, `device-handover.md`; amendments to
    `uninstall.md`, `privacy.md`, `retention.md`, `audit-codes.md`, `iso27001-mapping.md`, `residual-risks.md` and
    `architecture.md` with the binding texts of §6.6.

### 3.9 Every ticket of this plan

42. Every ticket with a change an operator, administrator or user can see adds its fragment
    `changelog.d/<ticket-id>.<section>.md` in the same commit (not only PDK-1173).
43. The ticket that adds an audit code to `server/internal/domain/audit/codes.go` adds the message key
    `audit.<code>` to `server/web/src/locales/en.json` and `de.json` in the same change (the web catalog check
    `server/web/src/lib/catalogCheck.ts` fails otherwise).
44. Every new organization table is registered in `offboarding_table` with a free `delete_order` that is smaller
    than the order of every table it references: `device_release_file` < 610 (`device_command`); `device_handover`
    < 690 (`device`); `device_group_reboot_policy` < 730 (`device_group`); `organization_reboot_settings` and
    `user_offboarding` have no such bound.

## 4. Non-goals

- No restart for any reason other than the operating system's restart flag; no "restart now" from the portal.
- No deletion of user data, home directories or caches on a device; no automated boot PIN change.
- No change of portal role groups by Paddock; no offboarding of administrator accounts as such.
- No device-side code for the hand-over; no transfer of a device between organizations.
- No local removal without a signed command; no change to the uninstall steps themselves.
- No change to the revocation path. No rollout-wave handling for reboot settings (they are immediate).

## 5. Affected files

| Path | Action | Purpose |
| --- | --- | --- |
| `server/migrations/paddock/<next>_reboot_policy.sql` | new | §6.1 reboot tables, `device_status` columns, `attention_condition` |
| `server/migrations/paddock/<next>_user_offboarding.sql` | new | `user_offboarding` |
| `server/migrations/paddock/<next>_device_handover.sql` | new | `device_handover`, `device_release_file` |
| `server/internal/domain/reboot/` | new | settings, validation, `Resolve` |
| `server/internal/app/rebootsettings.go`, `useroffboarding.go`, `devicehandover.go` | new | use cases |
| `server/internal/app/uninstall.go`, `devicereports.go`, `devices.go` | change | delivery, status columns, list filter |
| `server/internal/compiler/` (`reboot.go` new, `compiler.go`) | change | render `reboot` |
| `server/internal/worker/commands.go`, `retention.go` | change | store the envelope, purge, close stale offboarding runs (decision 28a) |
| `server/internal/transport/http/admin/handlers_reboot.go`, `handlers_useroffboarding.go`, `handlers_handover.go` | new | handlers |
| `server/internal/domain/audit/codes.go`, `api/openapi/admin.yaml`, `api/openapi/device.yaml` | change | codes, contracts |
| `pkg/bundle/bundle.go`, `pkg/protocol/types.go` | change | `Reboot`, `RebootStatus`, event constants (all PDK-1165) |
| `agent/internal/reboot/` | new | manager, logind inhibitor check over D-Bus (decision 8a) |
| `agent/internal/agent/` (`agent.go`, `osupdates.go`, `uninstall.go`), `agent/internal/desktop/notify.go`, `agent/internal/selfservice/server.go`, `agent/internal/health/health.go`, `agent/cmd/paddockd/main.go` | change | wiring, action notification, endpoints, `unenroll` |
| `selfservice/paddock_self_service/` (`client.py`, `ui.py`, `presenter.py`), `selfservice/po/de.po` | change | banner |
| `server/web/src/views/RebootSettings.vue`, `UserOffboardings.vue`; components for the dialogs; `router.ts`; `locales/` | new/change | portal |
| `test/acceptance/reboot_policy_test.go`, `user_offboarding_test.go`, `device_handover_test.go`, `release_file_test.go` | new | gates |
| `test/system/reboot_test.go`, `release_file_test.go`, `suites.txt` | new/change | VM gates |
| `docs/operations/*.md`, `docs/compliance/*.md`, `docs/architecture.md`, `changelog.d/` | change | §3.8 |

MUST NOT be touched: `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `pkg/revocation/`,
`agent/internal/uninstall/steps.go` (the removal steps), existing migrations, `docs/adr/` other than status lines
the maintainer sets.

## 6. Interfaces and data model

### 6.1 Migrations (forward-only; RLS `ENABLE` + `FORCE`, policy on `current_setting('paddock.org_id')::uuid`)

```sql
CREATE TABLE organization_reboot_settings (
  organization_id uuid PRIMARY KEY REFERENCES organization(id),
  mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off','notify','enforce')),
  notify_after_days int NOT NULL DEFAULT 1 CHECK (notify_after_days BETWEEN 0 AND 30),
  deadline_days int NOT NULL DEFAULT 7 CHECK (deadline_days BETWEEN 1 AND 60),
  max_deferrals int NOT NULL DEFAULT 3 CHECK (max_deferrals BETWEEN 0 AND 10),
  deferral_hours int NOT NULL DEFAULT 24 CHECK (deferral_hours BETWEEN 1 AND 72),
  updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid,
  CHECK (deadline_days > notify_after_days)
);  -- grants: paddock_api SELECT/INSERT/UPDATE; paddock_compiler, paddock_worker SELECT
CREATE TABLE device_group_reboot_policy (
  device_group_id uuid PRIMARY KEY, organization_id uuid NOT NULL,
  mode text NOT NULL, notify_after_days int NOT NULL, deadline_days int NOT NULL,
  max_deferrals int NOT NULL, deferral_hours int NOT NULL,           -- same CHECKs as above
  updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid,
  FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group (organization_id, id) ON DELETE CASCADE
);
ALTER TABLE device_status ADD COLUMN reboot_pending_since timestamptz, ADD COLUMN reboot_due_at timestamptz,
  ADD COLUMN reboot_deferrals_used int;

CREATE TABLE user_offboarding (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organization(id),
  user_id uuid, username text NOT NULL, reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  state text NOT NULL CHECK (state IN ('running','completed','completed_with_errors')),
  steps jsonb NOT NULL,              -- [{step, status: pending|done|failed|skipped, detail, count}]
  requested_by uuid NOT NULL, requested_by_name text NOT NULL, correlation_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), run_started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);  -- grants: paddock_api SELECT/INSERT/UPDATE; paddock_worker SELECT/UPDATE/DELETE (decisions 28, 28a)
CREATE UNIQUE INDEX user_offboarding_running_idx ON user_offboarding (organization_id, user_id) WHERE state = 'running';

CREATE TABLE device_handover (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL, device_id uuid NOT NULL,
  previous_owners jsonb NOT NULL, new_owners jsonb NOT NULL,          -- [{id, username}]
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 2 AND 500),
  moved_login_assignments boolean NOT NULL, rotated_local_admin boolean NOT NULL,
  boot_pin_changed boolean NOT NULL DEFAULT false, previous_user_data_handled boolean NOT NULL DEFAULT false,
  created_by uuid NOT NULL, created_by_name text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, device_id) REFERENCES device (organization_id, id) ON DELETE CASCADE
);
CREATE TABLE device_release_file (
  command_id uuid PRIMARY KEY REFERENCES device_command(id) ON DELETE CASCADE,
  organization_id uuid NOT NULL, device_id uuid NOT NULL, envelope bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), downloads int NOT NULL DEFAULT 0, last_downloaded_at timestamptz
);  -- grants: paddock_worker SELECT/INSERT/DELETE; paddock_api SELECT/UPDATE
-- every new table: INSERT INTO offboarding_table (...) in the same migration, delete_order bounds of decision 44
```

### 6.2 Bundle, health, events (additive, ADR 0013)

```go
// pkg/bundle
type Reboot struct {
	Mode            string           `json:"mode"`              // "notify" | "enforce"
	NotifyAfterDays int              `json:"notify_after_days"`
	DeadlineDays    int              `json:"deadline_days"`
	MaxDeferrals    int              `json:"max_deferrals"`
	DeferralHours   int              `json:"deferral_hours"`
	Windows         []SoftwareWindow `json:"windows,omitempty"`
}
// Bundle gains: Reboot *Reboot `json:"reboot,omitempty"`;  func ValidateReboot(Reboot) error (the ranges of §6.1)

// pkg/protocol (added by PDK-1165, so that PDK-1166 and PDK-1168 build on the same wire type)
type RebootStatus struct {
	PendingSince  time.Time  `json:"pending_since"`
	DueAt         *time.Time `json:"due_at,omitempty"` // restart moment of decision 8: target or final warning + 15 min
	DeferralsUsed int        `json:"deferrals_used"`
	State         string     `json:"state"` // pending | notified | scheduled | blocked | inhibited
}
EventRebootDeferred  = "reboot.deferred"  // data: {deferrals_used, max_deferrals}
EventRebootPerformed = "reboot.performed" // data: {pending_since, deferrals_used}; after the restart (dec. 11)
EventRebootFailed    = "reboot.failed"    // data: {reason: "inhibited" | "command_failed"}

// agent/internal/health (PDK-1166)
// Report gains: Reboot *protocol.RebootStatus `json:"reboot,omitempty"`
```

### 6.3 Self-service socket

```
GET  /v1/reboot        200 {"state","pending_since","due_at","deferrals_used","max_deferrals","deferral_hours","can_defer"}
                       200 {"state":"none"} when nothing is pending
POST /v1/reboot/defer  200 (the body of GET) | 403 forbidden | 409 {"code":"no_deferrals_left"|"not_scheduled"}
```

### 6.4 Admin API (additions to `api/openapi/admin.yaml`)

```yaml
OffboardingPlan:
  user: {id, username, source, locked}
  owned_devices: [{id, hostname, status}]
  seen_devices_count: integer            # device_user_seen, last 365 days
  login_assignments_count: integer       # direct
  profile_assignments_count: integer     # direct
  group_memberships: [{id, name, owned_upstream}]
  portal_roles: [string]                 # information only
  api_tokens_count: integer
  steps: [{step, available: boolean, reason}]   # fixed order:
  # lock_user, remove_group_memberships, remove_login_assignments, remove_profile_assignments,
  # remove_device_ownership, rotate_local_admin, revoke_api_tokens, delete_user
UserOffboardRequest:  {steps: [string], reason: string, confirm_username: string}
UserOffboarding:      {id, user_id, username, reason, state, steps[], requested_by_name, created_at, finished_at}
DeviceHandOverRequest:
  {new_owner_ids: [uuid] (0..10), reason, confirm_hostname,
   move_login_assignments: boolean (default true), rotate_local_admin: boolean (default true)}
DeviceHandover: {id, device_id, previous_owners[], new_owners[], reason, moved_login_assignments,
                 rotated_local_admin, boot_pin_changed, previous_user_data_handled, created_by_name, created_at}
DeviceHandoverChecklist: {boot_pin_changed: boolean, previous_user_data_handled: boolean}
# POST /api/v1/devices/{id}/hand-over                                → 201 DeviceHandover
# GET  /api/v1/devices/{id}/handovers                                 → list contract of DeviceHandover
# PUT  /api/v1/devices/{id}/handovers/{handover_id}/checklist         → 200 DeviceHandover
RebootSettings: {mode, notify_after_days, deadline_days, max_deferrals, deferral_hours}
```

Problem codes used: `invalid_request` (422), `invalid_state` (409), `not_found` (404; also across organizations),
`step_up_required` (403), `forbidden` (403).

Audit codes (new, `server/internal/domain/audit/codes.go`; descriptions in `audit-codes.md`):
`settings.reboot_changed`, `device_group.reboot_policy_changed`, `device_group.reboot_policy_removed`,
`device.reboot_deferred`, `device.reboot_performed`, `device.reboot_failed`, `user.offboarding_started`,
`user.offboarding_completed`, `user.offboarding_retried`, `device.handed_over`,
`device.handover_checklist_changed`, `device.release_file_downloaded`.

### 6.5 Binding texts (English; German complete, wording free)

- Restart notice (mode `notify`): title *Paddock: restart needed*, text `Updates were installed that need a restart.
  Please restart this device when it suits you.`
- Restart warning (mode `enforce`): title *Paddock: restart scheduled*, text `This device restarts on <date, time>
  to finish installing updates. Save your work. You can postpone <n> more time(s).`, action label *Later*.
- Setting notice: `With "Enforce", a device restarts on its own after the deadline, also while it cannot reach the
  server. A device with a boot PIN then waits at the PIN prompt until its user enters it. Unsaved work in programs
  that do not block a shutdown can be lost; users are warned 24 hours, 1 hour and 15 minutes before.`
- Hand-over notice: `Paddock changes who owns this device and who may sign in. It does not delete anything on the
  device: the previous user's files stay on the disk, and the previous user still knows the boot PIN. If the new
  user must not be able to reach the previous user's data, reinstall the device instead.`

### 6.6 Document amendments (binding content; PDK-1173 writes them)

- `architecture.md` §12.5: replace "Paddock never reboots for updates in v1" by the rule of ADR 0058 decision 6;
  §11.4: `paddockd unenroll --release`; §7.2: section `reboot`; §16.1: the five tables; §17.1: the endpoints.
- `privacy.md`, table *Paddock agent*: check-in row gains "since when a restart is pending, when it is due and how
  often it was postponed (never by whom)"; new rows for the three reboot events. New section *User offboarding and
  hand-over records*: the user name of the offboarded user and of previous and new owners, kept as §3.5 and §3.6 say.
- `retention.md` / ADR 0032 matrix (amendment section, dated): `user_offboarding` 400 days after completion;
  `device_handover` with the device row; `device_release_file` until the command ends.
- `residual-risks.md` (next free numbers): a restart under `enforce` can lose unsaved work; an inhibitor taken
  between the agent's inhibitor check and its `systemctl reboot --check-inhibitors=no` call is not honoured; a
  hand-over leaves the previous user's data and boot PIN; a downloaded release file cannot be recalled before it
  expires.

## 7. Steps (tickets, in order)

| # | Ticket | Content | Depends on | Risk |
| --- | --- | --- | --- | --- |
| 1 | PDK-1165 | §3.1 server reboot policy, bundle section, compiler | — | medium |
| 2 | PDK-1166 | §3.2 agent reboot manager | 1165 (bundle type, `protocol.RebootStatus`, event constants) | high |
| 3 | PDK-1167 | §3.3 deferral: socket, notification action, app banner | 1166 | medium |
| 4 | PDK-1168 | §3.4 status ingest, list, attention, portal | 1165 (`protocol.RebootStatus`) | medium |
| 5 | PDK-1169 | §3.5 offboarding server | — | high |
| 6 | PDK-1170 | §3.5 offboarding portal | 1169 | low |
| 7 | PDK-1171 | §3.6 hand-over server and portal | — | medium |
| 8 | PDK-1172 | §3.7 offline release | — | high |
| 9 | PDK-1173 | §3.8 gates and documents | all | medium |

Lanes: {1165 → 1166 → 1167, 1168}, {1169 → 1170}, {1171}, {1172} are independent of each other; each step leaves
`make lint test` green. Result and check of each step are the acceptance criteria of its ticket; every step is
verified with the Go tests of the touched packages and the gate named in §8.

## 8. Tests and gates

- **Unit:** `reboot.Resolve` (override order, maxima); agent reboot state machine with a fake clock (pending,
  notify once per 24 h, target inside and outside a window, every block condition of decision 9, inhibitor retry
  and give-up for both reasons, deferral limits, deferral after `target` passed); **resume after `target`**: the
  clock jumps from `target − 2h` (24 h warning shown) to `target + 3h` → exactly one `15m` warning at once, no
  restart before 15 minutes later; a jump of more than 60 minutes after the final warning → the warning is shown
  again before any restart; inhibitor filter (`block` and `block-weak` with `shutdown` block; `delay`, `sleep`
  only, `idle` do not); `reboot.performed` only at a start with a different boot ID, none with the same boot ID
  and none before the `systemctl` call; `ValidateReboot`; release-file verification (wrong device, wrong
  type, expired, replayed, bad signature); offboarding step ordering and `delete_user` refusal.
- **Integration (`server/internal/app`, real PostgreSQL):** settings and overrides with RLS (second organization
  sees 404); `RecordStatus` column transitions including `reboot_deferrals_used`; `reboot_overdue` against
  `reboot.Resolve` for a device in two groups with overrides (3 and 14 days) and for a device without an override;
  offboarding with a failing Authentik fake (step `failed`, retry succeeds); a `running` row with `run_started_at`
  backdated by 61 minutes is closed by the worker (pending steps `failed`/`interrupted`, one
  `user.offboarding_completed`) and a new run of the same user is then accepted; hand-over with and without login
  move, and by an `org_operator` without step-up; release file stored by the publisher and deleted with the
  command.
- **Acceptance (`test/acceptance/`):** `reboot_policy_test.go` (settings round trip, bundle carries `reboot` only for a
  current agent and a mode other than `off`, attention `reboot_overdue`, list filter and sort);
  `user_offboarding_test.go` (plan, run; every audit event of the run, from `user.offboarding_started` to
  `user.offboarding_completed`, carries the run's correlation ID, and each chosen step's own codes are among them;
  auditor reads, operator 403); `device_handover_test.go`; `release_file_test.go` (step-up required, API token refused,
  download audited, 409 before the envelope exists). The role-matrix and list-contract gates cover every new operation.
- **System (`test/system/`, both VMs):** `TestRebootGates` in suite `lifecycle`, with a test user's graphical
  session signed in throughout: flag file → notice reaches the session; `enforce` with a deadline in the past
  restarts the VM inside the window and not outside, and `device.reboot_performed` arrives after the restart;
  **resume case**: a state with the deadline passed and no warning shown → the `15m` warning reaches the session
  and the boot ID is unchanged for the next 5 minutes; a deferral over the socket moves the time; a block inhibitor
  (`systemd-inhibit --what=shutdown --mode=block sleep`) prevents the restart, and with `inhibited_since`
  backdated by 24 hours `device.reboot_failed` is reported. Time is never scaled: the gate stops `paddockd`,
  rewrites `reboot.json` (`pending_since`, `final_warned_at`, `inhibited_since`) and starts it again; acceptance
  gates backdate database rows as `test/acceptance/overview_test.go` does. No clock hook is added.
  `TestReleaseFile`: a device with the server unreachable removes Paddock with the file; a file for the other VM is
  refused.
- Never weaken an existing gate; `TestSuitesComplete` must list the new tests.

## 9. Acceptance criteria

- **F-07-1** Given an organization with reboot mode `off`, when a device reports a pending restart, then an
  organization operator sees *Restart pending since* with a date on the device and in the device list, and the
  device does nothing.
- **F-07-2** Given mode `notify` and a restart pending longer than `notify_after_days`, then the signed-in user of
  the device sees the restart notice at most once per day.
- **F-07-3** Given mode `enforce`, a passed deadline and one deferral left, when the user chooses *Later*, then the
  device does not restart for `deferral_hours` and the operator sees one deferral on the device; with no deferral
  left the device restarts in its window and the audit log shows `device.reboot_performed`.
- **F-07-4** Given a block inhibitor, then the device does not restart and after 24 hours an operator sees
  `device.reboot_failed`. Given no inhibitor and a user signed in, the device restarts at the restart moment.
- **F-07-5** Given mode `enforce` and a device that was asleep when its deadline passed, when it resumes, then its
  signed-in user sees the restart warning at least 15 minutes before the device restarts.
- **F-20-1** Given a user with devices, memberships and assignments, when an organization administrator opens
  *Offboard user*, then the administrator sees all of them and the steps; after running, an auditor sees one record
  with the outcome per step and finds every audit event of the run (start, the steps' own events, completion) under
  one correlation ID.
- **F-20-2** An organization operator calling the offboarding endpoints gets 403; an administrator of another
  organization gets 404.
- **F-20-3** Given an offboarding run interrupted by a server restart, then after at most 60 minutes plus one
  retention round (every 6 hours by default, so up to about 7 hours; the gate shortens the interval or backdates
  `run_started_at`) an administrator sees it as completed with errors (unfinished steps `interrupted`) and can start
  a retry or a new run.
- **F-21-1** Given an active device, when an operator hands it over, then the new owner is shown, the previous
  owner can no longer sign in through a direct assignment, a password rotation is issued, and the hand-over with its
  checklist is visible on the device.
- **F-21-2** Given a device that cannot reach the server, when an administrator downloads the release file after a
  step-up and root runs `paddockd unenroll --release` on the device, then Paddock is removed as in the chosen mode;
  the same file on another device is refused and changes nothing.

## 10. Freedoms

Internal names below the named packages, the layout of state files beyond the named fields, the wording of German
texts, SQL query shapes, component structure in the portal (within `DataList` and `ConfirmDialog`), and how the
agent detects "package work is running".

## 11. Stop conditions

Stop and report instead of deciding when: the worker does not hold the signed envelope at publish time (decision 36);
the check-in command verification cannot be called for a file without changing `pkg/command` semantics;
`notify-send` on a test VM does not support `--action` with `--wait`; a step of §3.5 has no existing audited use
case to call; the newest `attention_condition` definition at implementation time has a branch this plan does not
know how to keep; `ListInhibitors` on a test VM does not list an inhibitor taken with `systemd-inhibit
--what=shutdown --mode=block`, or `systemctl reboot --check-inhibitors=no` run as root does not restart a VM while
another user's graphical session is signed in; any change to the revocation path would be needed; a new dependency
would be needed.

## 12. Risks and open points

- A restart at the wrong moment: mitigated by default `off`, windows, three warnings (re-armed after sleep),
  deferrals and inhibitors (residual risk recorded). An inhibitor taken between the agent's `ListInhibitors` and
  its `systemctl reboot --check-inhibitors=no` is not honoured (milliseconds; residual risk recorded in
  `residual-risks.md` by PDK-1173).
- Switching to `enforce` stays open to `org_operator` (operators already set update settings and maintenance
  windows with fleet-wide effect); the portal confirms it in a `ConfirmDialog` with the number of affected devices
  (decision 22), and the deadline of at least one day, the warnings and the deferrals delay every restart. No
  rollout wave (§4).
- Settled by the maintainer on 2026-12-08: `enforce` is offered as an opt-in (modes `off`, `notify`, `enforce`,
  default `off`, never past an inhibitor, user deferral); the hand-over deletes no user data, its dialog and the
  runbook point to re-imaging, and changing the boot PIN stays a manual checklist item; a deferral is reported as a
  count only, never with the user's name; only administrators request and download a release file, with a step-up.
  The new data of §6.6 (`privacy.md` amendments) is approved.
