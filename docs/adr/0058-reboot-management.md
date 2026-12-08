# 0058 — Reboot management with user deferral
Status: Accepted (proposed by the architect and accepted by the maintainer on 2026-12-08: an automatic restart is
opt-in per organization, modes `off`, `notify` and `enforce`, default `off`, never past an inhibitor, with user
deferral; plan `docs/plans/M20-device-lifecycle-reboot-offboarding-handover.md`)

## Context

Kernel and library updates take effect only after a restart, and laptops run for weeks. Paddock reports
`reboot_required` (`health.Report.RebootRequired`, from `/var/run/reboot-required`) and counts it on the overview,
but never acts: architecture §12.5 says "Paddock never reboots for updates in v1", and the package comment of
`agent/internal/agent/agent.go` says the agent "never locks, wipes, reboots". Roadmap item F-07 asks for a policy per
device group: tell the user, set a deadline, let the user defer, and restart in a window when the organization wants
that.

Facts that bound the design (checked 2026-12-08, `main` at `3466f843`):

- Design contract 8 (fail safe) forbids locking, wiping and blocking on the agent's own initiative. A restart is none
  of the three, but it can destroy unsaved work, and on a device with TPM + PIN it ends at the PIN prompt.
- Desktop notifications exist (`agent/internal/desktop/notify.go`: `notify-send` in each graphical session through
  `systemd-run --machine=<uid>@.host --user`), and so does a local channel for users: the self-service socket
  `/run/paddock/selfservice.sock` with `SO_PEERCRED` (ADR 0049).
- Maintenance windows exist per device group (`device_group_maintenance_window`, `bundle.SoftwareWindow`).
- Since ADR 0033 (amendment 2026-11-11) a server skips event types it does not know; ADR 0024's sender rule still
  holds: a new event type is emitted only in answer to a bundle section that only a new server renders.

## Options

### A. What Paddock does about a pending restart
- **A1 — Report only (status quo).** + No risk. − The patch state stays "installed, not running" for weeks; the
  auditor's question "since when" has no answer.
- **A2 — Notify only.** + No data loss possible. − No deadline; a user who ignores the notice is never restarted.
- **A3 — Three modes per organization with a device-group override: `off` (default, today's behaviour), `notify`,
  `enforce` (deadline, bounded user deferrals, restart in a maintenance window, never forced past an inhibitor).**
  + The organization decides; the default changes nothing. − The agent gains a path that restarts the device.
  **Chosen.**

### B. Where the restart decision is made
- **B1 — A signed command `reboot` from the server.** − Needs the server at the moment of the deadline; a device that
  is offline at night never restarts; the server would have to know the user's deferrals.
- **B2 — The policy rides in the signed bundle; the agent schedules, counts deferrals and restarts on its own
  clock.** + Works offline; the deferral state lives where the user is; same integrity as every other policy.
  − The agent acts while the server is unreachable. This is the dead man's switch pattern: organization-enabled,
  signed, off by default. **Chosen.**

### C. How the user defers
- **C1 — A CLI.** − Not usable for the people this is for.
- **C2 — Only the self-service app.** − The app is installed only where the organization assigned it.
- **C3 — An endpoint pair on the self-service socket (`GET /v1/reboot`, `POST /v1/reboot/defer`) as the contract;
  the notification carries a "Later" action (`notify-send --wait --action`) whose answer the agent reads, and the
  self-service app shows a banner that calls the same endpoints.** + Works without the app; one state machine.
  − A waiting `notify-send` process per session while a restart is scheduled. **Chosen.**

### D. How the restart is carried out
- **D1 — `systemctl reboot --force`.** − Skips inhibitors and unit stop jobs. Rejected.
- **D2 — `systemctl reboot --check-inhibitors=yes`.** − systemctl's own check also refuses while a session of
  another UID is signed in (the agent runs as root, so every signed-in user counts): under `enforce` a laptop with
  its user signed in would never restart. Rejected (design review 2026-12-08).
- **D3 — The agent reads logind's inhibitors itself (`org.freedesktop.login1.Manager.ListInhibitors` over D-Bus);
  while a `block` or `block-weak` inhibitor for `shutdown` exists it postpones the restart by 15 minutes, for at
  most 24 hours, then gives up, reports it and waits for the next policy evaluation; with none it calls
  `systemctl reboot --check-inhibitors=no`.** + A package operation or a disk burn in progress is never
  interrupted; signed-in users are warned and can defer instead of blocking forever. − An inhibitor taken in the
  milliseconds between the check and the call is not honoured (residual risk). **Chosen.**

## Decision

1. **Policy.** `organization_reboot_settings` (`mode` `off|notify|enforce`, default `off`; `notify_after_days`
   0–30, default 1; `deadline_days` 1–60, default 7; `max_deferrals` 0–10, default 3; `deferral_hours` 1–72,
   default 24) and an optional full-row override per device group (`device_group_reboot_policy`). A device in
   several groups with overrides takes the least intrusive mode (`off` < `notify` < `enforce`) and the largest
   value of each number; without an override the organization's row applies.
2. **Bundle.** The compiler renders the optional top-level section `reboot` (`mode`, the four numbers, `windows`:
   the same union of maintenance windows as `software.windows`) for agents from `0.1.0-alpha.12` on, and only while
   the resolved mode is not `off`. Older agents and mode `off` get no section and behave as today.
3. **Agent.** The agent records when it first saw the restart flag (`pending_since`, persisted), notifies from
   `pending_since + notify_after_days` at most once per 24 hours and session, and in mode `enforce` restarts the
   device at the first moment that is (a) after `pending_since + deadline_days` plus the deferrals taken, (b) inside a
   maintenance window, when the device has one, and (c) at least 15 minutes and at most 60 minutes after the final
   warning was shown. It warns 24 hours, 1 hour and 15 minutes before; a warning missed while the device was off or
   asleep is shown at the next evaluation, and a stale final warning is shown again, so a device resumed after its
   deadline still warns 15 minutes ahead. The agent checks logind's block inhibitors for `shutdown` itself and then
   runs `systemctl reboot --check-inhibitors=no` (option D3); never `--force`. It is not attempted while a disk
   conversion is prepared or running, an agent update is on probation, an uninstall or a revocation is pending, a
   package run holds the dpkg lock, the bundle is report-only, or the device has been up for less than 10 minutes.
4. **Deferral.** Any user with a logind session on the device defers through the self-service socket or the
   notification's action; each deferral moves the restart to `deferral_hours` after the later of the current restart
   time and now, at most `max_deferrals` times per pending restart.
   Who deferred is not recorded and not reported; the count is.
5. **Reporting.** Health gains the optional object `reboot` (`pending_since`, `due_at`, `deferrals_used`, `state`).
   The server keeps `device_status.reboot_pending_since` for every agent (set when `reboot_required` turns true, or
   from the agent's value), `reboot_due_at` and `reboot_deferrals_used`. The agent emits `reboot.performed` after the
   restart, when it finds a new boot ID. New event types, emitted only with a `reboot` section:
   `reboot.deferred`, `reboot.performed`, `reboot.failed`; audit codes `device.reboot_deferred`,
   `device.reboot_performed`, `device.reboot_failed`. The device list filters and sorts on the pending time, and the
   attention kind `reboot_overdue` lists devices pending longer than their resolved `deadline_days` (decision 1),
   in every mode.
6. **Contract wording.** Architecture §12.5 and the agent's package comment change from "never reboots" to "restarts
   only under an organization's `enforce` policy, for a restart the operating system asked for". Design contract 8 is
   unchanged: a restart is not a lock, wipe or block, the default is `off`, and an unreachable server neither
   triggers nor prevents it.

## Consequences

+ Organizations get an answer to "since when is the restart pending" for every device, users are told and can
  choose the moment, and an organization that wants a hard deadline gets one that respects running work.
− The agent can restart a device while the server is unreachable (only for a flag the OS raised, only under
  `enforce`). A restart at night leaves a TPM + PIN device at the PIN prompt until its user returns; staleness
  thresholds must allow for it (documented in the setting). A restart can still lose unsaved work in applications
  that take no inhibitor; the three warnings and the deferrals are the mitigation (residual risk). An inhibitor taken
  between the agent's check and its `systemctl reboot` call is not honoured (residual risk).
Follow-ups: plan M20 tickets PDK-1165 to PDK-1168 and PDK-1173; `docs/operations/reboots.md`; `privacy.md` (no user
name in reboot events); no new dependency (`notify-send`, `systemctl` and `github.com/godbus/dbus/v5` are already
used by the agent).

## Amendment 2026-12-08 (architect, design review of plan M20)

Corrections within the accepted direction (opt-in, default `off`, never past an inhibitor, user deferral): option D2
is replaced by D3 because `--check-inhibitors=yes` also refuses for signed-in users of other UIDs; decision 3 gains
the final-warning rule (c), so a device resumed after its deadline is not restarted without a warning; decision 4
measures a deferral from now when the deadline already passed; decision 5 names `reboot_deferrals_used`, the
resolved deadline of `reboot_overdue` and the emission of `reboot.performed` after the restart. Details: plan M20
§3.2 to §3.4.
