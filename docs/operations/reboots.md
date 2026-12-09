# Restarts after updates

What a device does once the operating system asks for a restart (kernel, firmware and library updates take effect only
after one), how an organization sets that policy, what users see, and how to read and fix a restart that does not
happen (ADR 0058, plan M20). Residual risks: [residual-risks.md](../compliance/residual-risks.md) RR-154 to RR-157.
What the events contain: [privacy.md](../compliance/privacy.md).

## Overview

Every agent notes since when a restart is pending, whatever the policy is, and the portal shows it. What the device
then does is the organization's choice, per organization and optionally per device group:

| Mode | The device |
| --- | --- |
| `off` (default) | Reports that a restart is pending and does nothing else. Paddock behaves as before alpha.12. |
| `notify` | Tells every user with a graphical session, from `notify_after_days` on, at most once per 24 hours. |
| `enforce` | Notifies as `notify`, and restarts the device on its own after the deadline, inside its maintenance window, after three warnings and only while no program blocks the shutdown. Users can postpone the restart a limited number of times. |

A device never restarts for any reason other than the restart flag of the operating system
(`/var/run/reboot-required`), never from a command of the portal, and never with `--force`. Design contract 8 (fail
safe) is unchanged: a restart is not a lock, a wipe or a block, the default is `off`, and an unreachable server neither
triggers nor prevents it. A device in mode `enforce` restarts while the server is unreachable, from the last bundle it
applied.

## Settings

*Settings* → *Restarts* (route `/settings/reboot`; `GET` and `PUT /api/v1/settings/reboot`). Every organization role
reads it; `org_admin` and `org_operator` change it (`settings.reboot_changed`, with the old and the new values).

| Setting | Default | Range | Meaning |
| --- | --- | --- | --- |
| `mode` | `off` | `off`, `notify`, `enforce` | See above. |
| `notify_after_days` | 1 | 0–30 | Days after the restart became pending until the first notice. |
| `deadline_days` | 7 | 1–60 | Days after which a device in `enforce` restarts. Must be greater than `notify_after_days` (422 `invalid_request` otherwise). |
| `max_deferrals` | 3 | 0–10 | How often users may postpone one pending restart. 0 means never. |
| `deferral_hours` | 24 | 1–72 | How far one postponement moves the restart. |

Saving mode `enforce` where the stored mode is not `enforce` first opens a confirmation that shows the setting notice
and the number of devices that wait for a restart right now (they restart after the deadline). Every save recompiles
the bundles of the organization's devices; a change reaches a device with its next bundle. There is no rollout wave for
this setting.

A **device group override** (*Device groups* → edit → *Restart policy*; `GET`, `PUT` and `DELETE
/api/v1/device-groups/{id}/reboot-policy`, audited as `device_group.reboot_policy_changed` and
`device_group.reboot_policy_removed`) replaces the whole policy for the group's devices. A device in several groups
with an override takes the **least intrusive mode** (`off` before `notify` before `enforce`) and the **largest value of
each number**; a device in groups without an override follows the organization. Reason: a restart that should not have
happened costs more than a late one.

The bundle carries a `reboot` section (`mode`, the four numbers, `windows`) only for agents of `0.1.0-alpha.12` or later
and only while the resolved mode is not `off`. Older agents and devices on `off` get no section and only report.

## What the user sees

- **Notice** (`notify` and `enforce`, from `notify_after_days`): the notification *Paddock: restart needed*, once per 24
  hours and per user with a graphical session (Wayland or X11, class `user`).
- **Warnings** (`enforce`): *Paddock: restart scheduled* with the date and time (the device's local time), 24 hours, 1
  hour and 15 minutes before the restart. While deferrals are left the notification has a *Later* button, and the
  self-service app (if the organization assigned it) shows a banner with the restart time and the same button. The
  button waits 10 minutes for the answer.
- **Postponing:** *Later* moves the restart to `deferral_hours` after the later of the planned restart time and now. It
  works once a warning was shown or the restart is at most 24 hours away, never beyond `max_deferrals`, and not in
  `notify`. Any user with a session on the device can postpone (also a terminal or SSH session through the
  self-service socket); who postponed is not recorded and not reported, only how often.
- Notifications reach graphical sessions only. A user who is signed in on a text console or over SSH sees nothing and
  does not count as warned (RR-156).

## When a device restarts

In mode `enforce` the device restarts at the first moment that fulfils all of these:

1. It is after `pending_since + deadline_days`, or after the latest postponement, whichever is later.
2. It is inside a maintenance window of the device, when it has one (*Device groups* → *Maintenance window*, the union
   of the windows of the device's groups, [software.md](software.md)); without a window, any time. A deadline outside
   the window moves to the next opening.
3. The 15-minute warning was shown at least 15 minutes ago (also in boot time, so a clock that jumped forward does not
   shorten it) and at most 60 minutes ago, and every user with a graphical session received it. A warning missed while
   the device was off or asleep is shown at the next check of the agent (every minute), and a warning older than 60
   minutes is shown again. A device that resumes after its deadline therefore warns 15 minutes ahead before it
   restarts. A device suspended after the final warning counts the suspend as boot time (RR-157).
4. No program holds a **block inhibitor** for `shutdown`. The agent reads logind's inhibitors itself
   (`ListInhibitors`; modes `block` and `block-weak` with `shutdown` count, `delay` does not). It then runs `systemctl
   reboot --check-inhibitors=no`, because systemctl's own check also refuses while another user is signed in and a
   signed-in laptop would never restart. An inhibitor taken between the check and the call is not honoured (RR-155).
5. None of these holds: a disk conversion is prepared or running; an agent update is on probation or waiting for the
   supervisor; an uninstall or a revocation (Lock or Destroy token handed to `paddock-revoke` within 24 hours) is
   pending; a package run holds the dpkg lock; the bundle is report-only; the device has been up for less than 10
   minutes.

A device that is held back checks again every minute. A blocking inhibitor or a failed `systemctl reboot` is retried
every 15 minutes; after **24 hours** the agent gives up for the moment, reports `device.reboot_failed` (`reason`
`inhibited` or `command_failed`) and moves the restart a day later (not counted as a postponement). A restart that was
accepted but did not happen within 15 minutes counts as `command_failed`.

A device with a boot PIN waits at the PIN prompt after a restart in the night until its user enters the PIN. The update settings'
staleness thresholds (`staleness_warning_h`, `staleness_critical_h`) must allow for it. A restart can lose unsaved work in programs
that take no inhibitor; the three warnings and the postponements are the mitigation (RR-154).

## What the portal shows

- **Device list:** the column *Restart pending since*, the filter *Restart* (`reboot_pending`) and the sort
  `reboot_pending_since`.
- **Device overview:** since when the restart is pending, *Restarts on …* and how often it was postponed.
- **Attention:** *Restart overdue* (`reboot_overdue`) lists active devices whose restart has been pending longer than
  the device's resolved `deadline_days` (the largest `deadline_days` of its group overrides, else the organization's,
  else 7), in every mode, so an auditor sees patch states that never took effect also with mode `off`. The detail is
  the number of whole days.
- **Audit log:** `device.reboot_deferred` (`deferrals_used`, `max_deferrals`), `device.reboot_performed`
  (`pending_since`, `deferrals_used`; recorded after the restart, when the agent finds a new boot) and
  `device.reboot_failed` (`reason`). The actor is the device; none of them names a user. A device sends them only while
  its bundle has a `reboot` section. A restart the user performed by hand produces no `device.reboot_performed`; the
  pending time simply ends.

## On the device

- State: `/var/lib/paddock/state/reboot.json` (root only): `pending_since`, `deferrals_used`, `deferred_until`, the
  warnings shown for the current target, `final_warned_at`, `inhibited_since`, `inhibit_reason`, the boot ID of an
  accepted restart, and the last notice per user ID (the number, never the name). Delete it only with `paddockd`
  stopped; the manager then counts from the next sighting of the flag, which only delays a restart.
- Journal (`journalctl -u paddock-supervisor`): `restart warning`, `restart held` with the reason
  (`disk_conversion`, `agent_update`, `uninstall`, `revocation`, `package_operation`, `report_only`), `restart held by an
  inhibitor` (who, why, mode), `restarting the device for the pending operating system restart`.
- Health: `reboot.state` is `pending` (flag seen, no policy), `notified`, `scheduled`, `blocked` (a hold above) or
  `inhibited` (a block inhibitor or a failed call).
- Who blocks: `systemd-inhibit --list --what=shutdown`.
- Self-service socket: `GET /v1/reboot` and `POST /v1/reboot/defer` on `/run/paddock/selfservice.sock` (peer
  credentials; 403 `forbidden` without a session, 409 `not_scheduled` or `no_deferrals_left`).

## Checks and troubleshooting

| Observation | Cause and action |
| --- | --- |
| A device does not restart although the deadline passed. | Mode `off` or `notify` for the device (a group override wins and the least intrusive mode counts); agent older than `0.1.0-alpha.12`; the device is outside its maintenance window; a block inhibitor (`reboot.state` `inhibited`); one of the holds above (`blocked`); the user postponed it. |
| `device.reboot_failed` with `inhibited`. | A program held the shutdown for 24 hours (a package manager, a disk burn, a backup that takes a block inhibitor). Find it with `systemd-inhibit --list`; the device tries again a day later. |
| `device.reboot_failed` with `command_failed`. | `systemctl reboot` failed or the accepted restart did not come within 15 minutes; read the journal of `paddock-supervisor`. |
| A user says the warning never appeared. | Only graphical sessions are warned; a notification daemon that is not running or `notify-send` without action support shows the warning without the button. The device waits for every graphical user to have seen the final warning. |
| *Restart overdue* for a device in mode `off`. | By design: the attention item does not depend on the mode. |
| The *Later* button does nothing. | No postponement left (`max_deferrals`), the restart is more than 24 hours away and nothing was shown yet, the mode is `notify`, or the restart was already accepted. |
