# Removing Paddock from a device

An organization administrator removes Paddock from a device with *Danger zone* → *Remove Paddock* on the device
page (ADR 0037 decision 4). The portal asks for a step-up, the mode, a reason and the typed hostname; the server
issues the signed command `uninstall` (lifetime 7 days) and records `device.uninstall_requested`. The device carries
out the removal at its next check-in, reports it once (`device.uninstalled`, actor the device) and is retired by that
report (`device.retired` with the param `reason: uninstalled`, actor the system). User data is never deleted in
either mode, and the disk encryption, its keyslots, `/etc/crypttab`, `/etc/fstab`, the ESP and the boot loader are
never changed.

API: `POST /api/v1/devices/{id}/uninstall` (`org_admin`, step-up, body `{mode, confirm_hostname, reason, clear_tpm,
keep_local_admin, delivery}`; `delivery` is `online`, the default, or `release_file`, see *Offline: the release file*),
`GET /api/v1/devices/{id}/uninstall/release-file` and `POST /api/v1/devices/{id}/uninstall/cancel`.

## Preconditions

- The device is `active`; no other removal is requested; no Lock or Destroy is pending for it (409 `invalid_state`).
- `clear_tpm` and `keep_local_admin` belong to mode `reset` (422 `invalid_request` with `leave`).
- `clear_tpm` is refused while the device's last report lists a `tpm2` or `tpm2+pin` keyslot on any volume (409
  `tpm_in_use_by_disk`): clearing the TPM would leave only the recovery key. The device checks this again before it
  clears anything.
- On the device the command is refused (`failed`, reason `revocation_pending`) while a Lock or Destroy token was handed
  to `paddock-revoke` within the last 24 hours.
- A refused command (`failed`, reasons `conversion_pending` and `revocation_pending`, which clear up) leaves the request
  open: the device page and `uninstall.refused_reason` of `GET /api/v1/devices/{id}` show the reason, and an
  administrator cancels the request and requests it again once the cause is resolved. Nothing retries on its own. A
  refusal with `invalid_params` can never succeed: it ends the request with one `device.uninstall_failed` event by the
  device, and the device stays active.
- A Lock or Destroy requested while the removal is pending cancels it (recorded on `revocation.requested` as
  `uninstall_cancelled` and `uninstall_command_id`): a command without a result is withdrawn like a cancel; when the device had already received it, the
  device page warns that it may already have removed `paddock-revoke` (`docs/operations/revocation.md`).

## The two modes

The agent accepts the command (result `{accepted: true}`), writes the plan and a copy of itself to
`/root/paddock-uninstall/` and, once the server accepted the result, starts `paddockd uninstall` in the transient unit
`paddock-uninstall.service`, outside the supervisor; the helper deletes the copy and the plan once it wrote its
summary `result.json`. While a supervisor upgrade runs, the start waits for it, at most 30 minutes. The helper runs
these steps in order; a failed step never stops the following ones and is reported as `failed:<message>`:

| Step | `leave` | `reset` |
| --- | --- | --- |
| `stop_services` | Stops and disables `paddock-supervisor.service` (and with it the agent), stops `paddock-updates.timer` and `paddock-disk-setup.service`. | same |
| `update_configuration` | Releases Paddock's package holds (`apt-mark unhold`), removes Paddock's apt pin, unattended-upgrades and timer configuration and `paddock-updates.service`/`.timer`. | same |
| `sudoers_and_notices` | Removes `/etc/sudoers.d/paddock-u-*` (then `visudo -c`; a failing check puts the file removed last back), the login deny list and the login notices (SSH, console, GDM). | same |
| `quarantine_copy` | Copies `/var/lib/paddock/quarantine/` to `/root/paddock-uninstall/quarantine/`; nothing is restored to `/etc/sudoers.d/`. | same |
| `managed_files` | skipped | Removes managed files whose content is unchanged; changed files and files on paths the policy denies stay. |
| `himmelblau` | skipped | Purges the Himmelblau packages and removes `/etc/himmelblau/`, `/var/cache/himmelblau/`, `/var/lib/himmelblau/` and Paddock's Himmelblau apt source, the socket files in `/run/himmelblaud/` and Paddock's drop-ins for Himmelblau's three socket units, and takes the `himmelblau` source out of the `passwd`, `group`, `shadow` and `initgroups` lines of `/etc/nsswitch.conf` where the package appended it; a line edited beyond that stays and is logged in the journal of `paddock-uninstall.service`. Home directories stay; directory users can no longer sign in. |
| `local_admin` | skipped (`local_admin: kept`) | Removes the managed local administrator (`userdel`, its home directory stays) unless it is the last local administrator or `keep_local_admin` is set. |
| `packages` | Purges `fleet-osquery`, `paddock-revoke`, `paddock-agent` and `paddock-supervisor`; removes `/opt/orbit/`, `/opt/paddock/` and Paddock's package, staging and rollback directories. | same |
| `tpm` | skipped (`tpm: not_requested`) | With `clear_tpm` only (see below). |

Directly before the report the helper removes NetworkManager's own copy of every Paddock VPN connection that a user
edited through NetworkManager (`/etc/netplan/90-NM-<uuid>.yaml`; NetworkManager drops its rendering below
`/run/NetworkManager/system-connections` with the reload that follows), so that NetworkManager
uses Paddock's keyfile again, sets every Paddock WireGuard keyfile that connects by itself to `autoconnect=false` and
takes Paddock's active VPN connections down; Wi-Fi connections are not touched before the report in either mode. Then
it sends the events left in the agent's spool and `agent.uninstalled` with the outcome of every step (`completed` when
every step is `done` or `skipped`, else `partial`), retrying for up to 30 minutes. Delivered or not, it then runs the
step `network_profiles` (plan M22 decision 100), removes `/var/lib/paddock/` and `/etc/paddock/`, logs a summary to
the journal (`journalctl -u paddock-uninstall`) and writes `/root/paddock-uninstall/result.json` (0600).

| Step after the report | `leave` | `reset` |
| --- | --- | --- |
| `network_profiles` | Removes Paddock's WireGuard keyfiles, NetworkManager's copy of an edited Paddock VPN connection and the device's VPN keys (`/var/lib/paddock/network/`); Wi-Fi profiles, also edited ones, and CA certificates stay as ordinary NetworkManager connections and trusted certificates of the device. | Removes every Paddock keyfile (Wi-Fi and WireGuard), NetworkManager's copy of an edited Paddock VPN or Wi-Fi connection, every `net-*.crt` of Paddock's CA directory and the VPN keys, then rebuilds the trust store. |

The report goes first so that a device whose network is a Paddock Wi-Fi profile can still send it. The step cannot be
part of the report it follows: `agent.uninstalled` carries `network_profiles: after_report` (or `skipped` when there is
nothing to remove), and `result.json` its real outcome. The VPN profiles and keys are gone at most 30 minutes after the
other steps also when the server cannot be reached. A reboot during the report window does not bring a Paddock VPN
back: its keyfile already says `autoconnect=false` (the helper is not started again after a reboot; delete the
WireGuard keyfiles `paddock-*.nmconnection` by hand if the helper was ended before its last step). Connections
without Paddock's header line stay in both modes. See [network-profiles.md](network-profiles.md).

A Paddock connection that a user edits through NetworkManager after the agent's last pass and before Paddock is
removed keeps NetworkManager's netplan copy (`/etc/netplan/90-NM-<uuid>.yaml`) on the device, in mode `leave` and in
mode `reset`: at that moment no Paddock keyfile names the connection, so the removal does not know it. The window is
one drift interval before the removal starts, plus the time the removal itself takes until it has sent its report (up
to 30 minutes when the server cannot be reached).
For a VPN connection the copy holds the device's private key of that moment in two files: that file and
NetworkManager's rendering of it below `/run/NetworkManager/system-connections` (measured on Ubuntu 24.04 and
26.04). VPN access is ended on the server side in every case. To remove it by hand: delete
`/etc/netplan/90-NM-<uuid>.yaml`; for a Wi-Fi connection also delete
`/run/NetworkManager/system-connections/netplan-NM-<uuid>-<network name>.nmconnection`; then run
`nmcli connection reload`. For a VPN connection NetworkManager drops its rendering
(`/run/NetworkManager/system-connections/netplan-<interface name>.nmconnection`) with that reload. Before that,
`nmcli -t -f NAME,UUID,FILENAME connection show` names the connection's UUID and its rendering; afterwards it no
longer lists the connection. The rendering does not survive a restart of the device on its own; the YAML file
does. A `reset` is therefore not
complete in that window; see RR-173 in [residual-risks.md](../compliance/residual-risks.md).

What stays in both modes: every local account other than the removed managed administrator, every home directory,
`/srv`, the disk encryption with its PIN and recovery key, the break-glass accounts' sudo rights, and the escrowed
secrets of the device on the server (the recovery key may still be needed; Destroy is the way to make data
unrecoverable).

What stays in `/root/paddock-uninstall/` (0700, root only, no secrets; nothing below `/root` is cleared at a reboot):

- after a removal: `result.json` and, if there was anything to quarantine, the `quarantine/` copy, kept as evidence
  until you delete them;
- after a withdrawn request, a start that failed (`helper_failed`), or a helper that gave up on an unreadable plan:
  nothing, the agent or the helper deletes the plan, the copy and the then empty directory; a `result.json` of an
  earlier removal keeps the directory;
- after a helper that was ended mid-removal (for example by a reboot): the copy and the plan, which you may delete.

## The last-administrator guard

In mode `reset` the managed local administrator is removed only when another local account can still administer the
device: an account in `/etc/passwd` with a UID from 1000 to 59999, a login shell (not `nologin` or `false`), a usable
password hash in `/etc/shadow` (not empty, not starting with `!` or `*`) and membership in `sudo`, `admin` or `wheel`
(as its primary group or as a member). Only the local files count, never directory accounts. Without such an account
the administrator stays (`local_admin: kept_last_admin`) and its escrowed password remains revealable for the retired
device.

## Clearing the TPM

With `clear_tpm` the helper inspects the root volume and every LUKS volume of `/etc/crypttab` again; a `tpm2` or
`tpm2+pin` keyslot, or a volume it cannot read, leaves the TPM untouched (`tpm: skipped_in_use`). Otherwise it runs
`tpm2_clear -c l` (lockout hierarchy, empty authorization): `tpm: cleared`. When the TPM refuses the authorization (a
lockout authorization is set), the helper writes `5` to `/sys/class/tpm/tpm0/ppi/request` and the firmware asks
whoever is at the device to confirm the clear at the next boot (`tpm: requested_at_next_boot`). Any other failure is
`tpm: failed`.

## Offline: the release file

For a device that cannot reach the server (ADR 0059, plan M20), request the removal with *Delivery: Also as a release
file for a device without a connection* (`delivery: release_file`). Preconditions, step-up, typed hostname, reason and
the 7-day lifetime are those of any removal, and `device.uninstall_requested` records `delivery`. The command is still
delivered online when the device checks in first; the command ID makes both paths one execution. There is no removal
without a signed command: the file is that command.

1. The worker signs the command and stores the envelope with it (within about a minute; until then the download is 409
   `invalid_state`).
2. While the command is open (`pending` or `delivered`), *Download release file* in the danger zone (step-up, then
   typing the hostname; `GET /api/v1/devices/{id}/uninstall/release-file`, `org_admin` only, never with an API token or
   from the MCP) saves `paddock-release-<hostname>.json` (`device.release_file_downloaded`, params `command_id`,
   `expires_at`; every download is recorded). It is 409 when there is no open removal with `release_file` or the command
   is no longer open: the worker deletes the stored envelope as soon as the command is finished, expired, cancelled or
   withdrawn.
3. The file is `{"paddock_release": 1, "device_id", "hostname", "expires_at", "command"}` with the signed command as a
   base64 DSSE envelope. It is a bearer instruction for **one** device that cannot be recalled before it expires
   (RR-159), so keep it like a key. Cancelling the request withdraws the command on the server, not a file that already
   left.
4. On the device, root runs `sudo paddockd unenroll --release FILE`; the running agent verifies the signed command with
   the command keys of its configuration, exactly as for a delivered command (signature, device, organization, type,
   expiry, not executed before), and prints one `ok` line per passed check. A command of another type, device or
   organization, an expired or replayed one is refused. The hostname and device ID the command prints first come from
   the unsigned part of the file and are only a hint.
5. The removal then runs as described above. The final report (`device.uninstalled`) reaches the server only when the
   device can reach it afterwards; otherwise *When the report never arrived* applies.

| Exit code | Meaning |
|---|---|
| `0` | The removal started. |
| `1` | Refused (the failed check and its reason are printed) or no agent answered; this file was not used, and the device showed no removal when checked (no uninstall unit running or failed, no plan in `/root/paddock-uninstall/`, no removal in the agent's state, no summary of that removal). Exit 1 without that check: not run as root, or another `unenroll --release` is running (nothing was handed over). |
| `2` | Usage error. |
| `3` | Deferred: the removal is accepted and starts by itself as soon as the printed cause has passed (`agent_update_running`: a new agent version waits for or is in its trial, or until a failed rollback is resolved — this hold has no time limit by design, waiting is the safe direction; `supervisor_upgrade_running`; `start_deferred`: the start is pending or was interrupted, the agent retries every 10 seconds), also without a connection to the server, unless the request is cancelled in the portal before it starts and the device reaches the server. A removal released by file starts from the agent's 10-second tick; one requested online and confirmed by the server starts after the agent's next check-in. Also `pending`: a removal accepted earlier starts once the server confirms it or the same, unexpired release file is run again. |
| `4` | This file was not used (refused or no agent answered), and the device shows a removal pending, running or ran: the uninstall unit is running or failed, the helper's plan exists, the agent's state holds a removal or cannot be read, or the helper's summary belongs to that removal or Paddock is no longer enrolled (a summary of an earlier removal after which Paddock was enrolled again does not count). The evidence is printed; check `/root/paddock-uninstall/result.json` and `journalctl -u paddock-uninstall`. While the helper runs, the agent is stopped and cannot answer. |
| `5` | Outcome unknown: the agent took this file, but its answer did not arrive (interrupted with Ctrl-C, no answer within 5 minutes, or a disk error after the file was put in place that could not be taken back). The agent may still accept the file and start the removal. Check `journalctl -u paddock-supervisor`, `journalctl -u paddock-uninstall` and `/root/paddock-uninstall/`, or run the file again, which reports the state. |

Whenever a removal is pending on the device, the command reports it (exit 0 started, 3 deferred or pending, 4 when only
the device's own evidence shows it), also when
this file has expired, is badly signed or belongs to another request; such a file is printed as refused and not used. Only one
`unenroll --release` runs at a time; a second one is refused and hands nothing over. Accepted residual risk:
the agent accepts any validly signed, unexpired uninstall command for its device from a file, also one requested for
online delivery. Root, who could capture such a command, keeps local administrator rights by design.

## Cancelling

*Cancel request* in the danger zone (`POST …/uninstall/cancel`) withdraws the removal while the command is `pending`,
`failed` or `expired`; the command becomes `cancelled` and leaves the delivery queue at once
(`device.uninstall_cancelled`). A device that fetched the command before the cancel gets its result refused and does
not start the removal. Once the server recorded that the device received the command (`delivered`) the removal cannot
be cancelled — until the removal report is 24 hours overdue (see below). When the agent could not start the helper it reports `outcome: helper_failed`: nothing was removed, the
request ends and can be made again.

## Afterwards

The retired device shows the line "Paddock was removed on … (mode); local administrator: …; TPM: …" in its header.
While the removal is pending the attention page lists the device as *Removal of Paddock pending* (`uninstall_pending`,
detail `mode:status`).

## When the report never arrived

A device that removed Paddock but could not reach the server within 30 minutes stays `active` in the portal and on
the attention page. On the device, `/root/paddock-uninstall/result.json` is the evidence of what happened (mode,
outcome, every step, local administrator and TPM result, `"delivered": false`). Check it, then retire the device by
hand in the portal (*Retire*); the retirement revokes its identity keys. If the helper never ran (no result file, the
packages still installed more than 30 minutes after the device's command result, the longest the start waits for a
supervisor upgrade — for example a reboot during the removal ended the helper, which is not started again; its copy and plan then
remain in `/root/paddock-uninstall/`), cancel
the request or request it again once the report is 24 hours overdue (counted from the device's command result, or
from the delivery when there is none; audited with `report_overdue`), or remove the packages by hand. A command the
device received but has not answered yet (`delivered`) is cancelled with the request: a device that comes back with
it gets its result refused and does not start the removal. A late report of the withdrawn command no longer retires
the device.
