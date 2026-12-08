# 0059 — User offboarding, device hand-over and the offline release file
Status: Accepted (proposed by the architect and accepted by the maintainer on 2026-12-08: a hand-over deletes no
user data, the dialog and the runbook point to re-imaging, changing the boot PIN stays a manual checklist item, and
only administrators request and download a release file, with a step-up; plan
`docs/plans/M20-device-lifecycle-reboot-offboarding-handover.md`)

## Context

When an employee leaves, an administrator today locks the user and then has to find the user's devices, group
memberships, login and profile assignments and API tokens by hand (roadmap F-20). When a laptop moves to another
person or leaves management, Paddock offers *Remove Paddock* (`uninstall`, ADR 0037 decision 4) and owners
(`device_owner`), but nothing ties a change of hands together, and a device that can no longer reach the server
cannot be released cleanly (roadmap F-21).

Facts that bound the design (checked 2026-12-08, `main` at `3466f843`):

- Each step already exists as an audited use case: `app.Users.Lock`, the user-group, login-assignment and
  profile-assignment use cases, `PUT /api/v1/devices/{id}/owners`, `app.LocalAdmin.Rotate`, `app.APITokens.Revoke`,
  `app.Users.Delete` (local users only). `device_user_seen` records which directory user signed in on which device.
- Role-group membership (portal roles) is managed in Authentik; Paddock only snapshots it (`rolemembership.go`). A
  locked user is deactivated in Authentik and loses its sessions (ADR 0034).
- `uninstall` is a signed command (`command-signing` key, DSSE) that the device receives in a check-in response. The
  agent verifies commands against `keys.command_signing` of its applied bundle. The api does not hold the signing key.
- Uninstall never deletes user data (ADR 0037); Lock and Destroy keep their own approval path (two-person rule).
- There is no automated change of the boot PIN (`docs/operations/disk-recovery.md` describes the manual command).

## Options

### A. User offboarding
- **A1 — The portal calls the existing endpoints one after the other.** − No record of the offboarding as a whole;
  a closed browser tab leaves it half done and nobody can see that.
- **A2 — One server-side action that deletes the user with everything attached.** − Deleting first removes the
  device-side lock entry; synced users cannot be deleted in Paddock at all; one audit event would hide the steps.
- **A3 — A plan endpoint and an offboarding record: the administrator sees what is attached to the user, chooses
  steps from a closed list, and the server runs each step through its existing use case (each step's own audit
  events, all of the run under one correlation ID), stores the outcome per step and offers a retry of failed
  steps.** + Nothing new is privileged;
  the record is the evidence; partial failure is visible. **Chosen.**

### B. Device hand-over
- **B1 — Document "retire, destroy, re-image" as the only path.** + Cleanest for privacy. − Pool and loan devices
  change hands without a re-image in practice, and then nothing is recorded.
- **B2 — A hand-over that deletes the previous user's home directory on the device.** − Paddock never deletes user
  data (ADR 0037); a wrong click destroys data; needs its own approval design. Rejected for now.
- **B3 — A server-side hand-over action: replace the owners, move the direct login assignments, rotate the managed
  local administrator password, and keep a hand-over record with a checklist of what Paddock cannot do (boot PIN,
  the previous user's data, re-image considered). No device-side code.** + One audited action, honest about its
  limits. − The previous user's home directory stays on the disk until someone acts. **Chosen**, with B1 kept as the
  documented path for a change of hands between people who must not see each other's data.

### C. Releasing a device that cannot reach the server
- **C1 — `paddockd unenroll` for any local root, without the server.** − Users keep local administrator rights, so
  every user could leave management silently; this is exactly what tamper detection reports today.
- **C2 — A local removal that the organization can allow with a setting.** − Still no proof on the device that this
  device may leave; a setting that turns tamper into policy for the whole fleet.
- **C3 — The signed `uninstall` command, exported as a file.** An administrator requests the removal as today
  (step-up, typed hostname, reason) with `delivery: release_file`; the worker stores the signed envelope; the
  administrator downloads it once per step-up; on the device, root runs `paddockd unenroll --release <file>`. The
  agent verifies it exactly like a delivered command (signature, device, organization, expiry, not executed before)
  and runs the same removal. + No new trust path: the file is the command the device would have received; device-
  bound, expiring, audited. − A cancelled request cannot recall a file that already left (residual risk); the final
  report arrives only if the device reaches the server afterwards (existing "report never arrived" handling).
  **Chosen.**

## Decision

1. **Offboarding plan and record.** `GET /api/v1/users/{id}/offboarding-plan` returns what is attached to a user.
   `POST /api/v1/users/{id}/offboard` (`org_admin`, typed user name, reason) runs the chosen steps of the closed list
   `lock_user`, `remove_group_memberships`, `remove_login_assignments`, `remove_profile_assignments`,
   `remove_device_ownership`, `rotate_local_admin`, `revoke_api_tokens`, `delete_user`, in that order, each through
   its existing use case, and stores a `user_offboarding` row with the outcome per step. Offboarding never locks,
   destroys, suspends or uninstalls a device. `delete_user` is refused while the user still owns a device or holds a
   direct login assignment after the other steps. Audit: `user.offboarding_started`, the steps' own codes, and
   `user.offboarding_completed`.
2. **Hand-over.** `POST /api/v1/devices/{id}/hand-over` (`org_admin`, `org_operator`; typed hostname, reason)
   replaces the owners, removes the previous owners' direct login assignments, assigns the new owners for login,
   issues `rotate_admin_password`, and stores a `device_handover` row with a checklist (`boot_pin_changed`,
   `previous_user_data_handled`) that an administrator ticks later. Audit: `device.handed_over`,
   `device.handover_checklist_changed`. Paddock deletes no user data in a hand-over.
3. **Offline release.** `POST /api/v1/devices/{id}/uninstall` gains `delivery` (`online` default, `release_file`).
   For `release_file` the worker's command publisher stores the signed envelope in `device_release_file`;
   `GET /api/v1/devices/{id}/uninstall/release-file` (`org_admin`, step-up) returns it, audited
   `device.release_file_downloaded`. `paddockd unenroll --release <file>` verifies and executes it. The command is
   still delivered online when the device checks in first; the command ID makes both paths one execution.
4. **Nothing changes in the revocation path** (`agent/internal/revoke/`, `agent/cmd/paddock-revoke/`,
   `pkg/revocation`).

## Consequences

+ An offboarding and a hand-over each leave one record an auditor can read, built from steps that were already
  audited; a sold or disconnected device can be released with proof.
− The hand-over does not protect the previous user's data from the next user: both the portal dialog and the runbook
  say so and name the re-image path. The boot PIN stays known to the previous user until it is changed by hand
  (checklist item, residual risk). A release file is a bearer instruction for one device for at most 7 days; it is
  downloadable only after a step-up and every download is audited.
Follow-ups: plan M20 tickets PDK-1169 to PDK-1173; `docs/operations/user-offboarding.md`,
`docs/operations/device-handover.md`, an amendment of `docs/operations/uninstall.md`; retention entries for
`user_offboarding` and `device_handover` (ADR 0032 matrix); no new dependency.
