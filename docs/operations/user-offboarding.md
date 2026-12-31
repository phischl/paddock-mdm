# Offboarding a user

How an organization administrator offboards a leaving user in one recorded workflow: what Paddock does, what it
leaves to you, how to read the record and what to do when a step fails (ADR 0059, plan M20). Handing a device to
another person: [device-handover.md](device-handover.md). Residual risks:
[residual-risks.md](../compliance/residual-risks.md) RR-160. How long the record is kept:
[retention.md](../compliance/retention.md).

## What it does and does not do

Each step is an existing audited action. The offboarding runs the steps you choose in a fixed order and stores the
outcome of each one, so a half-done offboarding is visible and can be repeated.

| # | Step | What it does |
| --- | --- | --- |
| 1 | `lock_user` | Locks the user (`user.locked`): no sign-in on devices, deactivated in Authentik with its sessions ended. An already locked user is `skipped` (`already_locked`); an incomplete lock is repeated. |
| 2 | `remove_group_memberships` | Removes the user from every **local** user group. Memberships owned by the upstream directory stay (`owned_upstream`). |
| 3 | `remove_login_assignments` | Removes the user's direct login assignments on every device (the directory group follows as for any login assignment). |
| 4 | `remove_profile_assignments` | Removes the user's direct permission-profile assignments. |
| 5 | `remove_device_ownership` | Removes the user from `device_owner` of every device (`device.owners_changed` per device); other owners stay. |
| 6 | `rotate_local_admin` | Requests a new local administrator password (`rotate_admin_password`) on every **active** device the user owns or signed in on in the last 365 days, at most 500 devices (the rest are counted, step detail `limit_reached`). The devices are fixed before step 5 runs, so they are still known after the ownership is gone. |
| 7 | `revoke_api_tokens` | Revokes the live API tokens of the administrator account that is this user's identity. The identity provider must confirm that an account named like the user is the user; otherwise the tokens are left alone (`unconfirmed_admin_account`, `no_admin_account`). |
| 8 | `delete_user` | Deletes a **local** user once nothing is attached any more. Not offered by default. Refused (`failed`, `still_attached`) while the user still owns a device or holds a direct login assignment, and `failed` (`previous_step_failed`) when another chosen step failed. A synced user is `skipped` (`owned_upstream`): remove the account in the upstream directory. |

A failed step does not stop the following ones, except that `delete_user` runs only when every other chosen step
succeeded.

**What the offboarding never does:** lock, destroy, suspend, retire or uninstall a device; delete or change anything on
a device; rotate VPN keys (a device's WireGuard keys change only with a hand-over with *New VPN keys*, a
reinstatement or a rotation in the peer list, [network-profiles.md](network-profiles.md)); change the portal roles of
the user. A user who holds a portal role (administrator, operator, auditor) keeps
it until you remove the membership of the role group in the identity provider; the dialog says so. Residual risk: RR-160.

## Before you start

- Hand over the devices the user owns that stay in use ([device-handover.md](device-handover.md)): the dialog lists the
  owned devices with a link to each. Step 5 removes the owner; it does not give the device a new one.
- Decide what happens to the user's data on the devices. Paddock deletes none; for a device that goes to someone else,
  reinstall it.
- A device that cannot reach the server gets its new password and the lock with its next check-in.

## Run

*Users* → the user → *Offboard user* (`GET /api/v1/users/{id}/offboarding-plan`, then `POST
/api/v1/users/{id}/offboard`; `org_admin` only; operators get 403, another organization 404). The dialog shows the
plan (owned devices, devices the user signed in on, direct login and profile assignments, group memberships, portal
roles, live API tokens) with one checkbox per step. All available steps are checked except `delete_user`. You enter a
reason (2 to 500 characters) and type the user's name. The plan is a read and is not audited.

The request runs the steps and answers with the finished record. It is refused with 409 `invalid_state` while an
offboarding of the same user is running, and with 422 `invalid_request` for a wrong confirmation or reason, or when no
step is chosen.

## The record

*User offboardings* (`GET /api/v1/user-offboardings`, readable by `org_admin` and `org_auditor`; filter `state`, search
by user name) lists every offboarding with its state (`running`, `completed`, `completed_with_errors`), who requested it
and the status per step (`done`, `failed`, `skipped`, `pending`) with its detail and count. Records are kept 400 days
after they finish.

The audit log carries the run as: `user.offboarding_started` (steps, reason), the own events of the steps (for example
one `device.owners_changed` per device and `local_admin.rotation_requested` per device) and `user.offboarding_completed`
(per step `done`, `failed` or `skipped`). **All of them carry the same correlation ID** (also in the record's
`correlation_id`), so an auditor finds the whole run with one filter on it.

## When a step failed

The record is `completed_with_errors`. Read the detail of the failed step (the problem code of the failed action, for
example an identity provider that did not answer), fix the cause and use *Retry failed steps*
(`POST /api/v1/user-offboardings/{id}/retry`, `user.offboarding_retried`). Only the failed steps run again, with the same
rules; the retry's events and the `user.offboarding_completed` that follows carry the retry request's own correlation
ID, and both name the `offboarding_id`. A retry is refused with 409 `invalid_state` while the record is running or when
no step failed.

A run that ends without its final write (the server restarted, the request was cancelled) stays `running`. It does not
block anything: after 60 minutes the next retention round of the worker (every 6 hours) closes it as
`completed_with_errors`, marks its unfinished steps `failed` with the detail `interrupted` and records
`user.offboarding_completed` (actor: the system, `interrupted: true`). Then you can retry or start a new offboarding.
The request that was interrupted records nothing more.

## After the offboarding

- Remove the user's portal role membership in the identity provider if there is one.
- Remove an upstream-owned group membership and, for a synced user, the account in the directory.
- Change the boot PIN of the user's devices if the user knew it, and reinstall or hand over each device
  ([device-handover.md](device-handover.md), [disk-recovery.md](disk-recovery.md)). A device that stays in use without
  a hand-over keeps its VPN keys: rotate them in the VPN profile's peer list if the user had root on it.
- Keep the record and the audit events with the leaving-employee evidence of your ISMS
  ([iso27001-mapping.md](../compliance/iso27001-mapping.md), A.5.18, A.6.5).
