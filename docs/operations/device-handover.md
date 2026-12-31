# Handing a device over to another person

How an administrator or operator records that a device changes hands, what Paddock changes in that step and, above
all, what it does not (ADR 0059, plan M20). Leaving user: [user-offboarding.md](user-offboarding.md). Removing Paddock
from a device: [uninstall.md](uninstall.md). Residual risk: [residual-risks.md](../compliance/residual-risks.md) RR-158.

## What a hand-over does and does not do

Paddock changes **who owns the device and who may sign in**. It does **not** delete, move or change anything on the
device:

- the previous user's files stay on the disk and the next user can read them if the local file permissions allow it;
- the previous user still knows the boot PIN (or the TPM unlock) until it is changed by hand;
- the previous user's home directory, caches and local accounts stay.

**If the new user must not be able to reach the previous user's data, reinstall the device instead.** The hand-over is
for pool and loan devices and for people who may see each other's files. The dialog states the same notice.

In one audited action (`device.handed_over`) Paddock:

1. replaces the owners of the device (`device_owner`) by the new owners, at most 10 (none is allowed: the device then has
   no owner);
2. with *Move the direct login assignments* (on by default) removes the previous owners' **direct** login assignments
   and assigns the new owners for login; assignments through groups are untouched, and the directory group follows as
   for any login assignment;
3. with *Request a new local administrator password* (on by default) issues `rotate_admin_password` to the device
   (7 days; an offline device rotates at its next check-in);
4. with *New VPN keys* (`rotate_vpn_keys`, on by default) asks the device for a new key in every WireGuard profile
   and drops its old keys from the gateways' peer lists at once (plan M22 decision 55): the previous user may have
   copied a key as root. The device's VPN connections work again with the new keys after its next check-in and the
   gateways' next fetch ([network-profiles.md](network-profiles.md)); a device without a VPN profile is not affected;
5. stores a hand-over record with the previous and new owners (user names), the reason, the three flags
   (`rotated_vpn_keys` among them) and a checklist.

A hand-over issues no other command and does not lock, retire or uninstall the device. It changes owners and login
assignments only, which the root-grant guards do not evaluate (like `PUT /api/v1/devices/{id}/owners`): it needs no
step-up, is open to `org_operator` and behaves the same with four-eyes approval switched on.

## Run

*Devices* → the device → *Hand over* (`POST /api/v1/devices/{id}/hand-over`; `org_admin`, `org_operator`). Choose the new
owners, the three switches, a reason (2 to 500 characters) and type the hostname. The request is refused with

- 409 `invalid_state` unless the device is `active`, has no open request to remove Paddock and no pending Lock or
  Destroy;
- 422 `invalid_request` for a hostname that does not match or a reason of the wrong length;
- 400 `invalid_request` for an unknown user or more than 10 new owners.

A device of another organization is 404 `not_found`.

## The checklist

What Paddock cannot do is a checklist on the record; tick it when it is done
(`PUT /api/v1/devices/{id}/handovers/{handover_id}/checklist`, `device.handover_checklist_changed`; the checklist of
another device's hand-over is 404):

| Item | Do |
| --- | --- |
| *The boot PIN was changed* | Change it with the recovery key or the old PIN ([disk-recovery.md](disk-recovery.md)). Paddock has no automated PIN change. |
| *The previous user's data was handled* | Copy what the previous user wants to keep, then delete or reinstall. Paddock deletes no user data. |

Unticked items stay visible on the device's *Login & sudo* tab, *Hand-overs* section, as the work that is still open.

## Where to see it

*Devices* → the device → *Login & sudo* → *Hand-overs* (`GET /api/v1/devices/{id}/handovers`, newest first; readable by every
organization role; search over the previous and new owners, the reason and the name of who handed over). The audit log
has `device.handed_over` (`previous_owners`, `new_owners`, the flags, `handover_id`, `command_id`) and
`device.handover_checklist_changed`. The record is kept as long as the device record, that is for the lifetime of the
organization ([retention.md](../compliance/retention.md)).
