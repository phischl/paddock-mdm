# Revocation: Lock and Destroy

An organization administrator can **Lock** a device: every keyslot of its encrypted root volume and of every other
LUKS volume of its `/etc/crypttab` (also through a detached `header=`) **whose header Paddock escrowed** is erased
and the device reboots; the escrowed headers restore every erased volume (the root volume with the recovery key, the
others with their own passphrases or key files). A Lock is restorable by definition, so a volume without a confirmed
header escrow is not erased and is reported as `skipped_not_escrowed`. Two organization administrators can
**Destroy** a device: every encrypted volume is erased and the escrow is deleted before the token is issued, so the
data cannot be recovered (architecture §12.3, plans M4c and M4c.1 with its amendment of 2026-10-08).

Which volumes a Lock erases is decided by the revocation-issuer, not by the device agent: it writes the LUKS UUIDs of
the device's volumes with a stored header into the signed Lock and self-lock token (`volumes`), and `paddock-revoke`
erases the root volume plus exactly the volumes of its own `/etc/crypttab` selection whose UUID the token lists. A
self-lock token of the dead man's switch is re-issued when that set changes. `paddock-revoke` builds before this
change refuse a token with `volumes`, so the issuer adds them only for devices whose check-in reports
`revoke_capabilities: ["volumes"]` (`paddock-revoke capabilities`); a device with an older `paddock-revoke` gets
tokens without volumes, and its `paddock-revoke` erases every volume on a Lock as before. Update the `paddock-revoke`
package before relying on restorable Locks of devices with more than one encrypted volume. A check-in in which
`paddockd` could not ask `paddock-revoke` (a timeout, a package upgrade in progress) reports nothing, and the server
keeps the last reported value. After a **downgrade** of `paddock-revoke` to a build before this change, the server
therefore still holds the capability: Lock and self-lock tokens with volumes are refused by the old build
(`device.revocation_refused`, reason `malformed`, nothing erased — fail-safe) until `paddock-revoke` is upgraded again
and the device reports its capabilities anew.

### Limits and accepted residual risk

- A token lists a volume only when the **newest** header generation of that volume is stored. While a re-escrow is
  pending (after a keyslot change), the volume is left out of a Lock until the new header is stored; the Lock then
  skips it (`skipped_not_escrowed`), so it stays readable. An older stored generation is not used, because it may no
  longer open the volume (for example after `cryptsetup reencrypt`).
- A device escrows the headers of at most **32** volumes; the worker refuses a header of a 33rd distinct volume
  (`device.header_escrow_refused`, error code `too_many_volumes`), and a token carries at most 32 volumes, the first by
  UUID. Volumes beyond them are skipped by a Lock. After a refusal the agent does not upload that volume's header
  again for 24 hours, unless the volumes of `/etc/crypttab` change.
- Volumes with the same LUKS UUID as another volume or as the root volume (a cloned header) stay volumes to erase,
  but their headers cannot be told apart, so they are neither escrowed nor tracked for keyslot changes. They are
  reported as `shared_uuid` in `health.disk` and in the confirmation (not as unresolved, so they do not make an
  erasure incomplete): a **Destroy erases them**, a Lock skips them (`skipped_not_escrowed`), and they stay readable
  after a Lock.
- If `paddock-revoke` cannot read the root volume's LUKS UUID (the read fails or hangs), it cannot recognize a clone
  of the root volume: a Lock or self-lock then erases the root volume only and reports every other volume as
  `skipped_not_escrowed`. A Destroy is not affected: it erases every classified volume and the root volume; the
  root UUID is read separately and never holds up or shrinks it. The agent escrows no other volume while the root
  UUID is unknown, and inventories the other volumes in the background, one run at a time, so that a hung disk
  never holds up the agent.
- **Residual risk, accepted:** the server cannot verify the content of a sealed header. A compromised device (root)
  can therefore have a volume counted as escrowed with a forged header upload, or claim a false root volume UUID in
  its check-in (which the server writes onto the root headers escrowed before PDK-009). A Lock then makes that
  volume unrecoverable. It cannot add a volume that is not in `paddock-revoke`'s own `/etc/crypttab` selection, and
  it cannot weaken a Destroy, which erases every volume regardless of the token.

> **The revocation path is disabled** (`PADDOCK_REVOCATION_ENABLED=false`, the default) until a second person has
> reviewed `agent/internal/revoke/` and `agent/cmd/paddock-revoke/` and the hardware protocol in
> `docs/operations/revocation-acceptance.md` has passed on a real laptop. Only development and test installations
> enable it. While it is off the revocation endpoints answer 403 `revocation_disabled` (audited as `denied`), the
> revocation-issuer signs nothing, bundles say `revocation.enabled=false` and `paddock-revoke` on the devices refuses
> every token.

## How a revocation is issued

1. An administrator requests a Lock or Destroy on the device page: a fresh step-up, the device's hostname typed as
   confirmation and a reason (`POST /api/v1/devices/{id}/lock|destroy`). The api records the request and the raw
   step-up ID token of the administrator; each step-up token approves one request only.
2. A Destroy waits for a second administrator — another account **and** another Authentik identity — who approves
   it with a step-up of their own (`POST /api/v1/revocation-requests/{id}/approve`). Any administrator can reject a
   waiting Destroy; the requester can cancel a request until it is issued.
3. The approved request reaches the **revocation-issuer** through the outbox (queue `revocation.approved`, single
   active consumer). It verifies every approval's ID token against Authentik's JWKS (issuer and audience of
   `paddock-portal-stepup`, MFA, `auth_time` at most 300 s before the approval, subject and jti as recorded, an
   organization administrator behind the subject, the token unused by any other request), the distinct
   administrators of a Destroy, that the requester is not frozen and the limits below. Then it signs the
   device-bound token (Transit key `revocation-signing`, valid 30 days) and puts it into `cmd:<device_id>`; the device
   receives it with its next check-in.
4. For a Destroy the issuer first deletes every version of every escrowed header object of the device from the
   bucket `paddock-escrow`, then — in the transaction that records the request as issued — every recovery key and
   header generation (audit `device.escrow_destroyed`). The recovery endpoints answer 404 afterwards. A Lock keeps the
   escrow. Until the Destroy is confirmed, fails or expires, the server refuses every recovery key and header the
   device escrows (a device that was offline may have changed its keyslots): no key material is stored and the gateway
   issues no upload URL for a header. A sealed header object that still reaches `paddock-escrow` late (an upload URL
   issued before the Destroy, or a gateway that has not yet seen it) is unreadable, because its wrapped key is
   dropped, and is removed by the cleanup of PDK-834. Each refusal is audited once as
   `device.escrow_refused_destroyed` (`failure`, error code `invalid_state`). The device sees the escrow as `refused`
   and tries again only after its escrow wait (15 minutes) or, for a volume other than the root volume, after a day.
5. On the device, `paddock-revoke` terminates the user sessions, erases every keyslot, verifies that none is left,
   posts the confirmation and reboots (audit `device.revocation_confirmed`). An issued request that the device has
   not confirmed is shown as pending with the time since issuance; after 30 days it expires.

The raw step-up tokens are deleted 30 days after their request reached a final state.

## In the portal

- **Device page → *Lock and Destroy*** (organization administrators, devices that are active or quarantined): enter
  the reason, choose *Lock device* or *Destroy device*, complete the step-up and type the hostname in the
  confirmation. The card lists the device's revocations with their progress (requested, approved, issued, delivered,
  confirmed). While the flag is off the card says *Revocation is not enabled on this installation (pending
  acceptance)*.
- ***Revocations*** lists every Lock, Destroy and self-lock of the organization (search, filters for status and
  action). A Destroy waiting for its second administrator offers *Approve* and *Reject* to every other administrator
  and *Cancel request* to its requester; each needs a step-up and the typed hostname.
- ***Dead man's switch*** holds the organization's switch (below).

A device with a pending Lock or Destroy cannot be uninstalled (409 `invalid_state`), and the agent refuses an
uninstall command for 24 hours after it handed a revocation to `paddock-revoke` (`docs/operations/uninstall.md`).
Lock and Destroy take precedence over a removal and are never blocked by one: the request cancels a removal without
a removal report in the same step (recorded on `revocation.requested` as `uninstall_cancelled` with the removal's
`uninstall_command_id`). If the device had already received the removal command, the device page warns that it may
already have removed `paddock-revoke` (`uninstall_cancelled: after_delivery` in the response); check whether the
device still reports `paddock_revoke` before relying on the lock.

## Restoring a locked device

A Lock erases every keyslot, also the TPM2+PIN token and the recovery key; the device asks for its PIN at the next
start and no PIN, passphrase or key opens it. The escrow is untouched, so an organization administrator restores it
as for a damaged header (`docs/operations/disk-recovery.md`):

1. Make sure the reason for the Lock is resolved (the device is back with its owner, or with IT). The request on the
   *Revocations* page shows `confirmed` with the device's result (`slots_before`, `slots_after: 0`, and per volume
   in `volumes`, each with its LUKS `uuid`; the counts are key-bearing keyslots — a Lock during an unfinished in-place
   encryption leaves the key-less `reencrypt` keyslot on the volume, reported as `other_slots_after` and shown as a
   line under the volume; it holds no key and does not make the erasure incomplete;
   the device page lists every volume, the volumes the Lock skipped because
   their header was not escrowed (they stay readable), and the crypttab entries the device could not erase with
   certainty; with such entries the erasure is incomplete and the request `failed`). Restore every erased volume as
   below.
2. Portal → device → *Disk encryption*: *Download header of <device>* for each erased volume (the newest stored
   generation was taken before the Lock; the Lock does not escrow a new one) and *Show recovery key*. Each needs a
   step-up and the typed hostname. The file is `<hostname>-luks-header-<volume UUID>-<generation>.img` (a root volume
   header escrowed before PDK-009 keeps `<hostname>-luks-header-<generation>.img`).
3. Boot the device from a live USB system, find each LUKS partition (`lsblk -f`; `cryptsetup luksUUID` matches the
   UUID in the file name) and restore:

   ```sh
   cryptsetup luksHeaderRestore /dev/<partition> --header-backup-file <hostname>-luks-header-<volume>-<generation>.img
   cryptsetup open --test-passphrase /dev/<partition>   # root: type the recovery key; others: their passphrase
   ```

   A volume with a detached header (`header=` in `/etc/crypttab`) is restored into that header file instead.

4. Reboot without the live system. The restored header contains the keyslots of its generation again, including
   TPM2+PIN: the user's PIN unlocks the disk, or the recovery key at the PIN prompt (repeat it until the TPM attempts
   are used up).
5. After the start the agent reports the keyslot change (`device.tamper_keyslot_changed`) and escrows the header
   again. If the person who had the device should no longer open it, set a new boot PIN (`disk-recovery.md`, step 3
   of *Forgotten boot PIN*). The revealed recovery key stays valid: Paddock does not rotate recovery keys yet, so
   keep it as confidential as the escrow.

`paddock-revoke` remembers the tokens it executed and refuses a second revocation within 24 hours, so the restored
device does not lock again by itself. A Destroy cannot be restored: its escrow is gone (the recovery endpoints answer
404).

## VPN peers (WireGuard)

A Lock or Destroy request takes the device out of the peer list of every WireGuard profile from the moment it is
recorded, in status `requested`, before any approval, issuance or delivery (plan M22 decision 58). The list is
evaluated at every fetch of `GET /api/v1/network/wireguard-profiles/{id}/peers/export`; nothing is queued or
recompiled for it. **Bound:** the device is absent from the first fetch the gateway makes after the request was
recorded, so the time until the gateway drops the peer is at most the gateway's own fetch interval (for example 60
seconds for a fetch every minute). The profile shows `gateway_current: false` until that fetch.

The device's own configuration still carries the WireGuard profile until its next compile; it cannot use it, because
the gateway no longer accepts its key.

A recorded Lock or Destroy blocks whatever the clocks of the API hosts and the database say: the block is decided by
the request's identity, never by its `requested_at` (plan M22 decision 98). Only the requester's cancellation brings
the device back by itself, with the key it had. After a confirmed, rejected, failed or expired Lock, or a rejected,
failed or expired Destroy, the device stays out of every profile, also of a profile created later, until an
organization administrator uses *Reinstate VPN access* on the device (`POST /api/v1/devices/{id}/reinstate-vpn`,
step-up, audited as `device.vpn_reinstated`). That one action clears the finished requests for all profiles; every
peer that is not revoked then needs a new key. It is refused while a Lock or Destroy is under way, after a confirmed
Destroy (the device returns only by a new enrollment) and when nothing blocks. A Lock or Destroy recorded afterwards
blocks again. The device page shows the blocking request (`vpn_blocking_revocation_id`). The peer action
`POST …/peers/{device_id}/reinstate` only ends an administrator's revocation of one peer; it does not end a Lock or
Destroy block. A self-lock of the dead man's switch does not change a peer.

## Dead man's switch

Portal → *Dead man's switch* (`GET`/`PUT /api/v1/settings/dms`, organization administrators). When it is on, every
active device of the organization locks itself after **period** days of uptime in which it never reached Paddock —
**also when Paddock itself is down for that long**: *If Paddock is unreachable for longer than this period, every
device with the switch enabled locks itself.* Plan the period above the longest outage of the control plane you
would tolerate, and above the longest time a user is offline (vacations); the portal warns below 30 days and the api
refuses below 7 (Himmelblau's offline window).

- **Turning it on** (or changing it while on) needs a step-up and is audited as `settings.dms_changed`. The
  revocation-issuer then gives every active device a `self_lock` token (no approvals, no limits; valid 365 days,
  renewed 60 days before it ends and whenever the period changes). The device stores it and does nothing else.
- **Time tickets.** Every 10 minutes the compiler signs one ticket per organization (Transit key `time-ticket`) and
  every check-in carries it. Each accepted ticket resets the device's count. The device counts uptime only
  (`CLOCK_BOOTTIME`, persisted every minute): a changed wall clock neither defers nor triggers it, and powered-off
  time does not count. If issuance stalls, pre-signed tickets bridge it: see *Time-ticket issuance stalled* below.
- **Warnings.** At the lead times (`warn_days`, default 3 and 1 days before) the device shows a notification in every
  graphical session and a notice on the login screen and text consoles (`/etc/issue.d/80-paddock-dms.issue`). The next
  ticket removes them.
- **Locking.** When the period ends the agent hands the stored token to `paddock-revoke`, which checks the signature,
  the device and that the counted uptime reaches the token's own period, then runs the same sequence as a Lock (the
  confirmation is posted if the network allows it). Restore it as above.
- **Presumed self-locked.** Every 5 minutes the worker marks devices that have been silent for longer than the period
  while the switch is on (`device.presumed_self_locked`, once per silence); the device page shows it. The mark goes
  when the device checks in again or the switch is turned off.
- **Turning it off** cancels every self-lock token and sends each active device `delete_self_lock`; the device deletes
  its copy and its warnings. A device that is offline at that time deletes it with its next check-in.

The switch only works while the feature flag is on; with the flag off the settings answer 403
`revocation_disabled`.

### Time-ticket issuance stalled

If the compiler cannot sign time tickets (OpenBao sealed or unreachable, the compiler down), devices that still check
in would stop receiving a newer ticket, and after the period their switch would count the time as silence. To bridge
that, the compiler keeps **pre-signed tickets** (the "ladder") for every organization with the switch on. They are
sealed at rest with `.secrets/time_ticket_ladder_key`, and a ticket is served only once it is due. The ladder holds one
ticket per rung spacing, which follows the organization's period and warnings: about half the time from a ticket to
the first warning, between 12 hours and 7 days, 7 days at the default settings. It reaches seven rung spacings but at
most 14 days ahead, so 3 to 14 days depending on the organization's settings. An organization whose settings leave no
room for a rung gets regular tickets only; today that happens only on development installations.

The worker watches this from metadata only, independent of the compiler (`docs/operations/monitoring.md`):

- `PaddockTimeTicketIssuanceStalled` (warning): no ticket was issued for 30 minutes.
- `PaddockTimeTicketIssuanceStalledLong` (critical): none for 24 hours.
- `PaddockTimeTicketLadderShort` (critical): less than half of an organization's pre-signed tickets are left, for an
  hour.
- `PaddockTimeTicketMissing` (critical): an organization with the switch on has no time ticket.
- `PaddockTimeTicketLadderUnreadable` (warning): the gateway cannot read or open the pre-signed tickets.
- `PaddockTimeTicketLadderDisabled` (warning): the gateway or the compiler runs without the ladder key.
- `PaddockTimeTicketProbeStale` (warning): the worker's probe does not report, so the others cannot fire.

Routing these alerts to someone (Alertmanager, `docs/operations/monitoring.md`) is required for unattended periods.

What to do:

1. Check `PaddockOpenBaoSealed` and unseal OpenBao (`docs/operations/openbao.md` section 2). Turning the switch off while
   OpenBao is sealed does not reach devices (the disarm and the bundle need signatures), so unsealing is the remedy.
2. Check `PaddockRoleDown` for `paddock-compiler` and its log for "issuing time tickets failed", "topping up the
   time-ticket ladder failed" and "time-ticket ladder key unavailable" (the line names the reason: `unset`,
   `unreadable`, `empty` or `malformed`).
3. Confirm the recovery: `paddock_time_ticket_oldest_age_seconds` is below 900 and
   `paddock_time_ticket_ladder_min_remaining_ratio` above 0.9 within two rounds.

What to expect meanwhile: devices that check in keep receiving pre-signed tickets for 3 to 14 days, depending on the
organization's settings. They do not lock during a stall shorter than that time minus one rung spacing plus the
period, and show their first warning no earlier than 4 days into it. Organizations whose warnings come shortly before
the end of the period (rung spacing below 2 days, for example period 7 with a warning 6 days before) are bridged for
less: at least 3 days plus the period instead of up to 12. That keeps the stored tickets at most 8 per organization, and
the 30-minute and 24-hour alerts fire at least 3 days before the first warning even then.

The served-by-source counter is not a stall signal: `source="ladder"` rises for up to one ticket interval (10 minutes)
after every rung boundary (every 12 hours to 7 days, depending on the organization's settings) in normal operation; it
is not a stall signal, the stall alerts use the issuance age.

After a loss of Valkey's data, devices receive no newer ticket until the compiler has issued one
(`PaddockTimeTicketMissing`), so unseal OpenBao and check the compiler; the ladder is then refilled within the rounds
of the recovery formula below. After 14 days and 6 hours without issuance the metadata `tts:<org>` expires, so the two
stall alerts resolve and `PaddockTimeTicketMissing` fires instead, next to `PaddockTimeTicketLadderShort`.

A rebuild of every ladder (after a lost or replaced ladder key, a Transit key rotation or a loss of Valkey's data)
takes at most ⌈A / ⌊10 000 / N⌋⌉ rounds of 10 minutes, where A is the number of organizations with the switch on and N
the largest number of pre-signed tickets per organization (3 at the default settings, at most 8). Example: 10 000
organizations need 4 rounds (40 minutes) at the default settings and 8 rounds (80 minutes) when all have N = 8. Until
an organization's ladder is rebuilt, a stall is not bridged for it.

### Rotating the time-ticket keys

Two keys take part in time tickets. Both rotations keep the ladder readable at every moment.

**Transit key `time-ticket`**

1. `./paddock bao write -f transit/keys/time-ticket/rotate`
2. Take an OpenBao snapshot (`docs/operations/openbao.md` section 5).
3. At once: `./paddock compose run --rm --no-deps paddock-worker admin recompile --all`
4. Wait for the fleet: every active device of every organization with the switch on has checked in after the recompile
   (portal, *Devices*, last check-in after the time of step 3), plus the longest absence you accept. Meanwhile the
   compiler rebuilds every ladder with the new version (recovery formula above), and
   `paddock_time_ticket_ladder_outdated_organizations` reaches 0.
5. Only when both hold, retire the old version.

Do not raise `min_decryption_version` or `min_available_version` of `transit/keys/time-ticket` and do not trim it before
step 4 is complete. The retirement commands themselves are not described here yet. Right after step 1, the compiler
signs regular tickets and pre-signed tickets with the new version; devices that have not fetched a bundle with the new
public key refuse both until their bundle updates, which is why step 3 comes at once.

**Ladder key `.secrets/time_ticket_ladder_key`**

1. In the bundle directory, write a new key in front of the current one without printing it. The command only acts on a
   file that holds exactly one key, counted as whitespace-separated tokens (not as lines), so running it twice never
   drops the key that sealed the stored tickets:

   ```sh
   if [ "$(wc -w < .secrets/time_ticket_ladder_key)" -eq 1 ]; then { head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '='; echo; awk 'NF { print $1; exit }' .secrets/time_ticket_ladder_key; } > .secrets/time_ticket_ladder_key.new && chmod 644 .secrets/time_ticket_ladder_key.new && mv .secrets/time_ticket_ladder_key.new .secrets/time_ticket_ladder_key; else echo "The file does not hold exactly one key: finish the rotation in progress (steps 2 to 5) before starting a new one."; fi
   ```

2. `./paddock compose up -d --force-recreate paddock-gateway` and wait until it is healthy (`./paddock ps`).
3. `./paddock compose up -d --force-recreate paddock-compiler`
4. Wait until `paddock_time_ticket_ladder_outdated_organizations` is 0.
5. Keep only the new key (the first token, as the parser reads it):

   ```sh
   awk 'NF { print $1; exit }' .secrets/time_ticket_ladder_key > .secrets/time_ticket_ladder_key.new && chmod 644 .secrets/time_ticket_ladder_key.new && mv .secrets/time_ticket_ladder_key.new .secrets/time_ticket_ladder_key
   ```

   then `./paddock compose up -d --force-recreate paddock-gateway paddock-compiler`.

Notes: the order gateway, then compiler keeps a readable ladder at every moment, so the rebuild has no gap. A lost key
file needs no procedure: `./paddock secrets` creates a new one, recreate both roles, and the compiler rebuilds every
ladder within the rounds of the recovery formula. `PaddockTimeTicketLadderUnreadable` can fire if that takes longer
than about 30 minutes and resolves when the rebuild is complete.

## Limits (ADR 0014)

| Limit | Value |
| --- | --- |
| per administrator (requester) | 3 Locks or Destroys per hour, 10 per 24 h |
| per organization | 20 per 24 h |
| per device (`paddock-revoke`) | 1 revocation per 24 h |

Windows slide over the issued requests. A request that exceeds a limit is rejected, audited as
`revocation.limit_exceeded` (`denied`) and raises the alert below; the requester's revocations are frozen for 24 h —
the api answers their next request with 403 `revocation_frozen`. Refused proofs (forged, stale or reused tokens, a
single administrator approving a Destroy) are rejected and audited as `revocation.issue_refused` (`denied`).

Alert on `increase(paddock_revocation_refused_total{reason=~"limit_.*"}[5m]) > 0` (metric of the
revocation-issuer); the issuer also logs `ALERT: revocation limit exceeded` at level error.

## Deployment

| Setting | Revocation-issuer |
| --- | --- |
| `PADDOCK_DB_URL_FILE` | DSN of `paddock_revocation` |
| `PADDOCK_AMQP_URL`, `PADDOCK_AMQP_USER`, `PADDOCK_AMQP_PASSWORD_FILE` | RabbitMQ user `revocation_issuer` (read on `revocation.approved` only) |
| `PADDOCK_OPENBAO_ADDR`, `PADDOCK_OPENBAO_ROLE_ID_FILE`, `PADDOCK_OPENBAO_SECRET_ID_FILE` | AppRole `paddock-revocation-issuer` (`docs/operations/openbao.md`) |
| `PADDOCK_VALKEY_ADDR`, `PADDOCK_VALKEY_PASSWORD_FILE` | `cmd:<device_id>` and the used step-up tokens (`revocation-jti:<jti>`) |
| `PADDOCK_OIDC_STEPUP_ISSUER` (`PADDOCK_OIDC_STEPUP_CLIENT_ID`, default `paddock-portal-stepup`) | token verification |
| `PADDOCK_ESCROW_S3_ENDPOINT`, `PADDOCK_ESCROW_S3_BUCKET`, `PADDOCK_ESCROW_S3_ACCESS_KEY_FILE`, `PADDOCK_ESCROW_S3_SECRET_KEY_FILE` | credential that may list and delete header versions of `paddock-escrow` only |
| `PADDOCK_REVOCATION_ENABLED` | the feature flag; set it identically for api, compiler and revocation-issuer |

Run the issuer as one container without published ports; no other role needs to reach it. Deliver the
`paddock-revocation-issuer` AppRole credentials to it alone.

### Database role

The one-shot service `db-provision` creates `paddock_revocation` from
`.secrets/db_paddock_revocation_password` and sets the
password on every `./paddock up` (`deploy/compose/postgres/provision-roles.sh`), on a new and on an existing cluster, before the database
migration `00020` runs. No manual step.

The migration grants access to the revocation tables, `device` and `admin_account` (read), `escrow_secret` (read and
delete) and its own audit events, with row-level security on the organization.

### RabbitMQ and object store

Add the user `revocation_issuer` with read permission on `^revocation\.approved$` and extend the relay's write
permission to `^paddock\.(audit|state|command|revocation)$` (`deploy/compose/rabbitmq/definitions.json.tmpl`);
`paddock-server provision rabbitmq` declares the exchange `paddock.revocation` and the queue. Create an object store
user with `s3:ListBucket` and `s3:ListBucketVersions` on `paddock-escrow` and `s3:DeleteObject` and
`s3:DeleteObjectVersion` on `paddock-escrow/org/*/devices/*/luks-header/*`
(`deploy/compose/scripts/rustfs-bundles-bootstrap.sh`, policy `paddock-escrow-destroy`).
