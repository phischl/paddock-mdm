# 0066 — WireGuard profiles: device keys, peer list, rotation, revocation and the fail-safe
Status: Accepted (proposed by the architect on 2026-12-10; accepted by the maintainer on the same day with the
answers recorded at the end of this ADR, decisions-alpha13 §2: a Lock or Destroy also ends the device's VPN peer, on
the server side only; no scheduled rotation; no notification for a gateway that does not fetch; a server reachable
only through the managed tunnel is not supported, documented and shown when a profile is created). It replaces the
WireGuard parts of ADR 0063 (option D2 as far as WireGuard goes, option E2, decision 5's table
`network_wireguard_peer`, decision 6). Implemented in 0.1.0-alpha.13, plan
`docs/plans/M22-extended-configuration.md`. Who gave which answer is corrected in the amendment of 2026-12-15 a.

## Context

- A WireGuard tunnel has two ends. Paddock manages the **device** end. The other end, the organization's VPN gateway,
  is not a Paddock component and Paddock has no access to it. Whatever Paddock decides about a device's VPN access
  takes effect only when the gateway's peer list changes.
- A WireGuard peer is its static public key. Removing the key from the gateway's peer list is the only revocation
  WireGuard has; there is no expiry, no certificate and no revocation list.
- NetworkManager needs the private key in clear in its keyfile (`/etc/NetworkManager/system-connections/`, 0600 root);
  the kernel uses the raw key. A TPM cannot hold a WireGuard key.
- Users keep local administrator rights (the product's premise). Root on a device can read that device's private key
  and every secret the device can open. A hand-over or a clone suspicion therefore means the key may have been copied.
- A retired device stops talking to the server and "does nothing else" (architecture §6.5); a stolen device does not
  cooperate either. Revocation MUST NOT depend on the device.
- Agent design contract point 8 (fail safe): the agent never blocks a device on its own initiative, and a profile
  that cuts the device off from its server must not stay in force.
- Facts checked on 2026-12-10 (integration branch at `ea05d055`): API tokens carry an organization role
  (`org_admin`, `org_operator`, `org_auditor`); the device hand-over is one audited action with options
  (`app.DeviceHandovers.HandOver`, `RotateLocalAdmin`); the uninstall helper removes Paddock's files step by step
  (`agent/internal/uninstall/steps.go`); device states are `pending`, `active`, `rejected`, `quarantined`, `retired`,
  with `uninstalled_at` on the device row.

## Options

### A. Where the device's private key comes from
- **A1 — Generated on the device, never sent; only the public key is reported in the signed check-in.** + The
  server, the database, the bundle store and a backup never hold a private key; a compromised control plane cannot
  decrypt recorded VPN traffic of a device or impersonate it with its own key. − The gateway learns a new device only
  after the device's first check-in with the profile (one compile round). **Chosen.**
- **A2 — Generated on the server and delivered sealed through the configuration-secret path (ADR 0063).** + The
  gateway can be prepared before the device applies the profile. − The compiler would see every device's VPN private
  key in memory, the Transit key would protect them at rest, and a server compromise would yield every tunnel
  identity. Rejected.
- **A3 — Key in the TPM.** Not possible with kernel WireGuard. Rejected.

### B. How the gateway learns the peers
- **B1 — Paddock configures the gateway (SSH, an agent on the gateway, a vendor API).** − A new system boundary and
  new credentials for the most exposed host of the organization. Rejected for this cut.
- **B2 — Manual export only (the original M22 draft).** − A revocation takes effect when somebody remembers to export
  again; nobody can see whether that happened.
- **B3 — A pull contract: the gateway fetches the effective peer list with an API token of the role `org_auditor`
  (`GET …/peers/export`, `text/plain`, strong `ETag`, `304` on `If-None-Match`), Paddock records which list the
  gateway fetched last and shows whether the gateway is current.** + No credentials for the gateway in Paddock; the
  list holds public keys and addresses only; a revocation is delivered at the gateway's next pull and its delivery is
  visible. − "Fetched" is not "applied": Paddock sees the download, not the gateway's configuration. **Chosen**; the
  runbook ships a reference sync script (`wg syncconf`) as documentation, not as a component.

### C. What a revocation is
- **C1 — A state the server sets when an event happens (hooks in every use case that changes a device or a group).**
  − One missed code path leaves a valid peer in the export.
- **C2 — The effective peer list is computed at read time from the current state of the device, its groups and the
  peer row; an explicit revocation is one column.** + The export cannot contain a device that is retired,
  uninstalled, quarantined, outside the profile's audience or revoked by an administrator, whichever code path
  changed that. **Chosen.**

### D. Rotation
- **D1 — Automatic rotation on a schedule.** − Every rotation interrupts the tunnel until the gateway pulled the new
  list; WireGuard's handshakes already give forward secrecy, so a schedule buys little for a fleet-wide interruption.
  Not in this cut (maintainer, 2026-12-10).
- **D2 — Requested rotation with a key epoch in the bundle: the device creates a new key when the bundle's epoch is
  higher than the one it recorded, and a key that was ever replaced or revoked is never accepted again.** + One
  mechanism for hygiene rotation, hand-over, reinstatement and a resolved clone suspicion. − A short interruption per
  device (check-in round plus the gateway's pull interval). **Chosen.**
- **D3 — Make-before-break (a second tunnel address per device during the overlap).** + No interruption.
  − Two addresses per device, an acknowledgement protocol with the gateway, twice the pool. Rejected for this cut.

### E. A profile that cuts the device off (replaces ADR 0063 option E)
- **E1 — Switch the profile off for good until an administrator changes it (ADR 0063 E2 as drafted).** − A rotation
  or a gateway that pulls late looks the same as a wrong profile and would switch tunnels off fleet-wide.
- **E2 — A guard that only ever takes the tunnel down, proves with a probe check-in that the tunnel was the cause,
  holds the profile off for a bounded, growing time and tries again by itself.** + The device returns to the state
  before the tunnel, never loses another connection, and recovers without an administrator once the cause is gone.
  **Chosen.**
- **E3 — Restore the last profile version that worked.** − A second copy of key material on disk and a version that
  may name a rotated key. Rejected.

## Decision

1. **Private key.** For every WireGuard profile in its bundle the agent creates an X25519 key pair
   (`crypto/ecdh`) in `/var/lib/paddock/network/wg-<profile id>.key` (0600 root; directory 0700 root). The private key
   exists in that file and in the profile's NetworkManager keyfile and nowhere else: never in a check-in, an event, a
   log line, the health report or the diagnostics bundle. The agent deletes the key file when the profile leaves the
   bundle and when Paddock is removed from the device.
2. **Key epoch.** `bundle.NetworkWireGuard.KeyEpoch` (`key_epoch`, ≥ 1). The agent records the epoch of the key it
   holds. No key, or a recorded epoch below the bundle's, means: create a new key, overwrite the file, record the
   bundle's epoch. The agent reports `{profile_id, public_key, key_epoch}` in `health.network.wireguard[]`.
3. **Peer row.** `network_wireguard_peer` holds per profile and device: tunnel address, public key (NULL while the
   server waits for a key), key epoch, the public keys retired for this row, and an administrator's revocation. The
   worker stores a reported key only when the device is in the effective audience (decision 5), the reported epoch
   equals the row's, the key is not among the row's retired keys and no other device of the profile uses it. The first
   key allocates the lowest free host address of the pool, the pool's first host address excluded (it is left to the
   gateway). A replaced key is appended to the retired keys.
4. **Peer list for the gateway (B3).** `GET /api/v1/network/wireguard-profiles/{id}/peers/export` returns the
   effective peers as `[Peer]` blocks (public key, `AllowedIPs = <address>/32`, a comment with hostname and device
   ID), never a preshared key. The `ETag` is the SHA-256 of the body. A `200` is audited
   (`network_profile.peers_exported`, with the ETag and the peer count) and recorded on the profile
   (`exported_etag`, `exported_at`); a `304` is neither. Every organization role may read it, API tokens included.
   The profile reports `gateway_current` (the recorded ETag equals the current one), and the portal shows it.
5. **Effective peer (C2).** A peer is in the list exactly when its row has a public key, no administrator
   revocation, and its device is `active`, not uninstalled, and in the profile's audience (the profile is
   organization-wide or the device is a member of the profile's device group), and the device has no Lock or Destroy
   that blocks it (decision 12). Nothing else can put a device into the
   export, and none of these conditions is stored twice. A WireGuard profile's name is unique in the organization and
   its device group and address pool cannot be changed after creation, so there is no shadowing to resolve.
6. **Revocation.** Retiring, uninstalling or quarantining a device, removing it from the profile's group, deleting
   the profile and offboarding the organization all end the peer through decision 5 or by deleting the row, without a
   WireGuard-specific step. An administrator can revoke one peer explicitly (`POST …/peers/{device_id}/revoke`,
   step-up, `network_profile.peer_revoked`) and reinstate it (`…/reinstate`, `network_profile.peer_reinstated`). A
   revoked or non-effective device gets no WireGuard entry in its bundle; the agent then removes the keyfile and the
   key. The revocation is effective at the gateway's next pull, whether or not the device cooperates.
7. **A new key after every doubt.** Reinstating a peer, resolving a quarantine and a device hand-over (new option
   `rotate_vpn_keys`, default true) retire the stored key at once, clear it and raise the epoch: the old key leaves
   the export immediately and the device gets its tunnel back only with a new key. A hygiene rotation
   (`POST …/peers/{device_id}/rotate-key`, `POST /wireguard-profiles/{id}/rotate-keys`; step-up;
   `network_profile.key_rotation_requested`) raises the epoch and keeps the old key in the export until the device
   reported the new one.
8. **Audit.** New codes: `network_profile.peer_added` (first key of a device; actor the device),
   `device.wireguard_key_changed` (a later key; fingerprints of 8 hex characters, epoch, cause `rotation` or
   `unrequested`), `device.wireguard_key_rejected` (retired key, key of another device or wrong epoch; once per
   distinct rejected key), `network_profile.peer_revoked`, `network_profile.peer_reinstated`,
   `network_profile.key_rotation_requested`, `network_profile.peers_exported`, `device.network_profile_disabled`,
   `device.network_profile_enabled`. A peer that ends through decision 5 has no event of its own: the event of the
   action that caused it (`device.retired`, the group change, the hand-over) is the record, and the peer list shows
   the reason.
9. **Fail-safe guard (E2).** The guard watches only Paddock's own WireGuard connections.
   - Trigger: three check-ins in a row failed while at least one of them was active.
   - Action: `nmcli connection down` for each of them, then one probe check-in at once.
   - Probe succeeds: the tunnel was the cause. The connections stay down; a profile with `autoconnect` is held off
     (its keyfile is written with `autoconnect=false`) for 5 minutes, then 15, then 60, and 60 for every further
     round; after the hold the keyfile is written as the profile says and NetworkManager connects again. The agent
     reports `network.profile_disabled` once per series and `network.profile_enabled` when a check-in succeeded with
     the connection active. A change of the profile's content ends the series.
   - Probe fails: the server is unreachable for another reason. The agent brings the same connections up again,
     reports nothing and evaluates the guard again only after three more failed check-ins and at least 60 minutes.
   - The guard never changes, deactivates or deletes a connection Paddock did not write, never touches Wi-Fi, and
     keeps its state across an agent restart.
   The server still refuses a profile that routes `0.0.0.0/0` or `::/0` with `autoconnect` (ADR 0063).
10. **Preshared key.** Optional, one per profile, a configuration secret sealed per device (ADR 0063). It is the
    same for all devices of the profile and readable by root on each of them; it is a hedge against a future break
    of the key exchange, not an access control. Its rotation is the secret's rotation and has to be done on the
    gateway at the same time.
11. **Supported topology.** The Paddock server MUST be reachable for a device without the managed tunnel. A server
    that can be reached only through a Paddock-managed WireGuard tunnel is not supported: the first key and every
    new key reach the server before the gateway knows them.
12. **Lock and Destroy end the peer** (maintainer, 2026-12-10), by the read-time rule of decision 5 and nothing
    else. A device is blocked while it has a revocation request with action `lock` or `destroy` that was requested
    after the peer's last reinstatement and whose status is anything but `cancelled`: `requested`, `approved`,
    `issued`, `delivered`, `confirmed`, `failed`, `rejected` or `expired`.
    - The peer leaves the list the moment the request is recorded, before any approval, issuance or delivery, and
      whether or not the device ever receives the token.
    - Only the requester's withdrawal (`cancelled`) lifts the block by itself; the peer then returns with the key it
      had. A request that was rejected, failed or expired, and a confirmed Lock, keep the peer out (fail closed: an
      administrator wanted this device out and nothing proves it is safe) until an administrator reinstates the
      peer, which forces a new key (decision 7).
    - A peer cannot be reinstated while a Lock or Destroy of the device is still open (`requested`, `approved`,
      `issued`, `delivered`) or after a confirmed Destroy (that device comes back only by a new enrollment).
    - The self-lock tokens of the dead man's switch (`self_lock`) are standing tokens of every armed device and do
      not block a peer.
    - A blocked device gets no WireGuard entry in its bundle. There is no event of its own: the revocation's audit
      events are the record and the peer list shows the status.
    Nothing is changed in `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `pkg/revocation/` or the server's
    revocation use cases and issuer: the rule only reads five columns of `revocation_request`.

## Threat model

| Threat | Control | Residual risk |
| --- | --- | --- |
| The database, a backup or the bundle store leaks | No private key exists on the server (decision 1); the preshared key is Transit ciphertext and sealed per device | Public keys, tunnel addresses and hostnames become known (`privacy.md`) |
| The control plane is taken over (api, worker or database write access) | Every new peer and every key change is an audit event in the WORM store; the export names the hostname | The attacker can add a peer with their own key and gets VPN access at the gateway's next pull. Detective control only; new residual risk |
| A device is stolen or its user leaves | Retire, uninstall, quarantine, a Lock or Destroy request or an explicit revocation remove the peer from the list without the device (decisions 5, 6, 12) | Effective at the gateway's next pull; if the gateway does not pull, the portal shows it and nothing else happens (a notification is a follow-up) |
| The dead man's switch locks a device that is out of contact | The device is silent and shows as stale | Its peer stays in the list: a self-lock is not a request an administrator made. Revoke the peer when a device goes missing |
| The previous holder copied the private key (root on the device) | Hand-over, reinstatement and a resolved quarantine force a new key; a retired key is never accepted again (decisions 3, 7) | Between the copy and the hand-over the copy works. A user offboarding without a hand-over does not rotate: the runbook says so |
| A device reports a key it must not have (another device's, a retired one) | Unique key per profile, retired keys, epoch check; `device.wireguard_key_rejected` | — |
| A device outside the audience asks for VPN access | The worker stores keys of effective devices only (decision 3) | — |
| A wrong profile (endpoint, routes, DNS, an address pool that overlaps the local network) cuts the device off from Paddock | The guard takes the tunnel down after three failed check-ins and proves the cause (decision 9); full tunnel never autoconnects | About three check-in intervals without management per round; a user's own traffic into a dead full tunnel is the user's manual connection to switch off |
| The gateway's token leaks | Role `org_auditor`: read only | The reader sees what an auditor sees |
| Root on a device reads the shared preshared key | Decision 10 says what it is for | The preshared key is not a secret against insiders |
| The gateway keeps a stale list after the profile was deleted or the organization offboarded | Delete dialog and offboarding runbook name the gateway clean-up | Manual step outside Paddock |

## Consequences

+ No VPN private key ever leaves a device; revocation does not depend on the device or on a code path being
  remembered; the administrator can see whether the gateway has the current list; a wrong profile cannot keep a
  device away from its management.
− The gateway has to pull (or somebody has to export); Paddock cannot prove that a list was applied. A key change
  interrupts that device's tunnel for one check-in round plus the gateway's pull interval. One more table column set,
  five endpoints and a guard in the agent's check-in loop; two more tickets than the M22 draft.
− Residual risks for `docs/compliance/residual-risks.md`: a control-plane take-over can add VPN peers; revocation
  latency equals the gateway's pull interval; the preshared key is shared.
Follow-ups: plan M22 (tickets PDK-1187, PDK-1188, PDK-1345, PDK-1346, PDK-1191, PDK-1192); `privacy.md`,
`residual-risks.md`, `audit-codes.md`, `network-profiles.md` (gateway sync, supported topology), `device-handover.md`,
`uninstall.md`, `revocation.md` (what a Lock or Destroy does to the VPN peer and how the peer comes back). No new Go module, npm package or container image.

## Maintainer answers (2026-12-10, decisions-alpha13 §2)

1. **Lock and Destroy.** They end the device's VPN peer in 0.1.0-alpha.13, implemented on the server side only:
   decision 12. (The architect had recommended to leave this to a later release.)
2. **Scheduled rotation.** None. Keys change on request and after a hand-over, a reinstatement and a resolved
   quarantine (decision 7).
3. **A gateway that does not pull.** No notification in 0.1.0-alpha.13; the profile page shows `gateway_current` and
   the time of the last fetch. A notification kind is a follow-up ticket.
4. **Supported topology (decision 11).** A Paddock server reachable only through the managed tunnel is not
   supported. The runbook says so and the portal says so in the form that creates a WireGuard profile.

## Amendment 2026-12-15 a — who answered which question; the immediate rotation of plan M22

Wording and one missing reference; no decision changes.

1. **Attribution of the answers.** The status line and the section "Maintainer answers" present all four answers as
   the maintainer's. The record (decisions-alpha13 §2) says:
   - answer 1 (a Lock or Destroy ends the device's VPN peer; record question 2), answer 2 (no scheduled rotation;
     question 3) and answer 4 (a server reachable only through the managed tunnel is not supported; question 5) are
     the maintainer's;
   - answer 3 (no notification for a gateway that does not fetch in 0.1.0-alpha.13; the profile page shows it; a
     follow-up ticket; question 4) was decided by the orchestrator within the maintainer's scope decision for
     0.1.0-alpha.13, not by the maintainer;
   - in answer 1 the restriction "on the server side only" (the read-time rule of decision 12; nothing changes in
     `agent/internal/revoke` and `agent/cmd/paddock-revoke`) is the orchestrator's condition on the maintainer's
     answer, and the rule of decision 12 was accepted by the orchestrator as the architect designed it
     (decisions-alpha13 §3).
   Question 1 of that record (the image `paddock-pg-upgrade`) belongs to ADR 0064 and is corrected there.
2. **Rotation on request (decision 7).** Decision 7 describes the hygiene rotation, which keeps the old key in the
   export until the device reported the new one. Plan `docs/plans/M22-extended-configuration.md` decision 54 gives
   the per-peer action a second form: `POST …/peers/{device_id}/rotate-key` takes the body field `immediate`
   (boolean, default false). With `immediate: true` the stored key is retired and cleared at once: the old key
   leaves the export immediately and the device gets its tunnel back only with a new key. It is the administrator's
   way to drop a key that is in doubt without revoking the peer. The audit event
   `network_profile.key_rotation_requested` carries `immediate`. `POST /wireguard-profiles/{id}/rotate-keys` has no
   such field: a profile-wide rotation is always the hygiene form. The three cases of decision 7 reach the same
   effect in two ways: plan M22 decision 55 applies the immediate form to every peer row of the device that is not
   revoked, after a resolved quarantine and after a hand-over, there only when `rotate_vpn_keys` is true (the
   default); a reinstatement does not use `immediate`, the reinstate action of decision 54 itself retires and clears
   the stored key and raises the epoch.

## Amendment 2026-12-16 a — decision 12 is evaluated by request identity, and cleared per device

Decision 12 blocks a peer while the device has a Lock or Destroy request "that was requested after the peer's last
reinstatement". Plan M22 first built this as a comparison of two timestamps, the request's (clock of the API host)
and the reinstatement's (clock of the database), stored per peer. The reviews of PDK-1345 showed two defects: clock
skew and a concurrent request can let a new Lock count as already cleared; and a device without a peer row in a
profile (no key reported yet, or a profile created later) could never be reinstated there.

The decision is unchanged in what blocks a device and in who may end it (the maintainer's table of 2026-12-10). It
is now defined without a clock and per device:

- An administrator clears the finished Lock and Destroy requests of a **device** in one audited action (device
  action *Reinstate VPN access*). The action records the IDs of the requests it clears, under the device lock that
  recording a request takes, and gives every peer of the device a new key (decision 7).
- **Every Lock or Destroy request that is not cancelled and not in that record blocks the device in every
  WireGuard profile** — including any request recorded later, and whether or not the device has a peer row.
- A request that is still open cannot be cleared, and a confirmed Destroy never.
- The peer action *Reinstate* (decision 7) only ends an administrator's revocation of that peer.

Options for the clock: one clock for both timestamps (smaller change, still wrong with several API hosts or a
stepped clock); request identity (chosen on 2026-12-16). Options for the scope: a record per device (chosen on
2026-12-16); peer rows without a key for every profile, plus a rule for later profiles (each takes a pool address;
a second writer). Consequences: a new organization table with one row per cleared device; the peer row loses its
clear timestamp; the compiler's column grant on `revocation_request` exchanges `requested_at` for `id` (still five
columns, read-only); a new admin operation and audit code; no revocation code changes. Details: plan M22,
Amendment 2026-12-16 c, decision 98.

## Amendment 2026-12-21 a — what a device reports once is recorded for every check-in

By decision 2 a device reports its public keys in the check-in (`health.network.wireguard[]`); plan M22 decision 32
says when: after a key changed, until one check-in with it succeeded, and once a day. (Decision 1 is the private key,
which is never reported.) The worker writes a device's status at most once per minute and skips the check-ins in
between (the coalescing). Plan M22 first recorded the reported keys together with that status, so a key carried by a
skipped check-in was lost: no peer, no address, no VPN connection, until the daily repeat. On a test VM this happened
for 5 of 6 new profiles, because the check-in after a configuration change follows the previous one by exactly the
coalescing interval.

Options: the worker records such a report for every check-in (chosen); the device repeats a key until the server
confirms it (a change of the device API, and a confirmation could only arrive one check-in later); a check-in that
carries a key is never coalesced (a second pattern next to the first).

Decision, for this ADR and for every later design: **what a device sends only until one check-in succeeded is
recorded by the worker for every check-in, independent of the coalescing.** A ticket that adds such a part of the
check-in names where it is recorded. It holds today for the inventory host report (ADR 0057), the device encryption
key (ADR 0063) and, with this amendment, the WireGuard keys. It does not hold yet for the software items of a
check-in (plan M13a); that is a known gap with a ticket for 0.1.0-alpha.14, and until then a device's software status
can be up to a day behind.

Consequences: no change of the device, of the device API or of the data model. Recording a key twice writes nothing
twice, but it is not free: for each reported key (at most 64 per check-in) the worker runs one transaction that takes
the profile's advisory lock, which every device of the profile shares, locks the peer row, reads the device's
WireGuard profiles and, for a device in the profile's audience, checks whether another device of the profile uses the
key (for a first key it also reads the profile and the addresses in use); a key that changes something repeats this in
a second transaction with the write and the audit event. Until now that ran at most once per device and minute. Now it
runs for every check-in that carries keys: per device once per key change, once a day, and once for every check-in the
device repeats until one succeeded. Details: plan M22, Amendment 2026-12-21 a, decision 128. The same amendment's
decision 129 makes the guard of decision 9 probe on a new connection; decision 9 itself is unchanged.

What "recorded" means. The outcome of weighing the report is written, or the check-in is delivered to the worker
again; a report is never acknowledged and dropped. For a WireGuard key that was not true in one case: the worker
decides a key once to learn its audit code and again inside the action that records it, and it wrote nothing when the
two decisions differed because the peer row had changed in between (`recordKey` in
`server/internal/app/networkpeers.go`; its comment claimed that the device reports the key again with its next
check-in, which it does not). The case falls under the rule and is closed in 0.1.0-alpha.13 together with this
amendment (PDK-1463, done within PDK-1459): the key is decided anew, at most three times, and after that the worker
has the check-in delivered again. Details: plan M22, Amendment 2026-12-21 a, decision 128 point 6.
