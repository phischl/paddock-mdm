# Implementierungsplan: M22 — Extended configuration: change triggers and richer files, per-device secrets, network profiles, GNOME desktop policy

Status: Ready for implementation in **0.1.0-alpha.13** · 2026-12-08, revised 2026-12-10 · Author: architect.
Revision 2026-12-10 (maintainer decisions of that day, decisions-alpha13 §1): ADR 0063 decision 3 is approved;
WireGuard is in the first cut and has its own key-management design (ADR 0066). Changed by this revision: decisions
25–29, 31–33, 35, 43, 45, the new sections §3.5a (decisions 49–58) and §3.6a (decisions 59–64), §5, §6.1, §6.3,
§6.4, §7, §8, §9, §11, §12. New tickets: PDK-1345, PDK-1346. Earlier revision 2026-12-08 (design review):
decisions 24, 33, 46–48, §8.
Basis: ADR 0062 (change triggers, binary files, desktop policy; **Accepted**), ADR 0063 (per-device secrets and
network profiles; **Accepted** 2026-12-10) and ADR 0066 (WireGuard key management; **Accepted** 2026-12-10 with the
maintainer's answers, decisions-alpha13 §2: Lock and Destroy end a VPN peer — decisions 49, 52, 54, 58; the
topology note in the portal — decision 43); ADR 0005 and ADR 0013 (bundle format, additive changes); ADR 0006 (key management with OpenBao); ADR 0011
(configuration source of truth); ADR 0018 (lists and dialogs); ADR 0033 (change sets); ADR 0034 (path tiers,
step-up); ADR 0047 (upgrade guarantee); ADR 0052 (`offboarding_table`); ADR 0059 (device hand-over).

Binding language: **MUST** / **MUST NOT** / **SHOULD** / **MAY**.

This plan was written against `main` at `3466f843` (release 0.1.0-alpha.11) and re-checked on 2026-12-10 against
the integration branch at `ea05d055` (the apply order, `health.Report`, the hand-over use case, the uninstall helper
and the device states named below are as found there). §11 names what to do when the code differs. Tickets:
PDK-1183 to PDK-1192, PDK-1345, PDK-1346 (§7). Roadmap items: F-11, F-12, F-13. The version constants are
`0.1.0-alpha.13`. Migration numbers are assigned at merge time (decisions-alpha12 §23); `<next>` in §5 stands for
that number and is the only placeholder of this plan.

## 1. Goal

After M22 a managed file can run one of five named reactions when it changes and can carry binary content; an
organization distributes its CA certificates, Wi-Fi profiles and WireGuard VPN profiles, with passphrases that only
the target device can read and VPN keys that never leave the device; its VPN gateway fetches the list of devices
that may connect, and a device that is retired, handed over or revoked drops out of that list; and it sets screen lock, removable-media and privacy settings of the GNOME desktop for
its devices from one form.

## 2. Context (verified in the code on 2026-12-08)

- **File resource.** `pkg/bundle.FileSpec{Path, Mode, Owner, Group, Content, ContentSHA256}`;
  `agent/internal/reconcile/file.go::File` (`spec`, `plan`, `Apply`, `Remove`) with `reconcile.Managed`
  (`managed.json`: path → hash). `pkg/policy/policy.go`: `allowedRoots = {/etc/, /usr/local/etc/, /opt/}`,
  `Classify`, `ValidatePath`, `ValidateUnit` (reserved prefixes `paddock`, `himmelblau`, `fleet`, `orbit`, `ssh`,
  `gdm`, `systemd-`). Server: `server/internal/domain/managedconfig` (`MaxContentBytes` 64 KiB, UTF-8 only),
  `server/internal/app/managedconfig.go` (`requireSensitiveFile`), table `managed_file`.
- **Apply engine.** `agent/internal/apply/apply.go`: `order = [hostname, time, file, systemd_unit, updates,
  software, login, sudo]`; optional sections map to one internal resource; report-only mode plans and never applies.
  The drift loop is `agent/internal/agent/bundles.go::drift`.
- **System port.** `reconcile.System` has `Systemctl`, `Dconf`, `WriteFileAtomic`, `ReadDir`, `Output`; no
  `update-ca-certificates`, no `nmcli`.
- **dconf today.** `agent/internal/reconcile/notice.go` owns `/etc/dconf/db/gdm.d/90-paddock-notice` and the `gdm`
  profile (`gdmProfile`, `withSystemDB`), and runs `dconf update`.
- **Secrets today.** No device encryption key and no `secrets` in `pkg/bundle`; `bundle.Inventory.EnrollSecret` and
  `bundle.SoftwareRepositoryAuth.Password` are plain. Server-side secret encryption uses OpenBao Transit
  (`server/internal/app/notifications.go`: `NotificationWrapKey`, context fields), configured by
  `deploy/compose/scripts/openbao-configure.sh`.
- **Check-in.** `pkg/protocol.CheckinRequest` (fields sent "when changed", e.g. `FleetDeviceToken`); the worker
  materializes heartbeats (`server/internal/app/devicereports.go::RecordStatus`).
- **Compiler.** `server/internal/compiler/compiler.go::render`, `v2.go::renderV2`; version gates as constants
  (`software.go::approvalAgent`); skipped when the content hash is unchanged; compile warnings
  (`server/internal/app/compilewarnings.go`).
- **Go.** All modules build with Go 1.27, which has `crypto/hpke` and `crypto/ecdh` in the standard library.
- **Diagnostics.** `paddock/bundle-redacted.json` replaces every field the agent does not know to be public by
  `<redacted>` (ADR 0048).

## 3. Binding decisions

### 3.1 File resource: triggers, binary content, CA root — contract and server (PDK-1183)

1. `bundle.FileSpec` gains `ContentBase64 string` (`content_base64`, omitempty) and `Triggers []string`
   (`triggers`, omitempty). Exactly one of `content` and `content_base64` is set for a non-empty file;
   `content_sha256` is over the decoded bytes. `bundle.MaxFileTriggers = 4`.
2. `policy.ValidateTrigger(t string) error` accepts exactly: `systemd_daemon_reload`, `update_ca_certificates`,
   `dconf_update`, `reload_unit:<unit>`, `restart_unit:<unit>`. `<unit>` MUST pass `policy.ValidateUnit`, with
   these exceptions and no others: `reload_unit:ssh.service`, `restart_unit:systemd-resolved.service`,
   `restart_unit:systemd-timesyncd.service`. A list with duplicates or more than 4 entries is invalid.
3. `policy`: `/usr/local/share/ca-certificates/paddock/` is added to the allowed roots; below it only names
   matching `^[a-z0-9][a-z0-9-]{0,62}\.crt$`, mode `0644`, owner and group `root` are valid. The denied files gain
   `/etc/dconf/profile/user`, `/etc/dconf/db/local.d/00-paddock`, `/etc/dconf/db/local.d/locks/00-paddock`,
   `/etc/dconf/db/gdm.d/91-paddock-desktop`, `/etc/dconf/db/gdm.d/90-paddock-notice`; the denied prefixes gain
   `/etc/NetworkManager/system-connections/paddock-` and `/usr/local/share/ca-certificates/paddock/net-`.
4. `policy.Classify` returns `TierSensitive` (unless denied) for a file below the CA root. The server additionally
   treats a managed file with a non-empty `triggers` or with `content_encoding = base64` as sensitive
   (`requireSensitiveFile`).
5. `managed_file` gains `content_encoding text NOT NULL DEFAULT 'text' CHECK (content_encoding IN
   ('text','base64'))` and `triggers text[] NOT NULL DEFAULT '{}'`. Limits: text 64 KiB (unchanged); base64 at most
   512 KiB decoded; at most 32 base64 files per organization (409 `limit_reached`). A file below the CA root MUST
   parse as one or more PEM `CERTIFICATE` blocks (`crypto/x509`), else 422.
6. API (`ManagedFile`, create and update), the declarative schema `server/internal/domain/declarative/paddock.v1.json`
   and the change-set before-states gain `content_encoding` and `triggers` (additive; absent = `text`, `[]`).
7. The compiler renders `content_base64`, `triggers` and CA-root files only for agents at or above
   `triggerAgent = "0.1.0-alpha.13"`. For an older agent a file that needs any of the three is omitted and a compile
   warning `agent_too_old` (resource ID, required version) is recorded.

### 3.2 Triggers in the agent (PDK-1184)

8. `reconcile.File.spec` validates triggers with `policy.ValidateTrigger` and decodes `content_base64`.
9. `reconcile.Managed` records per file its triggers and gains `PendingTriggers []string` (persisted in
   `managed.json`).
10. After the `file` resources of an apply pass or a drift pass, `apply.Applier` computes the set of triggers of
    every file that this pass created, changed or removed, adds `PendingTriggers`, persists the set as pending, and
    runs each trigger once in this order: `systemd_daemon_reload`; `update_ca_certificates`; `dconf_update`; every
    `reload_unit` (sorted by unit); every `restart_unit` (sorted by unit). A unit named by both gets the restart
    only. A trigger is removed from pending when it exits 0.
11. Fixed commands, each with a 120 s timeout: `systemctl daemon-reload`; `update-ca-certificates` (new
    `System.UpdateCACertificates`); `dconf update` (`System.Dconf`); `systemctl reload <unit>`; `systemctl
    try-restart <unit>`. No shell, no other argument.
12. A failed trigger: every file resource of the current bundle that names it reports `failed` with the message
    `trigger_failed: <trigger>`; it stays pending and is retried at the next drift pass. A removed file's failed
    trigger is reported under the resource ID `file:<path>` once.
13. Report-only mode adds the change line `trigger <trigger>` to the file's planned changes and runs nothing.
14. Removing the last file below the CA root runs `update_ca_certificates` like a change.

### 3.3 Device encryption key (PDK-1185)

15. New shared package `pkg/secretbox` (§6.2): HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    AES-256-GCM, from `crypto/hpke`; `info = "paddock/bundle-secret/v1"`; additional data = `device_id || 0x00 ||
    secret_id || 0x00 || decimal(version)`.
16. The agent creates `/var/lib/paddock/identity/enc.key` (32 bytes X25519 private key, mode 0600, owner root) at
    start when it is missing, and sends `CheckinRequest.SecretsPublicKey` (standard base64 of the 32-byte public
    key) until a check-in with it succeeded, and again whenever the key changed.
17. Migration: `device.secrets_public_key bytea`, `device.secrets_key_updated_at timestamptz`. The worker stores a
    received key; when it replaces a different stored key it records `device.secrets_key_changed` (actor the
    device, no key material in params beyond the first 8 hex characters of the SHA-256 of the old and new key) and
    queues `StateChanged` for the device. The first key is stored without an audit event.
18. The diagnostics bundle MUST NOT contain `enc.key` (it lies in `identity/`, which the content list excludes;
    a unit test asserts it).

### 3.4 Configuration secrets and sealing (PDK-1186)

19. OpenBao: Transit key `config-secrets` (`derived=true`, convergent encryption off). Policy of the api role:
    `transit/encrypt/config-secrets`; of the compiler role: `transit/decrypt/config-secrets`. Context: organization
    ID and secret ID, through the existing context helper. `deploy/compose/scripts/openbao-configure.sh` creates key
    and policies idempotently; the upgrade path runs it (ADR 0047), and `./paddock check` reports a missing key.
20. Table `config_secret` (§6.3). API (§6.4): create, replace value (version + 1), delete (409 `in_use` while a
    network profile references it), list and detail without the value. Writes: `org_admin` with step-up; audit
    `config_secret.created`, `.rotated`, `.deleted` (name and version only). A value has 1–4096 bytes.
21. Table `device_sealed_secret` (§6.3), written only by the compiler. For each secret a device's rendered
    resources reference, the compiler reuses the row when `secret_version` and `device_key_sha256` match; otherwise
    it decrypts through Transit, seals with `secretbox.Seal`, upserts the row and uses it. Rows of secrets the
    device no longer references are deleted in the same compile.
22. `bundle.Bundle` gains `Secrets []Secret` (`secrets`, omitempty; sorted by ID). A bundle whose resources
    reference a secret that is missing from `secrets` fails `bundle.Verify` on the agent with `ErrSchema`.
23. A device without a stored key, or with an agent below `secretsAgent = "0.1.0-alpha.13"`, gets no resource that
    references a secret and a compile warning `secrets_unsupported` (resource ID).
24. Plaintext secrets MUST NOT appear in logs, audit params, change sets, compile warnings, problem details or
    `change_request.body` (plan M21): API bodies carry a secret's ID, never its value, except the two write
    endpoints of decision 20, whose bodies are not stored and which MUST NOT enter the change-request registry
    (plan M21 decision 35a).

### 3.5 Network profiles on the server (PDK-1187)

25. Tables `network_ca_certificate`, `network_wifi_profile`, `network_wireguard_profile`,
    `network_wireguard_peer` (§6.3). CA certificates and Wi-Fi profiles have `device_group_id` (NULL = every
    device) and are resolved like managed files (`managedconfig.Resolve` semantics: group over organization,
    smallest ID wins among groups, the others are a compile warning). WireGuard profiles are **not** resolved: the
    name is unique in the organization, and a device gets every WireGuard profile whose audience contains it (the
    profile's `device_group_id` is NULL, or the device is a member of that group). `device_group_id` and
    `address_pool` of a WireGuard profile MUST NOT change after creation (`PUT` with a different value → 422
    `invalid_request`). In all three profile tables `(organization_id, device_group_id)` references `device_group`
    with `ON DELETE RESTRICT`: deleting a device group that a network profile names returns 409 `in_use` (a profile
    MUST NOT silently become organization-wide or disappear with its group).
26. CRUD under `/api/v1/network/ca-certificates`, `/network/wifi-profiles`, `/network/wireguard-profiles` (list
    contract on each collection; read: every organization role; write: `org_admin` with step-up), audit
    `network_profile.created`, `.updated`, `.deleted` with `kind` and `name`. Every write queues `StateChanged`.
27. Validation: a CA is one PEM certificate with `IsCA`; Wi-Fi `ssid` 1–32 bytes, `security` in `wpa_psk`
    (requires `psk_secret_id`), `wpa_eap` (requires `eap.method` in `peap`, `ttls`; `eap.ca_certificate_id`;
    `eap.domain_suffix_match`; no stored identity or password); WireGuard: `address_pool` an IPv4 CIDR between /16
    and /28, `peer.public_key` 32 bytes base64, `peer.endpoint` host:port, `peer.allowed_ips` 1–32 CIDRs,
    `autoconnect` MUST be false when `allowed_ips` contains `0.0.0.0/0` or `::/0` (422 `invalid_request`).
28. WireGuard peers, their keys and the list for the gateway: §3.5a (ticket PDK-1345). PDK-1187 creates the table
    `network_wireguard_peer` in its final shape (§6.3) and the read side the compiler needs; it writes no peer row.
29. The compiler renders the section `network` (§6.1) for agents at or above `secretsAgent`. For every WireGuard
    profile whose audience contains the device, whose peer row, when one exists, has `admin_revoked_at IS NULL`, and
    for which the device is not blocked by a Lock or Destroy (decision 58), it renders one entry: `key_epoch` = the row's `key_epoch`, or 1 when there is no row; `address` = the row's
    address with the pool's prefix length when the row has a public key, else `""`. A device with a revoked peer row,
    and a blocked device, get no entry for that profile. When there is no row and the pool has no free address (decision 50), the entry
    is still rendered with `address: ""` and the compile warning `address_pool_exhausted` (profile ID) is recorded.
30. Network profiles and the desktop policy are **not** part of the declarative document and **not** rollout-able
    sections in M22; their writes record no change set.

### 3.5a WireGuard peers on the server: keys, list for the gateway, rotation, revocation (PDK-1345; ADR 0066)

49. **Effective peer.** One sqlc query `ListEffectiveWireGuardPeers(profile_id)` with exactly this condition, and
    no other code decides who is in the list:
    `p.public_key IS NOT NULL AND p.admin_revoked_at IS NULL AND d.state = 'active' AND d.uninstalled_at IS NULL AND
    (w.device_group_id IS NULL OR EXISTS (SELECT 1 FROM device_group_member m WHERE m.device_group_id =
    w.device_group_id AND m.device_id = p.device_id)) AND NOT EXISTS (SELECT 1 FROM revocation_request r WHERE
    r.device_id = p.device_id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled' AND r.requested_at >
    COALESCE(p.lock_cleared_at, '-infinity'))` (`p` peer, `d` device, `w` profile; the last conjunct is the block of
    decision 58). The audience part (the
    last conjunct, with the two device conditions) is the query `ListWireGuardProfilesForDevice(device_id)` that the
    compiler (decision 29) and the worker (decision 50) use.
50. **Reported keys.** `health.network.wireguard[]` of a check-in goes to the new use case
    `app.NetworkPeers.RecordKeys(ctx, deviceID, keys)`, called from `DeviceReports.RecordStatus` (the caller is
    replaced by decision 128, Amendment 2026-12-21 a: every heartbeat's keys are recorded, before the coalescing). Per entry, the
    first rule that matches decides:
    1. The profile is not in `ListWireGuardProfilesForDevice`, the row has `admin_revoked_at`, or the device is
       blocked for the row by decision 58 → ignored, no event.
    2. `public_key` is not the standard base64 of 32 bytes → ignored, logged without the value.
    3. No row: `key_epoch` ≠ 1 → ignored, logged. Otherwise the worker locks the profile row (`FOR UPDATE`),
       takes the lowest free host address of `address_pool` — not the network address, not the broadcast address,
       not the pool's first host address (left to the gateway), not an address of any row of the profile — inserts
       the row and records `network_profile.peer_added` (actor the device; params profile name, address, key
       fingerprint). No free address → nothing is stored (the compiler reports it, decision 29).
    4. Row, same key and same epoch → nothing.
    5. `key_epoch` ≠ the row's → rejected, reason `wrong_epoch`.
    6. The key is in the row's `retired_public_keys` → rejected, reason `retired_key`; the key is the `public_key`
       of another row of the profile → rejected, reason `key_in_use`.
    7. Otherwise the key is stored: a previous key is appended to `retired_public_keys` (the newest 32 are kept),
       `key_updated_at = now()`, `rotation_requested_at = NULL`; event `device.wireguard_key_changed` with cause
       `rotation` when the row had no key or had `rotation_requested_at`, else `unrequested`.
    A rejection records `device.wireguard_key_rejected` (profile name, reason, key fingerprint) only when the
    SHA-256 of the reported key differs from the row's `rejected_key_sha256`, and then stores it there. A stored or
    first key queues `StateChanged` for the device. A key fingerprint in an event is the first 8 hex characters of
    the SHA-256 of the 32 key bytes.
51. **List for the gateway.** `GET /api/v1/network/wireguard-profiles/{id}/peers/export` (every organization role,
    API tokens included) returns `text/plain; charset=utf-8` in the format of §6.4, sorted by address, with the
    header `ETag: "<64 hex characters of the SHA-256 of the body>"`. A request whose `If-None-Match` equals that
    ETag gets `304` without a body, without an audit event and without any write. A `200` runs through
    `ActionRunner` (`network_profile.peers_exported`; params profile name, the first 12 hex characters of the ETag,
    the number of peers) and sets `exported_etag` and `exported_at` on the profile. The body never contains a
    preshared key.
52. **Peer list for people.** `GET /api/v1/network/wireguard-profiles/{id}/peers` (list contract; `q` on hostname;
    filter `status`; sort allow list `hostname`, `address`, `key_updated_at`, default `address`) returns every row
    with `device_id`, `hostname`, `address`, `public_key` (null while awaited), `key_epoch`, `key_updated_at`,
    `admin_revoked_at`, `admin_revoked_reason`, `blocking_revocation_id` (the newest blocking request of decision 58,
    else null) and `status`: `revoked` (administrator's revocation), else `lock_requested` (blocked by decision 58),
    else `device_inactive` (device not `active` or uninstalled), else `outside_audience`, else `awaiting_key` (no public
    key), else `active`.
53. **Is the gateway current?** The profile's detail representation (not the list) gains the read-only fields
    `peers_etag` (computed from the current effective list), `exported_etag`, `exported_at` and `gateway_current`
    (`exported_etag` is set and equals `peers_etag`).
54. **Actions** (`org_admin`, step-up, `ActionRunner`; 404 `not_found` without a peer row; each queues
    `StateChanged` for the affected devices):
    - `POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/revoke` `{reason}` (1–500 characters): sets
      `admin_revoked_at`, `admin_revoked_by`, `admin_revoked_reason`; the stored key is appended to
      `retired_public_keys` and cleared. Already revoked → 409 `invalid_state`. Audit
      `network_profile.peer_revoked`.
    - `POST …/peers/{device_id}/reinstate`: clears the three revocation columns, sets `lock_cleared_at = now()`
      and `key_epoch = key_epoch + 1`; a stored key is appended to `retired_public_keys` and cleared. Allowed when
      the peer is revoked or blocked by decision 58; otherwise 409 `invalid_state`. Also 409 `invalid_state` while
      the device has a `lock` or `destroy` request with status `requested`, `approved`, `issued` or `delivered`, and
      when it has a `destroy` request with status `confirmed`. Audit `network_profile.peer_reinstated` (param
      `after`: `revocation` or `lock`).
    - `POST …/peers/{device_id}/rotate-key` `{immediate}` (boolean, default false): `key_epoch + 1`,
      `rotation_requested_at = now()`; with `immediate` the stored key is appended to `retired_public_keys` and
      cleared at once. Revoked → 409 `invalid_state`. Audit `network_profile.key_rotation_requested` (`scope:
      "peer"`, `immediate`).
    - `POST /api/v1/network/wireguard-profiles/{id}/rotate-keys` (no body): the non-immediate rotation for every
      row of the profile that is not revoked. Audit `network_profile.key_rotation_requested` (`scope: "profile"`,
      `peers` = number of rows).
55. **A new key after a hand-over and after a quarantine.** `NetworkPeers.RenewForDevice(ctx, q, deviceID)` applies
    the immediate rotation of decision 54 to every non-revoked row of the device and records no event of its own.
    It is called inside the action of (a) `DeviceHandovers.HandOver` when the new input `RotateVPNKeys` is true (API
    field `rotate_vpn_keys`, default true; the hand-over's audit params and the hand-over record gain
    `rotated_vpn_keys`), and (b) the use case that moves a device from `quarantined` to `active`.
56. **Ending a peer without an action of its own.** Retire, uninstall, quarantine, a Lock or Destroy request
    (decision 58), leaving the profile's group,
    deleting the profile (rows cascade; the delete is audited with the number of peers) and the organization
    offboarding end a peer through decision 49 or the cascade. No hook, trigger or sweep is added for them, and
    none of them records a WireGuard event.
57. The write operations of this section and of §3.5 MUST NOT be added to the change-request registry (plan M21).
58. **Lock and Destroy block a peer** (ADR 0066 decision 12; maintainer, 2026-12-10), by reading
    `revocation_request` and nothing else. A device is blocked for a peer row while a request exists with `action
    IN ('lock','destroy')`, `status <> 'cancelled'` and `requested_at` later than the row's `lock_cleared_at` (a row
    that was never reinstated: any such request). So:

    | Request status | Peer |
    | --- | --- |
    | `requested`, `approved`, `issued`, `delivered` | out of the list from the moment the request is recorded; cannot be reinstated |
    | `cancelled` (the requester withdrew it) | back in the list by itself, with the key it had (a device that already dropped its key reports a new one, decision 50 rule 7) |
    | `rejected`, `failed`, `expired`, `confirmed` Lock | stays out until an administrator reinstates it (new key) |
    | `confirmed` Destroy | stays out; cannot be reinstated (409); the device returns only by a new enrollment |
    | any status, action `self_lock` | no effect |

    The block is a condition in the queries of decision 49 (list, compiler, worker rule 1), the status
    `lock_requested` of decision 52 and the check in `reinstate`; it writes nothing when a request changes and
    records no event of its own. The only change outside the network module is the grant of §6.3 (the compiler role
    may read five columns of `revocation_request`). `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`,
    `pkg/revocation/`, `server/internal/app/revocations.go`, `server/internal/domain/revocation/` and the
    `revocation-issuer` role MUST NOT be changed; if a criterion of PDK-1345 cannot be met without that, stop (§11).
    The dead man's switch and its self-lock tokens are untouched and do not change a peer.

### 3.6 Network reconciler in the agent (PDK-1188)

31. `reconcile.Network` (internal resource `network`, applied directly after the file triggers) writes:
    `/usr/local/share/ca-certificates/paddock/net-<name>.crt` (0644) then `update-ca-certificates`;
    `/etc/NetworkManager/system-connections/paddock-<name>.nmconnection` (0600 root) with the keyfiles of §6.5 then
    `nmcli connection reload` (new `System.Nmcli`). The connection UUID is the UUID v5 of the profile ID in the
    namespace of the device ID. It removes its own files that left the bundle (a WireGuard connection is brought
    down with `nmcli connection down` first when it is active) and MUST NOT read, change or delete any other
    connection or certificate. Its record is `/var/lib/paddock/network/state.json` (0600 root; directory 0700
    root): per profile ID the key epoch and the SHA-256 of the keyfile it wrote.
32. WireGuard keys (ADR 0066 decisions 1 and 2). For every WireGuard entry of the bundle, whatever its `address`:
    when `/var/lib/paddock/network/wg-<profile id>.key` (0600 root; the standard base64 of the 32-byte private key)
    is missing, or the recorded epoch differs from the entry's `key_epoch`, the agent creates a new X25519 key
    (`crypto/ecdh`), replaces the file atomically and records the entry's epoch. The keyfile is written only when
    `address` is not empty; with an empty `address` an existing keyfile of that profile is removed as in decision
    31. The agent reports `health.Report.Network.WireGuard[]{profile_id, public_key, key_epoch}` in the check-in
    when the list changed, until a check-in with it succeeded, and once a day (the rule of the software status).
    When a profile leaves the bundle its key file is deleted. A private key MUST NOT appear in a log line, an
    event, the health report or the diagnostics bundle.
33. The fail-safe for a tunnel that cuts the device off is the guard of §3.6a (ticket PDK-1346). PDK-1188 ships
    without it; the two tickets are released together (§7).
34. A local change of a Paddock keyfile or certificate is drift (`config.drift_corrected`, resource `network`), not
    a tamper event. Report-only mode plans only. Secrets are opened with `secretbox.Open` at apply time; plaintext
    exists only in memory and in the 0600 keyfile.
35. Server side of the guard's events: §3.6a decision 63.

### 3.6a WireGuard guard, removal and diagnostics (PDK-1346; ADR 0066 decision 9)

59. **Watched connections and failed check-ins.** The guard looks only at active connections whose name starts
    with `paddock-` and whose type is `wireguard` (`nmcli -t -f NAME,TYPE connection show --active`) and that the
    record of decision 31 lists. A check-in has failed when it ended without an HTTP response (transport error or
    timeout); a response with any status code means the server was reached.
60. **Trigger and probe.** After the third failed check-in in a row during which at least one watched connection
    was active, the agent runs `nmcli connection down` for each of them and makes one check-in at once (the probe;
    it dials a new connection, decision 129, Amendment 2026-12-21 a).
61. **Probe succeeded.** The connections stay down. A series starts for each of them: the agent emits
    `network.profile_disabled{profile_id, reason: "server_unreachable", hold_seconds}` once per series. For a
    profile with `autoconnect: true` the keyfile is written with `autoconnect=false` for the hold: 300 s in the
    first round of a series, 900 s in the second, 3600 s in every further round; when the hold ends the keyfile is
    written as the bundle says and reloaded, so NetworkManager connects again. For a profile with `autoconnect:
    false` there is no hold; the agent never brings it up. A series ends, with one event
    `network.profile_enabled{profile_id, reason}`, when a check-in succeeded while the connection was active
    (`connected`), when the keyfile content the bundle asks for changed (`profile_changed`), or when the profile
    left the bundle (`profile_removed`). A trigger during a series starts its next round and emits nothing.
62. **Probe failed.** The agent brings the same connections up again (`nmcli connection up`), emits nothing, and
    evaluates the guard again only after three more failed check-ins in a row and at least 60 minutes.
    The guard state (series, round, hold end, time of the last failed probe) is part of
    `/var/lib/paddock/network/state.json` and survives an agent restart. The guard MUST NOT change, deactivate or
    delete a connection that is not in the reconciler's record, and never acts on Wi-Fi.
63. **Server.** The worker stores the newest `network.*` event of a device in `device_status.network_state`
    (jsonb, the pattern of `login_state`) and records `device.network_profile_disabled` and
    `device.network_profile_enabled` (actor the device). The attention kind `network_profile_disabled` lists a
    device while that newest event is `network.profile_disabled`.
64. **Removal and diagnostics.** The uninstall helper gains the step `networkProfiles` after `managedFiles`: it
    brings Paddock's WireGuard connections down, removes
    `/etc/NetworkManager/system-connections/paddock-*.nmconnection`,
    `/usr/local/share/ca-certificates/paddock/net-*.crt` and `/var/lib/paddock/network/`, then runs `nmcli
    connection reload` and `update-ca-certificates`; its result is one line of the uninstall report like every
    step. The diagnostics bundle MUST NOT contain a file below `/var/lib/paddock/network/` or a NetworkManager
    keyfile (a unit test asserts it).

### 3.7 Desktop policy on the server (PDK-1189)

36. Tables `organization_desktop_policy` and `device_group_desktop_policy` (§6.3). `GET`/`PUT
    /api/v1/settings/desktop` and `PUT`/`DELETE /api/v1/device-groups/{id}/desktop-policy` (write: `org_admin`,
    `org_operator`; audit `settings.desktop_changed`, `device_group.desktop_policy_changed`, `_removed`).
37. Resolution (`domain/desktop.Resolve`): no enabled row → no section. Otherwise `idle_lock_minutes` = the
    smallest non-NULL value; every boolean = true when any applicable enabled row sets it (strictest wins). The
    organization's row and the rows of the device's groups all count.
38. The compiler renders `bundle.Desktop` (§6.1) for agents at or above `desktopAgent = "0.1.0-alpha.13"`.

### 3.8 Desktop reconciler in the agent (PDK-1190)

39. `reconcile.Desktop` (internal resource `desktop`, applied after `software`) renders exactly the files and keys of
    §6.6, then `dconf update`. `/etc/dconf/profile/user`: when absent it is created with the two lines of §6.6; when
    present, the line `system-db:local` is added after the last `user-db:` line if missing (the existing
    `withSystemDB` logic generalized to a database name); other lines are kept.
40. Without a `desktop` section the reconciler removes `00-paddock`, `locks/00-paddock` and `91-paddock-desktop`
    and runs `dconf update`; it leaves `/etc/dconf/profile/user` in place.
41. A local change is drift (`config.drift_corrected`, resource `desktop`). Report-only mode plans only.

### 3.9 Portal (PDK-1191)

42. Managed-file form: encoding switch (text / file upload → base64, size shown), trigger picker (the five kinds;
    a unit field for the two unit kinds), and the note that such a file needs an administrator and a step-up.
43. Pages *Network* (route `/network`; three `DataList` tabs: CA certificates, Wi-Fi, VPN) with forms; a secret is
    chosen from *Secrets* or created inline (the value field is write-only and never prefilled). The WireGuard
    detail shows: whether the gateway has the current list (`gateway_current`, `exported_at`, with the sentence
    that Paddock sees the download, not the gateway's configuration); the export link and the URL for the gateway's
    pull; the peers as a `DataList` with the status of decision 52; per peer *Revoke* (`ConfirmDialog`, typed
    hostname, reason), *Reinstate* and *New key* (`ConfirmDialog`, with the choice "at once" and the note that the
    tunnel is interrupted until the gateway fetched the list); *New keys for all devices* (`ConfirmDialog`, typed
    profile name). The form that creates a WireGuard profile shows a
    permanent information alert: Paddock's own server must be reachable for the devices without this VPN; a server
    that can be reached only through it is not supported (ADR 0066 decision 11), with a link to
    `network-profiles.md`. A peer with status `lock_requested` links to its revocation request, and *Reinstate* is
    disabled with the reason while the request is open or a Destroy is confirmed. In the form of an existing
    profile, device group and address pool are read-only. Deleting a
    WireGuard profile names the gateway clean-up in the dialog. The hand-over dialog gains the option *New VPN keys*
    (on by default). Page *Secrets* (route `/settings/secrets`). Deletes use `ConfirmDialog` with the typed name.
44. Page *Desktop policy* (route `/settings/desktop`) with the settings of §6.3, each with the "what the user
    notices" help text; the device-group form gains the override. Device apply status shows `network` and
    `desktop` like every resource.

(Decision 42 is extended by decision 42a in "Amendment 2026-12-15 b": the form pre-selects `update_ca_certificates`
for files below the CA root and warns when it is unselected.)

### 3.10 Gates and documents (PDK-1192)

45. Gates of §8; runbooks `docs/operations/managed-files.md` (triggers, binary files), `network-profiles.md`
    (including: the gateway's pull with a reference `wg syncconf` script and an `org_auditor` API token; the
    supported topology of ADR 0066 decision 11; what a revocation, a rotation and a hand-over do and when they take
    effect; the shared preshared key; the gateway clean-up after a profile delete and an organization offboarding;
    the Wi-Fi lab checklist), `desktop-policy.md`; amendments to `openbao.md`, `upgrade.md`, `privacy.md` (public
    key, tunnel address and hostname per device in the peer list), `residual-risks.md` (the three residual risks of
    ADR 0066, RR-22 unchanged), `audit-codes.md`, `device-handover.md`, `uninstall.md`, `revocation.md` (a Lock or
    Destroy request takes the device out of every VPN peer list at once; only the requester's cancellation brings it
    back by itself; otherwise *Reinstate*, with a new key; a self-lock of the dead man's switch does not), `user-offboarding.md` (an offboarding without a hand-over does not
    rotate VPN keys), `iso27001-mapping.md` (A.5.18, A.7.7, A.8.1, A.8.20, A.8.24) and `architecture.md` (§6.2,
    §7.2, §11.3, §11.6, §13, §16.1, §17.1).

### 3.11 Every ticket of this plan

46. Every ticket with a change an operator, administrator or user can see adds its fragment
    `changelog.d/<ticket-id>.<section>.md` in the same commit (not only PDK-1192).
47. The ticket that adds an audit code to `server/internal/domain/audit/codes.go` adds the message key
    `audit.<code>` to `server/web/src/locales/en.json` and `de.json` in the same change (the web catalog check
    `server/web/src/lib/catalogCheck.ts` fails otherwise).
48. Every new organization table is registered in `offboarding_table` with a free `delete_order` that is smaller
    than the order of every table it references: `device_sealed_secret`, `network_wifi_profile` and
    `network_wireguard_profile` < the order of `config_secret`; `network_wireguard_peer` < the order of
    `network_wireguard_profile` and < 690 (`device`); `device_sealed_secret` < 690; `device_group_desktop_policy`,
    `network_ca_certificate`, `network_wifi_profile` and `network_wireguard_profile` < 730 (`device_group`). `config_secret` itself has no lower bound.

## 4. Non-goals

- No free commands or scripts; no trigger outside the five; no trigger on managed units.
- No OpenVPN, IPsec, wired 802.1X, per-user certificates (SCEP, EST, ACME) or stored EAP credentials.
- No management of the VPN gateway, no scheduled key rotation, no per-device preshared key, no notification for a
  gateway that does not fetch its list (follow-up ticket), no change to the revocation path or its server use cases:
  Lock and Destroy act on a peer only through the read-time rule of decision 58 (ADR 0066).
- No sealing of the device key to the TPM; no move of the Fleet enroll secret or the repository credential into
  `secrets` (follow-up to residual risk RR-22).
- No declarative document, change set, staged rollout or revert for network profiles and the desktop policy.
- No desktop other than GNOME; no browser policy, firewall, USB kernel block or journald policy (policy catalog
  items for a later plan).
- No baseline check for desktop settings through Fleet (osquery cannot read dconf).

## 5. Affected files

| Path | Action | Purpose |
| --- | --- | --- |
| `pkg/bundle/bundle.go`, `pkg/policy/policy.go`, `pkg/protocol/types.go` | change | file fields, triggers, paths, sections, key, event |
| `pkg/secretbox/` | new | HPKE seal and open |
| `server/migrations/paddock/<next>_managed_file_triggers.sql`, `<next>_device_secrets_key.sql`, `<next>_config_secret.sql`, `<next>_network_profiles.sql`, `<next>_desktop_policy.sql` | new | §6.3 |
| `server/internal/domain/managedconfig/`, `declarative/`, `network/` (new), `desktop/` (new) | change/new | rules |
| `server/internal/app/managedconfig.go`, `configsecrets.go` (new), `networkprofiles.go` (new), `networkpeers.go` (new), `desktoppolicy.go` (new), `devicereports.go`, `devicehandover.go`, `devices.go` (quarantine resolved) | change/new | use cases |
| `server/internal/adapters/postgres/queries/network.sql` (new) and the generated code (`make gen`) | new | queries of decisions 49–54 |
| `agent/internal/agent/` (guard in the check-in loop), `agent/internal/uninstall/steps.go`, `agent/internal/diagnostics/` | change | §3.6a |
| `server/internal/compiler/` (`secrets.go`, `network.go`, `desktop.go` new; `compiler.go`, `v2.go`) | change | render, sealing cache, gates |
| `server/internal/transport/http/admin/handlers_network.go`, `handlers_secrets.go`, `handlers_desktop.go`, `handlers_managed.go` | new/change | handlers |
| `deploy/compose/scripts/openbao-configure.sh`, `deploy/bundle/` upgrade and check steps | change | Transit key and policies |
| `agent/internal/reconcile/file.go`, `managed.go`, `system.go`, `network.go` (new), `desktop.go` (new), `notice.go`, `fakesys/` | change/new | reconcilers, port |
| `agent/internal/apply/apply.go`, `agent/internal/agent/` (key creation, check-in field, WireGuard guard), `agent/internal/health/health.go`, `agent/internal/identity/` | change | wiring |
| `api/openapi/admin.yaml`, `api/openapi/device.yaml` | change | contracts |
| `server/web/src/views/Network.vue`, `ConfigSecrets.vue`, `DesktopPolicy.vue`; `components/ManagedFileForm.vue`, `DeviceGroupForm.vue`; `router.ts`; `locales/` | new/change | portal |
| `test/acceptance/file_triggers_test.go`, `config_secrets_test.go`, `network_profiles_test.go`, `desktop_policy_test.go` | new | gates |
| `test/system/config_test.go` (extend), `network_test.go`, `desktop_test.go`, `suites.txt` | new/change | VM gates |
| `docs/…`, `changelog.d/` | change | §3.10 |

MUST NOT be touched: `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `pkg/revocation/` and the server-side
revocation use cases (`server/internal/app/revocations.go`, `server/internal/domain/revocation/`, the
`revocation-issuer` role; decision 58 only reads `revocation_request`); the login notice
behaviour of `notice.go` (only `withSystemDB` is generalized); `bundle.Inventory.EnrollSecret` and
`bundle.SoftwareRepositoryAuth`; existing migrations.

## 6. Interfaces and data model

### 6.1 Bundle (additive, ADR 0013)

```go
// FileSpec gains
ContentBase64 string   `json:"content_base64,omitempty"`
Triggers      []string `json:"triggers,omitempty"`

type Secret struct {
	ID         string `json:"id"`         // config_secret.id
	Version    int64  `json:"version"`
	Enc        string `json:"enc"`        // standard base64, HPKE encapsulated key
	Ciphertext string `json:"ciphertext"` // standard base64
}
type Network struct {
	CACertificates []NetworkCA        `json:"ca_certificates,omitempty"` // sorted by ID
	WiFi           []NetworkWiFi      `json:"wifi,omitempty"`
	WireGuard      []NetworkWireGuard `json:"wireguard,omitempty"`
}
type NetworkCA struct{ ID, Name, PEM string }                         // json: id, name, pem
type NetworkWiFi struct {
	ID, Name, SSID string; Hidden, Autoconnect bool
	Security    string         `json:"security"`               // wpa_psk | wpa_eap
	PSKSecretID string         `json:"psk_secret_id,omitempty"`
	EAP         *NetworkEAP    `json:"eap,omitempty"`
}
type NetworkEAP struct {
	Method            string `json:"method"`                   // peap | ttls
	CACertificateID   string `json:"ca_certificate_id"`
	DomainSuffixMatch string `json:"domain_suffix_match"`
	AnonymousIdentity string `json:"anonymous_identity,omitempty"`
}
type NetworkWireGuard struct {
	ID, Name string; Autoconnect bool
	Address  string   `json:"address"`                        // "10.20.0.7/22"; "" while the server has no key of the device
	KeyEpoch int64    `json:"key_epoch"`                      // >= 1; a different epoch means a new device key
	DNS      []string `json:"dns,omitempty"`
	Peer     struct {
		PublicKey, Endpoint string; AllowedIPs []string
		PersistentKeepalive int    `json:"persistent_keepalive,omitempty"`
		PresharedKeySecretID string `json:"preshared_key_secret_id,omitempty"`
	} `json:"peer"`
}
type Desktop struct {
	IdleLockSeconds           int  `json:"idle_lock_seconds,omitempty"` // 60..3600; 0 = not set
	LockOnSuspend             bool `json:"lock_on_suspend,omitempty"`
	HideLockScreenNotifications bool `json:"hide_lock_screen_notifications,omitempty"`
	DisableAutomount          bool `json:"disable_automount,omitempty"`
	RemovableMediaReadOnly    bool `json:"removable_media_read_only,omitempty"`
	DisableLocation           bool `json:"disable_location,omitempty"`
	DisableTelemetry          bool `json:"disable_telemetry,omitempty"`
	HideUserList              bool `json:"hide_user_list,omitempty"`
}
// Fields written without a tag above use the lower snake case of their name as JSON name: id, name, pem, ssid,
// hidden, autoconnect, public_key, endpoint, allowed_ips.
// Bundle gains: Secrets []Secret `json:"secrets,omitempty"`; Network *Network `json:"network,omitempty"`;
//               Desktop *Desktop `json:"desktop,omitempty"`
// Apply order: hostname, time, file, [file triggers], network, systemd_unit, updates, software, desktop, login, sudo
//
// pkg/protocol (additive): health report field `network` = NetworkHealth{WireGuard []WireGuardKey `json:"wireguard"`};
// WireGuardKey{ProfileID string `json:"profile_id"`; PublicKey string `json:"public_key"`; KeyEpoch int64 `json:"key_epoch"`}
// Device events: network.profile_disabled{profile_id, reason, hold_seconds}, network.profile_enabled{profile_id, reason}
```

### 6.2 `pkg/secretbox`

```go
func GenerateKey() (private, public []byte, err error)                       // X25519, 32 bytes each
func Seal(public []byte, deviceID, secretID string, version int64, plaintext []byte) (enc, ciphertext []byte, err error)
func Open(private []byte, deviceID, secretID string, version int64, enc, ciphertext []byte) ([]byte, error)
var ErrOpen = errors.New("secret cannot be opened")   // every failure of Open, without detail
```

### 6.3 Migrations (forward-only; RLS `ENABLE` + `FORCE`; each new table registered in `offboarding_table`)

The two `ALTER TABLE` lines at the end name tables as the plan knows them (`device_status`, `device_handover`); a
different table name in the code for the same record is followed, a missing record is a stop condition (§11).

```sql
ALTER TABLE managed_file ADD COLUMN content_encoding text NOT NULL DEFAULT 'text'
  CHECK (content_encoding IN ('text','base64')), ADD COLUMN triggers text[] NOT NULL DEFAULT '{}';
ALTER TABLE device ADD COLUMN secrets_public_key bytea CHECK (octet_length(secrets_public_key) = 32),
  ADD COLUMN secrets_key_updated_at timestamptz;

CREATE TABLE config_secret (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organization(id),
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'), version bigint NOT NULL DEFAULT 1,
  ciphertext text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid, UNIQUE (organization_id, name)
);  -- grants: paddock_api SELECT/INSERT/UPDATE/DELETE; paddock_compiler SELECT
CREATE TABLE device_sealed_secret (
  device_id uuid NOT NULL, secret_id uuid NOT NULL REFERENCES config_secret(id) ON DELETE CASCADE,
  organization_id uuid NOT NULL, secret_version bigint NOT NULL, device_key_sha256 text NOT NULL,
  enc bytea NOT NULL, ciphertext bytea NOT NULL, PRIMARY KEY (device_id, secret_id),
  FOREIGN KEY (organization_id, device_id) REFERENCES device (organization_id, id) ON DELETE CASCADE
);  -- grants: paddock_compiler SELECT/INSERT/UPDATE/DELETE only

-- network_ca_certificate, network_wifi_profile, network_wireguard_profile: FOREIGN KEY (organization_id, device_group_id)
--   REFERENCES device_group (organization_id, id) ON DELETE RESTRICT (decision 25)
CREATE TABLE network_ca_certificate (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organization(id), device_group_id uuid,
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'), pem text NOT NULL,
  fingerprint_sha256 text NOT NULL, not_after timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid, UNIQUE NULLS NOT DISTINCT (organization_id, device_group_id, name)
);
CREATE TABLE network_wifi_profile (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organization(id), device_group_id uuid,
  name text NOT NULL, ssid text NOT NULL, hidden boolean NOT NULL DEFAULT false, autoconnect boolean NOT NULL DEFAULT true,
  security text NOT NULL CHECK (security IN ('wpa_psk','wpa_eap')),
  psk_secret_id uuid REFERENCES config_secret(id), eap jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid, UNIQUE NULLS NOT DISTINCT (organization_id, device_group_id, name)
);
CREATE TABLE network_wireguard_profile (
  id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organization(id), device_group_id uuid,
  name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'), address_pool cidr NOT NULL,
  dns text[] NOT NULL DEFAULT '{}', autoconnect boolean NOT NULL DEFAULT false,
  peer_public_key text NOT NULL, peer_endpoint text NOT NULL, peer_allowed_ips text[] NOT NULL,
  peer_persistent_keepalive int NOT NULL DEFAULT 0 CHECK (peer_persistent_keepalive BETWEEN 0 AND 600),
  preshared_key_secret_id uuid REFERENCES config_secret(id),
  exported_etag text, exported_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid, UNIQUE (organization_id, name)
);
CREATE TABLE network_wireguard_peer (
  profile_id uuid NOT NULL REFERENCES network_wireguard_profile(id) ON DELETE CASCADE, device_id uuid NOT NULL,
  organization_id uuid NOT NULL, address inet NOT NULL,
  public_key text, key_epoch bigint NOT NULL DEFAULT 1 CHECK (key_epoch >= 1),
  key_updated_at timestamptz, rotation_requested_at timestamptz,
  retired_public_keys text[] NOT NULL DEFAULT '{}', rejected_key_sha256 text,
  admin_revoked_at timestamptz, admin_revoked_by uuid, admin_revoked_reason text CHECK (char_length(admin_revoked_reason) <= 500),
  lock_cleared_at timestamptz,  -- set by reinstate; Lock/Destroy requests up to this time no longer block (decision 58)
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (profile_id, device_id), UNIQUE (profile_id, address), UNIQUE (profile_id, public_key),
  FOREIGN KEY (organization_id, device_id) REFERENCES device (organization_id, id) ON DELETE CASCADE
);  -- grants: paddock_api SELECT/UPDATE; paddock_worker SELECT/INSERT/UPDATE; paddock_compiler SELECT
GRANT SELECT (organization_id, device_id, action, status, requested_at) ON revocation_request TO paddock_compiler;  -- PDK-1187 (its compiler query needs it), decision 58;
  -- column grant only: never the envelope or the step-up data. Roles that already read the table (api, worker) keep their grants.
ALTER TABLE device_status ADD COLUMN network_state jsonb;                           -- PDK-1346
ALTER TABLE device_handover ADD COLUMN rotated_vpn_keys boolean NOT NULL DEFAULT false;  -- PDK-1345
CREATE TABLE organization_desktop_policy (
  organization_id uuid PRIMARY KEY REFERENCES organization(id), enabled boolean NOT NULL DEFAULT false,
  idle_lock_minutes int CHECK (idle_lock_minutes BETWEEN 1 AND 60),
  lock_on_suspend boolean NOT NULL DEFAULT true, hide_lock_screen_notifications boolean NOT NULL DEFAULT false,
  disable_automount boolean NOT NULL DEFAULT false, removable_media_read_only boolean NOT NULL DEFAULT false,
  disable_location boolean NOT NULL DEFAULT false, disable_telemetry boolean NOT NULL DEFAULT false,
  hide_user_list boolean NOT NULL DEFAULT false, updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid
);
-- device_group_desktop_policy: device_group_id PK + organization_id + the same columns, FK to device_group ON DELETE CASCADE
```

### 6.4 Admin API additions

```
POST/GET /api/v1/config-secrets; GET/PUT/DELETE /api/v1/config-secrets/{id}
  create {name, value(base64)} → 201 {id, name, version, updated_at}; PUT {value(base64)} → 200; never returns value
/api/v1/network/ca-certificates[/{id}], /network/wifi-profiles[/{id}], /network/wireguard-profiles[/{id}]
GET  /api/v1/network/wireguard-profiles/{id}/peers                      list contract (decision 52)
GET  /api/v1/network/wireguard-profiles/{id}/peers/export               200 text/plain + ETag | 304 (decision 51)
POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/revoke      {reason}     → 200 peer | 409 invalid_state
POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate               → 200 peer | 409 invalid_state (not revoked or blocked; Lock/Destroy open; Destroy confirmed)
POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/rotate-key  {immediate}  → 200 peer | 409 invalid_state
POST /api/v1/network/wireguard-profiles/{id}/rotate-keys                               → 200 {peers}
WireGuardProfile (detail) gains read-only peers_etag, exported_etag, exported_at, gateway_current
POST /api/v1/devices/{id}/hand-over gains rotate_vpn_keys (boolean, default true); the hand-over record gains rotated_vpn_keys
(the hand-over path is the existing one of plan M20; only the field is new)

Export body (exact; one block per effective peer, sorted by address, blocks separated by one empty line, LF line ends):
# Paddock WireGuard peers: <profile name> <profile id>
[Peer]
# <hostname> <device id>
PublicKey = <base64>
AllowedIPs = <address>/32
GET/PUT /api/v1/settings/desktop; PUT/DELETE /api/v1/device-groups/{id}/desktop-policy
ManagedFile gains content_encoding ("text"|"base64"), triggers [string]
```

Problem codes: `limit_reached` (409), `in_use` (409), `invalid_request` (422), `step_up_required` (403),
`not_found` (404; also across organizations). Audit codes (new): `config_secret.created`, `config_secret.rotated`,
`config_secret.deleted`, `network_profile.created`, `network_profile.updated`, `network_profile.deleted`,
`network_profile.peers_exported`, `network_profile.peer_added`, `network_profile.peer_revoked`,
`network_profile.peer_reinstated`, `network_profile.key_rotation_requested`, `device.wireguard_key_changed`,
`device.wireguard_key_rejected`, `device.secrets_key_changed`, `device.network_profile_disabled`,
`device.network_profile_enabled`,
`settings.desktop_changed`, `device_group.desktop_policy_changed`, `device_group.desktop_policy_removed`.
Device events (new): `network.profile_disabled`, `network.profile_enabled`. Compile warnings (new):
`agent_too_old`, `secrets_unsupported`, `address_pool_exhausted`. Problem code `invalid_state` (409) as used by the
existing device actions.

### 6.5 NetworkManager keyfiles (binding; `<…>` are values of the profile)

```ini
# Managed by Paddock. Do not edit: local changes are reverted.
[connection]
id=paddock-<name>
uuid=<uuid v5>
type=wifi                      # wireguard: type=wireguard, interface-name=wg-<first 8 hex of profile id>
autoconnect=<true|false>
[wifi]
ssid=<ssid>
hidden=<true|false>
[wifi-security]
key-mgmt=wpa-psk               # wpa_eap: key-mgmt=wpa-eap
psk=<opened secret>            # wpa_psk only
[802-1x]                       # wpa_eap only
eap=<peap|ttls>;
phase2-auth=mschapv2           # ttls: phase2-auth=pap
ca-cert=/usr/local/share/ca-certificates/paddock/net-<ca name>.crt
domain-suffix-match=<value>
anonymous-identity=<value>     # when set
password-flags=1               # the user's own credentials, kept in the user's keyring
[wireguard]                    # wireguard only
private-key=<device private key>
[wireguard-peer.<peer public key>]
endpoint=<host:port>
allowed-ips=<a;b;>
persistent-keepalive=<n>
preshared-key=<opened secret>  # when set, with preshared-key-flags=0
[ipv4]
method=auto                    # wireguard: method=manual, address1=<address>, dns=<a;b;>
[ipv6]
method=auto                    # wireguard: method=disabled
```

### 6.6 dconf files (binding)

```
/etc/dconf/profile/user (created when absent):
user-db:user
system-db:local

/etc/dconf/db/local.d/00-paddock (only the groups and keys whose setting is on):
[org/gnome/desktop/session]
idle-delay=uint32 <idle_lock_seconds>
[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
ubuntu-lock-on-suspend=true                       # lock_on_suspend
[org/gnome/desktop/notifications]
show-in-lock-screen=false                         # hide_lock_screen_notifications
[org/gnome/desktop/media-handling]
automount=false                                   # disable_automount (all three)
automount-open=false
autorun-never=true
[org/gnome/desktop/lockdown]
mount-removable-storage-devices-as-read-only=true # removable_media_read_only
[org/gnome/system/location]
enabled=false                                     # disable_location
[org/gnome/desktop/privacy]
report-technical-problems=false                   # disable_telemetry (both)
send-software-usage-stats=false

/etc/dconf/db/local.d/locks/00-paddock: one line "/<group path>/<key>" for every key written above.
/etc/dconf/db/gdm.d/91-paddock-desktop (hide_user_list):
[org/gnome/login-screen]
disable-user-list=true
```

`idle-delay`, `lock-enabled` and `lock-delay` are written when `idle_lock_seconds` is set.

## 7. Steps (tickets, in order)

| # | Ticket | Content | Depends on | Risk |
| --- | --- | --- | --- | --- |
| 1 | PDK-1183 | §3.1 file contract and server | — | high |
| 2 | PDK-1184 | §3.2 agent triggers | 1183 | high |
| 3 | PDK-1185 | §3.3 device encryption key (package `pkg/secretbox`) | — | high |
| 4 | PDK-1186 | §3.4 secrets store, OpenBao key, sealing cache | 1185 (ADR 0063 decision 3 approved 2026-12-10) | high |
| 5 | PDK-1187 | §3.5 network profiles server (CA, Wi-Fi, WireGuard profile, compiler section) | 1186 | high |
| 6 | PDK-1345 | §3.5a WireGuard peers: keys, list for the gateway, rotation, revocation, hand-over | 1187 | high |
| 7 | PDK-1188 | §3.6 network reconciler (CA, keyfiles, device key and epoch) | 1184 (CA trigger), 1187 | high |
| 8 | PDK-1346 | §3.6a WireGuard guard, events and attention, removal, diagnostics | 1188 | high |
| 9 | PDK-1189 | §3.7 desktop policy server | — | medium |
| 10 | PDK-1190 | §3.8 desktop reconciler | 1189 | medium |
| 11 | PDK-1191 | §3.9 portal | 1183, 1187, 1345, 1189 | medium |
| 12 | PDK-1192 | §3.10 gates and documents | all | high |

Chains: {1183 → 1184}, {1185 → 1186 → 1187 → (1345 ‖ 1188 → 1346)}, {1189 → 1190} are independent until 1188 and
1191. PDK-1183b, PDK-1184c and PDK-1346 each replace the attention function `paddock_attention_conditions()`: they
MUST merge one at a time, each rebased on the previous one's migration, and the last to land takes the next free
migration number (decision 78, Amendment 2026-12-15 b). Critical path: 1185 → 1186 → 1187 → 1188 → 1346 → 1192. PDK-1188 and PDK-1346 MUST reach a release together:
a WireGuard reconciler without the guard MUST NOT ship (PDK-1192's gate `TestNetworkGates` proves the guard).
Independent review: every ticket with risk high gets the external review; PDK-1185, PDK-1186, PDK-1345 and
PDK-1346 additionally a security review against the threat model of ADR 0066 and ADR 0063. No ticket touches the
revocation path; the two-person procedure (review by a second person and a test on real hardware) applies the
moment one would, and that is a stop condition (§11). Result and
check of each step are the acceptance criteria of its ticket; every step is verified with the Go tests of the
touched packages and the gate named in §8, and leaves `make lint test` green.

## 8. Tests and gates

- **Unit:** `ValidateTrigger` (every accepted and refused form, the three exceptions); `Classify` for the CA root
  and the new denied paths; trigger ordering, dedup, pending persistence, retry and failure attribution with
  `fakesys`; base64 hash; `secretbox` round trip, wrong device, wrong secret ID, wrong version, truncated input
  (all `ErrOpen`), plus a fuzz target on `Open`; keyfile rendering golden files for each profile kind; dconf
  rendering golden files for each setting and the profile merge; `desktop.Resolve` strictest-wins; address
  allocation (lowest free, first host address skipped, exhausted pool); every rule of decision 50 in order; the
  peer status precedence of decision 52; the guard as a state machine with `fakesys` and a fake clock (trigger,
  probe succeeded with holds 300/900/3600/3600, probe failed and the 60-minute bound, restart in a hold, a foreign
  connection never touched, one event per series); key creation on a missing file and on a different epoch; the
  export body and ETag golden file.
- **Integration:** sealing cache hit and miss (no new bundle version on an unchanged compile; a new one after a
  secret rotation or a device key change); compile warnings for old agents and missing keys; RLS: a second
  organization gets 404 on every new resource; `config_secret` value never readable through any query the api role
  can run in clear (the column holds Transit ciphertext); the effective list drops a device after each of: retire,
  uninstall recorded, quarantine, removal from the profile's group, administrator's revocation, and contains it
  again only with a new key after reinstatement and after a resolved quarantine; the Lock and Destroy table of
  decision 58 row by row (each status of each action, `self_lock` in every status, a request older than
  `lock_cleared_at`, reinstate refused while open and after a confirmed Destroy); the compiler role can select the
  five granted columns of `revocation_request` and is refused `envelope`; a retired key is rejected once
  with one event; concurrent first keys of two devices get two addresses; hand-over with and without
  `rotate_vpn_keys`.
- **Acceptance:** `file_triggers_test.go` (tier and step-up for triggers and base64; limits; CA validation; old
  agent omitted with a warning; devicesim receives the fields); `config_secrets_test.go` (write-only, rotation,
  `in_use`, audit without value, API token refused); `network_profiles_test.go` (validation including the
  default-route rule; the bundle carries a sealed secret that the devicesim opens with its key and no other device
  key opens); `wireguard_peers_test.go` (devicesim reports a key → peer and address, bundle carries the address;
  export `200` with ETag, `304` on `If-None-Match` without an audit event; an `org_auditor` API token can fetch the
  export and cannot call an action; revoke → the export shrinks and `gateway_current` turns false until the next
  fetch; a Lock request → the export shrinks before any approval or delivery, its cancellation → the peer is back,
  a confirmed Lock → out until *Reinstate*, then a new epoch; rotation with and without `immediate`; the role matrix of every action); `desktop_policy_test.go` (resolution, section rendering). Role-matrix and
  list-contract gates cover every new operation. The secret-scan gate stays green (test keys follow ADR 0027).
- **System (both VMs):** the managed-file gate in `test/system/config_test.go` extended: a file with `restart_unit` restarts a test unit exactly once
  per change; a CA file appears in `/etc/ssl/certs/ca-certificates.crt` and disappears when removed; a failed
  trigger is reported and retried. `TestNetworkGates` (suite `misc`): `nmcli connection show paddock-<name>`
  lists Wi-Fi and WireGuard profiles with the expected properties; the PSK in the keyfile equals the secret; the
  public key in the peer list is the public half of the key in the device's keyfile; a key rotation changes both
  and the old key is gone from the export; an administrator's revocation removes keyfile, key file and interface
  from the device; a Lock requested for the VM takes it out of the export in the same minute (the existing Lock
  gate is not changed: this case only reads the export around a Lock that a network-gate case requests and
  cancels before issuance); a WireGuard profile whose routes cover the server and whose endpoint is dead is taken down
  after three failed check-ins, the check-in recovers, the device is listed under attention, the connection is
  tried again after the first hold and the attention entry ends once the endpoint works; with the server stopped
  instead (tunnel healthy), the tunnel is brought up again after the failed probe, keeps its `autoconnect`, and no
  `network.profile_disabled` is reported; a connection the test created by hand is unchanged throughout;
  *Remove Paddock* leaves no `paddock-*` connection, no `net-*.crt` and no `/var/lib/paddock/network/`. The gate's
  WireGuard gateway is a `wg` interface on the test host that applies the export with `wg syncconf` (the reference
  script of `network-profiles.md`). `TestDesktopGates`: as a logged-in test user, `gsettings get
  org.gnome.desktop.session idle-delay` shows the value and `gsettings set` is refused for a locked key; removing
  the policy removes the lock.
- Wi-Fi association is not testable on VirtualBox; the lab checklist in `network-profiles.md` covers it.

## 9. Acceptance criteria

- **F-11-1** Given a managed CA file with `update_ca_certificates`, when it reaches a device, then the certificate is
  trusted system-wide and an operator sees the file as applied; when the trigger fails, the operator sees the file
  as failed with `trigger_failed`.
- **F-11-2** An operator who saves a file with a trigger gets 403; an administrator needs a step-up; an API token is
  refused.
- **F-12-1** Given a Wi-Fi profile with a passphrase secret, then the target device has the connection with the
  passphrase, the bundle object contains no readable passphrase, and no API response, audit event or log line
  contains it.
- **F-12-2** Given a WireGuard profile, then an administrator sees every device's public key, tunnel address and
  status, the organization's gateway can fetch the list with a read-only token, and the administrator sees whether
  the gateway has fetched the current list; the device's private key is in no API response, bundle, audit event,
  log line or diagnostics bundle.
- **F-12-3** Given a device that is retired, removed, quarantined, taken out of the profile's group, revoked by an
  administrator, or for which a Lock or Destroy was requested, then the next list the gateway fetches does not contain it, without any action on the device; given
  a device that is handed over, reinstated or released from quarantine, then its old key is never in the list again
  and the device connects with a new key. An auditor finds each of these changes in the audit trail.
- **F-12-4** Given a WireGuard profile that cuts a device off from its server, then the device takes that tunnel
  down by itself, keeps every other connection, checks in again and tries the tunnel again later; an operator sees
  the device under attention until the tunnel works; a user of the device keeps working throughout.
- **F-13-1** Given a desktop policy with a 10-minute idle lock, then a user of a target device cannot change the
  setting and the screen locks after 10 minutes of idle time; an operator sees `desktop` as applied on the device.
- **F-13-2** Given a device in two groups with 5 and 15 minutes, then 5 minutes applies.

## 10. Freedoms

Internal names; the exact `crypto/hpke` calls behind `secretbox`; query shapes; the form layout in the portal; the
German texts; how the agent keeps the counters of decisions 59–62; the help texts of the desktop settings.

## 11. Stop conditions

Stop and report when: `crypto/hpke` in the pinned toolchain lacks the suite of decision 15; the compiler has no
OpenBao client today and would need a new network path or dependency; NetworkManager on a test VM rewrites a Paddock
keyfile in a way that makes drift detection by content impossible, or keeps a WireGuard interface after its keyfile
was removed and reloaded; `ubuntu-lock-on-suspend` does not exist in a target release's schema (then the key is left
out for that release and the finding reported); a trigger would need an argument outside decision 11; the use case
that moves a device from `quarantined` to `active` is not one function, or the hand-over has no record to extend
(decision 55); the attention function cannot take a new kind without changing its measured plans (plan M17
amendments on the attention queries; then the kind is reported and the ticket waits for the architect); a change
would touch `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `pkg/revocation/` or a server-side revocation
use case; the status `cancelled` of a revocation request can be reached in another way than the requester's
withdrawal, or the compiler role cannot be given the column grant of §6.3; any new Go module, npm package or container image would be needed.

## 12. Risks and open points

- **Release fit.** The maintainer scheduled this plan for 0.1.0-alpha.13 as a whole (2026-12-08) and added
  WireGuard to the first cut (2026-12-10): 12 tickets, 9 of them high risk, a new key path in OpenBao and three VM
  gates. If the release runs late, the desktop chain (PDK-1189, PDK-1190) is independent and ships regardless; the
  WireGuard tickets (PDK-1345, PDK-1346 and the WireGuard parts of PDK-1187, PDK-1188, PDK-1191) are the part that
  can move as one block, because the compiler renders a WireGuard entry only when a profile exists.
- A trigger restarts the wrong service: sensitive tier, step-up, change set and revert.
- A lost device key (reinstall of the agent state) makes sealed secrets unreadable until the next compile: the new
  key arrives with the next check-in and triggers a recompile.
- Settled by the maintainer on 2026-12-08: the default idle lock is 10 minutes when the policy is switched on;
  `disable_telemetry` sets GNOME keys only (not apport or whoopsie).
- Settled by the maintainer on 2026-12-10: the compiler's decrypt capability (ADR 0063 decision 3) is approved;
  WireGuard is in the first cut.
- Settled by the maintainer on 2026-12-10 (decisions-alpha13 §2): Lock and Destroy end a VPN peer (decision 58);
  no scheduled key rotation; no notification for a gateway that does not fetch (follow-up ticket, cut by PDK-1192);
  a server reachable only through the managed tunnel is not supported, said in the runbook and in the form
  (decision 43).
- Decision 58 is fail closed: a rejected, failed or expired Lock keeps the VPN off until *Reinstate*. An
  administrator who requests a Lock by mistake cancels it; a second administrator who rejects a Destroy has to
  reinstate the peer as well. The runbook and the peer status say so.
- Decision 58 gives the compiler role read access to five columns of `revocation_request`. It is the only contact
  of this plan with the revocation data; the security review of PDK-1345 checks the grant and that no revocation
  code changed.
- A key change interrupts a device's tunnel for one check-in round plus the gateway's pull interval (ADR 0066
  option D2); the dialogs say so.
- A Paddock server that is reachable only through the managed tunnel is not supported (ADR 0066 decision 11); the
  runbook states it, nothing enforces it.
- Paddock sees that the gateway fetched a list, not that it applied it; the portal's wording says "fetched".
- A managed Wi-Fi profile with `autoconnect` can be preferred by NetworkManager over a user's own network; the
  agent never changes other connections, the user can switch by hand; no priority setting in this plan.
- The attention function is performance-sensitive (plan M17 amendments, decisions-alpha12 §27, §45): the new kind
  of decision 63 MUST come with the `EXPLAIN` evidence those amendments require, else stop (§11).
- Size after the 2026-12-10 revision: 12 tickets, 9 of them high risk; about 5 000–6 500 changed lines including
  tests; two more tickets and about 1 400 lines more than the draft of 2026-12-08, all from the WireGuard key
  management.

## Amendment 2026-12-15 (PDK-1183 review)

Trigger: external review 1 of PDK-1183, findings M2 (bundle size) and M3 (trigger units); revised the same day after
the independent review of this amendment (the cap of 4 MiB confirmed by the orchestrator). This amendment adds to
decisions 2, 3, 5 and 7 and to §7, §8, §11 and §12; it changes no earlier decision text. Decisions keep their
numbers; the new ones are 65–72.

### Bundle size: the numbers

The agent refuses a bundle envelope above **16 MiB = 16 777 216 bytes** (`agent/internal/agent/bundles.go::maxBundle`,
the same bound as `pkg/dsse.MaxEnvelopeSize`); the bound applies to the envelope bytes after HTTP decoding and is the
same in every released agent. The compiler bounds nothing today. Size factors, exact for the parts Paddock controls:

| Layer | Factor or size | Source |
| --- | --- | --- |
| base64 file content in the payload | 4/3 of the decoded bytes, plus 2 quote bytes per file | standard base64 has no character RFC 8785 (`pkg/canonicaljson`) escapes |
| text content in the payload | about 1.02 (newline, tab, `"` and `\` cost 2 bytes; other control characters 6) | RFC 8785 string escaping; non-ASCII stays UTF-8 |
| DSSE envelope | 4/3 of the payload plus at most 1 KiB (`payloadType`, key ID, one signature) | `pkg/dsse.Envelope.Encode` |
| base64 file content in the envelope | **16/9 ≈ 1.78** of the decoded bytes | product of the two base64 layers |

So the limits of decision 5 alone (32 × 512 KiB = 16 MiB decoded) give about 28.4 MiB of envelope. One max-size
file costs about 0.89 MiB of envelope, so about 18 max-size files reach 16 MiB, about 17 together with an ordinary
rest of the bundle.

Everything else in a bundle, at a realistic heavy maximum (payload bytes; estimates from the section limits in the
code on 2026-12-15 and the shapes of §6.1):

| Section | Heavy organization | Bound in the code |
| --- | --- | --- |
| header, agent settings, keys, revocation, DMS, inventory, updates, disk, reboot, watch, hostname | ≤ 16 KiB | fixed shapes, a few keys |
| text managed files | 800 KiB (100 files of 8 KiB) | 64 KiB each, **no count limit** |
| managed units | 10 KiB | name and two flags each |
| sudo | 100 KiB | `privilege.MaxCommands` 100 per profile |
| login | 20 KiB | lists of 50, texts of 2 000 characters |
| software | 500 KiB (200 entries, audiences, 10 repository keys) | 20 packages per entry, repository key ≤ 64 KiB |
| secrets (PDK-1186) | 280 KiB (50 secrets of 4 096 bytes, sealed) | 4 096 bytes per value |
| network (PDK-1187) | 60 KiB (20 CAs, 20 Wi-Fi, 10 WireGuard) | none per organization |
| desktop (PDK-1189) | < 1 KiB | closed set |
| **sum** | **about 1.8 MiB payload = 2.4 MiB envelope** | |

A typical organization is below 0.3 MiB of payload.

65. **Organization cap on base64 bytes (amends decision 5; ticket PDK-1183).** The sum of the decoded sizes of all
    managed files with `content_encoding = base64` of one organization MUST NOT exceed
    `managedconfig.MaxBase64BytesPerOrg = 4 << 20` (4 194 304 bytes). The per-file limit (512 KiB) and the count
    limit (32) of decision 5 stay. A write that would exceed the cap is refused with 409 `limit_reached` and the
    detail `the managed files with base64 content of an organization decode to at most 4 MiB in total`. The check
    MUST run on every write path that stores a base64 file or makes one larger: create, update (including a change
    from text to base64), declarative apply, a change request when it is executed, and the revert of a change set;
    it MUST run under the advisory lock that already serializes the count check (`LockBase64ManagedFiles`) and MUST
    count the stored rows except the one being written plus the new size of that one. The before-state of an open
    configuration rollout is not counted (decision 70 names the backstop). The decoded size is computed
    from the stored strict base64 in SQL: `octet_length(content) / 4 * 3 - (octet_length(content) -
    octet_length(rtrim(content, '=')))`. Reason: the cap contributes at most 16/9 × 4 MiB ≈ 7.11 MiB of envelope,
    which leaves 4.9 MiB of envelope (3.7 MiB of payload) below the threshold of decision 66 for everything else,
    twice the heavy estimate above. The orchestrator's direction of about 6 MiB was checked and not taken: 6 MiB
    contributes 10.67 MiB and leaves only 1.33 MiB of envelope below the threshold, which a heavy organization
    reaches.
66. **Compiler size guard (ticket PDK-1183b).** `compiler.MaxEnvelopeBytes = 12 << 20` (12 582 912 bytes), a
    margin of 4 MiB (25 %) below the agent's 16 MiB. The margin covers what the compiler cannot measure in a
    rendered payload: a second signature in a key rotation, future envelope fields, and the agent's memory peak
    (it holds envelope, payload and decoded files at once). For every bundle it is about to publish (content hash
    changed, or a forced re-publish) `render` computes after `bundle.Encode`
    `base64.StdEncoding.EncodedLen(len(payload)) + 1024`; when that bound exceeds `MaxEnvelopeBytes`, the bundle
    MUST NOT be signed or published: the device keeps its previous bundle (fail safe, design contract 8), and the
    compile records the compile warning `bundle_too_large` with params `{"bytes": <bound>, "limit": 12582912}`
    (decision 67 says how it is stored), the metric `bundles{result="too_large"}` and one `slog` warning line. The
    other warnings of the refused render are dropped: they describe a bundle no device holds.
    `publish` additionally MUST NOT commit an envelope whose length exceeds `MaxEnvelopeBytes` (defensive; counted
    as `failed`). The bound is a field of `compiler.Config` that defaults to `12 << 20` when zero, so tests can
    lower it; it MUST NOT be an environment variable.
67. **Interaction with the unchanged-hash skip.** The guard runs only after the content-hash comparison, on a
    bundle that would be published: an unchanged hash means the device already holds that bundle, which passed the
    guard when it was published. A refused bundle is not a render failure (`renderFailure`,
    `device.bundle_render_failed`): `render` returns it with `changed = false` and a marker `tooLarge` on
    `deviceWarnings`. For a marked device `recordDeviceWarnings` (at the device's current `bundle_seq`, as today)
    MUST NOT delete or replace the rows of the current bundle, which keeps the contract of `listCompileWarnings`
    ("a device whose bundle was blocked keeps those of its current bundle"); it writes only the one
    `bundle_too_large` row: when one exists it updates its `params` and keeps its `created_at`, else it inserts it.
    That row is outside the `maxDeviceWarnings` cap (it is never cut off), and the attention `since` is the moment
    the device first got a refused bundle in the current series. The migration of decision 68 grants
    `UPDATE (params) ON compile_warning TO paddock_compiler` for it. Every later compile of the device renders
    again (its content hash differs from the published one); the first compile whose bundle passes publishes it,
    and its warnings replace every row of the device, `bundle_too_large` included. No new audit code: the condition
    is state, not an action, and an audit event per compile would repeat at every recompile. A bundle published
    before PDK-1183b that already exceeds 16 MiB (text files allow it today) keeps its content hash and gets no
    `bundle_too_large` row; this is accepted (alpha, no upgrade obligation for such content): its devices check in
    without applying it, which the existing attention kind `config_behind` already lists after one hour.
68. **Attention kind `bundle_too_large` (ticket PDK-1183b; new kind, the only one).** One new branch of
    `paddock_attention_conditions()`:
    `SELECT 'bundle_too_large', d.id, d.hostname, w.created_at, coalesce(w.params ->> 'bytes', ''),
    'bundle_too_large:' || d.id::text FROM compile_warning w JOIN d ON d.id = w.device_id WHERE d.state = 'active'
    AND w.code = 'bundle_too_large'`. The migration MUST add the partial index
    `compile_warning_bundle_too_large ON compile_warning (organization_id, device_id) WHERE code = 'bundle_too_large'`,
    `GRANT SELECT ON compile_warning TO paddock_worker`, `GRANT UPDATE (params) ON compile_warning TO
    paddock_compiler` (decision 67) and extend the policy `tenant` on `compile_warning` to
    `paddock_api, paddock_compiler, paddock_worker` (the worker reads the attention function for findings and has
    no access to `compile_warning` today), and MUST replace the function with its newest body plus this branch and
    no other change. The attention kind becomes an attention finding through the existing findings worker (plan M9
    decisions 30–34); that is the operator alert. Performance rule (§12, plan M17 amendments, ADR 0055 amendment
    2026-12-09 (8)): `server/internal/platform/db/planning_test.go` MUST seed `planMarkedDevices` rows of this
    code in the large organization (and add `compile_warning` to `planSeeded`), the plan-boundedness tests MUST
    stay green, and the result document MUST contain the `EXPLAIN (ANALYZE)` of the function in the three
    statistics states. If the branch changes the measured plans, §11 applies (stop).
69. **Order with PDK-1346.** PDK-1346 adds the attention kind `network_profile_disabled` (decision 63) by replacing
    the same function. Whichever of PDK-1183b and PDK-1346 merges second MUST rebase its function body on the
    other's migration and keep both branches.
70. **Release and backstop.** PDK-1183 MAY merge with decision 65 alone: with the cap, base64 content in the current
    configuration cannot push a realistic bundle over the guard. The cap does not bound a device outside the wave
    of an open configuration rollout: it gets the before-state files plus the files written since
    (`compiler/rollout.go::overlay`), and an urgent write (`changesets.go`, `opts.Urgent`) can add base64 content
    while the rollout is open, so such a device can carry up to 2 × 4 MiB decoded (about 14.2 MiB of envelope).
    PDK-1183b is the stated backstop for that case: the guard refuses the bundle, the device keeps its previous
    one and the attention page shows it until the rollout completes or the content shrinks. Counting the
    before-state in the cap was rejected: the before-state is a snapshot inside the rollout, not rows of
    `managed_file`, so the cap check would have to parse it under the write lock on every base64 write, for a case
    that needs a large urgent write during an open rollout. PDK-1183b MUST ship in 0.1.0-alpha.13, because text managed files have no count limit
    and can exceed the agent's limit without base64 today (about 57 max-size text files fill the room decision 65
    leaves). `maxBundle` in the agent MUST NOT change: deployed agents keep 16 MiB, and a raise is an agent contract
    change that does not help them.

### Trigger units (amends decisions 2 and 3; ticket PDK-1183)

71. Decision 2 is narrowed: the unit of `reload_unit:` and `restart_unit:` MUST end in `.service` and MUST NOT start,
    compared lower-case, with any entry of the closed list `policy.triggerRefusedUnits`: `dbus` (the bus,
    `dbus-broker` and every `dbus-org.*` alias, among them `dbus-org.freedesktop.login1.service` = logind),
    `display-manager`, `gdm`, `lightdm`, `sddm`, `user@`, `user-runtime-dir@`, `getty@`, `autovt@`,
    `serial-getty@`, `container-getty@`, `console-getty`, `emergency`, `rescue`. The list as implemented in fix
    round 1 of PDK-1183 is confirmed with one change: `lightdm` and `sddm` are added (a restart of any display
    manager ends every graphical session; `gdm` is already refused by `ValidateUnit` and is listed for
    completeness of the trigger list). The three exceptions of decision 2 are checked before the list and stay. The
    list is closed: an addition needs an architect decision. `NetworkManager.service` and `polkit.service` are
    deliberately allowed: restarting them interrupts the network or pending authorizations briefly but ends no
    session, and a reload of their configuration is a stated use of triggers.
    **Threat model.** The list prevents accidents; it is not a security boundary. An administrator who may write a
    sensitive file can write `/etc/systemd/system/foo.service` with `ExecStart=systemctl restart gdm3` and trigger
    `restart_unit:foo.service`. The controls against a malicious or careless administrator are those of every
    sensitive file: the sensitive tier (`org_admin` only), step-up, four-eyes approval when the organization enables
    it, the change set with revert, and the audit trail. To keep the accident case closed for files as well,
    decision 3 is extended: `policy.deniedPrefixes` gains `/etc/systemd/system/` joined with every entry of the
    list (`/etc/systemd/system/dbus`, `…/display-manager`, `…/lightdm`, `…/sddm`, `…/user@`, `…/user-runtime-dir@`,
    `…/getty@`, `…/autovt@`, `…/serial-getty@`, `…/container-getty@`, `…/console-getty`, `…/emergency`,
    `…/rescue`; `…/gdm` is denied already), built from the one list in `pkg/policy` so the two cannot drift. A stored
    file that becomes denied is treated like the files denied by decision 3. Ticket PDK-1183.
72. **Managed units with the same names (ticket PDK-1377, maintenance lane).** Managed units have the same gap (stop
    or disable logind or the display manager through an alias). It is closed by PDK-1377, not in PDK-1183: the
    change narrows an existing contract shared with the agent and needs its own treatment of stored units (an agent
    with the stricter check must not receive them). `policy.ValidateUnit` itself MUST NOT change: it is also the
    check of watched units (`server/internal/app/watchedunits.go::validateWatchedUnits`,
    `agent/internal/reconcile/watch.go`, where one failing unit rejects the whole watch spec), and watching
    `display-manager.service` or `dbus.service` is legitimate read-only monitoring. PDK-1377 MUST add
    `policy.ValidateManagedUnit(name string) error` = `ValidateUnit` plus the list of decision 71 (the same slice,
    compared lower-case, without the `.service` rule) and use it for managed units only: server create, update and
    declarative apply (`managedconfig.go`, `declarative_exec.go`) and the agent's unit resource
    (`agent/internal/reconcile/unit.go`); `ValidateTrigger` keeps its own check. The compiler MUST leave a stored
    managed unit that fails `ValidateManagedUnit` out of the bundle with the compile warning `unit_refused` (params
    `{"unit": <name>}`). Release: PDK-1377 is in the maintenance lane; it SHOULD ship in 0.1.0-alpha.13 because it
    is the same session-ending administrator path as M3 and the change is small.

### Additions to §8, §11 and §12

- §8: PDK-1183 tests the cap at 4 MiB exactly (accepted) and 4 MiB + 1 byte (409) on create, update, declarative
  apply, change-request execution and the revert of a change set; PDK-1183b tests the guard with a lowered `Config.MaxEnvelopeBytes`
  (warning recorded, no bundle row, device keeps `bundle_seq` and the rows of its current bundle,
  `created_at` of `bundle_too_large` kept across two refused compiles; next compile below the bound publishes and clears the
  warning and the attention row) and the attention branch (`bundle_too_large` listed for the device on the attention
  page for every role that reads it today, cleared after a publish).
- §11: stop when a write path stores base64 content without passing the cap check; when the attention branch changes
  the measured plans; when the guard would need the agent or `pkg/dsse` to change.
- §12: a bundle refused by the guard leaves the device on its previous configuration until an administrator
  reduces it; the attention list and its finding are the signal. Repeated renders of a refused device cost one
  encode per compile; acceptable because decision 65 makes the state rare.

## Amendment 2026-12-15 b (PDK-1184 review)

Trigger: external review 1 of PDK-1184, stated deviations (c) and (d) and minor finding 2. Revised the same day
after the review of this amendment (#868) and the maintainer's three conditions relayed by the orchestrator: a
failing removal trigger is retried and not dropped by an unrelated change (condition accepted: retried until it
exits 0 or its path or trigger is named again), retries back off, a failing trigger is listed on the attention page,
and a later bundle that ships the file again ends the retry cleanly. This amendment replaces the text of decision
14, changes the "once" of decision 12 for removed files, adds to decision 42 and adds decisions 73–83; it changes no
other earlier decision. Agent work: PDK-1184 (fix round 1; stub PDK-1184a is folded into it). Server and portal work
for the attention kind: new ticket PDK-1184c. Form work: PDK-1191. ADR 0062 decision 4 ("pending triggers are …
retried at the next drift pass; a failed trigger fails the files that named it") stays true and is not amended:
this amendment bounds the frequency of the retry and ends it only for triggers nobody names any more.

### Decision 14, replaced

14. Removing **any** managed file below the CA root (`policy.CARoot`) makes `update_ca_certificates` pending like a
    change, whether or not the file named it (`reconcile.File.RemovalTriggers`, as implemented in PDK-1184). Reason:
    a withdrawn certificate MUST NOT stay trusted because the removed file did not name the trigger or because
    another CA file is still managed; an extra run of `update-ca-certificates` has no side effect. Creating or
    changing a CA file runs `update_ca_certificates` only when the file names it (F-11-1); the portal pre-selects it
    (decision 42 addition below).

### Exit condition, backoff and visibility of pending triggers (amends decision 12; PDK-1184)

73. **Named set.** In every pass that runs triggers (apply and drift, enforce mode), the *named set* is the union of
    (a) the triggers of every `file` resource of the bundle of this pass, read with `reconcile.File.Triggers(r)`
    (all file resources of the bundle, also those filtered out by the pass or failed in it), and (b) the triggers of
    every *removal record* (decision 74). A pending trigger outside the named set is *orphaned*. Binding
    consequences: a trigger named by two files stays pending while at least one of them is in the bundle and names
    it; a file that stays in the bundle but no longer names a trigger stops keeping it; a stale file that Paddock
    forgets without removing it (`left_modified_file`, denied path) keeps nothing. **Reload replaced by restart:** an
    orphaned `reload_unit:X` for which the named set holds `restart_unit:X` is not dropped but replaced in
    `PendingTriggers` by `restart_unit:X` (the owed reload is delivered by the restart, which decision 10 already
    prefers over a reload of the same unit).
74. **Removal records.** `reconcile.Managed` gains `Removed map[string][]string` (`removed_triggers` in
    `managed.json`, omitempty): removed file path → its removal triggers that have not exited 0 (sorted, no
    duplicates). `reconcile.File.Remove` MUST write the record and make the triggers pending in **one** save
    (`Managed.AddRemoval`), in both branches that make removal triggers pending today (file deleted by Paddock; file
    already deleted locally); a second removal of the same path merges the trigger lists. A record ends only so:
    (i) a trigger that exits 0 is removed from `PendingTriggers` and from every record; (ii) **named again** — at the
    start of the trigger pass, the record of path P is deleted when the bundle of the pass has the resource
    `file:P`, and a trigger t is removed from every record when a bundle file names t (from then on the named rule of
    decision 73 keeps or drops it); (iii) a trigger the policy refuses (tampered `managed.json`) is removed from
    pending and from every record; (iv) **unit absent** — a `reload_unit` or `restart_unit` trigger whose unit no
    longer exists counts as done (decision 82); (v) **retries exhausted** — a removal-record trigger outside the
    security set of decision 83 is dropped after its `TriggerRemovalMaxFailures`-th consecutive failure (decision
    83). A record without triggers is deleted. There is no expiry by time or by bundle version, and a trigger of the
    security set is never dropped by (iv) or (v): it ends only by (i)–(iii), so a withdrawn certificate is never left
    trusted by an unrelated change of the bundle or by a number of failures (decision 14).
75. **Backoff (persisted).** `reconcile.Managed` gains `Retry map[string]TriggerRetry` (`trigger_retry`, omitempty),
    keyed by pending trigger. After a failed run of a trigger: `Failures++`, `NextAttempt = now +
    min(apply.TriggerRetryBase × 2^(Failures−1), apply.TriggerRetryMax)` with `TriggerRetryBase = 5 * time.Minute`
    and `TriggerRetryMax = 24 * time.Hour` (constants in `agent/internal/apply/trigger.go`), i.e. 5, 10, 20, 40,
    80, 160, 320, 640, 1280 minutes, then every 24 h. Exit 0, drop or refusal deletes the entry. Which steps run: in
    an **apply pass** (`Applier.Apply`, a bundle arrived) every pending step runs regardless of `NextAttempt`; in a
    **drift pass** a step runs only when every trigger it covers has no entry or `NextAttempt <= now`.
    `Applier.TriggersPending()` is replaced by `Applier.TriggersDue() bool` (some pending trigger is due), which the
    drift loop (`agent/internal/agent/bundles.go::drift`) uses instead. The clock is injected with
    `Applier.WithClock(now func() time.Time) *Applier` (default `time.Now`; the agent passes `a.d.Now`). The entry
    survives an agent restart, so a restart does not reset the backoff. **Clock jumps:** `NextAttempt` is wall-clock
    time; a step also counts as due when `NextAttempt > now + TriggerRetryMax` (the clock went back), so no retry
    waits longer than 24 h because of a clock change. The backoff covers named triggers as well as removal records.
76. **When the drop happens.** At the start of `apply.Applier.runTriggers`, before the refused-trigger check and
    before `OrderTriggers`, in one save (`Managed.PruneTriggers`): first records end by rule (ii) of decision 74,
    then reloads are replaced (decision 73), then every orphaned pending trigger is removed from `PendingTriggers`
    and `Retry`. A dropped trigger is not run in this pass or any later pass. Report-only passes return before this
    point (decision 13) and change nothing in `managed.json`. Because the named set changes only with a new bundle,
    a drop happens in an apply pass, except for a pending trigger without any source (tampered or hand-edited
    `managed.json`), which a drift pass also drops.
77. **Reporting (replaces the "once" of decision 12 for removed files).** All through the existing per-resource
    outcomes of `bundle.applied` and `config.drift_corrected`; no new audit code, no new event type.
    - **Failure of a removal trigger:** in every pass, `file:P` reports `failed` with `trigger_failed: <trigger>` for
      every record of P that names a trigger that failed in this pass. Since an apply pass runs every pending step
      (decision 75), every apply report carries the failure while it persists, and the server keeps the row
      `failed` (it deletes only rows missing from a newer report). Failures of named triggers are reported as
      decision 12 says (every file resource of the bundle naming it).
    - **Success in a drift pass:** when a trigger exits 0 in a drift pass, every resource ID that reports
      `trigger_failed` for it (the file resources of the bundle naming it and `file:P` of every record that named it
      before rule (i) removed it) is added to `Report.ChangedIDs`, so the agent sends `config.drift_corrected` and the
      server sets those rows to `drift_corrected`. Without this a fixed trigger would stay `failed` on the server
      until the next bundle.
    - **Failure in a drift pass:** logged as today (`bundles.go::drift`), not sent; the row of the last apply pass
      stays `failed`, so the failure stays visible.
    - **Drop (orphaned trigger, decision 76):** an administrator caused it by taking the trigger or its file out of
      the configuration, so it is reported as information, not as a failure: a note `trigger_dropped: <t1>, <t2>`
      (sorted, joined by `", "`) on the outcome `file:P` of each file P whose trigger list in `managed.json` **at the
      start of the pass** (snapshot taken in `Applier.apply` before the first resource) named the dropped trigger,
      or whose removal record at the start of the pass held it (a path shipped again, decision 81), when that
      outcome is `applied`; an empty message becomes the note, a non-empty one gets `"; "` and the note
      appended; a note never changes the status, `Report.Errors` or `Report.Changed`. Every drop is also logged:
      `slog.WarnContext(ctx, "pending trigger dropped; no managed file names it", "trigger", t)`. The note is best
      effort: a drop without a source or in a drift pass is only logged, and the server keeps only the first 1024 bytes of a
      message (`configstatus_ingest.go::boundText`), so the message's beginning (`trigger_failed: …` or the
      resource's own message) always survives and a long note can lose its tail. A drop never removes a removal
      trigger (decision 74), so no withdrawn certificate is dropped silently.
78. **Attention (ticket PDK-1184c, server and portal; new kind, unavoidable).** No existing attention kind lists
    failed resources (`login_apply_failed` and `sudo_apply_failed` read `device_status.login_state`, not
    `device_resource_status`). One new branch of `paddock_attention_conditions()`:
    `SELECT 'trigger_failed', d.id, d.hostname, min(r.occurred_at), count(*)::text, 'trigger_failed:' || d.id::text
    FROM device_resource_status r JOIN d ON d.id = r.device_id WHERE d.state = 'active' AND r.status = 'failed' AND
    r.message LIKE 'trigger_failed:%' GROUP BY d.id, d.hostname` (detail: the number of the device's resources
    failing with a trigger; since: the oldest `occurred_at` among them, which every apply report upserts — so it is
    the **last reported** time, not the first failure; the OpenAPI `since` text for this kind MUST say "when the
    device last reported the failing trigger", and the portal shows it under that meaning). The migration MUST add the partial index
    `device_resource_status_trigger_failed ON device_resource_status (organization_id, device_id) WHERE status =
    'failed' AND message LIKE 'trigger_failed:%'` and MUST replace the function with its newest body plus this
    branch and no other change; `paddock_api` and `paddock_worker` already read `device_resource_status` under
    the policy `tenant` (migration 00090), so no grant changes. OpenAPI `AttentionKind` gains `trigger_failed`
    (additive) with the detail and since texts above; the portal gains `trigger_failed` in both locales (label
    "Change trigger failed" / "Änderungsauslöser fehlgeschlagen", action "Open device" like `config_behind`) with
    severity `warn`; the findings worker turns the kind into an attention finding like every kind (plan M9
    decisions 30–34). Performance rule as decision 68: `planning_test.go` seeds failed `trigger_failed` rows in the
    large organization, the plan-boundedness tests stay green, the result document contains `EXPLAIN (ANALYZE)` of
    the function in the three statistics states; if the branch changes the measured plans, §11 applies (stop).
    Order: decision 69 extends to PDK-1184c — PDK-1183b, PDK-1346 and PDK-1184c each replace the attention
    function, so they MUST merge one at a time; each rebases its function body on the migrations already merged,
    keeps every branch, and takes the next free migration number at that moment (the last to land renumbers its
    migration if needed). Unit-absent and retries-exhausted drops (decisions 82, 83) never leave a `failed` row,
    so they never produce an attention row. The row leaves the attention page when the
    trigger succeeds (decision 77, drift-corrected or the next apply report) or is dropped (next apply report).
79. **Delivery semantics: at least once.** A trigger runs at least once after each change that made it pending,
    unless decision 76 drops it before it ran because no file names it any more; a removal trigger is never dropped
    that way. Decisions 82 and 83 end a trigger only after it ran (and failed) at least once. It MAY run more than once: a stop of the agent after the command exited 0 and before `RemovePending`
    saved runs it again at the next pass; a stop after the trigger was made pending and before the file write runs
    it although the file did not change. Every trigger kind is idempotent (daemon-reload, rebuild of the CA store,
    dconf compile, reload, try-restart); a repeat costs at most one more reload or restart of the named service. The
    changelog fragment MUST say "an agent restart does not lose it; a trigger interrupted by a restart runs again",
    never "neither loses nor repeats it".
80. **Compatibility and A/B rollback.** `removed_triggers` and `trigger_retry` are additive in `managed.json`. After
    an A/B rollback the older agent ignores both and drops them at its next save; its pending triggers then follow
    the old rule of decision 12 (retried at every drift pass, no backoff, no exit condition) until the newer agent
    returns; that agent starts without records or backoff for the triggers still pending, so those are kept only
    while a bundle file names them. Accepted for alpha (agents roll back rarely, the CA rule of decision 14 does not
    depend on the record). A newer agent reading a file without the fields gets nil maps. No migration of
    `managed.json`, no bundle change.
81. **A later bundle that ships the file again** ends a failing removal trigger cleanly (rule (ii) of decision 74):
    the record of the path is deleted in the first pass of that bundle; if the file names the trigger, the trigger
    stays pending, runs in that apply pass and, on exit 0, leaves `PendingTriggers` and `Retry`; if it does not name
    it, it is dropped with the note of decision 77. No `file:P` failure remains in the report.
82. **Unit absent counts as done (maintainer §M18).** When a step `reload_unit:X` or `restart_unit:X` fails, the
    applier asks systemd once whether the unit exists: `reconcile.UnitAbsent(ctx, sys, unit) (bool, error)`,
    implemented with the existing `watchState` query (`systemctl show -p LoadState -p ActiveState -p SubState --
    <unit>`, fixed argv through `System.Systemctl`, under a context with `TriggerTimeout`; `systemctl` forks no
    long-running children, so the plain `command` path is acceptable). It returns true only when the answer is
    systemd's own `LoadState=not-found` (`WatchMissing`); a failed query, a non-zero exit, an incomplete answer or any
    other state (`loaded`, `masked`, `bad-setting`, `error`) returns false or an error and the step takes the normal
    failure path (decision 12, backoff of decision 75). When true, every trigger the step covers counts as done:
    it leaves `PendingTriggers`, `Retry` and every record in one save (`RemovePending`), no failure is attributed,
    no `Failed` is recorded, and in a drift pass the IDs that reported `trigger_failed` for it go into `ChangedIDs`
    as on success (decision 77). The report is the note path of decision 77 with the text `trigger_dropped:
    unit_absent: <t1>, <t2>`: on each file resource of the bundle that names a covered trigger and whose outcome is
    `applied`, and on `file:P` of each record that held it (an outcome `file:P` with status `applied` is added when
    the report has none). Applies to named triggers as well: a file whose unit is not installed is written, and the
    unit reads it when it appears. systemd answers `not-found` only after a daemon-reload: when a unit file is
    removed without `systemd_daemon_reload` pending in the same pass (decision 10 runs it before every unit
    trigger), `show` still reports the cached `loaded` state, the step takes the failure path, and a removal-record
    trigger ends by the cap of decision 83 instead. Logged as `slog.InfoContext(ctx, "unit trigger dropped; the unit does not exist",
    "trigger", t)`.
83. **Security set and retry cap (maintainer §M18).** Retries without a limit (backoff up to 24 h) apply to a
    removal record only for the closed set {`systemd_daemon_reload`, `update_ca_certificates`, `dconf_update`}
    (`apply.IsSecurityTrigger`); an addition needs an architect decision. Reasons: `update_ca_certificates` rebuilds the trust
    store (a withdrawn CA must not stay trusted); `dconf_update` compiles the database that enforces the desktop
    policy, including its lock files, so a removed or replaced setting or lock that is not compiled leaves the
    device out of its configured policy; `systemd_daemon_reload` loads unit files and drop-ins that carry `User=`,
    capabilities and sandboxing, so a removed drop-in that stays loaded keeps its permissions in force. The
    remaining kinds (`reload_unit`, `restart_unit`) act on one service: in a removal record they are dropped after
    `apply.TriggerRemovalMaxFailures = 10` consecutive failures counted from the removal: `Managed.AddRemoval` MUST
    reset `Retry[t].Failures` to 0 (and `NextAttempt` to zero) for every trigger it adds to a record, so failures
    collected while the trigger was still named do not count toward the cap (about 42 h of backed-off attempts), in the pass of
    the 10th failure, with the note `trigger_dropped: retries_exhausted: <t>` on `file:P` (outcome `applied`, added
    when absent) in an apply pass; in a drift pass the drop is logged and `file:P` goes into `ChangedIDs`, so the
    server row leaves `failed`. A **named** trigger (a bundle file names it) is not capped, whatever its kind: the
    failure stays on the file and on the attention page, and the administrator ends it by changing the file or its
    triggers; the backoff of decision 75 bounds the cost.

### Addition to decision 42 (PDK-1191)

42a. The managed-file form pre-selects `update_ca_certificates` in the trigger picker when the path lies below
     `/usr/local/share/ca-certificates/paddock/` (on create, and on edit when the path is changed into the CA root),
     and shows an inline warning alert while a file below the CA root has the trigger unselected: the certificate
     is written but not trusted until the trust store is rebuilt. The warning does not block saving.

### Interfaces (binding)

```go
// agent/internal/reconcile/managed.go — Managed gains:
//   Removed map[string][]string     `json:"removed_triggers,omitempty"` // path → removal triggers not yet exited 0
//   Retry   map[string]TriggerRetry `json:"trigger_retry,omitempty"`    // pending trigger → backoff

// TriggerRetry is the backoff of a pending trigger that failed (plan M22 decision 75).
type TriggerRetry struct {
	Failures    int       `json:"failures"`
	NextAttempt time.Time `json:"next_attempt"`
}

// AddRemoval makes triggers pending and records them for path, merged with an existing record, in one save; it
// returns the triggers that were not pending before (for the rollback of a failed deletion).
func (m *Managed) AddRemoval(path string, triggers []string) ([]string, error)

// PruneTriggers applies decision 76 in one save: it ends the records of the paths in bundlePaths and removes from
// every record the triggers in named, replaces orphaned reloads whose unit has a named restart, and removes every
// remaining orphan from PendingTriggers and Retry. It returns the dropped triggers, sorted.
func (m *Managed) PruneTriggers(named []string, bundlePaths []string) (dropped []string, err error)

// Failed records a failed run of t at now with the backoff of decision 75 and saves.
func (m *Managed) Failed(t string, now time.Time, base, max time.Duration) error

// RemovePending (existing) additionally removes the triggers from every record and from Retry, deleting empty
// records, in the same save.

// agent/internal/apply/trigger.go
const (
	TriggerRetryBase           = 5 * time.Minute
	TriggerRetryMax            = 24 * time.Hour
	TriggerRemovalMaxFailures  = 10
)

// IsSecurityTrigger reports whether t is in the closed set of decision 83 (policy.TriggerSystemdDaemonReload,
// policy.TriggerUpdateCACertificates, policy.TriggerDconfUpdate): unlimited retries in a removal record.
// A function with a switch, not a package variable (no global variables).
func IsSecurityTrigger(t string) bool

// agent/internal/reconcile/trigger.go
// UnitAbsent reports whether systemd answers LoadState=not-found for unit (decision 82), via watchState.
func UnitAbsent(ctx context.Context, sys System, unit string) (bool, error)

// agent/internal/apply/apply.go
func (a *Applier) WithClock(now func() time.Time) *Applier
func (a *Applier) TriggersDue() bool // replaces TriggersPending
func (a *Applier) runTriggers(ctx context.Context, b *bundle.Bundle, rep *Report, before triggerSnapshot, applyPass bool)

// triggerSnapshot (unexported) holds Files map[string][]string (Managed.Triggers) and Removed map[string][]string.
// before = maps.Clone of Managed.Triggers and of Managed.Removed, taken in Applier.apply before the first resource;
// applyPass = the removeStale argument of Applier.apply.
```

`File.Remove(path string) error` keeps its signature. A failed deletion in `File.Remove` MUST roll back with
`RemovePending(added...)` as today and MUST restore the previous record of the path (none, or the one it merged
into), in the same save.

### Additions to §8, §9, §11 and §12

- §8 (PDK-1184, `fakesys`, `agent/internal/apply/trigger_test.go`, `reconcile/trigger_test.go`,
  `agent/bundles_test.go`):
  1. A file stays in the bundle and its list changes from `[restart_unit:a.service]` to `[]` while
     `restart_unit:a.service` is pending: nothing runs, `managed.json` holds neither the trigger nor a retry entry,
     the file's outcome is `applied` with message `trigger_dropped: restart_unit:a.service`.
  2. Two files name `dconf_update`; one leaves the bundle and the trigger fails: it stays pending, the remaining
     file reports `trigger_failed: dconf_update`.
  3. A pending `reload_unit:a.service` whose file now names `restart_unit:a.service` only: `systemctl try-restart
     a.service` runs, no reload, nothing reported as dropped.
  4. A CA file that does not name `update_ca_certificates` is removed (bundle v2) and `update-ca-certificates`
     fails: `file:<path>` reports `failed` with `trigger_failed: update_ca_certificates`; a drift pass before
     `NextAttempt` runs nothing; a drift pass after it runs it (fake clock); an apply pass of an **unrelated** bundle
     v3 (no file at that path) runs it again and reports `file:<path>` `failed` again; the record survives all of
     it; from the 10th failure on `NextAttempt − now` is 24 h.
  5. Same start as 4, then a drift pass in which it exits 0: `managed.json` holds no pending trigger, record or retry
     entry, and the drift report's `ChangedIDs` contains `file:<path>`.
  6. **Condition 3:** same start as 4, then bundle v4 ships the CA file at the same path naming
     `update_ca_certificates` and the command succeeds: it runs exactly once in that apply pass, the report holds
     exactly one outcome `file:<path>` with status `applied` and an empty message, `managed.json` holds no pending
     trigger, record or retry entry. Variant: v4 ships the file without the trigger → nothing runs, the outcome is
     `applied` with `trigger_dropped: update_ca_certificates`, `managed.json` clean.
  7. Stop between removal and trigger pass (simulated: `managed.json` with record and pending trigger, loaded by a new
     applier): the next pass runs the trigger, also when it is a drift pass.
  8. Backoff survives a restart: a `trigger_retry` entry with `NextAttempt` in the future, loaded by a new applier,
     makes a drift pass run nothing and `TriggersDue()` false.
  9. A pending trigger without any source: dropped, not run, logged, no report outcome. Report-only pass with
     orphans and records: `managed.json` byte-identical afterwards.
  10. `Managed` round trip of `removed_triggers` and `trigger_retry`; a `managed.json` without them loads.
  11. **Unit removed with its file:** a unit file naming `restart_unit:foo.service` leaves the bundle together with
      the unit; `systemctl try-restart foo.service` exits 5 and `systemctl show` answers `LoadState=not-found`:
      nothing is retried (no pending trigger, no record, no retry entry in `managed.json`), the report holds
      `file:<path>` `applied` with `trigger_dropped: unit_absent: restart_unit:foo.service` and no `trigger_failed`
      outcome (so no attention row). The fixture removes the unit file with `systemd_daemon_reload` in the same pass
      (systemd answers `not-found` only after a daemon-reload); without it the fake `show` answers the cached
      `loaded` and the trigger takes the failure path, ending by the cap of test 12. Variants: `show` answers `LoadState=loaded` or fails → normal failure path,
      trigger stays pending with a retry entry. A named `restart_unit:bar.service` whose unit does not exist →
      file outcome `applied` with the unit_absent note.
  12. Retry cap: a removal-record `restart_unit` of an existing unit failing 10 times is dropped with
      `retries_exhausted`; a removal-record `update_ca_certificates` failing 12 times stays pending with
      `NextAttempt − now` = 24 h; a named `restart_unit` failing 12 times stays pending. Variant: a named
      `restart_unit:X` with 9 failures whose file is then removed has `Failures = 0` after `AddRemoval` and is
      dropped only after 10 further failures.
  13. Clock jump: a retry entry with `NextAttempt` = now + 30 days makes the step due in a drift pass.
- §8 (PDK-1184c): the attention branch lists a device with a `failed` `trigger_failed: …` row and not one with a
  `failed` row of another message or an `applied` row; the row leaves the list after a `drift_corrected` upsert and
  after a report without it; planning tests and `EXPLAIN` as decision 78.
- §9: **F-11-3** Given a change trigger that keeps failing on a device, then an operator sees the device on the
  attention page and the failing file in its apply status until the trigger succeeds, is taken out of the
  configuration, its unit no longer exists, or (for a removed file's service trigger) ten attempts failed; the device
  keeps working, and at most the named service is reloaded or restarted again at each retry, no more often than the
  backoff allows. Given a trigger or its file is taken out of the configuration, or its unit was removed, then the
  device stops running it; an operator usually sees `trigger_dropped` in the device's apply status (a drop without a
  source or in a drift pass is only in the device log). Given a removed CA file, dconf file or unit drop-in, then the
  device keeps retrying the trust store rebuild, dconf compile or daemon-reload until it succeeds or the file is
  shipped again.
- §11: stop when a removal trigger could be dropped other than by decision 74 (i)–(v), or a trigger of the security
  set by (iv) or (v); when unit absence would need another query than `watchState`; when the drop report would
  need a new audit code, event type or server change outside PDK-1184c; when `managed.json` would need a field
  beyond `removed_triggers` and `trigger_retry`; when the attention branch changes the measured plans.
- §12: residual of the retry rules (maintainer §M18, no general cap): a service trigger of a removed file ends when
  its unit is gone (decision 82) or after 10 failures (decision 83); a trigger of the security set of a removed file
  that can never succeed is retried every 24 h for as long as nobody names it or its path again, and the device stays
  on the attention page — accepted, because dropping it could leave a withdrawn certificate trusted, an old dconf
  lock state or a loaded drop-in in force; the administrator ends it by fixing the device or shipping the path
  again. A named trigger that keeps failing is retried every 24 h at most and stays on the attention page until the
  administrator changes the file. **Backoff delay after a fix:** the backoff covers named triggers too and survives
  an agent restart, so after a device is fixed locally a failing trigger may wait up to 24 h for its next drift-pass
  attempt; the next bundle (any apply pass) runs it at once. Accepted: the failure stays visible meanwhile. A trigger whose first failure happens
  in a drift pass (agent restart between removal and trigger pass) is visible only after the next apply report.

## Amendment 2026-12-15 c (attention entry for bundles held for secrets)

Trigger: main §M21/§M22. A device whose network profile secret (Wi-Fi or WireGuard) cannot be sealed keeps its current
bundle under the `hold` policy of PDK-1186 (compile warning `secrets_held` with the resource and a reason code, no
publish, no retry loop; PDK-1187 addendum). The maintainer requires an attention entry for such devices. Decisions
continue after Amendment 2026-12-15 b (decisions 73–83 and 42a); this amendment adds 84–86 and changes no earlier text.

84. **Where (ticket PDK-1184c).** The attention entry is a second new branch in PDK-1184c's migration, next to
    `trigger_failed`. Options weighed:
    (a) extend PDK-1183b (#873), as a generalized kind `bundle_held` or a second branch: rejected; #873 is approved
    with its OpenAPI kind, locales, tests and `EXPLAIN` evidence, and a rename or a branch would reopen its review
    for a code that PDK-1186/PDK-1187 define, coupling a merged-next PR to two unmerged ones;
    (b) PDK-1184c: chosen; it is not started, it replaces the attention function anyway and is next in the expected
    merge order PDK-1183b → PDK-1184c → PDK-1346 (decision 78: one at a time), so one more branch costs no extra function
    replacement and no extra `EXPLAIN` round, and the grants it needs on `compile_warning` already come with
    PDK-1183b's migration;
    (c) a separate ticket: rejected; a fourth replacement of the function and a fourth `EXPLAIN` round in the same
    release.
    PDK-1184c MUST ship in 0.1.0-alpha.13 (PDK-1187's addendum allows the entry to come with PDK-1184c).
85. **Kind and branch.** (The kind and warning are renamed `secrets_carried` and their meaning changed by decision 91,
    Amendment d; the branch below applies with that name and the index is `compile_warning_secrets_carried … WHERE code =
    'secrets_carried'`.) A separate kind `secrets_held`, not a generalization of `bundle_too_large`: the remedy
    differs (a device key or OpenBao problem, not content size), so the portal text and the finding differ. The
    device is listed once, however many resources are held:
    `SELECT 'secrets_held', d.id, d.hostname, h.since, h.held::text, 'secrets_held:' || d.id::text
    FROM (SELECT device_id, min(created_at) AS since, count(*) AS held FROM compile_warning
          WHERE code = 'secrets_held' GROUP BY device_id) h
    JOIN d ON d.id = h.device_id WHERE d.state = 'active'`;
    detail = number of held resources, `since` = the first hold of the current series. The migration adds the
    partial index `compile_warning_secrets_held ON compile_warning (organization_id, device_id) WHERE code =
    'secrets_held'` and no grant. The §12 rule applies unchanged: `planning_test.go` seeds `planMarkedDevices`
    rows of this code in the large organization, the plan-boundedness tests stay green, and the result document
    carries `EXPLAIN (ANALYZE)` in the three statistics states for the function with both new branches. OpenAPI
    `AttentionKind` += `secrets_held` (`since`: "when the configuration of the device was first held because a
    secret could not be sealed for it"), locale keys en/de, severity `warn`, action "Open device".
86. **How `secrets_held` is stored (replaced by decisions 87–93, Amendment d; kept for the record) (ticket that records it: PDK-1187, with PDK-1186's hold policy).** A held render is a
    "device keeps its current bundle" outcome like decision 67: the compiler MUST NOT replace the rows of the
    current bundle, and writes only the `secrets_held` rows of that render, one per held resource with params
    `{"resource": <resource id>, "reason": <reason code>}`. For each it updates `params` of the existing row with the
    same device, code and `params ->> 'resource'` (keeping `created_at`), else inserts it; `secrets_held` rows of
    resources this render no longer holds are deleted in the same write. These rows are outside the
    `maxDeviceWarnings` cap, like `bundle_too_large`. The generalization of PDK-1183b's `recordTooLarge` to a held
    path for both codes is the expected implementation. The hold is decided before the size guard of decision 66:
    a held render is not encoded and never records `bundle_too_large`. The first publish after the cause is fixed
    replaces every row of the device and ends the attention entry. The same-seq race of PDK-923 applies to these
    rows as to `bundle_too_large`; its fix MUST cover both codes.

## Amendment 2026-12-15 d (carry forward instead of holding the bundle)

Trigger: PDK-1186 review 2, finding 3; main §M23. The `hold` policy of PDK-1186 freezes the device's whole bundle when
a network profile's secret cannot be sealed for it, so login suspension, sudo removals, the DMS and the time ticket stop
reaching the device too. That is not acceptable. This amendment replaces the whole-bundle hold with a per-resource
rule: a resource the device already has is carried forward in its last published form, one it does not have is left
out. Decisions 87–93; decision 86 is replaced and decision 85 renamed.

87. **No whole-bundle hold.** `secretUse.hold` and the `held` branch of `render` are removed. A compile MUST NEVER
    withhold a device's bundle because a secret cannot be sealed. A resource whose secrets cannot be sealed, for a
    permanent per-device reason that may be carried — `secrets_key_invalid`, `secrets_unavailable` (after the
    transient/permanent rules of PDK-1186 review 2 finding 1), and `secrets_unsupported` **only** when the device has
    no stored key while its agent is at or above `secretsAgent` — is handled per resource as below. Two reasons are
    **never** carried and always drop the resource with their warning, even when a copy row exists:
    `secrets_truncated` (carrying it would exceed `bundle.MaxSecrets`, which the agent's `Verify` refuses, freezing
    the whole bundle again) and `secrets_unsupported` caused by an agent older than `secretsAgent` (decision 23; an A/B
    rollback to an older agent must get no `network` resource that names a secret).
    **Secret budget.** `bundle.MaxSecrets` (256) applies to the union of carried and fresh uses. Uses are taken in
    this order, each group in resource ID order: carried uses first, then fresh uses whose resource is in the copy
    rows, then the other fresh uses. A use whose secrets do not fit is dropped with `secrets_truncated`. Carried
    uses always fit, because they are a subset of the last published bundle, which had at most 256 secrets; the
    rule still applies to them.
    - (a) **not carried by the device:** when the device's last published bundle does not contain a resource with
      that ID, the resource is left out with the warning of its reason (the existing drop). Nothing is removed from
      the device, because it never had it. An agent older than `secretsAgent` is always in this case: its bundles never
      carried a network section.
    - (b) **carried by the device:** when the last published bundle contains a resource with that ID, the new bundle
      contains that resource **exactly as last published**, together with the sealed secrets it references as last
      published (decision 89). It gets the warning `secrets_carried` `{"resource_id", "reason"}`. Every other
      resource and section of the bundle is rendered and published normally.
    A transient failure still fails the round, and every device keeps its bundle (PDK-1186 review 2, finding 1).
88. **When carrying applies: still targeted.** A resource is carried only when the current render of the
    device still contains a resource with the **same resource ID**, that is, the profile still exists and still
    targets the device under the current rules (audience or group resolution; for WireGuard, decision 29: the peer
    is not revoked and the device is not blocked by a Lock or Destroy). Main §M23 point 1 ("unchanged in intent") is
    satisfied by this assignment test. **Resolution switch (Wi-Fi and CA, resolved like managed files, decision
    25):** when a device-group profile with the same name takes over from the profile a device has, the resource ID
    changes. When the new resource cannot be sealed for a carryable reason while the old resource is in the copy
    rows, and the old profile still exists and its audience still contains the device, the old resource is carried
    (warning `secrets_carried` with the old resource ID). The new one is left out with its warning until it can be
    sealed; the first compile that can seal the new one publishes it in place of the old one. Otherwise the device would lose a
    working network and gain none. A profile that was deleted, or that no
    longer targets the device, is absent from the render and therefore removed, never carried. A changed content
    of a still-targeted profile (SSID, security, EAP settings, endpoint, peer, allowed IPs, DNS, key epoch,
    address) does **not** stop the carry: the device keeps the **old** version until the cause is fixed.
    Reason: removing a network the device may be using to reach the server can cut it off (design contract
    point 8), while an outdated profile at worst fails to connect to a network that moved. The new version arrives
    with the first compile that can seal it. **Accepted:** an edit that tightens security (a new CA, a stricter
    domain match, narrower allowed IPs) also waits until sealing works for that device; the attention entry of
    decision 91 shows every device still on an older version. An administrator who must end the old version at
    once deletes the profile or takes the device out of its audience, which removes it.
89. **Where the previous version comes from: a stored copy (ticket PDK-1186, fix round 4).** The compiler does not
    read bundles back from the object store (its `Store` has no read, and reading would make object-store
    integrity part of what the compiler signs). New organization table `device_published_secret_use`:
    ```sql
    CREATE TABLE device_published_secret_use (
      organization_id uuid NOT NULL,
      device_id uuid NOT NULL,
      resource_id text NOT NULL,          -- the secretUse resource ID, e.g. "network:wifi:<profile id>"
      spec jsonb NOT NULL,                -- the resource exactly as in the published bundle; secret IDs only, never a value
      secret_ids uuid[] NOT NULL,
      PRIMARY KEY (device_id, resource_id),
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
    );
    CREATE INDEX device_published_secret_use_org_device_idx ON device_published_secret_use (organization_id, device_id);
    -- ENABLE + FORCE ROW LEVEL SECURITY; policy tenant TO paddock_compiler, paddock_api on current_setting('paddock.org_id')::uuid;
    -- GRANT SELECT, INSERT, UPDATE, DELETE TO paddock_compiler; GRANT SELECT TO paddock_api (decision 89a); offboarding_table delete_order 688 (< 690 device; 686 is network_wireguard_peer, 687 device_sealed_secret).
    ```
    In the transaction that commits a bundle (where `recordSealed` runs), the compiler replaces the device's rows
    with one row per resource of that bundle that names a secret, carried ones included (upsert, then delete the
    rest). `readInputs` reads the rows of the compile targets in bulk, like the sealed rows. The sealed values come
    from `device_sealed_secret`. Its rows are, by decision 21, exactly the sealed secrets of the device's latest
    bundle, since they are written and pruned in the bundle's transaction. **Exception to decision 21:**
    `recordSealed` keeps (puts into `keep`) the row of every secret a carried resource references, even when its
    `secret_version` or `device_key_sha256` no longer matches; `sealOne` already never reuses such a row for a fresh
    seal. When a secret is needed both by a carried resource and by a resource sealed freshly in the same compile,
    the fresh value replaces the row and the bundle's single `secrets` entry for that ID, and both resources use it.
    If a carried resource's copy or one of its sealed rows is missing, the resource is dropped with the reason
    (case a). Bounds and cleanup: one row per device and resource and one sealed row per device and secret (the
    primary keys); the first publish that seals the resource freshly overwrites both, and removing the profile
    deletes both in that publish's transaction. No flag column is needed: a carried row is the stored copy of a
    resource the compile did not render freshly.
    **Referenced CA certificates (Wi-Fi with `wpa_eap`).** The `spec` of a Wi-Fi resource also stores the
    `NetworkCA` entry its `eap.ca_certificate_id` named in that published bundle (field `ca` in the copy, about
    2 KiB). When a carried Wi-Fi entry names a CA ID that the fresh render does not contain (the CA was replaced by
    resolution or no longer targets the device), the stored CA entry is carried with it. If the fresh render
    contains the CA ID, the fresh entry is used (one entry per ID). This keeps the trust the device already had; it
    adds none. PDK-1187 additionally refuses to delete a CA certificate (409 `in_use`) while a Wi-Fi profile references
    it **or** while any `device_published_secret_use` row of the organization names it (`spec -> 'ca' ->> 'id'`),
    as decision 89a does for secrets, so a carried CA cannot outlive its deletion. Agent defence (PDK-1188): a Wi-Fi entry whose `eap.ca_certificate_id` is missing from the bundle is
    reported `failed`, and that profile's existing files are kept, never rewritten without the CA.
89a. **Deleting a carried secret.** Decision 20 is extended: deleting a configuration secret returns 409 `in_use`
    also while any `device_published_secret_use.secret_ids` of the organization contains it. Otherwise the cascade
    would remove the sealed row and the carried profile would be dropped, which can cut a device off. The rows
    follow the devices' published bundles, so the delete succeeds after the last device was compiled without it.
    Ticket PDK-1186.
90. **Security boundaries unchanged.** Carrying never adds a resource that the current render excludes. Revocation,
    Lock and Destroy (decision 58), quarantine and the revocation path are untouched. VPN access is decided on the
    server side through the gateway's peer list (ADR 0066), which drops revoked, blocked and retired devices whatever
    profile the device holds, so a carried WireGuard profile cannot grant access. A key the device reports for a
    carried profile with an outdated epoch, or a retired key, is refused by decision 50 rules 5 (`wrong_epoch`) and 6
    (`retired_key`), so a carried key never re-enters the peer list. A carried profile keeps its old key epoch: a rotation requested meanwhile takes effect once the device can be compiled freshly, and the tunnel may be
    down until then. That is acceptable because Paddock's server must be reachable without the tunnel (ADR 0066
    decision 11).
91. **Warning and attention (amends decisions 84–85; ticket PDK-1184c).** The compile warning and the attention kind
    are named `secrets_carried`, not `secrets_held`: the device runs an older version of the profile while
    everything else is current. The branch of decision 85 applies with that code; detail = number of carried
    resources; OpenAPI `since`: "when the device first got an older version of a network profile because its secret
    could not be sealed". `secrets_carried` rows are written on the normal publish path (decision 87 publishes), so
    decision 67's "keep the current bundle's rows" path does not apply to them. Two rules carry over from decision
    86. First, the rows are outside the `maxDeviceWarnings` cap. Second, `recordDeviceWarnings` keeps the
    `created_at` of an existing `secrets_carried` row with the same `params ->> 'resource_id'` when it replaces the
    device's rows, so `since` is the start of the carry. PDK-923's ordering fix covers this path like every
    other.
92. **Interactions.** Size guard (decision 66): a carried resource is part of the bundle and is measured like any
    other; a refused bundle takes the `bundle_too_large` path and the copy rows stay those of the published bundle.
    Unchanged-hash skip: a compile whose only difference is a still-failing seal renders the same content as the
    published bundle, so nothing is republished. Rollouts: network profiles are not rollout-able (decision 30), and
    the stored copy is always that of the device's latest published bundle. Agent (ticket PDK-1188): when
    `secretbox.Open` fails for a network entry, the reconciler MUST leave that profile's existing keyfile and
    certificate untouched and report the resource `failed`. It MUST NOT remove or rewrite them; this covers a
    carried secret sealed to a key the device no longer has. The same holds for a Wi-Fi entry whose CA is missing
    from the bundle (decision 89).
93. **Ownership.** PDK-1186 fix round 4 implements decisions 87 (including the budget and the never-carried
    reasons), 89 (migration, read, write, the decision 21 exception), 89a, the warning code `secrets_carried` and the warning rules of decision 91. It tests them with a
    test-only `secretUse` that carries, because no section names a secret yet. `secretUse` replaces `hold bool` with
    `carry func(prev json.RawMessage) error`, which puts the stored spec in place of the freshly rendered
    resource. PDK-1187 makes every Wi-Fi and WireGuard secret reference a carrying use. It tests case (a) and case
    (b) once per reason, that a deleted or untargeted profile is removed, the resolution switch of decision 88, the
    carried CA entry of decision 89 and the CA delete refusal. PDK-1184c ships the attention kind
    `secrets_carried`. PDK-1188 ships the agent rule of decision 92.

## Amendment 2026-12-15 e (decision 76 clarification)

Main §M20, PDK-1184 fix round 3. Decision 76 is narrowed: `Managed.PruneTriggers` runs **only in apply passes, never in
drift passes**. A pending trigger without any source (tampered or hand-edited `managed.json`) is therefore dropped by
the next apply pass, not by a drift pass; until then a drift pass treats it like any pending trigger. §9 F-11-3's "a drop
without a source or in a drift pass" reads "a drop without a source" accordingly.

## Amendment 2026-12-16 a (decision 91: the warning write stamp and writers of `bundle_seq`)

Source: the external review of PDK-923 (pull request #886), which is not merged when this amendment is written. The
rule below applies from the moment it is merged; it adds to decision 91 and changes nothing else.

PDK-923's ordering fix, to which decision 91 refers, stores a stamp per device: the nullable column
`device.compile_warnings_read_at` holds the database clock of the snapshot read of the compile that last wrote the
device's compile warnings. Under the device's row lock, `recordDeviceWarnings` skips a writer whose stamp is older
than the stored one. The stamp orders the writes of **one** `bundle_seq` only: a compile that publishes a bundle read
its snapshot before a compile that found the bundle unchanged at the old `bundle_seq` may have stamped the device, and
its warnings belong to the new bundle and must not be skipped.

91a. **Every writer of `device.bundle_seq` clears the stamp.** A statement that changes `device.bundle_seq` MUST set
     `compile_warnings_read_at = NULL` in the same statement. Today the compiler has one such statement,
     `SetDeviceBundleSeq`. A ticket that adds another writer of `bundle_seq` MUST follow this rule and MUST add a
     test that sets a stamp in the future, lets the new writer move `bundle_seq` and expects the next compile's
     warnings to be recorded.
91b. **Recorded exception.** The platform functions `paddock_admin_bump_bundle_seq` (migration 00032) and
     `paddock_admin_raise_bundle_seq` (migration 00111) move `bundle_seq` without clearing the stamp and are not
     changed: migrations are frozen, and the stamp they leave was written before the raise, so it is older than
     the stamp of every compile that can pass the seq check at the raised `bundle_seq`. A new platform function that
     writes `bundle_seq` follows 91a.
91c. **Only the compiler's warning write sets the stamp.** No other code path writes
     `device.compile_warnings_read_at` to a non-NULL value.

## Amendment 2026-12-16 b (WireGuard interface name, one name space for Wi-Fi and WireGuard, IPv4-only tunnel DNS)

Source: PDK-1188 review 1 (PDK-1403; finding 4 on `dns=`), main §M35 and main's answers on pull request #901. Decisions 94–97 and the note 89b. They amend
§6.5, decision 25, decision 27 and decision 31; nothing else changes. Tickets: PDK-1188 (agent part, in its open fix
round), PDK-1187a (server part, new), PDK-1191 and PDK-1192 (one addition each), PDK-1403 (closed by PDK-1188).
ADR 0063 and ADR 0066 are unchanged: ADR 0066 decision 5 already makes a WireGuard profile's name unique in the
organization, and neither ADR fixes the interface name or the DNS form.

94. **WireGuard interface name (replaces the `interface-name` form of §6.5; PDK-1403).** The old form
    `wg-<first 8 hex of profile id>` is wrong: profile IDs are UUID v7, whose first 8 hex digits are the upper 32
    bits of the millisecond timestamp and change only every 65.5 s, so two profiles created within that time get
    the same interface and cannot be active together. New form:
    `interface-name=wg-<h8>` (function `bundle.WireGuardInterfaceName`, shared by agent and server), where `<h8>` is the first 8 lower-case hex digits of the SHA-256 of the profile ID
    written as its canonical lower-case UUID string (36 ASCII bytes, form 8-4-4-4-12, no trailing newline). The
    name has 11 characters (the kernel limit is 15). Test vectors, binding for the unit test:
    `0193c1a2-7b3c-7d4e-8f90-1a2b3c4d5e6f` → `wg-0bf9e28e`; `0193c1a2-7b3c-7d4e-8f90-1a2b3c4d5e70` → `wg-b9124b01`.
    Options weighed: the last 8 hex digits of the ID (random bits of a UUID v7, but the form then depends on the ID
    version the server happens to use); 12 hash digits (fewer collisions, not needed next to the rule below). The
    hash is independent of the ID layout.
    **Collision rule on the agent (fail safe, the rule of keyfile names).** Every WireGuard entry of the bundle
    with a non-empty `address` claims its interface name, and every Wi-Fi and WireGuard entry that has or would
    get a keyfile claims its keyfile path — also an entry that is held for another reason (an unreadable secret,
    a missing CA) and keeps its existing files. When two or more entries claim the same interface name or the same
    keyfile path, each of them is held with `name_conflict`: no file of these entries is written, rewritten or
    removed, their active connections are not touched, and the resource `network` reports `failed` with one
    problem `name_conflict: <profile id>` per entry. The other entries of the section apply normally.
    **The server avoids the collision at create (ticket PDK-1187a).** Without it the only way out of a collision
    is to delete one of the two profiles and create it again (a new ID gives a new name), which discards that
    profile's peers, addresses and keys and forces a new gateway list. Options: (a) nothing on the server — the
    chance is about n²/2³³ for n profiles of an organization, but the remedy is destructive; (b) the server draws
    a new ID by itself — the audit target of the action is fixed before the transaction, so a redraw needs a
    second audited attempt or a changed runner contract; (c) refuse the create (chosen): in the transaction of
    `CreateWireGuardProfile`, after the name check of decision 95, the use case reads
    `ListNetworkWireGuardProfileNames` and, when `bundle.WireGuardInterfaceName` of the new ID equals that of an
    existing profile of the organization, returns **409 `conflict`** with the detail `the new profile's interface
    name collides with WireGuard profile "<name>"; send the request again`. Nothing is stored; the repeated
    request draws a new ID. The portal shows its existing message for `conflict`. Two concurrent creates whose IDs
    collide with each other are not serialized (chance 2⁻³² per pair); the agent rule above covers them. A
    collision that exists nevertheless ends by deleting and recreating one of the two profiles; the runbook
    `network-profiles.md` says so.
    **Not covered, accepted:** an interface of that name that Paddock did not create (a hand-made connection).
    The agent does not look at foreign interfaces (decision 31); NetworkManager then fails to activate the Paddock
    connection and the user's connection is unchanged.
    **Dependencies checked.** PDK-1346 identifies its connections by the connection name `paddock-<name>`, the type
    and the reconciler's record (decision 59) and removes files by path (decision 64); it does not use the interface
    name and needs no change. PDK-1192's gate asserts that an interface is gone after a revocation; it MUST read the
    name with `nmcli -g connection.interface-name connection show paddock-<name>` before the revocation and MUST NOT
    compute it. No released agent wrote the old form, so there is no transition: PDK-1188 ships the new form in its
    first merge, which is before PDK-1346 starts.
95. **One name space for Wi-Fi and WireGuard profiles (amends decision 25; ticket PDK-1187a).** Both kinds write
    `/etc/NetworkManager/system-connections/paddock-<name>.nmconnection` and the connection `paddock-<name>`, so a
    Wi-Fi profile and a WireGuard profile of the same name can never both reach a device. Rule: in one organization
    a name MUST NOT be used by a Wi-Fi profile (of any scope) and a WireGuard profile at the same time.
    - **Unchanged within a kind.** Wi-Fi stays unique per `(organization, device group, name)`, so an
      organization-wide and a device-group Wi-Fi profile of the same name remain allowed: that pair is how
      resolution (decision 25) and the resolution switch of decision 88 work, and resolution gives a device at most
      one Wi-Fi profile per name. WireGuard stays unique per `(organization, name)`.
    - **CA certificates are not part of the rule.** They are written to `net-<name>.crt` in their own directory,
      have no connection, and are resolved by name like Wi-Fi profiles; a CA certificate MAY share its name with a
      Wi-Fi or WireGuard profile.
    - **Enforcement (server).** Create and update of a Wi-Fi profile and of a WireGuard profile take the
      transaction lock `LockNetworkProfileName` on the requested name and then check the other kind, directly
      before their `INSERT` or `UPDATE` statement and after the existing validation (an invalid body stays 422).
      A name in use by the other kind returns **409 `name_taken`** with exactly this detail — on a Wi-Fi write:
      `a WireGuard profile with this name exists; Wi-Fi and WireGuard profiles share their names`; on a WireGuard
      write: `a Wi-Fi profile with this name exists; Wi-Fi and WireGuard profiles share their names`. The clash
      within a kind keeps its present detail. The refused attempt is audited by `ActionRunner` like every refusal
      (error code `name_taken`). No new problem code, no new field in the problem document.
    - **Options weighed.** (a) Check under an advisory lock in the use case's transaction (chosen): no schema
      change, race-free, the pattern of `config_secret.sql` and `managed_config.sql`. (b) A table of names with a
      primary key `(organization_id, name)`, kept by the use cases: a database guarantee, but Wi-Fi rows of several
      scopes share one name row, which needs reference counting. (c) Triggers on both tables: a database guarantee
      without the counting, but logic in migrations that are frozen once committed. The agent's `name_conflict`
      (decision 94) is the second line behind (a).
    - **Existing rows.** None: no release contains the network tables. No migration and no clean-up step.
    - **Known gap, covered by the agent.** The check reads the profile tables, not the carried copies of decision
      89. After a Wi-Fi profile was renamed, a device that still carries its old version (decision 88) keeps the
      old name; a WireGuard profile created with that name reaches this device as a second claim on the keyfile
      path, and decision 94 holds both: the Wi-Fi keyfile the device has stays as it is, the WireGuard profile is
      not written, the resource reports `failed`. It ends with the first compile that can seal the Wi-Fi profile.
      The reverse holds as well: a renamed WireGuard profile that a device still carries under its old name, and a
      Wi-Fi profile created with that name, are two claims on one keyfile path; both are held, the WireGuard
      keyfile and its connection stay as they are, and it ends with the first compile that can seal the WireGuard
      profile's preshared key.
96. **DNS servers of a WireGuard profile are IPv4 addresses (amends decision 27 and §6.5; PDK-1188 review 1
    finding 4).** The tunnel of M22 is IPv4 only: `address_pool` is an IPv4 CIDR, the device has no IPv6 address in
    the tunnel, and the gateway's peer entry accepts only the device's IPv4 `/32` (§6.4, `AllowedIPs =
    <address>/32`). **Reason for the refusal:** an IPv6 packet sent into the tunnel would carry a source address of
    another interface of the device, and the gateway drops it because that source is not in the peer's allowed
    IPs. An IPv6 DNS server and an IPv6 route (decision 97) therefore cannot work, whatever the keyfile says.
    The keyfile is not the obstacle: measured with NetworkManager 1.46.0 (`nmcli --offline connection add type
    wireguard …`), `ipv6.dns` is refused with `method=disabled`, `ignore` and `link-local` and `method=auto` is
    "not supported for WireGuard", but `[ipv6] method=manual` with one route and `dns=` is accepted without an
    address. Options: (a) keep accepting IPv6 servers and leave them out of the keyfile (the state of PDK-1188
    review 1): the administrator sees a setting that no device applies — rejected; (b) write `[ipv6]
    method=manual` with the routes and `dns=` (main's first preference): a valid keyfile whose IPv6 traffic the
    gateway drops, and name resolution that times out on the IPv6 server — rejected; (c) give the device an IPv6
    tunnel address: a second address pool, a wider peer row and a wider export, which changes the data model and
    ADR 0066's contract — not in M22, ticket PDK-1406; (d) refuse them (chosen).
    - `bundle.ValidateWireGuardPeer` (`pkg/bundle/network.go`) accepts a `dns` entry only when
      `netip.ParseAddr` succeeds and `Addr.Is4()` is true; otherwise the error is `dns: "<value>" is not an IPv4
      address`. An IPv4-mapped IPv6 address is refused. Because the admin API, the compiler and the agent all call
      this function, the admin API returns 422 `invalid_request` with that detail, and an agent refuses a section
      that carries such an entry as `invalid_spec` (nothing is written, existing files stay).
    - The agent writes every entry of `dns`, in the bundle's order, to `[ipv4] dns=`; the IPv4 filter in
      `renderWireGuard` is removed. The line is omitted when `dns` is empty. There is no `ipv6.dns` key.
    - Confirmed by main on 2026-12-16 (pull request #901).
97. **Allowed IPs of a WireGuard profile are IPv4 CIDRs (amends decision 27; main on pull request #901).** For
    the reason of decision 96 an IPv6 CIDR in `peer.allowed_ips` cannot work: the device has no IPv6 tunnel
    address, so such traffic would carry a source address the gateway's peer entry does not accept; and with
    `[ipv6] method=disabled` no IPv6 route is installed at all, so the traffic leaves the device outside the VPN
    although the profile names it. It is refused instead of explained in a runbook.
    - `bundle.ValidateAllowedIPs` (`pkg/bundle/network.go`) accepts an entry only when `netip.ParsePrefix`
      succeeds, the prefix is in network form and `Prefix.Addr().Is4()` is true; every other entry gets the one
      error `allowed_ips: "<value>" is not an IPv4 CIDR in network form` (it replaces the present text). An
      IPv4-mapped IPv6 prefix is refused. The bounds (1 to 32 entries) are unchanged. Through the shared function
      the admin API returns 422 `invalid_request` with the detail `peer.allowed_ips: "<value>" is not an IPv4 CIDR
      in network form`, whatever `autoconnect` is, and an agent refuses a section with such an entry as
      `invalid_spec`.
    - **Relation to the default-route rule (decision 27; PDK-1187 fix round 1).** `ValidateWireGuardPeer` keeps
      its order: `ValidateAllowedIPs` runs before the `autoconnect` check. `::/0` and every IPv6 split
      (`::/1` with `8000::/1`) are therefore refused by decision 97 before the default-route rule is reached,
      with or without `autoconnect`. The default-route rule stays in force for IPv4 exactly as built: `0.0.0.0/0`
      and every set that covers all IPv4 addresses require `autoconnect: false`. `bundle.DefaultRoute` is not
      changed: it is an exported pure function, its IPv6 half stays correct for any caller that passes an
      unvalidated list, and its unit tests (IPv6 splits included) stay as they are. Only the error text of the
      `autoconnect` check changes, to `autoconnect must be false when peer.allowed_ips cover every IPv4 address
      (such as 0.0.0.0/0)`. Tests that sent `::/0` or an IPv6 split through `ValidateWireGuardPeer` or the admin
      API to prove the default-route rule are changed to expect the refusal of decision 97; they MUST NOT be
      deleted.
    - **Accepted:** the pair `0.0.0.0/0, ::/0` that administrators copy from `wg-quick` files is refused; the
      detail names the entry, and the portal's hint says that only IPv4 networks go through the tunnel.
    - Existing rows: none (decision 95). An IPv6 tunnel is ticket PDK-1406 (alpha.14; ADR 0066 amendment).
89b. **Note on decision 89 (carried CA certificates).** A resource is carried only when sealing one of its secrets
    fails (decision 87). A `wpa_eap` profile names no secret (decision 27), so it is never carried and the `ca`
    field of a copy row is never written for it: the carried-CA branch of decision 89 is unreachable by design in
    M22, not a gap in the implementation or the tests of PDK-1187. The CA of an EAP profile is protected by the
    ordinary reference check alone (409 `in_use` while a Wi-Fi profile names it). The branch stays specified for a
    later profile kind that names both a secret and a CA.

### §6.5, WireGuard keyfile as amended (binding, complete)

```ini
# Managed by Paddock. Do not edit: local changes are reverted.
[connection]
id=paddock-<name>
uuid=<uuid v5>
type=wireguard
interface-name=wg-<h8>
autoconnect=<true|false>
[wireguard]
private-key=<device private key>
[wireguard-peer.<peer public key>]
endpoint=<host:port>
allowed-ips=<a;b;>
persistent-keepalive=<n>
preshared-key=<opened secret>
preshared-key-flags=0
[ipv4]
method=manual
address1=<address>
dns=<a;b;>
[ipv6]
method=disabled
```

`preshared-key` and `preshared-key-flags` are present only when the profile names a preshared key; `dns` only when
the profile lists at least one server (IPv4 addresses, each followed by `;`). The Wi-Fi keyfile of §6.5 is unchanged.

### Interfaces (binding)

```sql
-- server/internal/adapters/postgres/queries/network.sql (no migration)
-- name: LockNetworkProfileName :exec
SELECT pg_advisory_xact_lock(hashtextextended('network_profile_name:' || current_setting('paddock.org_id') || ':' || @name::text, 0));
-- name: NetworkWiFiProfileNameExists :one
SELECT EXISTS (SELECT 1 FROM network_wifi_profile WHERE name = @name);
-- name: NetworkWireGuardProfileNameExists :one
SELECT EXISTS (SELECT 1 FROM network_wireguard_profile WHERE name = @name);
-- name: ListNetworkWireGuardProfileNames :many
SELECT id, name FROM network_wireguard_profile ORDER BY id;
```

```go
// pkg/bundle/network.go (PDK-1188; used by the agent's renderer and claim rule and by the server's create check)
// WireGuardInterfaceName returns "wg-" and the first 8 hex digits of the SHA-256 of the canonical profile ID.
func WireGuardInterfaceName(profileID string) string

// server/internal/app/networkprofiles.go (PDK-1187a): NetworkProfiles gains the unexported field
// newID func() uuid.UUID, set by NewNetworkProfiles to a function returning uuid.Must(uuid.NewV7()); the three
// create use cases draw their ID from it. NewNetworkProfiles keeps its signature.
//
// server/internal/app/export_test.go (PDK-1187a; the integration tests are package app_test):
// SetNewID replaces the ID source of the network profile use cases, for tests of colliding interface names.
func (n *NetworkProfiles) SetNewID(f func() uuid.UUID) { n.newID = f }
```

Admin API (`api/openapi/admin.yaml`): the descriptions of the create and update operations of Wi-Fi and WireGuard
profiles name the 409 `name_taken` for a name the other kind uses; the create operation of WireGuard profiles names
the 409 `conflict` of decision 94 ("send the request again"); `NetworkWireGuardProfileWrite.dns` is described as
"IPv4 addresses of DNS servers for the tunnel; the tunnel is IPv4 only", and `NetworkWireGuardPeer.allowed_ips` as
"1 to 32 IPv4 CIDRs in network form; IPv6 CIDRs are refused because the tunnel is IPv4 only". No schema, path or status code is added.

Portal (PDK-1191): on 409 `name_taken` the Wi-Fi form shows the message key `network.wifi.nameTaken` ("This name is
already used by a Wi-Fi profile of the same scope or by a VPN profile.") and the WireGuard form
`network.wireguard.nameTaken` ("This name is already used by another VPN profile or by a Wi-Fi profile.") as an
inline alert at the name field, in both locales; the portal MUST NOT parse the problem detail. The WireGuard form
has the field hints `network.wireguard.dnsHint` ("IPv4 addresses only. The VPN tunnel carries IPv4.") and
`network.wireguard.allowedIpsHint` ("IPv4 networks in CIDR form, for example 10.20.0.0/16. IPv6 networks are not
supported: the VPN tunnel carries IPv4 only."); a 422 `invalid_request` is shown as an inline alert at the form.

### Ownership and order

| Ticket | Part |
| --- | --- |
| PDK-1188 (open fix round) | Decision 94 (interface name, both claim rules), decisions 96 and 97 in `pkg/bundle`, decision 96 in the renderer, the golden files. Closes PDK-1403 |
| PDK-1187a (new; after PDK-1187 and PDK-1188) | Decision 95 on the server; the create check of decision 94; the OpenAPI texts; the server tests of decisions 96 and 97 |
| PDK-1191 | The four message keys |
| PDK-1192 | Acceptance cases for decisions 95, 96 and 97; the interface name read from NetworkManager; the runbook sentences |
| PDK-1346 | No change |

PDK-1188 MUST contain decisions 94, 96 and 97 when it merges. If it merged without them, PDK-1403 implements them as a
bug fix that MUST merge before PDK-1346 starts. PDK-1187a MUST merge before the release regression of alpha.13.

### Additions to §8, §9, §11 and §12

- **§8 unit (PDK-1188):** the two test vectors of decision 94; the WireGuard golden file with the new
  `interface-name`; two WireGuard entries with the same interface name (the IDs
  `0193c1a2-7b3c-7d4e-8f90-000000012156` and `0193c1a2-7b3c-7d4e-8f90-0000000192d3`, both `wg-81f15e0f`) → both
  `name_conflict`, no write and no `nmcli` call for them, a third entry applies; a held WireGuard profile with
  an existing keyfile and a Wi-Fi entry of the same name → both held, the keyfile unchanged byte for byte;
  `ValidateWireGuardPeer` with `fd00::53`, `::ffff:10.0.0.1` and `10.0.0.1` (refused, refused, accepted);
  `ValidateAllowedIPs` with `fd00::/8`, `::/0`, `::ffff:10.0.0.0/104`, `10.0.0.1/8` and `10.0.0.0/8` (refused four
  times with the text of decision 97, accepted); `ValidateWireGuardPeer` with `autoconnect: false` and `::/0` →
  the error of decision 97; with `autoconnect: true` and `0.0.0.0/1, 128.0.0.0/1` → the default-route error.
- **§8 integration (PDK-1187a):** Wi-Fi then WireGuard of one name, and the reverse, on create and on rename → 409
  `name_taken` with the detail of decision 95 and one audit event with error code `name_taken`; an organization-wide
  and a device-group Wi-Fi profile of one name → both 201; a CA certificate named like a Wi-Fi and like a WireGuard
  profile → 201; two concurrent creates of one name, one per kind → exactly one 201; a second organization may use
  the same name for the other kind; with `SetNewID` returning the colliding pair of the unit test, the second WireGuard
  create → 409 `conflict` with the detail of decision 94, no row, one audit event, and the next create (a third ID)
  → 201; one ID of the pair created in organization A and the other in organization B → both 201 (the check is
  scoped to the organization); `dns: ["fd00::53"]` → 422 `invalid_request`; `peer.allowed_ips: ["10.0.0.0/8",
  "fd00::/8"]` → 422 `invalid_request`.
- **§8 gates (PDK-1192):** `network_profiles_test.go` gains the cross-kind 409 in both directions and the 422 for
  an IPv6 DNS server and for an IPv6 CIDR in `peer.allowed_ips`.
- **§9, F-12-5 (org_admin; decision 95).** Given a WireGuard profile `office`, when an `org_admin` creates or
  renames a Wi-Fi profile to `office` through the API or the portal, then the API answers 409 `name_taken` with the
  detail naming the WireGuard profile, the portal shows `network.wifi.nameTaken` at the name field, nothing is
  stored, and the audit trail shows the refused attempt to every organization role that may read it. The reverse
  holds for a WireGuard profile.
- **§9, F-12-6 (org_admin; decision 88 kept).** Given an organization-wide Wi-Fi profile `office`, when an
  `org_admin` creates a device-group Wi-Fi profile `office`, then it is created and a device of that group gets the
  group's profile.
- **§9, F-12-7 (org_admin, device user; decision 94).** Given two WireGuard profiles created within the same
  second and a device in the audience of both, when the device applied its bundle, then `nmcli -g
  connection.interface-name connection show` gives two different names for the two connections and both can be
  active at once.
- **§9, F-12-8 (org_admin; decision 96).** Given a WireGuard profile form, when an `org_admin` saves it with the
  DNS server `fd00::53`, then the API answers 422 `invalid_request` with `dns: "fd00::53" is not an IPv4 address`
  and the portal shows the refusal at the form; with `10.0.0.1` the device's keyfile has `dns=10.0.0.1;`.
- **§9, F-12-9 (org_admin; decision 97).** Given a WireGuard profile form, when an `org_admin` saves it with the
  allowed IPs `0.0.0.0/0` and `::/0` and `autoconnect` off, then the API answers 422 `invalid_request` with
  `peer.allowed_ips: "::/0" is not an IPv4 CIDR in network form`, the portal shows the refusal at the form, and
  nothing is stored; with `0.0.0.0/0` alone and `autoconnect` off the profile is saved; with `0.0.0.0/0` alone and
  `autoconnect` on the API answers 422 with the default-route detail.
- **§11 (stop conditions).** `current_setting('paddock.org_id')` is not set in the transaction that runs the
  network use cases; a test vector of this amendment does not reproduce.
- **§12 (open points).** None from this amendment. An IPv6 tunnel address (option c of decision 96), which would
  lift decisions 96 and 97, is not part of M22: ticket PDK-1406 (alpha.14) prepares the amendment of ADR 0066 and the
  plan and needs a maintainer decision.

## Amendment 2026-12-16 c (decision 58: a Lock or Destroy is cleared by request identity, once per device)

Source: PDK-1345 external review 1 and security review 1 (both "not approved", one medium finding each), main §M37
and §M38. Decision 98. It amends decisions 49, 52, 54 and 58 and §6.3 and §6.4; ADR 0066 gets the matching
"Amendment 2026-12-16 a". Decision 58's table (which request blocks, which one only an administrator can end) is
the maintainer's decision and is unchanged. Ticket: PDK-1345 (open fix round; its migration `00202` is not merged);
one addition each for PDK-1191 and PDK-1192.

**Defect 1, two clocks.** Decision 58 blocks a peer while a request has `requested_at` later than the row's
`lock_cleared_at`. `lock_cleared_at` is the database clock (`now()` in the reinstate statement, decision 54);
`requested_at` is the API host's clock (`Revocations.Request`). When the API clock is behind the database, a Lock
recorded after a reinstate counts as cleared and the device stays in the gateway list; when it is ahead, a finished
Lock can stay blocking after a reinstate. A request recorded concurrently with a reinstate has the same effect.
Options: (a) one clock — set `lock_cleared_at` to the newest `requested_at` the reinstate saw: still wrong with
several API hosts or a stepped clock; (b) identity — store which requests were cleared (chosen, main §M37).

**Defect 2, a block nobody can end.** The clear was stored on the peer row. A device without a peer row in a
profile — it never reported a key there, or the profile was created later — is blocked by a rejected Destroy or an
expired Lock for good, because a reinstate needs a row (404), and a device with rows in several profiles had to be
reinstated in each. Options: (a) a clear record per device (chosen, main §M38): one table row per device, read by
the one predicate; a profile created later needs no rule of its own; (b) peer rows without a key for every profile
of the audience, plus a rule that creates them for later profiles: each row takes an address of the pool
(`address NOT NULL`, decision 50), a profile for every device would reserve an address per blocked device, and the
"later profile" rule is a second writer that can be forgotten. Rejected.

98. **A Lock or Destroy block is cleared per device, by request ID.**
    1. **Record.** New table `device_vpn_clearance` (§6.3 below): at most one row per device, with
       `cleared_request_ids uuid[]` — the IDs of the device's Lock and Destroy requests that an administrator
       cleared. `network_wireguard_peer.lock_cleared_at` is dropped; the peer row holds nothing about Lock or
       Destroy. No predicate, status or response uses a time to decide a block.
    2. **Predicate (binding, the only form).** Device `d` is blocked, for every WireGuard profile, exactly when
       ```sql
       EXISTS (SELECT 1 FROM revocation_request r
         WHERE r.device_id = d.id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled'
           AND r.id <> ALL (COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c
                                      WHERE c.device_id = d.id), '{}'::uuid[])))
       ```
       It replaces the `requested_at > COALESCE(p.lock_cleared_at, '-infinity')` conjunct in
       `ListEffectiveWireGuardPeers`, `ListWireGuardProfilesForDevice`, both places of `ListWireGuardPeers`
       (status and `blocking_revocation_id`) and its count query. The `COALESCE` MUST NOT be left out: a device
       without a clearance row yields NULL, `r.id <> ALL (NULL)` is NULL, and `EXISTS` would be false. **Fail
       closed:** every Lock or Destroy request that is not `cancelled` and whose ID is not in the array blocks —
       a request of any status, including a status this plan does not know, for a device with or without peer
       rows, in every profile that exists or is created later.
    3. **Clearing: one action per device (new).** `POST /api/v1/devices/{id}/reinstate-vpn` (no body;
       `org_admin`, step-up, `ActionRunner`, audit `device.vpn_reinstated` with params `cleared` = number of
       request IDs newly cleared and `peers` = number of peer rows that got a new epoch; not in the change-request
       registry, decision 57). Use case `NetworkPeers.ReinstateDevice(ctx, deviceID)`. In its transaction it MUST
       first take the device row lock (`LockDevice`, the lock `Revocations.Request` holds while it records a
       request; no row → 404 `not_found`) and only then run **one** statement, `GetDeviceVPNLockState`, that
       returns for the device's requests with action `lock` or `destroy`: `open` — one exists whose status is not
       in (`cancelled`, `rejected`, `failed`, `expired`, `confirmed`); `destroyed` — a `destroy` with status
       `confirmed` exists; `blocking_ids` — the IDs of all whose status is not `cancelled`, sorted; `cleared_ids`
       — the stored array, `{}` without a row. Then, the first rule that matches:
       - `open` → 409 `invalid_state`, detail `a Lock or Destroy of the device is under way` (an unknown status
         counts as open, so it can never be cleared);
       - `destroyed` → 409 `invalid_state`, detail `the device was destroyed; it returns only by a new
         enrollment` — a confirmed Destroy can never be cleared;
       - every ID of `blocking_ids` is in `cleared_ids` → 409 `invalid_state`, detail `no Lock or Destroy blocks
         the device`;
       - otherwise `UpsertDeviceVPNClearance` stores `cleared_request_ids = blocking_ids` (the whole array is
         replaced), then `NetworkPeers.RenewForDevice` (decision 55: the immediate rotation of every non-revoked
         peer row of the device — a new key wherever a key exists), then `StateChanged` for the device. → 200
         `{"cleared": <n>, "peers": <n>}`, the two audit params.
       `blocking_ids` is then exactly the set of finished requests: `rejected`, `failed`, `expired` and a
       `confirmed` Lock. The array is bounded by the number of Lock and Destroy requests the device ever had.
       One action admits the device again in every profile of whose audience it is, also in a profile created
       afterwards: there it reports its first key and gets a row by decision 50 rule 3.
    4. **Why this is free of races.** A request is recorded under the device lock, so it is either committed
       before `GetDeviceVPNLockState` runs (then it is `requested`, `open` is true, 409) or recorded after the
       clear committed (then its ID is not in the array and it blocks). A status change by the issuer or the
       worker takes no device lock, and needs none: a request that the statement saw finished stays finished, and
       one it saw under way gave 409. The checks and the ID lists MUST come from the same statement.
       **Isolation level.** `ReinstateDevice` MUST run in a READ COMMITTED transaction (`ActionRunner.RunTx` over
       `OrgPool.InOrg`), never in REPEATABLE READ or a snapshot transaction (`InOrgSnapshot`): only under READ
       COMMITTED does the statement after `LockDevice` take a new snapshot and see a request that committed
       while the action waited for the lock. With a transaction snapshot it would not see that request: the
       action would answer 200 instead of 409 and raise the key epochs, while the unseen request keeps blocking
       the device (its ID is not in the array) — fail closed, but a result the administrator cannot understand.
    5. **Peer `reinstate` (replaces that bullet of decision 54).** `POST
       /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate` only ends an administrator's
       revocation of that peer: it clears the three revocation columns and sets `key_epoch = key_epoch + 1`; a
       stored key is appended to `retired_public_keys` and cleared. Not revoked → 409 `invalid_state`. It does
       not read `revocation_request` and has no Lock or Destroy condition: a peer that is un-revoked while the
       device is blocked has the status `lock_requested` and stays out of the list. The audit param `after` is
       removed (`network_profile.peer_reinstated` keeps the profile name and the device). An administrator's
       revocation stays a decision per profile; `reinstate-vpn` never ends one.
    6. **Only `UpsertDeviceVPNClearance` writes the table**, and only `ReinstateDevice` calls it. Nothing deletes
       a row except the device's cascade and the organization offboarding. Not enforced beyond the grants of
       point 10, weighed: the worker may update `revocation_request.status` itself (migration `00020`), so no
       grant would stop a worker that wants to lift a block; the worker gets `SELECT` only all the same.
    7. **Decision 58, row by row (unchanged in effect).**

       | Request | Effect with decision 98 |
       | --- | --- |
       | `requested`, `approved`, `issued`, `delivered` | blocks (its ID cannot be in the array: the clear is refused while it is under way) |
       | `cancelled` | never blocks, whatever the array holds; the peer is back by itself with the key it had |
       | `rejected`, `failed`, `expired`, `confirmed` Lock | blocks, in every profile, until `reinstate-vpn` puts its ID into the array |
       | `confirmed` Destroy | blocks for good: `reinstate-vpn` is refused, so its ID never enters the array |
       | action `self_lock`, any status | never read by the predicate, never in the array |
       | a request recorded after a clear | blocks: a new ID, whatever its `requested_at` says |
       | a status this plan does not know | blocks and cannot be cleared |

    8. **What people see (amends decision 52).** The peer status `lock_requested` and `blocking_revocation_id`
       stay, computed with the predicate; `blocking_revocation_id` is the newest request that satisfies it,
       ordered by `requested_at DESC, id DESC` (here `requested_at` only picks which request is shown). The
       device's detail representation (`DeviceDetail`, not the list) gains the read-only, nullable
       `vpn_blocking_revocation_id` with the same value, so that a device without any peer row shows its block.
    9. **Portal (PDK-1191).** The device detail page shows, while `vpn_blocking_revocation_id` is set, an inline
       alert that VPN access is blocked by that request (linked), and for `org_admin` the action *Reinstate VPN
       access* (`ConfirmDialog`, typing the hostname; ADR 0018). The peer list's action on a `lock_requested`
       row links to that device action; *Reinstate* in the peer list is offered only on `revoked` rows.
    10. **Grants (security review to confirm).** Read-only on `revocation_request`, as before; no write, no new
        policy on it, no new role.
        - `paddock_compiler` runs the predicate in `ListWireGuardProfilesForDevice`. Its column grant on
          `revocation_request` changes from (`organization_id`, `device_id`, `action`, `status`, `requested_at`)
          to (`organization_id`, `device_id`, `action`, `status`, `id`): `id` is added because the predicate
          compares it, `requested_at` is revoked because no compiler query reads it any more. Still five columns,
          never the envelope, the reason, the requester or the step-up data. The policy `network_compiler` is
          unchanged. It gets `SELECT` on `device_vpn_clearance`.
        - `paddock_worker` runs the same query for rule 1 of decision 50; it reads `revocation_request` with its
          grant of `00020` and gets `SELECT` on `device_vpn_clearance`.
        - `paddock_api` runs the export, the peer list, the device detail and the clear; it reads
          `revocation_request` with its grant of `00020` and gets `SELECT, INSERT, UPDATE` on
          `device_vpn_clearance` (no `DELETE`).
    11. **No revocation code changes.** `server/internal/app/revocations.go`,
        `server/internal/domain/revocation/`, `server/internal/revocationissuer/`, `pkg/revocation/`,
        `agent/internal/revoke/` and `agent/cmd/paddock-revoke/` MUST NOT be changed. The rule relies on one
        property of that code as it is: `Revocations.Request` records a Lock or Destroy while it holds the device
        row lock, and `InsertSelfLock` is the only other insert and writes `self_lock` only.

### §6.3 and §6.4 as amended (migration `00202`, PDK-1345; `00200` is not edited)

```sql
ALTER TABLE network_wireguard_peer DROP COLUMN lock_cleared_at;

CREATE TABLE device_vpn_clearance (
  device_id uuid PRIMARY KEY,
  organization_id uuid NOT NULL,
  cleared_request_ids uuid[] NOT NULL
    CHECK (array_position(cleared_request_ids, NULL) IS NULL),  -- a NULL element makes `<> ALL` NULL for every
                                                                -- request and would unblock them all
  updated_at timestamptz NOT NULL DEFAULT now(),                -- for people; MUST NOT appear in a predicate
  updated_by uuid,
  FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key (organization_id, id) ON DELETE CASCADE
);
ALTER TABLE device_vpn_clearance ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_vpn_clearance FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON device_vpn_clearance TO paddock_api, paddock_compiler, paddock_worker
  USING (organization_id = current_setting('paddock.org_id')::uuid)
  WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
GRANT SELECT, INSERT, UPDATE ON device_vpn_clearance TO paddock_api;
GRANT SELECT ON device_vpn_clearance TO paddock_compiler, paddock_worker;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_vpn_clearance', 689);  -- below device (690)

REVOKE SELECT (requested_at) ON revocation_request FROM paddock_compiler;
GRANT SELECT (id) ON revocation_request TO paddock_compiler;
```

```sql
-- name: GetDeviceVPNLockState :one   (run after LockDevice, in the transaction of ReinstateDevice)
SELECT
  COALESCE(bool_or(r.status NOT IN ('cancelled','rejected','failed','expired','confirmed')), false)::bool AS open,
  COALESCE(bool_or(r.action = 'destroy' AND r.status = 'confirmed'), false)::bool AS destroyed,
  COALESCE(array_agg(r.id ORDER BY r.id) FILTER (WHERE r.status <> 'cancelled'), '{}')::uuid[] AS blocking_ids,
  COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c WHERE c.device_id = @device_id),
           '{}')::uuid[] AS cleared_ids
FROM revocation_request r
WHERE r.device_id = @device_id AND r.action IN ('lock','destroy');

-- name: UpsertDeviceVPNClearance :exec
INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids, updated_by)
VALUES (@device_id, @organization_id, @cleared_request_ids::uuid[], sqlc.narg(updated_by))
ON CONFLICT (device_id) DO UPDATE SET cleared_request_ids = EXCLUDED.cleared_request_ids,
  updated_at = now(), updated_by = EXCLUDED.updated_by;

-- ReinstateWireGuardPeer: as today without `lock_cleared_at = now()`. GetWireGuardLockState is removed.
```

```
POST /api/v1/devices/{id}/reinstate-vpn                → 200 {cleared, peers} | 409 invalid_state | 404 not_found
POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate   → 200 peer | 409 invalid_state (not revoked)
DeviceDetail gains read-only vpn_blocking_revocation_id (uuid, nullable)
Audit code (new): device.vpn_reinstated {cleared, peers}; network_profile.peer_reinstated loses the param `after`
```

No change to the bundle or the export format. Where decisions 49, 54 and 58 and §6.3 name `lock_cleared_at` or a
reinstate that ends a Lock block, read this amendment.

### Additions to §8, §9, §11 and §12

- **§8 integration (PDK-1345).** The fixtures MUST set `requested_at` explicitly, not from the database clock.
  1. *API clock behind:* a finished Lock, `reinstate-vpn`, then a new Lock whose `requested_at` is one hour
     **before** the database's `now()` and before the first request's → the peer is out of the export and out of
     `ListWireGuardProfilesForDevice`, status `lock_requested`, `vpn_blocking_revocation_id` = the new request.
  2. *API clock ahead:* a `confirmed` Lock whose `requested_at` is one hour **after** the database's `now()`,
     `reinstate-vpn` → 200, the device is not blocked, and it is in the export once its new key was reported.
  3. *Concurrent, request first:* a transaction holds the device lock and inserts a `requested` Lock; a
     `reinstate-vpn` started meanwhile waits, and after the commit answers 409 `invalid_state`; no clearance row
     was written. Inside the action `SHOW transaction_isolation` is `read committed`.
  4. *Concurrent, clear first:* `reinstate-vpn` holds the device lock; `Revocations.Request` (the real use case)
     started meanwhile waits; after both committed the device is blocked by the new request.
  5. Every row of the table in point 7, for the export, the compiler query (as `paddock_compiler`), the
     peer-list status and `vpn_blocking_revocation_id`; `self_lock` in every status.
  6. *No peer row, later profile:* a device without any peer row and with a `rejected` Destroy gets no WireGuard
     entry and its reported key is ignored; `reinstate-vpn` → 200 with `peers: 0`; a WireGuard profile created
     **afterwards** for every device renders an entry for it, its reported key gets a row and an address, and it
     is in that profile's export.
  7. *Several profiles:* a device with peer rows in two profiles and an `expired` Lock is out of both exports;
     one `reinstate-vpn` → both rows have a higher epoch and no key, the previous keys are in
     `retired_public_keys`, audit `device.vpn_reinstated` with `peers: 2`; after the new keys were reported the
     device is in both exports.
  8. A `confirmed` Destroy → `reinstate-vpn` 409 `invalid_state`, no clearance row; a device without a blocking
     request, and a second `reinstate-vpn` directly after a successful one → 409 `invalid_state`.
  9. Two finished requests, clear → the array holds both IDs; a third request, finished, blocks again; the next
     clear → three IDs.
  10. Peer `reinstate` on a revoked peer of a device with an `expired` Lock → 200, status `lock_requested`, not
      in the export, the clearance unchanged; on a peer that is not revoked → 409 `invalid_state`.
  11. No clearance row is written or changed by revoke, peer `reinstate`, `rotate-key`, `rotate-keys`, a
      hand-over, a resolved quarantine or a reported key.
  12. An `INSERT` with `ARRAY[NULL]::uuid[]` and an `UPDATE` that appends NULL fail with a check violation (as
      superuser).
  13. Grants: `paddock_compiler` can select `id` and cannot select `requested_at`, `envelope`, `reason` or
      `requested_by` of `revocation_request` (`TestCompilerRevocationColumns` of PDK-1187 is changed to these
      columns, not weakened); `paddock_compiler` and `paddock_worker` can select and cannot insert, update or
      delete `device_vpn_clearance`; no role reads a row of another organization, and a read without
      `paddock.org_id` fails.
  14. `reinstate-vpn`: `org_operator`, `org_auditor` and an API token → 403; without step-up → 403
      `step_up_required`; a device of another organization → 404 `not_found`; each attempt one audit event.
  15. Organization offboarding deletes the rows of `device_vpn_clearance` (the offboarding completeness test).
- **§8 gates.** `wireguard_peers_test.go` (PDK-1192): the Lock cases use `reinstate-vpn`; the role-matrix and
  step-up gates cover the new operation.
- **§9, F-12-10 (org_admin, the gateway's operator; decision 98).** Given a device whose VPN access was reinstated
  after a finished Lock, when an `org_admin` requests a new Lock for the device — whatever the clocks of the API
  host and the database say — then the next fetch of the peer list by the gateway does not contain the device, the
  portal shows the block on the device page and in the peer list with the new request, and *Reinstate VPN access*
  answers 409 until that request is finished.
- **§9, F-12-11 (org_admin; decision 98).** Given a device that is blocked by a rejected Destroy, when an
  `org_admin` uses *Reinstate VPN access* on the device page once, then the device gets every WireGuard profile of
  its audience again, with a new key where it had one, including a profile created later, and no further action
  per profile is needed; the audit trail shows `device.vpn_reinstated`.
- **§11 (stop conditions).** A code path other than `Revocations.Request` inserts a request with action `lock` or
  `destroy`, or `Revocations.Request` does not hold the device row lock when it inserts; the criteria cannot be met
  without changing a path named in point 11; `REVOKE SELECT (requested_at)` leaves a compiler query that still
  needs the column; the transaction of `ReinstateDevice` is not READ COMMITTED, or `RunTx` cannot give one;
  `device_org_key` does not have the device at the time a clearance is written.
- **§12.** The open point of the first form of this amendment (a device without a peer row could not be
  reinstated) is closed by point 3. Accepted: a clear is all-or-nothing for a device; an administrator who wants
  the device back in one profile only revokes its peers in the others.

## Amendment 2026-12-16 d (decision 72: a unit name never starts with `-`; display managers of decision 71)

Author: architect. Source: PDK-1377 (pull request #900, written against `8dac33d1` before the merge; merged as
`f584a05b`) and the PDK-1184 review, which found that `policy.ValidateUnit` accepted a name starting with `-`. The
decisions below apply from the moment #900 is merged. Decision numbers of this plan are reserved by lane (main §M41):
the feature lane continues with 99–119, the maintenance lane starts at 120. PDK-1377 is in the maintenance lane, so
this amendment adds 120–122; the numbers 99–119 are not used here. Where it contradicts decision 72, this amendment
wins; nothing else changes.

120. **`policy.ValidateUnit` refuses a name that starts with `-`** (`ErrUnitNotAllowed`). This is the one exception to
     "`policy.ValidateUnit` itself MUST NOT change" of decision 72. Reason: the name is passed to `systemctl` as an
     argument, and a name starting with `-` is read as an option (option injection); no exploit was found, the check
     closes the path for every caller. No valid name is lost: the pattern admits only `.service`, `.timer`, `.socket`
     and `.path` units, and systemd's own names that start with `-` are `-.mount` and `-.slice`. The refusal reaches
     every caller of `ValidateUnit`: managed units (through `ValidateManagedUnit`), the unit of `reload_unit:` and
     `restart_unit:` (through `ValidateTrigger`) and watched units. The agent's watch resource has refused such a name
     since plan M9 (`agent/internal/reconcile/watch.go`); the server now answers 422 `unit_not_allowed` for it as
     well.
121. **Everything else of decision 72 stands.** `ValidateUnit` gains no entry of `policy.triggerRefusedUnits`:
     a watched-unit list MAY name `display-manager.service`, `dbus.service` and every other unit of that list, on the
     server and in the agent's watch spec; only `ValidateManagedUnit` and `ValidateTrigger` refuse them. A change to
     `ValidateUnit` beyond decision 120 needs an architect decision.
122. **`greetd`, `lxdm` and `xdm` are added to the closed list of decision 71** (`policy.triggerRefusedUnits`), each
     for the reason `lightdm` and `sddm` were: it is a display manager, and stopping or restarting it ends every
     graphical session.
     - `greetd`: added.
     - `lxdm`: added.
     - `xdm`: added.
     The addition is **not part of PDK-1377 or #900**; it is a follow-up ticket of its own. As for every entry, it
     applies to triggers, to managed units and, through `policy.deniedPrefixes`, to the paths
     `/etc/systemd/system/greetd`, `/etc/systemd/system/lxdm` and `/etc/systemd/system/xdm`; a stored managed unit or
     file that becomes refused is treated as decisions 72 and 3 state (left out with a compile warning). Watched
     units are not affected (decision 121). The alias `display-manager.service` was refused already; the entries
     close the direct names. `slim` and `ly` are not added: the entries are prefixes, so `slim` would also refuse
     unrelated units whose name starts with it (`slimserver.service`) and `ly` would refuse `lynis.service`; adding
     either needs its own decision with an exact-name rule.

**Known limit of decision 120 (follow-up ticket, not part of #900).** A watched unit or a file trigger stored with a
leading `-` before #900 is still compiled into the bundle. The agent then refuses the whole watch spec, or the file
resource, as it did before #900. The compiler SHOULD leave such an entry out with a compile warning, as it does for
managed units (`unit_refused`); until then an administrator removes the entry. No such entry is known.

## Amendment 2026-12-16 e (an active WireGuard connection is reactivated after its keyfile changed)

Source: PDK-1188 review 3 (external), finding 3; main §M42. Decision 99. It adds to decisions 31 and 32; nothing
else changes. Tickets: PDK-1188 (open fix round), PDK-1192 (gate case, runbook line).

**Defect.** After a key rotation the agent writes the new key into the keyfile and runs `nmcli connection reload`.
A reload loads the file but does not apply it to a connection that is active: the running interface keeps the old
private key. When the gateway fetches the peer list with the new public key, the tunnel stops handshaking until
somebody reconnects it by hand. The same holds for every other change of an active profile (endpoint, allowed IPs,
DNS, preshared key).

Options: (a) document it and leave the reconnect to the user — a rotation then silently ends VPN access on every
device that is connected, rejected; (b) `nmcli device reapply` — it applies only a part of the settings and its
handling of the WireGuard private key is not specified by NetworkManager, rejected; (c) `nmcli connection up` for
the connection that was active (chosen, main §M42): NetworkManager replaces the running activation by one made
from the new file; (d) like (c), but only after the check-in that reported the new key succeeded: it shortens the
gap of point 7 by at most one check-in interval and ties the reconciler to the check-in loop, rejected for M22.

99. **Reactivation of an active WireGuard connection.**
    1. **When.** In an apply pass or a drift pass the reconciler reads the active connections twice with `nmcli
       -t -f UUID connection show --active`: once before its first write (the *first list*) and once directly
       after `connection reload` (the *second list*). A WireGuard profile is *due* when its keyfile is rewritten
       in this pass (the file existed in the record and its content changes — a new key epoch or any other
       field) **and** its connection UUID is in **both** lists. A connection that the user or NetworkManager
       ended between the two reads is not due. A connection that was not active is never brought up: for it the
       reload is enough, and NetworkManager's own autoconnect decides. A keyfile written for the first time is
       never due. Wi-Fi is never due. The second read is made only when the first list contains a profile whose
       keyfile is rewritten or a pending profile.
    2. **Order (binding).** First list → record the candidates as pending (point 4) and save the record → write
       the key file and the keyfile → `nmcli connection reload` → second list → for each due profile, one after
       the other, `nmcli --wait 30 connection up uuid <connection uuid>`. The agent MUST NOT run `nmcli
       connection down` for a due profile, before or after; the only teardown is the one NetworkManager makes
       itself when it replaces the activation. When the reload failed, no `up` is run in this pass and the
       profile stays pending.
    3. **Bound.** `--wait 30`: NetworkManager gets 30 seconds per connection; the call itself stays under the
       existing 2-minute limit of `System.Nmcli`. The calls run one after the other, so a pass with n due
       profiles can take up to n × 30 seconds longer; accepted, because a device has few VPN profiles and the
       pass blocks nothing but the agent's own loop. An `up` for a WireGuard connection does not wait for a
       handshake, so success means "activated with the new file", not "the gateway answered".
    4. **State.** `wireGuardRecord` in `/var/lib/paddock/network/state.json` gains `reactivate_not_before` (RFC
       3339 time), `reactivate_attempts int` and `reactivate_left_down bool` (all `omitempty`). Pending =
       `reactivate_not_before` is set. It is set, with the current time, `reactivate_attempts = 0` and
       `reactivate_left_down = false`, before the keyfile is written.
    5. **Failure and retry — the user's disconnect wins.** A failed `up` (error, non-zero exit or the wait
       running out) makes the resource `network` report `failed` with the problem `reactivate_failed: <profile
       id>`; the other profiles of the pass are applied normally. Directly after the failed call the agent reads
       the active list once more and stores `reactivate_left_down = true` when the UUID is not in it (the failed
       replacement itself left the connection down), else `false`. `reactivate_attempts` is raised and
       `reactivate_not_before` set to now + 60 s after the first failure, + 300 s after the second, + 900 s
       after the third. A pass before that time reports the same problem and runs nothing. An apply or drift
       pass at or after that time reads the active list and then, the first rule that matches:
       - the UUID is active → `up` (the old activation still runs with the old file);
       - the UUID is not active and `reactivate_left_down` is true → `up` (the agent's own failed attempt took
         it down; nothing else brings it back);
       - otherwise → **no `up`**, the pending state is cleared and the pass reports nothing for the profile:
         the connection was ended by the user or by NetworkManager after the agent last saw it active, and the
         next activation uses the new file anyway.
       **Crash case.** A pass that finds a pending profile with `reactivate_attempts = 0` (the agent stopped
       between saving the record and the result of its first `up`) follows the same three rules; since
       `reactivate_left_down` is false, it runs `up` only when the connection is active now. If the interrupted
       `up` itself left the connection down, the agent does not bring it up: it cannot tell that from a user's
       disconnect, and not connecting is the safe side.
       After the **fourth** failure the pending state is cleared and that pass reports the failure once more;
       later passes report nothing and the agent does not try again. A success clears the pending state; the
       pass reports `changed`.
    6. **What else ends a pending state without an `up`.** The profile leaves the bundle or its `address`
       becomes empty (the removal of decision 31 applies, with its `connection down`); the profile is held with
       `name_conflict` (decision 94); a guard series of PDK-1346 is open for the profile (the guard took the
       connection down on purpose; decision 61 decides when it comes back). In each case the three fields are
       cleared. The agent never runs `up` for a connection that is not in its record. Points 5 and 6 together
       are complete: an `up` is run only for a recorded profile that is active at that moment, or that the
       agent's own last failed `up` left down.
    7. **The gateway's fetch interval, and how the tunnel comes back.** The device switches to the new key in
       the pass that receives the new epoch; the gateway knows the new key only after the device's next check-in
       reported it (decision 50) and the gateway fetched the list (decision 51). In between no handshake
       succeeds. The gap is at most one check-in interval plus the gateway's fetch interval, for both rotation
       forms of decision 54 (with `immediate` the gateway drops the old key at its next fetch anyway). (**For
       the form with `immediate` this bound does not hold — see decision 132, Amendment 2026-12-22 a:** the
       device has no connection from its next bundle until the bundle after the check-in that reported the new
       key, two check-in intervals, and the gateway's fetch interval comes on top.)
       WireGuard does **not** keep trying on its own: the device repeats a handshake every 5 seconds for about
       90 seconds after a packet was queued for the peer and then stops until the next outgoing packet. Only the
       device can start the handshake, because after the fetch the gateway holds the new key without an endpoint
       for it. So the tunnel comes back with the **device's first outgoing packet** after the gateway's fetch:
       - `persistent-keepalive=<n>` with n > 0: the device sends a keepalive every n seconds, each of which
         starts a handshake; the tunnel is back at most about n + 5 seconds after the fetch, also on an idle
         device.
       - `persistent-keepalive=0` (the default of a profile; PDK-1188 always writes the line with the profile's
         value, §6.5): an idle device stays unreachable **from the gateway's side** until it sends something
         into the tunnel itself; traffic the user starts works after one handshake (up to about 5 seconds).
         Profiles whose devices must be reachable from the network behind the gateway need a keepalive; the
         runbook recommends 25 and the portal's field hint says so (PDK-1191 message key
         `network.wireguard.keepaliveHint`).
       The guard (decisions 59–62) is not triggered by this gap unless Paddock's server is reached only through
       the tunnel, which ADR 0066 decision 11 excludes. Without this decision the order would be reversed and
       permanent: the tunnel works until the gateway's fetch and is dead from then on.
    8. **Decision 92 (held profiles).** A profile held for an unreadable secret or a missing CA gets no new key
       and no keyfile write (PDK-1188 review 1 note 2), so it is never due and no `up` is run for it: its
       running tunnel and its files stay as they are. A pending state that exists when a profile becomes held
       for one of these two reasons stays and is retried, because the keyfile it refers to was already written.
       A carried profile (decision 88) keeps its old epoch on the server side as well (decision 90), so nothing
       rotates.
    9. **Report-only mode** plans `reactivate connection paddock-<name>` and runs nothing.
    10. `reconcile.System.Nmcli` is unchanged; its doc comment names the new call. No new dependency, no change
        to the bundle, the protocol or the server.

### Additions to §8, §9, §11 and §12

- **§8 unit (PDK-1188, `fakesys`, fake clock).** (1) New epoch, connection active in both lists → call log in
  this order: active list, write key file, write keyfile, `connection reload`, active list, `--wait 30 connection
  up uuid <u>`; no `connection down`; status `changed`; no pending state afterwards. (2) New epoch, connection not
  active → no `up`, no second read. (2a) Active in the first list, not in the second → no `up`, pending cleared,
  status `changed`. (3) Changed endpoint, connection active → `up`. (4) First keyfile of a profile → no `up`. (5)
  A Wi-Fi keyfile rewritten while active → no `up`. (6) `up` fails and the connection is not active afterwards →
  `failed` with `reactivate_failed: <id>`, `reactivate_left_down` true, a second profile of the pass is applied;
  a pass after 30 s runs no `up` and reports the problem; a pass after 60 s runs it although the connection is
  inactive; failures two and three wait 300 s and 900 s; after the fourth failure the state is cleared and the
  next pass is `ok` without an `up`. (6a) `up` fails and the connection is still active afterwards
  (`reactivate_left_down` false); before the retry the connection becomes inactive (the user disconnected) → the
  retry pass runs no `up`, clears the state and reports no problem. (6b) The same, still active at the retry →
  `up`. (7) Reload fails → no `up`, pending kept, the next pass (after the reload succeeded) runs it when the
  connection is active. (8) Crash case: the record has a pending profile with `reactivate_attempts` 0 and the
  keyfile is as wanted: connection active → `up` without a keyfile write; connection not active → no `up`, state
  cleared. (9) Pending and the profile leaves the bundle → `connection down` and removal as today, no `up`. (10)
  Held profile with a different epoch in the bundle (unreadable preshared key) → no key creation, no write, no
  `up`. (11) Another active connection `paddock-x` of type WireGuard that is not in the record, and a foreign one
  → never in an `up` or `down` call. (12) Report-only → the plan line, no call. (13) Two due profiles → two `up`
  calls one after the other, each with `--wait 30`.
- **§8 gates (PDK-1192, `TestNetworkGates`, both VMs).** *Rotation while the tunnel is up,* on a profile with
  `persistent_keepalive: 0`: with the tunnel active and a ping **sent from the VM** through it answering, request
  `rotate-key` (once without and once with `immediate`; **for the form with `immediate` the words from "after the
  VM applied the new bundle" to "exactly one interface of that name" are replaced by decision 132, Amendment
  2026-12-22 a: the connection is removed with the first bundle and returns with the second**); after the VM
  applied the new bundle, `wg show <interface> public-key` on the VM is the new key without any action on the
  VM, and the interface name, the connection's UUID and its `autoconnect` value are what they were (`nmcli -g
  connection.interface-name,connection.uuid,connection.autoconnect`), with exactly one interface of that name;
  after the VM's check-in and one sync of the test gateway from the export, a ping **from the VM** through the
  tunnel answers within **90 seconds** and the gateway's `latest-handshakes` for the new key is newer than the
  sync. *Keepalive:* the same on a profile with `persistent_keepalive: 25` and no traffic from the VM: the
  gateway's `latest-handshakes` for the new key is newer than the sync within 60 seconds. *Probe, once, recorded
  in the result document, not a pass criterion:* on one VM, after a keyfile change with the tunnel up, whether
  `nmcli device reapply <interface>` alone takes over the new private key (`wg show <interface> public-key`); the
  answer is input for a later revision and does not change this decision.
- **§9, F-12-12 (device user, org_admin; decision 99).** Given a device with an active Paddock VPN connection,
  when an `org_admin` requests a new key for it (without `immediate`; for the form with `immediate` see F-12-17,
  Amendment 2026-12-22 a), then the device's connection uses the new key after its next bundle without the user
  doing anything, traffic the device sends into the VPN flows again within 90 seconds
  after the gateway fetched the new peer list (an idle device with keepalive 0 is reachable from the other side
  only after it sent something itself), and the `org_admin` sees the device as `active` with the new key time in the peer list. If the
  reactivation fails, the `org_admin` sees the device's `network` resource as failed with `reactivate_failed` in
  the device's configuration status.
- **§11 (stop conditions).** On a test VM `nmcli connection up` for an active WireGuard connection does not take
  over the new private key (`wg show <interface> public-key` still shows the old one), or it changes the
  interface name or leaves a second interface.
- **§12 (risks).** (1) Replacing the activation interrupts the tunnel for the moment of the switch, also for a
  change that is not a rotation; accepted, the change is the administrator's. (2) A retry brings a connection up while it is not active only when the agent's own failed `up` left it down;
  a user who then decides to stay disconnected is overridden by at most three retries within about 21 minutes.
  A connection the user ended while it was still active is never brought up (decision 99 point 5). (3) The gap of point 7 depends on the gateway's fetch interval, which Paddock does not control; the
  runbook says so and recommends an interval of at most 5 minutes. (4) A pass with n due profiles can block up to n × 30 seconds (point 3); accepted.

## Amendment 2026-12-17 a (network removal at uninstall; guard: recovery after a hold, restart, attention per profile)

Source: PDK-1346 review 1 (blockers 1 and 2, minors 4 and 5) and review 2 (external; high 1, medium 2 to 4, low 5 to
7); main §M51. Decisions 100 and 101. They amend decisions 59 to 64 and decision 99 point 6; nothing else changes.
Ticket: PDK-1346 (open fix round; its migration is not merged, so its content can still change; it takes the next
free number when it merges, decisions-alpha12 §23, expected `00204` — `00203` belongs to another change). PDK-1419 and
PDK-1420 are folded into PDK-1346. One addition each for PDK-1191 and PDK-1192.

100. **Network removal at uninstall (replaces the first sentence of decision 64).** Decision 64 put the step
     `networkProfiles` after `managedFiles`, before the final report. Removing a keyfile and reloading
     deactivates its connection, so a device whose uplink is a Paddock Wi-Fi profile lost its network before
     `agent.uninstalled` was sent and never ended as retired by its own report (ADR 0037 D3; for the `leave`
     that organization offboarding issues, ADR 0052, on every such device). And `leave` removed Wi-Fi profiles
     and CA certificates although ADR 0037 D3 leaves the device as it is.
     1. **Order (binding).** `uninstall.Helper.Execute` runs every step as today except `networkProfiles`, then
        the WireGuard down of point 1a, then the final report (`h.report`), then `networkProfiles`, then the removal of `/var/lib/paddock` and
        `/etc/paddock`, then `finish`. Nothing before the report removes, rewrites or reloads a NetworkManager
        keyfile, brings a connection other than those of point 1a down, removes a file below
        `/usr/local/share/ca-certificates/paddock/` or runs `update-ca-certificates`.
     1a. **Exception: WireGuard connections go down before the report (main §M52), in both modes.** Directly
         before `h.report` the helper reads the active connections (`nmcli -t -f UUID connection show --active`)
         and runs `nmcli connection down uuid <u>` for every active connection whose Paddock-headed keyfile
         `paddock-*.nmconnection` has the type `wireguard`. It deletes nothing, rewrites nothing and does not
         reload at that point; the keyfiles are removed after the report (points 3 and 4). A failed `down` is
         logged, does not stop the helper, and is part of the step's result after the report. Reason: the order
         of point 1 protects the path the report needs, and by ADR 0066 decision 11 a WireGuard tunnel never is
         that path; taking it down first ends VPN access at once instead of after the report window, and a dead
         full tunnel can no longer keep the report from arriving while the guard is stopped. A connection that
         comes up again during the report window (a profile with `autoconnect: true` after a NetworkManager
         restart, or the user) is brought down by the step after the report.
     2. **The report is attempted, not awaited for ever.** `networkProfiles` runs when `h.report` returned,
        whatever it returned: delivered; given up after `uninstall.ReportFor` (30 minutes of retries with a
        back-off from 15 seconds to 5 minutes, plan M8d decision 40 step 10, unchanged); not attempted because
        the helper has no identity to send with; or interrupted. The bound MUST hold for the whole report:
        `h.report` checks the deadline before **every** send, also after a successful batch of spooled events,
        and gives up (returns false) when it has passed — today it is checked only after a failed send, so a
        long spool could run past it. So the VPN keyfiles and keys are gone from the device at most 30
        minutes plus one send timeout after the other steps finished, also when the server never hears of the
        removal; the tunnels themselves are down before the report (point 1a). The step and the directory removal run with `context.WithoutCancel(ctx)`, each command under the
        helper's existing command timeout: a cancelled helper context MUST NOT leave the WireGuard keyfiles in
        place.
     3. **Mode `leave`: WireGuard only.** The step brings Paddock's WireGuard connections that are active
        (again) down (`nmcli connection down uuid <u>`), removes the Paddock-headed keyfiles `paddock-*.nmconnection` whose type is
        `wireguard`, removes `/var/lib/paddock/network/` (device keys, record) and runs `nmcli connection
        reload`. It MUST NOT remove or change a Wi-Fi keyfile or a file below
        `/usr/local/share/ca-certificates/paddock/` and MUST NOT run `update-ca-certificates`: the device stays
        on its networks and keeps its trust. Reason for the exception from "as it is": a WireGuard keyfile holds
        a private key whose peer the server drops with the uninstall (decision 49), and its key file goes with
        `/var/lib/paddock` anyway. The Wi-Fi keyfiles that stay keep their passphrase and their header line; they
        are ordinary NetworkManager connections of the device from then on.
     4. **Mode `reset`: everything.** As built: WireGuard as in point 3, then every Paddock-headed
        `paddock-*.nmconnection`, every `net-*.crt` of Paddock's directory, `nmcli connection reload`,
        `update-ca-certificates`.
     5. **What the report says.** The step cannot be part of the report it waits for. The event's `steps` carries
        `network_profiles: "after_report"` when the step has something to do in the plan's mode, else
        `"skipped"`; `after_report` is not a failure for the outcome. The local summary (`result.json`, written
        by `finish`) carries the step's real result, and its `outcome` is `partial` when the step failed. The
        server stores step values as bounded strings and needs no change; the portal shows `after_report` with
        the message key `uninstall.steps.after_report` ("Runs after the report").
     6. The path that ends early because the self-lock token could not be deleted is unchanged: nothing is
        removed there. The diagnostics rule of decision 64 is unchanged.
     Options weighed for point 1: (a) the whole step after the report (chosen, main §M51): one rule, no
     guess about which connection carries the route, with the WireGuard exception of point 1a; (b) remove the files before, reload after: a reboot or a
     NetworkManager restart in the report window would apply the removal early; (c) keep only the connection
     with the route to the server until after the report: needs route inspection, and the route can change in
     30 minutes.
101. **Guard corrections (amend decisions 59 to 63 and decision 99 point 6).**
     1. **A hold ends with an explicit `up` (review 2, high 1).** After `nmcli connection down`,
        NetworkManager blocks autoconnect for that connection, and nothing in its documentation says that
        rewriting the keyfile and reloading lifts the block. Decision 61's "so NetworkManager connects again"
        is replaced: when a hold ends, the agent writes the keyfile as the bundle says, runs `nmcli connection
        reload`, reads the active connections, and for each profile of the ended hold whose connection is not
        active runs `nmcli --wait 30 connection up uuid <u>`. This `up` is allowed only here and only for a
        profile with an open series and `autoconnect: true` — a connection the guard itself took down and whose
        profile asks to connect by itself. A profile with `autoconnect: false` is never brought up (decision
        61, unchanged). **The user's disconnect wins** (contract point 8; the rule of decision 99 point 5): while a hold is
        running, every `GuardTick` (every 30 seconds) and every `GuardCheckin` reads the active connections,
        and when it finds the profile's connection active it sets `user_activated` on the series and saves
        the record — only the user can have connected it, because the keyfile says `autoconnect=false` and the
        agent runs no `up` during a hold. At the hold's end the keyfile is written and reloaded as above, but
        **no `up` is run for a series with `user_activated`**: a connection the user connected is either still
        active (nothing to do) or was disconnected by the user again (it stays down). The flag is cleared when
        a new round of the series starts. **Second signal, for a connect and disconnect that both fall between
        two reads:** the series stores `hold_started_at` (the time the hold was set, after the guard's own
        `down`), and at the hold's end, before an `up`, the agent reads NetworkManager's time of the last
        successful activation (`nmcli -g connection.timestamp connection show uuid <u>`, seconds since the
        epoch). The `up` is skipped as well when that time is later than `hold_started_at`; a time later than
        the current time (a clock step) counts as later. When the value cannot be read (error, non-zero exit,
        empty, `0` or not a number), the agent logs it and decides by `user_activated` alone.
        When that `up` fails, the profile gets the pending state of decision 99 with `reactivate_left_down =
        true`, and the retry rules of decision 99 point 5 apply (60 s, 300 s, 900 s, `reactivate_failed` in the
        next pass's result). Decision 99 point 6 is narrowed accordingly: the pending state is cleared and no
        `up` is run **while a hold is running** for the profile or its series is of a profile with `autoconnect:
        false`; an open series whose hold has ended does not suppress it.
     2. **A stop between the down and the probe (PDK-1420; review 2, medium 3).** Before the first `nmcli
        connection down` of a trigger the agent saves the profile IDs it is about to take down in the record
        (`guard.probe_down`, sorted), and it clears the list in the same save that stores the probe's outcome.
        A process that finds a non-empty `probe_down` at its first `GuardCheckin` (the agent stopped in
        between) treats that check-in as the probe: it drops from the list every profile that left the record
        or whose connection is active again, and gives the rest to the probe logic with the check-in's result —
        reached: the series of decision 61 start; not reached: `up` for them and `probe_failed_at` (decision
        62). No event of its own. When the agent's context is cancelled after the down, it does nothing more;
        the list is on disk.
     3. **Clock steps (review 2, low 5).** A stored time never holds longer than its own bound: a hold whose
        end is more than its round's length (300 s, 900 s, 3600 s) after the current time is due at once;
        `probe_failed_at` later than the current time does not delay the next evaluation; a
        `reactivate_not_before` more than 900 s after the current time is due at once.
     4. **Record first, event second (review 2, low 7).** A series change is saved before its event is
        emitted, and an event is emitted only after its save succeeded. So that a stop in between loses no
        event, the saved series carries `pending_event` (`"disabled"`, or `"enabled:<reason>"` for a series
        that ended and is deleted after the event); the agent emits it, clears it (or deletes the series) and
        saves again. The saved series also carries `pending_event_at`, the time of the change; the event is
        emitted with that time as its `occurred_at`, also when it is emitted by a later process, so that the
        server's per-profile ordering (point 5) and the attention entry's `since` do not move; `GuardTick` and `GuardCheckin` first complete every `pending_event` they find. A failed
        save therefore emits nothing and changes nothing; a stop between the event and the second save repeats
        one event, which the server takes (point 5).
     5. **Attention per profile (PDK-1419; review 2, medium 4; replaces the storage rule of decision 63).**
        `device_status.network_state` is an object keyed by profile ID; each value is the newest `network.*`
        event of that profile `{type, occurred_at, params}`. `SetDeviceNetworkState` writes one key and only
        when the stored value of **that key** is absent or not newer (the pattern of `SetDeviceLoginState` per
        area). The worker stores a `network.profile_disabled` only when its `profile_id` is a WireGuard profile
        of the organization, and a `network.profile_enabled` only when the key exists; other events of the two
        types are recorded as audit events as before and not stored, so a device cannot grow the object beyond
        the organization's profiles. The attention branch lists a device, with one row as before (`id`
        `network_profile_disabled:<device id>`), while **any** value has the type `network.profile_disabled`:
        `since` is the earliest `occurred_at` among those values, `detail` their number. Audit events and their
        params are unchanged.
     6. **Server and migration.** Points 1 to 4 are agent only. Point 5 changes PDK-1346's own, unmerged
        migration (the comment and the attention branch; the column stays `network_state jsonb`), the query
        `SetDeviceNetworkState`, `setNetworkState` and the attention message of the portal (`detail` is a
        count). No second migration is added. The migration keeps one file and takes the next free number at
        merge time (expected `00204`); no migration that is merged is edited. The measured-plan evidence of the
        attention function (plan M17 amendments) is taken again.

### Interfaces (binding)

```go
// agent/internal/reconcile (record, additive; all omitempty)
type networkGuard struct {
	Series        map[string]guardSeries `json:"series,omitempty"`
	ProbeFailedAt *time.Time             `json:"probe_failed_at,omitempty"`
	ProbeDown     []string               `json:"probe_down,omitempty"`    // profile IDs, decision 101 point 2
}
// guardSeries gains:
//   PendingEvent   string     `json:"pending_event,omitempty"`    // "disabled" | "enabled:<reason>"
//   PendingEventAt *time.Time `json:"pending_event_at,omitempty"` // occurred_at of that event
//   UserActivated  bool       `json:"user_activated,omitempty"`   // seen active during the running hold
//   HoldStartedAt  *time.Time `json:"hold_started_at,omitempty"`  // set with HoldUntil

// agent/internal/uninstall: step value of the report
const stepAfterReport = "after_report"
```

```sql
-- name: SetDeviceNetworkState :exec   (@profile_id text, @state jsonb = {type, occurred_at, params})
INSERT INTO device_status (device_id, organization_id, network_state)
VALUES (@device_id, @organization_id, jsonb_build_object(@profile_id::text, @state::jsonb))
ON CONFLICT (device_id) DO UPDATE
SET network_state = jsonb_set(coalesce(device_status.network_state, '{}'::jsonb), ARRAY[@profile_id::text], @state::jsonb)
WHERE device_status.network_state -> @profile_id::text IS NULL
   OR (device_status.network_state -> @profile_id::text ->> 'occurred_at')::timestamptz
      <= (@state::jsonb ->> 'occurred_at')::timestamptz;

-- attention branch of paddock_attention_conditions() in PDK-1346's migration (replaces the branch of its first form)
SELECT 'network_profile_disabled', d.id, d.hostname, n.since, n.profiles::text, 'network_profile_disabled:' || d.id::text
FROM d JOIN s ON s.device_id = d.id
CROSS JOIN LATERAL (
  SELECT min((e.value ->> 'occurred_at')::timestamptz) AS since, count(*) AS profiles
  FROM jsonb_each(s.network_state) e WHERE e.value ->> 'type' = 'network.profile_disabled') n
WHERE d.state = 'active' AND s.network_state IS NOT NULL AND n.profiles > 0
```

### Additions to §8, §9, §11 and §12

- **§8 unit, uninstall (PDK-1346).** (1) Both modes: the fake `Send` sees every Paddock keyfile, the CA files
  and `/var/lib/paddock/network/` still present; the only calls before it are the active list and `connection
  down uuid <u>` for the active WireGuard connection (no `down` for the active Wi-Fi connection, no `reload`, no
  `update-ca-certificates`); a WireGuard connection that is not active gets no `down`; a failing `down` does not
  stop the report; the
  sent event has `network_profiles: "after_report"`. (2) `leave` with a Wi-Fi keyfile, a WireGuard keyfile
  (active), a CA file: after `Execute` the WireGuard keyfile and the network directory are gone, `connection
  down uuid` and `connection reload` ran, the Wi-Fi keyfile and the CA file are byte for byte what they were, no
  `update-ca-certificates`; `result.json` has `network_profiles: "done"`. (3) `reset`: all three gone, both
  commands ran. (4) `Send` fails for the whole window (fake clock, 30 minutes) → the step still runs in both
  modes, `Delivered` false. (4a) A spool of many batches whose sends all succeed but each advance the fake clock
  by 10 minutes → `h.report` stops before the send that would start after the deadline, returns false, and the
  step runs. (5) No identity (`Send` nil) → the step runs. (6) The context is cancelled during
  the report → the WireGuard keyfile and the network directory are removed. (7) Nothing of Paddock's network on
  the device → `skipped` in the event and in `result.json`. (8) The step fails after a delivered report → event
  `after_report`, `result.json` `failed: …` and outcome `partial`. (9) A foreign keyfile and a `paddock-*` file
  without Paddock's header are untouched in both modes.
- **§8 unit, guard (PDK-1346, `fakesys`, fake clock).** (10) Hold ends, connection not active → keyfile with
  `autoconnect=true`, `connection reload`, active list, `--wait 30 connection up uuid <u>`; connection active
  (the user connected) → no `up`. (10b) During the hold a tick sees the connection active (`user_activated`
  saved), a later tick sees it inactive; the hold ends → keyfile and reload as in (10), **no `up`**; the next
  round of the series starts with the flag cleared. (10c) Never seen active during the hold and `connection.timestamp` before the hold start → `up` as in (10).
  (10d) Never seen active by a tick, `connection.timestamp` after `hold_started_at` → no `up`; the same with a
  timestamp later than the current time. (10e) The timestamp read fails, or returns `0` or an empty value → a
  log line, and the decision of (10b) and (10c) by the flag alone. (11) That `up` fails → pending with `reactivate_left_down`, the next apply pass
  after 60 s runs `up` and reports `reactivate_failed` until it succeeds. (12) A profile with `autoconnect:
  false` in a series → never an `up`. (13) During a running hold a pending reactivation is cleared and no `up`
  runs (decision 99 point 6 as narrowed). (14) Restart between down and probe: a new `Network` with `probe_down`
  in the record; first check-in reached → series start, `profile_disabled` once, the connections stay down;
  first check-in not reached → `up` for the listed ones, `probe_failed_at` set, no event; a listed profile that
  is active again or left the record is dropped without a call. (15) The list is saved before the first `down`
  (a save that fails → no `down`). (16) Hold end 2 hours ahead in round 1 → due at once; `probe_failed_at` in
  the future → the next trigger is evaluated; `reactivate_not_before` 1 hour ahead → due. (17) A failing save
  when a series starts → no event, no keyfile write; the next round tries again. (18) A record with
  `pending_event: "disabled"` at start → exactly one `profile_disabled`, then cleared; with `"enabled:connected"`
  → one `profile_enabled` and the series is gone; in both cases the event's `occurred_at` is the stored
  `pending_event_at`, not the time of the restart.
- **§8 integration, server (PDK-1346).** (19) Two profiles disabled, `profile_enabled` for the first → the device
  is still in the attention list, `detail` `1`, `since` the second's time; `profile_enabled` for the second → it
  leaves. (20) An older event for a profile does not replace its newer one; an event for profile A does not touch
  B's value. (21) `profile_disabled` naming an ID that is no WireGuard profile of the organization, and
  `profile_enabled` for a key that is not stored → audit event recorded, `network_state` unchanged. (22) The
  attention function's evidence as the plan M17 amendments require, with the new branch.
- **§8 gates (PDK-1192, `TestNetworkGates`, both VMs).** *Hold end:* guard case with an `autoconnect` profile and
  the real first hold of 300 seconds (no test switch shortens it), endpoint repaired during the hold → within 60
  seconds after the hold's end the connection is active without any action on the VM, a check-in succeeds, the attention
  entry ends. *Hold end, user disconnected:* the same, but during the hold the test runs `nmcli connection up`
  and, 5 seconds later, `nmcli connection down` on the VM → 60 seconds after the hold's end the connection is
  still down. *Uninstall, `leave`:* a VM with a Paddock Wi-Fi keyfile, a CA and an active WireGuard profile →
  the server has the device's `agent.uninstalled`, the WireGuard connection and keyfile are gone, the Wi-Fi
  keyfile and the CA file exist. *Uninstall, `reset`:* nothing of the three is left, and the report arrived.
- **§9, F-12-13 (org_admin, device user; decision 100).** Given a laptop whose only network is a Wi-Fi profile
  from Paddock, when an `org_admin` removes Paddock from it in mode `leave` or the organization is offboarded,
  then the portal shows the device as retired by its own report, the laptop is still on that Wi-Fi and trusts
  the same CAs afterwards, and it has no Paddock VPN connection any more; in mode `reset` the report arrives
  first and the Wi-Fi profile is gone afterwards.
- **§9, F-12-14 (org_admin; decision 101).** Given a device with two VPN profiles that the guard took down, when
  one of them works again, then the attention list still shows the device with one held profile, and it leaves
  the list when the second works again.
- **§9, F-12-15 (device user; decision 101).** Given a VPN profile that connects by itself and that the guard
  held back, when the hold ends, then the VPN is connected again without the user doing anything; and when the
  agent was restarted while it was testing whether the VPN was the cause, the VPN is not left switched off
  without an entry in the portal.
- **§11 (stop conditions).** On a test VM the connection is not active 60 seconds after `nmcli connection up` at
  a hold's end, or NetworkManager brings a held connection (`autoconnect=false`) up by itself during a hold, or sets
  `connection.timestamp` to a time after the hold start without an activation (on the guard's `down`, on a reload
  or on a keyfile rewrite); the
  attention function's tuple budget is exceeded with the new branch; `Execute` cannot run a step after `h.report`
  without changing the event's schema.
- **§12 (risks).** (4) When NetworkManager's activation time cannot be read, a connect and disconnect that both
  fall inside one 30-second tick of a hold are not seen, and that connection is brought up at the hold's end. (1) A tunnel is taken down before a report that may still fail; the device then has no VPN
  and is still enrolled on the server until an administrator retires it. Accepted: the removal was ordered. (2) In `leave` the Wi-Fi passphrases stay readable for root on the device,
  as they were. (3) A device that is reinstalled without having sent `profile_enabled` leaves its last
  `network_state` on the old device row; that row is retired with the device.

## Amendment 2026-12-17 b (decision 100 point 1a: no Paddock VPN that starts by itself during the report window)

Source: main §M53. It changes point 1a of decision 100 and the sentences of points 1 and 1a that it contradicts;
nothing else changes. Ticket: PDK-1346 (open fix round); one gate case for PDK-1192.

Point 1a took Paddock's WireGuard connections down before the final report and left their keyfiles untouched until
after it. A keyfile with `autoconnect=true` then brings its tunnel up again when the device reboots or
NetworkManager restarts during the report window of up to 30 minutes, while the agent and its guard are stopped.

**Point 1a as amended.** Directly before `h.report`, in both modes and in this order, the helper:
1. rewrites every Paddock-headed keyfile `paddock-*.nmconnection` of the type `wireguard` that contains the line
   `autoconnect=true` so that it reads `autoconnect=false` (one line replaced, mode and owner unchanged, written
   atomically); a keyfile that already says `autoconnect=false` is not written;
2. runs `nmcli connection reload` when at least one keyfile was written;
3. reads the active connections and runs `nmcli connection down uuid <u>` for every active one of these
   connections (unchanged).

The sentence "It deletes nothing, rewrites nothing and does not reload at that point" of point 1a reads: it deletes
nothing and changes no other line of a keyfile. The sentence of point 1 reads: nothing before the report removes a
NetworkManager keyfile, rewrites or reloads one other than the `autoconnect` line of Paddock's WireGuard keyfiles,
brings a connection other than those down, removes a CA file or runs `update-ca-certificates`. Wi-Fi keyfiles are
not touched before the report in any mode. A failed write or reload is logged, does not stop the helper, does not
prevent the `down`, and is part of the step's result after the report. The deletion after the report (points 3 and
4) is unchanged; in `leave` it removes these keyfiles anyway, so, if the uninstall helper completes, no keyfile with a
changed line stays on the device (a reboot in the window leaves it with `autoconnect=false`). A user can still connect such a profile by hand during the window; the step after the report brings it
down.

- **§8 unit (PDK-1346).** Test (1) of Amendment 2026-12-17 a reads: the calls before the fake `Send` are, in
  order, the write of each WireGuard keyfile with `autoconnect=true` (afterwards `autoconnect=false`, every other
  byte the same), one `connection reload`, the active list, `connection down uuid <u>` for each active Paddock
  WireGuard connection; a WireGuard keyfile with `autoconnect=false` is not written and, when it is the only one,
  no reload runs; Wi-Fi keyfiles are byte for byte unchanged at the time of the send. A failing keyfile write → the
  `down` and the report still happen, `result.json` has `failed: …` and outcome `partial`.
- **§8 gates (PDK-1192, `TestNetworkGates`, one VM).** With an active WireGuard profile with `autoconnect: true`
  and the server made unreachable for the VM, start the removal in mode `leave` and reboot the VM while the helper
  retries the report → after the boot no Paddock WireGuard interface exists and `nmcli -g connection.autoconnect
  connection show paddock-<name>` is `no` (or the connection is already gone).
- **§11 (stop condition).** NetworkManager on a test VM brings a connection with `autoconnect=false` up at boot.

## Amendment 2026-12-17 c (decision 99: tickets, a failed read of the active connections, what ends a pending state; which resources are carried; a warning for what an older agent does not get)

Source: PDK-1192 (open plan items of its ticket and result document, and its review 1, finding L5); PDK-1188
reviews 4 to 7; main §M21 and §M26. Decisions 102 to 104. They add to decision 99, to decisions 87 to 93 and to
decisions 29 and 38; no earlier text is rewritten. The
statements "as built" were checked on 2026-12-17 against `agent/internal/reconcile/network.go` and
`network_guard.go` at `cbc3efb7` (branch `PDK-1346-wireguard-guard`, which contains PDK-1188 at `c52a5196`) and
against `server/internal/compiler/secrets.go` and `network.go` at `28aaa5e8`, with probe tests on the agent's fake
system for points 3 to 5 of decision 102. Tickets: one follow-up of PDK-1188 for decision 102 point 5 (agent, not
below `agent/internal/revoke/`); one follow-up of PDK-1187 for decision 104 (compiler); for PDK-1192 the runbook
sentences of decision 102 point 6 and the wording of `docs/operations/upgrade.md` by decision 104 point 5.

102. **Decision 99: who builds it, and three cases it left open.**
     1. **Tickets (corrects the header of Amendment 2026-12-16 e, which names PDK-1188 and PDK-1192 only).**
        Decision 99 is built by four tickets: **PDK-1188** — points 1 to 5 and 8 to 10 (the two reads, the order,
        the bound, the record fields, retry and crash case, held profiles, report-only) and of point 6 the cases
        "left the bundle", "empty address" and `name_conflict`; **PDK-1346** — of point 6 the guard case as
        narrowed by decision 101 point 1 (`networkRecord.guardSuppresses`), the hand-over of a failed `up` at a
        hold's end into the pending state (decision 101 point 1) and the clock rule for `reactivate_not_before`
        (decision 101 point 3); **PDK-1191** — of point 7 the field hint, message key
        `network.wireguard.keepaliveHint` in `en.json` and `de.json`; **PDK-1192** — the gate cases, the stop
        condition and the runbook. A change to decision 99 names all four.
     2. **Terms.** *Recorded profile*: a WireGuard profile whose keyfile is in the record's `files`. *Pending
        state*: the three fields of decision 99 point 4. *Left down*: a pending state with `reactivate_left_down =
        true`.
     3. **The first read of the active connections fails (interpretation of point 1; as built, no code
        change).** Point 1 asks for the UUID in both lists and does not say what holds without a first list.
        Options: (a) skip every rewrite of a recorded WireGuard keyfile in that pass — a failing `nmcli` would then
        hold back a key rotation whose new key the device already reports; rejected; (b) write and never
        reactivate — the tunnel goes dead at the gateway's next fetch without a report (PDK-1188 review 5,
        finding 4); rejected; (c) write, and let the second list decide alone (chosen, as built). The rule:
        - The pass reports `failed` with `nmcli active connections: …` and still creates keys and writes keyfiles.
        - Every recorded profile whose keyfile is rewritten in the pass and which the guard does not suppress
          (decision 101 point 1) becomes pending as in point 4. After the reload the second list decides alone:
          active → `up`; not active → the pending state is cleared, no `up`.
        - So a connection that became active between the start of the pass and the reload is brought up too. That
          goes beyond "in both lists" and is accepted: the connection is active at that moment, and `up` only
          replaces its activation by one made from the new file. An inactive connection is never started by this
          rule.
        - When the second read fails as well, no `up` runs, the pass stays `failed`, the pending state stays, and
          the next pass at or after `reactivate_not_before` decides by the rules of point 5.
        - The removal of a recorded WireGuard keyfile that left the bundle is **not** made in that pass (the
          agent cannot tell whether a `connection down` is needed): the file stays, the pass reports `network
          <path>: the active connections are unknown`, and the next pass removes it. Wi-Fi keyfiles and CA files
          are written and removed as in any pass.
     4. **A keyfile rewritten while its profile is left down (as built, no code change).** When the first read
        succeeded, a profile that is not in the first list is no candidate, so the write does not touch an
        existing pending state: `reactivate_not_before`, `reactivate_attempts` and `reactivate_left_down` stay,
        the pass reports `reactivate_failed: <profile id>`, and the retry at `reactivate_not_before` runs `up`
        with the newest file. The ticket note of PDK-1192 that a rewrite during a pending retry clears
        `reactivate_left_down` describes an earlier fix round and does not hold for `c52a5196`. A pending profile
        that **is** in the first list (its failed `up` left the old activation running) gets a fresh pending state
        by point 4 and its `up` in the same pass.
     5. **A pending state of an earlier pass survives a failed keyfile write and a failed first read (rule; NOT
        as built — follow-up ticket).** Point 5 and point 6 of decision 99 list completely what ends a pending
        state. Two more paths exist in the code at `c52a5196`, and both lose `reactivate_left_down`:
        - *Failed keyfile write.* `Apply` clears the profile's pending state when `WriteFileAtomic` fails for its
          keyfile (PDK-1188 review 5, finding 2: a write that fails in every pass restarted the tunnel in every
          pass). It clears a state that an earlier pass left as well.
        - *Failed first read plus a rewrite.* By point 3 the profile is marked pending anew with
          `reactivate_left_down = false`; the second list does not contain it; the state is cleared.
        In both the connection that the agent's own failed `up` took down stays down, the pass with the failure
        reports the write or read error once, and later passes report `ok`: an `org_admin` no longer sees
        `reactivate_failed` (F-12-12) although the VPN of that device is off. The agent does not bring the
        connection back; the user's reconnect does, with the newest file. Options: (a) accept and document — the
        safe side of contract point 8, but it contradicts the completeness sentence of point 6 and hides a tunnel
        the agent itself ended; (b) keep the earlier state (chosen). **Rule (binding for the follow-up ticket):**
        - A failed write of a WireGuard keyfile leaves the profile's three fields exactly as they were **when the
          pass started** (absent stays absent, so a state the pass itself would have set is not kept: the file did
          not change and the profile is not due, as today).
        - When the first read fails, a profile that is pending at the start of the pass keeps its three fields
          unchanged and is not marked anew; point 3 applies to the profiles that were not pending.
        - Nothing else changes: the kept state follows point 5 (an `up` at or after `reactivate_not_before` when
          the connection is active or left down, at most four failures) and is ended by point 6 and decision 101.
          No loop arises: a kept state runs at most the remaining attempts, and a state set by the failing pass
          itself is still dropped.
        Until the follow-up ticket is merged the behaviour is the one described above; it is on the not-connecting
        side and blocks no release. The follow-up ticket MUST NOT change `reconcile.System`, the record's fields
        or any file below `agent/internal/revoke/`.
     6. **Runbook (PDK-1192, `docs/operations/network-profiles.md`).** The section on rotation states points 3
        and 5 in one sentence each: with a failing `nmcli` the key is still changed and the running tunnel
        reconnected; after a failed reconnect that was followed by a failed keyfile write, the VPN can stay off
        until the user connects it, and the device's configuration status then shows no `reactivate_failed`.
103. **Which resources are carried when a secret cannot be sealed (main §M21; binding for every later resource
     kind).** Decisions 87 to 93 describe the carry and build it for network profiles; they do not say which
     kinds of resource carry. The rule, as built (`secretUse.carry` is set for Wi-Fi and WireGuard uses only, in
     `server/internal/compiler/network.go`):
     1. **Transient failure.** A Transit or server failure that may pass on a retry fails the organization's
        compile round. No bundle is published in that round, every device keeps the bundle it has, and the round
        is retried. No resource is dropped or carried for such a failure.
     2. **Permanent failure for one device, network profile (Wi-Fi, WireGuard and the CA a Wi-Fi profile
        names).** The resource is **never removed for that reason**. A device whose latest published bundle
        contains the resource keeps it exactly as last published (decision 87 case b), with the compile warning
        `secrets_carried`, its reason, and the attention entry of decision 91. The reasons are
        `secrets_unsupported` (the device has no stored key and its agent is at or above `secretsAgent`),
        `secrets_key_invalid`, `secrets_unavailable` and `key_changed`. `key_changed` (main §M26) is the reason
        when the device replaced its encryption key and the fresh seal failed: the copy sealed to the old key is
        carried although the device cannot open it, because the agent keeps a profile's existing files when a
        value does not open (decision 92) while a dropped profile would be removed; whoever holds the old key
        could already open the earlier bundle, so nothing new is exposed. Reason: removing a network can cut the
        device off from its server (design contract point 8). The only removals are the ones decisions 87 and 88
        name: the profile was deleted or no longer targets the device (the administrator's removal wins), an
        agent older than `secretsAgent`, `secrets_truncated`, and a missing copy or sealed row.
     3. **Permanent failure for one device, every other kind of resource that names a secret.** The resource
        MAY be left out of that device's bundle with the warning of its reason (the drop of decision 23). No such
        kind exists in this plan. A later plan that lets a resource name a secret MUST state for that kind
        whether it carries or drops, and MUST choose carry when losing the resource can cut the device off from
        Paddock's server.
     4. **A compile never withholds a device's whole bundle because of a secret** (decision 87, repeated here
        because §M21's first wording, "the device keeps its current bundle", was replaced by it for permanent
        failures and holds only for point 1).
104. **A compile warning for every network profile and desktop policy an older agent does not get (adds to
     decisions 29 and 38; NOT as built — follow-up ticket of PDK-1187).** Decision 7 leaves a file out for an agent
     older than `triggerAgent` and records `agent_too_old`. Decisions 29 and 38 leave the sections `network` and
     `desktop` out for an agent older than `secretsAgent` and `desktopAgent` and name no warning. As built at
     `28aaa5e8` (`server/internal/compiler/compiler.go`, `desktop.go`): an entry that names a secret (a Wi-Fi
     profile with `wpa_psk`, a WireGuard profile with a preshared key) gets `secrets_unsupported` through
     `sealSecrets` (decision 23); a WireGuard profile without a preshared key, a Wi-Fi profile with `wpa_eap`, a CA
     certificate and the desktop policy are left out without any trace. An `org_admin` who assigns a VPN profile
     then sees a device without it and nothing that says why. Options: (a) silence, and the runbook says that
     profiles need the new agent — the cause stays invisible per device, and the attention kind `agent_outdated`
     does not name what is missing; rejected; (b) one warning per left-out item, as decision 7 does for files
     (chosen); (c) one warning per device and section — cheaper, but the configuration status then cannot name the
     profile; rejected.
     1. **Rule.** For a device whose agent is older than `secretsAgent`, every entry of the rendered network
        section (each CA certificate, Wi-Fi profile and WireGuard profile the device would get) that does not
        already get `secrets_unsupported` gets one compile warning `agent_too_old` with the params of decision 7:
        `resource` = the entry's resource ID (`network:ca_certificate:<id>`, `network:wifi:<id>`, `network:wireguard:<id>`, the
        IDs the compiler uses for secret uses and copies) and `required_version` = `secretsAgent`. For a device
        whose agent is older than `desktopAgent` and for which `domain/desktop.Resolve` yields a policy, one
        `agent_too_old` with `resource` = `desktop` and `required_version` = `desktopAgent`.
     2. **Exactly one warning per left-out item.** An entry that names a secret keeps `secrets_unsupported` and
        gets no `agent_too_old`. A Wi-Fi profile that resolution shadows for the device gets none (it would not be
        delivered to a current agent either). A device for which nothing would be rendered gets none.
     3. **Nothing else changes.** The section is still not rendered for that agent, nothing is carried (decision
        87), the warnings count toward `maxDeviceWarnings` like those of decision 7, no attention kind is added, no
        migration, no change of the OpenAPI contract (`agent_too_old` is a known warning code with these params).
        A render error of the network section for such a device stays swallowed as today (the section is not
        delivered); it produces no warning.
     4. **Portal.** No change: the text of `agent_too_old` that PDK-1191 ships ("{resource} is left out on this
        device: it needs agent {required_version} or later.") fits every resource ID.
     5. **Until the follow-up ticket is merged** the behaviour is the silent one. `docs/operations/upgrade.md`
        (PDK-1192) MUST describe what the release does: with the follow-up ticket merged, "every network profile
        and the desktop policy that a device on an older agent does not get is listed as a compile warning
        (`agent_too_old`, or `secrets_unsupported` for a profile with a secret)"; without it, only profiles with
        a secret are listed. The criterion of PDK-1192 "no network section for agents of the previous release,
        with the compile warning" is met in full only with the follow-up ticket; its gate asserts a warning for a
        WireGuard profile without a preshared key and for a Wi-Fi profile with `wpa_psk`.

### Additions to §8, §9 and §12

- **§8 integration (follow-up ticket of PDK-1187; decision 104).** A device with agent `0.1.0-alpha.12` in an
  organization with one CA certificate, one `wpa_psk` Wi-Fi profile, one `wpa_eap` Wi-Fi profile, one WireGuard
  profile without and one with a preshared key, and an enabled desktop policy → the published bundle has no
  `network`, no `desktop` and no `secrets`; the device's warnings are exactly: `agent_too_old` for the CA, the EAP
  profile, the WireGuard profile without a preshared key and `desktop`, each with `required_version`
  `0.1.0-alpha.13`; `secrets_unsupported` for the other two. The same device with agent `0.1.0-alpha.13` and a
  stored key → none of these warnings. A device with the old agent and no profile and no policy → no warning.
- **§9, F-12-16 (org_admin; decision 104).** Given a device whose agent is older than 0.1.0-alpha.13, when an
  `org_admin` assigns it a network profile or switches the desktop policy on, then the device's configuration
  status in the portal lists each item the device does not get, with the agent version it needs.
- **§8 unit (follow-up ticket of PDK-1188, `fakesys`, fake clock; decision 102 point 5).** Start for both: a
  rotation whose `up` fails and leaves the connection inactive (`reactivate_left_down` true, attempts 1, retry in
  60 s). (1) 10 s later a bundle with the next key epoch arrives and the keyfile write fails → the pass is
  `failed` with the write error, the record still has `reactivate_left_down: true`, attempts 1 and the same
  `reactivate_not_before`; the write then works; the pass 60 s after the first failure runs `nmcli --wait 30
  connection up uuid <u>` and is `changed`. (2) The same, but instead of the write the first read of the active
  connections fails → the three fields are unchanged after the pass, and the pass at the retry time runs `up`.
  (3) Unchanged and still required: a keyfile write that fails in four passes for an active connection that was
  not pending → no `up` (`TestNetworkWriteFailsNoUp`); the three cases of `TestNetworkFirstListFails`.
- **§8 unit, already present (PDK-1188; decision 102 points 3 and 4).** `TestNetworkFirstListFails` covers point
  3. Point 4 has no test of its own; the follow-up ticket adds it: left down, next epoch with a working first
  read and the connection inactive → the pass reports `reactivate_failed`, no `up`, the fields unchanged; the pass
  at the retry time runs `up`.
- **§9, F-12-12 (addition; org_admin).** Given a device whose VPN connection the agent's failed reconnect left
  down, when a further profile change for it cannot be written or the active connections cannot be read, then the
  `org_admin` still sees `reactivate_failed` for that device until the reconnect succeeded or the fourth attempt
  failed (after the follow-up ticket; before it the entry ends with that pass).
- **§12 (risks; they add to risk (2) of Amendment 2026-12-16 e).** (5) Until the follow-up ticket of decision 102
  point 5 is merged, a failed reconnect followed, within its retries of about 21 minutes, by a failed keyfile write
  or by a failed first read together with a further keyfile change leaves the VPN off without an entry in the
  portal; the device works otherwise, and the user's reconnect ends it. Two faults must coincide; accepted for
  0.1.0-alpha.13. (6) After the fourth failed attempt the pending state ends by decision 99 point 5 in every case,
  so a connection that was left down stays down then too; unchanged and accepted there. (7) With decision 102
  point 3 a failing `nmcli` read postpones the removal of a WireGuard keyfile whose profile was withdrawn by one
  pass per failure; VPN access is ended on the server side by the peer list (ADR 0066), not by that file.
  (8) Decision 103 point 2 keeps an outdated or unreadable network profile on a device for as long as sealing
  fails for it; the attention entry `secrets_carried` is the only signal, and the administrator's removal of the
  profile or of the device from its audience ends it (decision 88).

## Amendment 2026-12-17 d (decision 120: stored watched units and stored file triggers the agent refuses are left out by the compiler)

Author: architect. Source: PDK-1408, the follow-up that "Known limit of decision 120" (Amendment 2026-12-16 d) names;
its implementer stopped with three questions (which warning code for a trigger, which for a watched unit, drop the
trigger or the file). Maintenance lane: this amendment adds decisions 123–125. The letter `d` is used because an open
documentation branch already carries an "Amendment 2026-12-17 c". The statements "as built" were checked on
2026-12-17 at `2117c482` (`cluster/alpha13-features`). Where it contradicts "Known limit of decision 120", this
amendment wins; decisions 71, 72 and 120–122 are unchanged.

As built: `server/internal/compiler/watch.go::loadWatchedUnits` copies every stored row into the watch section, and
`managedconfig.Resources` copies every stored trigger into the file resource. The agent checks both again
(`agent/internal/reconcile/watch.go`: `policy.ValidateUnit` and the suffix `.service`, one failing unit rejects the
whole watch spec; `agent/internal/reconcile/file.go`: `policy.ValidateTriggers`, one failing trigger rejects the
file resource). Entries are stored only through the API, which validates them, so a failing stored entry exists only
where the check became stricter after it was stored: decision 71 (session-critical units, `.service` only),
decision 120 (leading `-`) and decision 122 (`greetd`, `lxdm`, `xdm`). No such entry is known.

123. **A stored file trigger that fails `policy.ValidateTrigger` is left out; the file stays.** For every file the
     device gets after `gateFiles`, the compiler removes each trigger for which `policy.ValidateTrigger` returns an
     error and renders the file with its remaining triggers, in their stored order (none left: the file resource has
     no `triggers`). Path, mode, owner, group, content and encoding are untouched. Each removed trigger records one
     compile warning `trigger_refused` for the device with the params `resource` (the bundle resource ID
     `file:<path>`, cut to 100 bytes) and `trigger` (the stored trigger, cut to 64 bytes); both cuts are at a rune
     boundary and end in `...`, as `warningResource` cuts. The bounds are smaller than `maxWarningResource` because
     the row holds two free values: 6 × (100 + 64) bytes plus the keys stay below the 1024 bytes of
     `compile_warning.params`.
     Options: (a) leave the whole file out — the agent deletes a file that left its bundle (`File.Remove`), so a valid
     and possibly deployed configuration file would disappear from every device because of one reaction to its
     change; rejected; (b) keep the file, drop the trigger (chosen) — the file content is still what the
     administrator stored and still valid under every other check; the cost is that a change of the file no longer
     reloads or restarts anything by itself, which the warning text says; (c) keep the trigger and let the agent
     refuse the file — the state before this amendment: the file is neither written nor corrected and the cause is
     visible only in the device's resource status; rejected.
     Only the per-trigger check is applied. The list rules of `policy.ValidateTriggers` (at most
     `bundle.MaxFileTriggers`, none twice) never became stricter and are not re-checked; a subset of a valid list
     stays valid under them. A file that `gateFiles` leaves out for an agent before `managedconfig.TriggerAgent`
     records `agent_too_old` only, never `trigger_refused`. The stored row is not changed and stays sensitive
     (decision 4); the warning ends when an administrator removes the trigger from the managed file.
124. **A stored watched unit the agent would refuse is left out; the other watched units stay.** The compiler
     leaves out of the watch section every stored unit for which `policy.ValidateUnit` returns an error or whose
     name does not end in `.service` — exactly the check of `agent/internal/reconcile/watch.go`, so no name the
     compiler lets through can reject the watch spec. All units refused: the bundle has no watch section, as for
     an organization without watched units. Every device that gets the watch section's bundle schema (a v2 device;
     `b.Watch` is set for those only) records one compile warning `watched_unit_refused` per left-out unit with the
     param `unit` (cut by `warningResource`). A v1 device records none: it never got the section.
     Options for the code: (a) reuse `unit_refused` with its text — the text says that Paddock does not manage
     critical units and tells the administrator to delete the managed unit; both are wrong for a watched unit
     (decision 121: watching a critical unit is valid, and there is no managed unit to delete); rejected;
     (b) reword `unit_refused` to cover both — one text can then name neither the place to fix (managed units or
     watched units) nor the reason, and the released meaning of a code would change; rejected; (c) a new code
     (chosen). Decision 121 stands: the compiler applies `ValidateUnit`, never `ValidateManagedUnit`, to watched
     units, so `display-manager.service` and `dbus.service` stay in the watch section.
125. **Two codes join the closed list of compile warnings; `unit_refused` is unchanged.** `trigger_refused` and
     `watched_unit_refused` are added in every place the list lives: the constants in
     `server/internal/compiler/warnings.go`, the three descriptions in `api/openapi/admin.yaml` (the operation
     text of the compile-warning list and the `code` and `params` descriptions of schema `CompileWarning`; the
     field stays a free string, "the list of codes may grow"), `compileWarningCodes` in
     `server/web/src/lib/software.ts`, and `software.compileWarnings.codes.*` and `.text.*` in `en.json` and
     `de.json`. Code, params and texts of `unit_refused` MUST NOT change. Both warnings concern the device only
     (no assignment, no catalog entry), count toward `maxDeviceWarnings` and open no attention entry. Texts
     (binding, ICU):

     | Key | en | de |
     |---|---|---|
     | `codes.trigger_refused` | `File trigger refused` | `Dateiauslöser abgelehnt` |
     | `text.trigger_refused` | `{resource} reaches this device without its trigger {trigger}: Paddock does not run this trigger, because the unit name is not valid or the unit is session- or system-critical (the message bus, a display manager, the login units). A change to the file no longer reloads or restarts that unit. Remove the trigger from the managed file.` | `{resource} erreicht dieses Gerät ohne den Auslöser {trigger}: Paddock führt diesen Auslöser nicht aus, weil der Unit-Name ungültig ist oder die Unit sitzungs- oder systemkritisch ist (der Nachrichtenbus, ein Display-Manager, die Anmelde-Units). Eine Änderung der Datei lädt oder startet diese Unit nicht mehr neu. Entfernen Sie den Auslöser aus der verwalteten Datei.` |
     | `codes.watched_unit_refused` | `Watched unit refused` | `Überwachter Dienst abgelehnt` |
     | `text.watched_unit_refused` | `{unit} is not watched on this device: it is not a service unit name Paddock accepts. The other watched units are still watched. Remove it from the watched units.` | `{unit} wird auf diesem Gerät nicht überwacht: Der Name ist kein Service-Unit-Name, den Paddock akzeptiert. Die übrigen überwachten Dienste werden weiter überwacht. Entfernen Sie den Eintrag aus den überwachten Diensten.` |

### Interfaces (binding)

```go
// server/internal/compiler/warnings.go
WarningTriggerRefused     = "trigger_refused"      // params resource, trigger (decision 123)
WarningWatchedUnitRefused = "watched_unit_refused" // params unit (decision 124)

// server/internal/compiler/files.go
const (
	maxWarningTriggerResource = 100
	maxWarningTrigger         = 64
)

// cutWarningValue is s cut to max bytes at a rune boundary, with "..." when cut; warningResource(id) becomes
// cutWarningValue(id, maxWarningResource) with unchanged results.
func cutWarningValue(s string, max int) string

// refuseTriggers MUST NOT write to e.Files or to a File.Triggers of its input: both back the definitions that every
// device of the compile shares. It returns new slices for what it changes.
func refuseTriggers(e managedconfig.Effective) (managedconfig.Effective, []compileWarning)

// server/internal/compiler/watch.go: refused are the left-out units in stored order; the spec is nil when no unit
// is kept.
func loadWatchedUnits(ctx context.Context, q *pgstore.Queries) (spec *bundle.WatchSpec, refused []string, err error)

// server/internal/compiler/compiler.go, type v2Trust, next to Watch:
WatchRefused []string `json:"-"` // not part of the reconcile digest, as Watch
```

Order in `Compiler.render`: `gateFiles`, then `refuseTriggers`, then `refuseUnits`; the three warning lists are
appended in that order. The `watched_unit_refused` warnings are appended to the device's warnings inside the
existing `if t.v2 { … }` block of `render`, one per entry of `keys.WatchRefused`. `readInputs` assigns both results
of `loadWatchedUnits` (`in.keys.Watch`, `in.keys.WatchRefused`).

### Additions to §4, §8, §9, §11 and §12

- **§4 (non-goals).** No agent change, no change below `pkg/policy`, no migration and no deletion or rewrite of a
  stored row. `managedconfig.Resources`, `managedconfig.GateFiles` and `app.Devices.EffectiveConfig` are not
  changed: the effective-configuration view keeps showing the stored trigger, as it shows a stored managed unit
  that `refuseUnits` leaves out (known difference between that view and the bundle since PDK-1377; a ticket of its
  own, not PDK-1408). No attention entry and no audit event for the two warnings.
- **§8 integration (PDK-1408, `server/internal/compiler`, pattern `TestRefusedStoredUnit`).**
  (1) `TestRefusedStoredTrigger` in `files_test.go`: files inserted directly — `/etc/app/a.conf` with
  `{restart_unit:-x.service,systemd_daemon_reload}`, `/etc/app/b.conf` with `{restart_unit:display-manager.service}`,
  `/etc/app/c.conf` with `{restart_unit:app.service}` — and two v2 devices, agent `0.1.0-alpha.13` and
  `0.1.0-alpha.12`. Current agent: all three file resources are in the bundle; `a.conf` has exactly
  `[systemd_daemon_reload]`, `b.conf` no triggers, `c.conf` exactly `[restart_unit:app.service]`; content and mode
  as stored; exactly two warnings `trigger_refused` with (`file:/etc/app/a.conf`, `restart_unit:-x.service`) and
  (`file:/etc/app/b.conf`, `restart_unit:display-manager.service`), no assignment, no entry. Old agent: none of the
  three files, three `agent_too_old`, no `trigger_refused`. After the two triggers are removed by `UPDATE` and a
  compile: no warning on the current device. A second current device compiled in the same round gets the same
  bundle content for `a.conf` (guards the shared slices).
  (2) `TestRefusedStoredTriggerLongValues` in `files_test.go`: a path `"/opt/" + strings.Repeat("<&", 500)` with the
  trigger `"restart_unit:-" + strings.Repeat("a", 240) + ".service"` on a current agent: the compile succeeds, one
  `trigger_refused` is stored, `resource` and `trigger` both end in `...`, `len(resource) <= 100`,
  `len(trigger) <= 64`.
  (3) `TestRefusedStoredWatchedUnit` in `v2_test.go`: `watched_unit` rows `-x.service`, `wazuh-agent.service`,
  `display-manager.service` and `backup.timer` inserted directly; a v2 and a v1 device. v2: `Watch.Units` is
  exactly `[display-manager.service wazuh-agent.service]`; exactly two warnings `watched_unit_refused` with `unit`
  `-x.service` and `backup.timer`, no assignment, no entry. v1: no watch section, no warning. After the two rows
  are deleted and a compile: no warning. With only `-x.service` stored: the v2 bundle has no watch section and the
  device has one warning.
  `TestRefusedStoredUnit`, `TestFileTriggerGate`, `TestFileTriggerGateLongPath` and `TestWatchSection` stay green
  unchanged.
- **§8 portal (PDK-1408, `server/web/src/__tests__/software.test.ts`).** One case per new code, as the case
  "names a refused managed unit in English and German (PDK-1377)": `compileWarningMessage` returns the key
  `software.compileWarnings.text.<code>`; the English and German texts contain the param values and the title
  strings of decision 125. The existing `unit_refused` case stays unchanged.
- **§9 (acceptance, PDK-1408).**
  - Given a stored watched unit `-x.service` next to valid ones, when the organization is compiled, then the
    agent of every v2 device receives a watch section without it and with all others, and an `org_admin`, `org_operator` or
    `org_auditor` sees on the compile-warning list of the portal, for each such device, "Watched unit refused" naming
    `-x.service` (decision 124).
  - Given a stored file with the trigger `restart_unit:-x.service`, when the organization is compiled, then the
    agent (0.1.0-alpha.13 or later) receives the file resource with the remaining triggers and applies it, and an
    `org_admin`, `org_operator` or `org_auditor` sees "File trigger refused" naming the file and the trigger (decision 123).
  - Given the administrator removed the entry, when the organization is compiled again, then the warning is gone
    from the list.
  - Given a managed unit refused by decision 72, then code and text of `unit_refused` are as before (decision 125).
- **§11 (stop conditions).** A warning row with both params at their bound is refused by the check of
  `compile_warning.params`; the compile of a path as in test (2) fails for a reason other than the warning; a third
  caller of `loadWatchedUnits` exists besides `readInputs` and tests.
- **§12 (risks).** (1) One stored refused watched unit records one row per v2 device of the organization at every
  compile; the row count is bounded by 32 units (`app.MaxWatchedUnits`) per device and ends with the entry;
  accepted, as for `unit_refused`. (2) A file delivered without its trigger is written but the unit keeps running
  with the old content until its next restart; this is the visible, stated trade-off of decision 123 option (b).
  (3) The filter takes effect with the first compile of the organization after the server starts (the reconcile
  round after start recompiles every organization once); no manual step.

## Amendment 2026-12-17 e (WPA-Enterprise keyfiles always carry `identity`; who sets the user's identity; what an edit through NetworkManager does)

Author: architect. Source: the PDK-1192 gate `TestNetworkGates/*/profiles` on both test VMs (the `wpa_eap` profile
never appeared on the device) and main §M71. Decisions 105 to 107, with 106a and 106b. They change the `[802-1x]`
block of §6.5 and narrow the words "no stored identity or password" of decision 27; decision 34 and every other
earlier text stay as they are. Tickets: one follow-up of PDK-1188 (PDK-1442; agent, not below
`agent/internal/revoke/`; it also carries one description text of `api/openapi/admin.yaml`); PDK-1444 for decisions
106a and 106b (uninstall helper); for PDK-1192 the gate cases and runbook sentences named below; PDK-1443 for
decision 107, designed in Amendment 2026-12-17 f. All of them belong to 0.1.0-alpha.13 (maintainer, 2026-12-18).

The letter `e`: this amendment was written as "Amendment 2026-12-17 d" on a documentation branch while
`cluster/alpha13-features` received another amendment of that name (decisions 123 to 125, PDK-1408). A text, a code
comment or a test message that cites "Amendment 2026-12-17 d" for decisions 105 to 107, for "facts 1 to 4" or for the
gate case "EAP identity is the user's" means this amendment.

### What was measured (2026-12-17, both test VMs, sample keyfiles `archprobe-*`, no Paddock profile involved)

Ubuntu 24.04.5 with NetworkManager 1.46.0 and Ubuntu 26.04.1 with NetworkManager 1.54.3 behave identically:

| `eap` | Keyfile `[802-1x]` | `nmcli connection load` |
|---|---|---|
| PEAP | neither `identity=` nor `anonymous-identity=` (what the agent writes today without an anonymous identity) | refused: `invalid connection: 802-1x.identity: property is missing` |
| PEAP | `anonymous-identity=anonymous`, no `identity=` | refused with the same message |
| TTLS | `anonymous-identity=anonymous`, no `identity=` | refused with the same message |
| PEAP | `identity=anonymous`, no `anonymous-identity=` | loaded |
| TTLS | `identity=alice` and `anonymous-identity=anonymous` | loaded |
| — | `identity=` with an empty value | **not measured**; from libnm `verify_identity`: refused with `property is empty` |

Not measured: TTLS without both lines, and PEAP with both; libnm applies the same check to both methods.

So `identity` itself is required; `anonymous-identity` does not replace it (libnm `verify_identity`, called for
PEAP and TTLS). A profile **with** an anonymous identity is refused today too. Further facts the decisions rest on:

1. NetworkManager takes only secrets from a secret agent and silently ignores `identity` there (libnm
   `update_one_secret`: "Silently ignore non-secrets"); GNOME Shell's password dialog shows the user name of the
   profile read-only and returns only the password (`networkAgent.js`, key `null`). Read from the sources of
   NetworkManager 1.46.0 and GNOME Shell 46, not measured. A user's identity therefore reaches a connection only
   by editing the connection (GNOME Settings, `nmcli connection modify`), never by connecting.
2. Measured: on both Ubuntu releases an edit of a Paddock connection through NetworkManager (`nmcli connection
   modify <uuid> 802-1x.identity alice`) **deletes** Paddock's keyfile and stores the connection as
   `/etc/netplan/90-NM-<uuid>.yaml`, rendered to
   `/run/NetworkManager/system-connections/netplan-NM-<uuid>-<id>.nmconnection` (Ubuntu's netplan integration;
   measured for Wi-Fi only, where `<id>` is the SSID — a connection of another type has no such suffix, decision
   126).
   When the keyfile is then written again under `/etc/NetworkManager/system-connections/` with the same UUID and
   `nmcli connection reload` runs, NetworkManager keeps using the netplan copy (`FILENAME` stays the `/run` path,
   `802-1x.identity` stays `alice`), whatever Paddock's keyfile says.
3. Measured: after writing Paddock's keyfile, removing `/etc/netplan/90-NM-<uuid>.yaml` and
   `/run/NetworkManager/system-connections/netplan-NM-<uuid>-*.nmconnection` and running `nmcli connection
   reload`, NetworkManager uses Paddock's keyfile again and nothing else is left behind.
4. Editing a system connection requires authentication for the test VMs' user. Measured over SSH, not in a
   desktop session: `nmcli general permissions` shows
   `org.freedesktop.NetworkManager.settings.modify.system: auth` on both releases. Which password a GNOME session
   asks for (the user's own as a local administrator is expected) is not measured; the lab checklist notes it.

### Decisions

105. **A `wpa_eap` keyfile always has an `identity=` line; without a user's identity it is the fixed text
     `username-not-set` (follow-up of PDK-1188).**
     Options: (a) the agent writes `anonymous-identity=anonymous` when the profile has none — rejected, measured:
     NetworkManager refuses the keyfile all the same; (b) `eap.anonymous_identity` becomes required (422) —
     rejected for the same reason, and it changes the API contract; (c) an identity from the server (a field of
     the profile, or a value the compiler derives per device) — rejected for 0.1.0-alpha.13: one value for all
     devices of a profile is a shared account, which with a stored password is a non-goal (§4), and the bundle
     names no single user of a device, so a derived value needs a design of its own; (d) a fixed placeholder that
     the user replaces once (chosen: no change of the API or the bundle, the profile loads, and GNOME shows the
     placeholder in the user-name field, which tells the user what is missing).
     1. `renderWiFi` (`agent/internal/reconcile/network.go`) MUST write, for `security` `wpa_eap`, the line
        `identity=username-not-set` directly after `domain-suffix-match=` and before `anonymous-identity=`. The
        text is the unexported constant `eapIdentityUnset = "username-not-set"` in that file. It is written for
        PEAP and TTLS, with and without `eap.anonymous_identity`.
     2. `anonymous-identity=` is unchanged: written only when `eap.anonymous_identity` is not empty. No default is
        invented: NetworkManager does not need one, and a RADIUS server that routes by realm gets exactly what the
        administrator entered (`anonymous@example.com`). Without it the outer identity is the value of
        `identity` — the user's name once they set it; the runbook says so.
     3. No change of `pkg/bundle`, of the server's validation, of the admin API schema, of the portal or of its
        texts. `eap.anonymous_identity` stays optional. The agent MUST NOT read an identity from NetworkManager,
        from netplan or from a file, and MUST NOT write any identity other than the constant.
     4. Decision 27's "no stored identity or password" reads: the profile on the server and the bundle hold no
        identity and no password; the keyfile holds the placeholder. The description of `NetworkEAP` in
        `api/openapi/admin.yaml` reads: `WPA-Enterprise settings. The profile stores no identity and no password:
        each user sets their own user name once on the device and enters their own password.` (`make gen` after
        it; a description only, no schema change.)
     5. Upgrade: no release contains the network reconciler yet, so there is no keyfile in the field to migrate.
        On a development device the next pass rewrites the keyfile (the bytes differ) and reloads.

106. **The user's identity is set by editing the connection once; the agent neither keeps nor reverts it in
     0.1.0-alpha.13 on Ubuntu, and that is a stated limit (PDK-1192: gate and runbook).**
     The plan did not cover this: decision 34 calls every local change of a keyfile drift, and the PDK-1192 gate
     case "EAP identity" expected a keyfile without `identity=` and no drift after a user connected. Both
     expectations rest on a premise that fact 1 disproves (an identity entered while connecting) and cannot hold
     (a keyfile without `identity=` does not load).
     1. What a user does (runbook `docs/operations/network-profiles.md`, new section "WPA-Enterprise: the user's
        identity"): GNOME Settings → Wi-Fi → the network's settings → Security → user name and password, or
        `nmcli connection modify paddock-<name> 802-1x.identity <user name>`; the password is asked on the first
        connection and kept in the user's keyring (`password-flags=1`). The edit asks for the user's own password
        (fact 4).
     2. What happens then, by facts 2 and 3: NetworkManager deletes Paddock's keyfile and uses its netplan copy
        with the user's identity. The agent's next pass writes its keyfile again (decision 34, one
        `config.drift_corrected` for `network`) with `identity=username-not-set`; NetworkManager keeps the netplan
        copy. The user is **not** asked again and the connection is **not** broken — the feared loop (the agent
        reverts the identity on every pass) does not exist on Ubuntu.
     3. The limit, to be written into the runbook and `docs/compliance/residual-risks.md` as its own entry by
        PDK-1192: from that edit on, the connection on that device no longer follows the profile. A later change
        of the profile (SSID, method, domain suffix match, anonymous identity, autoconnect) and its deletion do
        not reach the netplan copy; neither does the clean-up of an uninstall, except for WireGuard in both modes
        (decision 106a) and for Wi-Fi in mode `reset` (decision 106b). The CA certificate file
        stays managed, because the copy names it by path. The same holds for a WPA-PSK or WireGuard connection that
        a user edits through NetworkManager (for WireGuard the copy keeps the private key it had at the edit, a
        key rotation then stops that tunnel, and VPN access is still ended on the server side, ADR 0066). The
        operator's remedy today, verified for Wi-Fi (fact 3): remove `/etc/netplan/90-NM-<uuid>.yaml`,
        `/run/NetworkManager/system-connections/netplan-NM-<uuid>.nmconnection` and
        `/run/NetworkManager/system-connections/netplan-NM-<uuid>-*.nmconnection` (decision 126), then `nmcli
        connection reload`;
        for a `wpa_eap` profile the user sets the identity again afterwards.
        (**Superseded for a WireGuard connection by decision 127, Amendment 2026-12-21 a:** neither `/run` name
        exists for that type; its copy is `/etc/netplan/90-NM-<uuid>.yaml` and the rendering
        `netplan-<interface name>.nmconnection`, which NetworkManager drops on the reload after the YAML file is
        removed. The remedy for either type is the wording of decision 131.)
     4. On a distribution without the netplan integration NetworkManager rewrites Paddock's keyfile in place; the
        agent then restores its own bytes (decision 34) and the user's identity is lost at the next pass. Not
        measured — both supported releases have the integration; decision 107 (Amendment 2026-12-17 f) covers
        both forms.
     5. The header line of §6.5 ("local changes are reverted") is not changed.

106a. **Uninstall removes the netplan copy of Paddock's WireGuard connections (PDK-1444; 0.1.0-alpha.13 by the
     maintainer's decision of 2026-12-18).** By decision 106 point 3 a WireGuard connection
     that a user edited through NetworkManager has a netplan copy. Measured for WireGuard on Ubuntu 24.04 and 26.04 (decision 127,
     Amendment 2026-12-21 a): the YAML file and its rendering below `/run` each hold the device's private key of
     that moment and the peer; the copy has no `autoconnect` line, so NetworkManager's default (`yes`) applies. Not
     measured: a profile with a preshared key (assumed to be in the copy as well). The uninstall helper does not know that copy, so two promises of
     decision 100 fail on such a device: the autoconnect rewrite of point 1a changes Paddock's keyfile, which
     NetworkManager does not use, and after points 3 and 4 the copy stays — a private key on a device that left,
     and, with `autoconnect: true` and a full tunnel, a connection to a gateway that no longer accepts the device,
     with no agent and no guard to take it down. Options: (a) name it as a risk only — rejected by the architect:
     the harm is a device without network after an uninstall, and 0.1.0-alpha.13 is the first release with these
     profiles; (b) the helper removes the copy for the UUIDs it already knows (chosen; fact 3 shows the removal
     and a reload suffice); (c) wait for decision 107 — it does not cover the helper either (decision 111).
     1. For every UUID of a Paddock-headed keyfile of the type `wireguard` (the helper's existing list), the
        **netplan copy** is `/etc/netplan/90-NM-<uuid>.yaml` and every `/run` file of decision 126 (the name
        `netplan-NM-<uuid>.nmconnection`, or a name that starts with `netplan-NM-<uuid>-` and ends with
        `.nmconnection`, in `/run/NetworkManager/system-connections`), both below the helper's root.
     2. **Before the report (adds to decision 100 point 1a as amended), both modes:** the helper first removes the
        netplan copy of each of these UUIDs (a missing file is not an error), then rewrites `autoconnect` as
        today; `nmcli connection reload` runs when at least one keyfile was written **or one copy file was
        removed**; then the `down` as today. NetworkManager then uses Paddock's keyfile again, and everything
        decision 100 says applies to it.
     3. **After the report (adds to decision 100 points 3 and 4), both modes:** before it removes the WireGuard
        keyfiles the step removes the netplan copy of the UUIDs its keyfiles name then (a retry of a removal that
        failed before the report; an edit during the report window is point 6); the step's existing reload
        follows.
     4. A failed removal is logged, does not stop the helper, does not prevent the `down`, and is part of the
        step's result (`failed: …`, outcome `partial`), as a failed rewrite is.
     5. The helper MUST NOT remove a netplan copy of a Wi-Fi connection before the report in any mode and MUST
        NOT remove one in mode `leave` at all (the device keeps its networks, decision 100 point 3); mode `reset`
        after the report is decision 106b. It MUST NOT touch any other file below `/etc/netplan` or
        `/run/NetworkManager/system-connections`, and MUST NOT run `netplan`.
     6. Not covered: a WireGuard connection edited after the agent's last pass — before the uninstall or during
        the report window — has no Paddock keyfile when the helper reads the keyfiles (the edit deletes it, fact
        2, and no agent pass writes it again), so the helper does not know its UUID and the copy stays (risk
        (9a)).
     Files: `agent/internal/uninstall/steps.go` and its tests; one gate case in `test/system/network_test.go`; not
     below `agent/internal/revoke/`. It is a ticket of its own (PDK-1444), not PDK-1442: another package, the code
     of PDK-1346, and PDK-1442 must not wait for it.

106b. **Mode `reset` also removes the netplan copy of Paddock's Wi-Fi connections, after the report (PDK-1444;
     maintainer, 2026-12-18, by the rule of main §M51 that a reset removes everything).** In mode `reset` the step
     after the report (decision 100 point 4) removes, for the UUID of every Paddock-headed keyfile of the type
     `wifi`, the netplan copy as defined in decision 106a point 1, together with the copies of decision 106a point
     3 and before it removes the keyfiles; the step's existing `nmcli connection reload` follows. Nothing of it
     happens before the report in any mode — the report goes first, the network clean-up second (decisions 100
     and 101), because the copy can be the device's uplink — and nothing of it happens in mode `leave`. Decision
     106a points 4 (a failed removal), 5 (no other file, no `netplan`) and 6 (a connection without a Paddock
     keyfile is not known to the helper) apply unchanged. Options: (a) remove after the report (chosen); (b) leave
     the copy and name it as a risk — rejected by the maintainer: a reset device would keep a connection, for
     WPA-PSK with its passphrase, that the operator believes removed.

     **Interfaces of decisions 106a and 106b (binding, `agent/internal/uninstall/steps.go`).**

     ```go
     const (
     	netplanDir    = "/etc/netplan"                            // file: 90-NM-<uuid>.yaml
     	netplanRunDir = "/run/NetworkManager/system-connections" // files: netplan-NM-<uuid>.nmconnection, netplan-NM-<uuid>-*.nmconnection
     )

     type paddockNetwork struct {
     	// existing fields unchanged
     	wifiUUIDs []string // UUIDs of the Paddock-headed keyfiles of type wifi
     }

     // removeNetplanCopies removes the netplan copy (plan M22 decision 106a point 1) of every UUID below the helper's
     // root. removed reports whether at least one file was removed; errs has one entry per file that exists and
     // could not be removed.
     func (h *Helper) removeNetplanCopies(ctx context.Context, uuids []string) (removed bool, errs []string)
     ```

     1. `paddockNetwork()` fills `wifiUUIDs` from the `uuid=` line of the Paddock-headed keyfiles whose content has
        the line `type=wifi`, exactly as it fills `wgUUIDs` for `type=wireguard` today; `wgUUIDs` is unchanged.
        `removeNetplanCopies` skips a UUID that is not in the canonical form (36 characters: lower-case hexadecimal
        digits in groups of 8, 4, 4, 4 and 12, separated by `-`) and logs it with `slog.WarnContext`; a skipped
        UUID is neither a failure nor a removal. The check is there because the UUID becomes part of a file name.
     2. `removeNetplanCopies` builds the YAML path as `netplanDir + "/90-NM-" + uuid + ".yaml"` and finds the `/run`
        files with `os.ReadDir(h.path(netplanRunDir))` and the name test of decision 126 "is
        `netplan-NM-<uuid>.nmconnection`, or starts with `netplan-NM-<uuid>-` and ends with `.nmconnection`"; it
        MUST NOT use `filepath.Glob` with the UUID. Files are removed with
        `fsutil.Remove`; `fs.ErrNotExist` (file or directory) is neither a failure nor a removal. An error of
        `os.ReadDir` other than `fs.ErrNotExist` is one entry in `errs`; the YAML files are still tried.
     3. Callers: `wireGuardBeforeReport` calls it with `n.wgUUIDs` before the rewrite loop and reloads when
        `rewritten || removed`; `networkProfiles` calls it after `wireGuardDown` and before the keyfile removal,
        with `n.wgUUIDs` in mode `leave` and with `n.wgUUIDs` followed by `n.wifiUUIDs` in mode `reset`. Its errors
        join the step's failures. No other caller; `present` is unchanged.
     4. The two constants and the name test exist a second time in `agent/internal/reconcile/network.go`
        (Amendment 2026-12-17 f, PDK-1443), unexported. Both copies stay in 0.1.0-alpha.13 on purpose: PDK-1443
        and PDK-1444 then share no file below `agent/` and merge in either order, and the helper matches below
        its own root with `os.ReadDir` while the reconciler goes through `System`. PDK-1444 MUST NOT import or
        export them from `agent/internal/reconcile`. One exported definition in `agent/internal/reconcile`, used
        by both, is part of PDK-1446.

107. **Taking a moved connection back and keeping the user's identity (PDK-1443; 0.1.0-alpha.13 by the
     maintainer's decision of 2026-12-18; designed in Amendment 2026-12-17 f, decisions 108 to 112).** The target
     behaviour: the agent notices that NetworkManager does not use Paddock's keyfile
     for a Paddock UUID, takes the connection back by fact 3, and treats `identity` of a `wpa_eap` connection as
     the user's value (read before the take-back, recorded in `state.json`, rendered instead of the placeholder),
     for all three kinds, with the guard and the reactivation of decision 99 in mind. Amendment 2026-12-17 f is
     that design with its gate cases; nothing of it is built by the follow-up of PDK-1188.

### §6.5, `[802-1x]` block as amended (binding, complete; every other block of §6.5 is unchanged)

```ini
[802-1x]                       # wpa_eap only
eap=<peap|ttls>;
phase2-auth=mschapv2           # ttls: phase2-auth=pap
ca-cert=/usr/local/share/ca-certificates/paddock/net-<ca name>.crt
domain-suffix-match=<value>
identity=username-not-set      # always, this exact text
anonymous-identity=<value>     # only when eap.anonymous_identity is not empty
password-flags=1               # the user's own password, kept in the user's keyring
```

### Files (follow-up of PDK-1188)

| Path | Action | Purpose |
|---|---|---|
| `agent/internal/reconcile/network.go` | change | constant `eapIdentityUnset`, one line in `renderWiFi`, its doc comment names this amendment |
| `agent/internal/reconcile/network_test.go` | change | tests below |
| `agent/internal/reconcile/testdata/network/wifi-peap.nmconnection`, `wifi-ttls.nmconnection` | change | golden files with the new line |
| `api/openapi/admin.yaml`, generated files of `make gen` | change | description of `NetworkEAP` (decision 105 point 4) |
| `changelog.d/<ticket id>.fixed.md` | new | "WPA-Enterprise Wi-Fi profiles now appear on devices" in operator words |

Not touched by that ticket: `pkg/bundle/`, `server/internal/`, `server/web/src/` other than generated files,
`agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `network_guard.go`, `test/system/` and
`docs/operations/` (PDK-1192 owns the last two).

### Additions to §8, §9, §11 and §12

- **§8 unit (follow-up of PDK-1188, `agent/internal/reconcile/network_test.go`).**
  1. `TestNetworkKeyfileGolden`: the two EAP golden files contain `identity=username-not-set` between
     `domain-suffix-match=` and `anonymous-identity=`; the PSK and WireGuard golden files are byte for byte
     unchanged.
  2. New `TestNetworkKeyfileNMRequiredProperties`. A test helper `checkNMRequired(keyfile []byte) error` parses the
     keyfile (sections, `key=value`, `#` comments) and returns an error naming the first rule broken. The rules are
     NetworkManager's own, as measured above and as libnm 1.46.0 and 1.54.3 verify them: (R1) `[connection]` has
     non-empty `id`, `uuid`, `type`; (R2) `type=wifi` needs `[wifi]` with a non-empty `ssid`; (R3)
     `key-mgmt=wpa-eap` needs a section `[802-1x]` with a non-empty `eap`; (R4) with `eap` `peap` or `ttls`,
     `identity` is present and not empty — `anonymous-identity` does not satisfy this rule; (R5) with `eap` `peap`
     or `ttls`, exactly one of `phase2-auth` and `phase2-autheap` is present. The test renders, through the
     reconciler with the fake system, five profiles — `wpa_psk`; PEAP and TTLS, each with and without
     `eap.anonymous_identity` — and requires `checkNMRequired` to return nil for each keyfile written. It also
     proves the helper can fail: the two refused shapes measured above (no identity; only
     `anonymous-identity=anonymous`) and the one taken from libnm (`identity=` with an empty value) each return an
     error that names R4, and a
     keyfile with both `phase2-auth` and `phase2-autheap` returns one that names R5. The helper MUST NOT call
     `nmcli` or any library outside the Go standard library.
  3. New case in the drift tests: after an apply, the EAP keyfile on the fake system is replaced by the same bytes
     with `identity=alice`; the next apply writes the golden bytes again, reports `Changed` and calls `nmcli
     connection reload` once (decision 34 unchanged; the agent keeps no identity).
- **§8 unit (PDK-1444, decisions 106a and 106b, `agent/internal/uninstall/uninstall_test.go`).** With a Paddock WireGuard keyfile
  (`autoconnect=true`), its YAML and its `/run` file below the test root, plus a YAML and a `/run` file of another
  UUID and the netplan copy of a Paddock Wi-Fi UUID: (1) the calls before the fake `Send` are, in order, the
  removal of the two copy files, the keyfile write, one `connection reload`, the active list, the `down`; (2) with
  `autoconnect=false` in the keyfile and a copy present, the reload still runs; without a copy and without a
  rewrite no reload runs (unchanged); (3) after the helper, in `leave` and in `reset`, no file of the WireGuard
  UUID exists in the three directories, and the files of the other UUID are byte for byte unchanged; in `leave`
  the copy files of the Wi-Fi UUID are byte for byte unchanged, in `reset` they are gone (decision 106b); (4) a
  copy file that cannot be removed → the `down` and the report still happen, `result.json` has `failed: …` and
  outcome `partial`; (5) in both modes, inside the fake `Send`, the copy files of the Wi-Fi UUID still exist (the
  report goes first); (6) a Paddock-headed Wi-Fi keyfile whose `uuid=` value is `../../x` or `*` → no file outside
  the keyfile itself is removed and the step is `done`.
- **§8 gates (PDK-1444, `TestNetworkGates`, case `uninstall`, the VM that runs mode `leave`).** With an active WireGuard profile with
  `autoconnect: true`, `sudo nmcli connection modify paddock-<vpn> ipv4.dns 192.0.2.53`, wait one drift pass
  (Paddock's keyfile is back), then the removal in mode `leave` → after it no file whose name contains the
  connection UUID exists below `/etc/netplan`, `/run/NetworkManager/system-connections` and
  `/etc/NetworkManager/system-connections`, `nmcli connection show uuid <uuid>` exits 10, no interface `wg-…` of
  the profile exists, also after a reboot. The case also records, for the result document, whether the YAML held
  the private key (the "not measured" of decision 106a) and whether the YAML still existed when the removal was
  requested (with PDK-1443 merged the agent takes the copy back in that drift pass, and the case then proves the
  end state, not the helper; the unit tests prove the helper). Decision 106b has no gate case of its own: the unit
  tests (3) and (5) cover it, and the `reset` run of the case `uninstall` stays as it is. Stop condition: the copy is not at the paths of decision 126,
  or NetworkManager keeps the connection after the removal and the reload.
- **§8 gates (PDK-1192, `TestNetworkGates`, both VMs).**
  1. Case `profiles`: the `wpa_eap` profile is created **without** `anonymous_identity` (as today) and
     `nmcli -g 802-1x.identity connection show paddock-<eap>` prints `username-not-set`; the NetworkManager
     journal since the start of the case has no line `failed to load connection` for a `paddock-` keyfile. This is
     the check against a real NetworkManager; it MUST NOT be replaced by a unit test.
  2. Case "EAP identity is the user's", replacing its present expectations (architect decision 106, not a weakened
     test: the old expectations could not be met by any keyfile NetworkManager loads): (i) `sudo nmcli connection
     modify paddock-<eap> 802-1x.identity gate-user`; the gate's command also sets `ipv4.method link-local` and
     `ipv6.method link-local` in the same edit, because the test access point serves no DHCP — that changes only
     the user's netplan copy and no expectation on Paddock's keyfile, and MUST NOT be "corrected" back to the
     literal command (PDK-1192 review 10); (ii) `nmcli --wait 90 connection up paddock-<eap>
     passwd-file <file>` where the file has only the line `802-1x.password:<password>` — the connection comes up
     against the hostapd access point; (iii) after two drift passes the connection is still active,
     `nmcli -g 802-1x.identity connection show paddock-<eap>` prints `gate-user`, Paddock's keyfile exists with
     the line `identity=username-not-set` and without `gate-user`, and the device sent exactly one
     `config.drift_corrected` for `network` since step (i); (iv) clean-up, so that the later cases see a managed
     connection: bring the connection down, remove `/etc/netplan/90-NM-<uuid>.yaml` and
     `/run/NetworkManager/system-connections/netplan-NM-<uuid>-*.nmconnection` (a Wi-Fi connection: the form with
     the SSID, decision 126), `nmcli connection reload`, and
     require `nmcli -g 802-1x.identity connection show paddock-<eap>` to print `username-not-set` and `nmcli -t -f
     NAME,FILENAME connection show` to name Paddock's keyfile for it.
- **§8 lab checklist (PDK-1192, `network-profiles.md`, point 2).** It reads: a WPA-Enterprise profile (PEAP and
  TTLS) with the lab RADIUS server's CA and its domain appears in GNOME's Wi-Fi list; before the user's edit the
  password dialog shows the user name `username-not-set` and the connection fails; after the user set their user
  name in GNOME Settings and entered the password the connection comes up and comes up again after a reboot
  without a question; `journalctl -u paddock-supervisor` shows one drift of `network` and no more. Whether the
  edit in GNOME Settings asks for the administrator password is noted in the result.
- **§8 documents (PDK-1192).** `network-profiles.md`: the table row for Wi-Fi reads "… CA, domain suffix match, an
  optional anonymous identity and the placeholder identity `username-not-set`, never the user's password; the
  user's identity only in NetworkManager's own copy after the user set it"; the new section of decision 106 point
  1 with the limit of point 3 and the remedy; a sentence that without an anonymous identity the user name is sent
  outside the TLS tunnel. `docs/compliance/residual-risks.md`: the entry of decision 106 point 3.
- **§8 documents (PDK-1444).** `docs/operations/uninstall.md`: the sentence before the report names the removal of
  the netplan copy of an edited VPN connection; the table row `network_profiles` names, for both modes, the copy
  of an edited VPN connection and, for `reset`, the copy of an edited Wi-Fi connection.
  `docs/operations/network-profiles.md`, section "Removing Paddock from a device": the same two facts and the
  limit of decision 106a point 6. `docs/compliance/residual-risks.md`: in the entry of decision 106 point 3 the
  words about the clean-up of a removal read as decision 106 point 3 above.
- **§9.** F-12 (operator, device user): Given a `wpa_eap` Wi-Fi profile with or without an anonymous identity,
  when the device applied its bundle, then `nmcli connection show` on the device lists `paddock-<name>` and the
  network is offered in GNOME's Wi-Fi list with the profile's CA and domain; when the user sets their user name
  once and enters their password, then the device connects and keeps connecting without a further question.
- **§11 (stop conditions).** (1) NetworkManager on a test VM refuses a keyfile rendered by decision 105. (2) In
  gate case 2 the connection does not come up after step (i) with the password alone, does not stay active
  through the two drift passes, or more than one `config.drift_corrected` arrives. (3) Fact 2 or 3 does not
  reproduce on a VM (the keyfile is rewritten in place, or the clean-up of step (iv) does not give the connection
  back to Paddock's keyfile). In each case: report to the architect, change no expectation.
- **§12 (risks and open points).** (9) Until decision 107 is built, every `wpa_eap` connection is unmanaged on a
  device from the moment its user set their identity, and any Paddock connection a user edits through
  NetworkManager is too (decision 106 point 3); it ends with PDK-1443 (Amendment 2026-12-17 f) in the same
  release. In mode `leave` the netplan copy of a Wi-Fi connection stays on the device by intent (with its
  passphrase for WPA-PSK), as the keyfile does. (9a) Until PDK-1444 is merged, an uninstall leaves the netplan
  copy of an edited WireGuard connection on the device — the private key, and with `autoconnect: true` a tunnel
  that starts by itself towards a gateway that dropped the peer — and a `reset` leaves the copy of an edited Wi-Fi
  connection; after PDK-1444 this remains only for an edit made after the agent's last pass, before the
  uninstall or during its report window (decision 106a point 6), in which case no Paddock keyfile names the UUID. VPN access is ended on the server side in every case (ADR 0066).
  (10) Facts 1 (sources only) and 4 (measured over SSH, not in a desktop session) are confirmed or refuted
  by gate case 2 and the lab checklist. (11) Not measured: whether `nmcli connection reload` after the agent's
  rewrite disturbs an active connection that runs from the netplan copy; gate case 2 step (iii) decides it.
  **Open question 1 (maintainer), answered 2026-12-18:** decision 107 moves into 0.1.0-alpha.13 — Amendment
  2026-12-17 f, PDK-1443, with its gate cases before the release regression; decisions 106a and 106b (PDK-1444)
  are part of 0.1.0-alpha.13 too. **Open question 2 (maintainer):** should a later release let the
  compiler supply the identity per device (option c of decision 105)? Default: not planned; it needs a rule for
  which user of a device is meant and an identity format per organization.

## Amendment 2026-12-17 f (decision 107 as a design: the agent takes a moved connection back and keeps the user's identity)

Author: architect. Status: **accepted for 0.1.0-alpha.13** (maintainer, 2026-12-18; open question 1 of Amendment
2026-12-17 e). Until PDK-1443 is merged, decision 105 point 3 and decision 106 hold as written. Decisions 108 to
112. They build on the facts measured for Amendment 2026-12-17 e (facts 1 to 4 there) and on PDK-1442 (decision
105) being merged. Ticket: PDK-1443 (agent, not below `agent/internal/revoke/`) with its gate case in
`test/system/network_test.go` and the runbook sentences. This amendment was written as "Amendment 2026-12-17 e" on
a documentation branch, citing the WPA-Enterprise amendment as "Amendment 2026-12-17 d"; a text that cites it so
for decisions 108 to 112 means this amendment.
The statements about the code were checked against `agent/internal/reconcile/network.go` at `0e24db7a`.

Terms. The **connection UUID** of a profile is `connectionUUID(device ID, profile ID)` (decision 31). A profile's
**netplan copy** is the file `/etc/netplan/90-NM-<connection UUID>.yaml` and every file in
`/run/NetworkManager/system-connections/` whose name is `netplan-NM-<connection UUID>.nmconnection`, or starts with
`netplan-NM-<connection UUID>-` and ends with `.nmconnection` (decision 126). A profile is **moved** when at least one file of its netplan copy exists. The **user's identity**
of a `wpa_eap` profile is the value of `802-1x.identity` that a user set on the device.

108. **Detection without a command.** In every pass (`Plan` and `Apply`) the reconciler decides for every Wi-Fi and
     WireGuard profile that has a keyfile in the desired state or in the record whether it is moved, with
     `System.ReadFile` on the YAML path and `System.ReadDir` on `/run/NetworkManager/system-connections`. A missing
     directory or file means "not moved". Options: (a) ask NetworkManager for `FILENAME` in every pass — exact on
     every distribution, but one `nmcli` call per pass on every device, and an unchanged pass calls nothing today
     (`TestNetworkKeyfileGolden`); (b) the paths of fact 2 as corrected by decision 126 (chosen: no call in an unchanged pass; both
     supported releases use exactly these paths). A pass on a device that is not moved and whose files are as
     wanted MUST still call no command.

109. **The user's identity is the user's; the agent keeps it.** This replaces decision 105 point 3's last sentence
     and decision 106 point 4 from the release that contains PDK-1443.
     1. The record gets `eap_identity` (`map[string]string`, profile ID → identity, omitted when empty). `sanitize`
        drops an entry whose key is not a canonical profile ID or whose value is not valid by point 3, with the
        problem `record_path_refused: eap_identity <key>`. The entry of a profile is deleted when its keyfile
        leaves the record.
     2. `renderWiFi` writes `identity=<kfString(recorded identity)>` for a `wpa_eap` profile that has an entry,
        else `identity=username-not-set` (decision 105). Nothing else of the keyfile changes.
     3. A valid identity is 1 to 255 bytes of valid UTF-8 without a character below U+0020 and without U+007F, and
        is not `username-not-set`. Anything else is treated as "no identity" (the entry is not written, an
        existing entry stays).
     4. **When it is read.** In `Apply`, for a `wpa_eap` profile that is not held, when the profile is moved or its
        keyfile is not as wanted (`fileIsWanted` false for the keyfile rendered with the recorded identity), the
        reconciler runs once `nmcli --escape no -g 802-1x.identity connection show uuid <connection UUID>` before
        any write: exit 0 with a valid value → that value is recorded and the keyfile rendered with it; exit 0 with
        another value, or exit 10 (no such connection: the first apply of a profile) → the recorded state stays;
        any other result → the profile is **skipped** in this pass: its keyfile is not written, its netplan copy
        is not removed, and the resource fails with `network <keyfile path>: the user's identity could not be
        read`, so that an identity is never overwritten unread. `Plan` reads nothing from NetworkManager.
     5. The identity MUST NOT appear in a log line, an event, the health report, the check-in or the diagnostics
        bundle; it exists in the record (0600 root), in the keyfile (0600 root) and in NetworkManager. The
        network record MUST NOT be added to the diagnostics content list.
     Options for where the identity lives: (a) only in NetworkManager's copy, never taken back — today's limit
     (decision 106 point 3); (b) on the server per device — a contract change and personal data in the control
     plane for no benefit; (c) on the device, in the agent's record (chosen).

110. **Taking a moved connection back (all kinds).** In `Apply`, enforce mode, for every moved profile:
     1. *In the desired state and not held:* after the identity was read (decision 109 point 4, `wpa_eap` only)
        the keyfile is written when it is not as wanted (existing write path); then, only when the keyfile is as
        wanted on disk, the YAML file and the `/run` files of the netplan copy are removed with `System.Remove`
        (a missing file is not an error) and `PendingReload` is set — it is set and the record saved **before**
        the first removal, as for every keyfile write. The existing `nmcli connection reload` of the pass follows
        (fact 3). A failed removal fails the resource and is retried in the next pass.
     2. *Held* (decisions 87 to 92: unreadable secret, missing CA, name conflict): not taken back; the netplan
        copy is then the only working form of the connection.
     3. *No longer in the desired state* (the profile left the bundle, or a WireGuard profile lost its address):
        the netplan copy is removed together with the keyfile in `removeConnections`, after the `nmcli connection
        down` of an active WireGuard connection and under the same conditions; when Paddock's keyfile is already
        gone the copy is still removed.
     4. *WireGuard and decision 99.* Removing the netplan copy of a WireGuard profile counts as a rewrite of its
        keyfile: the active connections are read before the first write (`needList`), and the reactivation state
        is set by the same rule as for a written keyfile (active before the pass, in the record before the pass,
        not suppressed by the guard). The guard's rendering (`autoconnect=false` while holding) applies to the
        keyfile taken back.
     5. The reconciler MUST NOT remove, read or change any other file under `/etc/netplan` or
        `/run/NetworkManager/system-connections`, MUST NOT run `netplan`, and MUST NOT run `nmcli connection
        delete`.
     6. `Plan` adds the line `network take back paddock-<name>` for every moved profile of points 1 and 3; a
        report-only device plans only.
     7. The pass reports `Changed`, so a take-back is one `config.drift_corrected` for `network`, as any drift
        (decision 34 unchanged). No new audit code, no new event, no change of the bundle, the API or the server.
     Options: (a) `nmcli connection delete uuid` then reload — measured to work, but it deletes through
     NetworkManager while Paddock's keyfile carries the same UUID and takes an active connection down; (b) remove
     the two files and reload (chosen, fact 3).

111. **Uninstall.** The helper's network clean-up (decision 100) is not changed by PDK-1443; PDK-1443 MUST NOT
     touch `agent/internal/uninstall/`. The helper's own handling of a netplan copy is decisions 106a and 106b
     (PDK-1444, same release): it removes the copy of a WireGuard connection in both modes and of a Wi-Fi
     connection in mode `reset`, for every UUID a Paddock keyfile names. What remains with both tickets merged: a
     connection edited through NetworkManager after the agent's last pass has no Paddock keyfile at the uninstall
     (decision 106a point 6) and keeps its netplan copy. The window is one drift interval in short; exactly, it
     runs from the agent's last pass until the helper reads the keyfiles after the report, which is at most one
     drift interval plus the time the removal takes to prepare and to report (the report is retried for up to 30
     minutes when the server cannot be reached). It stays in
     `docs/compliance/residual-risks.md` in the reduced form of §12 below. The helper keeps finding UUIDs through
     Paddock's keyfiles only in 0.1.0-alpha.13 (main §M77, 2026-12-18); deriving them from the agent's network
     record, which would close the window, is PDK-1446 for 0.1.0-alpha.14 and needs an amendment of its own first.
     **Residual risk, binding wording** for RR-173, for `docs/operations/uninstall.md` and for the section
     "Removing Paddock from a device" of `docs/operations/network-profiles.md` (PDK-1444 writes it; PDK-1443 keeps
     it when it reduces RR-173 by decision 112): "A Paddock connection that a user edits through NetworkManager
     after the agent's last pass and before Paddock is removed keeps NetworkManager's netplan copy
     (`/etc/netplan/90-NM-<uuid>.yaml`) on the device, in mode `leave` and in mode `reset`: at that moment no
     Paddock keyfile names the connection, so the removal does not know it. The window is one drift interval before
     the removal starts, plus the time the removal itself takes until it has sent its report (up to 30 minutes
     when the server cannot be reached). For a
     VPN connection the copy holds the device's private key of that moment in two files: that file and
     NetworkManager's rendering of it below `/run/NetworkManager/system-connections` (measured on Ubuntu 24.04 and
     26.04). VPN access is ended on the server side in every case. To remove it by hand: delete
     `/etc/netplan/90-NM-<uuid>.yaml`; for a Wi-Fi connection also delete
     `/run/NetworkManager/system-connections/netplan-NM-<uuid>-<network name>.nmconnection`; then run `nmcli
     connection reload`. For a VPN connection NetworkManager drops its rendering
     (`/run/NetworkManager/system-connections/netplan-<interface name>.nmconnection`) with that reload. Before
     that, `nmcli -t -f NAME,UUID,FILENAME connection show` names the connection's UUID and its rendering;
     afterwards it no longer lists the connection. The rendering does not survive a restart of the device on its
     own; the YAML file does." (Wording as replaced by decision 131, Amendment 2026-12-21 a, as revised.)

112. **What replaces the limit of decision 106.** With PDK-1443 merged, the runbook section "WPA-Enterprise: the
     user's identity" reads: the user sets their user name once; the agent keeps it, and the connection keeps
     following the profile. The residual-risk entry of decision 106 point 3
     (`docs/compliance/residual-risks.md`) is reduced to decision 111 and to
     distributions whose NetworkManager stores an edited connection elsewhere than decision 126 (not supported, not
     measured). The operator's manual remedy is removed from the runbook.

### Interfaces (binding)

```go
// agent/internal/reconcile/network.go
const (
	netplanDir          = "/etc/netplan"                            // file: 90-NM-<connection UUID>.yaml
	netplanRunDir       = "/run/NetworkManager/system-connections" // files: netplan-NM-<connection UUID>.nmconnection, netplan-NM-<connection UUID>-*.nmconnection
	eapIdentityMaxBytes = 255
)

type networkRecord struct {
	// existing fields unchanged
	EAPIdentity map[string]string `json:"eap_identity,omitempty"` // profile ID -> the user's identity
}

// renderWiFi gains the identity as its last parameter; "" renders eapIdentityUnset.
func renderWiFi(deviceID string, w bundle.NetworkWiFi, psk []byte, caCert, identity string) []byte

// MsgIdentityUnread is the reason a wpa_eap profile is skipped in a pass (decision 109 point 4).
const MsgIdentityUnread = "the user's identity could not be read"
```

No new method on `System`; `ReadFile`, `ReadDir`, `Remove` and `Nmcli` suffice. No new dependency. `netplanDir`,
`netplanRunDir` and the name test of the netplan copy stay unexported; the removal helper keeps its own copy of
them in 0.1.0-alpha.13 (decision 106b, interface point 4, with the reason), and PDK-1443 MUST NOT export them. One
exported definition for both is part of PDK-1446.

### Additions to §8, §9, §11 and §12

- **§8 unit (PDK-1443, `agent/internal/reconcile/network_test.go`, fake system).**
  1. Not moved, files as wanted → `Apply` is `OK` and calls no command (the existing assertion still holds).
  2. `wpa_eap`, moved (YAML and `/run` file present, Paddock's keyfile absent), the fake `nmcli` returns `alice`
     → the keyfile is written with `identity=alice` and passes `checkNMRequired`; both copy files are removed;
     one `connection reload`; the record has `eap_identity[<id>] = "alice"`; result `Changed`. The next pass is
     `OK` without a command and without the identity query.
  3. Same start, the identity query exits 10 → keyfile with `identity=username-not-set`, copy removed.
  4. Same start, the identity query exits 1 → no keyfile write, copy still present, the result fails with
     `the user's identity could not be read`; the PSK profile of the same section is still written.
  5. In-place form: the keyfile's bytes differ, not moved, the query returns `bob` → rewritten with
     `identity=bob`. A recorded `alice` and a query that returns `username-not-set` or an empty line → `alice`
     stays.
  6. Invalid identities (a value with `\n`, with U+007F, of 256 bytes, invalid UTF-8) are not recorded and never
     reach a keyfile; an identity with a leading space and one with a backslash are rendered escaped (`\s`, `\\`).
  7. Only the YAML exists and the keyfile is already as wanted → no keyfile write, YAML removed, one reload,
     `Changed`.
  8. Held profile (unreadable PSK secret) that is moved → nothing removed, no query.
  9. The profile left the bundle and is moved → keyfile and copy removed, `eap_identity` entry deleted; with
     Paddock's keyfile already absent the copy is removed too.
  10. WireGuard, moved, active before the pass → copy removed, reload, then `--wait 30 connection up uuid` by
      decision 99; not active → no `up`; guard holding → the keyfile taken back has `autoconnect=false`.
  11. A failing `Remove` of a copy file → the resource fails, `PendingReload` stays set, the next pass completes.
  12. `Plan` on a moved profile returns `network take back paddock-<name>` and calls no command.
  13. `sanitize`: an `eap_identity` key that is not a profile ID, and an invalid value, are dropped with the
      problem named in decision 109 point 1.
  14. A file `90-NM-<other uuid>.yaml` and a `/run` file of another UUID are never removed (decision 110 point 5).
  15. No log line and no `Result` message of tests 2 to 6 contains the identity.
- **§8 gates (PDK-1443, `TestNetworkGates`, both VMs; replaces case 2 of Amendment 2026-12-17 e).**
  Case "EAP identity is the user's". The order is fixed by one fact: Paddock's Wi-Fi keyfile always says
  `method=auto` for IPv4 and IPv6 (§6.5), and the test access point serves no DHCP and no router advertisement, so
  a connection can only be **brought up** from the user's netplan copy with its `link-local` settings, never from
  the keyfile taken back. The gate therefore connects before the take-back and requires the connection to stay up
  through it; it MUST NOT run `nmcli connection up` for this connection after step (ii), and the harness gets no
  DHCP server (a new package on the test VMs for one case; the lab checklist covers a real network).
  (i) With the agent stopped (`sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd`, so that no pass
  falls between the edit and the connection): `sudo nmcli connection modify paddock-<eap> 802-1x.identity
  gate-user ipv4.method link-local ipv6.method link-local` (the command of Amendment 2026-12-17 e, gate case 2
  step (i), unchanged) → the YAML of the netplan copy exists; (ii) `nmcli --wait 90 connection up paddock-<eap>
  passwd-file <file>` comes up against the hostapd access point, from the netplan copy — `<file>` has exactly the
  two lines `802-1x.identity:not-the-user` and `802-1x.password:<the password of gate-user>`, and directly after the
  activation `nmcli -g 802-1x.identity connection show paddock-<eap>` prints `gate-user` (decision 130, Amendment
  2026-12-21 a; the earlier text "only `802-1x.password:`" could not work with nmcli);
  then `sudo systemctl start paddock-supervisor`; (iii) the take-back while connected — within two drift passes
  after the start: the connection is still active, `nmcli -t -f NAME,FILENAME connection show` names
  `/etc/NetworkManager/system-connections/paddock-<eap>.nmconnection` for it, that file has the line
  `identity=gate-user` and `method=auto` in `[ipv4]`, `nmcli -g 802-1x.identity connection show paddock-<eap>`
  prints `gate-user`, `/etc/netplan/90-NM-<uuid>.yaml` does not exist, the NetworkManager journal since step (ii)
  has no new password request for the connection, and the device sent exactly one `config.drift_corrected` for
  `network` since step (i); (iv) with the connection active and the agent running, `sudo nmcli connection modify
  paddock-<eap> connection.autoconnect yes` (a second edit) → after two drift passes the connection is still
  active, the keyfile is Paddock's again with `identity=gate-user` and `autoconnect=false`, and one more
  `config.drift_corrected` arrived; two further passes send none; (v) the administrator changes the profile's
  `domain_suffix_match` → the keyfile has the new value and still `identity=gate-user`; (vi) the profile is
  deleted → `nmcli connection show paddock-<eap>` fails with exit 10 and no file of the netplan copy exists. No
  manual clean-up of a netplan copy remains in the gate.
  Case "a moved VPN connection is taken back" (one VM): with an active WireGuard profile,
  `sudo nmcli connection modify paddock-<vpn> ipv4.dns 192.0.2.53` → within two drift passes `FILENAME` is
  Paddock's keyfile, the YAML is gone, the tunnel is up and `wg show <interface> public-key` is the key the
  server lists.
- **§9.** F-12 (device user): Given a `wpa_eap` profile on the device, when the user set their user name once,
  then the device connects with it after every later bundle, also after the administrator changed the profile.
  F-12 (operator): Given a user edited a Paddock connection through NetworkManager, when the next drift pass ran,
  then the connection follows the profile again (one drift entry for `network` on the device's page), and a
  deleted profile leaves no connection of that name on the device.
- **§11 (stop conditions).** (1) After the take-back an active Wi-Fi connection drops, or NetworkManager asks for
  the password again (gate steps iii and iv). (1a) Gate step (ii) does not come up from the netplan copy, or the
  stop and start of the supervisor in steps (i) and (ii) alone changes the count of `config.drift_corrected`. (2) `nmcli --escape no -g 802-1x.identity connection show uuid <u>` prints
  anything but the identity and a newline, or exits other than 10 for an unknown UUID, on a test VM. (3) The
  netplan copy is not at the paths of decision 126 on a test VM, or comes back after the reload. (4) The take-back needs
  a `netplan` command, a new method on `System` or a change in `network_guard.go` beyond reading the moved state.
  In each case: report to the architect, change no expectation.
- **§12 (risks and open points).** (12) The agent removes the files of decision 126, which NetworkManager's netplan integration
  wrote; a later Ubuntu release that changes their names makes the detection miss and the limit of decision 106
  returns silently — the gate case on every supported release is the detector. (13) **Residual risk of 0.1.0-alpha.13
  (decision 111, main §M77):** a netplan copy made by an edit after the agent's last pass and before a removal —
  a window of one drift interval, plus the removal's own time up to the end of its report (decision 111) — stays
  on the device in mode `leave` and in mode `reset`, also with PDK-1443 and
  PDK-1444 merged (for WireGuard with the private key of that moment; VPN access is ended on the server side,
  ADR 0066); a `reset` is therefore not complete in that window. Accepted for 0.1.0-alpha.13 with the wording of
  decision 111 in RR-173 and the two runbooks; PDK-1446 (0.1.0-alpha.14) closes it. (13a) With PDK-1443 merged, the
  agent takes a copy back within one drift pass, so the gate case of decision 106a (edit, one drift pass, removal)
  reaches the helper without a copy; the helper's removal is then proven by its unit tests alone. (14) A device with two users has one identity per
  connection: the last one set wins; per-user connections are not part of M22. (15) Not measured: the behaviour of
  an active Wi-Fi connection when its profile returns from the netplan copy to the keyfile on reload; stop
  condition (1). The release of PDK-1443 is decided: 0.1.0-alpha.13 (maintainer, 2026-12-18).

## Amendment 2026-12-18 a (correction: the name of NetworkManager's netplan copy below `/run`)

Author: architect. Source: the adversarial review of PDK-1444 (review 2, blocker 1). Decision 126. It corrects one
definition that Amendments 2026-12-17 e and f took from a measurement of Wi-Fi connections only (fact 2) and applied
to WireGuard connections ("not measured for WireGuard", decision 106a). The sentences of both amendments that spell
the old name were edited in place and point here; nothing else of decisions 105 to 112 changes. Tickets: PDK-1443,
PDK-1444 and PDK-1192, each with the changes listed below; no new ticket.

What was wrong. Both amendments defined the `/run` file of a netplan copy as
`netplan-NM-<uuid>-*.nmconnection`. Ubuntu's netplan writes that name only for a Wi-Fi connection, where the part
after the UUID is the SSID. For every other connection type — WireGuard among them — it writes
`netplan-NM-<uuid>.nmconnection`, with nothing after the UUID. With the old name test the removal helper and the
reconciler never match the `/run` file of an edited WireGuard connection: the YAML goes, NetworkManager keeps the
connection from the `/run` file until the next reboot, the private key stays in it, the step says `done`, and the
reconciler does not see such a connection as moved once its YAML is gone.
(**Superseded for a WireGuard connection by decision 127, Amendment 2026-12-21 a.** Measured on Ubuntu 24.04 and
26.04, a WireGuard connection gets neither `netplan-NM-<uuid>.nmconnection` nor the suffixed form: its rendering is
`netplan-<interface name>.nmconnection`, and NetworkManager does not keep it until the next reboot but drops it on the
`nmcli connection reload` that follows the removal of the YAML file. The paragraph above and the evidence below stay
as the record of what was known on 2026-12-18; for the types other than Wi-Fi and WireGuard they are still what
decision 126 rests on.)

Evidence (2026-12-18, the development host, a Linux installation with netplan; file names only, no file content
read, no test VM used): `libnetplan.so.1` contains both format strings, `netplan-%s-%s` and `netplan-%s`, the netplan
ID of a connection made by NetworkManager being `NM-<uuid>`; `/run/NetworkManager/system-connections` of that host
holds 14 files `netplan-NM-<uuid>-<suffix>.nmconnection` and 13 files `netplan-NM-<uuid>.nmconnection`. The reviewer
matched them to types: every Wi-Fi connection has the suffix, every `tun`, `vpn`, `ethernet` and `loopback`
connection has none. **Not measured:** a NetworkManager connection of the type `wireguard` on Ubuntu 24.04 and
26.04, because the test VMs were not available for this correction.

126. **The `/run` files of a netplan copy have two name forms; every reader and remover accepts both, for every
     connection type.** (For a WireGuard connection neither form exists on the supported releases: decision 127,
     Amendment 2026-12-21 a, which is what holds for that type.) For a connection UUID `<uuid>` the **netplan copy** is:
     1. the file `/etc/netplan/90-NM-<uuid>.yaml`, and
     2. every entry of `/run/NetworkManager/system-connections` whose name is exactly
        `netplan-NM-<uuid>.nmconnection`, **or** starts with `netplan-NM-<uuid>-` and ends with `.nmconnection`.
     As a Go expression, binding for `agent/internal/uninstall/steps.go::removeNetplanCopies` (PDK-1444) and for
     the name test in `agent/internal/reconcile/network.go` (PDK-1443):

     ```go
     name == "netplan-NM-"+uuid+".nmconnection" ||
     	(strings.HasPrefix(name, "netplan-NM-"+uuid+"-") && strings.HasSuffix(name, ".nmconnection"))
     ```

     Neither package decides by the connection type which form to expect: a UUID has a fixed length, so neither
     form can match the file of another UUID, and accepting both keeps the code right if a release moves a type
     from one form to the other. A name such as `netplan-NM-<uuid>.nmconnection.bak` or
     `netplan-NM-<uuid>x.nmconnection` is not part of the copy and MUST NOT be removed. Everything else stands:
     no `filepath.Glob` with the UUID, the canonical-UUID check, no other file, no `netplan` command, two
     unexported copies of the constants (decision 106b, interface point 4).
     Options: (a) the exact name for WireGuard and the suffixed name for Wi-Fi — rejected: it rests on a type
     distinction that is not measured on the supported releases; (b) any name that starts with `netplan-NM-<uuid>`
     — rejected: it would also match `netplan-NM-<uuid>.nmconnection.bak`, a file Paddock did not cause; (c) both
     exact forms for every type (chosen).

### Is a measurement on the test VMs needed first?

No measurement is a precondition for PDK-1443 and PDK-1444: the name test of decision 126 is right for either
form, so the code does not depend on the answer. The answer is recorded by the gates the two tickets run anyway
(`make system-test`, with the maintainer's release of the VMs), and each gate case MUST log, for the result
document, the names it found in `/etc/netplan` and `/run/NetworkManager/system-connections` for the connection
UUID after the edit. What they settle, on Ubuntu 24.04 and 26.04, for a Paddock WireGuard connection after `nmcli
connection modify paddock-<vpn> ipv4.dns 192.0.2.53`: (1) the name of the `/run` file (expected:
`netplan-NM-<uuid>.nmconnection` — **expectation not met, superseded by decision 127, Amendment 2026-12-21 a:** it is
`netplan-<interface name>.nmconnection`, fact 5); (2) whether the YAML holds the private key (the open "not measured"
of decision 106a); (3) that removing the YAML and the `/run` file and `nmcli connection reload` gives the connection
back to Paddock's keyfile (fact 3, measured for Wi-Fi only) and, with the keyfile removed too, that `nmcli
connection show uuid <uuid>` exits 10. (All three are settled by facts 5, 6, 8 and 9 of Amendment 2026-12-21 a; for
(3) the `/run` file needs no removal of its own for a WireGuard connection.)

### What each ticket changes

(**Superseded in part by decisions 127 and 131, Amendment 2026-12-21 a.** The unit fixtures below that give a
WireGuard UUID the file `netplan-NM-<uuid>.nmconnection` stay: they test the name test of decision 126, which stays
in both packages, not what a supported release writes. What the three documents say about the `/run` names of a VPN
connection, and the gate's expectation for it, are replaced by decision 131 and by the PDK-1461 list of that
amendment.)

- **PDK-1444 (`agent/internal/uninstall/`, review).** `removeNetplanCopies`: the name test of decision 126; the
  comment of `netplanRunDir`. `uninstall_test.go`: the fixture gives the WireGuard UUIDs the `/run` file
  `netplan-NM-<uuid>.nmconnection` and the Wi-Fi UUID `netplan-NM-<uuid>-office.nmconnection`, and the UUID of the
  foreign connection one file of each form; every existing assertion about "no file of the UUID" then covers both
  forms. New cases: a WireGuard UUID that has both forms → both removed; `netplan-NM-<uuid>.nmconnection.bak` and
  `netplan-NM-<uuid>x.nmconnection` of the WireGuard UUID → byte for byte unchanged. Gate (`editVPN` in
  `test/system/network_test.go`): the check that the edit moved the connection accepts both forms and logs the
  name found. `docs/operations/uninstall.md`, the section "Removing Paddock from a device" of
  `docs/operations/network-profiles.md` and RR-173: both names, with the wording of decision 111 as corrected.
- **PDK-1443 (`agent/internal/reconcile/`, in progress).** The name test in `network.go` (detection of a moved
  profile and the list of files to remove) and the comment of the constants. `network_test.go`: the WireGuard
  cases (unit test 10) use `netplan-NM-<uuid>.nmconnection`, the Wi-Fi cases keep the suffixed form; unit test 7
  gains the form "only the suffix-less `/run` file exists, no YAML" for a WireGuard profile → moved, removed, one
  reload; unit test 14 keeps `netplan-NM-<uuid>.nmconnection.bak` untouched (already there) and adds
  `netplan-NM-<uuid>x.nmconnection`. Gate case "a moved VPN connection is taken back": no file of either form is
  left, and the name found after the edit is logged. Runbook section "WPA-Enterprise: the user's identity": no
  remedy remains there (decision 112), so nothing to correct.
- **PDK-1192 (`test/system/network_test.go`, `docs/operations/network-profiles.md`, RR-173; in progress).** The
  clean-up of `eapIdentity` and its check after the edit concern a Wi-Fi connection and stay as they are. The
  remedy in `network-profiles.md` (section "WPA-Enterprise: the user's identity") and in RR-173 names both `/run`
  forms, because it is also the remedy for an edited VPN connection. The sentence there that gives the rendered
  name as `netplan-NM-<uuid>-<id>.nmconnection` says that this is the form of a Wi-Fi connection.

### Additions to §8, §9, §11 and §12

- **§8 unit.** The cases named under "What each ticket changes"; each is required, none replaces an existing one.
- **§9.** F-12 (operator): Given a device whose user edited a Paddock VPN connection in the network settings, when
  Paddock is removed from the device in either mode, then no file of that connection is left below `/etc/netplan`
  and `/run/NetworkManager/system-connections`, `nmcli connection show` on the device no longer lists it without
  a reboot, and the removal report the operator sees says `network_profiles: done` only then.
- **§11 (stop conditions).** On a test VM the `/run` file of an edited Paddock connection has neither form of
  decision 126; or a connection's copy has a third file elsewhere that keeps the connection alive after the
  removal and the reload. Report to the architect, change no expectation.
- **§12 (risks).** (16) Until the gates ran, the `/run` name of a WireGuard connection on the two supported
  releases is taken from the library and from another Ubuntu host, not measured there; the name test covers both
  forms, the stop condition above covers a third. (17) The operator's manual remedy names both forms; a shell
  `rm -f` with a pattern that matches nothing is harmless.

## Amendment 2026-12-21 a (the netplan copy of a WireGuard connection as measured; reported keys and the coalescing; the guard's probe on a new connection; gate step (ii))

Author: architect. Status: **accepted for 0.1.0-alpha.13** (maintainer, 2026-12-21: every finding of the network
gates is fixed in this release). Source: the run of `TestNetworkGates` on both test VMs at `3f61a0d0` and the
diagnoses and measurements that followed it. Decisions 127 to 131. Tickets: PDK-1459 (server), PDK-1460 (agent),
PDK-1461 (gate, comments, documents). The sentences of earlier amendments that this one replaces were edited in
place and point here: decision 50 (the caller), decision 60 (the probe), decision 106a (what the copy holds),
decision 111 (the binding wording), decision 126 (the note for WireGuard) and gate step (ii) of Amendment
2026-12-17 f. The statements about the code were checked against `3f61a0d0`.

Revised on 2026-12-21, twice. After the independent review of this amendment: fact 12 (how it was reproduced);
decision 127 point 2 (when the helper reloads); decision 128 (cost); decision 129 point 3 (the criterion for the
two-person rule); decision 131 (a Wi-Fi rendering is removed by hand); PDK-1461 item 7; and notes in place in
Amendments 2026-12-17 e and 2026-12-18 a where they still described the `/run` file of a WireGuard connection by the
old name. Then, because PDK-1459 and PDK-1460 were built while the review ran: decision 129 points 1 to 3, the
interface, the file list, the unit tests of §8 and the stop conditions describe PDK-1460 **as built** (a constructor
of its own in a new file, `client.go` untouched), which the architect read and found to meet the decision; and the
gap of `recordKey` is closed in this release by PDK-1459, which takes over PDK-1463 (decision 128 point 6, risk
(23)).

### What was measured

On Ubuntu 26.04.1 (NetworkManager 1.54.3, netplan.io 1.2) on 2026-12-18 and on Ubuntu 24.04.5 (NetworkManager
1.46.0, netplan.io 1.1.2) on 2026-12-21, each with a Paddock WireGuard profile with a working tunnel, the supervisor
stopped, after `nmcli connection modify paddock-<vpn> ipv4.dns 192.0.2.53`. Both releases behave identically. The
facts continue the numbering of Amendment 2026-12-17 e.

5. The connection is stored as `/etc/netplan/90-NM-<uuid>.yaml` (below `network.tunnels.<interface name>`) and
   rendered to `/run/NetworkManager/system-connections/netplan-<interface name>.nmconnection`, where
   `<interface name>` is the connection's `interface-name` — for a Paddock profile
   `bundle.WireGuardInterfaceName(profile ID)`, `wg-` and 8 hexadecimal digits (decision 94). No file
   `netplan-NM-<uuid>*` exists: neither form of decision 126 matches. `FILENAME` of the connection is the rendering,
   and the connection stays `activated`.
6. `nmcli connection reload` renders every `netplan-*` file of `/run/NetworkManager/system-connections` again from
   `/etc/netplan`. A rendering whose YAML file was removed is gone after the reload. With Paddock's keyfile absent
   too, `nmcli connection show uuid <uuid>` then exits 10 and the interface no longer exists (measured on 24.04).
7. The edit deletes Paddock's keyfile (fact 2, now measured for WireGuard).
8. The YAML file and the rendering each hold the device's private key of that moment (one line each, equal to the
   device's key file; compared on the VM, no key was printed). Not measured: a profile with a preshared key.
9. The agent's take-back as built by PDK-1443 works on both releases: the profile is found by the YAML path, the
   keyfile is written, the YAML file removed, `nmcli connection reload` run, the tunnel reactivated (decision 99);
   afterwards `FILENAME` is Paddock's keyfile, no file below `/etc/netplan` or
   `/run/NetworkManager/system-connections` names the UUID or the interface, and the agent logged one drift
   correction for `network`.
10. nmcli's own secret agent asks for two entries when it activates a PEAP connection: `802-1x.identity`
    (prefilled from the connection, not a secret) and `802-1x.password`. With `passwd-file` and without `--ask` it
    cancels the whole request when one of them is missing from the file (`Warning: password for '802-1x.identity'
    not given in 'passwd-file'`). With `802-1x.identity:<another value>` and the right password in the file the
    activation succeeds against an access point that knows only the identity of the connection, and
    `802-1x.identity` of the connection is unchanged: NetworkManager ignores the file's identity (fact 1, now
    measured with nmcli). Measured on 26.04 only; **not measured on 24.04** (nmcli 1.46).
11. The worker lost reported WireGuard keys: in 5 of 6 trials on the 24.04 VM the key of a new profile, carried by
    a check-in 60 s after the previous one, was never stored. The agent's check-in after an apply is held to the
    floor `TriggerMinGap` (60 s), which equals `devicecache.HeartbeatInterval`.
12. With a route to the server through a dead tunnel, the agent's check-ins and the guard's probe reused one
    pooled HTTP/2 connection that could no longer carry traffic; the probe failed although the server was reachable
    without the tunnel, and the 60 minutes of decision 62 began with the tunnel up again. **Reproduced as an
    emulation, not inside a gate case:** on the 26.04 VM, with a working Paddock tunnel, the server's address was
    added by hand to the peer's allowed IPs and routed into the tunnel, where the gateway drops it. One connection to
    the server stayed established, with a growing send queue, through three check-ins and the probe that followed
    the guard's down. In the gate run itself only the outcome was seen: no `network_profile_disabled` and no contact
    of the device for the rest of the run.

### Decisions

127. **The netplan copy of a WireGuard connection is found and removed through its YAML file (corrects decision 126
     for the type `wireguard`).**
     1. A WireGuard profile is **moved** when `/etc/netplan/90-NM-<uuid>.yaml` exists. Its rendering is
        `/run/NetworkManager/system-connections/netplan-<interface name>.nmconnection` (fact 5).
     2. Removing the copy of a WireGuard connection is: remove the YAML file, then `nmcli connection reload`; the
        rendering leaves with the reload (fact 6). Both packages do this today:
        `agent/internal/reconcile/network.go` sets `PendingReload` before the first removal.
        `agent/internal/uninstall/steps.go` reloads before the report when a copy file was removed or a keyfile was
        rewritten (`wireGuardBeforeReport`), and after the report when the list of Paddock's connections that the
        step `network_profiles` takes at its start holds at least one WireGuard keyfile, or, in mode `reset`, any
        Paddock keyfile (`networkProfiles`). That second reload is decided by what the step found at its start, not
        by what exists after the removal; the UUIDs whose copy the step removes come from the same list, so the step
        removes no YAML file without that reload. Code that removes a netplan YAML file without `nmcli connection
        reload` in the same pass or step MUST NOT be added.
     3. **No product logic changes.** The name test of decision 126 stays in both packages, byte for byte, and
        MUST NOT be extended by the interface-named form; for a WireGuard connection it matches nothing. The
        product MUST NOT remove or read `netplan-<interface name>.nmconnection` itself.
     4. Decision 108's "both supported releases use exactly these paths" means, for a WireGuard profile, the YAML
        path. In decision 110 point 1 and decision 106a point 1, "the `/run` files of the netplan copy" is an
        empty list for a WireGuard connection.
     5. PDK-1461 replaces three comments and nothing else in the two packages: in
        `agent/internal/reconcile/network.go` the comment above `netplanDir`/`netplanRunDir` and the comment at the
        name test in `moved`; in `agent/internal/uninstall/steps.go` the comment of `netplanRunDir` and the comment
        at the name test in `removeNetplanCopies`. Each says: the two `netplan-NM-<uuid>` forms are those of a
        Wi-Fi connection and of other types; a WireGuard connection is rendered as `netplan-<interface
        name>.nmconnection`, which NetworkManager drops on the reload after its YAML file is removed (plan M22
        decision 127).
     Options: (a) a third exact name, removed explicitly — independent of the reload, but a change in two packages
     for a result the reload already gives on both releases, and the name follows a `connection.interface-name`
     the user can change; (b) the YAML file and the reload, with the regeneration as a measured fact and a gate
     check (chosen). What (b) leaves: when `nmcli connection reload` fails, the rendering stays below `/run` until
     the next reload or restart; the helper reports the failed reload in the step's result (`failed: …`, outcome
     `partial`), the reconciler retries it (`PendingReload`), and VPN access is ended on the server side.

128. **Reported WireGuard keys are recorded for every heartbeat (replaces the caller named in decision 50; ticket
     PDK-1459, server only).** `DeviceReports.RecordStatus` runs for one heartbeat per device and
     `devicecache.HeartbeatInterval`; the agent sends its keys once per change (decision 32), so the keys of a
     coalesced heartbeat were lost for a day (fact 11).
     1. `Reports.heartbeat` (`server/internal/worker/reports.go`) calls `DeviceReports.RecordWireGuardKeys(ctx,
        hb)` after `RecordSecretsKey` and before `ClaimHeartbeat`, with the error handling of `RecordSecretsKey`:
        `unavailable(ctx, err)` → `ack`; another error → a warning without key material and `retry`.
     2. `RecordWireGuardKeys` (`server/internal/app/devicereports.go`) returns nil without a call when
        `hb.CloneSuspected` is set or `healthWireGuardKeys(hb.Health)` is empty; otherwise it returns
        `d.peers.RecordKeys(ctx, hb.DeviceID, keys)`.
     3. The call of `peers.RecordKeys` in `RecordStatus` is removed. Rules 1 to 7 of decision 50 are unchanged.
     4. **Rule for every check-in part.** What the agent sends only until one check-in succeeded MUST be recorded
        by the worker for every heartbeat, independent of the coalescing (ADR 0066, Amendment 2026-12-21 a). Applied
        today: the inventory host report, the device encryption key, the WireGuard keys. Not yet applied: the
        software items of plan M13a decision 27 (PDK-1462, 0.1.0-alpha.14; risk (20)).
     5. The agent, the device API and the bundle do not change.
     Options: (a) the worker records before the coalescing (chosen: the pattern of the encryption key, `RecordKeys`
     is idempotent by rule 4 of decision 50, and keys travel only on a change and once a day); (b) the agent
     treats keys as delivered only after the server confirmed them — a change of the device API, and the ingest is
     asynchronous, so a confirmation could only arrive one check-in later; (c) a heartbeat that carries keys is
     never coalesced — a second pattern next to an existing one. Accepted with (a): a redelivered older heartbeat
     that carries a retired key records one `device.wireguard_key_rejected` (`retired_key`), as a retried heartbeat
     can today.
     Cost of (a), as the code is. "Idempotent" says that nothing is written twice, not that the call is free. For each
     reported key (at most `MaxReportedWireGuardKeys` = 64 per check-in) `NetworkPeers.RecordKeys` runs one
     transaction that takes the profile's advisory lock (`LockWireGuardPool`, held until the transaction ends and
     shared by every device of the profile), locks the peer row (`GetWireGuardPeerForUpdate`), reads the device's
     WireGuard profiles (`ListWireGuardProfilesForDevice`) and, for a device in the profile's audience, runs
     `WireGuardKeyInUse` (for a first key also `GetNetworkWireGuardProfile` and `ListWireGuardPeerAddresses`). A key
     that changes something repeats all of this in a second transaction, with the write and the audit event. Until
     PDK-1459 this ran at most once per device and `devicecache.HeartbeatInterval`; from PDK-1459 on it runs for every
     check-in that carries keys: per device once per key change, once a day (decision 32), and once for every check-in
     the agent repeats until one succeeded. Accepted for 0.1.0-alpha.13 without a cache or a shortcut in front of it.
     6. **A key whose peer row changes while it is recorded is decided again (PDK-1463, done within PDK-1459 in
        0.1.0-alpha.13, main §M89 of 2026-12-21; a commit and a regression test of its own).**
        `NetworkPeers.recordKey` (`server/internal/app/networkpeers.go`) decides a key twice, once to learn the
        audit code and once inside the action. Until now it wrote nothing when the two decisions differed because
        the peer row had changed in between, and its comment said the device would report the key again with its
        next check-in; by decision 32 the device does not, so such a key waited for the daily repeat. From PDK-1459
        on:
        - When the two decisions differ, nothing is written in that round and the key is decided anew, at most 3
          rounds in all.
        - When the third round differs too, `recordKey` returns an error. `RecordKeys` and `RecordWireGuardKeys`
          pass it on, and the worker answers `retry` (point 1), so the heartbeat is delivered again. A key is
          never acknowledged without its outcome being recorded.
        - The rules of decision 50 and `planKey` are unchanged; every round decides under the profile's pool lock
          and the row lock as before, and every recorded outcome still goes through `app.ActionRunner` with one
          audit event.
        - The comment of `recordKey` is corrected.
        - Regression tests in `server/internal/app`: the row changes once between the two decisions → the key is
          recorded and one event for it exists; the row changes before every action → an error after 3 rounds,
          and the key is not stored. The first test fails on the code before the change. A test seam inside
          `NetworkPeers` that is nil outside tests is permitted for it; nothing exported.
        - One fragment `changelog.d/PDK-1463.fixed.md`.

129. **A check-in without a response never reuses its connection (adds to decisions 59, 60 and 62; ticket
     PDK-1460, agent only).**
     1. `agent/internal/client` gains a new file `redial.go` with `NewRedialing` and `(*Client).DropConnections`;
        `agent/internal/client/client.go` is **not changed**.
        - `NewRedialing(serverURL, proxy, key)` calls `New` and then puts the `*http.Transport` that `New`
          configured behind an unexported `http.RoundTripper` of the package. That round tripper sends every
          request through a current transport, which starts as `Clone()` of the configured one; the configured
          one is never used for a request, so every clone starts from the configuration only (the proxy of
          `agent.yml` included).
        - `DropConnections()` on a client made by `NewRedialing` puts a new `Clone()` of the configured transport
          in the place of the current one and then calls `CloseIdleConnections()` on the old one. Requests in
          flight finish on the old transport. The next request dials a new connection.
        - `DropConnections()` on any other client (`New`, `NewWithHTTP`) calls `CloseIdleConnections()` on its
          `*http.Client`, once, and replaces nothing.
        - `DropConnections` is safe for concurrent use with every other method of `Client`.
        - Why a constructor of its own: `New`, `Client.do`, `Client.send` and `CommandResult`, the functions the
          revocation binary links, stay unchanged in the source, and `paddock-revoke` links none of the new code
          (point 3).
     2. `agent.Load` (`agent/internal/agent/agent.go`) builds the agent's client with `client.NewRedialing`
        instead of `client.New`. `Agent.cycle` calls `a.d.Client.DropConnections()` when the check-in returned an
        error for which `noResponse(err)` is true, before `a.networkGuard` is called — for the probe's check-in
        too. The probe of decision 60 and the first check-in after a failed one therefore dial a new connection,
        on the routes of that moment. No other binary and no other caller of `client.New` changes (enrollment,
        the self-test, the removal report of `paddockd`, `paddock-revoke`).
     3. **The revocation path and the two-person rule.** `paddock-revoke` links `agent/internal/client`:
        `newConfirmer` in `agent/cmd/paddock-revoke/main.go` calls `client.New`, and `Confirm` posts the result
        with `(*Client).CommandResult`, which sends through `Client.do` and `Client.send`. The package is not listed
        in `.github/CODEOWNERS`. The precedent for code shared with the revocation path is
        `/agent/internal/luks/crypttab.go`, which is listed there because it decides what `paddock-revoke` erases:
        shared code counts as revocation path as far as a change of it can change what `paddock-revoke` does.
        PDK-1460 is therefore outside the two-person rule (design contract point 10: review by a second person and
        a passed test on real hardware) **only when all four conditions hold**, and the reviewer proves each of
        them from the diff of the pull request and records the proof in the review:
        - (a) No file below `agent/internal/revoke/`, `agent/cmd/paddock-revoke/` or `pkg/revocation/` changes:
          `git diff --stat <merge base>...<head> -- agent/internal/revoke agent/cmd/paddock-revoke pkg/revocation`
          prints nothing.
        - (b) The new behaviour is reached from agent code only. `grep -rn 'DropConnections\|NewRedialing'
          --include='*.go' agent pkg cli server` lists, outside files ending in `_test.go`, only
          `agent/internal/client/redial.go` and two calls in `agent/internal/agent/agent.go` (`NewRedialing` in
          `Load`, `DropConnections` in `Agent.cycle`). And `paddock-revoke` does not contain those callers:
          `go list -deps ./agent/cmd/paddock-revoke` does not list
          `github.com/phischl/paddock-mdm/agent/internal/agent`.
        - (c) The transport configuration and the request path of `client.New` are byte-identical in the source:
          `git diff --stat <merge base>...<head> -- agent/internal/client/client.go` prints nothing. With that,
          `New`, `do`, `send`, `CommandResult` and every other method that sends a request are unchanged, the
          timeouts and the signature included.
        - (d) `paddock-revoke` links none of the new code: for the binary built from the head (`go build
          -trimpath -buildvcs=false ./cmd/paddock-revoke` in `agent/`), `go tool nm` lists no symbol whose name
          contains `redial`, `Redialing` or `DropConnections`, and its symbols of `agent/internal/client` are
          those of the merge base (`New`, `(*Client).CommandResult`, `(*Client).do`, `(*Client).send` and its
          closure, `apiError`, `(*APIError).Error`). A byte-identical binary is **not** required and not
          expected: code added to a linked package moves read-only data, so addresses shift while the
          instructions of the request path stay the same.
        When one of the four does not hold, or the reviewer cannot show it, the change stops and is reported to
        the architect (§11): the two-person rule and the test on real hardware then apply to the ticket, and
        neither the implementer nor the reviewer decides otherwise. A later change that edits `client.go`, or
        that makes `paddock-revoke` or code below `agent/internal/revoke/` call `NewRedialing` or
        `DropConnections`, is a change of the revocation path. `.github/CODEOWNERS` is not changed by PDK-1460.
        Checked by the architect on the ticket's branch on 2026-12-21: (a), (b) and (c) hold as stated, and for
        (d) the built `paddock-revoke` holds no symbol of the new code.
     4. Standard library only. `HTTP2Config.SendPingTimeout` is not set in 0.1.0-alpha.13: it would change the
        transport of every binary that uses `client.New`.
     Options: (a) discard the pool after every check-in without a response (chosen: one rule for the probe and for
     the check-ins after it, and for a route that changes in either direction); (b) a transport of its own for the
     probe — the check-ins after a successful probe stay on the dead connection; (c) only `CloseIdleConnections`
     on the one transport — rejected by measurement in PDK-1460: an HTTP/2 connection whose request timed out is
     not closed as idle and is reused (the third case of unit test 1 fails with it), while a new transport cannot
     reuse the old connection either way. For the transport that can be replaced: (i) change `New` so that every
     client can drop its pool — it changes source the revocation binary links; (ii) a constructor of its own in a
     new file, used by the agent only (chosen).

130. **Gate step (ii) of "EAP identity is the user's" names the identity in the password file (replaces the words
     "only `802-1x.password:`" of Amendment 2026-12-17 f §8; ticket PDK-1461).** By fact 10 the old step cannot work
     with nmcli; the product connects. The file of step (ii) has exactly two lines,
     `802-1x.identity:not-the-user` and `802-1x.password:<the password of gate-user>`. The identity value MUST
     differ from `gate-user`: hostapd's user file knows only `gate-user`, so the activation succeeds only when
     NetworkManager authenticates with the identity of the netplan copy. Directly after the activation
     `nmcli -g 802-1x.identity connection show paddock-<eap>` MUST print `gate-user`. The gate MUST NOT use
     `--ask`. Stop condition (1a) is unchanged in meaning. Options: (a) the identity line with another value
     (chosen: deterministic, and it proves where the identity came from); (b) `nmcli --ask` on a pseudo-terminal —
     prompt parsing over SSH, and Enter on the prefilled prompt proves less.

131. **Wording for a netplan copy that stays (replaces the end of decision 111's binding wording, edited in place
     there; ticket PDK-1461).** In `docs/operations/uninstall.md` and in the section "Removing Paddock from a
     device" of `docs/operations/network-profiles.md`, the text from "For a VPN connection the copy holds" up to
     and including "then run `nmcli connection reload`." is replaced by exactly the following block; the sentence
     before it and, in `uninstall.md`, the sentence after it ("A `reset` is therefore not complete …") stay:

     > For a VPN connection the copy holds the device's private key of that moment in two files: that file and
     > NetworkManager's rendering of it below `/run/NetworkManager/system-connections` (measured on Ubuntu 24.04 and
     > 26.04). VPN access is ended on the server side in every case. To remove it by hand: delete
     > `/etc/netplan/90-NM-<uuid>.yaml`; for a Wi-Fi connection also delete
     > `/run/NetworkManager/system-connections/netplan-NM-<uuid>-<network name>.nmconnection`; then run `nmcli
     > connection reload`. For a VPN connection NetworkManager drops its rendering
     > (`/run/NetworkManager/system-connections/netplan-<interface name>.nmconnection`) with that reload. Before
     > that, `nmcli -t -f NAME,UUID,FILENAME connection show` names the connection's UUID and its rendering;
     > afterwards it no longer lists the connection. The rendering does not survive a restart of the device on its
     > own; the YAML file does.

     Why the Wi-Fi rendering is deleted by hand: that a reload drops a rendering whose YAML file is gone is
     measured for a WireGuard connection only (fact 6). For a Wi-Fi connection it is **not measured**; what is
     measured there is fact 3 of Amendment 2026-12-17 e, the removal of the YAML file and of the rendering followed
     by the reload. The block therefore keeps the explicit removal for Wi-Fi. The product does the same: the name
     test of decision 126 stays (decision 127 point 3), so the helper in mode `reset` and the reconciler remove the
     rendering of a Wi-Fi connection themselves.

     Further:
     1. RR-173 (`docs/compliance/residual-risks.md`), first column: the sentence "For a VPN connection the copy
        holds the device's private key of that moment; VPN access is ended on the server side in every case." is
        replaced by the first two sentences of the block. The sentence about other distributions reads: "On a
        distribution whose NetworkManager stores an edited connection elsewhere than
        `/etc/netplan/90-NM-<uuid>.yaml` the agent does not notice the edit (not supported, not measured; decision
        112)."
     2. RR-173, second column: the sentence that starts "To remove it by hand:" is replaced by the block's
        sentences from "To remove it by hand:" to its end.
     3. `docs/operations/uninstall.md`, the paragraph that starts "Directly before the report": the parenthesis
        "(`/etc/netplan/90-NM-<uuid>.yaml` and the files … whichever exist)" is replaced by
        "(`/etc/netplan/90-NM-<uuid>.yaml`; NetworkManager drops its rendering below
        `/run/NetworkManager/system-connections` with the reload that follows)".
     4. `docs/operations/network-profiles.md`, section "WPA-Enterprise: the user's identity": the words "a
        WireGuard connection is expected to get `netplan-NM-<uuid>.nmconnection`, not measured yet, and the agent
        accepts both forms for every connection, plan M22 decision 126" are replaced by "a WireGuard connection is
        rendered to `netplan-<interface name>.nmconnection`, which NetworkManager drops when its YAML file is
        removed and the connections are reloaded, plan M22 decisions 126 and 127".
     5. No other sentence of the three documents changes.

### Interfaces (binding)

```go
// server/internal/app/devicereports.go

// RecordWireGuardKeys records the WireGuard keys a heartbeat carries (plan M22 decisions 50 and 128). The worker
// calls it for every heartbeat, before the coalescing. A heartbeat of a suspected clone and one without keys
// record nothing.
func (d *DeviceReports) RecordWireGuardKeys(ctx context.Context, hb ingest.Heartbeat) error
```

```go
// agent/internal/client/redial.go

// NewRedialing is New for the agent's check-in cycle: DropConnections replaces its connection pool (plan M22
// decision 129).
func NewRedialing(serverURL, proxy string, key identity.Key) (*Client, error)

// DropConnections makes the next request dial a new connection instead of reusing a pooled one. Requests in flight
// finish on their connection. A client not made by NewRedialing only closes its idle connections.
func (c *Client) DropConnections()
```

The unexported round tripper behind `NewRedialing` and how it guards the swap are free (§10), within decision 129
point 1.

### What each ticket changes

- **PDK-1459.** For decision 128 points 1 to 3: `server/internal/worker/reports.go`,
  `server/internal/app/devicereports.go`, a test in `server/internal/worker/`,
  `server/internal/app/networkpeers_integration_test.go` (its helper and its cross-organization check call
  `RecordWireGuardKeys`, because `RecordStatus` no longer weighs keys; a case for a suspected clone), one fragment
  `changelog.d/PDK-1459.fixed.md`. For decision 128 point 6, in a commit of its own:
  `server/internal/app/networkpeers.go`, a test file next to it in `server/internal/app/`, one fragment
  `changelog.d/PDK-1463.fixed.md`.
- **PDK-1460.** `agent/internal/client/redial.go` and `agent/internal/client/redial_test.go` (both new),
  `agent/internal/agent/agent.go`, `agent/internal/agent/network_test.go` (`TestCheckinNetworkGuard` and its
  `tunnelTransport` are extended), one fragment `changelog.d/PDK-1460.fixed.md`. Not changed:
  `agent/internal/client/client.go`, `agent/internal/testgw/`.
- **PDK-1461.** `test/system/network_test.go` (below), the three comments of decision 127 point 5, the documents of
  decision 131. No fragment: the two runbooks and RR-173 describe behaviour that 0.1.0-alpha.13 introduces.
  In `test/system/network_test.go`:
  1. `eapIdentity`: the file `eap.pass` and the check of decision 130; the comment above the file's creation
     names fact 10 instead of GNOME's dialog.
  2. A helper `wireGuardCopyName(name, iface string) bool` that is true exactly for
     `"netplan-" + iface + ".nmconnection"`, with a unit test next to `TestNetplanCopyNameUnit` (true for the
     exact name; false for `netplan-<iface>.nmconnection.bak`, for `netplan-<iface>x.nmconnection`, for
     `netplan-NM-<uuid>.nmconnection` and for the name of another interface).
  3. `vpnTakeBack` and `editVPN`, the check that the edit moved the connection: the YAML file exists and
     `FILENAME` is `nmRunDir + "/" + name` with `wireGuardCopyName(name, iface)` **or** `netplanCopyName(name,
     uuid)`. Anything else is the stop condition of §11 below.
  4. A helper `copyLeft(uuid, iface string) string` that returns, one path per line: the YAML path when it exists;
     `nmRunDir/netplan-<iface>.nmconnection` when it exists; the output of the existing
     `find <netplanDir> <nmRunDir> -name '*<uuid>*'`; and the output of `sudo grep -lsF 'uuid=<uuid>'` over the
     entries of `nmRunDir` (file names only). `vpnTakeBack` waits until `FILENAME` is Paddock's keyfile and
     `copyLeft` is empty; `editedVPNGone` requires `copyLeft` to be empty and, as today, no file naming the UUID
     below `keyfileDir`, after the removal and after the restart.
  5. `vpnTakeBack`, after the take-back and while the device's key file exists: no file below `netplanDir` and
     `nmRunDir` contains the device's private key. The comparison runs on the VM; the output is a count.
  6. `vpnTakeBack` and `editVPN` log one line `MEASURED (decision 127): …` with: the VM, `FILENAME` after the
     edit, the YAML path and whether it exists, whether the YAML file and the rendering hold the device's private
     key (`yes`/`no` each), whether the edit deleted Paddock's keyfile. `vpnTakeBack` adds whether the rendering
     was gone after the take-back.
  7. No change of where the case runs: "a moved VPN connection is taken back" already runs on every VM
     (`TestNetworkGates` calls `vpnTakeBack` in the per-VM part). It follows that the line of item 6 and the checks
     of items 3 to 5 are produced for Ubuntu 24.04 and for 26.04 in one gate run; the result document of PDK-1461
     quotes both `MEASURED` lines.

### Additions to §8, §9, §11 and §12

- **§8 integration (PDK-1459, `server/internal/worker`, the pattern of `secretskey_test.go`).**
  1. Two heartbeats of one device within `devicecache.HeartbeatInterval`; the second carries the first key of a
     profile of the device (epoch 1). The test fails when the second heartbeat was not coalesced ("the test
     proves nothing"). Then: the peer row exists with that key and an address, one `network_profile.peer_added`
     was recorded, and a state change is queued for the device.
  2. The same with a peer that has a key and `rotation_requested_at`, the coalesced heartbeat carrying a new key
     at the row's epoch → the row has the new key and one `device.wireguard_key_changed` with cause `rotation`.
  3. A coalesced heartbeat with `CloneSuspected` and a key → no row, no event.
  4. The same heartbeat delivered twice → one row, one event.
  5. Test 1 fails on the code before the change; the result document shows that run.
- **§8 unit (PDK-1460).** This list replaces the one of the first version of this amendment, whose test 5 could not
  be built: the fake gateway (`agent/internal/testgw`) speaks HTTP/1.1, where `net/http` itself closes the
  connection of a request that timed out, so "a new remote address after a `*url.Error`" held without the change;
  and "exactly once" and "before the guard is consulted" cannot be seen at a server. The list describes the tests
  as PDK-1460 built them. Standard library only; no counter and no hook in non-test code.

  In `agent/internal/client/redial_test.go` (package `client`). The server is a TLS `httptest` server behind a test
  listener that counts the connections it accepted and can **stall** them: from then on every connection accepted
  so far swallows what it reads and never answers, while a new connection works — the route of fact 12. The client
  is `NewWithHTTP(srv.URL, srv.Client(), …)` put behind the round tripper of decision 129 point 1 by the unexported
  step that `NewRedialing` runs after `New` (a client made by `New` cannot trust the test server's certificate); the
  test fails when the client's transport is not that round tripper.
  1. `TestDropConnections`, each case over HTTP/1.1 and over HTTP/2, the protocol asserted from `r.Proto` of the
     answered request:
     (a) **Control, "without a drop the dead connection is reused":** one answered request, stall, then a request
     with a deadline of 300 ms ends with `context.DeadlineExceeded` and the listener still counts one connection.
     (b) "after a drop a new connection answers": one answered request, stall, `DropConnections()`, then a request
     is answered and the listener counts two connections.
     (c) "a request without a response, then a drop" (the sequence of the gate): one answered request, stall, a
     request that gets no response, `DropConnections()`, then a request is answered.
     With a `DropConnections` that does nothing, (b) and (c) fail. With one that only calls
     `CloseIdleConnections()`, (c) fails over HTTP/2. Both were tried by the implementer and are in the result
     document.
  2. `TestDropConnectionsInFlight` (HTTP/2): a request whose handler is held finishes without an error when
     `DropConnections()` runs meanwhile, and a request after it is answered. The implementer runs the package with
     `-race` and quotes it in the result document: neither `make test` nor the CI runs the race detector.
  3. `TestDropConnectionsPlainClient`: for a client made by `NewWithHTTP` after one answered request,
     `DropConnections()` closes the idle connection (the server sees it closed).

  In `agent/internal/agent/network_test.go` (package `agent`):
  4. `TestCheckinNetworkGuard`, extended. Its `tunnelTransport` gains a method `CloseIdleConnections()` that records,
     for each call, whether `sys.Calls` held no `nmcli connection down uuid <u>` yet. Its client is made by
     `NewWithHTTP`, so by decision 129 point 1 every `DropConnections()` arrives there once. Asserted: after the
     answered check-ins (401, 426, 503, 503) and the four check-ins without a response of the existing sequence,
     exactly 4 drops are recorded — none for an answered or a successful check-in; after the cycle in which the
     guard takes the connection down and the probe succeeds, exactly 5, and the fifth was recorded before the
     guard's down. Without the call in `Agent.cycle` the test fails with 0 drops.
     **A failed probe drops too (required, added to PDK-1460).** A case in which the server stays unreachable
     after the guard's down: `tunnelTransport` fails every request while a flag of the test is set, whether or not
     the connection is active. In the cycle of the third check-in without a response in a row, the guard takes the
     connection down, the probe's check-in gets no response either, and the transport records **two** drops for
     that cycle: the first before the guard's down (as above), the second after it (its record says that
     `sys.Calls` already held `nmcli connection down uuid <u>`). With the four drops before it, that second one
     is the sixth of the sequence. The case fails when `Agent.cycle` drops only for a check-in that is not a
     probe. Whether the case continues the existing sequence or runs it again with an agent of its own is free
     (§10); the assertions of the existing sequence stay.

  Not asserted by these tests, and accepted: that the probe's request itself uses a new connection inside the
  agent test (tests 1 (b) and (c) show it for the client; the gate cases "guard: hold end after the user's
  disconnect" and "server unreachable" show it for the device).
- **§8 gates (PDK-1461, `TestNetworkGates`, both VMs).** The changes listed under "What each ticket changes". The
  cases "rotation while the tunnel is up", "guard: hold end after the user's disconnect", "remove the guarded
  profile", "server unreachable" and "uninstall" are unchanged and are the gate of PDK-1459 and PDK-1460. (The
  form with `immediate` of "rotation while the tunnel is up" is specified anew by decision 132, Amendment
  2026-12-22 a; ticket PDK-1466.)
- **§9.** F-12 (device user): Given a new VPN profile for the device, when the device has checked in twice after
  the profile was published, then the VPN connection exists on the device and connects — also when the two
  check-ins are less than a minute apart. F-12 (operator): Given a device whose VPN tunnel covers the route to the
  Paddock server and whose tunnel endpoint stops answering, when three check-ins in a row got no answer, then the
  device takes the tunnel down, reaches the server without it, and the operator sees the device in the attention
  list (kind `network_profile_disabled`) within 20 minutes — not a device that silently stops reporting. F-12 (operator):
  Given a user edited a Paddock VPN connection in the network settings, when the next drift pass ran or Paddock
  was removed, then no file below `/etc/netplan` and `/run/NetworkManager/system-connections` holds that
  connection, on Ubuntu 24.04 and 26.04.
- **§11 (stop conditions).** Stop condition (3) of Amendment 2026-12-17 f and the stop condition of Amendment
  2026-12-18 a are replaced by: on a test VM the YAML file of an edited Paddock connection is not
  `/etc/netplan/90-NM-<uuid>.yaml`; or `FILENAME` of an edited WireGuard connection is neither
  `netplan-<interface name>.nmconnection` nor a form of decision 126; or a file below
  `/run/NetworkManager/system-connections` with the line `uuid=<uuid>` is still there after the YAML file was
  removed and NetworkManager reloaded. New: step (ii) with the file of decision 130 does not come up on a test VM
  (fact 10 is not measured on 24.04) — stop condition (1a). New (PDK-1460): one of the conditions (a)
  to (d) of decision 129 point 3 does not hold or cannot be shown (the two-person rule and the test on real hardware
  then apply); or a later fix round would have to change `agent/internal/client/client.go`; or the control (a) of
  unit test 1 fails; or an existing test of `agent/internal/agent` or `agent/internal/client` fails with the change
  and would have to be weakened to pass. New (PDK-1459): recording the keys before the coalescing, or decision 128
  point 6, needs a change of the agent, of `api/openapi/device.yaml`, of a migration, of `planKey` or of a rule of
  decision 50. In each
  case: report to the architect, change no expectation.
- **§12 (risks and open points).** Risks (16) and (17) of Amendment 2026-12-18 a are closed by the measurements
  and decision 131. (18) Decision 127 rests on fact 6, a behaviour of Ubuntu's NetworkManager; a release that stops
  rendering `/run` again on a reload leaves the rendering of an edited VPN connection in place until a restart —
  the gate's check by content on every supported release is the detector. (19) Fact 1 for GNOME Shell's dialog is
  still read from the sources; the lab checklist keeps the item. (20) **Residual for 0.1.0-alpha.13:** the software
  items of a check-in are still recorded only for the heartbeat that is not coalesced, so a device's software status
  can be up to 24 hours behind after a change; it corrects itself with the daily repeat. PDK-1462 (0.1.0-alpha.14)
  applies decision 128 point 4 to it. (21) With decision 129 a connection the agent gave up stays open until the
  operating system ends it; at most one per check-in without a response, bounded by the check-in backoff. (22) A
  heartbeat lost between the gateway and the worker still delays a key until the daily repeat (decision 32); not
  observed. (23) **Closed in 0.1.0-alpha.13 by PDK-1459 (decision 128 point 6, taking over
  PDK-1463):** a reported WireGuard key was dropped without a record when its peer row changed between the two
  decisions of `NetworkPeers.recordKey` (an administrator's rotation, revocation or reinstatement, a Lock or
  Destroy, or a second heartbeat of the same device, committed between two transactions that follow each other
  directly); the device counted the key as delivered and repeated it after 24 hours. Not observed. What stays after
  the change: a peer row that changes before each of three rounds makes the worker deliver the heartbeat again, so
  the key is late by the redelivery, not by a day. No entry in `docs/compliance/residual-risks.md` is needed for
  it.

## Amendment 2026-12-22 a (gate "rotation while the tunnel is up" with `immediate`: the connection goes and returns)

Author: architect. Status: **accepted for 0.1.0-alpha.13** (main §M92 b, 2026-12-22: no product change). Source: the
run of `TestNetworkGates` on both test VMs at `8bc5a367`, in which the case "rotation while the tunnel is up" failed
in its second rotation with `wg show <interface> public-key`: "No such device". Decision 132. Ticket: PDK-1466
(gate and one runbook paragraph). The agent, the server, the bundle and ADR 0066 do not change. The sentences this
amendment replaces were marked in place and point here: the §8 gate and F-12-12 of Amendment 2026-12-16 e, and the
§8 gate line of Amendment 2026-12-21 a. The statements about the code were checked against `8bc5a367`.

### What happens, as the code is

1. `rotate-key` with `immediate: true` raises `key_epoch` and sets `public_key = NULL`
   (`RotateWireGuardPeerKey`, `server/internal/adapters/postgres/queries/network.sql`).
2. A peer row without a key compiles to an entry with the new `key_epoch` and `address: ""` (decision 29). This is
   the **first bundle**.
3. The agent skips a WireGuard entry with an empty `address` in its desired state
   (`agent/internal/reconcile/network.go`, `g.Address == ""`), so the profile's keyfile is stale: `removeConnections`
   runs `nmcli connection down uuid <uuid>` for the active connection and removes the keyfile (decision 31, decision
   32, decision 99 point 6). In the same pass the agent creates the key of the new epoch and replaces
   `/var/lib/paddock/network/wg-<profile id>.key`. From here the device has **no** connection and no interface of
   the profile.
4. A check-in sends the health report first and applies the bundle afterwards (`Agent.Cycle`), so the new public key
   travels with the **next** check-in. The worker records it for that heartbeat (decision 128) and the compiler
   renders the entry with the address again. This is the **second bundle**; the device gets it with the check-in
   after that.
5. With the second bundle the keyfile is written as a new file. It is never due (decision 99 point 1), so the agent
   runs no `up`; NetworkManager's autoconnect activates it. The connection UUID (decision 31), the connection name
   `paddock-<name>` and the interface name (decision 94) are computed from the profile and the device and are
   therefore the same as before.

The test never ran this far before: the case stopped earlier at `waitPeerKey` (fixed by PDK-1459). The gate text of
Amendment 2026-12-16 e asked for "the new key after the VM applied the new bundle" for both forms and did not say
that the form with `immediate` has two bundles with no connection in between. The gate's `runningKey` ends the test
on any non-zero exit of `wg show`, so it failed on the missing interface.

### Decision

132. **An immediate rotation removes the VPN connection until the server recorded the new key; the gate follows
     it (amends the §8 gate of decision 99; nothing in the product changes).**
     1. **The behaviour stays.** ADR 0066 decision 7 and its Amendment 2026-12-15 a point 2 ("the device gets its
        tunnel back only with a new key") and decision 99 point 6 ("its `address` becomes empty") describe it. For
        the time between the first and the second bundle the connection is gone from NetworkManager, also from the
        user's network settings. In production that is two check-in intervals (about 10 minutes at 300 s).
        Options: (a) keep it and state the gate for it (chosen: the old key is retired on the server at once, so a
        connection kept on the device could not carry traffic anyway, and the removal is the existing, tested path
        of decision 31); (b) keep the keyfile with the old address while the new epoch has no recorded key — the
        connection would stay visible but dead, and it needs a new state in the agent and in the bundle contract;
        rejected for 0.1.0-alpha.13.
     2. **Who brings it back.** NetworkManager's autoconnect, and only for a profile with `autoconnect: true`. A
        profile with `autoconnect: false` returns as a connection that is not active; the user connects it. The
        gate's profile of this case has `autoconnect: true` (`w.p0`).
     3. **The form without `immediate` is unchanged**: one bundle, the tunnel stays up, the checks of Amendment
        2026-12-16 e as they are, with the limit of 1 minute and without check-ins for "the interface runs the new
        key".
     4. **The form with `immediate` is the gate specification below.**

### Gate specification (PDK-1466; `TestNetworkGates`, case "rotation while the tunnel is up", both VMs)

Files: `test/system/network_test.go` (`rotateUp`, the header comment of `TestNetworkGates`),
`test/system/network_gate_test.go` (`runningKey`, `connFacts`). The case keeps its two calls in this order:
`rotateUp(p0, false, true)`, then `rotateUp(p0, true, true)`.

**G1. `runningKey`.** It MUST return `""` when the interface does not exist, and the public key otherwise: the
command is `wg show <interface> public-key 2>/dev/null || true`, still run through `MustRoot` (an SSH failure still
ends the test). Every caller compares the result with a key, so `""` is "not this key" everywhere.

**G2. Before the request (both forms).** As today: the connection is active and a ping from the VM answers, else
the case fails. Read and keep: the interface name; `old` = `runningKey(interface)`, which MUST NOT be `""` (fail the
case otherwise); the connection's UUID; the *facts* = the output of `nmcli -g
connection.id,connection.interface-name,connection.uuid,connection.autoconnect connection show uuid <UUID>`; the
number of WireGuard interfaces on the VM (`ip -o link show type wireguard | wc -l`). The facts gain `connection.id`
and are read by UUID, for both forms.

**G3. The request and the first bundle (both forms, unchanged).** Step-up, `POST …/peers/{device_id}/rotate-key`
with `{"immediate": <the form's value>}` → 200. Wait, with `checkinTick`, at most 8 minutes, polling every 5
seconds, until the public half of the device's key file is not empty and differs from `old`; this value is `fresh`.

**G4. The return (form with `immediate` only; replaces the 1-minute wait of the other form).** Directly after G3
the gate waits with `Until`, tick `checkinTick`, interval 5 seconds, limit **8 minutes counted from the end of
G3**, for `runningKey(interface) == fresh`. During this wait:
- a missing interface and a missing connection are expected and MUST NOT fail the case (G1);
- the gate MUST NOT require to see the interface missing (no pass criterion; it MAY log whether it saw it);
- the gate MUST NOT do anything on the VM except the check-in triggers of `checkinTick` — no `nmcli connection
  up`, no reload, no restart of the agent or of NetworkManager.

The clock starts at the end of G3 and not at the second bundle, because the new key file is what the gate can
observe; the second bundle is inside the limit. Derivation, from the code: `checkinTick` asks for a check-in when
the last request is more than 65 s old and is called every 5 s, so one request per 70 s at most; the agent runs a
requested check-in 0 to 15 s later (`TriggerMaxDelay`) and not earlier than 60 s after its last one
(`TriggerMinGap`); the worker records the keys of every heartbeat without an interval (decision 128); the compiler
starts 2 s after the last change, 10 s at most (`Debounce`, `MaxWait`).

| Step, counted from the end of G3 | At the latest |
|---|---|
| check-in that carries the new public key (70 s + 15 s) | 85 s |
| key recorded, second bundle compiled (the next check-in is at least 60 s later, `TriggerMinGap`) | about 100 s |
| check-in that fetches the second bundle (the next request 70 s after the last one, + 15 s) | 170 s |
| keyfile written, `connection reload`, autoconnect, the gate's next poll | about 190 s |

The limit of 8 minutes (480 s) is these 190 s plus three further check-in rounds of at most 85 s each (a round in
which the second bundle is not there yet, or a check-in without a response) and 35 s. It is the limit `waitKeyfile`
already uses for the same path with a first key. The limit MUST NOT be raised to make the case pass.

**G5. Assertions at the return (form with `immediate`; each one fails the case).**
1. The facts read again by the UUID of G2 are identical to the facts of G2: the same connection name, interface
   name, UUID and `autoconnect` value. A read that fails because no connection has that UUID is this failure.
2. The connection is active (`active(p)`).
3. `runningKey(interface) == fresh` (the condition of G4).
4. Exactly one interface has the profile's interface name (`ip -o link show type wireguard | grep -c ':
   <interface>:' || true` is `1`), and the number of WireGuard interfaces on the VM is the number of G2.

**G6. The rest (both forms, unchanged).** `waitPeerKey(fresh)`; one sync of the test gateway; the export does not
contain `old`; a ping from the VM answers within 90 seconds; the gateway's handshake for `fresh` is newer than the
sync within 10 seconds.

**What the case MUST still catch** (each ends red, none is tolerated by G1 or G4):

| Failure | Caught by |
|---|---|
| the tunnel never returns (no second bundle, no keyfile, autoconnect does not connect) | G4 runs out |
| the old key runs, or the interface runs any key other than `fresh` | G4 runs out |
| the connection returns with another UUID | G5.1 (the read by the old UUID fails) |
| the connection returns with another name, interface name or `autoconnect` value | G5.1 |
| a second interface of the profile, or one WireGuard interface more or fewer on the VM | G5.4 |
| the interface runs `fresh` but the connection is not active in NetworkManager | G5.2 |
| the server never lists the new key, the old key stays in the export, no traffic | G6 |
| form without `immediate`: the interface does not run `fresh` within 1 minute | the 1-minute wait of that form |

**Header comment.** The line of `TestNetworkGates` about the rotation MUST say for the form with `immediate` that
the connection is removed with the first bundle and returns by autoconnect with the same name, UUID and
`autoconnect` value and the new key.

### What else changes in the plan

- **§5 (PDK-1466).** Changed: `test/system/network_test.go`, `test/system/network_gate_test.go`,
  `docs/operations/network-profiles.md`. MUST NOT be touched: `agent/`, `server/`, `pkg/`, `api/`, `docs/adr/`. No
  changelog fragment: nothing a device or the server does changes.
- **Runbook (PDK-1466).** `docs/operations/network-profiles.md`, directly after the paragraph "A key rotation or a
  profile change on a connected device", gains this paragraph: "**A new key *at once*.** When the stored key is
  cleared — *New key* with *at once*, a hand-over with *New VPN keys*, a reinstated peer, a resolved quarantine —
  the device removes the VPN connection with its next bundle: it disappears from the network settings. It returns
  with the same name and settings with the bundle after the check-in in which the device reported its new key,
  normally two check-in intervals (about 10 minutes) later. A profile with `autoconnect` connects by itself then;
  any other is connected by the user." In the paragraph before it, the sentence "There is no VPN traffic from
  the moment the device switched to the new key until the gateway fetched the list with it: at most one check-in
  interval (5 minutes) plus the gateway's fetch interval." gains, after "the gateway's fetch interval", the words
  " (a new key *at once*: see the next paragraph)".
- **§9, F-12-17 (device user, org_admin; decision 132).** Given a device with an active Paddock VPN connection
  whose profile has `autoconnect: true`, when an `org_admin` requests a new key for it with `immediate`, then the
  device user sees the connection disappear from the network settings after the device's next bundle and sees it
  again, connected, with the same name, after the second bundle that follows, without doing anything; and the
  `org_admin` sees the device as `active` with the new key time in the peer list, and never the old key in the
  export after the request.
- **§11 (stop conditions, PDK-1466).** The case with `immediate` does not pass with G1 to G6 as written — the
  connection returns with another UUID, name or `autoconnect` value, does not return within 8 minutes, or a
  second interface stays; or it could pass only with a change below `agent/`, `server/` or `pkg/`, a higher limit
  or an action on the VM. In each case: report to the architect, change no expectation.
- **§12 (risks).** (24) For the time between the two bundles a user sees a managed VPN connection disappear and
  may report it; the runbook paragraph above says so. Accepted (decision 132 point 1). (25) After an immediate
  rotation a connection without `autoconnect` that was connected stays disconnected until the user connects it;
  accepted, the same as after a reinstatement. (26) The case shows the return on the test VMs with requested
  check-ins; with the regular interval of 300 s the return takes about 10 minutes, which the gate does not
  measure.
