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
    `app.NetworkPeers.RecordKeys(ctx, deviceID, keys)`, called from `DeviceReports.RecordStatus`. Per entry, the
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
    was active, the agent runs `nmcli connection down` for each of them and makes one check-in at once (the probe).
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
1191. Critical path: 1185 → 1186 → 1187 → 1188 → 1346 → 1192. PDK-1188 and PDK-1346 MUST reach a release together:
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
    (b) PDK-1184c: chosen; it is not started, it replaces the attention function anyway and is next in the fixed
    merge order PDK-1183b → PDK-1184c → PDK-1346 (decision 78), so one more branch costs no extra function
    replacement and no extra `EXPLAIN` round, and the grants it needs on `compile_warning` already come with
    PDK-1183b's migration;
    (c) a separate ticket: rejected; a fourth replacement of the function and a fourth `EXPLAIN` round in the same
    release.
    PDK-1184c MUST ship in 0.1.0-alpha.13 (PDK-1187's addendum allows the entry to come with PDK-1184c).
85. **Kind and branch.** (The kind and warning are renamed `secrets_carried` and their meaning changed by decision 91,
    Amendment d; the branch below applies with that name.) A separate kind `secrets_held`, not a generalization of `bundle_too_large`: the remedy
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
    permanent per-device reason (`secrets_unsupported`, `secrets_key_invalid`, `secrets_unavailable` after the
    transient/permanent rules of PDK-1186 review 2 finding 1, `secrets_truncated`), is handled per resource:
    - (a) **not carried by the device:** when the device's last published bundle does not contain a resource with
      that ID, the resource is left out with the warning of its reason (the existing drop). Nothing is removed from
      the device, because it never had it. An agent older than `secretsAgent` is always in this case: its bundles never
      carried a network section.
    - (b) **carried by the device:** when the last published bundle contains a resource with that ID, the new bundle
      contains that resource **exactly as last published**, together with the sealed secrets it references as last
      published (decision 89). It gets the warning `secrets_carried` `{"resource_id", "reason"}`. Every other
      resource and section of the bundle is rendered and published normally.
    A transient failure still fails the round, and every device keeps its bundle (PDK-1186 review 2, finding 1).
88. **When carrying applies: unchanged in intent.** A resource is carried only when the current render of the
    device still contains a resource with the **same resource ID**, that is, the profile still exists and still
    targets the device under the current rules (audience or group resolution; for WireGuard, decision 29: the peer
    is not revoked and the device is not blocked by a Lock or Destroy). A profile that was deleted, or that no
    longer targets the device, is absent from the render and therefore removed, never carried. A changed content
    of a still-targeted profile (SSID, security, EAP settings, endpoint, peer, allowed IPs, DNS, key epoch,
    address) does **not** stop the carry: the device keeps the **old** version until the cause is fixed.
    Reason: removing a network the device may be using to reach the server can cut it off (design contract
    point 8), while an outdated profile at worst fails to connect to a network that moved. The new version arrives
    with the first compile that can seal it.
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
    -- ENABLE + FORCE ROW LEVEL SECURITY; policy tenant TO paddock_compiler on current_setting('paddock.org_id')::uuid;
    -- GRANT SELECT, INSERT, UPDATE, DELETE TO paddock_compiler; offboarding_table delete_order 688 (< 690 device; 686 is network_wireguard_peer, 687 device_sealed_secret).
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
90. **Security boundaries unchanged.** Carrying never adds a resource that the current render excludes. Revocation,
    Lock and Destroy (decision 58), quarantine and the revocation path are untouched. VPN access is decided on the
    server side through the gateway's peer list (ADR 0066), which drops revoked, blocked and retired devices whatever
    profile the device holds, so a carried WireGuard profile cannot grant access. A carried profile keeps its old key
    epoch: a rotation requested meanwhile takes effect once the device can be compiled freshly, and the tunnel may be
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
    carried secret sealed to a key the device no longer has.
93. **Ownership.** PDK-1186 fix round 4 implements decisions 87, 89 (migration, read, write, the decision 21
    exception), the warning code `secrets_carried` and the warning rules of decision 91. It tests them with a
    test-only `secretUse` that carries, because no section names a secret yet. `secretUse` replaces `hold bool` with
    `carry func(prev json.RawMessage) error`, which puts the stored spec in place of the freshly rendered
    resource. PDK-1187 makes every Wi-Fi and WireGuard secret reference a carrying use. It tests case (a) and case
    (b) once per reason, and that a deleted or untargeted profile is removed. PDK-1184c ships the attention kind
    `secrets_carried`. PDK-1188 ships the agent rule of decision 92.
