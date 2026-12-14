# Implementierungsplan: M22 — Extended configuration: change triggers and richer files, per-device secrets, network profiles, GNOME desktop policy

Status: Ready for implementation, **scheduled for 0.1.0-alpha.13** (maintainer, 2026-12-08; see §12) · 2026-12-08 ·
Author: architect · Revised 2026-12-08 after the design review: decisions 24, 33, 46–48, §8 (tickets affected:
PDK-1186, PDK-1187, PDK-1188 and every ticket for decisions 46–48).
Basis: ADR 0062 (change triggers, binary files, desktop policy; **Accepted** 2026-12-08) and ADR 0063 (per-device secrets and
network profiles; **Proposed**; its decision 3 gives the compiler role a decrypt capability in OpenBao and **needs
the maintainer's approval before PDK-1186 starts**); ADR 0005 and ADR 0013 (bundle format, additive changes);
ADR 0006 (key management with OpenBao); ADR 0011 (configuration source of truth); ADR 0018 (lists and dialogs);
ADR 0033 (change sets); ADR 0034 (path tiers, step-up); ADR 0047 (upgrade guarantee); ADR 0052
(`offboarding_table`).

Binding language: **MUST** / **MUST NOT** / **SHOULD** / **MAY**.

This plan is written against `main` at `3466f843` (release 0.1.0-alpha.11). §11 names what to do when the code
differs. Tickets: PDK-1183 to PDK-1192 (§7). Roadmap items: F-11, F-12, F-13. The agent release that ships this plan
is called `<M22 release>` below; the constants take the version of the release the tickets land in.

## 1. Goal

After M22 a managed file can run one of five named reactions when it changes and can carry binary content; an
organization distributes its CA certificates, Wi-Fi profiles and WireGuard VPN profiles, with passphrases that only
the target device can read; and it sets screen lock, removable-media and privacy settings of the GNOME desktop for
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
   `triggerAgent = "<M22 release>"`. For an older agent a file that needs any of the three is omitted and a compile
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
23. A device without a stored key, or with an agent below `secretsAgent = "<M22 release>"`, gets no resource that
    references a secret and a compile warning `secrets_unsupported` (resource ID).
24. Plaintext secrets MUST NOT appear in logs, audit params, change sets, compile warnings, problem details or
    `change_request.body` (plan M21): API bodies carry a secret's ID, never its value, except the two write
    endpoints of decision 20, whose bodies are not stored and which MUST NOT enter the change-request registry
    (plan M21 decision 35a).

### 3.5 Network profiles on the server (PDK-1187)

25. Tables `network_ca_certificate`, `network_wifi_profile`, `network_wireguard_profile`,
    `network_wireguard_peer` (§6.3); each profile table has `device_group_id` (NULL = every device), resolved like
    managed files (`managedconfig.Resolve` semantics: group over organization, smallest ID wins among groups, the
    others are a compile warning).
26. CRUD under `/api/v1/network/ca-certificates`, `/network/wifi-profiles`, `/network/wireguard-profiles` (list
    contract on each collection; read: every organization role; write: `org_admin` with step-up), audit
    `network_profile.created`, `.updated`, `.deleted` with `kind` and `name`. Every write queues `StateChanged`.
27. Validation: a CA is one PEM certificate with `IsCA`; Wi-Fi `ssid` 1–32 bytes, `security` in `wpa_psk`
    (requires `psk_secret_id`), `wpa_eap` (requires `eap.method` in `peap`, `ttls`; `eap.ca_certificate_id`;
    `eap.domain_suffix_match`; no stored identity or password); WireGuard: `address_pool` an IPv4 CIDR between /16
    and /28, `peer.public_key` 32 bytes base64, `peer.endpoint` host:port, `peer.allowed_ips` 1–32 CIDRs,
    `autoconnect` MUST be false when `allowed_ips` contains `0.0.0.0/0` or `::/0` (422 `invalid_request`).
28. WireGuard peers: when the worker stores a device's reported public key for a profile
    (`health.network.wireguard[]`), it allocates the lowest free host address of `address_pool` in
    `network_wireguard_peer` (unique per profile); a full pool is a compile warning `address_pool_exhausted` and the
    device gets no profile. `GET /api/v1/network/wireguard-profiles/{id}/peers` (list contract) returns hostname,
    public key and address; `GET …/peers/export` returns them as `[Peer]` blocks (`text/plain`, audit
    `network_profile.peers_exported`).
29. The compiler renders the section `network` (§6.1) for agents at or above `secretsAgent`; a WireGuard profile is
    rendered for a device only once its peer row exists; until then the section carries the profile with
    `address: ""` so the agent generates and reports the key.
30. Network profiles and the desktop policy are **not** part of the declarative document and **not** rollout-able
    sections in M22; their writes record no change set.

### 3.6 Network reconciler in the agent (PDK-1188)

31. `reconcile.Network` (internal resource `network`, applied directly after the file triggers) writes:
    `/usr/local/share/ca-certificates/paddock/net-<name>.crt` (0644) then `update-ca-certificates`;
    `/etc/NetworkManager/system-connections/paddock-<name>.nmconnection` (0600 root) with the keyfiles of §6.5 then
    `nmcli connection reload` (new `System.Nmcli`). The connection UUID is the UUID v5 of the profile ID in the
    namespace of the device ID. It removes its own files that left the bundle and MUST NOT read, change or delete
    any other connection or certificate.
32. WireGuard private keys are generated on the device (`crypto/ecdh` X25519), stored in
    `/var/lib/paddock/network/wg-<profile id>.key` (0600 root) and never sent; the public key is reported in
    `health.Report.Network.WireGuard[]{profile_id, public_key}`.
33. Fail safe, with a probe so that a server outage does not switch tunnels off for good (design review
    2026-12-08): when three consecutive check-ins failed while a Paddock WireGuard connection was active, the agent
    runs `nmcli connection down` for every active Paddock WireGuard connection and makes one probe check-in at once.
    - Probe succeeds → the tunnel cut the device off: the agent sets `autoconnect=false` in those keyfiles, keeps
      them down, emits `network.profile_disabled{profile_id, reason: "server_unreachable"}` per connection and
      leaves them off until the profile's content changes.
    - Probe fails → the server is unreachable for another reason: the agent brings the same connections up again
      (`nmcli connection up`), emits nothing, and probes again only after three more consecutive failed check-ins
      and no earlier than 60 minutes after this probe.
    Wi-Fi profiles are never brought up or down by the agent.
34. A local change of a Paddock keyfile or certificate is drift (`config.drift_corrected`, resource `network`), not
    a tamper event. Report-only mode plans only. Secrets are opened with `secretbox.Open` at apply time; plaintext
    exists only in memory and in the 0600 keyfile.
35. `network.profile_disabled` is emitted only while the bundle carries a `network` section; the server records it
    as `device.network_profile_disabled` and the attention kind `network_profile_disabled` lists the device until
    the profile changes.

### 3.7 Desktop policy on the server (PDK-1189)

36. Tables `organization_desktop_policy` and `device_group_desktop_policy` (§6.3). `GET`/`PUT
    /api/v1/settings/desktop` and `PUT`/`DELETE /api/v1/device-groups/{id}/desktop-policy` (write: `org_admin`,
    `org_operator`; audit `settings.desktop_changed`, `device_group.desktop_policy_changed`, `_removed`).
37. Resolution (`domain/desktop.Resolve`): no enabled row → no section. Otherwise `idle_lock_minutes` = the
    smallest non-NULL value; every boolean = true when any applicable enabled row sets it (strictest wins). The
    organization's row and the rows of the device's groups all count.
38. The compiler renders `bundle.Desktop` (§6.1) for agents at or above `desktopAgent = "<M22 release>"`.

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
    chosen from *Secrets* or created inline (the value field is write-only and never prefilled); the WireGuard
    detail lists peers with the export. Page *Secrets* (route `/settings/secrets`). Deletes use `ConfirmDialog`
    with the typed name.
44. Page *Desktop policy* (route `/settings/desktop`) with the settings of §6.3, each with the "what the user
    notices" help text; the device-group form gains the override. Device apply status shows `network` and
    `desktop` like every resource.

### 3.10 Gates and documents (PDK-1192)

45. Gates of §8; runbooks `docs/operations/managed-files.md` (triggers, binary files), `network-profiles.md`,
    `desktop-policy.md`; amendments to `openbao.md`, `upgrade.md`, `privacy.md`, `residual-risks.md`,
    `audit-codes.md`, `iso27001-mapping.md` (A.7.7, A.8.1, A.8.20, A.8.24) and `architecture.md` (§6.2, §7.2,
    §11.3, §11.6, §13, §16.1, §17.1).

### 3.11 Every ticket of this plan

46. Every ticket with a change an operator, administrator or user can see adds its fragment
    `changelog.d/<ticket-id>.<section>.md` in the same commit (not only PDK-1192).
47. The ticket that adds an audit code to `server/internal/domain/audit/codes.go` adds the message key
    `audit.<code>` to `server/web/src/locales/en.json` and `de.json` in the same change (the web catalog check
    `server/web/src/lib/catalogCheck.ts` fails otherwise).
48. Every new organization table is registered in `offboarding_table` with a free `delete_order` that is smaller
    than the order of every table it references: `device_sealed_secret`, `network_wifi_profile` and
    `network_wireguard_profile` < the order of `config_secret`; `network_wireguard_peer` < the order of
    `network_wireguard_profile` and < 690 (`device`); `device_sealed_secret` < 690; `device_group_desktop_policy`
    < 730 (`device_group`). `config_secret` itself has no lower bound.

## 4. Non-goals

- No free commands or scripts; no trigger outside the five; no trigger on managed units.
- No OpenVPN, IPsec, wired 802.1X, per-user certificates (SCEP, EST, ACME) or stored EAP credentials.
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
| `server/internal/app/managedconfig.go`, `configsecrets.go` (new), `networkprofiles.go` (new), `desktoppolicy.go` (new), `devicereports.go` | change/new | use cases |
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

MUST NOT be touched: `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `pkg/revocation/`; the login notice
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
	Address  string   `json:"address"`                        // "10.20.0.7/22"; "" until allocated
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
```

### 6.2 `pkg/secretbox`

```go
func GenerateKey() (private, public []byte, err error)                       // X25519, 32 bytes each
func Seal(public []byte, deviceID, secretID string, version int64, plaintext []byte) (enc, ciphertext []byte, err error)
func Open(private []byte, deviceID, secretID string, version int64, enc, ciphertext []byte) ([]byte, error)
var ErrOpen = errors.New("secret cannot be opened")   // every failure of Open, without detail
```

### 6.3 Migrations (forward-only; RLS `ENABLE` + `FORCE`; each new table registered in `offboarding_table`)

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
  name text NOT NULL, address_pool cidr NOT NULL, dns text[] NOT NULL DEFAULT '{}', autoconnect boolean NOT NULL DEFAULT false,
  peer_public_key text NOT NULL, peer_endpoint text NOT NULL, peer_allowed_ips text[] NOT NULL,
  peer_persistent_keepalive int NOT NULL DEFAULT 0 CHECK (peer_persistent_keepalive BETWEEN 0 AND 600),
  preshared_key_secret_id uuid REFERENCES config_secret(id),
  updated_at timestamptz NOT NULL DEFAULT now(), updated_by uuid, UNIQUE NULLS NOT DISTINCT (organization_id, device_group_id, name)
);
CREATE TABLE network_wireguard_peer (
  profile_id uuid NOT NULL REFERENCES network_wireguard_profile(id) ON DELETE CASCADE, device_id uuid NOT NULL,
  organization_id uuid NOT NULL, public_key text NOT NULL, address inet NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (profile_id, device_id), UNIQUE (profile_id, address),
  FOREIGN KEY (organization_id, device_id) REFERENCES device (organization_id, id) ON DELETE CASCADE
);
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
/api/v1/network/wireguard-profiles/{id}/peers, …/peers/export
GET/PUT /api/v1/settings/desktop; PUT/DELETE /api/v1/device-groups/{id}/desktop-policy
ManagedFile gains content_encoding ("text"|"base64"), triggers [string]
```

Problem codes: `limit_reached` (409), `in_use` (409), `invalid_request` (422), `step_up_required` (403),
`not_found` (404; also across organizations). Audit codes (new): `config_secret.created`, `config_secret.rotated`,
`config_secret.deleted`, `network_profile.created`, `network_profile.updated`, `network_profile.deleted`,
`network_profile.peers_exported`, `device.secrets_key_changed`, `device.network_profile_disabled`,
`settings.desktop_changed`, `device_group.desktop_policy_changed`, `device_group.desktop_policy_removed`.
Device event (new): `network.profile_disabled`.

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
| 4 | PDK-1186 | §3.4 secrets store, OpenBao key, sealing cache | 1185; maintainer approval of ADR 0063 decision 3 | high |
| 5 | PDK-1187 | §3.5 network profiles server | 1186 | high |
| 6 | PDK-1188 | §3.6 network reconciler | 1184 (CA trigger), 1187 | high |
| 7 | PDK-1189 | §3.7 desktop policy server | — | medium |
| 8 | PDK-1190 | §3.8 desktop reconciler | 1189 | medium |
| 9 | PDK-1191 | §3.9 portal | 1183, 1187, 1189 | medium |
| 10 | PDK-1192 | §3.10 gates and documents | all | medium |

Lanes: {1183 → 1184}, {1185 → 1186 → 1187 → 1188}, {1189 → 1190} are independent until 1188 and 1191. Result and
check of each step are the acceptance criteria of its ticket; every step is verified with the Go tests of the
touched packages and the gate named in §8, and leaves `make lint test` green.

## 8. Tests and gates

- **Unit:** `ValidateTrigger` (every accepted and refused form, the three exceptions); `Classify` for the CA root
  and the new denied paths; trigger ordering, dedup, pending persistence, retry and failure attribution with
  `fakesys`; base64 hash; `secretbox` round trip, wrong device, wrong secret ID, wrong version, truncated input
  (all `ErrOpen`), plus a fuzz target on `Open`; keyfile rendering golden files for each profile kind; dconf
  rendering golden files for each setting and the profile merge; `desktop.Resolve` strictest-wins; address
  allocation (lowest free, exhausted pool).
- **Integration:** sealing cache hit and miss (no new bundle version on an unchanged compile; a new one after a
  secret rotation or a device key change); compile warnings for old agents and missing keys; RLS: a second
  organization gets 404 on every new resource; `config_secret` value never readable through any query the api role
  can run in clear (the column holds Transit ciphertext).
- **Acceptance:** `file_triggers_test.go` (tier and step-up for triggers and base64; limits; CA validation; old
  agent omitted with a warning; devicesim receives the fields); `config_secrets_test.go` (write-only, rotation,
  `in_use`, audit without value, API token refused); `network_profiles_test.go` (validation including the
  default-route rule; the bundle carries a sealed secret that the devicesim opens with its key and no other device
  key opens; peers and export); `desktop_policy_test.go` (resolution, section rendering). Role-matrix and
  list-contract gates cover every new operation. The secret-scan gate stays green (test keys follow ADR 0027).
- **System (both VMs):** the managed-file gate in `test/system/config_test.go` extended: a file with `restart_unit` restarts a test unit exactly once
  per change; a CA file appears in `/etc/ssl/certs/ca-certificates.crt` and disappears when removed; a failed
  trigger is reported and retried. `TestNetworkGates` (suite `misc`): `nmcli connection show paddock-<name>`
  lists Wi-Fi and WireGuard profiles with the expected properties; the PSK in the keyfile equals the secret; a
  WireGuard profile with an unreachable server endpoint and full-tunnel routes is switched off after three failed
  check-ins and the device recovers its check-in; with the server stopped instead (tunnel healthy), the tunnel is
  brought up again after the failed probe, stays configured with its `autoconnect`, and no
  `network.profile_disabled` is reported. `TestDesktopGates`: as a logged-in test user, `gsettings get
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
- **F-12-2** Given a WireGuard profile, then an administrator sees every device's public key and tunnel address and
  can export them; a device whose VPN cut it off from the server switches the VPN off by itself and the
  administrator sees the device under attention.
- **F-13-1** Given a desktop policy with a 10-minute idle lock, then a user of a target device cannot change the
  setting and the screen locks after 10 minutes of idle time; an operator sees `desktop` as applied on the device.
- **F-13-2** Given a device in two groups with 5 and 15 minutes, then 5 minutes applies.

## 10. Freedoms

Internal names; the exact `crypto/hpke` calls behind `secretbox`; query shapes; the form layout in the portal; the
German texts; how the agent counts failed check-ins for decision 33; the help texts of the desktop settings.

## 11. Stop conditions

Stop and report when: ADR 0063 decision 3 is not approved (PDK-1186 and everything after it in its lane wait);
`crypto/hpke` in the pinned toolchain lacks the suite of decision 15; the compiler has no OpenBao client today and
would need a new network path or dependency; NetworkManager on a test VM rewrites a Paddock keyfile in a way that
makes drift detection by content impossible; `ubuntu-lock-on-suspend` does not exist in a target release's schema
(then the key is left out for that release and the finding reported); a trigger would need an argument outside
decision 11; any new Go module, npm package or container image would be needed.

## 12. Risks and open points

- **Release fit.** M20 and M21 together fill 0.1.0-alpha.12 (about 18 tickets next to the maintenance work). This
  plan has 10 tickets, 6 of them high risk, a new key path in OpenBao and three new VM gates; the maintainer
  scheduled it for 0.1.0-alpha.13 as a whole (2026-12-08).
- A trigger restarts the wrong service: sensitive tier, step-up, change set and revert.
- A lost device key (reinstall of the agent state) makes sealed secrets unreadable until the next compile: the new
  key arrives with the next check-in and triggers a recompile.
- Settled by the maintainer on 2026-12-08: the default idle lock is 10 minutes when the policy is switched on;
  `disable_telemetry` sets GNOME keys only (not apport or whoopsie).
- Open for the 0.1.0-alpha.13 planning (maintainer): the compiler's decrypt capability (ADR 0063 decision 3) and
  whether WireGuard belongs in the first cut.
