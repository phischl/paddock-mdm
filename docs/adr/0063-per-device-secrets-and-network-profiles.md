# 0063 — Per-device secret encryption in bundles and network profiles
Status: Accepted (proposed by the architect on 2026-12-08; accepted by the maintainer on 2026-12-10: decision 3 is
approved — an own OpenBao Transit key for configuration secrets, decrypt for the compiler role only, values never in
clear in the database, delivered encrypted per device — and WireGuard is part of the first cut. Implemented in
0.1.0-alpha.13, plan `docs/plans/M22-extended-configuration.md`. The WireGuard parts of this ADR — option D2 as far
as WireGuard goes, option E2, the peer table of decision 5 and decision 6 — are replaced by ADR 0066, see the
amendment of 2026-12-10 below)

## Context

Onboarding a laptop means configuring the office Wi-Fi, the VPN and the internal CA by hand (roadmap F-12). A Wi-Fi
passphrase or a WireGuard preshared key in a bundle would be readable by everyone who can read the bundle object:
bundles are signed, not encrypted. Architecture §6.2 and §7.2 name a device encryption key (X25519, HPKE) and a
`secrets` list in the bundle; neither exists in the code. The Fleet enroll secret and the repository credential ride
in bundles as plain text today (residual risk RR-22).

Facts that bound the design (checked 2026-12-08, `main` at `3466f843`):

- Go 1.27 ships `crypto/hpke` (RFC 9180) in the standard library; all three modules build with Go 1.27.
- Server-side secrets are encrypted with OpenBao Transit keys bound to an organization and a field
  (`app/notifications.go`: `notification-wrap`); the api encrypts, another role decrypts.
- The compiler skips a device whose rendered content did not change; HPKE encryption is randomized.
- Check-ins are signed with the device identity key; the gateway has no database, the worker materializes the
  heartbeat.
- NetworkManager reads system connections from `/etc/NetworkManager/system-connections/*.nmconnection` (0600 root)
  and supports WireGuard natively.

## Options

### A. Protecting secrets in bundles
- **A1 — Keep secrets plain in the signed bundle.** − A regression the fleet review named explicitly. Rejected.
- **A2 — Encrypt the whole bundle per device.** − Breaks edge caching by hash and every tool that reads a bundle.
- **A3 — HPKE base mode per secret to a device encryption key (DHKEM X25519 / HKDF-SHA256 / AES-256-GCM), with the
  device ID, the secret ID and its version bound as additional data; a `secrets` list in the bundle; resources name a
  secret by ID.** + As the architecture describes; standard library only. **Chosen.**

### B. Where the plaintext lives on the server
- **B1 — PostgreSQL, readable by the api.** − A database dump holds every Wi-Fi passphrase.
- **B2 — Transit-encrypted in PostgreSQL with a new key `config-secrets`; the api may only encrypt (values are
  write-only in the API), the compiler may only decrypt, and it re-encrypts to each device's key.** + The api never
  reads a value back. − The compiler becomes a role that sees secret plaintext in memory (it already renders the
  Fleet enroll secret and the repository credential). **Chosen.**

### C. Keeping compiles deterministic
- **C1 — Exclude ciphertexts from the content hash.** − A rotated secret would not publish a new bundle.
- **C2 — Cache the sealed value per device, secret, secret version and device key in `device_sealed_secret`; reuse it
  while all four are unchanged.** **Chosen.**

### D. Scope of network profiles
- **D1 — Managed keyfiles with a secret placeholder.** − No validation; UUID clashes; no per-device WireGuard key.
- **D2 — Typed resources in an optional bundle section `network`: CA certificates, Wi-Fi (WPA2/WPA3-Personal with a
  sealed passphrase; WPA-Enterprise PEAP or TTLS where each user enters their own credentials), WireGuard (key pair
  generated on the device, public key reported, tunnel address allocated by the server from the profile's pool).**
  + What the first day needs. − WireGuard brings an address allocation and a peer export. **Chosen.** OpenVPN,
  per-user certificates (SCEP/EST) and 802.1X on wired ports stay out of scope.

### E. A profile that cuts the device off
- **E1 — Trust the administrator.** − A WireGuard profile that routes everything to a dead endpoint makes the device
  unreachable for its own correction.
- **E2 — The server refuses a default-route profile with autoconnect, and the agent switches a Paddock WireGuard
  connection off when three check-ins in a row fail after it came up and a probe check-in with the tunnel down
  succeeds; when the probe also fails the server is down, not the tunnel, and the agent brings the tunnel back up
  (next probe at the earliest after 60 minutes).** + A server outage does not switch tunnels off for good.
  **Chosen** (fail safe; probe added in the design review of 2026-12-08).

## Decision

1. **Device encryption key.** The agent creates `/var/lib/paddock/identity/enc.key` (X25519, 0600 root) and sends the
   public key in the check-in (`secrets_public_key`) when it changed. The worker stores it on the device; a change
   after the first is audited (`device.secrets_key_changed`) and triggers a recompile. Sealing to the TPM is not part
   of this decision.
2. **Secret store.** `config_secret` (name, version, Transit ciphertext). `POST`/`PUT`/`DELETE`/`GET
   /api/v1/config-secrets` (`org_admin`, step-up for writes); a value is never returned.
3. **OpenBao.** New Transit key `config-secrets` (derived, context organization and secret ID); policy for the api:
   encrypt; for the compiler: decrypt. The bootstrap and the upgrade path create both.
4. **Bundle.** Optional `secrets[]{id, version, enc, ciphertext}`, sealed with `pkg/secretbox` from the cache
   `device_sealed_secret`. A device without a key gets no resource that needs a secret, and a compile warning.
5. **Network.** Optional section `network` (`ca_certificates`, `wifi`, `wireguard`), reconciler `reconcile.Network`
   applied after the file triggers. It owns `/etc/NetworkManager/system-connections/paddock-*.nmconnection`,
   `/usr/local/share/ca-certificates/paddock/net-*.crt` and `/var/lib/paddock/network/`. It never deletes or changes
   a connection it did not write. Organization tables `network_ca_certificate`, `network_wifi_profile`,
   `network_wireguard_profile`, `network_wireguard_peer`; writes need `org_admin` and a step-up.
6. **Safety.** E2 as described; event `network.profile_disabled`.
7. **Existing plain secrets** (Fleet enroll secret, repository credential) move to `secrets` in a follow-up, not in
   this plan.

## Consequences

+ Bundles can carry secrets that only the target device opens; Wi-Fi, VPN and CA arrive with the enrollment.
− The compiler handles plaintext secrets and holds a decrypt capability (approval needed). The device key is a file
  readable by root; a root user on the device reads the device's secrets anyway (they are in NetworkManager's
  keyfiles). 802.1X here is client configuration, not network access control. Wi-Fi association cannot be tested on
  the VirtualBox VMs; the gate checks the profile NetworkManager loads, a lab test covers the radio.
Follow-ups: plan M22 tickets PDK-1185 to PDK-1188, PDK-1191, PDK-1192; `privacy.md` (WireGuard public key and tunnel
address per device); RR-22 follow-up; no new Go module, npm package or container image.

## Amendment 2026-12-10 — maintainer decisions; WireGuard moves to ADR 0066

1. **Decision 3 is approved** (maintainer, 2026-12-10, decisions-alpha13 §1). Binding as written, with the wording
   the maintainer confirmed: the Transit key `config-secrets` is a key of its own; the api role may only encrypt; the
   compiler role may only decrypt, and no other role may; a secret value is never stored or logged in clear; a device
   receives it sealed to its own key. The "approval needed" remarks in the status line, option B2 and the
   consequences are settled by this.
2. **WireGuard is in the first cut** (maintainer, 2026-12-10). Its key management needed a design of its own: ADR
   0066 (device key pairs, key epoch, peer list for the gateway, rotation, revocation, audit codes, threat model,
   fail-safe guard). Where this ADR and ADR 0066 differ, ADR 0066 holds. In detail:
   - Option E2 and decision 6 (switch a profile off until its content changes) are replaced by ADR 0066 decision 9
     (take the tunnel down, hold with a growing delay, try again). The rule that the server refuses a default-route
     profile with autoconnect stays.
   - `network_wireguard_peer` of decision 5 gets the shape of ADR 0066 decision 3; the export of the M22 draft becomes
     the pull contract of ADR 0066 decision 4.
   - Everything else in decision 5 (CA certificates, Wi-Fi, the reconciler's owned paths, "never touches a connection
     it did not write") stands.
3. **Still open in this ADR: nothing.** Decisions 1, 2, 4, 5 (without WireGuard) and 7 were never contested. ADR
   0066 was accepted on the same day with the maintainer's answers to its four questions.

## Amendment 2026-12-15 a — who said what in point 1 of the amendment of 2026-12-10

Wording only; no decision changes. Point 1 of the amendment of 2026-12-10 lists five rules as "the wording the
maintainer confirmed". The maintainer's approval of 2026-12-10 (decisions-alpha13 §1) names four things: a Transit
key of its own for configuration secrets, decrypt for the compiler role only, no secret value in clear in the
database, and delivery encrypted per device. Two parts of the sentence are not the maintainer's words:

- **"the api role may only encrypt"** is the architect's design in this ADR: option B2 ("the api may only encrypt",
  values are write-only in the API) and decision 3 ("policy for the api: encrypt"). Plan
  `docs/plans/M22-extended-configuration.md` decision 19 makes it exact: the api role's policy holds
  `transit/encrypt/config-secrets` and the compiler role's `transit/decrypt/config-secrets`.
- **"never … logged in clear"** is the project's standing rule for secrets in logs and audit parameters, not part of
  that approval.

Both stay binding: the maintainer approved decision 3 as written, and decision 3 contains the encrypt-only policy of
the api role.
