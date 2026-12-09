# Implementierungsplan: M3b — Identity and privileges, agent side

Status: Ready for implementation · 2026-10-04 · Author: architect
Basis: `docs/architecture.md` v1.6 §9.3–9.5, §10, §11; ADR 0008, 0019; PoC M1 (`docs/poc/M1-report.md`,
`test/poc/m1/checks/*` as reference for how each behaviour was observed); M3a (bundle schema v2, `pkg/sudoers`)

Binding language: **MUST** / **MUST NOT** / **SHOULD** / **MAY**.

## 1. Goal

A device running the M3b agent installs and configures Himmelblau from its signed bundle, admits exactly the users its
allow list names, blocks locked users locally (login, offline login and screen unlock) and locks or terminates their
sessions, terminates directory sessions when logins are suspended, writes sudoers files that grant exactly each
user's effective profile, and keeps the privileged local groups clean — verified on both test VMs with real GNOME/GDM.

## 2. Context

- M3a delivers bundle schema v2 to agents that report `schema_versions` containing 2: resources `login`
  (`provider`, `himmelblau{oidc_issuer_url, app_id, domain, pam_allow_groups[], enable_hello, hello_pin_min_length}`,
  `suspended`, `locked_users[]`, `session_action`, `break_glass_accounts[]`) and `sudo` (`lecture_text`,
  `entries[{username, class, root_equivalent, commands[], require_password, timestamp_timeout_min, lecture,
  profile_digest}]`, `privileged_groups[]`, `sudoers_d_allowlist[]`, `break_glass_accounts[]`). `pkg/sudoers` has
  `Render(entry, uid)` and `FileName(username)`; `pkg/bundle` has `SchemaVersion2` and `VerifyVersions`.
- PoC M1 facts (binding): Himmelblau 4.0.4 from `https://packages.himmelblau-idm.org/stable/<version>/deb/ubuntu$VERSION_ID/`
  signed with key fingerprint `E87F D8D4 63A5 E481 4B9C DBA9 0CC0 D400 2C42 5E03`; install with
  `-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold`; packages `himmelblau`, `pam-himmelblau`,
  `nss-himmelblau`, `himmelblau-qr-greeter`, `himmelblau-sshd-config` (upstream installer selection); after writing the
  config `systemctl reset-failed` + restart `himmelblaud himmelblaud-tasks`; `pam_allow_groups` read only at daemon
  start, empty value denies all, missing line allows all; the GNOME lock screen ignores account-phase results; a
  `pam_listfile` deny check in the **auth** phase (before `pam_himmelblau`) blocks login, offline login and unlock and is
  fail safe with `onerr=succeed`; `local_groups = users` adds directory users to `users` only.
- Test VMs: start from `base-installed`; the PoC scripts show how to trust the Caddy CA, set `/etc/hosts`, drive GDM
  (keyboard + screenshot), run `pamtester`, approve device codes through the Authentik flow executor, enroll a Hello
  PIN. They may be **read and copied**, not changed.

## 3. Binding decisions

### 3.0 M3a review follow-ups (step 0)
1. **Isolation fix — upstream groups:** `GET /api/v1/upstream-groups` and the import endpoint MUST only list/accept
   Authentik groups (not starting with `paddock.`) that have **at least one member who is a member of
   `paddock.<slug>`**. Any other group → not listed / 404 on import. Extend gate A2 with a globex-only upstream group
   that acme must not see. CHANGELOG `Security`.
2. **Acceptance runtime:** A3 cases run in parallel (`t.Parallel`, bounded by `PADDOCK_ACCEPTANCE_PARALLEL`, default 8);
   the `make acceptance` timeout returns to 30 minutes. No assertion or polling limit changes.
3. **Supervisor test flake:** `agent/internal/supervisor` tests use an injected clock / explicit synchronization instead
   of a 500 ms real-time probation; `go test -count=20 -race ./agent/internal/supervisor/...` green.

### 3.1 Agent: schema and events
4. The agent reports `schema_versions: [1, 2]` and verifies with `bundle.VerifyVersions(…, []int{1,2})`. Unknown
   resource types in a bundle → `bundle.rejected {reason: "unknown_resource_type"}` (no partial apply).
5. New device event types (closed enum, server maps them to audit codes `device.<type>` except `session.login`, which
   only updates `device_user_seen` per M3a decision 10): `session.login {username}`, `login.applied {changed}`,
   `login.apply_failed {stage, message}`, `user.lock_applied {username, sessions_locked, sessions_terminated}`,
   `logins.suspension_applied {sessions_terminated}`, `sudo.apply_failed {username, message}`,
   `sudo.user_unresolved {username}`, `tamper.sudo_group_member {group, username, removed}`,
   `tamper.sudoers_d_file {file, quarantined_as}`, `tamper.sudoers_changed {sha256_before, sha256_after}`.
   Payloads contain usernames and file names only — no process, command or session content.

### 3.2 `login` reconciler (apply order after `time`, `file`, `systemd_unit`: `login` → `sudo` → `privileged_groups`)
6. **Package:** if `himmelblau` is not installed (or a different version than the bundle's
   `himmelblau.package_version`), the agent writes `/etc/apt/keyrings/himmelblau.gpg` from the key embedded in the
   agent binary (fingerprint above, verified at build time by a test) and
   `/etc/apt/sources.list.d/paddock-himmelblau.list`, then `apt-get update` (only that source) and installs the five
   packages with the PoC dpkg options, non-interactive (`DEBIAN_FRONTEND=noninteractive`). M3a's `login` resource gets
   one more field `package_version` (server config `PADDOCK_HIMMELBLAU_VERSION`, default `4.0.4`) — a server-side change
   in this plan, bundle schema stays v2 (additive field, agents ignore unknown fields).
7. **Config:** render `/etc/himmelblau/himmelblau.conf` exactly as the PoC (`oidc_issuer_url`, `app_id`, `domain`,
   `pam_allow_groups = <comma-separated>` — line **always present**, empty when suspended, `allow_console_password_only
   = false`, `enable_hello`, `hello_pin_min_length`, `local_groups = users`); no `debug`. Atomic write; on change:
   `systemctl reset-failed himmelblaud himmelblaud-tasks` + restart both, wait until active (≤ 30 s). The file is a
   protected path for drift detection (drift → restore + `config.drift_corrected`).
8. **Deny list:** `/etc/paddock/login-deny` (0644 root) contains, for every entry of `locked_users` not listed in
   `break_glass_accounts`, the UPN and the short name (part before `@`) — but a short name is omitted if it equals a
   local account in `/etc/passwd` with UID < 60000 (a local account must never be denied by a directory lock).
   Atomic write; file absent when the list is empty.
9. **PAM profile** shipped in the `paddock-agent` package as `/usr/share/pam-configs/paddock-deny`, enabled by
   `pam-auth-update --package --enable paddock-deny` in postinst and removed (`--remove paddock-deny`) in prerm.
   **Required result** (binding; the profile fields that achieve it are a freedom):
   - `/etc/pam.d/common-auth` contains
     `auth requisite pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed`
     **before** the `pam_himmelblau.so` line, and the jump offsets pam-auth-update writes for the following primary
     modules remain correct (a normal password login of the break-glass account and a Himmelblau login both work);
   - `/etc/pam.d/common-account` contains
     `account required pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed`.
   Achieve this only through the pam-auth-update profile (typically a higher `Priority` than Himmelblau's profile and
   the appropriate `Auth-Type`/`Auth-Initial`/`Account-Type` fields). If it cannot be achieved that way, **stop (S1)** —
   never edit `common-*` directly. The agent verifies at every apply that both lines exist and the auth line precedes
   `pam_himmelblau.so`; deviation → `login.apply_failed {stage:"pam"}` and `tamper.protected_file_changed`.
10. **Sessions:** after the deny list or allow list changed:
    - for each user newly in `locked_users`: their sessions (logind, D-Bus `org.freedesktop.login1`) are locked
      (`LockSession`) if `session_action = lock_screen`, or terminated (`TerminateUser`) if `terminate`; event
      `user.lock_applied`.
    - when `suspended` becomes true: terminate the sessions of all **directory users** (UID ≥ 60000 or not present in
      `/etc/passwd`, and not in `break_glass_accounts`); event `logins.suspension_applied`.
11. **Session tracking:** the agent subscribes to logind `SessionNew` and emits `session.login {username}` once per
    user per 24 h (state in `state.json`) — no session IDs, TTYs or remote hosts.

### 3.3 `sudo` reconciler
12. For each entry: resolve the UID with `getent passwd <username>` (NSS, so Himmelblau answers online and from cache);
    not resolvable → skip, event `sudo.user_unresolved` (retried every drift pass). Render with
    `pkg/sudoers.Render(entry, uid)`; write per architecture §10.3 apply procedure (rollback copy, dot-temp file,
    `visudo -cf`, rename, `visudo -c`, restore on failure → `sudo.apply_failed`). Write
    `/etc/paddock/sudo_lecture` from `lecture_text`. Files `paddock-u-*` without a current entry are removed.
13. Files in `/etc/sudoers.d/` that are neither `paddock-u-*` nor in `sudoers_d_allowlist` are moved to
    `/var/lib/paddock/quarantine/sudoers.d/<name>.<unix-time>` (mode 0600) and reported (`tamper.sudoers_d_file`).
14. `/etc/sudoers`: the agent records its SHA-256 at the first apply after M3b; on change it reports
    `tamper.sudoers_changed` and checks that `@includedir /etc/sudoers.d` (or `#includedir`) is still present and
    `visudo -c` passes — **it does not rewrite `/etc/sudoers`** (detection over enforcement; distribution updates may
    change it). Missing includedir → `sudo.apply_failed`.

### 3.4 Privileged local groups
15. For each group in `privileged_groups` that exists locally: every member not in `break_glass_accounts` is removed
    (`gpasswd -d`), event `tamper.sudo_group_member {removed:true}`. Directory users added through Himmelblau's
    `local_groups` are covered the same way. Groups that do not exist are ignored.

### 3.5 Packaging and server
16. `paddock-agent` package: adds the PAM profile (decision 9) and depends on `libpam-modules` (for `pam_listfile`),
    `sudo`; postinst/prerm call `pam-auth-update` non-interactively.
17. Server: `login.package_version` (decision 6); audit code mapping for decision 5 events; device detail shows the
    last `login.*`/`sudo.*` status per device (from the latest events, no new tables beyond what is needed — MAY add
    `device_status.login_state jsonb`).

## 4. Non-goals
Managed local admin account (M4), step-up, LUKS/TPM, offline emergency access, SSSD, Arch, changing Himmelblau
upstream, Hello PIN policy beyond min length.

## 5. Affected files
`agent/internal/reconcile/{login,sudo,groups}.go` (+ tests on the fake system), `agent/internal/sessions/` (logind),
`agent/internal/agent` (schema versions, apply order, events), `agent/internal/reconcile/system.go` (new port methods:
`AptInstall`, `Getent`, `Gpasswd`, `Logind…`, `Visudo` — fakeable), `packaging/nfpm/paddock-agent.yaml`,
`packaging/pam-configs/paddock-deny`, `packaging/scripts/*`, embedded Himmelblau key `agent/internal/reconcile/himmelblau.gpg`,
server: compiler `login.package_version`, worker event mapping, portal device detail; `test/system/identity_test.go`;
`test/acceptance` (A2 extension); `CHANGELOG.md`; `docs/operations/device-login.md` (operator view: first login via
code/QR on a second device, Hello PIN, lock behaviour, suspension, break-glass accounts).

## 6. System gates (both VMs, real GDM; start from `base-installed`, restore at the end)

| ID | Gate | Content |
| --- | --- | --- |
| L1 | Login | agent installs Himmelblau from the bundle; allowed user logs in at GDM via device code (approved through the Authentik flow executor with TOTP) and enrolls a Hello PIN; a globex user and a user outside the login assignment are refused; `session.login` reaches `device_user_seen` |
| L2 | **Identity gate (concept)** | lock in Paddock → the next online login fails; with the device online, within one check-in (triggered by a link toggle) the user's GNOME session is on the lock screen and the **real** unlock with the PIN is refused (screenshot + `LockedHint`); offline login with the cached PIN is refused; unlock in Paddock restores login (device code + new PIN); `user.lock_applied` audit event |
| L3 | **Login suspension gate (concept)** | suspend → within one check-in directory sessions are terminated and directory logins refused; break-glass account `paddock` logs in at the console and via SSH; resume restores logins |
| L4 | Fail safe | deny file deleted locally → logins work (until the agent restores it at the next drift pass, which it MUST); Himmelblau daemon stopped → local accounts still log in |
| L5 | PAM order | `common-auth` has the deny line before `pam_himmelblau`; manual removal of the profile → agent reports and the next package reconfigure restores it (`dpkg-reconfigure paddock-agent` documented; the agent does not edit PAM files) |
| P3 | **Effective profile on the device** | user with restricted profile: `sudo -l` lists exactly the effective commands and nothing else; full profile: `sudo -l` shows `(ALL) ALL`-equivalent root access; none: "not allowed"; a local account with the same short name gets nothing; profile change reaches the device in one check-in |
| P4 | Sudoers hygiene | a manually created `/etc/sudoers.d/evil` is quarantined with a tamper event; a directory user manually added to `sudo` is removed with a tamper event; break-glass `paddock` stays in `sudo` with its `90-paddock` file untouched; a broken entry (forced through a test-only bundle) never breaks `sudo` (`visudo -c` stays green, `sudo.apply_failed` reported) |
| S1–S2 | regression | M2b gates S1 and S2 still pass with the v2 agent |

## 7. Steps
0. §3.0 follow-ups (three commits).
1. Schema v2 support, event types, server mapping, `package_version`. Commit `feat(agent): bundle schema v2 and identity events`.
2. `login` reconciler + sessions + session tracking (unit tests on the fake system incl. allow-list line always
   present, restart on change only, deny-list name rules). Commit `feat(agent): login reconciler`.
3. PAM profile + packaging; verify on a VM manually that `pam-auth-update` places the line correctly (record the
   resulting `common-auth` in the commit message body). Commit `build(agent): deny-list PAM profile`.
4. `sudo` + privileged-group reconcilers (unit tests incl. visudo failure path with a fake visudo). Commit
   `feat(agent): sudo and privileged group reconcilers`.
5. System gates L1–L5, P3, P4 (reuse PoC techniques by copying helpers into `test/system`). Commit
   `test(system): identity and privilege gates`.
6. Regression from reset: `make dev-secrets up dev-seed acceptance e2e deb system-test VM=all`; VMs off at `base-installed`.

## 8. Acceptance criteria
| # | Given / When / Then | Req. | Observed by |
| --- | --- | --- | --- |
| AC1 | Given a locked user with an open GNOME session, when the device next checks in, then the session is locked and cannot be unlocked, and offline login is refused | F2 | User at device; org admin (audit) |
| AC2 | Given a suspended device, then directory sessions end and only break-glass accounts can log in | F15 | User / operator at device |
| AC3 | Given a user's effective profile, then `sudo -l` on the device shows exactly those rights | F11, A13 | User at device |
| AC4 | Given someone adds a sudoers file or a sudo-group member manually, then it is undone and reported | §10.1, F9 | Org admin (audit) |
| AC5 | Given the deny file or the Himmelblau daemon is missing, then local break-glass logins still work | Fail safe | Operator at device |

## 9. Freedoms
Internal agent structure, how logind is accessed (D-Bus preferred, `loginctl` acceptable), test helper design,
portal presentation of login/sudo status.

## 10. Stop conditions
S1: `pam-auth-update` cannot place the deny line before `pam_himmelblau` (decision 9); S2: a gate needs custom PAM code
or a Himmelblau patch; S3: Himmelblau 4.0.4 is not installable on one of the VMs from the official repository;
S4: GDM unlock behaves differently from PoC C5c with the auth-phase deny line; plus M0 §11 S2/S6/S7/S8.

## 11. Risks
| # | Item | Default |
| --- | --- | --- |
| R1 | apt operations from the agent can collide with unattended-upgrades (dpkg lock) | Retry with back-off up to 10 min; report `login.apply_failed {stage:"apt"}` |
| R2 | UID-based sudoers needs the user resolvable | Unresolvable users get no sudo until they logged in once; documented |
| R3 | System gates with GDM automation are slow and brittle | Reuse PoC helpers; screenshots stored as evidence on failure |

## Amendment 2026-12-09 (architect, PDK-1126g, PDK-1126h) — a suspension is reported only after himmelblaud restarted; a pending restart survives an agent restart

Binding language as above: **MUST** / **MUST NOT** / **SHOULD** / **MAY**. This amendment refines decision 10 (second
bullet) and decision 7's restart. It changes the files in A6 (corrected 2026-12-09 b, C1). Corrections made after the review of this
amendment are marked "corrected 2026-12-09 b" and listed in the amendment 2026-12-09 b below.

### A1. Goal

1. A device that receives a logins suspension terminates the directory users' sessions on the pass that writes the
   suspended configuration and keeps terminating them on every pass until the suspended `pam_allow_groups` is in
   effect in the running `himmelblaud`; while that configuration cannot be written, nothing is terminated. It reports
   `logins.suspension_applied` once, on the pass on which the suspension is in effect. Once means once per agent
   process: a process that ends between the report and the update of the record leaves a successor that terminates
   and reports again, so the report arrives at least once (corrected 2026-12-09 b, C2). An organization admin who reads
   `device.logins_suspension_applied` in the audit trail can rely on directory logins being refused from that moment.
2. A restart of `himmelblaud` that is still outstanding after a change of `himmelblau.conf` is not forgotten when the
   agent process restarts. A lifted suspension and a changed allow list take effect on the next pass.

### A2. Context

- `himmelblaud` reads `pam_allow_groups` only at start (ADR 0019, C3: "daemon restart required"). An allow list
  written to `/etc/himmelblau/himmelblau.conf` has no effect until the restart succeeded.
- Before this amendment `Login.Apply` decided `suspended` from the file on disk
  (`s.Suspended && !wasSuspended && suspendedConf(l.read(HimmelblauConf))`). When the restart failed, or a hold of the
  shield deferred it (`restartAfterHolds` returns `nil` without restarting), the same pass still terminated the
  sessions and emitted the event. Until a later pass restarted the daemon, PAM admitted directory users again, the
  audit said the suspension was applied, and users who signed in again in that window were never terminated: the next
  pass saw `wasSuspended == true`.
- The same `!wasSuspended` rule lost the suspension when `sessions.List` failed on the suspension pass: no
  termination, no event, no retry.
- `restartPending` is process memory. When the agent process restarts between the configuration write and the
  successful daemon restart, the next pass finds the file correct and never restarts: a suspension is not enforced, a
  lifted suspension keeps directory users locked out, a group removed from the allow list keeps access.

### A3. Options

| Option | For | Against |
| --- | --- | --- |
| (a) Session termination and event both wait for a successful restart | The event is true when emitted; one termination | Running sessions stay while the restart fails, although the organization ordered a suspension |
| (b) Event and termination as before, a restart failure reported separately | No delay of the termination | The event stays false at emission and audit events are never rewritten; a reader must correlate two events; users who sign in again in the window keep their sessions; the restart failure is already reported as `login.apply_failed {stage:"restart"}` |
| (c) Terminate at once and on every pass until the restart succeeded; the event once, after the successful restart | No session outlives the suspension pass; nobody who signs in again in the window stays signed in; the event is true when emitted | More than one termination for one suspension; needs a record of the pending suspension across passes |

### A4. Decision

**(c).** A suspension is a security action: sessions must not keep running because a restart fails. The event is the
statement that the suspension is in effect and waits for the restart.

No new audit code, no change to the closed registry in `server/internal/domain/audit/codes.go`, no change to the
event schema (`logins.suspension_applied {sessions_terminated}`), to `api/openapi/device.yaml`, to `pkg/protocol` or
to `pkg/compat/testdata`. The meaning of the event does not change; its emission moves to the pass that makes it
true, and `sessions_terminated` is the number of distinct sessions terminated for that suspension: a session that
logind still lists on a later pass is terminated again and counted once (corrected 2026-12-09 b, C3). A restart failure keeps its
existing report `login.apply_failed {stage:"restart"}` (`device.login_apply_failed`).

Agent design contract 8 (fail safe) is not touched: the agent terminates sessions only for a suspension the server
sent in a signed bundle. Nothing is locked, wiped or blocked on the agent's own initiative. The persisted restart
serves contract 8: a lifted suspension that `Apply` itself wrote is no longer lost; A5 and the amendment
2026-12-09 b name what the record does not cover (corrected 2026-12-09 b, C4).

Binding rules:

1. **Pending state.** `Login` keeps three values: the existing `restartPending atomic.Bool`, and the new fields
   `suspensionPending bool` and `suspensionTerminated int` (distinct sessions terminated so far for the pending
   suspension), together with the logind session IDs already counted (`suspensionSessions []string`, at most 1024
   IDs, kept in the record so that an agent restart does not count a session twice; sessions beyond the bound are
   still terminated and counted). The new fields are read and written by `Apply` and the session step it calls
   (corrected 2026-12-09 b, C3 and C5); `Plan` MUST NOT read them and MUST NOT read the record.
2. **Record file.** `LoginPendingRecord = "/var/lib/paddock/state/login-pending.json"`, content the JSON encoding of
   `loginPending` (A7), which also carries the counted session IDs (corrected 2026-12-10, C12), mode `0600`, owner `0:0`, written with `l.Sys.WriteFileAtomic` and removed with
   `l.Sys.Remove`, never through `writeManaged` and never handed to `Guard`. One unexported method (referred to as
   *persist* below) writes the record from the three values when `restartPending` or `suspensionPending` is true and
   removes it when both are false. A failed write or a failed removal (other than `fs.ErrNotExist`) MUST be logged
   with `slog.WarnContext` and MUST NOT fail the pass or change the result; the values in memory stay authoritative
   for the running process.
3. **Load.** The first `Apply` of a `Login` value that got past `l.state(s)` MUST read the record once (field
   `pendingLoaded bool`), before `wasSuspended` is computed. A record that decodes: `Restart == true` →
   `l.restartPending.Store(true)`; `suspensionPending` and `suspensionTerminated` are taken from it. A file that
   exists and does not decode: `l.restartPending.Store(true)` only (one harmless restart). No file: nothing. The
   counted session IDs are taken from the record as well, at most 1024 (corrected 2026-12-09 b, C3).
4. **Intent before the write.** A process that dies after a configuration write must leave in the record everything
   that write still owes. The record on disk is therefore written **before** the configuration, and it already
   carries what the pass is about to owe; the values in memory change only when the write happened (rule 5).
   - **Suspension intent.** When `s.Suspended && !wasSuspended && suspendedConf(st.wantConf)`, `Apply` MUST write the
     record `{"restart":true,"suspension":true,"sessions_terminated":0}` immediately after `wasSuspended` is computed
     and before `installPackages` is called. This covers both writers of the suspended configuration,
     `installPackages` (before a package installation, which may run for minutes) and `Apply` itself, against a
     process that ends. It does not cover an `Apply` that returns in the same process before rule 5; rule 13 of
     the amendment 2026-12-09 b does (corrected 2026-12-09 b, C6). On such a pass
     the restart intent below MUST NOT write the record a second time.
   - **Restart intent.** On every other pass, immediately before `Apply` calls `l.writeManaged(HimmelblauConf, …)`, it
     MUST write the record with `restart: true` and the suspension values in memory.
   - After a successful `l.writeManaged(HimmelblauConf, …)`: `l.restartPending.Store(true)` as before.
   - **Take back.** A pass that wrote an intent and on which, at the point of rule 5, neither the set condition of
     rule 5 holds nor `Apply`'s configuration write succeeded, MUST *persist* there (which restores the record to the
     values in memory, or removes it): the configuration write failed, or a failed first installation took the
     configuration back.
   Reason for the suspension intent: with only `restart: true` in the record, a process that died between the write
   of the suspended configuration and rule 5 left a successor that found the configuration suspended already
   (`wasSuspended == true`), restarted `himmelblaud`, terminated nothing and reported nothing.
5. **Set and clear the suspension.** After the configuration step and the socket drop-in step, and before the
   restart gate (`if (applyConf || l.packagesPresent()) && confErr == nil && l.restartPending.Load()`):
   - `!s.Suspended && suspensionPending` → `suspensionPending = false`, `suspensionTerminated = 0`, *persist*. No
     termination, no event: the suspension was lifted before it took effect.
   - `s.Suspended && !wasSuspended && suspendedConf(l.read(HimmelblauConf))` → `suspensionPending = true`,
     `suspensionTerminated = 0`, `l.restartPending.Store(true)`, *persist*.
6. **After the restart gate.** When the gate ran `restartAfterHolds` and `l.restartPending.Load()` is false
   afterwards, *persist*.
7. **Terminate.** On every pass with `suspensionPending && suspendedConf(l.read(HimmelblauConf))` after the restart
   gate, `l.sessions` MUST terminate the sessions of all directory users (unchanged selection) and add to
   `suspensionTerminated` the number of terminated sessions whose ID it has not counted yet for this suspension
   (corrected 2026-12-09 b, C3) — also when the restart failed, was deferred by a hold or was not attempted.
8. **Report.** On such a pass, when `!l.restartPending.Load()` as well, `l.sessions` MUST emit
   `logins.suspension_applied {sessions_terminated: suspensionTerminated}` after the termination, once per process; then
   `suspensionPending = false`, `suspensionTerminated = 0` and the counted session IDs are emptied. The order
   report, then record update (rule 9) is deliberate: the reverse would lose the report when the process ends in
   between; this order repeats it (corrected 2026-12-09 b, C2). Rule 5 empties them wherever it resets `suspensionTerminated`. `restartPending` is false only after `restartAfterHolds`
   ran the restart and `himmelblaud` became active. Single failed `loginctl terminate-user` calls do not hold the
   event back (as before). When `sessions.List` fails, nothing is terminated or emitted, the suspension stays pending
   and the next pass tries again.
9. **After the session step**, when `suspensionPending` was true before it: *persist* — also when the step returned
   an error, before `Apply` returns it.
10. **Reported failure.** After the session step and its own error return, when `suspensionPending` is still true
    and `confErr != nil`, `Apply` MUST return `l.fail(r.ID, confStage, confErr)` before it reports `aptErr`. Reason:
    while an upgrade and the restart both fail, the admin must see why the suspension is not reported; `fail` reports
    the same failure once.
11. The user lock (deny list, `user.lock_applied`) MUST NOT change: it does not depend on the restart.
12. `restartAfterHolds`, `restart`, `installPackages`, `Plan`, `renderHimmelblauConf` and `suspendedConf` MUST NOT
    change.

A pass that changes no configuration, has nothing pending and wrote no intent MUST NOT write or remove the record
(corrected 2026-12-09 b, C7).

### A5. Non-goals

- The configuration write inside `installPackages` gets no restart intent of its own for a change that is not a
  suspension: the package installation starts or restarts `himmelblaud` itself, and `Apply` writes the configuration
  again afterwards under rule 4. A suspension is covered by the suspension intent of rule 4.
- A new device event, audit code, notification or portal change.
- `agent/internal/revoke/`, `agent/cmd/paddock-revoke/`, `server/`, `pkg/`, `api/`, `docs/architecture.md`,
  `docs/adr/`.

### A6. Affected files

| Path | Action | Purpose |
| --- | --- | --- |
| `agent/internal/reconcile/login.go` | change | rules 1–10 and 13; doc comments of `Login`, `Apply` and `sessions` |
| `agent/internal/reconcile/login_test.go` | change | tests T1, T2, T4–T14; the adjusted assertions named in A8 |
| `agent/internal/reconcile/shield_hold_test.go` | change | test T3 and subtest `deferred` of T7 (corrected 2026-12-09 b, C9; (corrected 2026-12-10, C10)) |
| `agent/internal/reconcile/fakesys/fakesys.go` | change | `Loginctl`: `list-sessions` returns `("Failed to connect to bus\n", 1, nil)` when `FailCmd == "loginctl list-sessions"`; new field `WriteHook func(path string)`, called by `WriteFileAtomic` with the path before the `FailWrite` check (test T10 reads the record at the moment of the configuration write) |
| `docs/operations/device-login.md` | change | section "Suspending logins", text in A7 |
| `changelog.d/pdk-1126g.fixed.md` | new | operator-visible fix (both parts of A1) |
| `changelog.d/pdk-1126i.fixed.md` | new | operator-visible fix of the amendment 2026-12-09 b |

### A7. Interface

```go
// LoginPendingRecord keeps what a change of himmelblau.conf still owes across passes and agent restarts: the restart
// of himmelblaud, which reads pam_allow_groups only at start, and a suspension that is not reported yet (plan M3b
// amendment 2026-12-09).
const LoginPendingRecord = "/var/lib/paddock/state/login-pending.json"

type loginPending struct {
	Restart            bool     `json:"restart"`
	Suspension         bool     `json:"suspension"`
	SessionsTerminated int      `json:"sessions_terminated"`
	// logind IDs of the sessions SessionsTerminated counts, at most 1024; IDs only (corrected 2026-12-09 b, C3).
	TerminatedSessions []string `json:"terminated_sessions,omitempty"`
}

type Login struct {
	// existing fields unchanged
	suspensionPending    bool
	suspensionTerminated int
	pendingLoaded        bool
}
```

How `l.sessions` receives "terminate" and "report" and returns the count is a freedom (A10).

Sentences to add at the end of the first paragraph of "Suspending logins" in `docs/operations/device-login.md`:

> The device ends the sessions on the pass that writes the empty allow list. It reports
> `device.logins_suspension_applied` only after its login service restarted with the empty allow list. While that
> restart fails or waits for a package transaction, the device ends directory sessions again at every pass, reports
> `device.login_apply_failed` with stage `restart` for a failure, and tries the restart again. The reported number
> counts every ended session once. If the agent itself restarts at the moment of the report, the report can appear
> twice.

(corrected 2026-12-09 b, C8)

### A8. Tests (`agent/internal/reconcile`, unit level, `fakesys`)

Every test starts from `loginFixture`, `sys.Sessions = deviceSessions` and one `Apply` of `loginSpec()`; "suspended
spec" is `loginSpec()` with `Suspended = true` and `Himmelblau.PamAllowGroups = []string{}`; "both terminations" are
the calls `loginctl terminate-user 811622788` and `loginctl terminate-user 923001122` (three sessions, `fakesys`
keeps them after a termination); "agent restart" is a **new** `&reconcile.Login{Sys: sys, Events: <the same
emitter>}` on the same `sys`.

- **T1 `TestLoginSuspensionIsReportedAfterTheRestart`** (mandatory). `sys.FailCmd = "systemctl restart
  himmelblaud.service"`; one pass with the suspended spec: `Error` with message prefix `restart: `; both
  terminations; no `logins.suspension_applied`; one `login.apply_failed` with `"stage":"restart"`; `himmelblau.conf`
  on disk is the suspended render; `sys.Files[reconcile.LoginPendingRecord]` decodes to
  `{"restart":true,"suspension":true,"sessions_terminated":3,"terminated_sessions":["7","9","11"]}` (corrected 2026-12-09 b,
  C3; (corrected 2026-12-10, C10)); `Plan` contains `restart himmelblaud`. Then
  `sys.FailCmd = ""`: the pass does not return `Error`; `systemctl restart himmelblaud.service` comes before the
  first `loginctl terminate-user`; both terminations again; exactly one `logins.suspension_applied` with
  `{"sessions_terminated":3}` (the same three session IDs are counted once); the record file is gone. One more
  pass: no calls, no events.
- **T2 `TestLoginSuspensionKeepsTerminatingWhileTheRestartFails`**. Three passes with the failing restart: each has
  both terminations and no `logins.suspension_applied`; over all three exactly one `login.apply_failed` with stage
  `restart`. Also with the setup of subtest `backoff` of `TestLoginSuspensionDoesNotWaitForAFailingUpgrade`
  (timed-out upgrade to 4.0.5, clock one minute on): the failing pass returns `Error` with prefix `restart: `; with
  `sys.FailCmd = ""` the next pass restarts, terminates, emits one event and returns `Error` with prefix `apt: `.
- **T3 `TestLoginSuspensionWithAHeldRestart`** (`shield_hold_test.go`, lock held by the test as in the existing test
  that asserts "a configuration restart of himmelblaud is waiting"). The suspended pass does not return `Error`,
  restarts nothing, has both terminations, emits no `logins.suspension_applied`; `Plan` contains `restart
  himmelblaud`. After the lock is released: restart, both terminations, one event with `{"sessions_terminated":3}` (corrected
  2026-12-09 b, C3; (corrected 2026-12-10, C10)).
- **T4 `TestLoginSuspensionLiftedBeforeTheRestart`**. Failing restart on the suspended pass; then `sys.FailCmd = ""`
  and a pass with `loginSpec()`: `himmelblau.conf` equals `wantConf`, one restart, no termination, no
  `logins.suspension_applied`, the record file is gone. A following pass with `loginSpec()`: no calls.
- **T5 `TestLoginPendingSuspensionSurvivesAnAgentRestart`**. Failing restart on the suspended pass; then
  `sys.FailCmd = ""` and an agent restart: the first `Apply` of the suspended spec restarts `himmelblaud`, has both
  terminations, emits one event with `{"sessions_terminated":3}` (the record carries the counted session IDs, so
  the new process counts none of them again; corrected 2026-12-09 b, C3; (corrected 2026-12-10, C10)) and removes the record file.
- **T6 `TestLoginSuspensionRetriesAFailedSessionList`**. `sys.FailCmd = "loginctl list-sessions"`; the suspended
  pass returns `Error` with prefix `sessions: `, emits no `logins.suspension_applied`, and the record decodes to
  `{"restart":false,"suspension":true,"sessions_terminated":0}`. With `sys.FailCmd = ""` the next pass does not
  restart again, has both terminations and emits one event with `{"sessions_terminated":3}`.
- **T7 `TestLoginPendingRestartSurvivesAnAgentRestart`** (mandatory), subtests `lift`, `allow list` and `deferred`.
  `lift`: the fixture is suspended (one `Apply` of the suspended spec, calls and events taken); failing restart on a
  pass with `loginSpec()`; agent restart with `sys.FailCmd = ""`; the first `Apply` of `loginSpec()` calls `systemctl
  restart himmelblaud.service`, terminates nothing, emits no `logins.suspension_applied`, the record file is gone and
  `Plan` is empty. `allow list`: the same with a change of `PamAllowGroups` from `["paddock.acme"]` to
  `["paddock.acme-staff"]` instead of the lift. `deferred`: as `lift`, but the restart is deferred by a held shield
  lock instead of failing (placed in `shield_hold_test.go` if the lock helper lives there); after the agent restart
  (the new `Login` gets a `Shield` on the same lock file) with the lock free, the first `Apply` restarts.
- **T8 `TestLoginRestartIntentIsRecordedBeforeTheConfigurationWrite`**. On a pass that changes `PamAllowGroups`, the
  call `write /var/lib/paddock/state/login-pending.json` precedes the call `write /etc/himmelblau/himmelblau.conf`;
  with `sys.FailWrite = reconcile.HimmelblauConf` the record file does not exist after the pass and `Plan` does not
  contain `restart himmelblaud`.
- **T9 `TestLoginUnreadablePendingRecord`**. `sys.Files[reconcile.LoginPendingRecord]` holds `{not json`; an agent
  restart; the first `Apply` of `loginSpec()` restarts `himmelblaud` once, terminates nothing, emits no
  `logins.suspension_applied` and removes the file.
- **T10 `TestLoginSuspensionIntentIsRecordedBeforeTheConfigurationWrite`** (mandatory), subtests `apply` and
  `upgrade`. `sys.WriteHook` copies `sys.Files[reconcile.LoginPendingRecord].Data` at every write of
  `reconcile.HimmelblauConf`. `apply`: one pass with the suspended spec; at the first such write the copy decodes to
  `{"restart":true,"suspension":true,"sessions_terminated":0}`; the record is written once before it and not again
  before the configuration write. `upgrade`: the suspended spec with `PackageVersion = "4.0.5"`,
  `sys.AptVersion = "4.0.5-ubuntu24.04"` and `sys.FailCmd = "apt-get install"`; the same holds at the first write of
  `himmelblau.conf`, which precedes the call `apt-get install …`. Third subtest `write fails`:
  `sys.FailWrite = reconcile.HimmelblauConf` with the suspended spec; after the pass the record file does not exist,
  nothing was terminated and no `logins.suspension_applied` was emitted.
- **T11 `TestLoginSuspensionSurvivesAnAgentRestartAfterTheConfigurationWrite`** (mandatory), the state a process
  leaves that died between the configuration write and rule 5: `sys.Files[reconcile.HimmelblauConf]` holds the
  suspended render, `sys.Files[reconcile.LoginPendingRecord]` holds
  `{"restart":true,"suspension":true,"sessions_terminated":0}`; an agent restart; the first `Apply` of the suspended
  spec calls `systemctl restart himmelblaud.service` before the first `loginctl terminate-user`, has both
  terminations, emits exactly one `logins.suspension_applied` with `{"sessions_terminated":3}` and removes the
  record; one more pass: no calls, no events. Second subtest `died before the write`: the same record, but
  `himmelblau.conf` still holds `wantConf`: the pass writes the suspended configuration, restarts, has both
  terminations and emits exactly one event with `{"sessions_terminated":3}`.
- **T12 `TestLoginPendingSuspensionWithoutASuspendedBundleEndsNothing`** (agent design contract 8), subtests by the
  configuration on disk (`wantConf`; the suspended render). `sys.Files[reconcile.LoginPendingRecord]` holds
  `{"restart":false,"suspension":true,"sessions_terminated":0}`; an agent restart; the first `Apply` of
  `loginSpec()` (not suspended): no `loginctl terminate-user` and no `loginctl lock-session` call, no
  `logins.suspension_applied`, the record is gone; with the suspended render on disk the allow list is written back
  and `himmelblaud` restarted once.
- **T13 `TestLoginSuspensionSurvivesADenyListFailureDuringAnUpgrade`** (mandatory, rule 13), subtests `suspend` and
  `lift`. `suspend`: the suspended spec with `LockedUsers = []string{"dave@acme.test"}`, `PackageVersion = "4.0.5"`,
  `sys.AptVersion = "4.0.5-ubuntu24.04"`, `sys.FailCmd = "apt-get install"` and `sys.FailWrite = reconcile.DenyList`.
  Pass 1: `Error` with prefix `deny_list: `; `himmelblau.conf` on disk is the suspended render; no `loginctl
  terminate-user`; no `logins.suspension_applied`; the record decodes to
  `{"restart":true,"suspension":true,"sessions_terminated":0}`. Then `sys.FailWrite = ""` (the installation still
  fails), pass 2 of the **same** `Login`: `systemctl restart himmelblaud.service` before the first `loginctl
  terminate-user`; both terminations; exactly one `logins.suspension_applied` with `{"sessions_terminated":3}`;
  `Error` with prefix `apt: `. Pass 3: no `loginctl terminate-user`, no restart, no `logins.suspension_applied`.
  `lift`: the fixture is suspended (one `Apply` of the suspended spec, calls and events taken); `loginSpec()` with
  the same locked user, version and failures. Pass 1: `Error` with prefix `deny_list: `; `himmelblau.conf` equals
  `wantConf`; the record decodes to
  `{"restart":true,"suspension":false,"sessions_terminated":0}`. With `sys.FailWrite = ""`, pass 2 of the same
  `Login` calls `systemctl restart himmelblaud.service` once, no `loginctl terminate-user`, no
  `logins.suspension_applied`; after it `Plan` does not contain `restart himmelblaud`.
- **T14 `TestLoginSuspensionCountsEachSessionOnce`**. Failing restart; pass 1 with the suspended spec has both
  terminations. A fourth session is added (`fakesys.Session{ID: "12", UID: 923001122, User: "erin@acme.test",
  Class: "user"}`); pass 2 has both terminations and the record is
  `{"restart":true,"suspension":true,"sessions_terminated":4,"terminated_sessions":["7","9","11","12"]}`. Then
  `sys.FailCmd = ""` and an agent restart: the pass has both terminations, emits exactly one
  `logins.suspension_applied` with `{"sessions_terminated":4}` and removes the record (corrected 2026-12-09 b, C3;
  (corrected 2026-12-10, C10)).
- **Existing tests.** They MUST pass with these adjustments only:
  1. An assertion that compares a complete call list (`slices.Equal` on the calls of a pass that writes
     `himmelblau.conf`, restarts `himmelblaud` or applies a suspended bundle to a configuration that is not suspended) gains the calls `write /var/lib/paddock/state/login-pending.json`
     and `remove /var/lib/paddock/state/login-pending.json` at the positions rules 4–9 produce. No call is removed
     from an expected list.
  2. In `TestLoginSuspensionTerminatesDirectorySessions` the assertion on `calls[len(calls)-2:]` becomes an assertion
     that the calls of the pass with prefix `loginctl terminate-user` are exactly both terminations in this order.
  No other assertion of an existing test may change; in particular every "no calls" assertion on a pass without a
  configuration change stays.
- Regression proof: T1 (no event on the failing pass), T3, T6 and T7 fail against `login.go` before the change;
  T10 (`apply`, `upgrade`) and T11 fail against an implementation whose record before the configuration write
  carries `suspension: false`; T13 (both subtests, pass 2) fails without rule 13; T14 fails against an
  implementation that counts terminations instead of distinct sessions (corrected 2026-12-10, C11).

### A9. Acceptance criteria

1. Given a device with directory sessions and a `himmelblaud` restart that fails, when a bundle with `suspended =
   true` is applied, then the directory sessions are terminated on that pass and on every following pass, the
   organization admin sees no `device.logins_suspension_applied` for the device and sees one
   `device.login_apply_failed` with stage `restart` (T1, T2).
2. Given that state, when a later pass restarts `himmelblaud` successfully, then the directory sessions are
   terminated once more after the restart and the organization admin sees exactly one
   `device.logins_suspension_applied` with the number of distinct terminated sessions (T1, T2, T14) (corrected
   2026-12-09 b, C3; (corrected 2026-12-10, C10); corrected 2026-12-10, C11).
3. Given a package transaction that holds `himmelblaud`, when a suspension arrives, then the sessions are terminated
   at once, the event waits for the pass that restarted the daemon, and `paddockd`'s plan shows `restart himmelblaud`
   to the local admin meanwhile (T3).
4. Given a pending suspension, when the server lifts it before the restart succeeded, then no further session is
   terminated and the organization admin sees no `device.logins_suspension_applied` (T4).
5. Given a pending suspension, when the agent process restarts, then the next pass restarts `himmelblaud`,
   terminates the sessions and reports the suspension once — also when the process ended directly after the
   configuration write, during a package installation included (T5, T10, T11). The same holds in a running process
   when the pass ended early after that write (rule 13, T13) (corrected 2026-12-09 b, C6).
6. Given a failing session listing on the suspension pass, then the next pass terminates and reports (T6).
7. Given a lifted suspension or a changed allow list whose restart failed or was deferred, when the agent process
   restarts, then the next pass restarts `himmelblaud`, so that directory users of the allow list can sign in again
   and users outside it cannot (T7).
8. Given a record that says a suspension is pending and a bundle that is not suspended, then no session is
   terminated or locked and no `device.logins_suspension_applied` is reported: the agent ends sessions only for a
   suspension the server ordered (T12).
9. A suspension whose restart succeeds on the first pass behaves as before: one pass, one termination, one event
   (existing tests).
10. Given a change of the allow list, then the outstanding restart is recorded before the configuration is written
    and no record stays after a failed write; given a record that cannot be decoded, then the next pass restarts
    `himmelblaud` once and removes it (T8, T9) (corrected 2026-12-09 b, C9).

### A10. Freedoms

Names of unexported helpers and of the *persist* method; how `l.sessions` receives "terminate" and "report" and
returns the count; wording of log messages, doc comments and of the changelog fragment (operator language, no
identifiers of the code).

### A11. Stop conditions

Stop and report instead of deciding when: an existing test fails in a way A8 does not name; `Apply` turns out to run
concurrently with itself; the integrity check or another component reports the record file as foreign; a rule of A4
cannot be met without changing a function listed in rule 12; a change outside the files of A6 would be needed.

### A12. Risks

| # | Item | Default |
| --- | --- | --- |
| R1 | Directory sessions are terminated at every pass while the restart of a suspended device fails | Intended: the suspension is ordered by the organization and directory logins are meant to be impossible; the failure is reported once and every pass retries the restart |
| R2 | The record cannot be written (state directory read-only) | The running process works from memory; only an agent restart in that window loses the pending state, as before this amendment |
| R3 | The record cannot be removed and the agent restarts later; or the agent process ends between the report of a suspension and the update of the record | One more restart; for a suspension one more termination and a second `logins.suspension_applied`, which is true. The report is at least once, not exactly once (corrected 2026-12-09 b, C2) |
| R4 | A local root user creates or edits the record file | At most one restart, and with a suspended bundle one termination and event. Root can do both without the file |
| R5 | The agent dies during a package installation, after `installPackages` wrote a configuration that is not a suspension | The package's own maintainer scripts start or restart the daemon; a reboot does too. Not covered by the record (A5). A suspension is covered (rule 4) |
| R6 | The agent dies after the suspension intent and before any configuration write | The successor restarts `himmelblaud` once without need and applies the suspension as on a first pass (T11, second subtest) |
| R7 | Limits of the count: logind numbers its sessions anew after a reboot, so while a suspension stays pending across a reboot a new session that reuses a counted ID is terminated but not counted; the record keeps at most 1024 session IDs, and a session beyond that bound that logind still lists on a later pass is counted again | Accepted: both need a suspension that stays pending across a reboot or more than 1024 directory sessions on one device; terminations are never skipped, only the reported number is affected (corrected 2026-12-09 b, C3) |

## Amendment 2026-12-09 b (architect, PDK-1126i) — corrections to the amendment above; an early return keeps the suspension

Binding language as above. This amendment corrects wording of the amendment 2026-12-09 in place (each place is
marked "corrected 2026-12-09 b, C<n>") and adds one rule, one test and one stop condition to it. Sections A1–A12 of
that amendment stay the reference; this section does not repeat them.

### B1. Corrections

| # | Where | Correction |
| --- | --- | --- |
| C1 | introduction | The restart belongs to decision 7 ("Config"), not to a step; the amendment changes the files in A6, not `login.go` and its tests only |
| C2 | A1, rule 8, R3 | "Exactly once" was wrong across the end of the agent process between report and record update. The report is once per process and at least once overall; the order report-then-update is kept on purpose |
| C3 | A4, rules 1, 3, 7, 8, A7, A8 (T1, T3, T5, T14), A9, R7 | `sessions_terminated` counts distinct logind sessions, not terminations. Before, a session that logind kept listing in state `closing` was counted on every pass. The counted IDs (IDs only, at most 1024, field `terminated_sessions`, omitted when empty) are part of the record, so the count survives an agent restart |
| C4 | A4 | The claim "a lifted suspension is no longer lost" holds for `Apply`'s own write; the write before a package installation is A5 and rule 13 |
| C5 | rule 1 | The new fields are also written by the session step (rules 7 and 8 said so already) |
| C6 | rule 4, A9 item 5 | The suspension intent covers a process that ends, not an early return in the same process; that is rule 13 |
| C7 | sentence after rule 12 | A pass that wrote an intent and took it back writes and removes the record; the sentence now excludes it |
| C8 | A7, operator text | "At once" replaced by the pass that writes the empty allow list; the count and the possible repeated report are stated |
| C9 | A9 | T8 and T9 had no acceptance criterion; item 10 added. Subtest `deferred` of T7 is listed for `shield_hold_test.go` in A6 |

### B2. Context of the new rule

`Apply` returns with stage `deny_list` when the write of `/etc/paddock/login-deny` fails. That return lies between
the suspension intent (rule 4) and rule 5. When `installPackages` wrote the suspended configuration before it (an
upgrade on the same pass, configuration kept although the installation failed), the values in memory were never
set: the next pass of the same process found the configuration suspended already, wrote no intent, restarted
nothing, terminated nothing and reported nothing, while the record on disk still said `suspension: true`. The same
return lost the restart of a lifted suspension that `installPackages` had written.

### B3. Options

| Option | For | Against |
| --- | --- | --- |
| (a) Apply rule 5 before every return that lies between the intent and rule 5 | Memory and record agree again at every exit; smallest change; the reason for the early return (a lock must not run its session action without the deny list) is untouched | The suspension still waits for the pass on which the deny list can be written |
| (b) Take the values in memory from the intent as soon as `installPackages` returned | Same effect for the suspension | A second place that sets the pending suspension, with its own condition; does not cover the lifted suspension |
| (c) No early return: carry the deny-list error and report it after the session step | The suspension would not wait for the deny list | Without the deny list a lock runs its session action on every pass and reports `user.lock_applied` every time; changes the user lock, which rule 11 forbids here |

### B4. Decision

**(a).** Rule 13, added to the binding rules of A4:

13. **Early return.** Every `return` of `Apply` that lies after the suspension intent of rule 4 and before the
    switch of rule 5 — today the return with `protocol.LoginStageDenyList` — MUST first, in this order:
    1. when `suspendedConf(l.read(HimmelblauConf)) != wasSuspended`: `l.restartPending.Store(true)` (a writer
       changed the suspension state of the configuration on this pass, and `himmelblaud` has not read it);
    2. apply rule 5 in full: clear, set, or the take back of rule 4 when an intent was written and neither applies;
    3. *persist*, unless step 2 already did.
    The same code MUST serve rule 5 and rule 13 (one unexported method), so that the two cannot diverge. Rule 12
    still holds: `installPackages` MUST NOT change.

Nothing else changes: no termination and no restart on the pass that returns early; both happen on the next pass
that gets past the deny list, through rules 6–8. No new audit code, no event schema change.

### B5. Affected files, test, criteria

- Files: `agent/internal/reconcile/login.go` (rule 13 and the counting of C3), `agent/internal/reconcile/login_test.go`
  (T13; the expectations of T1 and T3 changed by C3), `changelog.d/pdk-1126i.fixed.md` (new),
  `docs/operations/device-login.md` (operator text of A7 as corrected). Nothing else.
- Test: T13 in A8 (mandatory, subtests `suspend` and `lift`).
- Acceptance: given a device that upgrades its login packages and receives a suspension on the same pass, when the
  write of the deny list fails on that pass and succeeds on the next, then the next pass of the same agent process
  restarts `himmelblaud`, terminates the directory sessions and the organization admin sees exactly one
  `device.logins_suspension_applied`; given a lifted suspension in the same situation, then the next pass restarts
  `himmelblaud` and directory users can sign in again (T13).
- Stop condition added to A11: a `return` between the intent and rule 5 other than the deny-list one exists and
  cannot call the shared method.

### B6. Risk and open point

| # | Item | Default |
| --- | --- | --- |
| R8 | While the deny list cannot be written at all, a suspension is neither enforced by a restart nor are sessions terminated; the device reports `device.login_apply_failed` with stage `deny_list` | Kept: option (c) would change the user lock. A device that cannot write the deny list below `/etc/paddock` (a full or read-only file system) usually cannot
  write its record below `/var/lib/paddock/state` either (corrected 2026-12-10, C13). Open point for a later decision: whether a suspension should proceed past a failing deny list |

### B7. Corrections 2026-12-10

Wording only, after the review of this amendment; no decision changes. Each place is marked "corrected 2026-12-10,
C<n>".

| # | Where | Correction |
| --- | --- | --- |
| C10 | A6 (row `shield_hold_test.go`), A8 (T1, T3, T5, T14), A9 item 2 | The in-place markers of C3 and C9 were missing |
| C11 | A8 regression proof, A9 item 2 | T14 is cited |
| C12 | rule 2 | The record also carries the counted session IDs |
| C13 | R8 | The record lives below `/var/lib/paddock/state`, not `/etc/paddock` |
