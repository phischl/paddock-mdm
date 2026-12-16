# Device login: Himmelblau, locks, suspension, break-glass accounts

How users sign in on Paddock devices, and what happens on a device when an administrator locks a user or suspends
logins (architecture §9.3–9.5, plan M3b). Directory users sign in through **Himmelblau** in OIDC mode against the
organization's Authentik application `paddock-device-<slug>`; local accounts sign in with their password as before.

## What the agent sets up

At the first bundle with login management (agents report bundle schema 2), the agent:

1. writes `/etc/himmelblau/himmelblau.conf` (step 2) before it installs the packages: their installation starts
   `himmelblaud`, and `himmelblau-sshd-config` restarts sshd, which `himmelblaud` orders after itself; without its
   configuration `himmelblaud` fails in a restart loop that keeps sshd down and the installation waiting. No
   Himmelblau package ships the file. It is removed again if the installation fails, but kept after a timeout, which
   may leave the packages half configured. It then installs Himmelblau `PADDOCK_HIMMELBLAU_VERSION` (setting of
   `paddock-compiler`, default `4.0.11`) from the official repository
   `https://packages.himmelblau-idm.org/stable/<version>/deb/ubuntu<release>/`. The repository signing key is built
   into the agent (fingerprint `E87F D8D4 63A5 E481 4B9C DBA9 0CC0 D400 2C42 5E03`) and written to
   `/etc/apt/keyrings/himmelblau.gpg`; the source is `/etc/apt/sources.list.d/paddock-himmelblau.list`. Only this
   source is updated; if the installation then fails on a dependency (stale package lists of the other sources), the
   agent runs one `apt-get update` of every source and tries once more. apt waits up to 10 minutes for a dpkg lock
   held by unattended upgrades. A failure is reported as `device.login_apply_failed` (stage `apt`) and retried at
   every drift pass. Every `apt-get` and `dpkg` run is killed with its process group after 15 minutes (reason
   `timeout`); the next attempt waits 15 minutes, doubling up to 4 hours, and first finishes the interrupted
   installation with `dpkg --configure -a`;
2. writes `/etc/himmelblau/himmelblau.conf` (issuer and client of the organization's device application, the device's
   allow list `pam_allow_groups`, Hello PIN settings, no console password login, the fixed UID range
   `idmap_range = 200000-999999999` — sudo-rs cannot handle longer numeric users, and changing the range would give
   every directory user a new UID, and `local_sudo_group = paddock-no-sudo` with `local_groups_reconcile_interval = 0`
   — Paddock alone manages sudo: without these lines Himmelblau removes every account it knows from `sudo` at each
   sign-in and every five minutes, because its own sudo groups are never configured; `paddock-no-sudo` is a group
   that does not exist, so Himmelblau's removal from it does nothing) and restarts `himmelblaud` and
   `himmelblaud-tasks`, which read the allow list only at start. Local changes are reverted at the next drift pass;
3. keeps the deny list `/etc/paddock/login-deny` of locked users (see below), an empty file when nobody is locked.

The `paddock-agent` package enables the PAM profile `paddock-deny` (`/usr/share/pam-configs/paddock-deny`). It puts
`pam_listfile` with the deny list in front of every other primary module:

```
common-auth:    auth requisite pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed
common-account: account required pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed
```

The agent never edits PAM files. It checks these lines at every apply; if the profile was removed (for example with
`pam-auth-update`), it reports `device.login_apply_failed` (stage `pam`) and `device.tamper_protected_file_changed`.
Restore the profile with:

```sh
sudo dpkg-reconfigure paddock-agent
```

Without the deny file every login works (`onerr=succeed`): the deny list can only refuse, never lock out a device. A
missing file is written again (empty, or with the locked users) at the next drift pass. On a device without login
management (its organization has no domain) the agent still creates the file empty while the
profile is enabled, but never changes an existing one.

## Login notice

The organization's login notice (*Login & privileges → Login notice*, setting `notice_text`, at most 2000
characters of plain text; empty removes it) is shown before every login (plan M4a decision 19):

| Where | File (written by the agent, restored when changed locally) |
| --- | --- |
| GDM login screen | `/etc/dconf/db/gdm.d/90-paddock-notice` (`banner-message-enable`, `banner-message-text`) and the line `system-db:gdm` in the greeter profile `/etc/dconf/profile/gdm` (created from the distribution's `/usr/share/dconf/profile/gdm` if missing; other lines are kept, and the profile stays when the notice is removed), then `dconf update`; only with `gdm3` installed |
| Text consoles | `/etc/issue.d/90-paddock.issue` |
| SSH | `/etc/paddock/notice` and `/etc/ssh/sshd_config.d/90-paddock-banner.conf` (`Banner /etc/paddock/notice`), then `systemctl try-reload-or-restart ssh.service`; only with `openssh-server` installed |

The GDM greeter shows a changed banner the next time it starts (logout or restart). The notice replaces the sudo
lecture as the place for the usage policy on devices whose sudo is sudo-rs, which ignores custom lectures.

## Signing in (users)

- **First login** on a device, and the first login after a lock and unlock or after three wrong PINs: at the login
  screen choose *Not listed?*, type the username (`name@domain`). The screen shows a code and a QR code. Open the
  QR code (or `https://auth.<domain>/device` and type the code) on a second device — a phone or another computer —
  and sign in there with password and MFA. Back at the device, set a **Hello PIN** (twice).
- **Day-to-day logins** use the Hello PIN, also offline. Online PIN logins are checked against Authentik, so a lock
  takes effect at once.
- Users not in the device's login assignment (or not in the organization) are refused: Authentik refuses users of
  other organizations, the device refuses users outside its allow list.
- **Lost authenticator:** the device-code sign-in on the second device runs the brand's sign-in (`paddock-admin-login`,
  the portal sign-in: password plus TOTP code, passkey or a recovery code) first and then the prompt *Approve the
  sign-in on your device* (`paddock-device-mfa`: TOTP code, passkey or a recovery code). That prompt appears once per
  approval (not at all when this browser passed it with a TOTP code or a passkey within the last 5 minutes; a recovery
  code never skips it), with the QR code (or `https://auth.<domain>/device?code=<code>`) as well as when the user types
  the code on `https://auth.<domain>/device` (plan M8f amendment 2026-10-29, PDK-521); a user already signed in to
  Authentik on the second device skips the brand's sign-in. Authentik counts one of the user's recovery codes as the
  TOTP factor at every prompt, but only while the user's TOTP authenticator is still registered in Authentik: a user who
  lost the phone with the authenticator signs in with two recovery codes when not signed in on the second device (one
  when already signed in), one per prompt, without enrolling a passkey. Recovery codes do not help a user with passkeys
  only, and a user whose TOTP authenticator was deleted is asked to enrol a new authenticator. An administrator without
  a second factor is refused instead and needs a one-time sign-in setup link, which another administrator creates:
  administrators set up their second factor only through that link, in every sign-in flow (ADR 0053 amendment e). Each
  code works once; the user regenerates the recovery codes in Authentik's user settings afterwards (RR-62). An account
  with TOTP but no
  passkey is asked to enrol one only if it is in one of Paddock's administrator groups.

### Checking the device login factor (lab)

The device login needs a real device, so this case is checked on a lab installation with an enrolled device. The
device-code page signs the user in with the brand's sign-in (`paddock-admin-login`, the portal sign-in) first and asks
for the second factor again at *Approve the sign-in on your device* (stage `paddock-device-mfa`); the recovery code is
checked at that prompt. The device prompt appears once per approval (not at all after a TOTP code or passkey at the same
prompt in this browser within the last 5 minutes), whether the device code is opened with the **QR code** (or
`https://auth.<domain>/device?code=<code>`) or typed on `https://auth.<domain>/device`. Use a test user outside
Paddock's administrator groups who already has a WebAuthn authenticator, a TOTP authenticator and recovery codes
(Authentik user settings → *MFA Devices*). Use a private browser window on the second device for each sign-in, so no
earlier MFA of the last 5 minutes is reused:

1. At the device's login screen choose *Not listed?*, type the test user's name and open the QR code on the second
   device. Pass the portal sign-in with the password and the TOTP code (or the passkey). At *Approve the sign-in on
   your device* choose the TOTP code and type an unused recovery code: Authentik accepts it, approves the device
   code, and the device asks for the Hello PIN.
2. Start a second device-code login of the test user: on a second enrolled device, or on the same device after
   locking and unlocking the user (*Locks*; the next login needs the device code again). Open the QR code, pass the
   portal sign-in with the password and the TOTP code (or the passkey). At *Approve the sign-in on your device* type
   the same recovery code: Authentik refuses it, because a used code is spent, and does not approve the device code.
   A fresh TOTP code in the same prompt is accepted (wait for the next TOTP period if the portal sign-in used a TOTP
   code: Authentik refuses a code it has just accepted).
3. Start a third device-code login of the test user and this time type the code on `https://auth.<domain>/device`
   instead of opening the QR code. Pass the portal sign-in with the password and the TOTP code (or the passkey), then
   type the code: *Approve the sign-in on your device* appears once, accepts a fresh TOTP code (or the passkey) and
   approves the device code; no second device prompt follows (PDK-521).
4. Regenerate the test user's recovery codes afterwards.

## Tokens of the device login

| Token or cache | Lifetime |
| --- | --- |
| Device code (the code and QR code at the login screen) | 10 minutes |
| Access token | 10 minutes |
| Refresh token | 30 days, renewed at every PIN authentication |
| Himmelblau's cache of a signed-in user (`cache_timeout`) | 30 days |

The worker sets the token values on the device provider of every organization (`access_code_validity`,
`access_token_validity`, `refresh_token_validity`) and converges existing providers every 10 minutes. It keeps
`refresh_token_threshold` at zero: with a threshold Authentik leaves the refresh token out of its refresh response,
and Himmelblau then refuses every PIN login.

Authentik's server log prints the raw refresh token when a revoked, expired or unknown token is presented;
`./paddock logs` redacts `token=` values (and the `"token"` field of Authentik's JSON lines), `docker compose logs`
does not. Treat the Authentik container log as confidential and keep its retention short (Docker rotation of plan
M10; residual risk RR-63).

The agent sets `cache_timeout = 2592000` (30 days) in `himmelblau.conf`. Himmelblau 4.0.x seals the refresh token
with the Hello key at every PIN authentication and presents the sealed token at the next one; with its default
`cache_timeout` of 300 s it would refresh a signed-in user in the background, Authentik would renew the refresh token
and revoke the sealed one, and the next PIN login or unlock would fail with *Your session has expired. Please sign in
again.* and lose the PIN. With the agent's value Himmelblau refreshes a signed-in user's cached attributes (name,
shell, the groups `id` shows) online at the next PIN authentication or after 30 days. Paddock's lock, suspension and
allow list do not depend on this cache. A locked user disappears from `getent passwd` until the user signs in again.
`cache_timeout` and the refresh token's 30 days are one figure in two places (agent and device provider); they change
together.

**Expect a device-code sign-in after 30 days without a PIN authentication** (or earlier after a lock, three wrong
PINs or a long offline period): the user signs in with the device code again and sets a new PIN (residual risk
RR-40). Devices whose agent is older than 0.1.0-alpha.4 lose the PIN after a few minutes of use until the agent is
updated. Upstream issue: <https://github.com/himmelblau-idm/himmelblau/issues/1874>.

## Messages at the login screen

The greeter and the lock screen show the texts of PAM and GNOME; Paddock cannot change them.

| Message | Meaning and what to do |
| --- | --- |
| `PAM_SYSTEM_ERR` after a device code expired at the greeter | Himmelblau before 4.0.6 could not start a second device flow in the same greeter session. Type the username again; fixed in Himmelblau 4.0.6. |
| `Sorry, password authentication didn't work` (GNOME lock screen) | GNOME's text for any refused PIN: the user is locked, the PIN is wrong, or the session expired. |
| `Your session has expired. Please sign in again.` | The refresh token was revoked or expired: sign in with the device code and set a new PIN (*Tokens of the device login*). |
| `Failed to authenticate with Hello PIN.` | Wrong PIN; after three wrong PINs the device code is required. |
| `authenticated user … does not match requested user` | The Authentik username is not `name@domain`: rename the user in the identity source, or add the domain to the organization. |

## Throttle of device-code logins

Every device-code login (the code and QR code at the login screen) starts one device authorization at Authentik.
Authentik limits them per client address; Authentik's own default is 20 per hour. Paddock sets the limit with
`PADDOCK_DEVICE_LOGIN_THROTTLE` in `deploy/compose/.env` (default `600/hour`; format `<count>/<second|minute|hour|day>`),
which Compose passes to both Authentik containers as `AUTHENTIK_THROTTLE__PROVIDERS__OAUTH2__DEVICE`. Above the limit
Authentik refuses new device codes (`slow_down`) and the login screen shows an error until the window has passed.

**NAT:** Authentik sees one client address for all devices behind the same NAT, proxy or VPN exit, and they share
the limit. Size it for the busiest such address at its peak hour of first logins — a site rollout, a Monday morning
after a mass lock and unlock, or new laptops for a class — not for the total number of devices. Day-to-day Hello PIN
logins do not start device authorizations. A change takes effect when the Authentik containers are recreated:

```sh
docker compose up -d authentik-server authentik-worker
```

## Authentik brand flows

`paddock-worker` sets the recovery flow (`paddock-recovery`, the one-time links of new local users), the device-code
flow (`paddock-device-code`, the `/device` page; the provider's authorization flow asks for the second factor) and the
authentication flow (`paddock-admin-login`, password and second factor) of Authentik's default brand at start and every
10 minutes, and resets them if they were changed in Authentik. Authentik's own `default-authentication-flow` also asks
for a second factor (stage `paddock-default-login-mfa` at order 31, from the portal blueprint). The portal sign-in does
not force a new login: an existing Authentik session satisfies it, but only if that session's login validated a passkey
(WebAuthn); otherwise the portal refuses the sign-in with `passkey_required` and the administrator signs out of
Authentik and signs in again (ADR 0034 amendment 2026-10-29, `docs/operations/step-up.md`). The device-code page signs a
user without an Authentik session in with `paddock-admin-login` as well; its passkey enrolment (stage
`paddock-admin-login-webauthn`, for an account without a WebAuthn authenticator) runs only for members of Paddock's
administrator groups (`paddock.platform.admins` and the `admins`, `operators` and `auditors` groups of every
organization), so end users approve with password and TOTP or a recovery code and are not asked to enrol a passkey (ADR
0034 amendment 2026-10-29). Until the flows are set — on a fresh installation until Authentik has applied the Paddock
blueprints — creating a local user fails with 502 `upstream_unavailable`.

## Locks

Locking a user in Paddock (portal *Users*, `POST /api/v1/users/{id}/lock`) acts on two paths:

| Path | Effect | When |
| --- | --- | --- |
| Authentik | the user's tokens and sessions are revoked; every online login and online PIN login fails | at once |
| Device | the user is written to the deny list: login, offline login with the cached PIN and **screen unlock** are refused; the user's open sessions show the lock screen (`user_lock_session_action: lock_screen`) or are ended (`terminate`) | at the device's next check-in (network change, resume, or the regular interval of about 5 minutes) |

The device reports `device.user_lock_applied` with the number of sessions it locked or ended. A device that is
offline keeps accepting the cached PIN until its next contact. After an unlock the user signs in with the device code
again and sets a new PIN.

The deny list holds the user's full name and the short name before `@`, except when the short name is a local account
(UID below 60000): local accounts are never denied by a directory lock. Break-glass accounts are never denied.

## Suspending logins

*Suspend logins* on a device (`POST /api/v1/devices/{id}/suspend-logins`) empties the device's allow list: at its next
check-in the device refuses every directory login and ends the sessions of all directory users
(`device.logins_suspension_applied`). Local accounts keep working. *Resume logins* restores the allow list. The
device ends the sessions on the pass that writes the empty allow list. It reports `device.logins_suspension_applied`
only after its login service restarted with the empty allow list. While that restart fails or waits for a package
transaction, the device ends directory sessions again at every pass, reports `device.login_apply_failed` with stage
`restart` for a failure, and tries the restart again. The reported number counts every ended session once. If the
agent itself restarts at the moment of the report, the report can appear twice.

If the device cannot write its login deny list (`device.login_apply_failed` with stage `deny_list`), a pending
suspension waits: the device neither restarts its login service nor ends sessions until the deny list can be written
again. The attention page shows the failure as *Login configuration failed* for as long as it lasts. Fix the cause
on the device (usually a full or read-only file system); the suspension then proceeds at the next pass.

## Break-glass accounts and sudo

Paddock alone grants sudo on its devices (architecture §10). Set in *Login & privileges*:

- **break-glass accounts**: the local administrator accounts of your devices (for example `paddock-admin`). They are
  never denied by a lock, never ended by a suspension, and stay members of `sudo`, `admin` and `wheel`. Every other
  member of these groups is removed at the next apply and reported (`device.tamper_sudo_group_member`) — but never
  the last administrator: a group that has no break-glass account as a member keeps all its members, and each is
  reported once with `removed=false` and `reason=last_admin`. Once a break-glass account or the managed local
  administrator is a member, the others are removed. A break-glass account counts as a member only if someone can
  sign in with it: `getent passwd` resolves it and its `/etc/shadow` entry exists and does not start with `!` or
  `*` (a locked account, or one without a password); otherwise the group keeps all its members.
- **sudoers.d allow list**: the files in `/etc/sudoers.d` that are not Paddock's (for example `README` and the sudoers
  file of the break-glass account). Every other file is moved to `/var/lib/paddock/quarantine/sudoers.d/` and
  reported (`device.tamper_sudoers_d_file`).

**Configure both before devices get an agent of this release**, and **add the existing local administrators of a
device as break-glass accounts before you enroll it**; otherwise the first apply takes sudo away from them as soon as
the managed local administrator is a member of `sudo`. An organization without a domain gets no managed local
administrator: there the break-glass accounts are the only way to keep a device's administrators.

Users with a permission profile get a file `/etc/sudoers.d/paddock-u-<hash>` that names their numeric UID. The agent
writes it for the sudo implementation behind `/usr/bin/sudo` — classic sudo, or sudo-rs, the default of Ubuntu 26.04 —
and checks it with that implementation's `visudo`. sudo-rs does not support a custom lecture text: on such devices users
see sudo-rs's default lecture, and the device detail says so. The rights
apply before the user's first login on the device: Himmelblau resolves a user it has not seen yet with the UID of
that later login (see *How the agent resolves users*). `device.sudo_user_unresolved` means the device could not
resolve the user to a directory UID — Himmelblau is not installed or offline without a cached entry, or a local
account with the same name shadows the directory user. Changes of `/etc/sudoers` are reported (`device.tamper_sudoers_changed`) but not reverted; a missing
`@includedir /etc/sudoers.d` is reported as `device.sudo_apply_failed`.

## How the agent resolves users

Himmelblau's NSS module answers `getent passwd` for **any** name: for a name it has not seen sign in, it returns a
synthetic entry (empty GECOS) whose UID it derives from the name — the same UID that name gets at its first login.
"Does this user exist" can therefore never be answered through NSS. The agent and its packages decide as follows
(plan M5a step 0a):

| Decision | Source |
| --- | --- |
| Owner and group of managed files | `/etc/passwd` and `/etc/group` only |
| Local administrator account (exists, UID, groups) | `/etc/passwd`, `/etc/shadow`, `/etc/group` only; `useradd --prefix /` checks the local files |
| Deny list: whether a locked user's short name is a local account | `/etc/passwd` |
| Session of a directory user or of a local account | UID ≥ 60000 or not in `/etc/passwd` |
| Username (UPN) of a directory user's session | NSS, accepted only if `name@domain` resolves to the session's UID |
| UID of a sudo entry | NSS; a UID below 60000 (a local account of that name) is refused as unresolved |
| Members of the privileged groups `sudo`, `admin`, `wheel` | NSS `getent group`; Himmelblau's OIDC provider never synthesizes groups, and `gpasswd` removes members from `/etc/group` |
| Package scripts | no user or group lookups |

### Package installations pause directory logins

Because Himmelblau answers for every unknown name, a package whose maintainer script creates a system account
(`adduser --system`, `useradd`; for example `flatpak`, database and other daemon packages) fails while `himmelblaud`
runs: adduser finds a "user" with a directory UID and stops with *already exists, but is not a system user*. The
agent therefore stops `himmelblaud` around Paddock's own package transactions and starts it again afterwards
(PDK-983). Covered are the `apt-get install`, `remove`, `purge`, `upgrade` and `dist-upgrade` runs and the `dpkg` runs
with maintainer scripts of:

- required and forbidden software, self-service installs and removals, *Install now*, fleetd and the Himmelblau
  packages;
- the dracut installation of in-place disk encryption;
- the regular updates (`paddockd updates run`).

Package list updates and simulations run without a hold. The supervisor upgrade and the uninstall helper run without
a hold too, because they install nothing that creates a system user: the maintainer scripts of `paddock-supervisor` and
`paddock-agent` create and look up no user or group, and a packaging test (`make test`) keeps it that way. Not covered
is every package operation a user or another tool starts.

- **Effect.** While Paddock installs software, **new logins and screen unlocks of directory users wait** (seconds,
  for large packages or a regular update minutes). Running sessions continue: a signed-in directory user still
  resolves through NSS, by name and by UID, while the daemon is stopped (Himmelblau's cache; observed in the system
  gates on Ubuntu 24.04 and 26.04). Only a directory user the device has never seen may not resolve until the hold
  ends. Local accounts, the managed local administrator included, are not affected.
- **Bounds.** One hold runs at a time on a device, also between the agent and the regular updates, which run in a
  process of their own (lock file `/var/lib/paddock/state/nss-shield.lock`). A regular updates run is one hold around
  its `dist-upgrade`; the package list update runs before it. A hold starts only once no other package operation
  holds the dpkg lock. If one does for longer than 2 minutes (for the regular updates 10 minutes, as long as apt
  itself waits), the transaction is deferred to the next pass (software: `pending`, `dpkg_locked`) instead of
  stopping logins behind it. A hold ends with the transaction, and at the latest after 10 minutes even if the
  transaction still runs. Before the stop, a transient systemd timer (`paddock-nss-shield-restore.timer`) is armed
  that starts `himmelblaud` after 12 minutes on its own, so a crashed or killed agent or updates run cannot leave
  logins stopped. The agent finishes such a hold, and a restart that failed, at its next start and in its next login
  pass. A device on which `himmelblaud` is not running is not touched.
- **Audit.** Every hold is one `device.login_nss_shield` with the transaction, the duration and the outcome:
  `restored`, `max_hold` (started while the transaction still ran), `recovered` (the holder ended during the hold),
  `restore_failed` (the timer and the agent retry) or `hold_failed` (the transaction ran with `himmelblaud` running and
  may have failed). The agent reports the holds of the regular updates in its next pass after the run.
- **Tampering.** A stop of `himmelblaud` by anyone other than these holds is reported once per stop as
  `device.tamper_service_stopped` (unit `himmelblaud.service`). The agent does not start it again. The agent checks
  once per drift pass (every 5 minutes, also the minimum in production); on a device with a report-only bundle only
  apply rounds check, not drift passes. A stop that ends before the next check is still seen: a daemon that runs again
  but was stopped and started in between is reported once (state `inactive`, or `failed` when systemd restarted the
  daemon after it exited) with the reason `cycle`, or `cycle_during_package_activity` when it happened during package
  activity that does not explain it. The agent's own restarts and holds are recorded in
  `/var/lib/paddock/state/unit-actions.json` and not reported, nor are restarts attributable to a package transaction
  (`needrestart` named the daemon in apt's log, or a package changed in that dpkg run ships its binary or a library it
  maps). The last run is kept with the boot ID in `/var/lib/paddock/state/login-runs.json`, so a cycle while the agent
  restarted is reported by its first pass. These records, the dpkg and apt logs and dpkg's file lists are
  root-writable, and a local administrator can install a crafted package: one who forges them can hide a cycle. A stop
  counts as a hold only for 12 minutes after the hold began (5 minutes in a development build); holding the lock file
  alone never counts. If another process keeps the lock file, the agent's transactions stay deferred (`pending`,
  `dpkg_locked`) and the agent logs a warning at most once an hour. If the lock file cannot be opened at all, a
  transaction runs
  without a hold and is reported as `hold_failed`, and the agent leaves an unfinished hold alone.

**Package installations of a local administrator are not covered.** `sudo apt install <package>` of a package that
creates a system account fails the same way. Stop the daemon around the installation:

```sh
sudo systemctl stop himmelblaud.service
sudo apt install <package>
sudo systemctl start himmelblaud.service himmelblaud-tasks.service
```

New directory logins and screen unlocks wait meanwhile, and the agent reports the stop as
`device.tamper_service_stopped`. If the installation already failed, run the same commands with
`sudo dpkg --configure -a` in place of the installation.

## Login history

Off by default (ADR 0037 decision 6, plan M8d decisions 14–20). An organization administrator switches it on under
*Login & privileges* → *Login history* and chooses how long entries are kept (7–365 days, default 90); the setting
shows the privacy notice — switch it on only with the agreement of the works council or the equivalent body.

- **What is recorded.** While it is on, the agent reports every session start of a directory user (the bundle's
  login resource carries `report_every_session`): user name and session start, once per logind session. While it is
  off, the agent reports a user at most once per 24 hours, which only refreshes `device_user_seen` (lock coverage).
- **Where to see it.** The device page's *Logins* tab (`GET /api/v1/devices/{id}/logins`) lists user and time,
  newest first, searchable and filterable by user. Readers of the organization see it; reading it is not audited.
- **Retention.** The worker deletes entries older than the configured days every 6 hours and records
  `retention.purged` (store `device_login_event`, the number deleted, the cutoff) when it deleted something.
- **Switching it off** asks for confirmation and deletes every recorded login of the organization at once
  (`settings.login_changed` with `login_history_deleted`). Backups may keep deleted rows for their retention.

## Device reports

The device detail in the portal shows the latest login and sudo report of the agent (*Latest reports of the agent*);
the audit log has every report as `device.<event>`.
