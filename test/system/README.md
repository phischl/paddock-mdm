# Agent system tests

The system tests install the agent packages on the VirtualBox test VMs (`test/vms/virtualbox`, used through its
scripts and never changed) and run the gates of the agent milestones against the running development stack.

```sh
make up dev-seed                           # the development stack
make system-test VM=all                    # every gate on both VMs
make system-test VM=paddock-u2604 T='TestDiskGates'
make system-test VM=all SUITE=identity     # one suite of suites.txt
make system-test VM=all SUITE=all          # every suite one after another, summary at the end
```

The run streams: `go test -json` goes through filter `test/system/cmd/testlive`, which prints every
`=== RUN`, log and `--- PASS/FAIL` line as it happens (lines of subtests carry the test name) and fails when no test
ran. The raw JSON of each run is kept in `bin/system-test/<suite>-<UTC timestamp>.json`. `test/system/suites.txt`
(`name|timeout|regex`) splits the tests into `identity`, `localadmin`, `software`, `disk`, `revoke`, `lifecycle`,
`misc` and `config`; `TestSuitesComplete` fails when a top-level test is in no suite or in two, so a new test is added to
`suites.txt`. `SUITE=all` gives every suite its own `-timeout`, continues after a failed suite and exits non-zero if
any failed. `T` and `SUITE` exclude each other; without both, the whole package runs under one 8 h timeout. A
deliberate wait of 60 s or more uses `WaitLogged(t, reason, d)`, which logs what it waits for and how long first.

`VM` is `paddock-u2404`, `paddock-u2604`, both comma-separated, or `all`. `make system-test` builds the packages as
version 0.1.0 with the `paddock_dev` tag into `bin/deb/` and fleetd into `bin/fleetd/` (`make fleetd-deb`, needs
outbound HTTPS to Fleet's update server) first; `TestInventoryGates` publishes that fleetd package once per run in a
release without rollout. Every test starts from the snapshot `base-installed`
and restores it, powered off, when it ends; with `PADDOCK_SYSTEM_KEEP=1` a failed test leaves its VM running for
inspection. Screenshots are kept in `bin/system-evidence/<vm>/`.

`make system-test VM=all` skips the backup gates (`TestBackupGates`) unless `PADDOCK_SYSTEM_BACKUP=1` is set. A release
regression sets it and runs them on their own, after the other gates (section
[Backup and recovery](#backup-and-recovery-plan-m15) lists the prerequisites).

## Users by name, never by number

On an enrolled VM Himmelblau answers for every unknown name, a string of digits included: `208071` given where a
tool accepts a user name can resolve to a synthetic directory user with another UID. Gates and fixtures therefore
switch to and address a user **by name**: `setpriv --reuid <name>`, `id <name>`, `sudo -u <name>`, `chown <name>`,
`install -o <name>`, `systemd-run --uid=<name>`. A UID read from the device is resolved to its name first
(`/etc/passwd`, or the session's user), and compared as a number only (plan M5a, design note 2026-11-11).

## Worktrees

`make system-test`, `make acceptance` and `make e2e` need the checkout's `deploy/compose/.env` and
`deploy/compose/.secrets` (git-ignored, so a fresh worktree has neither) and stop up front without them
(`test/stack-preflight.sh`). A worktree that runs the gates against a stack started from another checkout links both
to that checkout:

```sh
stack=/path/to/the/checkout/the/stack/runs/from
ln -s "$stack/deploy/compose/.env" deploy/compose/.env
ln -s "$stack/deploy/compose/.secrets" deploy/compose/.secrets
```

The check never reads the secrets; it wants `.env`, `.secrets/dev_alice_password` (`make dev-secrets`) and a non-empty
`.secrets/caddy-root.crt` (filled by `make up`). `make e2e` mounts the resolved secrets directory into the Playwright
container at `/secrets`, so the symlink works there too.

## Both VMs in parallel

The per-VM subtests of every gate (`TestAgentGates`, `TestIdentityGates`, `TestLocalAdminGates`, `TestDiskGates`,
`TestNoticeGate`, `TestInventoryGates`, `TestWatchGate`, `TestPreflight`, `TestAdoptionGates`, `TestConfigRolloutGates`,
`TestSoftwareGates`, `TestServiceCycleGates`) run in parallel, one subtest per VM (`forEachVM`, plan M4b.1 step 5), so `make system-test VM=all`
takes about as long as the slower VM instead of both together. A VM is never used by two tests at a time: the test
functions themselves still run one after another. Gate S5 (`TestRolloutAutoStop`) drives both VMs itself.

Whatever a gate creates on the server carries the run's unique suffix (device groups, managed files and units,
enrollment tokens, permission profiles, Authentik users), so the VMs never share a fixture. State that every device or
the whole organization shares is coordinated through the VMs' `vmGroup` (`parallel.go`):

- `Together` runs a step once for all VMs when each of them reached it: the stack outage of S3 (`make down`,
  `make up`, with `BACKUP=1` when the running stack uses the backup overlay and `BACKUP` is not set; `make up` takes
  `PADDOCK_VALKEY_MEM_LIMIT` from the environment, so a dev stack that carries load data must export the limit it runs
  with, e.g. `2g`, or Valkey runs out of memory while it reloads its data), the releases of S4, S-UP1, S-UP2 and S-UP3 (a release
  with `--halt-running` halts every other rollout, so the VMs share one), the update policy of S-UP1 and S-UP3, the
  login history of LH1, the watched units of N12 and the stopped worker of LA1. A VM whose gate ended early (a failure) is no longer waited for.
  `Share` and `Shared` hand each VM's input to the step, such as the rollout buckets that S-UP1's first wave must
  stay below.
- `Exclusive` and `Lock` let one VM at a time through a section: the organization's login notice (N1) and reading the
  device code the greeter shows (`gdmLogin`, the newest pending code of the organization).
- `AfterAll` undoes a shared step once every VM's subtest ended, never under a VM still in the gate: the update
  policy, the login history (switching it off deletes every row of the organization), the watched units of N12 and every release a gate starts
  (`retractRelease`), so that no gate's release stays the one later gates' devices update to: a
  release's single wave lasts a day, so its rollout stays running and is halted by hand; a gate that needs a completed
  rollout (S-UP3) starts it with the failure threshold 1, and a simulated device reports a failed update to halt it.

A new gate that changes shared state uses one of them; anything else it creates gets the run's suffix.

## Adoption and staged configuration (plan M11)

`Install` enrolls with `paddockd enroll` from `/root/paddock-enroll.json`, which creates an adopted, report-only device
(it asserts `adopted`/`report_only`), and then enforces it (`POST /api/v1/devices/{id}/enforce` with the hostname) so
that every gate sees applied resources. `Install(..., ReportOnly())` skips the enforcement and the drift interval; the
gate calls `Enforce` and `SetDriftInterval` itself. The autoinstall gate asserts `autoinstall`/`enforce` and the marker
`/etc/paddock/autoinstall.marker`.

| Gate | What it proves | Shared state |
| --- | --- | --- |
| `TestPreflight` | `paddockd preflight --json` on an unenrolled VM: `sudoers_d` and `privileged_groups` warn after a foreign sudoers file and a sudo member are seeded, nothing changes | none |
| `TestAdoptionGates` | report-only apply leaves the seeded file and group untouched and lists `quarantine`/`remove` as pending; enforcement quarantines, removes the member, writes the managed files, audits both tamper events | none (per VM) |
| `TestConfigRolloutGates` | waves `[1,100]` with VM A's group as canary: a staged file reaches A only until `complete`; a staged missing unit fails on A, the worker halts the rollout (one event), the revert ends it | the organization's rollout settings and its single open rollout (`Together`); needs `VM=all`; no other gate in parallel; the file is staged again under a new path (at most 3 draws, a revert in between) until the VM outside the canary group has a bucket of 1 or more for the rollout, so the split is always testable; the staged unit reaches the other VM only when its bucket is 0 |
| `TestOffboarding` (OS1) | both VMs enrolled into an organization of their own with the dead man's switch on; one is switched off before the deletion is requested (grace 0) and started after `deleted`; both remove Paddock (packages, `/etc/sudoers.d/paddock-*`, `self-lock.dsse`), keep the local administrator's login, home directories and LUKS keyslots, never self-lock (a guest watcher timestamps the token's disappearance and the removal, so the disarm-first order is asserted), and unlock at the next boot | the organization (`Together`, one administrator per VM), deleted at the end; suite `lifecycle`; about 75 min; the refused-uninstall variant is not covered (needs a third device) |
| `TestServiceCycleGates` (PDK-1400, PDK-1402) | with Himmelblau and needrestart on a fresh install and a 30 s drift interval: C1 a zero-sleep stop/start of `himmelblaud` strictly between two passes (the running agent is frozen with `SIGSTOP` once none of its commands runs, so no pass can see the stop) → exactly one `device.tamper_service_stopped` with `reason` `cycle`; C2 a 10 s stop → exactly one finding, a plain stop or a cycle; C3 an `apt-get upgrade` (or, when nothing pending restarts the daemon, another archive version of a library it maps) that needrestart follows with a restart → none; C4 a stop/start right after a reinstall → one with `reason` `cycle_during_package_activity`; C5 a restart while `paddock-supervisor` is stopped → one `cycle`. Every step first waits until a pass has seen the daemon's run (`login-runs.json`) and no dpkg entry or own action lies within 150 s | none; suite `lifecycle`; about 70 min (the window run of the same steps took 68 min) |
| `TestRebootGates` | with a test user's graphical session (GDM autologin) signed in throughout and the group's reboot policy: mode notify → one notice in the session; mode enforce with the deadline passed and the window six hours away → one 24-hour warning, due at the opening, no restart, and a deferral over the self-service socket moves it a day (`device.reboot_deferred`); a new pending restart with no warning shown and the deadline passed inside an open window → exactly one 15-minute warning at once, boot ID unchanged for 5 min, then the agent restarts the VM inside the window and `device.reboot_performed` arrives after the restart; a real `systemd-inhibit --what=shutdown --mode=block` inhibitor holds the restart off, and with `inhibited_since` backdated by 24 h the agent reports `device.reboot_failed` (reason inhibited) without restarting. Time is moved only by rewriting `reboot.json` with `paddockd` stopped | none (the policy and window are the device group's own); suite `lifecycle`; about 90 min |
| `TestNetworkGates` (plan M22 §8, PDK-1192) | Wi-Fi (PSK, EAP), CA and two WireGuard profiles land with the expected properties, the passphrase is the secret's value and the device's key is the peer list's; the EAP keyfile carries the placeholder identity `username-not-set` and NetworkManager refuses no Paddock keyfile; a user who sets their identity with `nmcli connection modify` (which moves the connection to NetworkManager's netplan copy) connects with the password alone (mac80211_hwsim radios, hostapd as PEAP access point, link-local addressing) and stays connected while one drift puts Paddock's keyfile back with the placeholder, after which the gate removes the netplan copy (plan M22 Amendment 2026-12-17 e); a key rotation while the tunnel is up (keepalive 0 without and with `immediate`, keepalive 25) is taken over by the running interface, a ping from the VM answers within 90 s of the gateway's sync and the gateway handshakes with the new key; a Destroy request that is never approved takes the device out of the export within a minute and its cancellation brings it back; an administrator's revocation removes keyfile, key file and interface; the guard: with the stack unreachable the tunnel comes back with its autoconnect and nothing is reported, with a dead endpoint whose routes cover the server the tunnel is held for the real 300 s, attention lists the device, and the hold's end reconnects it within 60 s (or, after the user's connect and disconnect during the hold, leaves it down); the removal (`leave` on the first VM, `reset` on the second) removes the VPN after the report and keeps (or removes) Wi-Fi and CA; on the last VM a reboot while the removal retries its report brings no Paddock VPN back. A hand-made connection `paddock-handmade` stays unchanged throughout. The VPN gateway is a WireGuard interface in the network namespace `pdkgw` on the VM, applied with the runbook's sync script (`docs/operations/network-profiles.md`); the gate installs `wireguard-tools`, `curl`, `hostapd` and `iw` (and `linux-modules-extra` when `mac80211_hwsim` is missing), routes SSH replies past the tunnel and logs the one-shot `nmcli device reapply` probe as `PROBE` | its own device groups, profiles, secret and API token, deleted at the end; suite `config`; about 2 h |
| `TestDesktopGates` (plan M22 §8, PDK-1192; release-blocking on both VMs) | with a test user's graphical session (GDM autologin): the device in two groups with idle locks of 15 and 5 minutes → the session reads `uint32 300`, `gsettings set` on the locked key is refused, the screen lock is on and the login screen hides its user list; removing the 5-minute policy gives 900 s; removing the last removes the lock and Paddock's dconf files and keeps `/etc/dconf/profile/user`. Needs the organization's own desktop policy off | its own device groups and policies; suite `config`; about 25 min |
| `TestManagedFileTriggerGates` (plan M22 §8, PDK-1192) | a managed file with `restart_unit` restarts a managed test unit exactly once per change, also across the drift passes after it; a CA file below `/usr/local/share/ca-certificates/paddock/` with `update_ca_certificates` is in `/etc/ssl/certs/ca-certificates.crt` and leaves it when the file is removed; a `reload_unit` trigger whose reload fails marks the file `failed` with `trigger_failed`, and once the reload can succeed the retry (after the 5-minute backoff) runs it and the file is applied again | its own managed files and units; suite `config`; about 30 min |

The rollout gate restores the rollout settings and completes any open rollout in its cleanup; a killed run leaves them
in place (switch rollouts off under *Settings* and complete or revert the rollout).

## Software catalog (plan M13a)

`TestSoftwareGates` (SW1–SW8) builds a signed APT repository **on each VM**, so the gate's own packages come from no
outside repository:
a throwaway Ed25519 signing key (`gpg --quick-gen-key`, private key only on the VM), the packages `paddock-gate-app`
1.0 and 1.1 and `paddock-gate-anchor` 1.0 (`dpkg-deb --build`), `Packages` and `Release` from `apt-ftparchive`, a
clearsigned `InRelease`, a throwaway CA in `/usr/local/share/ca-certificates/paddock-gate.crt` with a server
certificate for `127.0.0.1`, and a TLS `http.server` as the transient unit `paddock-gate-repo` on
`https://127.0.0.1:8443/` (all below `/srv/paddock-gate`). The VM needs `gpg`, `openssl` and `python3` (a missing one
fails the gate, never skips it); `apt-utils` (`apt-ftparchive`) is installed when it is missing. Each VM gets its own
source (`gate-<run>`), catalog entry and assignment to its own device group, so the VMs share nothing; everything goes
with the snapshot and the run's cleanup.

| Gate | What it proves |
| --- | --- |
| SW1 | `required pinned 1.0` installs 1.0 with the rendered source file, the keyring, the 1001 pin and `device.software_installed` |
| SW2 | a local `apt-get remove` is undone within the drift interval, `device.software_reinstalled{reason: locally_removed}` |
| SW3 | `forbid` removes it and pins it to −1 while `paddock-gate-anchor` (required from here on) keeps the source, so `apt-get install` fails with *no installation candidate*, and a `dpkg -i` is undone with a second `device.software_removed` |
| SW4 | a hold keeps 1.0 through the regular run (`updates.run` held back; the anchor keeps the source, which a hold alone drops); `required latest` is upgraded only by the next regular run |
| SW5 | with the stack blocked (`iptables`) and `last-checkin` 20 minutes old, a forbidden `dpkg -i` stays `pending/deferred_offline`; removed after unblocking |
| SW6 | a held dpkg lock (`fcntl`, transient unit `gate-lock`) gives `pending/dpkg_locked` without a failure event; installed after the lock ends |
| SW7 | after the repository's key rotation apt refuses the signature (`NO_PUBKEY` with gpgv, `Missing key` or `No good signature` with sqv, with a `W:`/`E:` line); the key change needs a step-up (denied event without), records both fingerprints, reaches the keyring, and 1.1 installs |
| SW8 | an edited source file and a rogue `paddock-rogue.sources` are corrected with two `device.tamper_protected_file_changed` |

The VMs still need the Ubuntu archive: the setup installs `apt-utils` when `apt-ftparchive` is missing, and SW4 runs
`paddock-updates.service` twice, two full regular runs (`apt-get update` and `dist-upgrade` against the archive). The
first one upgrades everything the snapshot lacks and takes as long as U3's, up to an hour on an old snapshot; without
outbound HTTPS to the archive SW4 fails.

## Self-service (plan M13b)

`TestSelfServiceGates` builds on the software gate's repository: on each VM it adds `paddock-gate-offered`,
`paddock-gate-private` and `paddock-gate-slow` (whose postinst waits for `/run/paddock-gate-slow.release`) and builds a
signed **Flatpak repository** below it (`https://127.0.0.1:8443/flatpak/`: a runtime and the applications
`org.paddock.GateApp` and `org.paddock.GateUserApp`, exported with `flatpak build-export` and signed with the gate's
key), so no gate needs Flathub; `flatpak` is installed from the distribution to build it and purged afterwards, so that
SV5 sees the agent install it (Q12). Two Paddock users `ss-owner-<run>@acme.test` and `ss-other-<run>@acme.test`
become the device's owners and get local accounts with the
UIDs 208071 and 208072, as Himmelblau maps directory users (`useradd --badname`). The socket is called as each
account through `setpriv` and a python client (curl is not on every desktop), with the output read through `MustRoot`.
The owner's graphical session is GDM's automatic login (`VM.Autologin`).

| Gate | What it proves |
| --- | --- |
| SV1 | `/run/paddock/selfservice.sock` is `0666 root:root`; each caller is named by its peer credentials (UPN, `paddock`, `root`) |
| SV2 | the owner sees the application offered to them; the other owner, `paddock` and root do not, and get 404 `unknown_entry` for it |
| SV4 | removing or reinstalling a required application or one installed by hand is 403 `required_by_policy` |
| SV5 | a required system-scope Flatpak application brings `paddock-<slug>` with the pinned key and installs; a planted `paddock-rogue` remote is removed with `device.tamper_protected_file_changed` |
| SV7 | a user-scope application for the owner alone stays `pending/not_yet_applied` without a session and never lands in the system installation; after the automatic login it is in the owner's installation only, and the other owner never sees it |
| SV3 | the owner's install succeeds with `device.software_self_service` and a notification on the session bus (screenshot); the other owner cannot read the operation; the removal succeeds |
| SV6 | a supervisor restart during the install gives `failed/interrupted`; the retry leaves the package installed with a clean `dpkg --audit` |
| SV8 | an uploaded catalog icon reaches the socket byte for byte; an entry without one has none (the app's glyph) |
| SV9 | forbidding `flatpak` drops every Flatpak application with `flatpak_forbidden` and removes `flatpak`; the APT entries stay |

They run in the order of the table: SV3 needs the session that SV7 starts only after its check without one. The
desktop app (PDK-802) and user names in the status (PDK-805) are not part of these gates.

## Throwaway VMs

Some gates install a VM of their own from an Ubuntu Desktop ISO and delete it when they end; they never run with
`VM=all` and are opted into through `VM`, one gate per `make` invocation:

| VM | Gates | ISO |
| --- | --- | --- |
| `paddock-ai-2604` (SSH 2228, 40 GiB) | D-AI `TestAutoinstallGate`, S-DU1 `TestDiskUnlockModeTPMOnly` | `PADDOCK_SYSTEM_ISO_2604` |
| `paddock-ie-2604` (SSH 2229, 16 GiB) | S-IE1 `TestInPlaceEncryptionLVM` | `PADDOCK_SYSTEM_ISO_2604` |
| `paddock-ie-2404` (SSH 2230, 16 GiB) | S-IE2 `TestInPlaceEncryptionPlain`, S-IE4 `TestInPlaceEncryptionCleanupAdopt` | `PADDOCK_SYSTEM_ISO_2404` |

```sh
make system-test VM=paddock-ai-2604 T='^TestDiskUnlockModeTPMOnly$$'
make system-test VM=paddock-ie-2604 T='^TestInPlaceEncryptionLVM$$'
make system-test VM=paddock-ie-2404 T='^TestInPlaceEncryptionPlain$$'
make system-test VM=paddock-ie-2404 T='^TestInPlaceEncryptionCleanupAdopt$$'
```

The ISOs default to `~/Downloads/ubuntu-26.04.1-desktop-amd64.iso` and `~/Downloads/ubuntu-24.04.5.1-desktop-amd64.iso`.
`T` reaches `go test -run` verbatim: anchors work as written, also inside subtest patterns
(`T='^TestIdentityGates$/.*/^L1_login$'`), and the `$$` above is equivalent (`$$` in a Go pattern is a doubled `$`
anchor). Leave out the `$` and the pattern becomes a prefix match that also runs every test whose name starts the same.
A run whose filter matches no test fails with `no test ran` (`go test` itself would report it as passed); a run whose
log lacks `--- PASS:` for its gate is still not green, whatever its exit code. Never name a throwaway VM together with a base VM in `VM`: the base
gates would run on the throwaway name. The in-place encryption gates (plan M8e §9) install their VM without disk
encryption from `test/vms/virtualbox/autoinstall/unencrypted-lvm.yaml.tmpl` (26.04, guided LVM) or
`unencrypted-plain.yaml.tmpl` (24.04, ext4 on a partition), with GDM logging the test user in, and then install the
packages like the base gates. S-IE2 and S-IE4 set the organization's unlock mode to `tpm_only` for their run, so no
other gate may run at the same time; a killed run leaves it, and the release it rolled out, in place (set the mode
back under *Login & privileges* and halt the rollout). A gate fails before it creates its VM when the VirtualBox machine folder has
less than 24 GiB free: the reencryption grows the dynamic disk to its full size (`df -h`, `docker builder prune`
first). The VM's serial console is written to `bin/system-ai/<vm>/serial.log` (the gates read the init step's
console lines there), and its disk is throttled while the background reencryption runs, so that a power cut lands in
its middle; the limit is set only while the VM is powered off (a change at runtime did not take effect), so a gate
lifts it with a clean restart.

## Backup and recovery (plan M15)

`TestBackupGates` (BS1–BS5, plan M15 §9 and the mirror amendment's loss case L1) is opt-in and a required part of
every release regression: it runs only with `PADDOCK_SYSTEM_BACKUP=1` and skips with a pointer to this section
otherwise. It does not use the development stack. It installs the local operator bundle on
the host as a lab with backups (`lab.go`, the steps of `deploy/bundle/ci/smoke-lab.sh` with `PADDOCK_LAB_BACKUP=yes`,
project `paddock-systest-lab`, Nginx on 80/443 with a throwaway CA) and removes it, its volumes and its local backup
root `/srv/paddock-systest-<run>` when it ends:

```sh
make build web image image-compiler image-pgbackrest image-pg-upgrade bundle
PADDOCK_SYSTEM_BACKUP=1 make system-test VM=all T='TestBackupGates'
```

It needs passwordless `sudo` on the host (the local root is root-owned, and `./paddock restore` hands the staged set to
uid 999), and 80, 443, 445, 2049 and 127.0.0.1:8080 free; the subnets 172.28.0.0/24, 172.30.0.0/24 and
172.30.1.0/24 of `compose.ci-lab.yaml` must not be taken by another Compose network (the development stack's edge
network takes 172.28.0.0/24: `make down` first, without `V=1`). Run it alone: it destroys the lab twice and must
never run beside acceptance, e2e or other system tests. It takes about two hours. `PADDOCK_SYSTEM_BUNDLE` names another
bundle tarball. Before the port check it removes what a killed earlier run left behind under the gate's own fixed names
(the Compose project `paddock-systest-lab` with its volumes, the proxy, the share relay, the S3 store).

- A production-profile installation accepts only WebAuthn as second factor, so the gate's Authentik accounts get a
  software WebAuthn credential (`authflow.WebAuthn`), installed in Authentik's shell like the dev users' TOTP.
- VM A (the first VM) serves an SMB share and an NFS export (`share.go`: `samba` and `nfs-kernel-server` from the
  Ubuntu archive). A target names no port and the VMs sit behind VirtualBox NAT, so the host reaches them through NAT
  forwards (host ports 14445 and 12049) and a relay of `NGINX_IMAGE` on `127.0.0.1:445` and `127.0.0.1:2049`.
- BS3's S3 target is a RustFS of `RUSTFS_IMAGE` behind an Nginx TLS front (`https://paddock-systest-s3`) on the
  Docker network `paddock-systest-s3`, outside the lab's project so that `./paddock down --volumes` leaves it; a
  Compose overlay attaches the backup role to it.
- VM B (the second VM) enrolls into the lab's organization, runs the disk setup and escrows its recovery key and
  header, which must come back unchanged after each restore.

| Gate | What it proves |
| --- | --- |
| BS1 `TestBackupShareTargets` | SMB and NFS targets `pending_host` → `mounted` after `backup-target apply` and `up`; `backup now` puts the set with its manifest on VM A; a stopped `smbd` turns the SMB target `unreachable` within 5 minutes with `PaddockBackupTargetUnreachable` pending; every service stays healthy |
| BS2 `TestRestoreFreshInstallFromUpload` | the set of the local target as a tarball restores the lab after `down --volumes` and `secrets` (`sudo ./paddock restore --from`, the gate unseals OpenBao as the custodians would): sign-in, VM B applies a higher bundle version, the same recovery key, the header downloads, `platform.restore_completed` with source `set` |
| BS3 `TestRestoreFreshInstallFromTarget` | the same from the S3 target with the file of `backup-target export` (`--from-target-file`), source `target` |
| BS4 `TestRestorePointInTime` | a plan to T1 + 30 s (`./paddock restore --plan`) keeps the managed file of T1 and drops the one of T2, VM B applies a higher bundle version, the plan is `completed` and `platform.restore_completed` names the operator (`$SUDO_USER`) |
| BS5 `TestRestoreBackupRepoFromTarget` | after a mirrored round the local repository volume `backup-repo` is deleted (loss case L1, state volumes kept): the local and the S3 target stay byte for byte as they were and report `set_shrunk` with `PaddockBackupTargetUnreachable` pending; `./paddock restore --only backup-repo --from systest-local` rebuilds the repository, `platform.restore_completed` records it (source `target`, component `backup-repo`), and the next `backup now` reaches every target without an error |

`PADDOCK_SYSTEM_KEEP=1` leaves a failed run's lab in place (the log line names what to remove); the lab's logs are kept
in `bin/system-evidence/lab/`.
