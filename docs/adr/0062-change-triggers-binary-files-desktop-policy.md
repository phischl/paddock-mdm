# 0062 — Change triggers, binary file content and the GNOME desktop policy
Status: Accepted (proposed by the architect and accepted by the maintainer on 2026-12-08: the default idle lock is
10 minutes when the desktop policy is switched on, and `disable_telemetry` sets GNOME keys only; implemented in
0.1.0-alpha.13, plan `docs/plans/M22-extended-configuration.md`)

## Context

A managed file lands on the device and nothing reacts: a CA certificate needs `update-ca-certificates`, a dconf
keyfile needs `dconf update`, a service needs a reload (roadmap F-11). File content is UTF-8 text of at most 64 KiB
(`managedconfig.MaxContentBytes`), and `/usr/local/share/ca-certificates/` is outside the allowed roots
(`pkg/policy`). Screen lock, automount and similar desktop settings (roadmap F-13; ISO 27001 A.7.7, A.8.1) need a
dconf system database with locks that Ubuntu does not ship (`/etc/dconf/profile/user` is absent).

Facts that bound the design (checked 2026-12-08, `main` at `3466f843`):

- `bundle.FileSpec` is `{path, mode, owner, group, content, content_sha256}`; the agent's `reconcile.File` checks the
  path against `policy.ValidatePath` and the content hash. An agent ignores unknown JSON fields of a spec, rejects a
  bundle with an unknown resource *type*, and treats a path outside its policy as a failed resource.
- New capabilities are optional top-level bundle sections mapped to one internal resource (`updates`, `hostname`,
  `software`); the compiler withholds what an agent release cannot handle (`compiler/software.go::approvalAgent`).
- The path tiers of ADR 0034: denied, sensitive (`org_admin` with step-up), ordinary.
- The login reconciler already owns a dconf database for the greeter (`reconcile/notice.go`: profile `gdm`,
  `/etc/dconf/db/gdm.d/90-paddock-notice`) and `reconcile.System.Dconf` runs `dconf update`.
- Arbitrary commands after a file change would be a remote execution channel (roadmap F-15 keeps signed scripts out).

## Options

### A. Reactions to a file change
- **A1 — A free command per file.** − Remote execution through configuration. Rejected.
- **A2 — A closed list of named triggers on the file resource: `systemd_daemon_reload`, `update_ca_certificates`,
  `dconf_update`, `reload_unit:<unit>`, `restart_unit:<unit>`.** + Covers the cases named by the fleet review; every
  trigger is a fixed argv in the agent. − A restart of a unit is an effect beyond the file. A file with a trigger is
  therefore always on the sensitive tier. **Chosen.**

### B. Binary content
- **B1 — Lift the UTF-8 rule.** − JSON bundles and the portal's diff views assume text.
- **B2 — An explicit encoding: `content_base64` next to `content`, the hash over the decoded bytes, at most 512 KiB
  decoded per file and 32 such files per organization; always sensitive tier, because the audit trail cannot show a
  readable diff.** **Chosen.**

### C. Desktop settings
- **C1 — Managed files below `/etc/dconf/` with the `dconf_update` trigger.** + No new resource. − Every
  organization writes GVariant keyfiles and lock lists by hand; a typo unlocks nothing and says nothing; the
  `user` profile file is shared with whatever else needs it.
- **C2 — A typed, optional bundle section `desktop` with a closed set of settings, rendered by an agent reconciler
  into Paddock-owned files (`/etc/dconf/profile/user`, `/etc/dconf/db/local.d/00-paddock`,
  `/etc/dconf/db/local.d/locks/00-paddock`, `/etc/dconf/db/gdm.d/91-paddock-desktop`).** + Validated values, locks
  that match the keys, drift correction, one status line per device. − One more reconciler. **Chosen.** C1 stays
  possible for keys outside the closed set; the four Paddock-owned paths become denied paths for managed files.

### D. Several device groups with different desktop policies
- **D1 — Lenient wins (as staleness thresholds).** − A hardening policy that a second group weakens.
- **D2 — Strictest wins: the smallest idle time, and a restriction applies when any group sets it.** **Chosen.**

## Decision

1. **File resource.** `FileSpec` gains `content_base64` (exclusive with `content`) and `triggers` (at most 4, the
   closed grammar of A2). `policy.ValidateTrigger` is shared by server and agent. `reload_unit` and `restart_unit`
   take a unit that passes `policy.ValidateUnit`, plus the exceptions `ssh.service` (reload only),
   `systemd-resolved.service` and `systemd-timesyncd.service` (restart only).
2. **Paths.** `/usr/local/share/ca-certificates/paddock/` becomes an allowed root for `*.crt` files that parse as
   PEM certificates. The four dconf paths of C2 and `/etc/dconf/db/gdm.d/90-paddock-notice` become denied.
3. **Tier.** A file with a trigger, with base64 content or below the CA root is sensitive.
4. **Agent.** After the file resources of a pass, the applier runs the triggers of every file that changed or was
   removed, each once, in the order `systemd_daemon_reload`, `update_ca_certificates`, `dconf_update`, reloads,
   restarts. Pending triggers are persisted before they run and retried at the next drift pass; a failed trigger
   fails the files that named it. Report-only mode lists the triggers and runs none.
5. **Desktop policy.** `organization_desktop_policy` with an optional full-row override per device group, resolved
   strictest-wins; bundle section `desktop`; reconciler `reconcile.Desktop` applied after `software`.
6. **Compatibility.** The compiler renders triggers, base64 content, CA-root files and the `desktop` section only
   for agents from the release that ships them, and records a compile warning for a device it withheld them from.

## Consequences

+ Certificates, dconf databases and service configuration take effect when they change; screen lock and removable
  media settings are a form, not a keyfile.
− Triggers run as root with fixed arguments; a `restart_unit` on a wrong unit interrupts a service (sensitive tier,
  step-up, change set and revert are the controls). A desktop setting takes effect at the user's next sign-in; a
  local administrator can still edit the files, which Paddock corrects and reports as drift.
Follow-ups: plan M22 tickets PDK-1183, PDK-1184, PDK-1189 to PDK-1192; architecture §11.3 and §11.6 amendments; no
new dependency.

## Amendment 2026-12-15 (PDK-1183 review)

Decision 1 is narrowed and the limits of B2 gain two bounds; the details are plan M22 decisions 65–72.

- **Trigger units.** A unit of `reload_unit` or `restart_unit` must also be a `.service` unit outside a closed
  refusal list (`dbus*` with every `dbus-org.*` alias, `display-manager`, `gdm`, `lightdm`, `sddm`, `user@`,
  `user-runtime-dir@`, the getty units, `emergency`, `rescue`): passing `policy.ValidateUnit` alone let an alias
  restart logind or the display manager. The list prevents accidents and is not a security boundary: the controls
  against an administrator remain the sensitive tier, step-up, four-eyes approval, revert and audit. The unit files
  of the same names below `/etc/systemd/system/` become denied paths. The same list closes the gap for managed
  units in PDK-1377 through a separate check, so watched units keep `policy.ValidateUnit` unchanged.
- **Bundle size.** The B2 limits alone allow about 28 MiB of envelope against the agent's 16 MiB. An organization's
  base64 files decode to at most 4 MiB in total (409 `limit_reached`), and the compiler never publishes an envelope
  above 12 MiB: the device keeps its previous bundle, a compile warning `bundle_too_large` and an attention kind of
  the same name tell the operators. The guard is also the backstop for a device outside the wave of an open
  configuration rollout, which can carry the before-state and the current files at once. The agent's limit stays
  unchanged.
