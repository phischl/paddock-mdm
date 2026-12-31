# GNOME desktop policy

An organization sets GNOME settings that users of its devices cannot change in their session: screen lock after idle
time, lock on suspend, no notifications on the lock screen, no automount or autorun of removable media, removable
storage read-only, location services off, GNOME problem and usage reports off, and no user list on the login screen
(plan M22 decisions 36–41, ADR 0062). The portal page is *Settings* → *Desktop policy* (`/settings/desktop`); a device
group can set a policy of its own (*Device groups* → group → *Desktop policy*). Writes need `org_admin` or
`org_operator` and are audit events (`settings.desktop_changed`, `device_group.desktop_policy_changed`,
`device_group.desktop_policy_removed`).

## Which value applies

Every enabled policy that applies to a device counts: the organization's and those of all its groups. The **strictest**
wins: the smallest idle lock, and every restriction that any of them switches on. A policy that is not enabled counts
for nothing. A device in a group with a 5-minute and one with a 15-minute idle lock locks after 5 minutes. Without any
enabled policy the device gets no desktop section and Paddock leaves GNOME's settings alone.

## What lands on the device

| File | Content |
| --- | --- |
| `/etc/dconf/db/local.d/00-paddock` | the keys of the settings that are on |
| `/etc/dconf/db/local.d/locks/00-paddock` | one lock line per key: the session cannot change it (`gsettings writable` is `false`) |
| `/etc/dconf/db/gdm.d/91-paddock-desktop` | only with *hide user list*: the login screen's `disable-user-list` |
| `/etc/dconf/profile/user` | created with `user-db:user` and `system-db:local` when missing; an existing profile only gets `system-db:local` added |
| `/etc/dconf/profile/gdm` | only with *hide user list* and GDM installed: the greeter's profile with its system database (shared with the login notice) |

Then the agent runs `dconf update`, which compiles the databases; a running session sees the new values without a new
login. The agent reports the resource `desktop` like every resource (device page → *Configuration status*). A local
change of a Paddock file is drift and is reverted (`device.config_drift_corrected`, resource `desktop`). The lock
applies to the session's settings; root on the device can still remove the files, which the agent then restores.

## Removing the policy

When no enabled policy applies any more, the agent removes `00-paddock`, `locks/00-paddock` and `91-paddock-desktop`
and runs `dconf update`: the locks are gone, each setting falls back to the user's own value or GNOME's default.

What stays on the device: `/etc/dconf/profile/user` with its `system-db:local` line and, when it was written,
`/etc/dconf/profile/gdm`. Other software may rely on these profiles, so Paddock never removes them; without Paddock's
files their system databases hold nothing of Paddock.

**Known limit.** When `dconf update` fails during the removal, the files are gone but the compiled databases still hold
the old keys and locks until the next successful `dconf update` — by Paddock when a policy or a login notice is
written again, or by any package that runs it. The agent does not retry the compile once its files are gone. Where
that matters, run `sudo dconf update` on the device after removing a policy.

## Not covered

- The screen lock after idle time takes effect in GNOME sessions; other desktops ignore the dconf keys.
- `ubuntu-lock-on-suspend` exists in Ubuntu's GNOME schema only; a release without it ignores the key.
- The policy does not lock the screen of a session that is open on another seat or over remote desktop software.
