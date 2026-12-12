# Baseline checks

CIS- and BSI-oriented baseline checks. This is not a CIS benchmark assessment and not a BSI certification.

Auditors ask whether the Linux clients meet a hardening baseline. Paddock answers with a curated catalog of 17
pass/fail checks (ADR 0060, plan M21). Each check is an osquery policy that Fleet evaluates on the device; the device
returns pass or fail and the rows never leave it ([privacy.md](privacy.md), *Policies*). Paddock only reports: it does
not correct a failing check. The last column names the Paddock feature that can set the state, where one exists.

A check is only as honest as the device: a user with administrator rights on a device can falsify the answer
([residual-risks.md](residual-risks.md), RR-01). Results lag by one inventory cycle.

## Catalog

| Key | Title | Severity | ISO 27001:2022 | CIS Ubuntu 24.04 | BSI SYS.2.3 | Set by Paddock |
| --- | --- | --- | --- | --- | --- | --- |
| `bl_apparmor_enforcing` | AppArmor enforces at least one profile | medium | A.8.7 | 1.3.1.4 | - | - |
| `bl_aslr_enabled` | Address space layout randomization is enabled | medium | A.8.7 | 1.5.1 | - | - |
| `bl_auto_updates_active` | Automatic security updates are active | high | A.8.8 | - | - | updates |
| `bl_core_dumps_restricted` | Core dumps of privileged programs are restricted | low | A.8.12 | 1.5.3 | - | - |
| `bl_dmesg_restricted` | Kernel log is restricted to privileged users | low | A.8.12 | - | - | - |
| `bl_firewall_enabled` | Host firewall is enabled | high | A.8.20 | 4.2.3 | - | managed file + unit |
| `bl_ip_forwarding_disabled` | IPv4 forwarding is disabled | medium | A.8.20 | 3.3.1 | - | - |
| `bl_legacy_services_absent` | No legacy network services are installed | medium | A.8.9 | - | - | software catalog (forbid) |
| `bl_no_empty_passwords` | No local account has an empty password | high | A.5.17 | 7.2.2 | - | - |
| `bl_no_reboot_pending` | No restart is pending | medium | A.8.8 | - | - | reboot policy (M20) |
| `bl_ptrace_restricted` | ptrace is restricted | low | A.8.7 | 1.5.2 | - | - |
| `bl_root_account_locked` | The root account has no usable password | high | A.8.2 | 5.4.2.4 | - | - |
| `bl_secure_boot_enabled` | Secure Boot is enabled | medium | A.8.1 | - | - | - |
| `bl_shadow_permissions` | /etc/shadow is protected | high | A.8.3 | 7.1.5 | - | - |
| `bl_sudoers_permissions` | /etc/sudoers is owned by root with mode 0440 | high | A.8.2 | - | - | sudo |
| `bl_time_sync_active` | Time synchronization is active | low | A.8.17 | 2.3.1.1 | - | time |
| `disk_encrypted` | The root file system is encrypted | high | A.8.24 | - | - | disk encryption |

## How the references were taken

- **ISO 27001:2022** is Paddock's own mapping to the Annex A control the check supports.
- **CIS** lists the section number in the CIS Ubuntu Linux 24.04 LTS Benchmark that covers the same setting, as the
  ComplianceAsCode project's control file `controls/cis_ubuntu2404.yml` transcribes them. A section is listed only
  where its title matches what the check tests; otherwise the cell is `-`. A section number is a reference, not a
  claim that the device meets the benchmark.
- **BSI** is `-` for every check until the requirement of the IT-Grundschutz-Kompendium module SYS.2.3 (*Clients
  unter Linux und Unix*) could be confirmed against the published text. A reference is never guessed.

## What a check reads

Every query is a single `SELECT 1 ...` that returns a row when the device passes. It reads only the osquery tables
`augeas`, `apparmor_profiles`, `deb_packages`, `disk_encryption`, `file`, `kernel_modules`, `mounts`, `secureboot`,
`shadow`, `system_controls` and `systemd_units`, and the fleetd tables `fleetd_sshd_config` and `nftables`. A `file` or `augeas`
constraint is a literal path outside `/home`, `/root`, `/var/lib/paddock` and `/etc/ssh/`. No query reads the process table, sockets or browser data. A unit test
enforces these rules on the embedded SQL.

## The firewall check recognizes ufw

`bl_firewall_enabled` passes when the nftables ruleset loaded in the kernel has ufw's chain `ufw-user-input`, that
is, when ufw is enabled and its rules are in force. It reads fleetd's `nftables` table (fleetd runs
`nft -jat list ruleset` on the device; no rule leaves the device). It does not read `/etc/ufw/ufw.conf` or the state
of `ufw.service`: a file that says `ENABLED=yes` while no rule is loaded fails the check, and the unit stays active
after `ufw disable`. A changed `ufw.conf` takes effect when `ufw.service` is restarted; `ufw enable` does both.

The check recognizes ufw on the nftables backend only, which is Ubuntu's default. It fails on a device that is
protected by ufw on `iptables-legacy`, by firewalld or by nftables rules written without ufw, and on a device without
the `nft` command (package `nftables`). Record an exception for the check in an organization with such devices.

## SSH checks follow later

The three SSH checks (root login, password authentication, empty passwords) are not part of this catalog yet. They
must read the effective sshd configuration, including `Include`d drop-ins such as cloud-init's
`50-cloud-init.conf`. osquery's own `sshd_config` table and `augeas` on `/etc/ssh/` read the main file as written and
report a pass while a drop-in overrides it, so Paddock never uses them. The only allowed source is fleetd's
`fleetd_sshd_config` table (it runs `sshd -G` and returns the effective settings). The checks are added once a
released fleetd carries that table; that release is their minimum fleetd version. Until then the catalog has 17 checks:
16 `bl_*` checks and `disk_encrypted`.
