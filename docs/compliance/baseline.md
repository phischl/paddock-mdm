# Baseline checks

CIS- and BSI-oriented baseline checks. This is not a CIS benchmark assessment and not a BSI certification.

Auditors ask whether the Linux clients meet a hardening baseline. Paddock answers with a curated catalog of 20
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
| `bl_no_reboot_pending` | No reboot is pending | medium | A.8.8 | - | - | reboot policy (M20) |
| `bl_ptrace_restricted` | ptrace is restricted | low | A.8.7 | 1.5.2 | - | - |
| `bl_root_account_locked` | The root account has no usable password | high | A.8.2 | 5.4.2.4 | - | - |
| `bl_secure_boot_enabled` | Secure Boot is enabled | medium | A.8.1 | - | - | - |
| `bl_shadow_permissions` | /etc/shadow is protected | high | A.8.3 | 7.1.5 | - | - |
| `bl_ssh_empty_passwords_disabled` | SSH empty passwords are refused | high | A.8.5 | 5.1.19 | - | managed file |
| `bl_ssh_password_auth_disabled` | SSH password authentication is disabled | medium | A.8.5 | - | - | managed file |
| `bl_ssh_root_login_disabled` | SSH root login is disabled | high | A.8.2, A.8.5 | 5.1.20 | - | managed file |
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
`shadow`, `sshd_config`, `system_controls` and `systemd_units`. A `file` or `augeas` constraint is a literal path
outside `/home`, `/root` and `/var/lib/paddock`. No query reads the process table, sockets or browser data. A unit test
enforces these rules on the embedded SQL.

Two checks differ slightly from a literal reading of the setting: `bl_ssh_empty_passwords_disabled` also passes when
`PermitEmptyPasswords` is not set (the OpenSSH default is `no`); the other two SSH checks need the option set to `no`
and fail when any line sets another value. A device without the `openssh-server` package passes all three.
