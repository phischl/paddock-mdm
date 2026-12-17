# Production installation

How to install Paddock on two hosts with public TLS and without development shortcuts (plan M6a, plan M7b,
architecture §4.1, ADR 0016, ADR 0022). Every host runs the **operator bundle** `paddock-deploy-<version>.tar.gz`
of a release: the Compose files, their configuration, the bootstrap scripts and the entry script `./paddock`. The
images are pulled from `ghcr.io/phischl/` by tag and digest; neither `git`, `make` nor Go is needed on a host. The
development stack (`make up`, `docs/operations/local-dev.md`) is a different thing and never runs in production.

| Host | `PADDOCK_HOST` | Compose files | Runs |
| --- | --- | --- | --- |
| Control plane | `controlplane` | `compose.yaml` + `compose.prod.yaml` + `compose.backup.yaml` | Caddy, the Paddock roles, PostgreSQL, RabbitMQ, Valkey, OpenBao, RustFS (bundles, escrow, artifacts), Authentik, Fleet, pgBackRest |
| Audit domain | `audit` | `compose.audit.yaml` + `compose.audit.prod.yaml` | audit writer, audit PostgreSQL, RustFS with the WORM audit bucket |

`./paddock` picks the files from `PADDOCK_HOST` in `.env`. The audit domain has its own credentials (separation of
duties). The control plane holds only RabbitMQ's publish credential for audit events and the read-only audit database
role; it holds nothing for the audit bucket.

A single-host lab behind your own TLS proxy is a separate profile (`PADDOCK_HOST=lab`):
`docs/operations/lab-install.md` (not for production).

## 1. Host requirements

- Two Linux hosts with Docker Engine and the Compose plugin ≥ 2.24 (`!override`/`!reset` tags), `openssl`, `curl` and
  `sha256sum`. **The control-plane host must be amd64**: the Fleet image (`fleetdm/fleet`) is published for
  `linux/amd64` only, and `./paddock up` refuses another architecture there. The audit host may be amd64 or arm64
  (the Paddock images are published for both).
- Keep Docker's default seccomp and AppArmor profiles enabled (do not run the daemon with them turned off, and do not
  set `seccomp=unconfined` or `apparmor=unconfined` for a service); `docker info` lists `seccomp` and, on hosts with
  AppArmor, `apparmor` under *Security Options*. Every container runs without privilege gain
  (`no-new-privileges:true`) and drops every Linux capability (`cap_drop: [ALL]`), unless `hardening-exceptions.yaml`
  lists the service with the reason; the Paddock roles and Authentik add none, Caddy only `NET_BIND_SERVICE` for 80
  and 443, and the few images whose entrypoints need more (PostgreSQL, Valkey, MySQL, OpenBao's `IPC_LOCK`) add
  exactly the capabilities that file lists. Every service has a `pids_limit`. `./paddock check` fails the item `container hardening` when a Compose edit removes one of these
  settings, and `./paddock check --online` fails the item `containers: capabilities and security options match the
  matrix` when a running container differs from that file (section 8).
- Control plane: 4 vCPU, 16 GB RAM, 100 GB disk for 100 devices. Audit domain: 2 vCPU, 4 GB RAM, disk for 400 days
  of audit evidence (about 1 GB per 100 devices and year) plus free space for one evidence export of up to
  `PADDOCK_AUDIT_EXPORT_MAX_BYTES` (default 4 GiB) on the audit writer's temp volume (`audit-bucket.md` section 4).
  Authentik serves logins with 4 web worker processes, one core and about 250 MiB each; raise
  `PADDOCK_AUTHENTIK_WEB_WORKERS` with the cores for many simultaneous logins (`docs/operations/capacity.md`,
  "Authentik web workers").
- A **private interconnect** between the hosts (VPN such as WireGuard, or a private network), each host with a fixed
  address on it. Only these endpoints are published there, all with TLS from the internal CAs:
  - control plane → audit host: RabbitMQ `amqps` 5671 (the audit writer consumes), OpenBao 8200 (the audit writer
    signs the daily manifests);
  - audit host → control plane: PostgreSQL 5432 (the api's read-only audit view, `sslmode=verify-full`).
- The control plane is reachable from the internet on 80 (ACME HTTP-01, redirect) and 443. Nothing else is published;
  `./paddock check` refuses any other published port that is not bound to the interconnect address.
- A place for backups **outside the control-plane host**: an SMB or NFS share or an S3-compatible bucket (section 11).
- **Proxies or a CDN in front of Caddy** (optional): declare them with `PADDOCK_EDGE_TRUSTED_PROXIES` and
  `PADDOCK_EDGE_CLIENT_IP_HEADER` (`X-Forwarded-For` or `CF-Connecting-IP`), so that the allow lists, rate limits
  and audit log see the real client; without them Caddy treats its peer as the client and ignores every such header.
  Firewall the origin to the proxy's ranges. Details and the Cloudflare example: `docs/operations/ip-allowlist.md`.
  Such a proxy must pass request bodies of up to 256 MiB to `admin.` (platform uploads) and must not strip or weaken
  the security headers Caddy sets on every site (HSTS with `includeSubDomains`, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy`; architecture §4.1).
- Outbound HTTPS from the control plane (allow it in the host's firewall): `ghcr.io` and Docker Hub (images), the ACME
  CA (Caddy), Ubuntu's OSV feed `https://osv-vulnerabilities.storage.googleapis.com` (`paddock-worker`, daily;
  without it the alert `PaddockOSVStale` fires after 3 days, and `docs/operations/vulnerability-data.md` describes the
  offline import), Fleet's vulnerability feeds (`fleet`), the backup S3 endpoint, and the identity sources Authentik
  connects to. The audit host needs `ghcr.io` and Docker Hub only.

## 2. DNS

Point these names at the control-plane host's public address. Caddy requests one certificate per name from a public
ACME CA as soon as it starts.

| Name | Serves | Exposure |
| --- | --- | --- |
| `admin.<domain>` | portal and admin API | restricted by `PADDOCK_ADMIN_ALLOWED_CIDRS` and the application allow list (`docs/operations/ip-allowlist.md`) |
| `auth.<domain>` | Authentik (portal login, device logins) | internet for logins and device approvals; administrative paths restricted by `PADDOCK_ADMIN_ALLOWED_CIDRS` |
| `device.<domain>` | device API (gateway) | internet |
| `bundles.<domain>` | presigned bundle downloads, agent packages, header uploads | internet |
| `fleet.<domain>` | osquery and fleetd endpoints only | internet |

## 3. Download and verification

On **each** host, download the bundle and its signature from the GitHub release of the version
(`https://github.com/phischl/paddock-mdm/releases`), verify the keyless signature, and extract it into a directory of
its own; that directory is the installation (keep it, an upgrade takes `.env` and `.secrets/` from it):

```sh
v=<version>      # for example 1.2.0
curl -fLO https://github.com/phischl/paddock-mdm/releases/download/v$v/paddock-deploy-$v.tar.gz
curl -fLO https://github.com/phischl/paddock-mdm/releases/download/v$v/paddock-deploy-$v.tar.gz.sigstore.json
# COSIGN_IMAGE of versions.env in the repository at the release tag (tag and digest)
cosign_image=ghcr.io/sigstore/cosign/cosign:v3.1.6@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769
docker run --rm -v "$PWD:/w" -w /w "$cosign_image" verify-blob paddock-deploy-$v.tar.gz \
  --bundle paddock-deploy-$v.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/phischl/paddock-mdm/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
tar -xzf paddock-deploy-$v.tar.gz && cd paddock-deploy-$v
./paddock verify       # every shipped file matches SHA256SUMS
./paddock version
```

Take the cosign image with its digest from `deploy/compose/versions.env` (`COSIGN_IMAGE`) of the release tag on
GitHub; the line above is the one of this documentation's version. The bundle's `README.md` shows the same commands
with that image filled in and how to verify an image (`cosign verify` of the reference in `versions.env`). Run every command below inside the bundle directory, as
the operator who runs Compose. Never edit the shipped files; local settings belong in `.env`.

To pull the Paddock images from a mirror of your own, set `PADDOCK_IMAGE`, `PADDOCK_COMPILER_IMAGE`,
`PADDOCK_PGBACKREST_IMAGE` and `PADDOCK_PG_UPGRADE_IMAGE` in `.env` (tag and digest of the mirrored images); `.env` overrides `versions.env`.

## 4. Configuration and secrets

```sh
cp .env.example .env
```

Set `PADDOCK_HOST` (`controlplane` or `audit`), the domain, the ACME e-mail, `PADDOCK_INTERCONNECT_ADDR` (this host's
own interconnect address), `PADDOCK_CONTROLPLANE_ADDR`, `PADDOCK_AUDIT_ADDR` and, on the control plane, the base
directory of local backup targets (`PADDOCK_BACKUP_LOCAL_ROOT`, section 11). Keep the default project name (`PADDOCK_PROJECT`, `paddock`) unless two installations
share a host. Then:

```sh
./paddock secrets
```

It writes random secrets and this host's internal CA with its TLS certificates into `.secrets/` (directory mode 0700;
keep it so) and prints file names only, never a secret. Running it again never overwrites a file.

One file is special: `.secrets/time_ticket_ladder_key` seals the pre-signed time tickets of the dead man's switch at rest
(ADR 0065). You need not keep it for a restore; when it is missing or replaced, the compiler rebuilds the tickets within
a few rounds (see the recovery formula in `docs/operations/revocation.md`, *Time-ticket issuance stalled*). Rotate it as
`docs/operations/revocation.md`, *Rotating the time-ticket keys*, describes.

Exchange these files between the hosts over a secure channel (for example `scp` over the interconnect), then run
`./paddock secrets` again on both hosts:

| File in `.secrets/` | From | To | When |
| --- | --- | --- | --- |
| `db_paddock_audit_reader_password` | audit host | control plane (builds `db_paddock_audit_reader_url`) | now |
| `rabbitmq_audit_writer_password` | control plane | audit host | now |
| `internal-ca/ca.crt` | each host | the other host, as `internal-ca/peer-ca.crt` (public; `bundle.crt` then trusts both) | now |
| `approle/paddock-audit-writer/` (`role_id`, `secret_id`) | control plane | audit host | after section 6 |

Copy the production release public keys (`docs/operations/agent-releases.md`, "Production key") to
`.secrets/release-production/minisign.pub` and `.secrets/release-production/revoke-minisign.pub` on the control
plane and make them readable by the services (they run as uid 65532; `./paddock check` names a file they cannot
read): `chmod 644 .secrets/release-production/*.pub`. Their secret keys never come to a server.

### Rate limits and NAT sizing

The api limits requests per minute (ADR 0051 decision 3; 429 `rate_limited` with `Retry-After` above the limit):
`PADDOCK_RATELIMIT_AUTH` (default 20) sign-in requests under `/api/auth/*` per client address,
`PADDOCK_RATELIMIT_ADMIN_READ` (600) reads and `PADDOCK_RATELIMIT_ADMIN_WRITE` (120) writes per portal session or API
token, `PADDOCK_RATELIMIT_PLATFORM_UPLOAD` (10) agent artifact and package uploads per session or token, and
`PADDOCK_RATELIMIT_BUNDLES_APT` (60) per address on the bundles host's package repository (once M13c adds it). The
gateway limits devices to `PADDOCK_DEVICE_PER_IP_LIMIT` (300) requests per address; an IPv6 client counts as its
`PADDOCK_DEVICE_PER_IP_V6_PREFIX` (64) prefix, the api's per-address classes always use the /64.

The per-address limits count a NAT as one client. A sign-in takes two requests (start and callback, two more for a
step-up), so the default lets about ten administrators behind one office address sign in within the same minute.
For more, raise `PADDOCK_RATELIMIT_AUTH` in `.env` (for example 100 for fifty administrators); raise
`PADDOCK_DEVICE_PER_IP_LIMIT` when many devices share one address (a device checks in every 5 minutes and sends
events, so the default carries roughly 1000 devices per address). `0` switches a class off and
`./paddock check` fails on it (item `rate limits are on`). The limiter never applies to `/healthz`, `/readyz` or
`/metrics`; the alert `PaddockRateLimitStorm` (`docs/operations/monitoring.md`) reports sustained refusals.

### E-mail relay

Security notifications (`paddock-notifier`) go to webhooks and, with an SMTP relay of yours, to e-mail. Without a relay
leave `PADDOCK_SMTP_ENABLED=false` and `PADDOCK_SMTP_HOST` unset: organizations then create webhook destinations only.
With a relay, set on the control plane in `.env`:

| Setting | Meaning |
| --- | --- |
| `PADDOCK_SMTP_ENABLED=true` | tells the api that e-mail destinations can be created |
| `PADDOCK_SMTP_HOST` | the relay's host name |
| `PADDOCK_SMTP_PORT` | default 587 (465 with `implicit`) |
| `PADDOCK_SMTP_TLS` | `starttls` (default; refused if the relay does not offer it) or `implicit`; certificates are always verified |
| `PADDOCK_SMTP_FROM` | the sender address, required with a host |
| `PADDOCK_SMTP_USERNAME` | only for a relay with authentication; the password goes into `.secrets/smtp_password` (`chmod 644`, like every secret file) |

`./paddock secrets` creates `.secrets/smtp_password` empty; it stays empty without a username. A relay whose
certificate comes from a private CA needs a Compose override that mounts the CA file on `paddock-notifier` and sets
`PADDOCK_SMTP_CA_FILE` to its path there. Restart the notifier and the api after a change:
`./paddock up`.

Pull the images: `./paddock pull`.

## 5. Audit host

```sh
./paddock up --infra                  # audit-postgres and audit-rustfs; waits until healthy
./paddock bootstrap audit-bucket      # WORM bucket paddock-audit and the writer credential (idempotent)
```

The bucket has Object Lock with the default retention COMPLIANCE / 400 days; the command refuses an existing bucket
without Object Lock. Run the WORM gate of `docs/operations/audit-bucket.md` section 2 once. For an S3 provider other
than the bundled RustFS, follow `docs/operations/audit-bucket.md` section 1 instead.

## 6. Control plane: OpenBao

```sh
./paddock up --infra                  # infrastructure without the Paddock roles; waits until healthy (OpenBao sealed)
```

Initialize OpenBao with five custodians and PGP-encrypted shares, unseal it with three of them, configure it, and
revoke the root token, as `docs/operations/openbao.md` section 1 describes. The initialization runs where the
custodians' public keys are (`bao operator init … -pgp-keys=…` against the interconnect endpoint); without PGP
encryption (not recommended) `./paddock bao operator init -key-shares=5 -key-threshold=3` does it on the host. Then,
on the control plane:

```sh
./paddock bao operator unseal          # three custodians, one share each; prompts for the share
read -rs BAO_TOKEN && export BAO_TOKEN # the decrypted root token, typed without echo
./paddock bootstrap openbao
./paddock bao token revoke -self
unset BAO_TOKEN
```

The root token stays out of the shell history and off every command line: `./paddock` passes it to the container
by name only.

`./paddock bootstrap openbao` creates the transit keys, the session secret, the policies and the AppRoles and writes
every AppRole's `role_id` and `secret_id` to `.secrets/approle/<role>/`. Copy `.secrets/approle/paddock-audit-writer/`
to the audit host (section 4). OpenBao starts sealed after every restart; three custodians unseal it
(`docs/operations/openbao.md` section 2).

Optionally, a platform administrator can accept automatic unseal in the portal and the host operator then enables the
unsealer with `./paddock auto-unseal enable` (`docs/operations/openbao.md` section 6). **On a production host this is
a residual risk**: whoever controls the host or a copy of its disk can unseal OpenBao and use every key. Record RR-43
(`docs/compliance/residual-risks.md`) in your ISMS before you enable it; `./paddock check` warns on every run while it
is on.

## 7. Control plane: buckets and Fleet

```sh
./paddock bootstrap buckets           # paddock-bundles, paddock-agent-artifacts, paddock-escrow and their users
./paddock bootstrap fleet             # Fleet's admin, the API-only user paddock (.secrets/fleet_api_token), enroll secret
```

Both are idempotent. Fleet's UI is never published; `docs/operations/fleet.md` describes access through an SSH
tunnel.

## 8. Check and start

```sh
./paddock check                       # control plane: every item PASS, else fix and repeat
./paddock check --online              # after up: the running containers; audit host: the audit bucket's Object Lock
./paddock up                          # control plane first, then the audit host; starts the roles and Prometheus
./paddock ps
```

`./paddock check` runs `paddock-server prod-check` from the server image of `versions.env` over this host's rendered
configuration. It prints one PASS/FAIL line per item and exits 1 on any FAIL. It refuses: `compose.dev.yaml` in the
configuration; `PADDOCK_ENV` other than `production`; development-only variables (`PADDOCK_STEPUP_WINDOW`,
`PADDOCK_STEPUP_MAX_AUTH_AGE`, `PADDOCK_STALENESS_UNIT`, `PADDOCK_RETENTION_UNIT`, `PADDOCK_REAPER_THRESHOLD`, `PADDOCK_OSV_SYNC_INTERVAL`,
`PADDOCK_OUTBOUND_DEV_ALLOW_PRIVATE`, `PADDOCK_TEST_*`) and `PADDOCK_SMTP_TLS=none`; `PADDOCK_SMTP_ENABLED` that does
not match whether `PADDOCK_SMTP_HOST` is set, an unknown `PADDOCK_SMTP_TLS` or a relay without `PADDOCK_SMTP_FROM`
(item `notifications: SMTP presence flag matches the relay`); a retention round interval (`PADDOCK_RETENTION_INTERVAL`)
below 1 minute, above 24 hours, or unparsable;
`PADDOCK_REVOCATION_ENABLED=true` without `PADDOCK_REVOCATION_ACCEPTED=yes`; a secret file that is
missing, empty (except `smtp_password` without `PADDOCK_SMTP_USERNAME`) or readable by every user of the host
(symbolic links resolved; `.secrets/` must stay 0700); a path
below `/run/secrets/` that a service names (in a variable or as the `sslrootcert` of a DSN) without mounting that
secret; 80/443 published by any service but Caddy, or another published port that is not bound to
`PADDOCK_INTERCONNECT_ADDR`; a link between the hosts without TLS; `tls internal` in the Caddyfile or no ACME e-mail;
`caddy/guards.caddy` and `caddy/entrypoint.sh` not mounted next to the Caddyfile, or a Caddyfile that sets
`trusted_proxies` itself; an edge client address configuration that is not consistent (a `/0` trusted proxy, a header
without proxies or proxies without a header, an unknown header name, item `edge client address`); a `/0` in a role's
`PADDOCK_TRUSTED_PROXY_CIDRS`, or one that trusts any peer but Caddy's address on network `edge` (item `trusted
proxies: caddy's address only`); Caddy on another network than `edge` or without its fixed address, a datastore on
`edge`, Fleet, Caddy or Authentik on `data` (items `networks: …`, ADR 0051); `private_ranges` in
`PADDOCK_INTERNAL_CIDRS`; RabbitMQ's management API not bound to loopback or port 15672 published; a Paddock role or Caddy that keeps capabilities (beyond Caddy's `NET_BIND_SERVICE`)
or may gain privileges, or a service without `pids_limit` (item `container hardening`);
a service whose container log is not rotated (log driver other than `json-file` or no `max-size`, item
`container logs are rotated`);
`PADDOCK_IP_ALLOWLIST_BYPASS=true` on the api (item `ip allow list bypass is off`);
a `PADDOCK_RATELIMIT_*` of `0` or below (item `rate limits are on`);
on the control plane, a `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` that is missing, not a number, below 400 days or below
`PADDOCK_AUDIT_RETENTION_DAYS`, with which the worker does not start (item `audit index retention of the retention
round`);
a `PADDOCK_AUTHENTIK_WEB_WORKERS` that is not an integer of at least 1 (item `authentik web workers`);
the development release key (its secret key next to the public key); on the audit host with `--online`, an
audit bucket without Object Lock COMPLIANCE of at least 400 days; and, with `--online` on every host, a running
container of the project whose capabilities (`CapAdd`, `CapDrop`), security options (`no-new-privileges`, an
unconfined seccomp or AppArmor profile), privileged mode, host PID or IPC namespace, pids or memory limit differ from
the matrix of `hardening-exceptions.yaml` (item `containers: capabilities and security options match the matrix`;
it warns "not checked" while no container of the project runs).
On a host with backups (control plane, lab with `PADDOCK_LAB_BACKUP=yes`) it also warns, without failing, while the
bundle directory holds `.bundle-seq.replaced.*` directories that an upgrade again after a rollback kept aside (item
`upgrade: no leftover bundle-seq directories`; it lists each path and the `sudo rm -rf` command,
`docs/operations/upgrade.md`, *Bundle sequence after a rollback*).

Portal sessions are kept in Valkey: while Valkey is unreachable the portal answers 503 `session_store_unavailable`
(devices and API tokens are not affected), and after Valkey is back every session continues. Signing out ends the
session on the server. A platform administrator ends every portal session at once under *Platform* → *Sessions*
(with a step-up), or on the control plane with
`./paddock compose run --rm --no-deps paddock-worker admin end-sessions` when the portal is not usable. Both also end
the Authentik browser sessions of every portal user (platform administrators and organization role members), so a
stolen browser session cannot sign in again without password and authenticator; device logins and API tokens are not
affected. When Authentik cannot be reached, or does not answer within 80 seconds, both fail with
`upstream_unavailable` after the portal sessions have ended (the CLI command exits with an error); this is expected while
Authentik is down. Run the action again once Authentik is back, so that the identity provider's sessions end too.

**Logs.** Every service writes its log to standard output, which Docker keeps per container: the Paddock roles log
structured lines (`slog`) with usernames, hostnames and organization and device identifiers in the messages but never
secrets, and Caddy's access log holds the client address of every request. The Compose files rotate these logs with
the `json-file` driver at 50 MB per file and 10 files per container (anchor `x-paddock-logging`), so each container
keeps at most about 500 MB and the oldest lines are deleted as new ones arrive (retention schedule of ADR 0032).
`./paddock check` fails a service without this rotation. Shipping the logs to a central log system (journald, syslog,
Loki or a SIEM) is the operator's choice and not part of Paddock; keep its retention no longer than the purpose needs.

**AI assistants (MCP).** Authentik applies the blueprint `paddock-mcp.yaml` at its start, like the portal and step-up
blueprints: the public OIDC provider and application `paddock-mcp` (device authorization grant, the portal's login
flow, the device providers' MFA authorization flow, 30-minute access and 8-hour refresh tokens) for
`paddockctl mcp login`. `compose.prod.yaml` sets `PADDOCK_OIDC_MCP_ISSUER` of `paddock-api` to
`https://auth.<domain>/application/o/paddock-mcp/`, like the portal's issuer (no port); set it to an empty value to
switch the MCP login off
(`/api/auth/mcp/*` then answers 404). `PADDOCK_OIDC_MCP_CLIENT_ID` defaults to `paddock-mcp`. The provider is a public
client, so there is no new secret. The MCP stays off in every organization and on the platform until an administrator
saves a policy: `docs/operations/mcp.md`.

## 9. First platform administrator, first organization, first device

1. Sign in to `https://auth.<domain>/if/admin/` as `akadmin` with the password of
   `.secrets/authentik_bootstrap_password`. Create the platform administrator's user without a password and without
   an authenticator, add it to the group `paddock.platform.admins`, then run
   `./paddock compose run --rm --no-deps paddock-worker admin enrolment-link --username <name>` and hand the printed
   link over: with it the administrator sets the password and the passkey (step-up requires one). Then deactivate
   `akadmin` or give it a new password held by the custodians.
2. Sign in to `https://admin.<domain>` as the platform administrator (every sign-in asks for the second factor) and
   create the first organization (*Platform* → *Organizations*) **with the domains of its users** (the create dialog
   takes them; *Domains* in the list changes them). Without a domain the organization's devices get no login
   management and no managed local administrator. Connect its identity source (`docs/operations/identity-sources.md`)
   and make its first administrator a member of `paddock.<slug>.admins`. An organization's administrators, operators
   and auditors come from one of two places: the organization's identity source, or Paddock itself (an organization
   administrator creates the account in the portal under *Users*, then adds it to a role group). An account created
   by hand in Authentik is not one of them; the only exception is the host command below. The sign-in never sets up a
   second factor for an administrator (a member of `paddock.platform.admins` or of an organization's `.admins`,
   `.operators` or `.auditors` group) and denies one without a passkey (ADR 0053): give the new administrator a
   one-time sign-in setup link, valid 24 hours, with which they enrol a passkey and, for an account Paddock created,
   set their password if they have none (an account from the identity source never gets a password in Paddock's
   identity provider). An organization administrator creates it on the user's page in the portal (*Users* → the user
   → *Create sign-in setup link*, with a step-up; the link is shown once). The operator creates it on the
   control-plane host: `./paddock compose run --rm --no-deps paddock-worker admin enrolment-link --username <name>`
   prints the link once for a direct member of `paddock.platform.admins` or of exactly one organization's `.admins`,
   `.operators` or `.auditors` group, refuses every other account, and is audited as
   `platform.enrolment_link_created`. An account in role groups of several organizations, or in several role groups
   of one organization, is refused like at the portal sign-in: remove the extra group memberships first. Its link also sets the password of an account created by hand in Authentik that
   has none, but not of an account connected to an upstream identity source (SCIM included), and the command says so.
   Use it for an organization's first administrator, before anyone of the organization can create links in the
   portal, and for any administrator account that was created by hand in Authentik. Do not use Authentik's own
   *Create recovery link* for administrators: its link never sets a password for an account created by hand. A new
   link ends every older one: after giving a user a portal role, create a fresh link and hand only that one over,
   unless they have already used theirs. Device users still set up their second factor at their first device sign-in.
3. One identity may be a member of `paddock.platform.admins` and of one organization's role group: it signs in to
   the organization and switches to platform administration from the user menu (a new sign-in that ends the
   current session; privileged actions then need a new step-up). An identity with role groups of several
   organizations is refused.
4. Publish the first agent release (section 10).
5. As the organization administrator, **set the break-glass accounts first** (*Login & privileges*: the existing
   local administrator accounts of the devices, `docs/operations/device-login.md`, *Break-glass accounts and sudo*).
   Then create an enrollment token and install the first device with the autoinstall
   (`docs/operations/autoinstall.md`) or the packages under `https://bundles.<domain>/packages/`.
6. Set the IP allow list (optional, recommended): as the platform administrator open *Platform* → *IP allow list*,
   add your own address with *Use my address* first (the server refuses a first entry that would lock you out), then
   the office and VPN ranges. From then on the portal and the admin API are reachable from those ranges only, with
   sessions and API tokens alike. The edge list `PADDOCK_ADMIN_ALLOWED_CIDRS` in `.env` is the second, static layer;
   the runbook for a lockout is in `docs/operations/ip-allowlist.md`.

## 10. First agent release

**Import from GitHub (first option).** When the control plane reaches GitHub (directly or through `HTTPS_PROXY`), a
platform administrator imports the latest release in the portal: *Agent releases*, check for a new release, import
it with a step-up. The api downloads the signed files of the official repository, verifies every signature with the
release public key and publishes the release; `paddock-revoke` is never imported this way and is uploaded after the
offline signing as below. Configuration, bounds and what is imported: `docs/operations/agent-releases.md` "Import from
GitHub". Air-gapped installations set `PADDOCK_AGENT_RELEASE_SOURCE_REPO=off` in `.env` and use the host command.

**Host command (fallback).** The agent binaries and packages are not part of the bundle: the release workflow signs `paddockd` and the
`paddock-agent` and `paddock-supervisor` packages and attaches them with their `.minisig` files to the GitHub release;
`paddock-revoke` is attached `-unsigned` and signed offline by the revocation key holders, fleetd is built and signed
by the release manager (`docs/operations/agent-releases.md`). Put them on the control plane in this layout (the
signature covers the content, not the file name, so `paddockd_<version>_linux_amd64` becomes `amd64/paddockd`) and
publish them:

```
<dir>/amd64/paddockd  <dir>/amd64/paddockd.minisig          (and arm64/ when released)
<dir>/paddock-agent_<version>_amd64.deb  (+ .minisig)      paddock-supervisor_…, paddock-revoke_… likewise
<dir>/fleet-osquery_<fleetd version>_amd64.deb  (+ .minisig)
```

```sh
./paddock agent-release <version> <dir>
```

`<dir>` and its files must be readable by the `paddock-api` service (uid 65532): `chmod -R a+rX <dir>`; the command
refuses a directory it cannot read and names the files. It verifies every signature with the release public keys of
`.secrets/release-production/` before anything is stored, uploads the files, publishes the release and prints it as JSON; the release then shows on the portal's
*Agent releases* page, where its staged rollout starts.

**Starting the rollout.** A platform administrator starts the staged rollout on the release page of the portal. The
host operator can start, halt and resume it on the control plane instead, without a portal account:

```sh
./paddock agent-rollout <version> [--waves 1,10,50,100] [--min-wave-minutes N] [--failure-threshold-percent P] [--failure-threshold-min M]
./paddock agent-rollout-halt <version>
./paddock agent-rollout-resume <version>
```

A small fleet, such as a one-device lab, starts with `--waves 100` or a short list: the first waves of the default
list may contain none of its devices. All three print the rollout as JSON and refuse with the API's problem codes; they skip the portal's second factor, so
shell access to this host decides who may roll out agents (`docs/operations/agent-releases.md` "From the
control-plane host", residual risk RR-90).

## 11. Backups

The control plane's configuration includes `compose.backup.yaml`: pgBackRest for both PostgreSQL databases, OpenBao
snapshots, Fleet dumps and the escrowed LUKS headers, all encrypted with one key, into the local volume `backup-repo`
and from there to the backup targets. Targets, key and schedule are set in the portal; no backup credentials go into
`.env` or `.secrets/`. `docs/operations/backup.md` describes the whole story, `docs/operations/restore.md` the
recovery. After the first start (section 9):

1. Before section 8, create `PADDOCK_BACKUP_LOCAL_ROOT` (default `/srv/paddock-backup`) owned by root and not writable
   by group or others if you want local targets; `./paddock check` verifies it.
2. **Confirm the backup key.** Until a platform administrator has confirmed a key, nothing is backed up and the alert
   `PaddockBackupKeyUnconfirmed` fires after an hour. A fresh installation starts without a key: in the portal under
   *Platform* → *Backup* → *Key*, generate one, which Paddock shows exactly once, and confirm it by typing the characters
   at the six positions shown. Store a copy **outside this host**, with the OpenBao custodians; Paddock keeps no copy on
   the host, and without the key no backup can be read.
3. **Add at least one target outside this host** under *Backup* → *Targets*: an S3-compatible bucket needs nothing more;
   a local, SMB or NFS target needs the host step `./paddock backup-target apply` and `./paddock up`
   (`docs/operations/backup.md`, "Targets"). The first copy of a large set takes several rounds.
4. Check that *Overview* shows the key confirmed, a successful run per kind and the target mounted (or
   `./paddock backup status`), and that `./paddock compose run --rm --no-deps pgbackrest info` lists a full backup.
5. Keep with the key a copy of `.secrets/` and `.env` and, for an S3 target, the file of
   `./paddock backup-target export <name> <file>`: a restore onto a rebuilt host needs them
   (`docs/operations/restore.md`, "Scenario 1: fresh installation"). The quarterly restore drill is in the same document.

## 12. Upgrade

Upgrades extract the new bundle next to the running one and take over its `.env` and `.secrets/`:
`docs/operations/upgrade.md`. Agent releases are separate: `docs/operations/agent-releases.md`.

**Release 0.1.0-alpha.4 and later: second factor on every sign-in.** After this upgrade every Authentik sign-in — the portal, Authentik's own user and admin interfaces (`akadmin` included) and
the device approval page — asks for a second factor and enrols one when missing.

**Release with the managed-file path tiers, server-side sessions and WebAuthn-only step-up (ADR 0034).** Four steps,
in this order:

1. **Every administrator needs a browser or device with a WebAuthn authenticator** (security key, or a platform
   authenticator such as Windows Hello, Touch ID, Android, or a phone through the browser's QR code); the portal asks
   for the enrolment at the first sign-in, after the TOTP code (or one of the account's recovery codes) when the administrator has TOTP only; keep administrators' recovery codes in custody (RR-62). The step-up
   accepts WebAuthn only; a TOTP authenticator stays usable for Authentik's own interfaces and the device login
   (`docs/operations/step-up.md`, residual risk RR-62). An administrator who reaches the portal through an existing
   Authentik session is not asked to enrol: sign out of Authentik and sign in once through the portal's own sign-in.
2. **Agents first, then the server.** From this release on the server no longer ships managed files on denied paths.
   An agent of this release keeps such a file on the device unchanged and stops tracking it (`left_denied_file`); an
   agent older than this release deletes every unchanged file that leaves its bundle, so it would delete those files
   at its next check-in after the server upgrade, without any operator action. Before you upgrade the control plane,
   upload the agent release of the new version to the running server and roll it out to every device
   (`docs/operations/agent-releases.md`); upgrade the server only when no device runs an older agent. A device that is
   offline during the rollout and returns after the server upgrade with an older agent loses its unchanged files on
   denied paths (residual risk RR-36).
3. **Upgrade the server; every administrator signs in again.** Portal sessions now also live in Valkey, and the
   session cookies of earlier versions are no longer accepted. While Valkey is unreachable the portal answers 503
   `session_store_unavailable`; devices and API tokens are not affected (residual risk RR-35).
4. **Run the security review once** on the control plane:

   ```sh
   ./paddock compose run --rm --no-deps paddock-worker admin security-review
   ```

   It prints one line per organization (`<slug>: root_grants=<n> sensitive_files=<n> denied_files=<n>`) and records
   `organization.security_review_required` in every organization with something to review. Organization
   administrators then open the banner on the overview (`/security-review`): they confirm existing root grants and
   files on sensitive paths with a step-up, and delete the definitions on denied paths they no longer need. Root
   grants and files on sensitive paths keep working while they await review. Files on denied paths are no longer
   shipped; they stay on the devices unchanged only on agents of this release or newer (step 2). Operators manage
   files without a step-up only below the organization's operator roots, which are empty after the upgrade; an
   organization administrator sets them in the portal under *Configuration* → *Operator roots* (residual risk RR-37).

**Release with the MCP (ADR 0044).** Nothing to do before the upgrade: Authentik applies the new blueprint
`paddock-mcp.yaml` at its first start after the upgrade, and the MCP stays off until an administrator saves an MCP
policy (`docs/operations/mcp.md`). Record RR-85 to RR-89 before you enable it.

## 13. Residual risks you must record in your ISMS

Paddock leaves risks that only your organization can accept, mitigate or transfer, for example the young WORM
implementation of the bundled RustFS (ADR 0017) and the custody of the OpenBao unseal shares. Record each risk of
`docs/compliance/residual-risks.md` in your ISMS's risk register with an owner and a decision. Among them: the step-up
factor depends on the login event Authentik keeps for the session (RR-38), and the portal sign-in needs a WebAuthn
authenticator (RR-62).

## Appendix: installing from source

Without a published release (for example to test a branch), build the images and a local bundle on a machine with
the repository, Docker and Go, then copy the bundle to the hosts. Once any agent release is published, a device that
runs such a locally built `paddockd` raises `device.tamper_agent_binary_changed`.

```sh
make image image-compiler image-pgbackrest image-pg-upgrade
# paddock-server:dev, paddock-compiler:dev, paddock-pgbackrest:dev, paddock-pg-upgrade:dev
make bundle                                     # dist/bundle/paddock-deploy-0.0.0-local.tar.gz (RELEASE_VERSION=… names it)
```

Load the four images on the hosts (`docker save … | ssh <host> docker load`, or push them to your registry and set
the image variables in `.env`) and follow the sections above with the local bundle. A local bundle references the
images by tag only, without digests, and carries no signature: `./paddock verify` checks the files, nothing checks
their origin.
