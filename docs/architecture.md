# Paddock – Technical Architecture

Status: **Proposed** · Version 1.7 · 2026-10-04 · Basis: `docs/reqirements/00_concept_v1.md` (Product Concept v1)

This document turns the product concept into a technical architecture. It answers the delegated
decisions A1–A14 (or states why one stays open), fixes the technology stack, and defines the
contracts every component must honour. Directional decisions are recorded as ADRs in `docs/adr/`;
this document is the overview that ties them together.

Binding language: **MUST** / **MUST NOT** are requirements, **SHOULD** is a recommendation that
needs a documented reason to deviate, **MAY** is a genuine degree of freedom.

---

## Contents

1. [Decisions at a glance](#1-decisions-at-a-glance)
2. [Requirements consolidation](#2-requirements-consolidation)
3. [System context and building blocks](#3-system-context-and-building-blocks)
4. [Deployment topology](#4-deployment-topology)
5. [Organization isolation](#5-organization-isolation)
6. [Device identity and the agent–server protocol](#6-device-identity-and-the-agentserver-protocol)
7. [State compilation and bundle delivery](#7-state-compilation-and-bundle-delivery)
8. [Asynchronous ingest](#8-asynchronous-ingest)
9. [Identity, users, and login](#9-identity-users-and-login)
10. [Permission profiles and sudo](#10-permission-profiles-and-sudo)
11. [The agent](#11-the-agent)
12. [Device controls](#12-device-controls)
13. [Key management](#13-key-management-a3)
14. [Audit pipeline](#14-audit-pipeline)
15. [Fleet and osquery integration](#15-fleet-and-osquery-integration-a10)
16. [Data model](#16-data-model)
17. [APIs](#17-apis)
18. [Portal and internationalization](#18-portal-and-internationalization)
19. [Observability](#19-observability-a12)
20. [Backup and restore](#20-backup-and-restore-a11)
21. [Version compatibility](#21-version-compatibility-a7)
22. [Test strategy](#22-test-strategy)
23. [Repository layout](#23-repository-layout)
24. [Milestones](#24-milestones)
25. [Open points and risks](#25-open-points-and-risks)

---

## 1. Decisions at a glance

| Topic | Decision | ADR |
| --- | --- | --- |
| Server language | Go (same toolchain as agent, CLI, shared protocol packages) | [0001](adr/0001-go-for-server-agent-and-cli.md) |
| Persistence and org isolation | PostgreSQL 18, isolation by Row-Level Security set in one repository layer. The upgrade path to PostgreSQL 19 is proposed for 0.1.0-alpha.13 (ADR 0064, Proposed, `docs/adr/0064-postgresql-19-major-upgrade.md`); until it is accepted and built, 18 is the supported version. | [0002](adr/0002-postgresql-with-row-level-security.md) |
| Queue and async processing (A8) | RabbitMQ (quorum queues, no plugins) for ingest and internal events; Valkey for the gateway's hot read path, nonces and locks. Both map 1:1 to managed AWS services (Amazon MQ for RabbitMQ, ElastiCache for Valkey) | [0003](adr/0003-rabbitmq-and-valkey.md) |
| Agent–server protocol and identity (A5, A6) | HTTPS on 443, per-request signatures with a device key (TPM-bound where available), end-to-end signed payloads | [0004](adr/0004-device-identity-and-protocol.md) |
| State compilation (A9) | Event-driven compiler, DSSE-signed per-device bundles in object storage, served through short-lived presigned URLs | [0005](adr/0005-state-compilation-and-bundle-format.md) |
| Key management (A3) | OpenBao Transit, one key and one access policy per purpose; agent release key in the protected CI environment `release` (offline backup copy with the custodians), revocation release key offline | [0006](adr/0006-key-management-with-openbao.md) |
| Authentik mapping (A1) | One shared Authentik instance; one application and group tree per Paddock organization; lock by policy group | [0007](adr/0007-authentik-organization-mapping.md) |
| sudo ownership (A13) | Paddock alone; Himmelblau never grants sudo; sudo-granting local groups are reconciled | [0008](adr/0008-sudo-ownership.md) |
| Fleet depth (A10) | Fleet behind an `inventory` port; Paddock owns its own normalized model | [0009](adr/0009-fleet-integration-depth.md) |
| Audit storage | Outbox → RabbitMQ → PostgreSQL audit index (separate DB) + WORM object storage with signed daily hash chain | [0010](adr/0010-audit-pipeline.md) |
| Configuration source of truth | PostgreSQL with versioned change sets; declarative YAML API used by portal and `paddockctl`; optional Git export *(not scheduled)* | [0011](adr/0011-configuration-source-of-truth.md) |
| Apply engine on device | Native Go reconcilers for a fixed resource set; `playbook` resource *(not scheduled; ADR 0012 keeps the option)* | [0012](adr/0012-agent-apply-engine.md) |
| Version compatibility (A7) | Protocol `/v1`, bundle schema versions, support window N-2 minor / 6 months | [0013](adr/0013-version-compatibility.md) |
| Mass-revocation protection (A4) | Revocation issuer as separate role; approvals carry Authentik step-up ID tokens; hard rate limits | [0014](adr/0014-mass-revocation-protection.md) |
| Portal | Vue 3 + TypeScript SPA (Vuetify), BFF cookie session, ICU messages via FormatJS | [0015](adr/0015-portal-frontend.md) |
| Lists and confirmations | One list contract (page, page size, sort, search, filters) for every list; modals instead of browser dialogs | [0018](adr/0018-list-and-dialog-conventions.md) |
| Administrative perimeter | IP allow list at the edge and in the api, managed by platform admins; client address derived once by Caddy from configurable trusted proxies | [0021](adr/0021-ip-allowlist.md) |
| Portal design system | Tokens for a light and a dark theme, self-hosted OFL fonts, vendored ISC icons, command palette without destructive shortcuts | [0023](adr/0023-portal-design-system.md) |
| Backup (A11), Observability (A12), Deployment | pgBackRest + OpenBao snapshots; OpenTelemetry + Prometheus; Docker Compose in v1, Kubernetes-ready | [0016](adr/0016-operations-backup-observability-deployment.md) |
| Agent update: failed rollback | A flip back that fails is the outcome `rollback_failed` (audit `device.agent_rollback_failed`, counted as a failure), stays pending and is retried with bounded back-off; no downgrade through the update channel; attention kind `agent_rollback_pending` | [0024](adr/0024-failed-rollback-outcome.md) |
| Secret scan coverage | Pull request scans open archives one level deep (renamed to names gitleaks identifies); the extension renames of this ADR are replaced by 0026 | [0025](adr/0025-secret-scan-coverage.md) |
| Secret scan configuration | Both scans run with the default rules extracted from the pinned gitleaks image, without its global path allowlist (pinned size and sha256), extended by the repository's `.gitleaks.toml`; lock files are the repository's own allowlist; no periodic blob scan of `main`, branch protection closes that gap | [0026](adr/0026-secret-scan-generated-config.md) |
| Secret scan: `AND` allowlists | An allowlist with `condition = "AND"` and `paths` must carry `targetRules`: gitleaks' directory scan skips a file by path alone before reading it (upstream #2227), rule-targeted allowlists are evaluated with full `AND` semantics in both modes | [0027](adr/0027-secret-scan-and-allowlists-rule-targeted.md) |
| User lock on the device (F2) | Two paths: Authentik for online logins, agent blocks locally at the next check-in (event-triggered on network-up and resume) and locks active sessions | – (§9.5) |
| Object storage product | RustFS (accepted), S3 API with Object Lock only; gated by the WORM acceptance test | [0017](adr/0017-object-storage-product.md) |
| Device-group scope for profiles | Profile assignments may be limited to a device group | [0008](adr/0008-sudo-ownership.md) |
| Himmelblau (A2) | Stays open until the PoC gate passes. Fallback SSSD is designed for | – |
| Boot PIN / login PIN (A14) | Stays open until the UX test. Both are supported technically; offered per organization | – |

---

## 2. Requirements consolidation

### 2.1 Findings in the concept

The concept is consistent in its direction. The following points are contradictions, gaps or
ambiguities that this architecture resolves; the chosen resolution is binding unless the product
owner objects.

| # | Finding | Resolution |
| --- | --- | --- |
| K1 | The architecture diagram says devices authenticate against the identity service (Authentik). Two different identities are involved: the *user* logging in at the device and the *device* talking to the control plane. | **Confirmed by the product owner:** user logins at the device go through Himmelblau against **Authentik**, which already provides MFA flows and brokering to upstream IdPs. The **device itself** (agent) authenticates against **Paddock** with its own device key and exchanges all other data and configuration with Paddock only (§6). ADR 0004. |
| K2 | F5 says revocation takes effect "no later than the device's next contact"; stage 1 (lock the user) takes effect only "after the offline window". | **Decided by the product owner:** a user lock also takes effect **on the device at its next contact**, independent of Authentik and of the offline window: the agent blocks the user locally and sends active sessions to the lock screen (§9.5). Keyslot erasure (stage 2) likewise starts at the next contact. The concept's "Lock propagation" table is superseded by §9.5. |
| K3 | C3 excludes Arch Linux from v1; the environment section and patch management still mention Arch VMs and `pacman.conf`. | v1 builds and tests **Ubuntu LTS only**. The resource model keeps a `distro` abstraction so pacman can follow; no Arch code in v1. |
| K4 | The dead man's switch period must be "at least the offline login window" (F3), but the offline window is owned by Himmelblau. | The portal derives the minimum from the Himmelblau offline setting it ships in the bundle (`dms.period_days ≥ ceil(offline_window)` + 1 day). |
| K5 | "Everything as code / the portal writes through the same path" vs. a database-backed portal. | Decided by the product owner: **database is primary**; portal and `paddockctl apply` use the same declarative API; Git is an optional export. ADR 0011. |
| K6 | "Lock propagation" heading appears twice in the concept. | Editorial; no architectural impact. |
| K7 | "Devices fetch only deltas or changed bundles" (A9). | Bundles are small (target < 256 KiB). Devices fetch **changed bundles only**, never deltas. Delta encoding is a non-goal for v1. |
| K8 | The managed local administrator password confirmation and the revocation confirmation both look like synchronous writes, which principle 3 forbids. | Both go through the queue; the agent learns the outcome through a **read** endpoint (§12.2, §12.3). |
| K9 | *(Confirmed by PoC M1, C7.)* TPM2+PIN with `systemd-cryptenroll` requires a systemd-capable initramfs. Ubuntu 24.04 uses `initramfs-tools`, which does not support TPM2 unlock through `systemd-cryptenroll`; newer Ubuntu releases ship `dracut`. | Primary target is **Ubuntu 26.04 LTS** (dracut). Ubuntu 24.04 is supported only with dracut installed by the Paddock autoinstall. Verified in the PoC (§25). |
| K11 | The concept's repository layout lists `ansible/roles/`. | **Confirmed:** the product repository contains no operator configuration; at most examples under `examples/` (§23). |
| K10 | Shared devices are open, but device-to-person assignment drives login allow lists, audit attribution and revocation. | Every device has a **login assignment** (users and/or groups). Default at enrollment: the enrolling user only. Shared devices get a group assignment. §9.4. |
| K12 | The concept lists a log shipper among the watched units and protected areas (layer 3, protected area 3). | **Dropped (M8b):** Paddock ships no device log shipper; continuous shipping of device logs is out of scope (roadmap *Won't*). Protected area 3 is the agent, the supervisor, `paddock-revoke`, fleetd and the update timer. |

### 2.2 Consolidated requirements with acceptance criteria

The concept's IDs are kept. Each criterion names the role that must be able to observe the result.

| ID | Acceptance criterion (Given / When / Then) | Observed by |
| --- | --- | --- |
| F1 | Given a device with applied bundle *n*, when a protected or managed file is changed locally, then within one check-in interval the agent restores the desired state and a `config.drift_corrected` event appears in the device's audit trail. A second apply run changes nothing. | Org admin in portal |
| F2 | Given an active user, when an admin locks the user, then (a) the next online login of that user on any device of the organization fails through Authentik, and (b) every device on which the user may log in blocks the user locally at its next check-in (≤ 6 min with jitter, immediately after network-up or resume): active sessions of the user go to the lock screen and cannot be unlocked, new logins — including offline logins with cached credentials — are refused. Unlock reverses (b) at the next check-in. The portal shows per device whether the lock is applied (`user.lock.applied` event). | User at device; org admin |
| F3 | Given a user who logged in online once, when the device is offline, then the user can log in as Himmelblau's offline mechanism permits with the settings Paddock shipped. | User at device |
| F4 | Given an enrolled device, when Fleet has processed its inventory, then the portal lists installed packages and matching CVEs with severity per device and per package. | Org admin |
| F5 | Given a Lock or Destroy command, when the device next checks in, then keyslots are erased, the confirmation is stored before the reboot, and the portal shows `revocation.confirmed`; a device that never returns is shown as `revocation.pending` with the elapsed time. | Org admin, auditor |
| F6 | Given an organization update policy, then security updates are installed daily and regular updates per schedule; a hold prevents the package from being upgraded on all devices after their next sync; an immediate install executes within one check-in interval. The portal shows per device the last update run and its result. | Org admin |
| F7 | Every privileged action from portal, API, CLI, identity and agent produces exactly one audit event in the WORM store, including failed actions. | Auditor |
| F8 | Only users with a Paddock admin role can sign in to the portal; all others are denied with no data shown. | Any user |
| F9 | Changes to protected areas (§11.6) produce a tamper event within one check-in interval after the device is online. | Org admin, auditor |
| F10 | A request for any resource of another organization returns 404 on every API path. | Automated test; org admin |
| F11 | The portal shows each user's effective profile with its derivation; the device receives a `sudoers.d` file that passes `visudo -c` and grants exactly the effective rights. | Org admin; user at device (`sudo -l`) |
| F12 | The portal shows last contact per device; crossing warning or critical threshold creates an alert and an audit event. | Org admin |
| F13 | Synced users and groups are visibly marked and their upstream-owned attributes are read-only in portal and API (API returns 409 `attribute_owned_upstream`). | Org admin |
| F14 | With the switch enabled, a device without authenticated contact for the configured period warns the logged-in user at the configured lead times and then locks; with it disabled, nothing happens. | User at device; org admin |
| F15 | Suspend and unsuspend take effect within one check-in interval; directory-user sessions are terminated; the managed local admin can still log in. | User at device; operator with device in hand |
| F16 | Every device has the managed local admin account; rotation never leaves an unknown password; every reveal requires step-up and is audited. | Org admin; auditor |
| F17 | Devices check in every 300 s ± 20 % jitter; on failure with exponential back-off up to 30 min. | Platform operator (metrics) |

### 2.3 Non-functional requirements added

| ID | Requirement |
| --- | --- |
| N1 | **Check-in cost:** one authenticated request per device per interval in steady state; p99 latency < 200 ms at 1 000 check-ins/s per gateway node. |
| N2 | **Ingest:** at-least-once, idempotent consumers; sustains 5 000 events/s with 3 worker replicas (reference load test). |
| N3 | **Availability:** control plane target 99.5 % monthly; devices are unaffected by outages (C2). |
| N4 | **Security:** all external traffic TLS 1.3 (1.2 allowed for device gateway behind legacy proxies); no plaintext signing or escrow key on any application node. |
| N5 | **Privacy:** the negative list of the concept (no commands, processes, network connections, …) is enforced by schema: ingest rejects unknown event types (amendment 2026-11-11: from 0.1.0-alpha.10 an event of an unknown type is skipped with its data dropped at the gateway and the batch accepted, ADR 0024; nothing of an unknown type is stored). |
| N6 | **Localization:** no user-visible string in the portal is hard-coded; CI fails on missing English keys. |

> **Amendment 2026-11-14 (plan M19 D1):** N2 reads "5 000 events/s with one worker and two ingest workers
> (`PADDOCK_WORKER_INGEST_REPLICAS=2`, `PADDOCK_WORKER_MODE=ingest`) at `PADDOCK_PG_MAX_CONNECTIONS=150`". Three full worker
> replicas do not fit PostgreSQL's connection budget (`docs/operations/capacity.md`); every restore starts the
> database with at least the `max_connections` of the restored backup.

---

## 3. System context and building blocks

### 3.1 Context

```mermaid
flowchart LR
  admin([Org administrator])
  auditor([Auditor])
  user([Device user])
  op([Platform operator])

  subgraph CP[Paddock control plane]
    paddock[paddock-server]
    authentik[Authentik]
    fleet[Fleet]
  end

  subgraph DEV[Managed Linux device]
    agent[paddock-agent]
    himmel[Himmelblau]
    fleetd[fleetd / osquery]
  end

  upstream[(Upstream IdP<br/>e.g. Entra ID)]
  vulndb[(Vulnerability feeds<br/>NVD, Ubuntu OVAL)]
  git[("Optional Git remote<br/>config export (not scheduled)")]
  siem[("Optional SIEM<br/>(cursor feed M9, syslog push M12)")]

  admin -->|HTTPS, OIDC| paddock
  auditor -->|HTTPS, OIDC| paddock
  op -->|paddockctl, Compose| paddock
  user -->|login| himmel
  himmel -->|OIDC + MFA| authentik
  authentik <-->|federation| upstream
  agent -->|HTTPS 443, device-initiated| paddock
  fleetd -->|HTTPS 443, device-initiated| fleet
  fleet --> vulndb
  paddock -->|admin API| authentik
  paddock -->|REST API| fleet
  paddock -.->|export| git
  paddock -.->|forward| siem
```

All arrows from the device point outward. No component of the control plane opens a connection to a device.

### 3.2 Building blocks

```mermaid
flowchart TB
  subgraph edge[Edge]
    proxy[Caddy reverse proxy<br/>TLS termination]
  end

  subgraph srv[paddock-server — one binary, roles selected by flag]
    api[api<br/>portal BFF + admin REST]
    gw[gateway<br/>device endpoints]
    wrk[worker<br/>ingest consumers, materializers]
    cmp[compiler<br/>desired state → bundles]
    rev[revocation-issuer<br/>approves + signs revocation tokens]
    aud[audit-writer<br/>index + WORM + hash chain]
    outbox[outbox-relay]
    ntf[notifier<br/>webhooks, e-mail]
    bkr[backup<br/>mirror, snapshots, key]
  end

  subgraph data[Data plane]
    pg[(PostgreSQL<br/>paddock)]
    pga[(PostgreSQL<br/>paddock_audit)]
    mq[(RabbitMQ<br/>quorum queues)]
    vk[(Valkey<br/>cache, nonces, locks)]
    s3b[(Object storage<br/>bundles, escrow)]
    s3a[(Object storage<br/>audit, WORM)]
    bao[(OpenBao<br/>Transit keys)]
  end

  subgraph ext[Bundled third-party services]
    ak[Authentik + own PostgreSQL]
    fl[Fleet + MySQL + Redis]
  end

  proxy --> api
  proxy --> gw
  api --> pg
  api --> mq
  api --> ak
  gw --> mq
  gw --> vk
  gw -->|presign| s3b
  outbox --> pg
  outbox --> mq
  wrk --> mq
  wrk --> vk
  wrk --> pg
  wrk --> fl
  cmp --> pg
  cmp --> mq
  cmp --> vk
  cmp --> s3b
  cmp --> bao
  rev --> pg
  rev --> bao
  rev --> mq
  rev --> vk
  aud --> mq
  aud --> pga
  aud --> s3a
  aud --> bao
  ntf --> pg
  ntf --> pga
  bkr --> pg
  bkr --> s3b
  bkr --> bao
  ntf --> bao
```

| Role | Responsibility | Scales by | Keys it may use |
| --- | --- | --- | --- |
| `api` | Portal BFF (OIDC session), admin REST API, `paddockctl` API; writes configuration and commands in one DB transaction with an outbox record; imports agent releases from the configured GitHub release source after verifying them with the release public key (ADR 0043, the api's only outbound request to a third party); MCP login (device grant against Authentik) and MCP guard for MCP sessions (ADR 0044) | replicas behind proxy | none (escrow reveal is delegated to the `escrow-reader` role) |
| `gateway` | Device endpoints: enroll, check-in, events, results, escrow upload; verifies device signatures; reads only from Valkey; writes only to RabbitMQ (and nonces to Valkey) and its own coordination keys (`seq:`, `sd:`, `enr:`, `cres:`, `diag:`, `rl:`) | replicas | none |
| `worker` | Consumes ingest queues, materializes device status and the Valkey cache, inventory sync with Fleet, staleness evaluation, Authentik sync | competing consumers on quorum queues | `command-signing` |
| `compiler` | Recomputes effective state on input change, renders and signs bundles | consumer replicas, partitioned by organization | `bundle-signing`, `time-ticket` |
| `revocation-issuer` | Validates approvals, enforces rate limits, signs revocation tokens | exactly 1 active replica (leader lease) | `revocation-signing` |
| `escrow-reader` | Decrypts escrowed secrets only for requests that carry a fresh, verified step-up ID token of an org admin of the owning organization; reachable only from `api` on an internal network *(added 2026-10-06, plan M4b.1)* | replicas | `escrow-wrap` (decrypt) |
| `audit-writer` | Writes audit index and WORM objects; daily signed hash chain | consumer replicas; chain sealing by leader | `audit-chain` |
| `outbox-relay` | Moves outbox rows from PostgreSQL to RabbitMQ (publisher confirms) | 1–2 replicas (row locking) | none |
| `notifier` | Delivers audit events to the destinations organizations and the platform configure: signed HTTPS webhooks and e-mail through the operator's SMTP relay, with retry, a stalled state and heartbeats; reads the audit index through the read-only `paddock_audit_reader`, holds its own database role `paddock_notifier`; the only role that decrypts a destination's URL and secret *(added 2026-10-31, plan M9, ADR 0031)* | exactly 1 active round (advisory lock); destinations are served in parallel inside it | `notification-wrap` and `notification-pseudonym` (decrypt only) |
| `backup` | The only process that decrypts the backup key (ADR 0046, plan M15): takes the OpenBao snapshots, seals the Fleet dumps, copies the escrowed LUKS headers into the local backup set, writes `manifest.json`, mirrors the set to every enabled backup target and runs their connection tests; hands the key and the schedule to the pgBackRest containers through a tmpfs volume; exports the backup metrics; records one audit event per run (`platform.backup_completed`, `platform.backup_failed`). Holds its own database role `paddock_backup` and AppRole `paddock-backup`; mounts the volumes `backup-repo` and the rendered backup targets *(added 2026-11-06, plan M15)* | exactly 1 active replica (leader lock) | `backup-wrap` (decrypt), Raft snapshot read |

One binary with roles keeps the build, versioning and security review in one place while every role
scales and is privileged independently. Each role gets **its own OpenBao AppRole and its own database
role**; a compromised `gateway` cannot sign bundles, a compromised `api` cannot sign revocation tokens.

### 3.3 Module structure inside `paddock-server`

Dependency direction is strictly downward; `domain` packages never import adapters.

```mermaid
flowchart TB
  http[transport/http<br/>admin API, device API, BFF]
  roles[cmd roles<br/>api, gateway, worker, ...]
  app[application services<br/>use cases, authorization, audit emission]
  dom[domain<br/>organization, user, device, profile, policy, command, escrow, audit]
  ports[ports<br/>Repository, IdentityProvider, Inventory, Signer, ObjectStore, Queue]
  adp[adapters<br/>postgres, authentik, fleet, openbao, s3, rabbitmq, valkey]
  shared[pkg — shared with agent<br/>protocol, bundle, dsse, canonicaljson]

  roles --> http
  roles --> app
  http --> app
  app --> dom
  app --> ports
  adp --> ports
  adp --> dom
  app --> shared
  http --> shared
```

---

## 4. Deployment topology

### 4.1 Docker Compose (v1)

```mermaid
flowchart LR
  internet((Internet))

  subgraph hostA[Host A — control plane]
    caddy[caddy :443]
    api1[paddock api ×N]
    gw1[paddock gateway ×N]
    wk[paddock worker ×N]
    cp[paddock compiler ×N]
    ri[paddock revocation-issuer ×1]
    ob[paddock outbox-relay]
    nt[paddock notifier ×1]
    bk[paddock backup ×1]
    pgbr[pgbackrest ×2]
    mq1[rabbitmq ×3]
    vk1[valkey primary + replica]
    pg1[postgres paddock]
    bao1[openbao]
    s3one[object storage — bundles, escrow]
    akw[authentik server + worker]
    akpg[postgres authentik]
    fls[fleet]
    flmy[mysql]
    flr[redis]
  end

  subgraph hostB[Host B — audit domain]
    aw[paddock audit-writer]
    pga1[postgres paddock_audit]
    s3two[object storage — audit, Object Lock compliance]
  end

  subgraph offsite[Offsite]
    rep[(audit replica)]
    bkp[(backups)]
  end

  internet --> caddy
  caddy --> api1
  caddy --> gw1
  caddy --> akw
  caddy --> fls
  aw --> mq1
  s3two --> rep
  pg1 --> pgbr
  pgbr --> bk
  bk -->|mirror| bkp
```

Public hostnames (each its own TLS certificate and rate limit profile):

| Hostname | Target | Exposure |
| --- | --- | --- |
| `device.<domain>` | `gateway` | Internet (devices are mobile, C1) |
| `auth.<domain>` | Authentik | Internet for the login and device-code flow paths only; the admin interface and the rest of `/api/v3` follow the admin allow list (M7a, ADR 0021) |
| `fleet.<domain>` | Fleet enroll/osquery endpoints only (`/api/osquery/*`, `/api/fleet/orbit/*`) | Internet |
| `admin.<domain>` | `api` + portal static files | Edge allow list `PADDOCK_ADMIN_ALLOWED_CIDRS` plus the application allow list managed by platform admins (M7a, ADR 0021); client address derived once by Caddy from configurable trusted proxies |
| `bundles.<domain>` | Object storage, presigned GET only | Internet |

Fleet's own UI and admin API are **not** published; Paddock reaches them on the internal network.

**Edge headers, body limits and server timeouts** *(ADR 0051 decision 6, plan M12h §3.6)*. Every site imports the
Caddy snippet `hardening_headers` (`deploy/compose/caddy/guards.caddy`): `X-Content-Type-Options: nosniff`,
`Strict-Transport-Security: max-age=31536000; includeSubDomains` and `X-Frame-Options: DENY` replace whatever an
upstream sends (Authentik's flows and Fleet's endpoints are never framed), and `Referrer-Policy:
strict-origin-when-cross-origin` is added where the upstream sends none (the admin API keeps its `no-referrer`). The
edge refuses a body above the site's limit with 413 before it reaches the upstream:

| Site | Request body limit |
| --- | --- |
| `admin.` | 2 MiB; 256 MiB for the platform uploads (`PUT`/`POST` on `/api/platform/v1/agent-releases/*` and `/api/v1/software-packages`) |
| `auth.` | 1 MiB |
| `device.` | 1 MiB (the gateway's own largest limit is `POST /v1/events` at 1 MiB) |
| `bundles.` | 1 MiB; 33 MiB for the presigned escrow `PUT` of a LUKS header |
| `fleet.` | 64 MiB (Fleet's documented maximum) |

The api, the gateway and the escrow-reader bound a request with `ReadHeaderTimeout` 10 s, `ReadTimeout` 60 s,
`WriteTimeout` 120 s and `IdleTimeout` 120 s, so a slow body cannot hold a goroutine; the agent release uploads extend
their read and write deadlines to 30 minutes per request (`http.ResponseController`), and the audit export download
sets its write deadline per chunk: 60 s per write, in total max(10 min, size at 64 KiB/s), at most 24 h. Rate limits
per hostname: the api limits `/api/auth/*` per client address and the admin API per session or token, the gateway
limits devices per address and per key (ADR 0051 decision 3, `PADDOCK_RATELIMIT_*`, `docs/operations/install.md`
section 4); 429 `rate_limited` with `Retry-After`.

**Networks by trust zone** *(ADR 0051 decision 1, plan M12h §3.1)*. The control-plane host has no flat network; a
compromised container reaches only the zones it is a member of:

| Network | Members | Why |
| --- | --- | --- |
| `edge` (fixed subnet `PADDOCK_EDGE_SUBNET`, default `172.28.0.0/24`) | Caddy (alone of its networks, fixed address `PADDOCK_EDGE_CADDY_ADDRESS`, default `172.28.0.10`, with the public names as aliases), `api`, `gateway`, `authentik-server`, `fleet`, the bundles' object storage, and the roles that call the public names through Caddy: `worker` (Authentik's API, the certificate probe, Fleet's API), `escrow-reader` and `revocation-issuer` (the step-up issuer's discovery) | What Caddy reaches; no datastore |
| `data` | PostgreSQL, Valkey, RabbitMQ, OpenBao, the object storage, every Paddock role, `backup`, `unsealer`, Prometheus, the audit writer of a single-host stack | The datastores; never Caddy, Fleet or Authentik |
| `authentik` (internal) | `authentik-server`, `authentik-worker`, Authentik's PostgreSQL | Authentik's own database, no route out |
| `fleet` (internal) | Fleet, its MySQL and Redis, the Fleet dump job | Fleet's own datastores |
| `escrow` (internal) | `api`, `escrow-reader` | The decrypt call only |
| `audit-index`, `audit-store` | the audit domain and its readers | unchanged |

The roles trust `X-Paddock-Client-IP` from Caddy's address alone (`PADDOCK_TRUSTED_PROXY_CIDRS`); in production the
edge's internal ranges default to the edge subnet. RabbitMQ's management API listens on the container's loopback
address only (`rabbitmqctl` works inside, port 15672 answers no container). `./paddock check` fails a datastore on
`edge`, Caddy on any other network, Fleet, Caddy or Authentik on `data`, a trusted proxy other than Caddy,
`private_ranges` as internal ranges and a management API that is not on loopback; it warns while the edge admin allow
list admits every address. The development and lab stacks use the same networks.

**Separation of duties for audit (concept, "Audit log"):** the audit domain runs on a separate host
with separate credentials. The control-plane host holds only a RabbitMQ credential that can **publish**
to exchange `paddock.audit` and, for the portal's audit view, a **read-only** database role on the audit index
(`paddock_audit_reader`: `SELECT` only, RLS by organization; Amendment 2026-10-30, plan M10 decision 29: the reader
also inserts pending export requests into `audit_export`, nothing else). It holds no write or delete credential for
the audit database and no credential at all for the audit bucket. The `notifier` role on this host reads the audit index
through that same read-only role and is the only role that makes outbound calls to operator-chosen addresses (webhook
receivers, the SMTP relay); it is not published and is scraped on port 9090 like every role *(plan M9)*.

### 4.2 Kubernetes later

The roles are stateless 12-factor processes configured by environment variables, with health and
readiness endpoints (§19). A Helm chart is a non-goal for v1, but nothing in v1 may rely on
Compose-only features (shared volumes between roles, `depends_on` ordering for correctness, host networking).

---

## 5. Organization isolation

Principle 5 requires isolation "in one layer, not in each query". That layer is **PostgreSQL
Row-Level Security**, activated by one function in the repository layer.

```mermaid
flowchart LR
  tok[Authenticated request<br/>admin session or device signature] --> ctx[Request context<br/>organization_id from token only]
  ctx --> repo["db.InOrg(ctx, fn)<br/>BEGIN; SET LOCAL paddock.org_id = ..."]
  repo --> rls[RLS policy on every table<br/>organization_id = current_setting]
  rls --> rows[(rows of this organization only)]
  ctx -.->|never| param[org id from URL or body]
```

Binding rules:

1. Every table except `organization` and global reference tables has `organization_id uuid NOT NULL`
   and an RLS policy `USING (organization_id = current_setting('paddock.org_id')::uuid)` plus the same
   `WITH CHECK`. `current_setting` without `missing_ok` raises an error when the setting is absent, so
   a forgotten context **fails closed**.
2. Application roles (`paddock_api`, `paddock_gateway`, `paddock_worker`, `paddock_compiler`,
   `paddock_revocation`) are `NOBYPASSRLS` and not table owners. Migrations run as `paddock_owner`.
3. The only cross-organization access is `paddock_scheduler` (read-only on `organization` and on the
   job tables) which enumerates organizations and then opens one `InOrg` transaction per organization.
4. The organization ID comes **only** from the authenticated principal: the admin session or the
   device identity. Admin API paths do not contain an organization ID.
5. A row hidden by RLS is indistinguishable from a missing row; handlers map both to **404**.
6. Object storage keys start with `org/<organization_id>/`; presigned URLs are created only from
   keys built by the server from the authenticated principal.
7. RabbitMQ routing keys carry the organization: `ingest.<kind>.<org>`, `state.changed.<org>`, `audit.<source>.<org>`;
   Valkey keys of organization data are prefixed with the organization or the device ID (§8.3).
8. Authentik and Fleet are not organization-aware in the same way; their isolation is enforced by
   the adapters (§9.2, §15).

> **Amendment 2026-11-05 (plan M15 amendment A2, PDK-732; architect lead, recorded deviation from rule 3).** The
> backup role `paddock_backup` has one further cross-organization read: a permissive `FOR SELECT` policy on `action`
> limited to `code = 'device.escrow_destroyed' AND status = 'finished' AND outcome = 'success'` (migration 00107), and
> only inside its platform context, so a missing context still fails closed. It reads only `organization_id`, the
> target device ID and `finished_at` of those rows: the audited evidence of a Destroy, the only path that deletes
> escrowed LUKS headers, without which no escrowed header copy leaves the backup set. Its write policy on `action`
> stays bound to the platform pseudo-organization; no other role gains anything.

> **Amendment 2026-11-14 (ADR 0052, plan M17):** organization offboarding. Status `deleting` and `deleted` (tombstone);
> the worker deletes an organization's rows only through the `SECURITY DEFINER` function
> `paddock_offboard_delete_batch` while the organization is `deleting`, in the order of the registry
> `offboarding_table`, which every migration adding an organization table MUST extend (rule 1 gains this duty).
> **Deviation from rule 4, narrow:** `db.AuditReader.InDeletedOrg` opens the audit index of an organization named in
> the URL, only for a platform administrator and only when that organization is `deleted`, so that its retained
> evidence stays readable until its retention ends.

> **Amendment 2026-12-08 (PDK-1101):** the uninstall commands of an organization's deletion are issued by the
> worker after the request, in batches, not inside the request. When every active device of the organization has its
> command or was skipped, the worker records one `organization.deletion_uninstalls_issued` in the platform audit log
> (once per request, with the counts; registry code, `server/internal/domain/audit/codes.go`), and the grace period
> counts from that moment (ADR 0052 decisions 12 and 13).

The automated **negative isolation test** (§22) walks all OpenAPI operations with a principal of
organization A and IDs of organization B and requires 404 for every one.

---

## 6. Device identity and the agent–server protocol

### 6.1 Why not mTLS, why not Authentik

| Option | Pro | Con |
| --- | --- | --- |
| mTLS with device certificates | Standard, strong | Breaks behind TLS-intercepting corporate proxies (C1 "works through restrictive proxies"); TLS terminates at the proxy, so identity must be forwarded in headers anyway |
| OAuth client credentials in Authentik per device | One identity system | Authentik is not built for 10⁵ machine clients with TPM-bound keys, clone detection and 5-minute token traffic; couples device fetches to IdP availability |
| **Per-request signatures with a device key** (chosen) | Survives TLS interception; end-to-end; key can live in the TPM; stateless verification | Own (small) protocol to specify and test |

Integrity and confidentiality of what matters do not depend on TLS: bundles and commands are
signed end-to-end, secrets in bundles are encrypted to the device's key. TLS protects metadata.

> **Amendment 2026-10-18 (M8f, ADR 0040) — what TLS protects.**
>
> 1. **What the connection protects.** TLS protects the confidentiality of reports and of the enrollment token and
>    the authenticity of the device login's and fleetd's endpoints; integrity and the revocation path never depend on
>    it (unchanged, architecture §6.1). Pinning (A), report encryption (B) and a signed pointer (C) are **deferred**;
>    the residual risk is recorded (RR-64).
> 2. **Freeze detection on the server.** The attention kind `config_behind` lists an active device whose newest bundle
>    was compiled more than one hour ago, which checked in after that hour, and whose applied bundle version is older
>    than the newest (plan M8f §3.6). The grace period is one hour (bundles are compiled within seconds and applied at
>    the next check-in, at most ~6 minutes later; an hour tolerates a sealed OpenBao or a compiler restart). No audit
>    event: the kind is a derived condition like `agent_outdated`.
> 3. **Blocking and the dead man's switch.** A blocked connection is treated like an outage: staleness alerts and,
>    when enabled, the self-lock after the period. The setting says so (plan M8f §3.6 decision 25; RR-65).
> 4. **Enrollment token.** Unchanged: expiry, maximum uses, revocation and approval unless auto-approve is set (RR-05).

### 6.2 Keys on the device

| Key | Algorithm | Storage | Purpose |
| --- | --- | --- | --- |
| Device signing key | ECDSA P-256 | TPM2 persistent handle (non-exportable) if TPM 2.0 is present, else `/var/lib/paddock/identity/sign.key` (0600 root) | Request signatures, enrollment, key rotation |
| Device encryption key | X25519 (HPKE, RFC 9180) | `/var/lib/paddock/identity/enc.key` (0600 root), sealed to TPM where available | Decrypt per-device secrets in bundles |

The identity record stores whether the signing key is TPM-resident (`key_protection = tpm|file`).
The portal shows it; organizations MAY require `tpm` at enrollment.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** the device
> encryption key is a file key only: 32 bytes X25519 at `/var/lib/paddock/identity/enc.key` (0600 root), created by the
> agent at start when it is missing; it is **not** sealed to a TPM, and a file that is a symlink, a special file or not
> root's is refused and never replaced. The agent sends the public key with the check-in until one succeeded and again
> after a change; the server stores it in `device.secrets_public_key` and records `device.secrets_key_changed` when it
> replaces a different key. Secrets are sealed with `pkg/secretbox` (HPKE base mode, DHKEM(X25519, HKDF-SHA256),
> AES-256-GCM, bound to device ID, secret ID and version). A third kind of key joins the table:
>
> | Key | Algorithm | Storage | Purpose |
> | --- | --- | --- | --- |
> | WireGuard device key, one per VPN profile | X25519 | `/var/lib/paddock/network/wg-<profile id>.key` (0600 root, directory 0700), and inside that profile's NetworkManager keyfile (0600 root) | The device's end of a Paddock WireGuard tunnel (ADR 0066) |
>
> The device creates it and replaces it when the bundle names a new key epoch; the private key never leaves the device
> and is in no log, event, health report or diagnostics bundle. The server learns the public key from the check-in
> (`health.network.wireguard[]`) and keeps it in `network_wireguard_peer`.

### 6.3 Request signature

Every device request carries:

```
Paddock-Device: <device_id>
Paddock-Key-Id: <key_id>
Paddock-Timestamp: <unix seconds>
Paddock-Nonce: <16 random bytes, base64url>
Paddock-Content-SHA256: <base64url sha256 of body, empty body hashed as empty string>
Paddock-Seq: <last sequence number received from server>
Paddock-Signature: <base64url ECDSA P-256 signature over the canonical string>
```

Canonical string (UTF-8, `\n` separated, no trailing newline):

```
paddock-v1
<METHOD>
<path including query, as sent>
<Paddock-Device>
<Paddock-Key-Id>
<Paddock-Timestamp>
<Paddock-Nonce>
<Paddock-Content-SHA256>
<Paddock-Seq>
```

Gateway verification order: header presence → timestamp within ±300 s of server time (else 401
`clock_skew`, response carries server time so the agent can report drift) → key lookup in Valkey
`dk:<key_id>` (cache, filled by worker from PostgreSQL) → key status `active` → signature →
nonce unseen (Valkey `SET nonce:<device>:<nonce> 1 NX EX 600`; checked for all methods) → organization context set from
the device record.

### 6.4 Clone detection (A6)

Each check-in response carries `seq`, a per-device counter incremented by the worker that processes
the check-in. The device stores it and sends it back as `Paddock-Seq`. A cloned disk image runs two
devices with one identity; their sequence values diverge. The worker detects a `Paddock-Seq` that is
older than the last one delivered **and** older than the one before (tolerance of one for a lost
response) and raises `device.clone_suspected` (alert + audit event). *Amended 2026-10-30 (PDK-590):* only a number
a check-in response carried counts as delivered (`sd:<device_id>`, §6.7); the rule applies only while `sd:` is known.
`sd:` is not restored after a Valkey loss, so the first check-in after it (or of a device not seen since the upgrade)
is not flagged and seeds `sd:`; a clone is caught on the next round (RR-97). The device record moves to
`quarantined`: check-ins are still answered (fail safe), but no new commands or secrets are issued
until an admin resolves it. With a TPM-resident key a clone cannot sign at all and is rejected outright.

Additional fingerprint signals reported at enrollment and on change: `/etc/machine-id`, DMI product
UUID, TPM EK public key hash, root LUKS UUID. A change of any is an audit event; a change of the TPM
EK hash with an unchanged key is a clone or hardware-swap signal.

### 6.5 Identity lifecycle

```mermaid
stateDiagram-v2
  [*] --> pending: POST /v1/enroll with valid token
  pending --> active: auto-approve per token policy or admin approval
  pending --> rejected: admin rejects / token expired
  active --> active: key rotation (old key signs new key)
  active --> quarantined: clone suspected
  quarantined --> active: admin resolves
  active --> retired: admin retires device
  quarantined --> retired
  retired --> [*]
  rejected --> [*]
```

- **Enrollment tokens** are created by an org admin: `organization_id`, `expires_at` (max 30 days),
  `max_uses`, `device_group_id`, `auto_approve bool`, `require_tpm bool`. Stored as SHA-256 hash only.
- **Rotation:** the agent rotates the signing key every 180 days or on command. `POST /v1/identity/rotate`
  is signed with the old key and carries the new public key plus a proof signature with the new key.
  The old key stays valid for 24 h.
- **Revocation of identity:** the device record goes to `retired`, the key to `revoked`. The gateway
  answers 401 `identity_revoked`. The agent stops contacting the server (one attempt per 24 h) and
  **does nothing else** (fail safe). Re-enrollment is required; a device never changes organization.

### 6.6 Enrollment sequence

```mermaid
sequenceDiagram
  autonumber
  participant I as Installer (autoinstall)
  participant A as paddock-agent
  participant G as gateway
  participant Q as RabbitMQ
  participant W as worker
  participant DB as PostgreSQL
  participant C as compiler

  I->>A: install paddock-agent package + /etc/paddock/enroll.token
  A->>A: generate signing key (TPM if present) and encryption key
  A->>G: POST /v1/enroll {token, pubkeys, fingerprints, agent version} signed with new key
  G->>G: verify proof-of-possession, token hash lookup in Valkey
  G->>Q: publish ingest.enroll.<org> (message_id = enrollment request id, publisher confirm)
  G-->>A: 202 {enrollment_id}
  Q->>W: deliver
  W->>DB: InOrg: create device + identity, consume token use, audit event
  W->>C: state.<org>.changed {device}
  C->>DB: compute desired state
  C-->>C: bundle pointer to Valkey
  loop until active (back-off 10 s → 5 min)
    A->>G: GET /v1/enroll/{enrollment_id}
    G-->>A: 200 {status: pending|active, device_id}
  end
  A->>G: first check-in
  Note over A: LUKS enrollment, recovery key, header escrow (§12.4) follow as part of the first bundle
```

The enrollment request is the only device request signed with a key unknown to the server; the
token is the authorization. Tokens are org-bound, so the device is org-bound from the first byte.

> **Amendment 2026-11-02 (M11, ADR 0033):** the enrollment request may carry `enrollment_method` (`autoinstall` or `adopted`;
> absent means `unknown`; another value is 400 `invalid_request` and consumes no token use). The agent sends
> `autoinstall` only when the marker `/etc/paddock/autoinstall.marker` exists, which only the autoinstall template
> writes, and `adopted` for `paddockd enroll`, so a device is report-only when in doubt. The server stores
> `device.enrollment_method` and `device.config_mode` (`report_only` for `adopted`, otherwise `enforce`) and records
> both in `device.enrolled`. The method decides only the configuration mode; approval stays with the token. The
> operator path is `docs/operations/enroll-existing.md`.

### 6.7 Check-in

```mermaid
sequenceDiagram
  autonumber
  participant A as agent
  participant G as gateway
  participant KV as Valkey
  participant Q as RabbitMQ
  participant S as Object storage

  A->>G: POST /v1/checkin {applied_bundle_version, agent_version, schema_versions, health, event_seq_high}
  G->>G: verify signature, nonce, timestamp
  G->>Q: publish ingest.heartbeat.<org> (async, no DB write)
  G->>KV: MGET bp:<device>, tt:<org>, ar:<org>, seq:<device> + HGETALL cmd:<device>
  G-->>A: 200 {seq, time_ticket, bundle:{version, sha256, url?}, commands:[...], agent_update?, next_checkin_s}
  alt bundle.version > applied
    A->>S: GET presigned URL (TTL 120 s)
    S-->>A: DSSE bundle
    A->>A: verify signature, version monotonic, device_id match, then apply
  end
```

- `url` is only included when the version is newer than the applied one; presigning is a local HMAC
  computation in the gateway and needs no network call.
- The `seq` value is issued by the gateway with an atomic `INCR seq:<device>` in Valkey; the worker persists
  `last_seq` from the heartbeat (rebuild source after a Valkey loss). A request whose `Paddock-Seq` is lower than
  the last delivered number minus 1 (`sd:<device>`) raises `clone_suspected` (§6.4); the rule applies only when
  `sd:` is known. *(Amended 2026-10-04, M2a; 2026-10-30, PDK-590.)*

  *Note 2026-10-30 (PDK-590):* the gateway raises `sd:<device>` (never lowers it) after the heartbeat publish
  succeeded and only while the request is still alive, right before the response; a check-in that failed, stalled or
  was abandoned by the device never counts, whether or not its release of `seq:` succeeds. `sd:` is not restored after
  a cache loss: a counter restored from `last_seq` can include numbers of abandoned check-ins whose heartbeat ingest
  persisted, so while `sd:` is missing nothing is flagged and the next successful check-in seeds it (RR-97).

  *Note 2026-10-30 (PDK-475):* the increment is conditional: an atomic script increments `seq:<device>` only if it
  exists and never creates it, so a counter lost with Valkey cannot restart at 1. While it is missing, the gateway
  issues no number and answers 503 `backpressure` with `Retry-After` (`ErrSeqMissing`). The worker restores the
  counter together with the identity key: every write of `dk:<key_id>` (change notification, reconcile, enrollment)
  first restores `seq:<device>` from `device_status.last_seq` if it is missing (`SET NX`). A live counter is never
  raised or lowered: `last_seq` can include a number the gateway released after an ambiguous heartbeat publish, or
  lag behind numbers the device already received after a restore from a stale value, so raising from it could put the
  counter more than one ahead of the device and quarantine a healthy device as a clone. Residual (RR-97): a counter
  restored from a stale `last_seq` (heartbeats still queued) or rolled back by an AOF replay reissues numbers up to
  the depth of that lag until it catches up, which weakens clone detection for the device meanwhile.
- **Event-triggered check-ins:** besides the timer, the agent checks in immediately (with 0–15 s random delay) when network connectivity becomes available (NetworkManager `Connectivity` = `FULL` via D-Bus, or `systemd-networkd` state change), after resume from suspend (logind `PrepareForSleep(false)`), and at boot. A laptop that comes online therefore receives a pending user lock within seconds, not after up to five minutes. Event-triggered check-ins are rate-limited to one per 60 s.
- `next_checkin_s` = 300 × random(0.8, 1.2). Failure back-off: 30 s, 60 s, 2 min, 5 min, 10 min,
  30 min (cap), each with ±20 % jitter. The server MAY raise `next_checkin_s` under load (backpressure, §8).
- **Proxies:** the agent honours `HTTPS_PROXY`/`NO_PROXY` and a proxy setting in `/etc/paddock/agent.yml`;
  it never alters system routes, DNS or VPN state (open question "third-party VPNs").

> **Amendment 2026-10-17 (M8d, ADR 0037):** the offer may be an **update-now request**: an administrator's request
> for one device is mirrored by the worker to Valkey `au:<device>` (`{version, requested_at}`, at most 24 h); the
> gateway then offers the current release outside the device's wave (never a halted one) with
> `agent_update.requested = true` and `requested_at`, and the agent stages it regardless of its update policy and of
> an earlier failure of that version, once per request. The heartbeat carries the agent's architecture; the health
> report carries `components` (installed paddockd, supervisor, paddock-revoke, Himmelblau and fleetd versions) and,
> in `disk`, `unlock_mode` and `boot_separate`.

### 6.8 Device API

| Method and path | Purpose | Success | Errors |
| --- | --- | --- | --- |
| `POST /v1/enroll` | Enrollment request | 202 | 400 `invalid_request`, 401 `invalid_token`, 409 `already_enrolled`, 429 |
| `GET /v1/enroll/{id}` | Enrollment status | 200 | 404 |
| `POST /v1/checkin` | Heartbeat + desired state pointer + commands | 200 | 401 `clock_skew` / `invalid_signature` / `identity_revoked`, 426 `agent_unsupported`, 429 |
| `POST /v1/events` | Batch of agent events (max 500 or 1 MiB) | 202 | 400, 401, 413, 429 |
| `POST /v1/commands/{command_id}/result` | Command outcome (idempotent per command ID) | 202 | 401, 404, 429 |
| `POST /v1/escrow` | Encrypted secret upload (admin password, LUKS header, recovery key) | 202 `{escrow_id}` | 400, 401, 413, 429 |
| `GET /v1/escrow/{escrow_id}` | Storage confirmation | 200 `{status: pending\|stored\|failed}` | 401, 404 |
| `POST /v1/identity/rotate` | Key rotation | 202 | 400, 401 |
| `GET /v1/agent/artifacts/{version}/{arch}` | 302 to presigned agent artifact | 302 | 401, 404 |

All POST bodies are JSON (`application/json`), events and escrow uploads MAY be `zstd`-compressed
(`Content-Encoding: zstd`). The device API is versioned in the path; see §21.

---

## 7. State compilation and bundle delivery

### 7.1 Flow

```mermaid
flowchart LR
  subgraph inputs[Inputs — PostgreSQL]
    cfg[org config change sets]
    prof[profiles + assignments]
    mem[group memberships<br/>incl. Authentik sync]
    dev[device record, device groups,<br/>login assignment, suspension]
    hold[package holds, update policy]
    rel[agent release + rollout wave]
  end

  inputs -->|same tx: outbox row| ob[outbox-relay]
  ob -->|state.changed.org<br/>scope: org / group / user / device| js[(RabbitMQ<br/>partitioned state queues)]
  js --> comp[compiler]
  comp -->|dependency index:<br/>which devices are affected| set[affected devices]
  set --> render[render desired state per device<br/>canonical JSON, RFC 8785]
  render --> hash{content hash<br/>unchanged?}
  hash -->|yes| skip[no new version]
  hash -->|no| sign[sign via OpenBao Transit<br/>batch, Ed25519]
  sign --> put[put org/ORG/devices/DEV/bundles/VERSION.dsse]
  put --> ptr[bundle row in PostgreSQL<br/>then SET bp:DEV in Valkey]
```

- **Recompute on change, never per request.** The compiler consumes `state.changed.<org>` with a
  scope. Scopes are expanded to devices with the dependency index (user → devices whose login
  assignment contains the user; group → its members' devices; profile → assignments → users →
  devices; org → all devices of the org).
- **Coalescing:** the compiler debounces per device for 2 s, so a bulk import produces one version.
- **Monotonic versions:** `bundle.version` is a per-device `bigint` sequence (`device.bundle_seq`),
  incremented in the same transaction that records the bundle row. Content-equal renders do not
  increment.
- **Signing throughput:** OpenBao Transit `sign` with `batch_input` (up to 1 000 items per call).
- **Ordering:** state events are routed to 16 partition queues by `hash(organization_id) mod 16`
  (computed by the publisher, plain direct exchange — no plugin); each partition queue has
  *single active consumer* enabled, so one organization is compiled by one consumer at a time while up
  to 16 compiler replicas share the load. A Valkey lock `lock:compile:<device>` (`SET NX PX 30000`)
  guards the manual recompile path.

> **Amendment 2026-11-02 (M11, ADR 0033):** a configuration change set may be **staged**. The compiler reads, once per
> organization and round, the open `config_rollout` (status `running` or `halted`, at most one per organization), the
> plan and before-state of its change set and the members of the canary group, in one read-only repeatable-read
> transaction together with the definitions (ADR 0002 amendment 2026-11-01). Staged items are the keys of the
> change set in the sections `managed_files`, `managed_units`, `package_holds` and `settings.updates`. The change set
> is applied to the live tables at once; for a device **outside** the wave the compiler renders the staged keys with
> their before items (a created key is left out), for a device **inside** it renders from the live tables. A device is
> inside when it is in the canary group or its bucket is below the wave percent; the bucket is FNV-1a (32 bit) of
> `<device id>:<rollout id>` modulo 100, so every rollout draws its waves anew. A device in report-only mode is never
> inside. Every bundle row a device inside the wave receives carries `bundle.config_rollout_id`; the counts of the
> rollout read it (`docs/operations/configuration-rollouts.md`). The rollout moves on in the worker (advance after the
> wave's minimum duration, halt at the failure threshold, complete after the last wave) and by administrator action;
> advance and complete record `StateChanged` for the organization, so the compiler renders again (halt and resume keep
> the devices inside the wave). The rest of the flow is unchanged.

> **Amendment 2026-11-09 (M13c, ADR 0033 amendment, plan M13c §3.1 and its amendments A10-12 to A10-19):** the
> section `software_assignments` is rollout-able too. The rollout records, per staged assignment key, the assignment's
> row, catalog entry and target IDs (`config_rollout.staged_assignments`), and the overlay renders a device outside the
> wave from the before items matched by those IDs, so a renamed user or group does not move the overlay. Catalog
> entries and sources are never staged (immediate); an entry that still has assignments is never deleted (409
> `in_use`, also in a declarative document), and while a rollout is open an entry named by a staged assignment is
> neither renamed nor deleted (409 `rollout_conflict`); the revert of the open rollout's change set removes the
> assignments first and then the entry it created. A failed software status of a staged entry counts as a failed
> resource `software:<entry id>`. The accounting of every configuration rollout follows one state table (plan M13c
> amendment A10-19, identical in plan M11): a wave advances only after an observed success, after `min_wave_minutes`
> from the first apply of a device that joined in the wave, and when the share of applied devices reaches
> `wave_success_threshold_percent` or no device still waits for its maintenance window; a device waiting for its window
> is pending, and after a resume every device whose failure was discarded holds the rollout until it has applied
> successfully (`awaiting_retry`). A wave without progress for `stall_warning_hours` records `config_rollout.stalled`.
> The approved users of an approval-required package (§12.5) are rendered after the overlay, so an approval never
> reaches a device by another way.

### 7.2 Bundle format

The envelope is **DSSE** (Dead Simple Signing Envelope, Apache-2.0 specification), payload type
`application/vnd.paddock.bundle.v1+json`. The payload is canonical JSON (RFC 8785).

```json
{
  "schema_version": 1,
  "bundle_version": 4182,
  "device_id": "0b6d4c8e-6c55-4a5e-9a2f-1f7f0f5b4a11",
  "organization_id": "5c1e6d2a-7f0e-4b0d-8f8b-0a3b9b1e2c33",
  "issued_at": "2026-10-03T08:15:00Z",
  "min_agent_version": "1.0.0",
  "agent": { "checkin_interval_s": 300 },
  "login": {
    "suspended": false,
    "locked_users": ["bob@example.org"],
    "provider": "himmelblau",
    "allow_groups": ["paddock.acme.g.engineering"],
    "allow_users": [],
    "himmelblau_conf": { "content_sha256": "…", "content": "…" }
  },
  "sudo": {
    "files": [
      { "name": "paddock-u-3f9a1c0b7d2e4a55", "user": "alice@example.org", "content": "…", "sha256": "…" }
    ],
    "lecture": "…"
  },
  "local_admin": { "username": "paddock-admin", "rotation_interval_days": 30 },
  "updates": {
    "security_daily_at": "03:00",
    "regular_schedule": "Sat 04:00",
    "holds": [ { "package": "linux-image-generic", "version": null } ]
  },
  "protected": { "paths": ["/etc/sudoers", "/etc/sudoers.d/", "/etc/himmelblau/", "/etc/pam.d/", "/etc/nsswitch.conf"] },
  "dead_mans_switch": { "enabled": false },
  "resources": [
    { "id": "file:/etc/apt/apt.conf.d/50paddock", "type": "file", "mode": "0644", "owner": "root", "content": "…" }
  ],
  "secrets": [
    { "id": "…", "hpke_enc": "…", "ciphertext": "…" }
  ],
  "keys": {
    "escrow_wrap_public": "…",
    "command_signing": ["…"],
    "revocation_signing": ["…"]
  }
}
```

Agent verification, in this order — any failure rejects the bundle, keeps the current state, and
reports `bundle.rejected` with a reason code:

1. DSSE signature valid against a key in the agent's trust store (`bundle-signing` public keys; the
   trust store is delivered in the agent package and updated only via signed bundles that are signed by a currently trusted key).
2. `device_id` and `organization_id` equal the enrolled identity.
3. `bundle_version` > last applied version (persisted in `/var/lib/paddock/state/applied.json`).
4. `schema_version` supported by this agent.
5. `sha256` of the downloaded object equals the value from the check-in response.

> **Amendment 2026-10-18 (M8h):** schema v2 gains the optional top-level section `hostname: {name}`, the
> device's managed name (`device.name`, a lowercase RFC 1123 label of 1–63 characters, not `localhost`,
> `bundle.ValidHostname`). The compiler renders it only while a name is set; a bundle without it leaves the hostname
> alone. Agents that do not know the section ignore it. ADR [0041](adr/0041-device-hostname.md).

> **Amendment 2026-11-02 (M11, ADR 0033):** the bundle gains the optional top-level field `mode`: absent means enforce,
> `report_only` asks the agent to plan every resource and change nothing (§11.3). The schema version is unchanged; the
> field is part of the content hash, so a change of mode publishes a new version, and `VerifyVersions` rejects any other
> value with `ErrSchema`. An agent that does not know the field enforces, which is why the server sets
> report-only only for devices whose agent declared `enrollment_method: adopted`.

> **Amendment 2026-12-08 (plan M20 shipped with 0.1.0-alpha.12; plan M22 planned for 0.1.0-alpha.13; ADR 0058 and 0062 Accepted, ADR 0063 Proposed):** four optional additions, all
> additive (ADR 0013) and rendered only for agents of the release that ships them. `reboot: {mode, notify_after_days,
> deadline_days, max_deferrals, deferral_hours, windows}`, the reboot policy the compiler resolved for the device
> (`notify` or `enforce`; the organization's settings or, with overrides, the least intrusive mode and the largest value
> of each number over the device groups' overrides), absent while the resolved mode is `off` and for agents before
> 0.1.0-alpha.12; `windows` is the same union of maintenance windows as `software.windows` (§12.5). `secrets: [{id, version, enc, ciphertext}]`, values sealed to the device
> encryption key of §6.2 with HPKE (the list shown in the example above, built by plan M22; until then no bundle
> carries it). `network: {ca_certificates, wifi, wireguard}` and `desktop: {…}`, typed profiles mapped to the
> internal resources `network` and `desktop` (§11.3). The `file` resource gains `content_base64` and `triggers`.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** the four
> additions of the amendment of 2026-12-08 are built. `secrets` (at most 256 entries, sorted by ID) is rendered only for
> a device with a stored encryption key and an agent at or above 0.1.0-alpha.13; a bundle whose resources name a secret
> that `secrets` lacks fails `Verify` with `ErrSchema`. `content_base64`, `triggers` (at most four per file) and files
> below `/usr/local/share/ca-certificates/paddock/` are rendered for such agents only; for an older agent the file is
> left out with the compile warning `agent_too_old`. A WireGuard entry carries the profile's settings, the device's
> tunnel `address` (empty until the server assigned one) and `key_epoch`, never a private key. Three rules of the
> compiler belong to the format's guarantees:
> - **Size.** A bundle whose envelope would exceed 12 MiB is not published; the device keeps its previous bundle, the
>   compile warning `bundle_too_large` is recorded and the device is listed under attention.
> - **A secret that cannot be sealed for one device** never withholds the bundle. A network profile the device already
>   has is carried exactly as last published, with its sealed secrets, and the warning `secrets_carried` (attention
>   kind of the same name); one it never had is left out with the warning of the reason. A Transit failure that may
>   pass on a retry fails the round instead, and every device keeps its bundle (plan M22 decisions 87 to 93 and 103).
> - **VPN access is not decided by the bundle** but by the peer list the gateway fetches (§17.1); a revoked, blocked or
>   retired device is dropped there whatever profile it still holds.

### 7.3 Edge caching with preserved authorization

Bundles are served only through presigned GET URLs (TTL 120 s) whose key contains organization,
device and version. A CDN MAY cache by full URL including the signature query; one device's URL is
never valid for another key. Because bundles are versioned and immutable, objects are written once
with `Cache-Control: private, max-age=120`.

---

## 8. Asynchronous ingest

### 8.1 RabbitMQ topology

Only core RabbitMQ features are used: topic/direct exchanges, **quorum queues**, publisher confirms,
dead-lettering, delivery limits, single active consumer. **No plugins** (no consistent-hash exchange, no
streams, no delayed-message plugin), so the topology runs unchanged on Amazon MQ for RabbitMQ.

| Exchange (type) | Routing key | Queue(s) (quorum, durable) | Limits | Consumer |
| --- | --- | --- | --- | --- |
| `paddock.ingest` (topic) | `ingest.<kind>.<org>`, kind ∈ heartbeat, event, result, escrow, enroll | `ingest.<kind>` (one per kind) | `x-max-length-bytes` per queue, `x-overflow: reject-publish`, `x-delivery-limit: 20` | `worker` (competing consumers, prefetch 100) |
| `paddock.state` (direct) | `p00` … `p15` = `hash(org) mod 16`; `priority` for user lock/unlock | `state.p00` … `state.p15`, `state.priority` | `x-single-active-consumer: true` | `compiler` |
| `paddock.audit` (topic) | `audit.<source>.<org>` | `audit.writer` | `x-overflow: reject-publish`, **no TTL** (audit events are never dropped) | `audit-writer` |
| `paddock.external` (topic) | `external.authentik.<org>`, `external.fleet` | `external.authentik`, `external.fleet` | delivery limit 20 | `worker` |
| `paddock.revocation` (direct) | `approved` | `revocation.approved` | single active consumer | `revocation-issuer` |
| `paddock.dlx` (topic) | original routing key | `dlq.<queue>` | – | none; alert on depth > 0 |

Delayed retries are implemented without the delayed-message plugin: the consumer rejects without
requeue → dead-letter to `retry.<queue>` (`x-message-ttl` 5000 ms, dead-letter exchange back to the
source exchange) → redelivered after 5 s. Poison messages end in `dlq.<queue>` after 20 deliveries.

### 8.2 Guarantees

- **At-least-once:** publishers use publisher confirms and treat a missing or negative confirm as
  failure; consumers ack after their database transaction commits.
- **Idempotency:** RabbitMQ has no broker-side deduplication. Every message carries the AMQP
  `message_id` (the natural key) and every consumer writes with that natural key
  (`(device_id, event_seq)`, `command_id`, `escrow_id`, `enrollment_id`, audit `event_id`) and
  `ON CONFLICT DO NOTHING`. Duplicates are therefore harmless by construction.
- **Poison messages:** a DLQ depth > 0 raises an alert; audit messages in a DLQ are a **critical** alert.
- **Backpressure:** when an ingest queue reaches its byte limit, RabbitMQ rejects the publish
  (negative confirm); the gateway answers **503 `backpressure`** + `Retry-After` (429 is reserved for per-device and
  per-IP rate limits) and the agent keeps the data in its
  local spool (§11.5). Independently, the gateway reads queue depths (passive `queue.declare`, cached
  10 s) and raises `next_checkin_s` up to 900 s when a queue exceeds 70 % of its limit.
- **Ordering** is only guaranteed where it matters (state compilation per organization, §7.1);
  ingest consumers do not rely on order (event sequence numbers are explicit).
- **Heartbeats:** the `last_contact` materialization is coalesced: the worker writes
  `device_status.last_contact_at` at most once per 60 s per device.
- **No synchronous device → database path:** the `gateway` database role has no grants on any table.

### 8.3 Valkey

Valkey (BSD-3-Clause) is a **cache and coordination store, never a source of truth**: everything
except nonces can be rebuilt from PostgreSQL (`paddock-server admin rebuild-cache`). Only core commands
are used (strings, hashes, `SET NX EX/PX`, `MGET`, `EXPIRE`), no modules, so ElastiCache for Valkey
is a drop-in target.

| Key | Type | Written by | Read by | TTL | Users |
| --- | --- | --- | --- | --- | --- |
| `dk:<key_id>` | hash (device, org, status, public key) | worker | gateway | none | worker RW, gateway R |
| `seq:<device_id>` | string counter | worker (restore), gateway (Lua) | gateway | none | worker RW, gateway RW |
| `sd:<device_id>` | string (last delivered seq) | gateway, worker (Lua) | gateway | none | worker RW, gateway RW |
| `nonce:<device_id>:<nonce>` | string | gateway (`SET NX EX`) | gateway | 600 s | gateway RW |
| `rl:<class>:<key>:<window>` | string counter | api, gateway | api, gateway | two windows | api RW, gateway RW |
| `bp:<device_id>` | hash (version, sha256, object key) | compiler | gateway | none | compiler RW, gateway R |
| `tt:<org>` | string (signed time ticket) | compiler | gateway | none | compiler RW, gateway R |
| `et:<token_hash>` | hash (enrollment token) | api (right after commit, best effort), worker (NOTIFY/reconcile) | gateway | token expiry | api RW, worker RW, gateway R |
| `enr:<enrollment_id>` | hash (enrollment request) | gateway, worker | gateway | 7 days | worker RW, gateway RW |
| `cmd:<device_id>` | hash command_id → signed envelope | worker, revocation-issuer; api and worker delete | gateway | expired fields removed on read | worker RW, revocation_issuer RW, api RW, gateway R |
| `cres:<command_id>` | string (device, status) | gateway, api | gateway | 30 days | gateway RW, api RW |
| `esc:<escrow_id>` | string (device, status) | worker | gateway | 24 h | worker RW, gateway R |
| `diag:<command_id>` | string (claim) | gateway | gateway | 24 h | gateway RW |
| `hb:<device_id>` | string (heartbeat claim) | worker | worker | 60 s | worker RW |
| `au:<device_id>` | string (requested agent version) | worker | gateway | 24 h after the request | worker RW, gateway R |
| `ar:current` | string (agent rollout offer) | worker | gateway, api | none | worker RW, gateway R, api R |
| `stepup:<jti>` | string (raw step-up ID token) | api | api | step-up window | api RW |
| `stepup-uses:<jti>` | string counter | escrow-reader | escrow-reader | token expiry | escrow_reader RW |
| `revocation-jti:<jti>` | string (request) | revocation-issuer | revocation-issuer | 48 h | revocation_issuer RW |
| `sess:<sid>` | string (session record) | api; api and worker revoke | api | session lifetime | api RW, worker RW |
| `acct-sess:<account>` | set of sids | api; api and worker revoke | api, worker | longest session | api RW, worker RW |
| `sess-gen` | string counter | api, `admin end-sessions` (worker) | api | none | api RW, worker RW |
| `mcp-bind:<sha256>:<auth_time>` | string (MCP binding) | api; api and worker revoke | api | binding lifetime | api RW, worker RW |
| `acct-mcp-bind:<account>` | set of bindings | api; api and worker revoke | api, worker | binding lifetime | api RW, worker RW |
| `mcp-chain:<sha256>:<auth_time>` | set of sids | api; api and worker revoke | api | binding lifetime | api RW, worker RW |
| `mcp-used:<sha256>` | string (login token marker) | api | api | token lifetime | api RW |
| `ipal:ver` | string counter (IP allow list version) | api, `admin allowlist` (worker) | api | none | api RW, worker RW |

**Users.** Valkey has one ACL user per role that opens a client — `api`, `gateway`, `worker` (also the host
tooling `paddock-server admin …`, which runs in the worker container), `compiler`, `escrow_reader`,
`revocation_issuer` — plus `healthcheck` for the container health check; `default` is off (ADR 0051, plan M12h §14).
A user gets `~<pattern>` (RW) on the keys its code writes and `%R~<pattern>` (R) on the keys it only reads, and
`-@all` plus exactly the commands its code issues, including those inside its Lua scripts; no user holds `~*`, a
command category, or an administrative command. The entrypoint renders the ACL file from
`deploy/compose/valkey/users.acl.tmpl` with the SHA-256 of each role's secret `valkey_<user>_password`, so no plaintext
password is stored. The development and CI stack adds the user `acceptance` for the acceptance helpers.

Deployment: one primary + one replica with Sentinel in production; AOF `everysec`. Loss of Valkey
stops check-ins until it is back and rebuilt (devices keep working, C2); loss of nonces only reopens
the ±300 s replay window for that period, and replayed requests are idempotent anyway.

---

## 9. Identity, users, and login

### 9.1 Responsibilities

```mermaid
flowchart LR
  subgraph P[Paddock]
    um[User & group management<br/>local + synced view]
    lock[Lock / unlock]
    assign[Login assignment per device]
    comp[Compiler: himmelblau.conf,<br/>allow groups, sudoers]
  end
  subgraph AK[Authentik]
    users[(Users, groups)]
    apps[Per-org applications<br/>portal, device-login]
    pol[Policies: org membership,<br/>not locked]
    src[Sources: Entra ID / LDAP / SCIM]
  end
  subgraph D[Device]
    hb[Himmelblau]
    agent[paddock-agent]
  end
  um -->|admin API| users
  lock -->|add to locked group,<br/>revoke tokens| users
  src --> users
  P -->|polls role-group membership| users
  comp --> agent --> hb
  hb -->|OIDC + MFA| apps
  apps --> pol
```

### 9.2 Mapping Paddock organizations to Authentik (A1)

| Option | Pro | Con |
| --- | --- | --- |
| **One shared Authentik, one application + group tree per organization** (chosen) | One component to patch and back up; scales operationally; uses only open-source features | Isolation enforced by Paddock-managed policies; an Authentik superuser sees all organizations |
| One Authentik per organization | Hard isolation | Operations scale linearly; rejected by the concept for Fleet for the same reason |
| Authentik's enterprise multi-tenancy | Built-in separation | Not part of the open-source core (concept: "only Authentik's open-source core") |

Per Paddock organization, the `authentik` adapter creates and owns (idempotently, reconciled every 10 min):

| Authentik object | Name | Purpose |
| --- | --- | --- |
| Group | `paddock.<org_slug>` | Root group; every user of the organization is a member |
| Group | `paddock.<org_slug>.locked` | Membership = locked |
| Group | `paddock.<org_slug>.admins` (+ `.operators`, `.auditors`) | Portal roles |
| Group | `paddock.<org_slug>.g.<group_slug>` | Local Paddock groups |
| Group | `paddock.<org_slug>.d.<device_id>` | Created only for devices with directly assigned users (§9.4) |
| OIDC provider + application | `paddock-device-<org_slug>` | Himmelblau login; grant types authorization code, refresh token, device code; scope `offline_access` (PoC C4) |
| Scope mapping | on scope `profile` of the device provider | emits claim `groups` = the user's `paddock.<org_slug>.*` group names (Himmelblau requests only `openid profile email offline_access`, PoC C1) |
| Policy binding (expression) | on the device application | allow iff member of `paddock.<org_slug>` **and not** member of `.locked` |
| Authentication flow | `paddock-<org_slug>-login`, also set as the brand's device-code flow | Identification stage with user enumeration prevention, **mandatory** MFA stage (`not_configured_action: configure`, never `skip`); upstream sources for this org only |

**Group naming uses `.` as separator** (amended 2026-10-04 after PoC M1): Himmelblau silently drops group
claim values containing `:`. Organization slugs cannot contain `.`, so the names stay unambiguous. One
naming scheme for portal and device groups (no translated claim names).

The portal uses one shared OIDC application `paddock-portal`; its policy admits only members of
any `paddock.*.admins|operators|auditors` group. Paddock derives the organization of an admin from
exactly one such group; an account in admin groups of two organizations is rejected at login (no
cross-organization roles, concept scope).

**Usernames** are globally unique in Authentik. Paddock enforces `local-part@<org verified domain>`
for local users; synced users keep their upstream UPN. Paddock refuses a user whose name collides
with a user of another organization (409 `username_taken`, without revealing the other organization).

**Lock (F2).** Lock = add to `.locked` **and** revoke the user's sessions, access tokens and refresh
tokens in Authentik — both are mandatory (revocation implemented by an `is_active` toggle, ADR 0007 amendment). PoC M1 (C2) showed that Authentik's refresh-token
grant does not evaluate application policies: with the group alone, Hello PIN logins keep working;
with the revocation they fail within ≈ 2 s. Using a group instead of `is_active=false` keeps the lock
effective even when an upstream source sync rewrites user attributes. Unlock removes the membership;
the user then signs in with the device code flow and enrolls a new Hello PIN.

**Synced objects (F13).** Upstream-owned attributes (name, email, password, upstream group
membership) are read-only; Paddock-owned attributes (lock state, Paddock groups, profile
assignments, login assignments) are writable for all users.

**Groups (open point in the concept).** Both: local groups (`paddock.<slug>.g.<group>`) are managed in
Paddock; synced groups are **imported**: Paddock creates a mirror group `paddock.<slug>.s.<group>` whose
membership a worker copies from the upstream group (read-only in Paddock). The mirror gives every group a
claim-safe name, because upstream names may contain `:` or spaces, which Himmelblau drops. Both kinds can
be targets of profile and login assignments. *(Decided 2026-10-04, plan M3a.)*

> **Amendment 2026-10-17 (M8x):** every portal sign-in sends `prompt=login`, so an existing Authentik session never
> satisfies it and the flow `paddock-admin-login` (password and second factor) runs each time. The worker keeps the
> default brand's authentication flow at `paddock-admin-login` (next to the recovery and device-code flows), and the
> portal blueprint binds the stage `paddock-default-login-mfa` (WebAuthn or TOTP, enrolled when missing) at order 31
> of Authentik's `default-authentication-flow`, so no password-only session can be created through Authentik's own
> interfaces (ADR 0007 amendment 2026-10-17).

> **Amendment 2026-11-14 (ADR 0053, plan M12h-2):** a portal administrator account without an authenticator is no
> longer asked to enrol one at sign-in; it enrols through a one-time sign-in setup link (`paddock-recovery` flow)
> created by an organization administrator or, for platform administrators, by the host operator. Administrators that
> existed without a factor at the upgrade enrol once at their next sign-in (`paddock_mfa_enrol_at_login`). Device
> users are unchanged.

### 9.3 Himmelblau configuration

**Decided after PoC M1: Himmelblau 4.x in OIDC mode** (ADR [0019](adr/0019-login-component-himmelblau.md)).
Paddock renders `himmelblau.conf` from the organization's login settings: OIDC issuer and client of
`paddock-device-<org_slug>`, `pam_allow_groups`, Hello PIN on/off, `allow_console_password_only = false`
(the password grant would skip MFA), offline emergency access (default off, portal warning when
enabled), no mapping of directory groups to local groups (A13). The working configuration is recorded
in `docs/poc/M1-report.md`; option names are fixed in `server/internal/compiler/himmelblau/schema.go`.

Binding consequences of the PoC:

- **Login UX:** the first login, and every login after a lock/unlock or after three wrong PINs, uses the
  **device authorization grant** (code/QR at the greeter, approved with MFA on a second device).
  Day-to-day logins use the Hello PIN (online refresh when connected, offline otherwise).
- **`pam_allow_groups` is read at daemon start:** the agent writes the line **explicitly** (an empty
  value denies everyone; a *missing* line allows everyone — so the line is never removed) and restarts
  `himmelblaud` and `himmelblaud-tasks` after every change (≈ 3 s).
- Himmelblau is installed from the official repository with a pinned version and verified key
  fingerprint; non-interactive installation needs `--force-confdef --force-confold`.

The bundle keeps the `login.provider` discriminator (`himmelblau` only in v1) so that a future
alternative does not change the schema version.

> **Amendment 2026-10-17 (M8x):** the pinned Himmelblau version is 4.0.6 (`PADDOCK_HIMMELBLAU_VERSION`). The device
> provider gives the device code ten minutes (`access_code_validity: minutes=10`) and keeps `refresh_token_threshold`
> at zero (a threshold makes Himmelblau refuse every PIN login). The agent writes `cache_timeout = 2592000` (30 days,
> the refresh token's validity) into `himmelblau.conf`: Himmelblau 4.0.x re-seals the refresh token only at a PIN
> authentication, and its background refresh of a cached user would otherwise rotate the token behind the PIN (RR-40,
> ADR 0019 amendment 2026-10-17). It also writes `local_sudo_group = paddock-no-sudo` (a group that never exists) and
> `local_groups_reconcile_interval = 0` and never `sudo_groups`: Paddock alone manages sudo, and Himmelblau's
> local-group task would otherwise remove every account from `sudo` at each sign-in and every five minutes.

### 9.4 Login assignment and suspension (F15)

Each device has a **login assignment** (users and/or groups). The compiler turns it into the
login component's allow list `pam_allow_groups` (bundle field `login.himmelblau.pam_allow_groups`): the
names of the assigned groups. **An empty login assignment means every user of the organization** (allow list
`paddock.<slug>`). Directly assigned users are made members of a per-device Authentik group
`paddock.<org_slug>.d.<device_id>`, created on first direct assignment, whose name is then added to the
allow list. (`login.allow_users` stays in the schema, unused in v1.) Membership changes take effect at
the user's next token refresh without a bundle change; allow-list changes need a `himmelblaud` restart.

- **Suspend:** `login.suspended = true` → `pam_allow_groups =` (present, empty) + daemon restart; the
  agent terminates directory-user sessions with `loginctl terminate-user` for every session whose user
  is not a local system user. Terminating (not locking) is mandatory here: PoC M1 (C5b) showed that the
  GNOME lock screen ignores the allow list.
- The managed local admin authenticates through `pam_unix` and is unaffected.
- Shared devices: assign a group. Audit attribution uses the logged-in user reported by the agent
  (`session.login` events contain only the username and time — no process or command data).

### 9.5 User lock on the device (F2)

A lock in Paddock acts on **two independent paths**; neither waits for the other.

```mermaid
sequenceDiagram
  autonumber
  actor Ad as Admin
  participant API as api
  participant AK as Authentik
  participant C as compiler
  participant A as paddockd (device)
  participant U as User session

  Ad->>API: lock user bob
  API->>API: tx: user.locked = true + outbox (audit, state.org.changed scope=user, priority)
  API->>AK: add to :locked, revoke sessions + refresh tokens
  Note over AK: path 1 — every online login of bob fails
  C->>C: recompile bundles of all devices where bob may log in (priority lane)
  A->>A: check-in (timer, network-up or resume)
  A->>A: apply bundle: bob in login.locked_users
  A->>A: block bob locally (deny list, allow list)
  A->>U: loginctl lock-session for each session of bob
  Note over U: lock screen, unlock refused, offline login refused
  A->>API: event user.lock.applied {user, sessions_locked}
```

**Affected devices** = devices whose login assignment contains the user (directly or via a group)
**plus** devices on which the agent has reported a session of the user in the last 365 days
(`device_user_seen`, fed by `session.login` events). This covers cached credentials on devices the
user is no longer assigned to.

**Priority lane:** user-lock and unlock changes are published as `state.changed.<org>` with
`priority=high`; the compiler consumes them from a separate consumer before other work, without the
2 s debounce. Target: bundle available ≤ 10 s after the admin action.

**Local enforcement on the device** — configuration only, no custom PAM code (concept rule 1):

1. The user is removed from the login component's allow list (`login.allow_users`/groups rendering).
2. The user is written to `/etc/paddock/login-deny` (one username per line, both name forms the login
   component uses, e.g. `dave@acme.test` and `dave`; protected area). **Always rendered** (decided after
   PoC M1: the GNOME/GDM screen unlock ignores account-phase results, so neither Himmelblau's allow list
   nor an account-phase deny list stops an unlock). The standard Linux-PAM module `pam_listfile` is
   enabled through a **`pam-auth-update` profile** shipped in the `paddock-agent` package
   (`/usr/share/pam-configs/paddock-deny`), never by editing generated `common-*` files, in two phases:
   - `auth requisite pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed`
     placed **before** `pam_himmelblau` — blocks login, offline login and screen unlock (PoC C5c diagnostic);
   - `account required pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed`
     — covers paths that skip the auth phase (SSH public-key logins).
   `onerr=succeed` keeps logins working if the file is missing (fail safe, verified in PoC C5c).
   SSH and TTY paths are verified in the M3/M4 acceptance tests.
3. Active sessions: `loginctl lock-session <id>` for every session of the user → the desktop shows
   the lock screen; unlock runs through PAM and is refused by step 1/2. Per organization setting
   `user_lock_session_action: lock_screen | terminate` (default `lock_screen`); `terminate` uses
   `loginctl terminate-user` and loses unsaved work.
4. The lock persists locally while the device is offline. It is lifted only by a newer signed bundle.

**The agent runs before anyone logs in.** `paddock-supervisor.service` is `WantedBy=multi-user.target`
and has **no** dependency on `network-online.target`, so it starts at boot, runs at the login screen,
and works in the background regardless of user sessions. Locks, unlocks, configuration and commands
are applied as soon as a check-in succeeds.

**Lock propagation (replaces the concept table):**

| Situation | Behaviour |
| --- | --- |
| Device online, user locked | Session locked, login refused at the next check-in (≤ 6 min, usually seconds after a network or resume event); online authentication fails immediately through Authentik |
| Device offline at the time of the lock | Offline login with cached credentials remains possible **until the device's next contact** |
| Device comes online | Event-triggered check-in → lock applied within seconds |
| Exposure must end even without contact | Not possible on a device that never connects; dead man's switch (F14) and encryption are the remaining controls |
| Unlock | Allow list restored at the next check-in; online login works again once Authentik membership is removed |

**PoC result (M1, `docs/poc/M1-report.md`):** (a) Himmelblau's allow list refuses offline logins —
PASS; (b) GNOME screen unlock with the allow list — FAIL; (c) `pam_listfile` in the account phase —
offline PASS, unlock FAIL; in the auth phase — unlock refused, fail safe. Hence step 2 as above.

### 9.6 Admin authentication and step-up

- Portal login: OIDC authorization code + PKCE against `paddock-portal`, handled by the `api` role as
  BFF. The browser holds only an encrypted, HttpOnly, `SameSite=Strict` session cookie (AES-256-GCM,
  key from OpenBao KV loaded at start, rotated monthly with one previous key accepted). Session
  lifetime 8 h, idle 30 min.
- **Step-up** for reveal, Lock, Destroy, approvals, profile class changes to Full: a new
  authorization request with `prompt=login`, `max_age=0` and the Authentik flow
  `paddock-stepup` (WebAuthn required). The resulting ID token (`auth_time` ≤ 300 s old) is
  attached to the action and stored with it (§14.3, ADR 0014).

| Portal role | May |
| --- | --- |
| `org_admin` | Everything in the organization, including reveal, Lock, Destroy approval |
| `org_operator` | Devices, users, profiles, commands except reveal, Lock, Destroy |
| `org_auditor` | Read-only: audit log, attention list, evidence integrity; evidence export *(planned: M10)* |
| `platform_admin` | Create organizations, manage releases; **no** access to organization data |

**Amended 2026-10-16 (ADR 0034, plan M8s):** the step-up keys on the *effective* class of a permission profile
(class `full`, or `restricted` with a root-equivalent command) for create, change, assign and scope changes, and on
the *tier* of a managed-file path (sensitive paths need `org_admin` with a step-up; denied paths are refused). An API
token never satisfies a step-up. Sessions have a server-side record in Valkey (`sess:<sid>`): logout, a step-up
whose `groups` claim resolves to another role, a role change or a deactivation found by the worker, and the platform
action "end all sessions" end them immediately. The step-up flow validates with WebAuthn only.

> **Amendment 2026-10-17 (M8x):** the login callback refuses an ID token without `mfa` in `amr`
> (`/login-denied?reason=mfa_required`, audited as `admin.login` denied); the development stack alone may switch
> this off (`PADDOCK_LOGIN_MFA_OPTIONAL`). A refused sign-in names its reason (`no_role`, `multiple_organizations`,
> `multiple_roles`, `platform_and_organization`, `organization_inactive`, `key_store_sealed`). `GET /api/v1/me` carries
> `step_up_valid_until`, which the portal shows (ADR 0034 amendment 2026-10-17).

> **Amendment 2026-10-18 (M8f):** the step-up's authorization request carries `max_age=20` (below the 30 s window of
> the escrow-reader and the revocation-issuer), so a repeated step-up is possible 20 s after the previous one
> (ADR 0034 amendment 2026-10-18). The step-up provider carries the mapping `io.paddock/scope-stepup-mfa` (scope
> `paddock_stepup`), whose claim `paddock_mfa_classes` names the authenticator classes the step-up's login validated;
> the callback refuses every step-up token without the WebAuthn class, so Paddock itself checks the factor that
> Authentik's `amr` does not distinguish (ADR 0034 amendment 2026-10-18, ADR 0007 amendment 2026-10-18).
> The portal sign-in validates an existing authenticator (WebAuthn or TOTP, a recovery code counts as TOTP, RR-62;
> stage `paddock-admin-login-mfa`) and then
> enrols WebAuthn for an account without a WebAuthn device (stage `paddock-admin-login-webauthn`); TOTP stays usable
> for Authentik's own interfaces and the device login. *End all sessions* also ends the Authentik browser sessions of every
> portal user (the platform admins group and every organization's role groups) through Authentik's bulk delete, inside
> the same audited action as an external call (`ActionRunner.RunExternal`, at most 80 s for the Authentik part); a
> failure there is recorded after the Paddock sessions ended (ADR 0034 and ADR 0007 amendments 2026-10-18).

> **Amendment 2026-10-26 (ADR 0045):** one identity may hold the platform role and exactly one organization
> role. A session carries exactly one of them; the sign-in lands in the organization role and `GET /api/v1/me`
> names the other as `alternate_role`. `POST /api/auth/switch` starts a new sign-in through Authentik for the
> other role: the callback opens a new session (new record, the other account row, no step-up), deletes the
> previous session's record inside the login's transaction and records one `admin.login` with `previous_role`.
> The step-up callback accepts a step-up token whose groups grant the session's role next to the other one.
> `platform_and_organization` is no longer a denial reason; `role_not_granted` (a switch whose role the fresh
> `groups` claim does not grant) is. Several organizations per identity stay denied (`multiple_organizations`).

> **Amendment (M14, ADR 0044):** `paddockctl mcp login` signs an administrator in through Authentik's device
> authorization grant on the public provider `paddock-mcp` (same login flow and MFA as the portal); the api verifies
> the ID and access tokens, resolves the role as at login and keeps an MCP session record in Valkey next to the portal
> sessions, so logout, role change, deactivation and end-all end it; MCP sessions are restricted by the scope's MCP
> policy and the administrator's write opt-in and never satisfy a step-up (ADR 0034 decision 3 applies to API tokens
> and MCP sessions alike).
>
> **Amendment 2026-10-29 (PDK-498):** the WebAuthn enrolment of the portal sign-in (stage
> `paddock-admin-login-webauthn`) runs only for an account without a WebAuthn device that is a direct member of
> `paddock.platform.admins` or of an organization's `admins`, `operators` or `auditors` group (policy
> `paddock-admin-login-webauthn-administrator` next to `paddock-admin-login-webauthn-missing`). An end user who
> approves a device sign-in through the brand sign-in is not asked to enrol a passkey (ADR 0034 and ADR 0007
> amendments 2026-10-29).

> **Amendment 2026-11-06 (M12, plan M12 amendment 2026-11-04):** the **access review** is an auditor-visible report of
> who holds which role and what they did with it: role members and their changes, administrator accounts and last logins,
> API tokens created or revoked in the period, reveals and diagnostics downloads, step-up counts per actor (successful
> events of a step-up actor; denied events with `step_up_required`), revoked sessions, break-glass accounts and the
> destructive actions (revocation approvals, escrow destruction, retirement, user locks). It reads snapshots: the roles
> come from the worker's five-minute snapshot of the Authentik groups (RR-112). The organization report is read **by
> role, under the same rule as the audit log** (`org_admin`, `org_auditor`; the operator is refused), with no
> organization switch; the platform report belongs to `platform_admin`. `audit_search_recorded` does not decide who may
> read it, only whether a view is recorded. The api reads the role tables through read-only grants and never writes
> them.

---

> **Amendment 2026-12-08 (planned for 0.1.0-alpha.12: plan M21, ADR 0061 — Accepted):** four-eyes approval. An organization can require that a
> change which grants root in effect or writes a sensitive path (the changes that need a step-up through
> `requireRootGrant` and `requireSensitiveFile`, the dead man's switch, software sources and the managed-file settings)
> takes effect only after a second organization administrator approved it. The refused operation answers 409
> `approval_required`; a `change_request` stores it; the approver executes it with a step-up of their own, and the
> executed change names the request in its audit event. Off by default; Lock and Destroy keep their own two-person
> path (§12.3).

> **Amendment 2026-12-09 (M21, ADR 0061, PDK-1182):** the four-eyes gate sits behind the role and step-up checks.
> `PUT /api/v1/settings/approvals` needs `org_admin` with a step-up; switching on needs two active members of the
> organization's administrators group in the identity provider, counted at the request (409 `second_admin_required`,
> 502 `upstream_unavailable` when the group cannot be listed); switching off while on is itself a gated change.
> Requesting and approving need `org_admin` with a step-up of their own, so an API token can do neither; the requester
> gets 403 `self_approval` on approve. Reject and cancel need no step-up. A request expires after 7 days. A platform
> operator who must remove the control because the organization lost its second administrator runs
> `paddock-server admin four-eyes disable --org <slug> --reason <text>` on the host, audited in the organization's log
> as `organization.four_eyes_disabled_by_platform`. Runbook: `docs/operations/approvals.md`.

## 10. Permission profiles and sudo

### 10.1 Ownership (A13)

**Paddock alone determines sudo rights.** Himmelblau and SSSD are configured to grant no sudo and
to map no directory group onto a local sudo-granting group. The agent's `sudo` reconciler enforces:

- `/etc/sudoers` equals the distribution default plus `@includedir /etc/sudoers.d`, checksum-protected.
- Members of `sudo`, `admin`, `wheel` are exactly the organization's break-glass accounts (`break_glass_accounts`
  setting; from M4 the managed local admin `paddock-admin`); any other member is removed
  (drift correction, F1) and reported as `tamper.sudo_group_member` with the username.
- `/etc/sudoers.d/` contains only `README`, Paddock-generated files, and files from packages listed
  in an allow list in the bundle; any other file is moved to `/var/lib/paddock/quarantine/` and reported.

**A user in a sudo-granting group without a Paddock profile** is therefore removed from the group at
the next apply and receives exactly the effective profile (possibly None). The portal shows the
finding on the device and the user.

> **Amendment 2026-10-17 (M8x):** never the last administrator. A privileged group that has no break-glass account
> as a member keeps every member; the agent reports each once per daemon run as `tamper.sudo_group_member` with
> `removed=false` and `reason=last_admin`, and removes the foreign members once a break-glass account (or the managed
> local administrator) is a member (ADR 0008 amendment 2026-10-17). A break-glass account counts as present only if
> `getent passwd` resolves it and its `/etc/shadow` entry exists and does not start with `!` or `*`; a missing or
> locked account does not unlock the cleanup (fail safe).

### 10.2 Effective profile

```mermaid
flowchart TB
  g[Global assignments]
  gr[Group assignments<br/>all groups of the user]
  u[User assignments]
  dg{Assignment scoped<br/>to a device group?}
  g --> dg
  gr --> dg
  u --> dg
  dg -->|no scope, or device in scope| merge
  dg -->|device not in scope| drop[ignored for this device]
  merge[Merge per device and user] --> cls[class = max None &lt; Restricted &lt; Full]
  merge --> cmds[commands = union of allowlists]
  merge --> sc[scalars: user over group over global;<br/>among groups the most restrictive]
  cmds --> re{any root-equivalent<br/>command in union?}
  re -->|yes| full[treated as Full for detection<br/>+ portal warning]
  re -->|no| keep[class unchanged]
  cls --> out[Effective profile + derivation]
  full --> out
  keep --> out
  sc --> out
  out --> gen[sudoers.d file per user per device]
```

- **Device-group scope (decided):** `profile_assignment.device_group_id` (nullable). An assignment
  with a scope applies only on devices in that group. The effective profile is therefore computed per
  `(user, device)`; the compiler caches it per `(user, set of device groups of the device)`.
- **Root-equivalent catalog:** `server/internal/domain/profile/rootequiv.go` holds a versioned list
  (package managers, `systemctl edit`, `docker`, editors/pagers with shell escape, interpreters,
  `chmod`/`chown` on arbitrary paths, `tee`, `cp`, `mv`, `dd`, `mount`, `insmod`, …). A command entry
  matches by absolute binary path; wildcard arguments on a catalog binary count as root-equivalent.
- **Scalars:** `require_password bool` (most restrictive: `true`), `timestamp_timeout_min int`
  (most restrictive: lowest), `lecture always|once|never` (most restrictive: `always`).
- **Determinism:** inputs are sorted (commands lexicographically, users by ID) before rendering; the
  acceptance gate requires byte-identical output for permuted inputs (property test, §22).

### 10.3 Generated sudoers file

File name `paddock-u-<first 16 hex chars of sha256(username)>`. sudo ignores files in `includedir`
whose names contain `.` or end in `~`; usernames such as `alice@example.org` therefore never appear
in file names. **The bundle carries structured entries; the device renders the file** (shared renderer
`pkg/sudoers`) and uses the user's numeric UID resolved through NSS as user spec (`#<uid>`), so a local
account with the same short name can never match. The compiler validates every entry with the same renderer
and a placeholder UID before signing. *(Decided 2026-10-04, plan M3a.)* Content, as rendered on the device:

```
# Managed by Paddock. Do not edit. Bundle 4182, profile digest 9c1f…
Defaults:#120034 lecture=always, lecture_file=/etc/paddock/sudo_lecture, timestamp_timeout=5
#120034 ALL=(root) /usr/bin/systemctl restart nginx.service, /usr/bin/journalctl
```

**sudo implementations (amended 2026-10-05, M3b):** Ubuntu 26.04 ships `sudo-rs` as `/usr/bin/sudo`; it rejects the
`lecture_file` setting. `pkg/sudoers` therefore renders two flavors (`Classic`, `SudoRS`) that differ only in that
line; the agent detects the active implementation on every apply and validates with its matching `visudo`. Paddock
does not switch the distribution's sudo implementation. `sudo-rs` 0.2.x accepts numeric user ids with at most 9
digits; the agent therefore pins Himmelblau's `idmap_range = 200000-999999999` on every device. **This range must never
change** (it would change directory users' UIDs and orphan their home directories). The compiler validates the Classic
flavor only (Debian's `sudo-rs` lags behind Ubuntu's); the SudoRS flavor is Classic minus one line, proven by test. **Residual risk:** on `sudo-rs` devices the organization's
lecture text (concept layer 2, "Notice") is not shown at `sudo` — users see the default lecture. The notice must then
come from another channel. **Resolved (M4a):** the device notice is shown on the login screen and at session start
(notice reconciler), so the organization's text reaches `sudo-rs` users before they can use privileges.

Apply procedure on the device:

1. Copy the current file to `/var/lib/paddock/rollback/`.
2. Write the new content to `/etc/sudoers.d/.paddock-tmp-<random>` (ignored by sudo because of the dot), `fsync`.
3. `visudo -c -f <tmp>`; on failure delete the temp file, report `sudo.apply_failed`, stop.
4. `rename(2)` into place (atomic).
5. `visudo -c` over the whole configuration; on failure restore the rollback copy with `rename(2)`
   and report `sudo.apply_failed`. The compiler also runs `visudo -c` on the rendered content in a sandbox
container before signing (defence in depth).

---

## 11. The agent

### 11.1 Processes and files

```mermaid
flowchart TB
  systemd[systemd]
  sup[paddock-supervisor<br/>tiny, rarely updated<br/>holds release public key]
  agentA[/opt/paddock/agent/A/paddockd/]
  agentB[/opt/paddock/agent/B/paddockd/]
  cur[[/opt/paddock/agent/current → A]]
  rev[/opt/paddock/revoke/paddock-revoke<br/>separately signed/]
  hb[Himmelblau]
  fd[fleetd]

  systemd -->|paddock-supervisor.service<br/>WatchdogSec=60| sup
  sup -->|exec, health via unix socket| cur
  cur --> agentA
  sup -. staged .-> agentB
  agentA -->|exec with signed token| rev
  agentA -->|configures, monitors| hb
  agentA -->|monitors| fd
  fd -->|monitors agent via osquery policy| agentA
```

| Path | Content |
| --- | --- |
| `/opt/paddock/supervisor/paddock-supervisor` | supervisor binary (from Debian package `paddock-supervisor`) |
| `/opt/paddock/agent/{A,B}/paddockd` | agent versions; `current` symlink |
| `/opt/paddock/revoke/paddock-revoke` | revocation module (package `paddock-revoke`) |
| `/etc/paddock/agent.yml` | server URL, proxy; protected |
| `/var/lib/paddock/identity/` | keys (0700 root) |
| `/var/lib/paddock/state/` | applied bundle version, `seq`, dead-man's-switch counters |
| `/var/lib/paddock/spool/` | outgoing events (bounded 50 MiB, oldest non-tamper events dropped first, drop is itself an event) |

Everything is Go, `CGO_ENABLED=0`, statically linked, `linux/amd64` and `linux/arm64`.

**Sandboxed unit (ADR 0051 decision 5, plan M12h decision 13).** `paddock-supervisor.service` and
`paddock-disk-setup.service` run with `LockPersonality`, `RestrictRealtime`, `ProtectKernelLogs`, `PrivateTmp` and
`SystemCallFilter=~@obsolete @cpu-emulation` (ADR 0051 amendment 2026-11-08). The agent and every tool it starts
(apt, dpkg, cryptsetup, visudo, `paddock-revoke`) inherit them; transient units started with `systemd-run`
(supervisor upgrade, uninstall helper, desktop notifications) do not. `ProtectClock`, `RestrictSUIDSGID`,
`ProtectHostname`, `NoNewPrivileges`, `~@mount`, `ProtectKernelTunables`, `SystemCallArchitectures=native` and
`ProtectSystem` stay off; the unit file names why. None of the directives touches the A/B switch, the self-test or
the rollback (§11.2).

**Parent rule for managed paths (ADR 0051 AG-1, plan M12h decision 12).** Every write, rename and delete of a
reconciler (files, software, login, sudoers quarantine) and of the uninstall resolves the parent directory component
by component from `/` with `O_PATH|O_NOFOLLOW|O_DIRECTORY` and acts relative to the final directory descriptor
(`openat`, `renameat`, `unlinkat`). A component that is a symlink or not a directory, not owned by root, writable by
others (except the sticky root-owned `/tmp` and `/var/tmp`), writable by a group other than gid 0, or group-writable
and carrying an access ACL (PDK-963) refuses the operation: the resource fails with `parent_not_trusted`, nothing is
written. Writes into the agent's own layout (`/var/lib/paddock`, `/etc/paddock`) keep the plain atomic write.

### 11.2 Update with A/B, self-test, watchdog (design contract 1–6)

```mermaid
stateDiagram-v2
  [*] --> Running_A
  Running_A --> Staging: check-in announces release R for this wave
  Staging --> Staging: download artifact to B, verify minisign signature with supervisor key
  Staging --> SelfTest: supervisor runs B --self-test
  SelfTest --> Running_A: self-test fails (report agent.update_failed)
  SelfTest --> Switching: start, server reachable, signature verify, config readable, health endpoint OK
  Switching --> Probation: current → B, restart
  Probation --> Running_B: healthy for 10 min and one successful check-in
  Probation --> Rollback: unhealthy / no check-in within 10 min / crash loop
  Rollback --> Running_A: current → A, restart, report agent.rolled_back
```

- Self-test runs B in `--self-test` mode with a timeout of 120 s; it must not apply state.
- "Server reachable" in the self-test accepts an unreachable server as **inconclusive**, not failed;
  the switch is then deferred until a check-in succeeds (fail safe: an offline laptop never rolls forward blind).
- **Staged rollout:** waves are percentages of the organization's devices by `hash(device_id) mod 100`:
  1 % → 10 % → 50 % → 100 %, minimum 24 h per wave. The worker stops a release automatically when
  `rolled_back + update_failed` **reaches** max(3 devices, 2 % of the eligible devices), and alerts (thresholds configurable per rollout; amended 2026-10-04, M2b).
- **After the last wave** the release becomes the fleet's *current release*: it is offered to every device that runs
  another version, including newly enrolled ones. Auto-stop stays active for the current release: failures are
  counted over a sliding 7-day window against the devices offered the release in that window, with the same
  thresholds; reaching them sets the rollout to `halted`, and no release is offered until a platform admin resumes it
  or starts a new rollout. Rollouts are platform-wide (releases are platform objects); waves use `hash(device_id)`.
  A resume returns the rollout to `completed` or `running` (whichever it was) and restarts failure counting at the
  resume time, so failures from before the halt do not re-halt it. *(Decided 2026-10-04 after M2b / M2.1.)*
- **Failed rollback** (ADR 0024, 2026-10-12): if the flip back fails, the new agent keeps running (fail safe), the
  supervisor reports `rollback_failed` (`agent.update_failed` with that outcome → audit `device.agent_rollback_failed`,
  counted like `rolled_back`), keeps the probation log as a pending rollback and retries the flip with bounded
  back-off (10 s doubling to 5 min) until it succeeds, then reports `rolled_back`. The device appears on the attention
  page as `agent_rollback_pending`. No downgrade through the update channel; the operator's way back is the retry or a
  manual flip of `current`. An unreadable probation log is rebuilt from the slots (plan M2b decision 16, amendment
  2026-10-12).
- The supervisor's own update happens only through the distribution package (`apt`), never through the agent channel.

> **Amendment 2026-10-17 (M8d, ADR 0037):** the bullet "the supervisor's own update happens only through the
> distribution package (`apt`)" is replaced. Once the current release's rollout completed, v2 bundles carry its
> `paddock-supervisor` package per architecture (`agent.supervisor_packages`, SHA-256 in the signed bundle). An agent
> of that same release whose policy allows updates installs a newer package through the transient systemd unit
> `paddock-supervisor-upgrade` (`paddockd supervisor-upgrade`, outside the supervisor's cgroup): it keeps a copy of the
> binary and unit file, runs `dpkg -i` (15 min), waits up to 10 min for a check-in of the agent with a stable
> supervisor process and restores the copy otherwise; the outcome is `agent.supervisor_updated` (audit
> `device.supervisor_updated` / `device.supervisor_update_failed`) and never counts toward a rollout threshold. The
> supervisor still never updates itself. The agent update policy (`automatic` | `manual`, organization with group
> overrides, `agent.update_policy` in the bundle) gates agent, supervisor and fleetd upgrades; *Update agent now*
> overrides it for one device (§6.7).

### 11.3 Reconcilers (apply engine)

Fixed resource types, each idempotent, each with `Plan()` (diff without changes) and `Apply()`:

| Type | Manages |
| --- | --- |
| `file` | content, mode, owner of files below an allow-listed prefix set |
| `sudo` | §10 |
| `login` | Himmelblau (or SSSD) config, allow lists, suspension, session termination |
| `local_admin` | account existence, groups, password rotation (§12.2) |
| `apt_hold` | `apt-mark hold/unhold`, `/etc/apt/preferences.d/paddock` for version pins, `Unattended-Upgrade::Package-Blacklist` |
| `updates` | `unattended-upgrades` config for daily security updates; systemd timer `paddock-updates.timer` for regular upgrades |
| `systemd_unit` | enable/active state of listed units (agent, fleetd, Himmelblau, time sync) |
| `luks` | keyslot policy, TPM2+PIN enrollment, recovery key, header escrow (§12.4) |
| `time` | NTP enabled (`systemd-timesyncd` or `chrony`), drift report |
| `playbook` *(not scheduled)* | the slot in the apply order is reserved; no reconciler exists |

Apply order: `time` → `systemd_unit` → `file` → `apt_hold` → `updates` → `local_admin` → `sudo` →
`login` → `luks` → `playbook` *(not scheduled)* → **re-verify protected areas** (so a playbook cannot silently change
them; any change it made is reverted and reported as `config.playbook_touched_protected` *(not a registry code; defined with the playbook)*).

> **Amendment 2026-10-08 (M5b):** `apt_hold` and `updates` are delivered as the optional top-level
> bundle section `updates` (schema v2), not as resource entries; the agent maps it to one internal
> `updates` reconciler (holds included) at the `apt_hold`/`updates` position of the apply order.
> Reason: an agent rejects bundles with resource types it does not know, so a new resource type would
> stop bundles on devices that have not received the agent update yet during a staged rollout.
> New capabilities are added as optional top-level sections (as `inventory`, `revocation`, `dms`).

> **Amendment 2026-10-18 (M8h):** the agent maps the `hostname` section to the internal resource `hostname`,
> applied **first** (`hostname → time → file → systemd_unit → updates → login → sudo`). The reconciler runs
> `hostnamectl hostname <name>` (static and transient name; systemd clears the pretty name for a valid host name, ADR
> 0041 amendment 2026-10-18), keeps the first `127.0.1.1` line of `/etc/hosts`
> at the name (unless the bundle manages `/etc/hosts` as a file) and restarts `avahi-daemon.service` when it is active,
> because Avahi reads the host name only at startup. It never reboots and never touches NetworkManager, resolved, DNS
> or `/etc/hostname` directly. A local rename is drift (`config.drift_corrected` with `resource_ids: ["hostname"]`),
> not a tamper event. `ProtectHostname=` is never set on the Paddock units: the agent would report a stale name from
> its own UTS namespace. ADR [0041](adr/0041-device-hostname.md).

> **Amendment 2026-10-24 (M13a, ADR 0042):** the agent maps the optional `software` section to the internal resource
> `software`, applied after `updates` (`hostname → time → file → systemd_unit → updates → software → login → sudo`). It
> owns `/etc/apt/sources.list.d/paddock-*.sources` (deb822, per-source `Signed-By`), `/etc/apt/keyrings/paddock-*.gpg`,
> `/etc/apt/preferences.d/51paddock-software` (forbid pins, priority −1), the installs and removals of catalog
> packages and the record of what it installed. Holds and version pins stay with the `updates` reconciler; the
> compiler merges the catalog's `hold` and `required pinned` results into `updates.holds`. Removals need a check-in
> within 15 minutes; a dpkg lock is retried at the next drift pass; every operation is simulated first and refused
> when it would remove other packages.

> **Amendment 2026-11-09 (M13c, plan M13c decisions 5 to 7):** the `software` section carries `windows`, the union of
> the maintenance windows of the device's groups (only groups with a window count; none means no restriction).
> Outside every window the software reconciler still writes sources, keyrings, pins, Flatpak remotes and masks, but
> defers the installs, reinstalls, moves to a pinned version and removals of the policy, APT and Flatpak, and reports
> them `pending/outside_window`; the first drift pass inside a window runs them. A package of an `urgent` assignment is
> never deferred; a user's self-service operations are never deferred. A timezone the device does not know is
> evaluated in UTC (`window_timezone_unknown` in the status message). The repository credential file
> `/etc/apt/auth.conf.d/paddock-repo.conf` of plan M13c decision 15 is not written yet (PDK-812).

> **Amendment 2026-11-02 (M11, ADR 0033):** a bundle with `mode: report_only` is **planned, not applied**. The applier runs
> `Plan` for every resource of the bundle and for stale managed files, and never calls a reconciler's `Apply`, the deny
> list or the removal of stale files. It reports `bundle.applied` with `mode: report_only`, `changed: 0` and one
> outcome per resource: `pending` with the planned change lines (at most 50 lines of at most 256 bytes; a longer list
> ends with `… and N more`; file names, unit names, user and group names, never contents), `applied` for an empty plan,
> `failed` with the message for a plan error. The agent still caches the bundle and sets the applied version. While the
> current bundle is report-only the drift loop and the local administrator manager do not run; revocation, the LUKS
> tick, the dead man's switch, commands (`rotate_admin_password` is answered `failed` with reason `report_only`) and
> the agent's and supervisor's own updates are unchanged. The first enforced bundle after report-only applies as any
> bundle. The read-only `paddockd preflight` checks an installed device before adoption.

> **Amendment 2026-12-08 (planned for 0.1.0-alpha.13: plan M22; ADR 0062 Accepted, ADR 0063 Proposed):** a `file` resource may name up to four
> **triggers** from a closed list (`systemd_daemon_reload`, `update_ca_certificates`, `dconf_update`,
> `reload_unit:<unit>`, `restart_unit:<unit>`); the applier runs the triggers of the files that changed once, after
> the file resources, as fixed commands, and retries a failed one at the next drift pass. Files below
> `/usr/local/share/ca-certificates/paddock/` become manageable. Two internal resources join the order:
> `hostname → time → file → (file triggers) → network → systemd_unit → updates → software → desktop → login → sudo`.
> `network` owns `/etc/NetworkManager/system-connections/paddock-*.nmconnection`, the CA files `net-*.crt` and the
> device's WireGuard keys, never touches a connection it did not write, and switches a Paddock WireGuard connection
> off when three check-ins in a row fail after it came up and a probe check-in with the tunnel down succeeds (a
> failed probe means the server is down: the tunnel comes back up). `desktop` owns a dconf system database with
> locks (`/etc/dconf/db/local.d/00-paddock`, its lock file, `/etc/dconf/profile/user`) and the login-screen file
> `/etc/dconf/db/gdm.d/91-paddock-desktop`.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** built as
> the amendment of 2026-12-08 says, with these additions.
> - **Triggers.** Fixed commands without a shell, 120 s each, once per pass in the order `systemd_daemon_reload`,
>   `update_ca_certificates`, `dconf_update`, reloads, restarts (`systemctl try-restart`; a unit named by both gets the
>   restart). A failed trigger stays pending in `managed.json`, fails the files that name it with `trigger_failed:
>   <trigger>` and is retried with a persisted back-off from 5 minutes to 24 hours in drift passes and at once in every
>   apply pass; the device is listed under attention (`trigger_failed`). Removing any file below the CA root makes
>   `update_ca_certificates` pending. A pending trigger that no file of the bundle and no removal still names is dropped.
> - **`network`.** Record `/var/lib/paddock/network/state.json`. Keyfiles are `paddock-<name>.nmconnection` (0600
>   root), the connection UUID is derived from device and profile ID, a WireGuard interface is `wg-` plus eight hex
>   digits of the SHA-256 of the profile ID; two entries that would share a keyfile or an interface are both held with
>   `name_conflict`. A profile whose secret does not open or whose CA is missing keeps its existing files and reports
>   `failed`. After a keyfile of an **active** WireGuard connection changed (a key rotation included), the agent
>   reloads and runs `nmcli --wait 30 connection up` for that connection only; it never starts a connection that was
>   not active, never runs a `down` for it, retries a failed attempt after 60, 300 and 900 seconds and reports
>   `reactivate_failed` (plan M22 decisions 99 and 102). A local change of a Paddock keyfile or certificate is drift
>   (`config.drift_corrected`), not a tamper event.
> - **WireGuard guard** (ADR 0066 decision 9; plan M22 decisions 59 to 62 and 101). It acts only on active WireGuard
>   connections of the record. After three check-ins in a row without an HTTP response it takes them down and makes one
>   probe check-in. Probe reached: they stay down, `network.profile_disabled` is emitted once per series, and a profile
>   with `autoconnect: true` is held with `autoconnect=false` for 300 s, then 900 s, then 3600 s; at the hold's end the
>   agent writes the keyfile as the bundle says and brings the connection up itself, unless the user connected or
>   disconnected it meanwhile. Probe not reached: the connections come up again, nothing is emitted, and the guard
>   waits for three more failures and at least 60 minutes. The connections taken down for a probe and every series
>   are saved before the action, so an agent restart leaves no VPN switched off without an entry in the portal.
> - **`desktop`.** Without a section the three files are removed and `dconf update` runs; `/etc/dconf/profile/user`
>   stays. The effective policy is the strictest over the organization's row and the rows of the device's groups.
> - **Uninstall** (plan M22 decision 100). Before the final report the helper sets `autoconnect=false` in Paddock's
>   WireGuard keyfiles and takes those connections down; nothing else of the network is touched until the report
>   returned (delivered or given up after 30 minutes). Then `leave` removes the WireGuard keyfiles and
>   `/var/lib/paddock/network/` and keeps Wi-Fi profiles and CA certificates; `reset` removes all of them. The report
>   names the step as `after_report`; the local `result.json` has its real result.
> - **Diagnostics.** The bundle contains no file below `/var/lib/paddock/network/`, no NetworkManager keyfile and not
>   `enc.key`.

### 11.4 Commands

Commands are delivered in the check-in response, signed individually (DSSE,
`application/vnd.paddock.command.v1+json`) by the `command-signing` key, revocation commands by the
`revocation-signing` key.

```json
{
  "command_id": "e3b0…",
  "device_id": "0b6d…",
  "organization_id": "5c1e…",
  "type": "install_now",
  "params": { "packages": ["openssl"] },
  "issued_at": "2026-10-03T08:00:00Z",
  "expires_at": "2026-10-04T08:00:00Z"
}
```

| Type | Default TTL | Idempotency |
| --- | --- | --- |
| `install_now` | 24 h | by `command_id`; re-delivery returns stored result |
| `rotate_admin_password` | 7 d | by `command_id` |
| `delete_self_lock` | 30 d | by `command_id` |
| `escrow_luks_header` *(dropped; header escrow is part of the `luks` reconciler, §12.4)* | — | — |
| `collect_status` | 1 h | by `command_id`; the device announces its upload once with `POST /v1/diagnostics` (§17.2) |
| `lock` | 30 d | by `command_id`; device-bound token |
| `destroy` | 30 d | by `command_id`; device-bound token |

Expired commands are marked `expired` and never executed (platform outage question). Results go to
`POST /v1/commands/{id}/result`; the agent stores executed command IDs for 60 days to drop duplicates.

> **Amendment 2026-10-17 (M8d, ADR 0037):** command `uninstall` (7 d, params `mode` = `leave` | `reset`,
> `clear_tpm`, `keep_local_admin`): the agent accepts it, copies itself to `/root/paddock-uninstall/` and, once the
> result was accepted, runs `paddockd uninstall` in the transient unit `paddock-uninstall`; the final event
> `agent.uninstalled` retires the device (`device.retired` with reason `uninstalled`). The request can be cancelled
> while the command is not delivered. Runbook `docs/operations/uninstall.md`.

> **Amendment 2026-10-17 (M8e, ADR 0039):** command `encrypt_disk` (7 d, params `{conversion_id}`): the agent runs
> the preflight, escrows the conversion key and prepares the in-place encryption of the root volume for the next
> restart (§12.4); it never restarts the device. Command `encrypt_disk_abort` (7 d, params `{conversion_id}`), sent
> when an administrator cancels after delivery: the agent discards the preparation and answers `{aborted: true}`, or
> refuses with `not_abortable` once the device has restarted into the encryption. Older agents fail both with
> `unsupported_type`. Runbook `docs/operations/in-place-encryption.md`.

> **Amendment 2026-11-06 (M12, ADR 0048, plan M12):** command `collect_status` (1 h, params `{request_id, reason}`)
> asks the device for a **diagnostics bundle**. The agent answers asynchronously: the handler validates and queues the
> command (at most four waiting; a full queue answers `failed` with `collect_failed`) and one worker collects the closed
> content list of ADR 0048 decision 2 (Paddock's own state, journals of Paddock's units, managed configuration; no home
> directories, no identity state, no `bundle.dsse`: the archive carries `paddock/bundle-redacted.json`). The archive is
> sealed on the device (AES-256-GCM with a random key and the command ID as additional data, the key RSA-OAEP-wrapped to
> the `escrow-wrap` key), announced with `POST /v1/diagnostics` and uploaded with a presigned PUT into the escrow bucket
> below `org/<org>/devices/<device>/diagnostics/`; the result is `{uploaded, files, bytes, truncated_entries,
> notified_sessions}` or `{uploaded: false, reason}`. Before the upload the agent shows a notice in every active graphical
> session. The gateway has no database: a command counts as pending for the announcement while it is held in
> `cmd:<device_id>`, so a cached but not yet delivered command is accepted (202). The bundle is stored 7 days
> (`device_diagnostics`, §16.1), downloaded only by `org_admin` and `org_operator` with a step-up (§17.1) and never
> readable by the auditor or a platform role. Runbook `docs/operations/diagnostics.md`, privacy text
> `docs/compliance/privacy.md`.

> **Amendment 2026-12-08 (plan M20, ADR 0059; shipped with 0.1.0-alpha.12):** an `uninstall` command can be requested with
> `delivery: release_file` (stored in the command's params; the command is still delivered online when the device checks
> in first, and its ID makes both paths one execution). The worker stores its signed envelope in `device_release_file`
> while the command is open, an organization administrator downloads it after a step-up
> (`GET /api/v1/devices/{id}/uninstall/release-file`, `device.release_file_downloaded`), and root runs `paddockd
> unenroll --release <file>` on a device that cannot reach the server; it exits 0 when the removal started, 1 on a
> refusal, 2 on a usage error, 3 deferred, 4 when only the device's own evidence shows a removal and 5 when the outcome
> is unknown. The agent verifies the file like a delivered command (signature, device, organization, type, expiry, not
> executed before) and runs the same removal. There is no removal without a signed command. Runbook
> `docs/operations/uninstall.md`.

### 11.5 Events and detection (layer 3)

| Check | Interval | Event (registry code) |
| --- | --- | --- |
| Drift loop over every resource of the applied bundle: re-plan and correct what changed | 300 s | `config.drift_corrected` (`device.config_drift_corrected`) |
| `/etc/sudoers` hash and `/etc/sudoers.d/` contents | every apply and drift round | `tamper.sudoers_changed`, `tamper.sudoers_d_file` (`device.tamper_sudoers_changed`, `device.tamper_sudoers_d_file`) |
| Members of sudo-granting groups | every apply and drift round | `tamper.sudo_group_member` (`device.tamper_sudo_group_member`) |
| LUKS keyslot inventory per volume (`cryptsetup luksDump --dump-json-metadata`) | every apply and drift round | `tamper.keyslot_changed` (`device.tamper_keyslot_changed`) |
| Fields of the managed local administrator | every apply and drift round | `tamper.local_admin_changed` (`device.tamper_local_admin_changed`) |
| Deny-list lines of `/etc/pam.d/common-auth` and `common-account`; the files the updates and inventory reconcilers own | every apply and drift round | `tamper.protected_file_changed` (`device.tamper_protected_file_changed`) |
| `orbit.service` active; the third-party units of the organization's presence policy (watched units, **report only**: the agent never starts, stops or enables them; state `inactive`, `failed` or `missing`, reported once per stop; amendment 2026-12-16: once per drift pass; stop/start cycles between passes detected and attributed (PDK-1400), see the note below the tables) | every apply and drift round | `tamper.service_stopped` (`device.tamper_service_stopped`, parameters `unit` and, for a watched unit, `state`) |
| `paddockd` running (osquery policy `paddock_agent_running` in Fleet) | Fleet policy results | `device.tamper_agent_not_running` after 15 min without check-in, or when the policy failed in evaluations at least 15 min apart while the device keeps checking in |
| Paddock's own components (ADR 0056, report-only, one event per change): SHA-256 of both agent slots and the `current` target against the baseline that follows the update results; the regular files of the `paddock-agent`, `paddock-supervisor`, `paddock-revoke` and `paddock-self-service` packages and the `fleet-osquery` binaries and unit against dpkg `md5sums` (plus the recorded supervisor rollback), the link `/usr/bin/paddockd`; `agent.yml`, `trust.json`, `revoke-trust.json`, `disk-setup.json` against the hashes the agent last wrote; overrides and drop-ins of `paddock-supervisor.service`, `paddock-disk-setup.service`, `orbit.service`, `paddock-updates.service` and `.timer` outside the allow list. A check that cannot judge an object for longer than a fixed bound reports its suspension with the same code and `reason` `check_suspended`; the bound holds per blocked object in observed time while the agent runs, a gap between passes counts at most twice the check's interval (at most 1 h), a pass runs at every agent start, and the bound survives agent restarts and an unwritable or locked baseline (it lives in the agent state, which root can reset). | drift pass (`drift_interval_s`, ≥ 300 s in production) | `tamper.protected_file_changed` (`device.tamper_protected_file_changed`, parameter `file`) |
| The executable of every running agent process (named `paddockd`, running a file named `paddockd` or below `/opt/paddock/agent/`, or started by `paddock-supervisor`) is a published agent artifact (osquery policy `paddock_agent_binary_known`, regenerated by the worker from every published release; a genuine older release passes, RR-149) | Fleet policy results, once the host evaluated the current definition | `device.tamper_agent_binary_changed` |
| Only the host that speaks for the device claims it (worker, from Fleet's host list) | every inventory round | `device.tamper_fleet_host_claimed` (`kind` `second_host` after 15 min, `reenrolled` at once) |
| A hardware UUID belongs to one device (worker, PDK-1122i): an active or quarantined device that has not named its inventory host shares its hardware UUID with another active or quarantined device, in any organization; a device that named its host is not reported, and the event names no other device, host or organization | every inventory round | `device.tamper_hardware_uuid_shared` after 60 min, once per episode (only parameter `shared_since`; no counts) |
| fleetd talks to Fleet while the device checks in (worker, from Fleet's `seen_time` and `policy_updated_at` of the host that speaks for the device; only while at least half of the live devices reach Fleet) | every inventory round | `device.tamper_fleetd_silent` after 15 min of silence (no contact, or no stored policy results for 30 min), confirmed by two more check-ins and 15 more min (60 min later during an ADR 0057 hold) |
| The inventory round reports a host it had to skip (worker): Fleet refuses the device's own host or Postgres refuses its data after sanitising; one event per episode, a successful store ends it, no error text is recorded | every inventory round | `device.tamper_inventory_rejected` (parameters `reason` `fetch_refused` or `store_refused`, and `fleet_host`) |
| Local admin login (journal, `pam_unix` for `paddock-admin`) | journal follow | `local_admin.login` (`local_admin.login`) |
| Clock offset of each check-in: server time minus the signed request timestamp, measured by the gateway; the worker opens a drift episode above 60 s and closes it at 30 s or less | each materialized check-in (at most once per 60 s) | `device.clock_drift` (> 60 s), `device.clock_drift_cleared` (≤ 30 s); attention kind `clock_drift` |
| Paddock-managed APT sources, keyrings and forbid pins | drift pass 5 min | `tamper.protected_file_changed` |

> **Amendment 2026-12-16 (PDK-1399, PDK-1400; plan M9 amendment 2026-12-16; the second paragraph applies once PDK-1400
> is merged):** the `tamper.service_stopped` row also covers `himmelblaud.service` (the login daemon, report only,
> PDK-983). The agent reads the state of these units once per pass (apply round or drift pass, `drift_interval_s`,
> ≥ 300 s in production; a device with a report-only bundle checks in apply rounds only). Detection is polling: a
> tamper signal is evidence after the fact, not prevention.
>
> Until PDK-1400 is merged, a stop that ends before the next pass is not seen (PDK-1399). With PDK-1400 a
> `himmelblaud.service` or watched unit that runs at two passes but was stopped and started in between (new systemd
> invocation, or a counted automatic restart) is reported once with the same code, `state` `inactive` or `failed`, and
> `reason` `cycle`. A cycle is not reported only when it is attributed to the agent's own restart, a package hold of
> Paddock, a `restart_unit` trigger, or a package change in the same contiguous dpkg run (`needrestart` named the unit
> in apt's terminal log or the unattended-upgrades log, or a changed package owns the unit's binary or a library it maps). A cycle during package activity that cannot be
> attributed is reported once with `reason` `cycle_during_package_activity` (lower SIEM severity), never dropped. The
> reference runs are kept with the boot ID, so a cycle while the agent restarted is reported and a reboot is not.
> `orbit.service` is outside the cycle check (the agent starts it again itself). The records are root-writable; a
> local administrator who edits them can hide a cycle, as one who stops the agent can.

Not watched today: `/etc/nsswitch.conf`, `/etc/security/`, `/etc/pam.d/` beyond the deny-list lines, Himmelblau's
package version *(not scheduled)*. `/etc/himmelblau/himmelblau.conf`, `/etc/paddock/login-deny` and the
`90-paddock.conf` drop-ins of the Himmelblau socket units are re-rendered by the drift loop and judged by the ADR 0056
check against the content Paddock last wrote, also right before each correction (plan M5a amendment 2026-11-17 f).

Every event carries `event_seq` (per device, monotonic, persisted). The worker reports a hole in a device's sequence
numbers as `device.event_gap`, a counter that restarted as `device.event_seq_reset`, and a hole that was filled
later as `device.event_gap_filled`; a spool overflow the agent admits
(`device.agent_events_dropped`) is not a gap. Event types form a closed enum; the gateway rejects unknown
types (N5). **Mutual watch:** an osquery policy in Fleet checks that a process named `paddockd` runs from
`/opt/paddock/agent/` (`paddock_agent_running`), and the policy `paddock_agent_binary_known` checks the SHA-256 of
the executable every running agent process runs against the published agent artifacts (ADR 0056); the agent checks that `fleetd` runs.
Disabling one is reported by the other. A check-in does not prove
that the genuine agent sends it; a foreign program that checks in while the agent is stopped is reported through
`paddock_agent_running` (plan M5a decision 8, ADR 0056 amendment b), except the cases RR-149 lists. The server reports a fleetd that falls silent while the device keeps checking in
(`device.tamper_fleetd_silent`).
The agent also checks the `fleet-osquery` binaries against dpkg's checksums (ADR 0056).

> **Amendment 2026-11-02 (M11, ADR 0033):** `bundle.applied` gains `mode` (`enforce` or `report_only`) and `resources`, one
> entry per resource of the bundle with `id`, `status` (`applied`, `failed`, `pending`), `message` and, in
> report-only mode, `changes`. Both are optional: older agents do not send them, and older servers ignore them (ADR 0013);
> no event type is added. The server keeps the newest outcome per device and resource (`device_resource_status`, with
> `drift_corrected` set by `config.drift_corrected`) and every report per bundle version (`device_bundle_report`). The
> audit params of `device.bundle_applied` gain `mode` only; `resources` is never copied into audit params.

### 11.6 Protected areas (from the concept)

1. `/etc/sudoers`, `/etc/sudoers.d/`, all files of `file` resources
2. LUKS keyslots and header
3. The agent, the supervisor, `paddock-revoke`, fleetd and the update timer: `/opt/paddock/`, `/etc/paddock/`, their
   systemd units and drop-ins (checks: §11.5; the checks of Paddock's own components are planned, ADR 0056)
4. `/etc/himmelblau/`, `/etc/pam.d/`, `/etc/nsswitch.conf`, `/etc/security/`, Himmelblau packages
5. `/etc/apt/sources.list.d/paddock-*.sources`, `/etc/apt/keyrings/paddock-*.gpg`,
   `/etc/apt/preferences.d/51paddock-software` (ADR 0042); the uninstall removes them in both modes.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** the files
> of the `network` and `desktop` resources are files managed by Paddock's configuration (area 1):
> `/etc/NetworkManager/system-connections/paddock-*.nmconnection` with Paddock's header,
> `/usr/local/share/ca-certificates/paddock/` (`net-*.crt` of network profiles and the managed CA files),
> `/etc/dconf/db/local.d/00-paddock`, `/etc/dconf/db/local.d/locks/00-paddock`, `/etc/dconf/db/gdm.d/91-paddock-desktop`
> and the line `system-db:local` of `/etc/dconf/profile/user`. A `file` resource cannot be placed on the keyfile
> prefix, on `net-*` below the CA directory or on the dconf files (`policy` denies them). The agent re-verifies them in every drift pass and restores them; the correction is reported
> as `config.drift_corrected`, not as a tamper event. `/var/lib/paddock/identity/enc.key` and
> `/var/lib/paddock/network/` (WireGuard keys, record) are state of the agent (area 3). Connections, certificates and
> dconf files that Paddock did not write are never read, changed or removed.

---

## 12. Device controls

### 12.1 Last contact and staleness (F12)

The worker materializes `device_status` (`last_contact_at`, `applied_bundle_version`, `agent_version`,
`policy_status`) from heartbeats. A scheduler job (every 5 min, per organization) compares against
`organization_settings.staleness_warning_h` (default 24) and `staleness_critical_h` (default 168).
Crossing a level creates an alert and an audit event; returning resets it with an event.
Silent disappearance rule (open question): a device crossing *critical* gets the status `presumed_lost`
and appears on the "action required" list; the admin chooses Retire, Lock or Keep.

> **Amendment 2026-10-17 (M8x):** the contact state has three tiers below the staleness alerts. *Online* (`ok`) is a
> check-in within the last 15 minutes (three check-ins, `app.AgentSilence`); *No recent contact* (`unseen`) is none
> for longer, below the organization's warning threshold; then *Silent* (`stale_warning`, `stale_critical`) and
> *Presumed lost*. `paddock_device_contact` takes the reference time as an argument (migration 00049). The worker's
> report of a stopped agent (`device.tamper_agent_not_running`) is the attention kind `agent_not_running` until
> fleetd's policy passes again.

> **Amendment 2026-10-17 (M8d, ADR 0037):** a device group may override both thresholds
> (`device_group.staleness_warning_h`, `staleness_critical_h`, set together); a device in several groups takes the
> most lenient pair of its groups, else the organization's. The alert's audit event names the threshold and its
> `source` (`organization` | `device_group`).

### 12.2 Managed local administrator (F16)

```mermaid
sequenceDiagram
  autonumber
  participant A as agent
  participant G as gateway
  participant Q as RabbitMQ
  participant W as worker
  participant DB as PostgreSQL
  participant O as Object store / DB escrow

  Note over A: trigger: interval reached, or rotate command
  A->>A: generate password (24 chars, 144 bit) and DEK, encrypt with escrow_wrap_public (RSA-OAEP-256)
  A->>G: POST /v1/escrow {escrow_id, kind: admin_password, generation: n+1, ciphertext}
  G->>Q: ingest.escrow.org
  G-->>A: 202
  Q->>W: deliver
  W->>DB: InOrg: insert escrow_secret (generation n+1, status stored)
  loop every 30 s, max 15 min
    A->>G: GET /v1/escrow/{escrow_id}
    G-->>A: pending | stored
  end
  alt stored
    A->>A: chpasswd paddock-admin (generation n+1)
    A->>G: POST /v1/events local_admin.rotated {generation n+1}
    W->>DB: mark generation n+1 active, n superseded
  else timeout or failed
    A->>A: keep password n, report local_admin.rotation_failed
  end
```

- The server keeps **both** generations n and n+1 until the device confirms the switch; a reveal
  during that window shows both with their state, so no password is ever unknown.
- Reveal: step-up required → `api` asks OpenBao Transit `decrypt` on key `escrow-wrap` through the
  `escrow-reader` policy (only reachable from `api` with a step-up proof) → plaintext is shown once,
  never logged; audit event `local_admin.revealed`. Organization policy `rotate_after_reveal_h` (default
  off) issues `rotate_admin_password` automatically.

### 12.3 Revocation: Lock and Destroy (F5)

```mermaid
sequenceDiagram
  autonumber
  actor Ad1 as Admin 1
  actor Ad2 as Admin 2 (Destroy only)
  participant API as api
  participant RI as revocation-issuer
  participant KV as Valkey cmd:D
  participant A as paddockd
  participant R as paddock-revoke
  participant G as gateway

  Ad1->>API: Lock or Destroy device D (step-up ID token)
  API->>API: tx: revocation_request + audit outbox (requested)
  opt Destroy
    Ad2->>API: approve (own step-up ID token, different subject)
  end
  API->>RI: paddock.revocation approved (via outbox)
  RI->>RI: verify step-up tokens (Authentik JWKS), distinct subjects, rate limits
  RI->>RI: sign revocation command (device-bound, expires 30 d)
  RI->>KV: HSET cmd:D command_id signed command
  A->>G: check-in
  G-->>A: commands [lock]
  A->>R: exec paddock-revoke with command on stdin
  R->>R: verify signature (revocation key), device_id, expiry, not executed before
  R->>R: 1 terminate user sessions
  R->>R: 2 erase all keyslots, verify via luksDump
  R->>G: 3 POST /v1/commands/{id}/result {erased, slots_before, slots_after}
  G-->>R: 202 (confirmed by RabbitMQ quorum queue)
  Note over R: wait ≤ 20 s for the 202, then reboot regardless
  R->>R: 4 systemctl reboot --force --force
```

- The confirmation is accepted as delivered when the RabbitMQ quorum queue has confirmed it (202 is
  returned only after the publisher confirm, i.e. after a majority of nodes persisted it). That is the bound the concept requires; DB materialization follows.
- **Destroy** additionally deletes the escrowed header object and its wrapped DEK server-side, and records both approvals.
- Header escrow before need: §12.4.
- `paddock-revoke` is its own package, signed with the **revocation release key** (separate from the agent
  release key), and its code is under CODEOWNERS two-person review (concept design contract 7, 10).
- Server-side auto-destroy policy: locked devices not recovered within `auto_destroy_after_days`
  (default off) get a Destroy that requires the two approvals at the time the policy is enabled, recorded with the policy change.

### 12.4 Disk encryption and escrow

At first apply (`luks` reconciler, once per device and after every keyslot change):

1. Verify root volume is LUKS2; otherwise report `luks.not_encrypted` (device marked non-compliant; nothing else happens).
2. Generate recovery key (systemd-cryptenroll `--recovery-key` format, 256 bit) and enroll it.
3. Enroll TPM2 + PIN (`systemd-cryptenroll --tpm2-device=auto --tpm2-with-pin=yes --tpm2-pcrs=7`).
   **Decided 2026-10-05 (product owner): the boot PIN is set at installation.** The Paddock autoinstall installs with a
   random temporary passphrase (stored root-only on the device until step 5); at first boot a console setup unit asks
   the person installing the device for the PIN (twice) before the display manager starts and enrolls it. The PIN never
   leaves the device. Skipping is possible (fail safe); the device is then reported non-compliant. Devices not installed
   by the Paddock autoinstall stay in passphrase mode and are reported `luks.unmanaged`; unencrypted devices can be
   encrypted in place (amendment 2026-10-17, ADR 0039, below).
4. Escrow: header backup (`cryptsetup luksHeaderBackup`), encrypted with a random DEK (AES-256-GCM);
   DEK and recovery key wrapped with `escrow_wrap_public`; uploaded via `/v1/escrow`; wait for `stored`.
5. Only after `stored`: remove remaining low-entropy keyslots (installer passphrase), escrow the
   header again, wait for `stored`.
6. Expected keyslot set (`tpm2`, `recovery`) recorded in state; any other change is `tamper.keyslot_changed`.

Escrow objects live in a separate bucket `paddock-escrow` (versioning on, **no** Object Lock, so Destroy
can delete them), keys `org/<org>/devices/<dev>/luks-header/<generation>.bin`. Headers (16 MiB) are uploaded by the
device with a short-lived presigned PUT issued by the gateway, not through the queue.

> **Amendment 2026-10-08 (PDK-009):** every LUKS volume listed in `/etc/crypttab` is escrowed, not only root:
> keys `org/<org>/devices/<dev>/luks-header/<volume_uuid>/<generation>.bin` (root objects escrowed earlier stay
> readable under their old key), generations count across a device's volumes, and only root gets a Paddock recovery
> key. A device is `compliant` only when every volume is escrowed. Lock and `self_lock` tokens carry the confirmed
> volume UUIDs (`volumes`); `paddock-revoke` erases root plus exactly those and reports the rest as
> `skipped_not_escrowed`, so a Lock stays restorable. Destroy erases every volume and deletes all escrowed headers.

> **Amendment 2026-10-17 (M8d, ADR 0038):** the unlock mode is `tpm_pin` (TPM2 + boot PIN, default) or `tpm_only`
> (TPM2 alone, PCR 7), set per organization with device-group overrides (`tpm_pin` wins across groups). The
> autoinstall embeds the mode of the token's group in `disk-setup.json`; `tpm_only` enrolls without a PIN dialogue.
> The bundle's `disk.unlock_mode` defines the compliant keyslot set (`recovery` + `tpm2+pin` or `tpm2`); a disk
> enrolled for the other mode is `unlock_mode_mismatch`, converted by an operator with the recovery key
> (`docs/operations/disk-recovery.md`). The agent never enrolls or wipes a TPM keyslot of an enrolled device.
> Unencrypted devices report whether `/boot` is separate; the in-place encryption of ADR 0039 (amendment of the same
> date below) replaces the reinstall where the layout allows it.

> **Amendment 2026-10-17 (M8e, ADR 0039; enrollment order as amended 2026-10-22):** an unencrypted device whose
> layout allows it is encrypted in place with LUKS2 online reencryption after one restart. Ubuntu 24.04 or 26.04,
> UEFI, TPM 2.0, a separate `/boot`, ext4 root on a GPT partition (`plain`) or on a logical volume at the end of the
> single physical volume of its volume group (`lvm`); the agent reports the eligibility and every reason against it in
> `health.disk.conversion`. An organization administrator requests it with a step-up, a backup acknowledgement and
> the typed hostname (`device.encrypt_requested`; cancellable until the restart, `device.encrypt_cancelled`). On
> the command `encrypt_disk` (§11.4) the agent escrows a random conversion key as recovery-key generation 1 before
> anything on the disk changes, switches a device on initramfs-tools to dracut, builds the initrd with the
> `paddock-encrypt` module and the key, and asks the signed-in user by desktop notification to restart
> (`device.disk_conversion_prepared`). At the restart the module checks mains power, runs `e2fsck -f`, shrinks the
> file system (and the logical volume) to make room for the 32 MiB LUKS2 header and initialises LUKS2; the device
> boots on dm-crypt (`device.disk_conversion_started`) and the agent encrypts the rest in the background at idle I/O
> priority, pausing on battery and resuming after every restart (`device.disk_conversion_completed`; a failure at
> any stage is `device.disk_conversion_failed` with the stage and reason, an abort before the restart is
> `device.disk_conversion_aborted`). The disk state is `encrypting` meanwhile. Because LUKS2 refuses a new keyslot
> while the header is marked for reencryption, the boot PIN (`tpm_pin`) or the TPM unlock (`tpm_only`) is set up at
> the first start after the completion; the agent then rebuilds the initrd without the module and the key, and the
> M4b flow (steps 2–6 above) enrolls recovery-key generation 2, wipes the conversion keyslot and escrows the header,
> so the device becomes `compliant`. Removing Paddock is refused while a conversion is active; a Lock or Destroy
> during `encrypting` stops the background encryption first. Residual risks RR-56 … RR-61, RR-71 … RR-73; runbook
> `docs/operations/in-place-encryption.md`; plan `docs/plans/M8e-in-place-encryption.md`.

**A14 (decided 2026-10-05):** boot PIN (TPM2+PIN, set at installation) **and** Hello PIN (login) — both. The separate UX
test is replaced by the pilot feedback of the reference deployment.

### 12.5 Patch management (F6)

- Daily security updates: `unattended-upgrades` with `Unattended-Upgrade::Allowed-Origins` limited
  to `${distro_id}:${distro_codename}-security`, blacklist from holds, run at `security_daily_at` with
  60 min random delay.
- Regular updates: `paddock-updates.timer` → `paddockd updates run` → `apt-get update && apt-get -y
  -o Dpkg::Options::=--force-confold dist-upgrade`, honouring holds; result reported as `updates.run`.
- Holds: `apt-mark hold` (no version) or an `apt_preferences` pin (`Pin-Priority: 1001` to a version).
- Immediate install: command `install_now`; holds win over immediate install for the same package
  (the API returns 409 `package_on_hold`).
- Reboot required: reported (`updates.reboot_required`), and the server keeps since when a restart is pending for
  every device (`device_status.reboot_pending_since`). **Paddock restarts a device only under an organization's
  `enforce` policy, and only for a restart the operating system asked for** (`/var/run/reboot-required`; ADR 0058
  decision 6). The organization chooses per organization and device group between `off` (default: report only),
  `notify` and `enforce`. Under `enforce` the agent restarts the device after the deadline plus the user's postponements,
  inside the device's maintenance window, 15 to 60 minutes after a fresh final warning that every signed-in graphical
  user received, never while logind holds a block inhibitor for shutdown (checked by the agent, then `systemctl reboot
  --check-inhibitors=no`), never with force, and not during a disk conversion, an agent update, a pending removal or
  revocation or a package run. Design contract 8 is unchanged: a restart is not a lock, wipe or block, the default is
  `off`, and an unreachable server neither triggers nor prevents it. Runbook `docs/operations/reboots.md`.

Software catalog (M13a, ADR 0042): catalog entries with package names per distribution, release and architecture,
assigned per device group with the intents required, uninstall, hold and forbid; `required latest` is installed and
moves with the update runs, `required pinned` is installed at and held to a version; a locally removed required
package is reinstalled and reported (`device.software_reinstalled`).

Software rollouts, maintenance windows and approvals (M13c, PDK-808 to PDK-810): an assignment change rolls out in
waves and halts on software failures (§7.1); a device group's maintenance window defers the policy's installs and
removals outside it, and an `urgent` assignment (reason and step-up) bypasses the window (§11.3, RR-118). A catalog
entry with `approval: required` offers its available package only to users an administrator approved: the device
reports a user's request as `software.request`, the worker opens a `software_request` (one per device, entry and user
while open, valid 30 days), an organization administrator approves or denies it with a reason, and the worker's
request round expires what is left open or no longer holds. Until the agent release with the request flow (PDK-811)
the compiler gives no agent an approval-required package. Packages stored in Paddock, the patch compliance report and
the shared catalog follow (plan M13c §3.4 to §3.6).

> **Amendment 2026-11-11 (M13c, architect decision A10-27):** the request flow on the device ships with agent
> `0.1.0-alpha.10`; from that release on an agent receives approval-required packages, an older agent receives
> neither the package nor the fields below. The bundle's software package gains the additive field
> `denied[]{user, reason}` (ADR 0013) next to `approval` and `approved[]`: the users of the audience whose latest
> request for that device and entry an administrator denied less than 24 hours ago, each with the administrator's
> reason. The reason is untrusted plain text of at most 500 characters; the agent shows a denial only to the user
> it names (the caller's peer UID on the self-service socket) and refuses that user's new request with 409
> `denied` while the bundle names them. The bundle carries no expiry: the compiler's reconcile loop recompiles a
> device once a denial's 24 hours ended (lock ends of the last 7 days; `device.denial_lock_checked_at` holds the
> render time of the device's last compile and is written only for the bundle sequence that compile left). A device
> whose bundle is blocked keeps an expired denial until the compile that clears the block. The user's
> justification (at most 500 characters of plain text) is stored with the request and shown to the organization's
> administrators, operators and auditors as text only; it never enters audit params or logs. Plan M13c, amendment
> 2026-11-11.

> **Amendment 2026-11-11 b (M13c, PDK-811 and PDK-811b):** on the device a user asks through the self-service
> socket (`POST`/`DELETE /v1/apps/{id}/request`, ADR 0049 amendment 2026-11-11); the agent keeps the pending request
> (entry, user, time; no justification) in its root-only self-service state until the bundle reflects a decision
> or 30 days passed. The bundle's software section gains the additive flag `request_withdraw`, rendered with every
> approval-required package: only while the applied bundle carries it does the agent report a user's withdrawal
> as the new device event `software.request_withdrawn` (ADR 0024 sender rule); without it the withdrawal stays on
> the device. The server records the event as `device.software_request_withdrawn` and sets the device's open
> request for that entry and user to `withdrawn`. Making that close independent of the order in which event
> batches are processed is done in 0.1.0-alpha.11 by plan M19 D8 (PDK-811d): a withdrawal row per device, entry
> and user with the device's event number, and the request's own event number decide which one came first; a reset
> of the device's event counter clears both (D8.5). RR-135 closes with it.

### 12.6 Dead man's switch (F14)

- Contact anchor: every check-in response carries a **time ticket** `{organization_id, issued_at}`
  signed with key `time-ticket`, issued every 10 min per organization by the compiler and stored in Valkey (`tt:<org>`).
  The agent accepts a ticket only if its signature is valid and `issued_at` is newer than the stored one.
- Elapsed time = **accumulated uptime** since the last accepted ticket, counted with `CLOCK_BOOTTIME`
  deltas and persisted every 60 s. Changing the wall clock neither defers nor triggers the lock.
  Consequence (documented): powered-off time does not count.
- Warnings at `period − 3 d` and `period − 1 d` via desktop notification (`notify-send` per graphical
  session through `systemd-run --machine=<user>@`) and at the login screen message (`/etc/issue.d`).
- At expiry: the agent invokes `paddock-revoke` with a **pre-issued, device-bound self-lock token**
  that the revocation-issuer creates when the organization enables the switch (token type `self_lock`,
  valid only when `elapsed ≥ period` as stated inside the signed token). The regular revocation
  sequence follows, the confirmation POST is attempted once.
- The worker marks devices silent past the period as `presumed_self_locked`.
- A blocked connection triggers the switch like an outage; the portal says so at the setting.

> **Amendment 2026-12-09 (ADR 0065, plan M4c.2) [Revised 2026-12-09, pass 3; revised 2026-12-09, pass 4]:** a stall in time-ticket issuance
> (OpenBao sealed, compiler stopped, Transit failing) must not count as silence for a device that keeps checking in.
> For every organization with the switch on, the compiler keeps a **ladder** of ordinary time tickets pre-signed for
> future instants in Valkey `tt:<org>:ladder`, **[pass 4]** reaching seven rung spacings but at most 14 days ahead
> (`H_org = min(14 d, 7·S)`; development at most 60 min). The rungs are spaced per
> organization at about half the time between a ticket and the first warning (`S = min(7 d, max(6 h, (P − W)/2
> rounded down to 6 h))`, 7 days at the default settings; development in minutes); they are stored under fixed
> 6-hour slots, each slot holding the rung due at it, so the gateway needs no per-organization knowledge. An organization whose settings
> give `S ≥ P − W` gets no ladder (not reachable in production today). Each value is sealed at rest (AES-256-GCM,
> bound to organization and slot) with the ladder key `.secrets/time_ticket_ladder_key`, which only the compiler and
> the gateway read; it is generated automatically and is not needed for a restore (a lost key means a budget-limited
> rebuild). Key rotations rebuild a ladder out of place and swap it atomically; turning the switch off deletes the
> ladder at once; ladders expire after their horizon. The gateway returns the newer of `tt:<org>` and the rung that is
> due by the earlier of its own and Valkey's clock, and never a rung before its `issued_at`. The agent and
> `paddock-revoke` are unchanged: a rung is a ticket like any other, and only a check-in obtains it through the
> product, so a device that does not reach Paddock still locks after the period, up to a bounded residual for someone
> who could read the stored ladder and also interpose on the device's connection: at most `⌈H_org / S⌉ + 1` periods,
> **[pass 4]** at most 8 for every configuration in steady state, up to 16 for one round during a settings change or key rotation
> with several compiler replicas (3 at the default settings; the regular ticket of the same read adds
> one pre-existing period; RR-15). The worker probes ticket age and ladder end from metadata (`tts:<org>`, ladder
> field names); Prometheus alerts `PaddockTimeTicketIssuanceStalled` (30 min), `PaddockTimeTicketIssuanceStalledLong`
> (24 h), `PaddockTimeTicketLadderShort` (**[pass 4]** less than half of `H_org` left), `PaddockTimeTicketMissing`,
> `PaddockTimeTicketLadderUnreadable` and `PaddockTimeTicketLadderDisabled` tell operators
> (`docs/operations/revocation.md`, *Time-ticket issuance stalled*). A stall longer than **[pass 4]** `H_org − S + P`
> (at least 3 days plus the period) still locks devices in contact (RR-15).

### 12.7 Adoption of existing devices

> **Amendment 2026-11-02 (M11, ADR 0033):** a laptop that is already installed is adopted with `paddockd enroll` instead of
> the autoinstall (`docs/operations/enroll-existing.md`). The agent asserts `enrollment_method: adopted` (§6.6) and the
> server creates the device in **report-only** mode (`device.config_mode`): the compiler sets `mode: report_only` in
> every bundle of the device (§7.2) and the agent reports what it would change (§11.3) without changing anything. The
> portal shows the chips *Adopted* and *Report-only*, the *Apply status* tab lists the planned changes per resource, and
> the attention kind `report_only` keeps the device visible until an administrator ends the mode.
>
> `POST /api/v1/devices/{id}/enforce` (organization administrator or operator; body `{hostname}`, which must equal the
> device's hostname; 409 `invalid_state` unless the device is active and report-only; audited as
> `device.enforcement_enabled`; not offered to the MCP) switches the device to `enforce`. Its next bundle quarantines
> foreign sudoers files and removes unexpected members of privileged groups (the tamper events
> `device.tamper_sudoers_d_file` and `device.tamper_sudo_group_member`; never the last administrator), installs the login
> component and applies every managed resource. The step is one-way: the mode is set to report-only only when a
> device enrolls. A report-only device is never part of a configuration rollout and never counted in one (§7.1).
> Paddock's own updates, revocation, the LUKS tick and the dead man's switch keep running while a device is report-only
> (design contract 8 is unchanged: the agent never locks, wipes or blocks on its own initiative).
> The disk of an adopted device stays `unmanaged` (§12.4).

---

## 13. Key management (A3)

### 13.1 Key hierarchy

```mermaid
flowchart TB
  subgraph ci[Release workflow — environment release, tags v* only, maintainer approval]
    rk[agent-release key<br/>Ed25519, minisign]
  end

  subgraph offline[Offline — release managers, YubiKey]
    rkb[agent-release key, backup copy<br/>custodians: rotation, offline fallback, fleetd]
    rrk[revoke-release key<br/>Ed25519, minisign, two holders]
    apt[apt repository key<br/>OpenPGP]
  end

  subgraph bao[OpenBao Transit — non-exportable]
    bs[bundle-signing<br/>Ed25519]
    cs[command-signing<br/>Ed25519]
    rs[revocation-signing<br/>Ed25519]
    tt[time-ticket<br/>Ed25519]
    ew[escrow-wrap<br/>RSA-4096 OAEP]
    ac[audit-chain<br/>Ed25519]
    sess[KV secrets engine: portal session key]
  end

  subgraph device[Device trust store]
    supk[supervisor: agent-release pub]
    revk[paddock-revoke: revoke-release pub, revocation-signing pubs]
    agk[agent: bundle, command, time-ticket pubs]
  end

  rk --> supk
  rkb -.->|same key| rk
  rrk --> revk
  bs --> agk
  cs --> agk
  tt --> agk
  rs --> revk
  ew -->|public key in bundle| agk
```

| Key | Used by (AppRole) | Rotation | Compromise impact |
| --- | --- | --- | --- |
| `bundle-signing` | `compiler` | yearly; new version published in bundles signed by old version, agents trust both for 30 d | attacker can push configuration (sudo, login); cannot revoke, cannot update agent |
| `command-signing` | `worker` | yearly | non-destructive commands only |
| `revocation-signing` | `revocation-issuer` | yearly | destructive; mitigated by rate limits inside `paddock-revoke` (max 1 per 24 h per device) and approval proofs |
| `time-ticket` | `compiler` | yearly | dead man's switch deferral only |
| `escrow-wrap` | encrypt: public key on devices; decrypt: `escrow-reader` (api, with step-up) and `revocation-recovery` (CLI, operator) | every 2 years, re-wrap job | escrowed passwords and headers readable |
| `audit-chain` | `audit-writer` | yearly | can forge future chain seals, cannot alter WORM objects |
| agent-release | release workflow, environment `release` (signing copy); offline backup copy with the custodians for rotation, the offline fallback and fleetd (ADR 0006 amendment 2026-10-11) | on compromise only, via supervisor package update (signed by apt key) | malicious agent; mitigated by required approval, tag-only deployment, staged rollout and the server and supervisor signature checks |

### 13.2 Operations

- OpenBao runs with integrated Raft storage; **Shamir unseal 3 of 5**, shares held by named persons. A
  sealed OpenBao stops bundle signing and reveals; devices keep working (fail safe). Automatic unseal
  is a bundled option (ADR 0035): a platform administrator acknowledges a versioned disclaimer in the
  portal, the host operator starts the unsealer that holds three shares; a KMS of the operator's choice
  stays possible outside the bundle.
- Every role authenticates with its own AppRole; secret IDs are delivered as Docker secrets and are
  response-wrapped at provisioning.
- **Revocation trust anchor (decided 2026-10-05, plan M4c):** the `revocation-signing` public keys reach devices
  only through the enrollment config and are pinned in `/etc/paddock/revoke-trust.json`; they are never taken from
  bundles, so a compromised `bundle-signing` key cannot replace them. Rotation only via a command signed by a currently
  trusted revocation key. Pre-M4c devices pin once from their first bundle (documented trust-on-first-use).
- Key revocation: a key version is marked `revoked` in a signed trust-store update (part of the bundle,
  signed by a *different, still-valid* version); for `bundle-signing` compromise the recovery path is an
  agent release (agent release key) that ships a new trust store.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** one Transit
> key and two kinds of device key join the hierarchy.
>
> | Key | Used by (AppRole) | Rotation | Compromise impact |
> | --- | --- | --- | --- |
> | `config-secrets` (AES-256-GCM, derived per organization and secret, non-exportable) | encrypt: `api`; decrypt: `compiler` | new key version through OpenBao; a secret is re-encrypted when its value is replaced | with the database: the configuration secrets of every organization (Wi-Fi passphrases, WireGuard preshared keys) |
> | Device encryption key (§6.2) | the device; the compiler seals to its public key | replaced by the device; the next compile seals anew | the secrets sealed for that one device |
> | WireGuard device key (§6.2) | the device; the gateway gets the public key through the peer list | `rotate-key` per device or profile, hand-over, *Reinstate* | VPN access as that device until the key is rotated or the peer revoked |
>
> A configuration secret is stored only as Transit ciphertext (`config_secret.ciphertext`, `vault:v…`); the api cannot
> decrypt it and no endpoint returns a value. The compiler decrypts a secret only to seal it to a device key and keeps
> the sealed copy per device (`device_sealed_secret`). WireGuard private keys and the device encryption key are never
> on the server. `openbao-configure.sh` creates the key and both policies, the upgrade runs it, and `./paddock check`
> reports a missing key or policy. A sealed or unreachable OpenBao stops the sealing of new secret versions; devices
> keep the bundle and the profiles they have (§7.2).

---

## 14. Audit pipeline

### 14.1 Flow

```mermaid
flowchart LR
  subgraph sources[Sources]
    portal[api: privileged actions<br/>outbox in same tx]
    dev[gateway → worker:<br/>tamper, local admin login,<br/>revocation, updates]
    idp["Authentik role-group membership<br/>polled by the worker (M8b)"]
    fleet["Fleet activities<br/>(not scheduled)"]
    sys[revocation-issuer,<br/>compiler, scheduler]
  end
  sources --> norm[Normalize to AuditEvent v1<br/>stable code, English, params]
  norm --> js[(RabbitMQ audit.writer)]
  js --> aw[audit-writer]
  aw --> idx[(PostgreSQL paddock_audit<br/>partitioned by month,<br/>RLS by organization)]
  aw --> worm[(Object storage, Object Lock COMPLIANCE<br/>org/ORG/YYYY/MM/DD/HH-seq.jsonl.zst)]
  aw --> chain[Daily: per organization manifest<br/>sha256 of each object, prev manifest hash,<br/>signed with audit-chain]
  chain --> worm
  worm --> rep[(Replica outside<br/>primary failure domain)]
  idx --> ui["Portal audit view, evidence integrity (M8b)"]
  idx --> ntf["notifier: e-mail, webhooks (M9);<br/>syslog (M12)"]
  idx --> feed["cursor feed<br/>/audit-events/feed (M9)"]
  ntf --> recv[("Webhook receivers,<br/>SMTP relay")]
  feed -->|pull| siem[("SIEM")]
  aw --> ver[Nightly chain verification<br/>audit_verification_run, audit.chain_verified]
```

> **Amendment 2026-10-31 (M9, ADR 0031):** every indexed event carries a per-organization `commit_seq`, assigned by the
> audit writer in commit order under a lock (audit migration 00010). The `notifier` and the cursor feed read the index
> in that order, so an event never appears behind a cursor that already passed it; the feed is
> `GET /api/v1/audit-events/feed` (`paddock.audit.feed.v1`, `docs/operations/siem.md`) and the notifier's deliveries are
> described in `docs/operations/notifications.md`. Both are bounded by the index retention: an event purged from the
> index is in neither. The push forward to syslog follows in M12 on the same engine.

> **Amendment 2026-11-06 (M12, ADR 0031 amendment 2026-11-04, plan M12):** the SIEM push is built. The notifier's
> destination type `syslog` delivers **RFC 5424 messages over TLS (1.2 or newer) with octet-counting framing** (RFC 6587)
> to a host and port of the organization, one connection per delivery: `HOSTNAME` is the platform host, `APP-NAME`
> `paddock`, `PROCID` the organization slug, `MSGID` the audit code, `MSG` the byte order mark and the JSON of schema
> `paddock.audit.v1` (the full event with `forward_seq`, `commit_seq` and `delivery_id`). RFC 5424 limits `MSGID` to 32
> characters: a longer code is sent under a fixed, add-only alias from the table next to the code registry
> (`audit.Code.MsgID`, `docs/compliance/audit-codes.md`) and `MSG` always carries the full code. Heartbeat, test and
> checkpoint messages use the `MSGID`s `paddock.heartbeat`, `paddock.test` and `paddock.checkpoint`; an event a replay
> finds purged from the index is `paddock.missing`. The destination's address obeys the webhook rules (no private or
> reserved address, resolved once and pinned; only the development stack relaxes them), the optional `syslog_ca_pem`
> replaces the system roots for that destination. **Delivery is confirmed at TCP level only**: after the last message
> the notifier closes the TLS connection, waits until the receiver's TCP stack acknowledged every sent byte and then up
> to 5 s for the receiver to close; unacknowledged bytes within the 30 s deadline fail the batch, which is retried
> under the same numbers (residual risks RR-110, RR-113).
>
> **Checkpoints** (`checkpoints` on a webhook or syslog destination, never e-mail): for every day the audit writer
> sealed after the destination was created, once the destination has forwarded every matching event recorded on that
> day, the notifier sends one `kind: checkpoint` message with the day, the event count of the day and the SHA-256,
> signature and key version of the day's WORM manifest. A checkpoint is numbered in the destination's `forward_seq` like
> a batch, so a receiver detects a missing batch by a gap and reconciles the day against the manifest; the SIEM copy
> itself is not evidence (RR-111). `notification.checkpoint_sent` records each one.
>
> **Replay** (`POST /api/v1/notification-destinations/{id}/replay`, org_admin with a step-up; platform twin): the
> notifier sends the destination's stored batches and checkpoints again from a `forward_seq` on, with their original
> delivery IDs and numbers, before it continues at the cursor; events the index retention purged are sent as `missing`.
> The request sets `replay_from` through a column grant (`GRANT UPDATE (replay_from)` on
> `notification_destination_state` to `paddock_api` and `paddock_platform`) under the table's row level security; it is
> refused (409) while a batch is being retried or a replay runs. `notification.replay_requested` records the request,
> `notification.replayed` each re-sent delivery. Operations: `docs/operations/notifications.md`,
> `docs/operations/siem.md` (Wazuh decoders and rules, rsyslog relay).

### 14.2 Event schema

```json
{
  "schema": "paddock.audit.v1",
  "event_id": "01J9Z…",
  "organization_id": "5c1e…",
  "occurred_at": "2026-10-03T08:15:00.123Z",
  "recorded_at": "2026-10-03T08:15:00.456Z",
  "code": "device.revocation.lock.requested",
  "outcome": "success",
  "actor": { "type": "admin", "id": "…", "display": "alice@example.org", "ip": "203.0.113.4", "step_up": true },
  "target": { "type": "device", "id": "0b6d…", "display": "lt-alice-01" },
  "source": "portal",
  "params": { "action": "lock" },
  "correlation_id": "…"
}
```

- `code` is a stable, dotted English identifier from a closed registry (`docs/compliance/audit-codes.md`,
  generated from `server/internal/domain/audit/codes.go`). `outcome ∈ {success, failure, denied, unknown}`.
- Events are never translated or rewritten; the portal localizes the display via message key
  `audit.<code>` with `params`.

> **Amendment (M14, ADR 0044):** `source` gains `mcp` (actions of an MCP session); `actor` gains `client`, the MCP
> client's name and version on events of an MCP session.

### 14.3 Exactly one event per privileged action

Generated code tends to emit audit events on success only. The rule in the application layer:

1. A privileged use case starts by inserting an `action` row (`status = started`) in its transaction.
2. The domain change and the outbox record for the audit event are written **in the same transaction**,
   with the final `outcome`.
3. If the use case fails before commit, a second short transaction writes the `action` row with
   `outcome = failure|denied` and its outbox record. The middleware guarantees this through a deferred
   handler that runs when the use case returns an error.
4. For external side effects (Authentik, Fleet) the outbox event is written after the external call
   with its result; a crash between the call and the write leaves a `started` row that the scheduler
   finalizes after 10 min as `outcome = unknown` with an event.
5. `event_id` = `action_id`, so duplicates collapse at the index (`ON CONFLICT DO NOTHING`) and in WORM
   (the object key contains the event ID range; the daily manifest detects duplicates).

### 14.4 WORM store

- Bucket `paddock-audit`, created with Object Lock enabled, default retention **COMPLIANCE** mode with
  the platform minimum (default 400 days). One platform-wide retention (`PADDOCK_AUDIT_RETENTION_DAYS`,
  at least 400 days) applies to every object; per-organization retention *(planned: M10)*. Paddock never deletes
  audit objects; expiry after the retention is an operator lifecycle rule (`docs/operations/audit-bucket.md`).
  Shortening is impossible by design.
- The audit-writer's credential may `PutObject` and `PutObjectRetention` (extend only); no credential
  that any operator account uses has `DeleteObject` or `BypassGovernanceRetention`.
- Deployment checklist step "create production audit bucket" is a one-shot, verified by the acceptance gate.
- **Chain by recording day, not by occurrence day.** The date in the object key, `audit_object.day` and the
  manifest day are the UTC date on which the audit-writer **recorded** the object (database transaction time),
  not the events' `occurred_at`. Events that arrive late (queue backlog, offline device, audit domain outage)
  land in the objects and the manifest of the day they are recorded, so every stored event is covered by
  exactly one sealed manifest. `occurred_at` stays in each event and drives index queries. Writer transactions
  have a 5-minute timeout, and day *D* is sealed at *D*+1 00:15 UTC, so no object of day *D* can be committed
  after its seal. Should the recording day already be sealed (an early development seal, or a writer clock ahead
  of the database), `audit_object.day` is the first unsealed day instead; the object key keeps its recording hour
  and a trigger on `audit_object` refuses any object for a sealed day (ADR 0010, amendment 2026-10-25). Object
  retention is `audit_object.day + retention days`.

> **Amendment 2026-10-15 (M8b):** the audit writer verifies its chain every night (ADR 0030, §6.4 of plan M8b).

> **Amendment 2026-10-29 (M10, ADR 0032):** one platform-wide WORM retention applies today; per-organization
> retention is planned as an extend-only setting (per object at write time). The audit index is purged by partition
> once every event of a monthly partition was recorded more than `PADDOCK_AUDIT_INDEX_RETENTION_DAYS` ago (default and
> minimum: the WORM retention). Evidence exports are built by the audit writer in the audit domain and stored in the
> audit index database, never in the bucket. Retention schedule: `docs/compliance/retention.md`.

---

## 15. Fleet and osquery integration (A10)

- Fleet free core, version pinned in Compose. Paddock uses only REST endpoints available in the free
  edition; the adapter has a contract test suite against the pinned version.
- **Port** `Inventory` in `server/internal/ports/inventory.go`:

```go
type Inventory interface {
    ListHostsChangedSince(ctx context.Context, since time.Time, cursor string) (HostPage, error)
    HostSoftware(ctx context.Context, ref HostRef) ([]SoftwarePackage, error)
    HostVulnerabilities(ctx context.Context, ref HostRef) ([]Vulnerability, error)
    HostPolicyResults(ctx context.Context, ref HostRef) ([]PolicyResult, error)
    ApplyPolicies(ctx context.Context, policies []PolicyDefinition) error
}
```

- **Mapping:** Fleet hosts are matched to Paddock devices through the binding each device reports over its device
  connection (ADR 0057): fleetd's device token, resolved by the worker through Fleet's device endpoint. Until a device
  has reported one, the host Fleet enrolled first for the device's hardware UUID (`system_info.uuid`) is used. Unmatched hosts are ignored and counted
  in a metric; Paddock never shows a Fleet host that is not a Paddock device.
- **Isolation:** Fleet has no organization concept in the free edition. Paddock never exposes Fleet's UI
  or API to organization admins. The adapter writes Fleet data into Paddock tables under the device's
  organization; all reads go through RLS.
- **fleetd enrollment:** one global Fleet enroll secret, delivered in the signed device bundle (plain text: it
  only allows enrolling a host into Fleet, and unmapped hosts are ignored; HPKE encryption of bundle secrets is a later
  improvement). The fleetd package is built per agent release with `fleetctl package` (no enroll secret, Fleet's own
  auto-update and scripts disabled) and installed by the agent from Paddock's package store. *(Amended 2026-10-07,
  plan M5a.)*
- **Data minimization:** host-user collection off, no scheduled or live queries; Paddock uses pass/fail **policies**
  only — a policy may read the process table (e.g. "paddockd running") but returns a boolean, never rows.
- **Policies** (osquery SQL) are defined in Paddock (`server/internal/inventory/policies/*.sql`) and pushed
  through the API; they are global, organization-specific thresholds are evaluated in Paddock.
- Replacing Fleet means implementing the port with another adapter; no Fleet IDs appear outside the adapter
  except in `device_inventory_ref.external_id`.

> **Amendment 2026-12-08 (planned for 0.1.0-alpha.12: plan M21, ADR 0060 — Accepted):** a catalog of CIS- and BSI-oriented baseline checks
> (`server/internal/inventory/policies/baseline/`, keys `bl_*`) joins the policies. The catalog ships 17 checks: 16
> `bl_*` checks and `disk_encrypted`, which is a member of the baseline without a second policy. The three SSH checks
> follow with the first released fleetd that carries `fleetd_sshd_config` (PDK-1196, ADR 0060 amendment 2026-12-09).
> They stay pass/fail and global in Fleet, so Fleet evaluates and keeps the `bl_*` results of every host, also of
> organizations that did not switch the baseline on (RR-161); Paddock stores a result only for an organization that
> switched the baseline on and did not except the check, and the worker deletes the results that no longer qualify in
> its next inventory round. The worker writes one `compliance_snapshot` per organization and UTC day (aggregates only)
> and seals its SHA-256 in the audit chain as `compliance.snapshot_recorded`. Catalog with references:
> `docs/compliance/baseline.md`.

---

## 16. Data model

### 16.1 Core entities

```mermaid
erDiagram
  ORGANIZATION ||--o{ ADMIN_ACCOUNT : has
  ORGANIZATION ||--o{ APP_USER : has
  ORGANIZATION ||--o{ USER_GROUP : has
  ORGANIZATION ||--o{ DEVICE : has
  ORGANIZATION ||--o{ DEVICE_GROUP : has
  ORGANIZATION ||--o{ PERMISSION_PROFILE : has
  ORGANIZATION ||--o{ ENROLLMENT_TOKEN : issues
  ORGANIZATION ||--|| ORGANIZATION_SETTINGS : configures
  ORGANIZATION ||--o{ CHANGE_SET : records

  APP_USER }o--o{ USER_GROUP : "group_membership"
  DEVICE }o--o{ DEVICE_GROUP : "device_group_member"
  DEVICE ||--o{ DEVICE_IDENTITY_KEY : authenticates
  DEVICE ||--o{ LOGIN_ASSIGNMENT : allows
  DEVICE ||--o{ BUNDLE : receives
  DEVICE ||--o{ COMMAND : receives
  DEVICE ||--o{ ESCROW_SECRET : escrows
  DEVICE ||--|| DEVICE_STATUS : materializes
  DEVICE ||--o{ TAMPER_FINDING : raises
  DEVICE ||--o{ INSTALLED_SOFTWARE : reports

  PERMISSION_PROFILE ||--o{ PROFILE_ASSIGNMENT : assigned
  PROFILE_ASSIGNMENT }o--o| DEVICE_GROUP : "scoped to"
  COMMAND ||--o{ APPROVAL : requires

  ORGANIZATION {
    uuid id PK
    text slug UK
    text name
    text status
  }
  APP_USER {
    uuid id PK
    uuid organization_id FK
    text authentik_pk UK
    text username UK
    text source "local|synced"
    bool locked
    text locale
  }
  USER_GROUP {
    uuid id PK
    uuid organization_id FK
    text authentik_pk
    text name
    text source "local|synced"
  }
  DEVICE {
    uuid id PK
    uuid organization_id FK
    text hostname
    text state "pending|active|quarantined|retired"
    bigint bundle_seq
    bool login_suspended
    text hardware_uuid
    text key_protection "tpm|file"
  }
  DEVICE_IDENTITY_KEY {
    text key_id PK
    uuid device_id FK
    uuid organization_id FK
    bytea public_key
    text status "active|rotating|revoked"
  }
  PERMISSION_PROFILE {
    uuid id PK
    uuid organization_id FK
    text name
    text class "none|restricted|full"
    jsonb commands
    jsonb scalars
  }
  PROFILE_ASSIGNMENT {
    uuid id PK
    uuid organization_id FK
    uuid profile_id FK
    text subject_type "global|group|user"
    uuid subject_id "null for global"
    uuid device_group_id "nullable"
  }
  LOGIN_ASSIGNMENT {
    uuid id PK
    uuid organization_id FK
    uuid device_id FK
    text subject_type "user|group"
    uuid subject_id
  }
  BUNDLE {
    uuid device_id FK
    bigint version
    uuid organization_id FK
    bytea content_sha256
    text object_key
    timestamptz created_at
  }
  COMMAND {
    uuid id PK
    uuid organization_id FK
    uuid device_id FK
    text type
    jsonb params
    text status "pending|delivered|succeeded|failed|expired|cancelled"
    timestamptz expires_at
  }
  APPROVAL {
    uuid id PK
    uuid command_id FK
    uuid organization_id FK
    uuid admin_id
    text stepup_id_token_jti
    timestamptz approved_at
  }
  ESCROW_SECRET {
    uuid id PK
    uuid organization_id FK
    uuid device_id FK
    text kind "admin_password|luks_header|recovery_key"
    int generation
    text status "stored|active|superseded|destroyed"
    bytea wrapped_dek
    text object_key
  }
```

Additional tables (not drawn): `organization_settings`, `change_set` (author, timestamp, YAML diff,
reason), `outbox`, `action`, `alert`, `device_status`, `tamper_finding`, `installed_software`,
`vulnerability_finding`, `policy_result`, `device_inventory_ref`, `agent_release`, `rollout_wave`,
`revocation_request`, `enrollment_token`, `effective_profile_cache`.

> **Amendment 2026-10-17 (M8d, ADR 0037/0038):** new tables `device_owner` (owners of a device, no rights),
> `device_login_event` (login history while the organization records it, purged after `login_history_days`) and the
> platform table `component_target`; new columns: `device_inventory_ref` hardware facts, `device_group` staleness pair,
> `agent_update_policy`, `disk_unlock_mode`; `organization_login_settings.login_history_*`, `disk_unlock_mode`;
> `organization_update_settings.agent_update_policy`; `device.agent_update_requested_*`, `uninstall_*`,
> `uninstalled_at`, `retired_reason`; `device_status.arch`, `components_outdated`.

> **Amendment 2026-10-17 (M8e, ADR 0039):** new organization-scoped table `device_disk_conversion` (RLS), one row per
> in-place encryption request: `phase` (`requested | prepared | encrypting | completed | failed | cancelled`), the
> `encrypt_disk` command, requester and reason, `layout`, `luks_uuid`, `data_bytes`, `failure_stage` and
> `failure_reason`, `abort_command_id` and `abort_refused_reason` for a cancel after delivery, `phase_at` and
> `finished_at`; at most one open row (`requested`, `prepared`, `encrypting`) per device. Progress (`done_bytes`,
> `eta_s`, the pause reason) is read from the device's last health, not stored. A failed conversion is the attention
> kind `disk_conversion_failed`; the disk state `encrypting` keeps the device under `disk_not_compliant`.

> **Amendment 2026-10-18 (M8h):** `device.name` (nullable) is the managed name the device applies as its
> hostname, unique per organization among devices that are not retired (`device_org_name_key`). `device.hostname` is
> the name the device **reports**: set at enrollment and refreshed from `health.hostname` at every check-in (a
> conditional update, so an unchanged name does not touch the row). The portal derives `name_state`
> (`unmanaged | pending | applied`) from both. ADR [0041](adr/0041-device-hostname.md).

> **Amendment 2026-10-29 (M10, ADR 0032):** new tables `organization_privacy_settings` (per-organization privacy
> settings) and `read_audit_window` (coalescing keys of read-access events, 48 hours) in the database `paddock`, and
> `audit_export`, `audit_export_chunk` (evidence export requests and their packages in 8 MiB chunks) and
> `audit_signing_key` (`audit-chain` public keys) in the database `paddock_audit`.

> **Amendment 2026-10-31 (M9, ADR 0031):** new organization-scoped tables in the database `paddock` (all with RLS):
> `finding` (one row per tamper event series or attention condition, with a status, assignee, reason and closing
> data; supersedes the planned `tamper_finding` above), `notification_destination` and `notification_destination_state`
> (webhook and e-mail destinations with their encrypted URL and secret, and the notifier's cursor and delivery state;
> platform destinations use the platform pseudo-organization), `notification_delivery` and
> `notification_delivery_event` (the forwarded batches by event ID, never the event content),
> `notification_pseudonym_key` (the organization's wrapped pseudonym key), `notification_pseudonym_lookup`
> (short-lived resolution requests), `vulnerability_summary` (claim rows of the daily critical summary) and
> `watched_unit` (the presence policy's third-party units). The audit index gains the per-organization `commit_seq`
> (audit migration 00010). Retention of each table: `docs/compliance/retention.md`.

> **Amendment 2026-11-02 (M11, ADR 0033):** new tables in the database `paddock`, all with RLS: `device_bundle_report` (one
> row per device and bundle version: outcome, mode, counts, reason, the device's and the server's time),
> `device_resource_status` (the newest outcome per device and resource: status, message, planned changes, bundle
> version), `organization_rollout_settings` (one row per organization: enabled, waves, minimum wave duration, failure
> threshold, canary device group) and `config_rollout` (one row per staged change set: waves, current wave, thresholds
> copied at the start, status `running`, `halted`, `completed` or `reverted`, reasons; a unique index allows one open
> rollout per organization). New columns: `change_set` gains `before` (the items before an update or deletion,
> purged by the worker after 90 days, with `before_purged_at`), `reverts_change_set_id`, `rollout` (`immediate`, `staged`
> or `urgent`), `urgent_reason` and `reason`; `bundle` gains `config_rollout_id`; `device` gains `enrollment_method`
> (`autoinstall`, `adopted`, `unknown`), `config_mode` (`enforce`, `report_only`) and `config_mode_changed_at`. The
> function `paddock_config_rollout_bucket` is the SQL twin of the Go bucket. The attention view gains the kind
> `report_only`. Retention of each table: `docs/compliance/retention.md`.

> **Amendment 2026-10-24 (M13a, ADR 0042):** new tables in the database `paddock`: `software_source`,
> `software_catalog_entry`, `software_assignment`, `device_software_status`; new column `device_status.software_digest`.

> **Amendment 2026-11-09 (M13c, plan M13c decisions 4, 7 and 8):** new organization-scoped tables
> `device_group_maintenance_window` (one window per device group: ISO weekdays, start minute, duration, IANA timezone;
> migration `00120`) and `software_request` (catalog entry, device, user name and user, state `requested`, `approved`,
> `denied`, `expired` or `withdrawn`, requested and expiry times, the decision with its reason and the entry's
> approval epoch; no justification text; migration `00119`), both with the tenant policy. New columns:
> `software_catalog_entry.approval` and `approval_epoch`, `software_assignment.urgent`, `config_rollout`
> `staged_assignments` (migration `00117`), `wave_success_threshold_percent`, `stall_warning_hours` and the wave
> bookkeeping (`wave_first_applied_at`, `wave_applied`, `wave_outstanding`, `wave_progress_at`, `stall_warned_at`),
> `organization_rollout_settings` `wave_success_threshold_percent` and `stall_warning_hours`. The attention view gains
> the kind `software_requests_open`.

> **Amendment 2026-11-06 (M12, ADR 0048, ADR 0031 amendment 2026-11-04, plan M12):** new organization-scoped table
> `device_diagnostics` (RLS with the tenant policy; `paddock_api` selects, inserts and updates, `paddock_worker` selects,
> updates and deletes; migration `00103`): one row per `collect_status` request, its ID the command ID, with the
> requester, reason, state (`requested`, `uploaded`, `stored`, `failed`, `expired`, `purged`), the object key, size and
> SHA-256 of the sealed bundle, its nonce and wrapped key, the counts the device reported, the download count and the
> times. The bundle's content is an object in the escrow bucket, never a column. The syslog destination type adds
> `syslog_host`, `syslog_port`, `syslog_ca_pem`, `syslog_server_name` and `checkpoints` to `notification_destination`
> and `last_checkpoint_day` and `replay_from` to `notification_destination_state` (migration `00101`); the `checkpoint`
> delivery kind, its `checkpoint_day` and the column grant of `replay_from` follow in migration `00105`; `00106` adds the
> `key_version` of a bundle and a read-only tenant policy for `paddock_escrow_reader` with a column grant on `id`,
> `organization_id`, `device_id`, `state`, `wrapped_dek` and `key_version` only; the access review reads `organization_role_member` and
> `organization_role_snapshot` through a read-only tenant policy for `paddock_api` (migration `00104`). Retention of
> `device_diagnostics`: ADR 0032 amendment 2026-11-06, `docs/compliance/retention.md`.

> **Amendment 2026-11-06 (M15, ADR 0046, plan M15 §6.6):** new platform tables in the database `paddock`, without
> `organization_id` and without row-level security (the pattern of `platform_role_member`), reachable through
> `paddock_platform` (the api's platform scope) and the new backup role `paddock_backup` only; the api's organization
> role has no grant on any of them (migration `00100`): `backup_key` (the Transit-encrypted backup key, its
> fingerprint, the challenge positions and hash, the attempts and the states `unconfirmed`, `confirmed`, `retired`,
> `discarded`; a partial unique index allows one confirmed and one unconfirmed key), `backup_target` (type `local`,
> `smb`, `nfs` or `s3`, secret-free settings, Transit-encrypted credentials, host state `n/a`, `pending_host`,
> `mounted` or `unreachable`, host revision, the connection test's request and result), `backup_target_status` (per
> target and kind the last success, last error class and bytes), `backup_schedule` (one row: intervals and
> retention), `backup_run` (one row per run of one kind: requested, running, finished; outcome, bytes, error class,
> per-target results) and `backup_restore_plan` (kind `point_in_time`, `components` or `fresh_install`, source,
> point in time, components, state, expiry; a unique index allows one `approved` or `running` plan; migration `00108`
> adds the state `abandoned`). `paddock_backup` selects `backup_key`, `backup_target` and `backup_schedule`, updates
> only the host state and test columns of a target, owns `backup_target_status` and `backup_run`, reads and writes
> `backup_restore_plan`, and inserts `action` and `outbox` rows for the platform pseudo-organization (migration `00107`
> narrows its `outbox` grant to `INSERT` and adds the read-only evidence policy of §5). Migration `00109` adds
> `escrow_refusal` (PDK-794): one row per escrow upload refused after an issued Destroy, with the tenant policy.
> Retention: ADR 0032 amendment 2026-11-06.

> **Amendment 2026-12-09 (M20, ADR 0058, ADR 0059, plan M20 §6.1):** new organization-scoped tables in the database
> `paddock`, all with RLS and registered in `offboarding_table`: `organization_reboot_settings` (one row per organization:
> `mode`, `notify_after_days`, `deadline_days`, `max_deferrals`, `deferral_hours`), `device_group_reboot_policy` (the
> same values as a full override per device group), `user_offboarding` (one row per offboarding run: user, reason, state
> `running`, `completed` or `completed_with_errors`, `steps` as JSON, the correlation ID), `device_handover` (previous and
> new owners, reason, the two flags and the checklist, per device) and `device_release_file` (the signed envelope of an
> uninstall command with `delivery: release_file`, one row per command). `device_status` gains `reboot_pending_since`,
> `reboot_due_at` and `reboot_deferrals_used`. Retention: ADR 0032 amendment 2026-12-09.

> **Amendment 2026-12-09 (M21, ADR 0060, ADR 0061, PDK-1182):** new organization-scoped tables, each with the tenant
> policy and registered in `offboarding_table`: `organization_baseline` (one row per organization: `enabled`; migration
> `00169`), `organization_baseline_exception` (a `check_key` with a reason of 2 to 500 characters; `00169`),
> `compliance_snapshot` (one row per organization and UTC `day`: `schema`, the aggregate `metrics` and the
> `sealed_event_id` of `compliance.snapshot_recorded`; written once by the worker, never updated, read-only for the api;
> `00180`), `organization_approval_settings` (one row per organization: `four_eyes_enabled`; `00183`) and
> `change_request` (operation, path parameters, body, fingerprint, reason, `change_ref`, state `requested`, `executed`,
> `failed`, `rejected`, `cancelled` or `expired`, requester, expiry, decision and result; `00183`). Baseline results
> live in the existing `inventory_policy_result`, with `failing_since`. The function
> `paddock_compliance_active_api_tokens` counts an organization's active API tokens for the snapshot of the worker,
> which never reads token rows, and for the live view of the api (`00180`, `00186`). The attention view gains the kind `baseline_failed`. Retention:
> ADR 0032 amendment 2026-12-09, `docs/compliance/retention.md`.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** new
> organization-scoped tables, each with `ENABLE` and `FORCE ROW LEVEL SECURITY`, the tenant policy and a row in
> `offboarding_table`: `organization_desktop_policy` and `device_group_desktop_policy` (`00194`); `config_secret` (name,
> `version`, Transit `ciphertext`), `device_sealed_secret` (per device and secret: version, SHA-256 of the device key,
> the sealed value) and `device_published_secret_use` (per device and resource: the resource as last published and its
> secret IDs, the source of a carried profile) (`00197`); `network_ca_certificate`, `network_wifi_profile`,
> `network_wireguard_profile` (peer settings, `address_pool`, the ETag and time of the gateway's last fetch) and
> `network_wireguard_peer` (per profile and device: tunnel address, public key, key epoch, retired keys, revocation)
> (`00200`); `device_vpn_clearance` (per device: the IDs of the Lock and Destroy requests a *Reinstate* cleared)
> (`00202`). New columns: `device.secrets_public_key` and `secrets_key_updated_at` (`00195`),
> `device.compile_warnings_read_at` (`00199`), `managed_file.content_encoding` and `triggers` (`00196`),
> `device_handover.rotated_vpn_keys` (`00202`), `device_status.network_state` (an object keyed by WireGuard profile ID
> with that profile's newest `network.*` event; `00204`). The attention function gains the kinds `bundle_too_large`
> (`00198`), `trigger_failed` and `secrets_carried` (`00201`) and `network_profile_disabled` (`00204`). The compiler
> role reads five columns of `revocation_request` for the peer block of a Lock or Destroy and nothing else of the
> revocation data. Retention: `docs/compliance/retention.md`.

### 16.2 Conventions

- Primary keys UUIDv7 (time-ordered) generated in Go; timestamps `timestamptz` in UTC.
- Migrations with **goose** (`server/migrations/NNNNN_name.sql`), forward-only in production; each migration
  ships with a test that applies it to the previous schema with fixture data.
- SQL access with **sqlc** + **pgx/v5**; no ORM. Every generated query runs inside `db.InOrg`.
- Every migration that adds a table with `organization_id` MUST insert it into `offboarding_table` with a
  `delete_order` lower than every registered table it references; `TestOffboardingRegistry` fails otherwise. Only a
  table whose rows must outlive the organization's deletion (today `offboarded_device`) stays out, listed in that
  test (ADR 0052 decision 4, plan M17 decision 8).

---

## 17. APIs

### 17.1 Admin API

- REST + JSON, **OpenAPI 3.1** contract in `api/openapi/admin.yaml` (source of truth); server stubs via
  `oapi-codegen`, TypeScript client via `openapi-typescript` + `openapi-fetch`.
- Base path `/api/v1`; organization from session; errors as RFC 9457 problem details with a stable `code`.
- **Lists:** every collection `GET` follows one contract — `page`, `page_size` (10/25/50/100), `sort` (allow list,
  `-` for descending), `q` (search), documented filters; response `{items, page, page_size, total, total_capped, sort}`;
  depth limited to 10 000 rows. ADR [0018](adr/0018-list-and-dialog-conventions.md).
- Declarative configuration: `PUT /api/v1/config` accepts the organization's full or partial declarative
  document (`paddock.yml` schema `api/schema/paddock.v1.json`); `PUT /api/v1/config?dry_run=true` returns the diff
  without applying. Portal forms and `paddockctl apply -f paddock.yml` call the **same** endpoints, which
  is how "the portal writes through the same path" is realized (ADR 0011).
- Idempotency: all POSTs that create commands or revocations require `Idempotency-Key`.

> **Amendment 2026-10-08 (M6c):** the dry run is `PUT /api/v1/config?dry_run=true` (no `:verb` endpoints,
> root `CLAUDE.md`). The restore commands (`admin recompile --all`, `rebuild-cache`, `raise-bundle-seq`, `bump-bundle-seq`) are
> `paddock-server admin …` subcommands run on the host in the worker container, not `paddockctl` commands: they
> run while api and compiler are down and would otherwise need a standing platform-scope token. API tokens are
> organization-scoped, never exceed the creator's role, expire after at most 365 days and need a step-up to
> create. Plan: `docs/plans/M6c-paddockctl.md`.

> **Amendment 2026-10-17 (M8d, ADR 0037/0038):** new endpoints `PUT /api/v1/devices/{id}/owners`,
> `GET /api/v1/devices/{id}/logins`, `GET /api/v1/users/{id}/devices`, `POST /api/v1/devices/{id}/update-agent`,
> `POST /api/v1/devices/{id}/uninstall` (step-up) and `…/uninstall/cancel`, `GET /api/platform/v1/component-targets`;
> the device list gains the filters `owner_id` and `component_outdated`. Plan: `docs/plans/M8d-device-lifecycle.md`.

> **Amendment 2026-10-17 (M8e, ADR 0039):** new endpoints `POST /api/v1/devices/{id}/encrypt` (org_admin with
> step-up; `reason`, `confirm_hostname`, `backup_confirmed`; audited as `device.encrypt_requested`) and
> `POST /api/v1/devices/{id}/encrypt/cancel` (org_admin with step-up; `confirm_hostname`; `device.encrypt_cancelled`,
> 409 `conversion_not_cancellable` once the device started the encryption). `Device` carries `disk_conversion` (the
> latest conversion with its phase and progress) on the detail; the device list's `disk_state` filter accepts
> `encrypting`. Plan: `docs/plans/M8e-in-place-encryption.md`.

> **Amendment 2026-10-18 (M8h):** `PUT /api/v1/devices/{id}/name` (`{name: string | null}`, org_admin and
> org_operator, no step-up) sets or clears the managed name, audited as `device.name_changed`; 409 `conflict` for a
> name another non-retired device of the organization holds, 409 `invalid_state` for a retired device. `Device`
> carries `name` and `name_state`; `q` of the device lists also matches `name`. ADR
> [0041](adr/0041-device-hostname.md).

> **Amendment (M14, ADR 0044):** the MCP adds the BFF routes `GET /api/auth/mcp/config`, `POST /api/auth/mcp/session`
> (audited as `admin.login` with `channel: mcp`) and `POST /api/auth/mcp/logout` (MCP access token as bearer);
> `GET /api/v1/mcp/catalog` and `GET /api/v1/mcp/access` (bootstrap: callable by an MCP session before its policy is
> consulted); `GET`/`PUT /api/v1/settings/mcp` and `GET`/`PUT /api/platform/v1/settings/mcp` (the MCP policies; `PUT`
> with a step-up, audited as `organization.mcp_policy_changed` and `platform.mcp_policy_changed`);
> `POST /api/v1/me/mcp-write/enable` (step-up, `admin.mcp_write_enabled`) and `POST /api/v1/me/mcp-write/disable`
> (`admin.mcp_write_disabled`). `GET /api/v1/me` answers `mcp_write_enabled` and `channel` (`portal`, `api`, `mcp`).
> New problem codes `mcp_disabled`, `mcp_tool_not_allowed`, `mcp_write_not_enabled` (403), `rate_limited` (429) and
> `mcp_login_required` (401). Plan: `docs/plans/M14-mcp.md`.

> **Amendment 2026-10-31 (M9, ADR 0031):** new endpoints `GET`/`POST /api/v1/notification-destinations` and
> `GET`/`PUT`/`DELETE …/{id}`, `POST …/{id}/rotate-secret`, `…/test`, `…/resolve-pseudonym` and
> `GET …/resolve-pseudonym/{lookup_id}`, the platform pair under `/api/platform/v1/notification-destinations` (no
> pseudonym operations), `GET /api/v1/notification-capabilities`, `GET /api/v1/findings`, `GET …/findings/{id}` and
> `POST …/findings/{id}/acknowledge|assign|close|reopen`, `GET /api/v1/accounts` (assignee picker),
> `GET`/`PUT /api/v1/settings/watched-units`; the attention endpoints carry `finding`. Changes, tests and
> secret replacements need a step-up and are audited (`notification.*`, `finding.*`, `settings.watched_units_changed`).
> **`GET /api/v1/audit-events/feed` is the one non-list collection `GET`:** it follows a cursor contract instead of the
> list contract (`after`, `limit` 1–1000, response `paddock.audit.feed.v1` with `events`, `next_after`, `latest`;
> OpenAPI extension `x-paddock-feed`, no `x-paddock-list`), because a SIEM must read every event exactly once in commit
> order. Plan: `docs/plans/M9-notifications.md`.

> **Amendment 2026-11-02 (M11, ADR 0033):** new endpoints `GET /api/v1/devices/{id}/config-status` and
> `GET /api/v1/devices/{id}/bundles` (apply status and bundle history of a device), `GET /api/v1/config-status` (per
> resource, across the fleet), `POST /api/v1/change-sets/{id}/revert` (`dry_run`, `expected_plan`; audited as
> `config.reverted`; 409 `invalid_state` without a before-state or after an earlier revert, 412 `plan_changed`),
> `GET`/`PUT /api/v1/settings/rollout`, `GET /api/v1/config-rollouts`, `GET /api/v1/config-rollouts/{id}`,
> `GET /api/v1/config-rollouts/{id}/devices`, `POST /api/v1/config-rollouts/{id}/halt` (body `{reason}`), `…/resume`,
> `…/advance`, `…/complete` (audited as `config_rollout.*`; 409 `invalid_state` for a wrong status) and
> `POST /api/v1/devices/{id}/enforce` (body `{hostname}`; `x-paddock-mcp: { expose: false }`). The writes of the
> rollout-able sections (`PUT /api/v1/config`, the managed file, unit and package hold endpoints, `PUT
> /api/v1/settings/updates`) and the revert accept the query parameters `urgent` and `reason` (the urgent opt-out: a
> step-up, never an API token); they answer 409 `rollout_conflict` or `rollout_running` while a rollout is open. The device
> list gains the filters `enrollment_method` and `config_mode`, the change-set list the filter `rollout`; `Device` carries
> `enrollment_method`, `config_mode` and `config_mode_changed_at`, `DeviceDetail` carries `config_status`, `ChangeSet`
> carries `rollout`, `rollout_id`, `urgent_reason`, `reverts_change_set_id`, `reverted_by` and `before_available`, and
> `EffectiveConfig` carries `rollout`. Guide: `docs/operations/configuration-rollouts.md`.

> **Amendment 2026-11-11 (M13c, architect decision A10-27):** `software_request` gains `justification` (plain text,
> at most 500 characters, no control characters except newlines; migration `00123`), which replaces "no
> justification text" of the amendment 2026-11-09; `device` gains `denial_lock_checked_at`, and `software_request`
> the partial index `software_request_denied_idx` on denied requests (migration `00124`).

> **Amendment 2026-11-09 (M13c, plan M13c §6):** `PUT`/`GET /api/v1/config` carry the sections `software_sources`
> (a change needs a step-up; an API token's apply is refused with 403 `step_up_required`, the plan names it in
> `requires_step_up`), `software_catalog` (with `approval`) and `software_assignments`, and a device group's
> `maintenance_window`. New endpoints: `GET`/`PUT`/`DELETE /api/v1/device-groups/{id}/maintenance-window`
> (`org_admin`, `org_operator`; audited as `device_group.maintenance_window_changed` and `_removed`), `GET
> /api/v1/software-requests` (list contract; filters `state`, `catalog_entry_id`, `device_id`; search `username`), `GET
> /api/v1/software-requests/{id}`, `POST /api/v1/software-requests/{id}/approve` (optional reason) and `…/deny` (reason
> required), `org_admin`, no step-up of their own (Q15), audited as `software_request.approved` and `_denied`, 409
> `invalid_state` unless the request is open and still holds. A software assignment takes `urgent` with a reason and a
> step-up. `ConfigRollout` gains `wave_success_threshold_percent`, `stall_warning_hours`, `wave_first_applied_at`,
> `stalled_since` and the counts `waiting` and `awaiting_retry`; the rollout device list gains `waiting_for_window` and
> `awaiting_retry` (also a filter). Guide: `docs/operations/software.md`.

> **Amendment 2026-11-11 (M13c, architect decision A10-27):** `SoftwareRequest` carries `justification` (untrusted
> text, at most 500 characters; list and detail). The reason of `…/approve` and `…/deny` is refused with 400
> `invalid_request` when it holds a control character other than a newline (a tab included); a denial's reason
> reaches the requesting user's device in the bundle. A decision queues a compile of the request's device.

> **Amendment 2026-11-06 (M12, ADR 0048, ADR 0031 amendment 2026-11-04, plan M12):** new endpoints
> `POST`/`GET /api/v1/devices/{id}/diagnostics` (request with a reason, `org_admin` and `org_operator`; the device's list),
> `GET /api/v1/diagnostics` and `GET /api/v1/diagnostics/{id}` (the organization's bundles, the same two roles, never
> `org_auditor`), `GET /api/v1/diagnostics/{id}/download` (a step-up; the escrow-reader unwraps the key for the purpose
> `diagnostics`, and the api re-verifies the SHA-256 before it serves the archive; a purge, expiry or race answers 409),
> `POST /api/v1/diagnostics/{id}/purge` (`org_admin`), audited as `device.diagnostics_requested`, `_downloaded` and
> `_purged`; `POST /api/v1/notification-destinations/{id}/replay` with the platform twin `POST
> /api/platform/v1/notification-destinations/{id}/replay` (body `{from_forward_seq}`; 202; 400, 404, 409 `invalid_state`;
> step-up; `notification.replay_requested`); the destination schemas gain the syslog fields, `checkpoints`,
> `last_checkpoint_day` and `replay_from`; `GET /api/v1/access-review?from&to` and `GET
> /api/v1/access-review/export?from&to&format=json|csv` (read by role like the audit log: `org_admin` and `org_auditor`,
> operators get 403), the platform pair `GET /api/platform/v1/access-review[/export]` (`platform_admin`), audited as
> `access_review.viewed` (coalesced to one event per actor and day, only while `audit_search_recorded` is on),
> `access_review.exported`, `platform.access_review_viewed` and `platform.access_review_exported`. The access review is
> one report object, not a collection: it follows no list contract and carries no `x-paddock-list`. Plan:
> `docs/plans/M12-operator-toolbox-and-siem-push.md`.

> **Amendment 2026-11-06 (M15, ADR 0046, plan M15 §6.2):** the platform backup endpoints, all under
> `/api/platform/v1/backup`, platform administrators only (organization sessions and tokens get 403), every write with
> a step-up that an API token never satisfies, every write with `x-paddock-audit`: `GET /backup` (overview),
> `GET`/`POST /backup/key`, `POST /backup/key/{id}/confirm` and `/discard` (the key is in the response of `POST` only;
> `confirm` takes `{answer}` of six characters, a wrong answer is 409 `backup_key_mismatch`), `GET`/`PUT
> /backup/schedule`, `GET`/`POST /backup/targets` (list contract: sort `name`, `type`, `created_at`; search `name`;
> filters `type`, `enabled`, `host_state`), `GET`/`PUT`/`DELETE /backup/targets/{id}` and `POST …/{id}/test` (asynchronous,
> the api never decrypts credentials), `/enable`, `/disable`, `POST /backup/run` (`{kinds, label}`, refused while no
> key is confirmed), `GET /backup/runs` (sort `started_at`, `kind`, `outcome`; filters `kind`, `outcome`,
> `target_id`), `GET`/`POST /backup/restore-plans` (`{kind, source_target_id, at, components, confirmation}` with the
> typed word `restore`), `GET /backup/restore-plans/{id}` and `POST …/{id}/cancel` and `…/{id}/abandon` (typed word
> `abandon`). A backup target is `{name, type, enabled}` plus one object per type (`local`, `smb`, `nfs`, `s3`), no
> `oneOf`; secrets are `writeOnly`. The host commands that work without the portal are `./paddock backup now`,
> `backup status`, `backup-target apply`, `backup-target export` and `restore` (§20, `docs/operations/backup.md`,
> `docs/operations/restore.md`); they record their audit events through the system actor with the operator's name.

> **Amendment 2026-12-09 (M20, ADR 0058, ADR 0059, plan M20 §6.4):** new endpoints `GET`/`PUT /api/v1/settings/reboot`,
> `GET`/`PUT`/`DELETE /api/v1/device-groups/{id}/reboot-policy`, `GET /api/v1/users/{id}/offboarding-plan`, `POST
> /api/v1/users/{id}/offboard` (`org_admin`), `GET /api/v1/user-offboardings`, `GET /api/v1/user-offboardings/{id}`,
> `POST /api/v1/user-offboardings/{id}/retry`, `POST /api/v1/devices/{id}/hand-over`, `GET
> /api/v1/devices/{id}/handovers`, `PUT /api/v1/devices/{id}/handovers/{handover_id}/checklist` (`org_admin`,
> `org_operator`) and `GET /api/v1/devices/{id}/uninstall/release-file` (`org_admin`, step-up). `POST
> /api/v1/devices/{id}/uninstall` gains `delivery`; `GET /api/v1/devices` gains the filter `reboot_pending`, the sort
> `reboot_pending_since` and the fields `reboot_pending_since`, `reboot_due_at` and `reboot_deferrals_used`. The attention
> kind `reboot_overdue` and the audit codes of these actions are in `docs/compliance/audit-codes.md`.

> **Amendment 2026-12-09 (M21, ADR 0060, ADR 0061, PDK-1182):** new endpoints, every role of the organization reading
> unless named. Baseline: `GET`/`PUT /api/v1/settings/baseline` (`PUT` `org_admin`; `settings.baseline_changed`),
> `GET /api/v1/baseline`, `GET /api/v1/baseline/{key}/devices` (list contract: sort `hostname`, `failing_since`; filter
> `result`) and `GET /api/v1/devices/{id}/baseline` (list contract: sort `key`, `severity`, `failing_since`). Compliance:
> `GET /api/v1/compliance/current`, `GET /api/v1/compliance/snapshots` (list contract: sort `day`; filters `from`,
> `to`), `GET /api/v1/compliance/snapshots/{day}` and `GET /api/v1/compliance/snapshots/export` (at most 400 days;
> `compliance.exported`). Four-eyes: `GET`/`PUT /api/v1/settings/approvals` (`PUT` `org_admin` with a step-up;
> `settings.approvals_changed`), `GET`/`POST /api/v1/change-requests` (reading `org_admin` and `org_auditor`; list
> contract: sort `requested_at`; filters `state`, `operation`, `requested_by_id`, `waiting_for_me`; `POST` `org_admin`
> with a step-up), `GET /api/v1/change-requests/{id}`, `POST …/{id}/approve` (another `org_admin` with a step-up),
> `…/{id}/reject` (another `org_admin`, a reason) and `…/{id}/cancel` (the requester), audited as
> `change_request.requested`, `_approved`, `_rejected` and `_cancelled`. A gated operation answers 409
> `approval_required` while four-eyes is on. Guides: `docs/operations/compliance.md`, `docs/operations/approvals.md`.

> **Amendment 2026-12-17 (M22 as built for 0.1.0-alpha.13; ADR 0062, ADR 0063 and ADR 0066 Accepted; plan M22):** new
> endpoints; every role of the organization reads unless named, and every write below except the desktop policy needs
> `org_admin` with a step-up. Configuration secrets (reading too is `org_admin` only): `GET`/`POST
> /api/v1/config-secrets` (list contract: sort `name`, `created_at`, `updated_at`), `GET`/`PUT`/`DELETE
> /api/v1/config-secrets/{id}`; a value is write-only, `DELETE` answers
> 409 `in_use` while a profile or a device's published bundle names the secret (`config_secret.created`, `.rotated`,
> `.deleted`). Network profiles: `/api/v1/network/ca-certificates`, `/network/wifi-profiles` and
> `/network/wireguard-profiles`, each with `GET`/`POST` on the collection (list contract; filter `device_group_id`)
> and `GET`/`PUT`/`DELETE` on `/{id}` (`network_profile.created`, `.updated`, `.deleted`); Wi-Fi and WireGuard names
> share one name space per organization. WireGuard peers: `GET …/wireguard-profiles/{id}/peers` (list contract: sort
> `hostname`, `address`, `key_updated_at`; filter `status`), `GET …/peers/export` (`text/plain` with an `ETag`, 304
> when unchanged; the list the organization's gateway pulls, `network_profile.peers_exported`), `POST
> …/peers/{device_id}/revoke`, `…/reinstate` and `…/rotate-key`, and `POST …/wireguard-profiles/{id}/rotate-keys`.
> Desktop policy: `GET`/`PUT /api/v1/settings/desktop` and `GET`/`PUT`/`DELETE
> /api/v1/device-groups/{id}/desktop-policy` (writes `org_admin` and `org_operator`; `settings.desktop_changed`,
> `device_group.desktop_policy_changed`, `_removed`). `ManagedFile` gains `content_encoding` and `triggers`; `POST
> /api/v1/devices/{id}/hand-over` gains `rotate_vpn_keys`. `AttentionKind` gains `bundle_too_large`, `trigger_failed`,
> `secrets_carried` and `network_profile_disabled`. Guides: `docs/operations/managed-files.md`,
> `docs/operations/network-profiles.md`, `docs/operations/desktop-policy.md`.

### 17.2 Device API

See §6.8; contract in `api/openapi/device.yaml`; Go types shared with the agent in `pkg/protocol`.

> **Amendment 2026-11-06 (M12, ADR 0048, ADR 0013):** new endpoint `POST /v1/diagnostics` (signed like every device
> request). The device answers a delivered `collect_status` command with `{command_id, sha256, size (at most 32 MiB),
> nonce, wrapped_dek, key_version}` of the sealed bundle and receives `202 {diagnostics_id, upload_url}`, a presigned PUT
> (10 minutes, bound to the announced size) to the escrow bucket; 404 `not_found` for a command ID that is not a
> `collect_status` command held for the device, 409 `already_uploaded` for a second announcement, 413 and 429. An absent
> `key_version` means version 1 of the `escrow-wrap` key (additive change, ADR 0013). The gateway holds no database and
> hands the announcement to the worker.

> **Amendment 2026-11-09 (M13c, plan M13c decision 9, ADR 0013):** new event type `software.request` with `{user,
> entry_id}`: a user of the device asks for an available application whose entry requires approval. The worker records
> `device.software_requested` with these two fields only (any other field a device sends is dropped) and opens the
> request. The bundles host's `/apt/*` route of plan M13c decision 14 is not served yet (PDK-812).

### 17.3 Git export *(not scheduled)*

Design only; not implemented: a worker job serializes each change set into `orgs/<slug>/paddock.yml` and pushes to a configured Git
remote with a deploy key per organization. Import from Git is **not** automatic; operators use
`paddockctl apply` in their CI against the API with an API token (scoped, audited).

---

## 18. Portal and internationalization

- **Vue 3 + TypeScript + Vite**, Pinia for state, Vue Router, component library **Vuetify** (MIT; PrimeVue was
  replaced because PrimeVue 5 requires a commercial license, C8). Vuetify's runtime theme stylesheet is allowed
  through a per-response CSP nonce that the `api` role injects into `index.html`; no `'unsafe-inline'`. Composition
  API with `<script setup lang="ts">` only; the Options API is disabled at build time. Served as static files by the `api` role.
- **i18n:** `vue-i18n` with a custom message compiler backed by **`intl-messageformat`** (FormatJS) so
  that all messages are ICU MessageFormat. Catalogs `web/src/locales/en.json` (source) and later `de.json`.
  User language stored on the admin account; UTC everywhere, formatting with `Intl.DateTimeFormat` in the browser.
- **Lint rules:** no string literals in templates (`@intlify/vue-i18n/no-raw-text`), CI fails on missing
  `en` keys and on unused keys.
- **Accessibility:** WCAG 2.1 AA as the target; axe checks in Playwright tests.
- **Security headers:** strict CSP (`default-src 'self'`; `style-src 'self' 'nonce-<per response>'`), no inline scripts, `frame-ancestors 'none'`.

- **Lists and confirmations (ADR 0018):** every list uses the shared `DataList` component (search, filters, sortable
  columns, pagination, items per page 10/25/50/100, state in the URL). Browser-native `confirm`/`alert`/`prompt` are
  forbidden; every destructive or security-relevant action is confirmed in a modal (`ConfirmDialog`); high-risk
  actions require typing the target's name.

Key screens: Devices (status, last contact, compliance, commands), Device detail (bundle version,
effective sudo per user, tamper findings, escrow actions), Users & Groups (source badge, lock),
Profiles (editor with root-equivalent warning, effective-profile view with derivation), Updates
(holds, schedules, immediate install), Audit (search; evidence integrity;
export *(planned: M10)*), Settings (staleness, DMS, login options, updates; retention *(planned: M10)*).

---

## 19. Observability (A12)

Strictly separate from the audit log.

| Signal | Implementation |
| --- | --- |
| Metrics | Prometheus endpoint `/metrics` per role (port 9090, internal only); key series: check-ins/s, signature failures by reason, ingest lag per consumer, compile latency, bundles signed/s, OpenBao latency, staleness counts, rollout failure rate |
| Traces | OpenTelemetry SDK, OTLP export to an operator-provided collector (optional in Compose) |
| Logs | JSON to stdout (`log/slog`), no secrets, no request bodies of device endpoints |
| Health | `/healthz` (process alive), `/readyz` (dependencies reachable for the role) |
| Agent | `paddockd` exposes health over a Unix socket for the supervisor; its metrics are summarized in the check-in `health` field, not scraped |

---

## 20. Backup and restore (A11)

| Data | Method | RPO | RTO |
| --- | --- | --- | --- |
| PostgreSQL `paddock`, Authentik DB | pgBackRest, continuous WAL archive + a full backup every 24 h by default, into the local repository `backup-repo` (`pgbackrest/<key_id>/`, `aes-256-cbc`), mirrored to every backup target | 5 min | 4 h |
| OpenBao | Raft snapshot every 6 h by default and after every key operation done by hand, sealed (AES-256-GCM) into the set (`openbao/<UTC>.snap.enc`); unseal shares offline | 6 h (keys change rarely) | 4 h |
| Escrow bucket | the objects are copied into the set (`escrow/<object key>`, already sealed to `escrow-wrap`) every hour by default; a copy leaves the set only on recorded Destroy evidence | 1 h | 4 h |
| Bundles bucket | not backed up; recompiled from PostgreSQL (`paddock-server admin recompile --all`) | – | 1 h |
| RabbitMQ | not backed up; quorum queues replicated on 3 nodes; devices re-send heartbeats and spooled events; definitions (exchanges, queues, users) are code (`paddock-server provision rabbitmq`) | – | – |
| Valkey | not backed up; rebuilt from PostgreSQL (`paddock-server admin rebuild-cache`) | – | 15 min |
| Fleet MySQL | dump every 24 h by default, sealed into the set (`fleet/<UTC>.sql.gz.enc`); rebuildable from devices within 24 h | 24 h | 8 h |
| Audit store | **excluded** from routine restore; protected by WORM + replica | – | – |

**Restore rule:** after a PostgreSQL restore, `device.bundle_seq` could go backwards and devices would
reject new bundles as downgrades. Before the stack goes down, `./paddock restore` and `./paddock rollback` read H, the
running stack's highest `bundle_seq`, or, when the stack cannot be read, the host-side high-water file
`bundle-seq/high-water`, which the backup role raises after every successful round and nothing lowers (the higher of
both when both can be read). Before the compiler starts, `paddock-server admin raise-bundle-seq --at-least H+1000000`
sets every device to greatest(seq + 1, H + 1000000), then `admin rebuild-cache` and `admin recompile --all` run.
Without H the raise is `bump-bundle-seq --by 1000000` with a warning; an implausible H is refused before anything stops.
The rollback to 0.1.0-alpha.8 uses alpha.8's `bump-bundle-seq --by` with the same lower bound (ADR 0046, amendment
2026-11-07; decisions-alpha9 items 68, 71, 72). A restore drill (`make restore-drill`) is part of the release checklist
(quarterly).

**Backup sets, targets and the key (M15, ADR 0046).** The set is one directory tree, `paddock-backup/`
(`paddock.backup-set.v1`): `manifest.json`, `pgbackrest/<key_id>/`, `openbao/`, `fleet/` and `escrow/`. The role
`backup` (§3.2, service `paddock-backup`) is the only process that decrypts the key; it takes the snapshots, seals the
dumps, copies the escrow objects and mirrors the set to every enabled target (a local directory, an SMB or NFS share
mounted as a Docker volume by `./paddock backup-target apply`, or an S3-compatible bucket), so a target outage never
touches the WAL archive. A target loses only what the local retention would have removed from its own copy; a lost
local repository never wipes the targets. The key is generated by the api (32 random bytes, Transit-wrapped with
`backup-wrap`), shown once and trusted only after a confirmation of six characters; until then no backup runs; a
rotation opens a new repository path and a full backup at once. Platform administrators manage targets, key, schedule
and runs in the portal (§17.1 amendment 2026-11-06; step-up and audit on every write); `./paddock backup now|status`,
`backup-target apply|export` and `restore` are the emergency path without the portal. Operator guides:
`docs/operations/backup.md` and `docs/operations/restore.md`.

**Three recovery scenarios.** (1) *Fresh installation* of a lost control plane: the same release, the lost host's
`.env` and `.secrets/`, the backup key and the set (a directory or tarball on the host, or an S3 target exported with
`./paddock backup-target export`), `./paddock restore --from <set>` or `--from-target-file <file>`; no portal exists
yet, so the run is recorded as a restore plan of kind `fresh_install`. (2) *Rollback of a running installation*: a
platform administrator approves a restore plan in the portal (point in time or components, source target, typed word
`restore`, step-up; valid 24 h, one open plan), the operator executes `./paddock restore --plan <id>` on the host after
a terminal confirmation; a plan stuck in `running` is abandoned with an audited verb. (3) *Partial restore* per
component (`--only postgres|openbao|fleet|escrow`, and `backup-repo` alone to rebuild the local repository from a
target). Restoring one organization is not offered: its rows span the database, Authentik, the escrow bucket and the
devices' sequence numbers, and a row-level restore has no consistent cut (ADR 0046). A restore never puts back an
escrowed LUKS header whose device has a recorded Destroy; it reads that evidence from the audit index, which survives
the restore.

**Host restore trust path.** `./paddock restore` asks for the key and writes it to `.secrets/restore/backup_key`
(deleted on every exit); the escrow step runs in the one-off service `backup-restore-escrow` (profile `restore`, never
started by `up`) with the escrow lister, the gateway's put credential and the audit reader, and no control-plane
database credential. The events `platform.restore_started`, `_completed`, `_failed` record the operator's name.
Residual risks RR-100 to RR-104 and RR-123 to RR-125 (`docs/compliance/residual-risks.md`).

---

## 21. Version compatibility (A7)

- Device API in the path (`/v1`). Additive changes only within a major; a `/v2` runs alongside `/v1` for
  at least 12 months.
- Agent reports `schema_versions` it supports; the compiler renders the newest schema in that set.
- **Support window:** the server supports agents of the current and previous two minor releases and
  anything released in the last 6 months, whichever is wider.
- An agent outside the window gets 426 `agent_unsupported` on check-in **with** an `agent_update` pointer;
  it keeps the last applied state, updates through the supervisor and reports. The portal shows such
  devices as `agent_outdated` (never silent).
- Server upgrades MUST NOT remove support for an agent version that more than 1 % of active devices
  still run; the migration tool refuses the upgrade and lists the devices.

> **Amendment 2026-11-06 (ADR 0047, ADR 0013 amendments 2026-11-04, plan M16):** the guarantee and its tooling replace
> the open ends of the bullets above.
>
> - **Window per release.** Every alpha is `0.1.0-alpha.N`, so until 0.1.0 the support window is the server's own
>   release and the two previous releases, not minor versions. The server computes it from the release list it carries
>   (`buildinfo.ReleaseSequence()`, generated by `make gen` from the `v*` tags plus the current version;
>   `buildinfo.Window()`); an agent version older than every known release counts as outside, a development build is not
>   judged. With 0.1.0 the minor-version rule applies again.
> - **The out-of-window answer is not 426.** The `426 agent_unsupported` response was never built. The gateway accepts
>   the check-in of an agent outside the window and answers with the `agent_update` pointer (the newest published
>   release the device is eligible for, regardless of waves) and no bundle pointer; every command is withheld except
>   the safety commands (revocation tokens and `delete_self_lock`, ADR 0013 amendment 2026-11-04 (2)). The device's
>   events are still accepted, and the portal shows it as `agent_outdated`. The last applied state stays in force.
> - **The 1 % rule is a check.** `paddock-server admin upgrade-check --target-version <v> [--json]` and `GET
>   /api/platform/v1/upgrade-check?target_version=…` (platform administrators, read-only, not audited) report the
>   migrations, the agents outside the window (FAIL above 1 % of the active devices or 5, whichever is larger), the
>   backups, OpenBao, pending plans and rollouts, and the platform sessions; the portal shows the window, the agents
>   outside it and the backup state as the card *Upgrade* on the platform landing page.
> - **Three host commands.** `./paddock upgrade-check <old dir>` (read-only), `./paddock upgrade <old dir>` (the check,
>   `migrate-from`, `secrets`, `pull`, `check`, a labelled `pre-upgrade-<version>` backup, `up`, post-checks) and
>   `./paddock rollback <old dir>` (`down`; after a schema change the restore of the pre-upgrade set to the point just
>   before the first `up`; the old release's `up`). The pair 0.1.0-alpha.8 → 0.1.0-alpha.9 runs alpha.8's own backup and
>   restore procedure (plan M16 amendment 2026-11-06). Runbook: `docs/operations/upgrade.md`.
> - **What the guarantee binds.** Migrations of the previous release stay byte-identical (`make
>   lint-migrations-frozen`); the previous release's bundles, check-ins, events, commands and audit insert are kept as
>   fixtures that every later tree reads (`make compat-fixtures`, `TestPreviousReleaseFixtures`); every release section
>   of `CHANGELOG.md` carries `Schema:`, `Upgrade:` and `Agents:` lines (`make release-check`); the `upgrade` job of
>   `ci.yml` and `release.yml` installs the previous release, upgrades, probes, restores and rolls back before a
>   release is cut (`docs/operations/testing-strategy.md`). Residual risks RR-105 to RR-107.

---

## 22. Test strategy

| Level | Tooling | What is tested where |
| --- | --- | --- |
| Unit (Go) | `go test`, `pgregory.net/rapid` for property tests | Domain logic: profile merge (order independence, union, max class, root-equivalence), bundle canonicalization, signature verification, time ticket logic, DMS elapsed-time calculation, reconciler `Plan()` |
| Integration (Go) | `testcontainers-go` with PostgreSQL, RabbitMQ, Valkey, OpenBao, the object store of ADR 0017, Authentik | Repositories with RLS (fail-closed without context), outbox → RabbitMQ → consumers idempotency (including duplicate delivery), compiler end-to-end, OpenBao signing, Authentik adapter against a real instance |
| Contract | OpenAPI validation (`kin-openapi`) on every handler test; Fleet adapter contract tests against the pinned Fleet version | Schema drift |
| Isolation | Generated test over all OpenAPI operations: principal of org A, IDs of org B → 404 | F10 gate |
| Golden | Rendered `sudoers` and `himmelblau.conf` vs. golden files, then `visudo -c` in a container | F11 gate |
| Agent system tests | VMs defined as code: Vagrant + libvirt/QEMU with **swtpm** (emulated TPM2), Ubuntu 26.04 and 24.04 | idempotency (second run changes nothing), sudo rollback, A/B update and watchdog rollback, suspension, local admin rotation with forced confirmation failure, DMS with clock manipulation |
| Real hardware | Dedicated test laptops | TPM2+PIN, Lock + restore from header, Destroy, revocation confirmation before reboot |
| Frontend | Vitest + Vue Test Utils; Playwright e2e against Compose stack incl. axe | UI flows, i18n completeness, step-up flows |
| Load | k6 scripts against `gateway` | N1, N2, check-in jitter (no spikes after simulated outage) |
| Acceptance | `test/acceptance/` Go test suite that orchestrates Compose stack + VMs; one test file per gate of the concept | Definition of done for each milestone |
| MCP | `paddockctl mcp` driven over stdio by the acceptance gate after a headless device login (`TestMCP`); SDK in-memory transports as unit tests | MCP login, policies, write opt-in, step-up refusal, isolation and audit of MCP sessions (ADR 0044) |

CI: GitHub Actions (or Forgejo Actions), `golangci-lint`, `govulncheck`, `gosec`, SBOM (`syft`), container
image signing with `cosign` keyless via GitHub OIDC (no long-lived signing key; M6b decision 4); agent binaries and
the `paddock-agent` and `paddock-supervisor` packages are signed with the minisign agent release key in the sign job
of the release workflow, behind the protected environment `release` (ADR 0006 amendment 2026-10-11); `paddock-revoke`
is signed offline with the revocation release key.

---

## 23. Repository layout

```
paddock/
├── CLAUDE.md
├── go.work                      # workspace: server, agent, cli, pkg
├── api/
│   ├── openapi/admin.yaml
│   ├── openapi/device.yaml
│   └── schema/paddock.v1.json   # declarative configuration schema
├── pkg/                         # shared Go module: protocol, bundle, dsse, canonicaljson, hpke
├── server/
│   ├── cmd/paddock-server/
│   ├── internal/{domain,app,ports,adapters,transport,compiler,inventory,audit}/
│   ├── migrations/
│   └── web/                     # Vue 3 portal
├── agent/
│   ├── cmd/{paddockd,paddock-supervisor,paddock-revoke}/
│   └── internal/{reconcile,checkin,events,supervisor,revoke,luks,login}/
├── cli/cmd/paddockctl/
├── packaging/debian/            # paddock-agent, paddock-supervisor, paddock-revoke, fleetd
├── deploy/compose/
├── docs/{architecture.md,adr/,operations/,compliance/}
├── examples/                    # example paddock.yml (example playbooks: not scheduled) — never operator data
└── test/{vms/,acceptance/,load/}
```

`agent/internal/revoke/` and `agent/cmd/paddock-revoke/` are listed in `CODEOWNERS` with two required reviewers.
The concept's `ansible/roles/` is not created: the apply engine is native; organization playbooks belong
to the operator's private repository (concept: operator configuration never in the product repository).

---

## 24. Milestones

| Milestone | Content | Gate(s) |
| --- | --- | --- |
| **M0 Foundations** | Repo skeleton, Compose stack (PostgreSQL, RabbitMQ, OpenBao, object storage per ADR 0017, Authentik), WORM acceptance test against the chosen object store, org model with RLS, admin login via Authentik, outbox + audit-writer, OpenAPI pipeline | Organization isolation, Portal (audit exactly once) |
| **M1 PoC gate (parallel to M0)** | Himmelblau ↔ Authentik PoC 1–5 (item 5: local user lock offline and at screen unlock, §9.5); TPM2+PIN on 26.04 and 24.04 with dracut | A2 decision |
| **M2 Device core** | Enrollment, identity, check-in, compiler, bundle signing, agent with `file`, `systemd_unit`, `time`, supervisor A/B | Configuration idempotency, Agent update, Agent outage |
| **M3 Identity & privileges** | User/group management, Authentik adapter, lock (Authentik + local device lock with session lock screen), event-triggered check-ins, login assignment, suspension, profiles, sudo reconciler | Identity, Login suspension, Effective profile |
| **M4 Device controls** | Local admin rotation + reveal, LUKS escrow, Lock/Destroy, revocation-issuer, mass-revocation limits, DMS | Local administrator, Revocation, Mass revocation |
| **M5 Inventory & updates** | Fleet adapter, vulnerability view, holds, schedules, immediate install, staleness | Scalability, F4, F6, F12 |
| **M6 Hardening & release** | Load tests, restore drill, German locale, documentation, compliance pack | All gates |
| **M7 Operations, distribution, portal** | IP allow list, operator bundle, portal redesign, lab profile (plans M7a–M7c, M8a) | Edge, bundle smoke, lab smoke |
| **M8b Evidence integrity** | Document correction, event gap and clock-drift detection, nightly chain verification with auditor-visible status, audited role-group membership (plan M8b, ADR 0030) | Event gap, clock drift, audit integrity, role membership |
| **M9 Someone gets told** | Audit commit sequence and cursor feed, `notifier` role with signed webhooks and e-mail, findings (tamper and attention) with a triage workflow, notifications portal, daily critical-CVE summary, presence policy for third-party units (plan M9, ADR 0031) | N1–N10 (`test/acceptance/`, `test/system/`) |
| **M20 Device lifecycle** *(planned, 0.1.0-alpha.12)* | Reboot management with user deferral, user offboarding, device hand-over, offline release file (plan M20, ADR 0058, ADR 0059) | Reboot, user offboarding, hand-over, release file |
| **M21 Compliance baseline** *(planned, 0.1.0-alpha.12)* | Baseline checks as Fleet policies, dated compliance snapshots and dashboard, four-eyes approval (plan M21, ADR 0060, ADR 0061) | Baseline, compliance snapshot, four eyes |
| **M22 Extended configuration** *(planned, 0.1.0-alpha.13)* | Change triggers and binary files, per-device secrets, CA, Wi-Fi and WireGuard profiles, GNOME desktop policy (plan M22, ADR 0062, ADR 0063) | File triggers, network, desktop |

Implementation plans are written per milestone in `docs/plans/`, in the format of the existing plans.

---

## 25. Open points and risks

### 25.1 Open decisions (with chosen default)

| # | Question | Default until decided |
| --- | --- | --- |
| O1 | ~~A2 Himmelblau PoC~~ — **resolved**: Himmelblau 4.x OIDC (ADR 0019, accepted); deny list in auth + account phase (§9.5) | – |
| O2 | ~~A14~~ — **resolved 2026-10-05**: both PINs; boot PIN set at installation (§12.4) | Both technically supported; per-organization setting `pin_model: tpm_pin_only \| tpm_pin_and_hello_pin`; default `tpm_pin_and_hello_pin` |
| O3 | **Object storage — decided: RustFS (ADR 0017, accepted).** The concept names MinIO. MinIO stopped publishing community images and binaries in October 2025, put the community edition into maintenance mode in December 2025 and archived the repository in 2026; the Docker Hub images no longer resolve. It can therefore not be the bundled component. The Paddock code is unaffected (it uses only the S3 API with Object Lock). Candidates: **Ceph RGW** (LGPL, mature Object Lock, heavy to operate), **RustFS** (Apache-2.0, 1.0 GA in September 2026, had an Object Lock enforcement CVE before 1.0), **SeaweedFS** (Apache-2.0, recent issues with COMPLIANCE enforcement on delete), **external S3** of a provider with Object Lock. **Decision owner:** product owner, on the architect's recommendation (ADR 0017). **Verification:** not the Himmelblau PoC, but the audit acceptance gate ("an event in WORM storage cannot be deleted, even with admin credentials") run against the chosen product in M0. | Proposed: RustFS for bundles + escrow and as default audit store, gated by the WORM acceptance test in M0; Ceph RGW or external S3 documented for operators who need a proven WORM store. If RustFS fails the gate, Ceph RGW becomes the default |
| O4 | ~~Ubuntu 24.04 TPM2+PIN via dracut~~ — **resolved by PoC M1 (C7)**: works with dracut 060 (`hostonly`, explicit modules, text prompt — no Plymouth). Supported only for devices installed by the Paddock autoinstall, which installs dracut from the start; ~~no in-place switch on existing 24.04 devices (it removes `initramfs-tools` and `brltty`)~~ — superseded by ADR 0039, bounded by plan M8e §14.4: the in-place encryption switches a device on initramfs-tools to dracut, removing `initramfs-tools` and, where installed, `brltty` (RR-58). Recovery: the recovery key is accepted at the PIN prompt only after the TPM PIN attempts are used up — operator docs must say so; re-test lockout on real hardware in M4 | – |
| O5 | Shared devices: attribution when several users log in | Login assignment by group; audit carries the session user |
| O6 | Hardware reissue process (re-enrollment, re-encryption, deletion evidence) | Retire → Destroy (two-person) → re-image → new enrollment; evidence = Destroy audit events; runbook in M6 |
| O7 | Permanently offline devices | `presumed_lost` after critical staleness; admin action list; optional auto-destroy after Lock |
| O8 | Fleet free edition API surface stability | Contract tests on the pinned version; upgrade only with passing contract suite |

### 25.2 Risks added by this architecture

| Risk | Impact | Mitigation |
| --- | --- | --- |
| RLS misconfiguration (table without policy) | Cross-organization leak | Migration lint: CI fails if any table with `organization_id` lacks `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` + policy; isolation gate |
| OpenBao sealed after restart | Bundles and reveals stop | Fail safe on devices; alerting; documented unseal procedure; optional automatic unseal (ADR 0035, RR-43) |
| Authentik superuser sees all organizations | Insider risk across organizations | Authentik admin accounts limited to platform operators; membership of the Paddock role groups and the set of Authentik superusers are snapshotted by the worker and every change is audited (`admin.role_granted`, `admin.role_revoked`); ingestion of Authentik's own event log *(planned: AUD-03, not scheduled)* |
| Self-lock token for DMS lives on the device before it is needed | A root user could trigger an early self-lock of their own device | Token encodes `elapsed ≥ period`; abuse only harms the user's own device and is visible in audit; acceptable |
| One binary with many roles | A bug in shared code affects all roles | Role-specific OpenBao and DB credentials limit blast radius; separate container per role |
| RabbitMQ or Valkey outage | Ingest or check-ins stop | 3-node RabbitMQ cluster with quorum queues, Valkey with replica + Sentinel; devices continue working (C2); agent spool covers 50 MiB of events |
| No broker-side deduplication in RabbitMQ | Duplicate processing | Natural keys + `ON CONFLICT DO NOTHING` in every consumer; duplicate-delivery integration tests per consumer |
