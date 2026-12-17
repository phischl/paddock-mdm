# Implementierungsplan: M23 — PostgreSQL 19: major upgrade and rollback through `./paddock`

Status: Ready for implementation in **0.1.0-alpha.13** · 2026-12-10 · Author: architect.
Basis: ADR 0064 (**Accepted** 2026-12-10, with its amendment of that day; the image of decision 9 confirmed),
ADR 0047 with its amendment of 2026-12-10 (upgrade guarantee; rollback after a major upgrade), ADR 0046 (backup),
ADR 0016, plan M6d (PostgreSQL 18 image layout), plan M16 (upgrade commands). Evidence: the probe report of
PDK-1130 (P1–P5, 2026-12-08). Tickets: PDK-1130b, PDK-1347, PDK-1348; follow-up stub PDK-1349.

Binding language: **MUST** / **MUST NOT** / **SHOULD** / **MAY**.

Written against the integration branch at `ea05d055`. `<19 pin>` below is the `postgres:19.<minor>@sha256:<digest>`
reference current on the day PDK-1347 starts and `<18 package>` the newest `postgresql-18` packaging version in the
PGDG suite `trixie-pgdg` on that day; both are looked up by the ticket and are the only placeholders of this plan.

## 1. Goal

After M23 an operator moves the control-plane database and the audit index from PostgreSQL 18 to 19 with the same
`./paddock upgrade` as every release, in minutes and without a dump, and returns to the previous release with
`./paddock rollback` without a restore. Backups keep working across the upgrade and across the rollback.

## 2. Context (verified on 2026-12-10)

- One pin `POSTGRES_IMAGE=postgres:18.7@sha256:2ea8630d…` in `deploy/compose/versions.env` serves `postgres`,
  `authentik-postgres` (`deploy/compose/compose.yaml`) and `audit-postgres` (`compose.audit.yaml`). Renovate holds
  the package `postgres` below 19 (`renovate.json5`, ADR 0064 decision 8).
- Volumes are mounted at `/var/lib/postgresql` (mode 1777); the 18 cluster is `/var/lib/postgresql/18/docker`.
- `deploy/compose/pgbackrest/Dockerfile` installs Debian's pgBackRest 2.55.1 on `COMPILER_RUNTIME_IMAGE` and creates
  `/var/lib/postgresql/18/docker`; `deploy/compose/pgbackrest/run.sh` sets
  `PGBACKREST_PG1_PATH=/var/lib/postgresql/18/docker`; `compose.backup.yaml` and `pgbackrest_test.sh` name the path
  too. Stanzas: `paddock`, `authentik`. The audit index is not backed up.
- Host commands: `deploy/bundle/paddock` sources `deploy/compose/scripts/upgrade-check.sh`, `upgrade.sh`,
  `rollback.sh` (the rollback runs in the directory of the **new** bundle and restores the pre-upgrade set when the
  schema changed; record file `.upgrade-rollback`). Tests: `deploy/bundle/upgrade_test.sh`, `rollback_test.sh`,
  `upgrade-check_test.sh`.
- Images are built by `make image image-compiler image-pgbackrest`, listed in `deploy/bundle/build.sh`
  (`LOCAL_PGBACKREST_IMAGE`, `PADDOCK_PGBACKREST_IMAGE`), pushed by `make release-images` ("the three images"),
  pruned by `.github/workflows/ghcr-prune.yml`, and used by the CI job `upgrade` (`.github/workflows/ci.yml`).
- Probe results: `pg_upgrade --check` and copy-mode `pg_upgrade` 18.7 → 19.0 pass on the Paddock schema (RLS, 133
  policies, definer functions, `uuidv7()`); pgBackRest 2.60.1 `stanza-upgrade` works in both directions on one
  repository path and 2.55.1 continues on the rolled-back repository; peak space 1.43 × the old directory. Not
  probed: the Go suite and the acceptance gates on 19 (P6), mirror targets, repository encryption, the real
  `run.sh` and `restore.sh`, the configuration files in the data directory.

## 3. Binding decisions

### 3.1 Parametrised major, Authentik's pin, pgBackRest from PGDG (PDK-1130b) — no cluster changes its major

1. `deploy/compose/versions.env` gains `AUTHENTIK_POSTGRES_IMAGE` (the value of `POSTGRES_IMAGE` on that day) and
   `PGBACKREST_VERSION` (the exact PGDG version, 2.59.2 or later). `authentik-postgres` uses
   `AUTHENTIK_POSTGRES_IMAGE` in every compose file that defines it.
2. `deploy/compose/scripts/lib.sh` gains `pg_major_of <image reference>`: prints the digits between `postgres:` and
   the first `.`; any other reference → exit 2 with a message. `./paddock` and the `Makefile` targets that start a
   stack export `PADDOCK_PG_MAJOR` (from `POSTGRES_IMAGE`) and `AUTHENTIK_PG_MAJOR` (from
   `AUTHENTIK_POSTGRES_IMAGE`). After this ticket no file in `deploy/`, `test/`, `.github/` or the `Makefile`
   contains the literal path `/var/lib/postgresql/18` or `postgresql/18/`; a test in
   `deploy/compose/pgbackrest/pgbackrest_test.sh` greps for it.
3. `deploy/compose/pgbackrest/run.sh` derives the data directory per stanza: `paddock` →
   `/var/lib/postgresql/${PADDOCK_PG_MAJOR}/docker`, `authentik` → `/var/lib/postgresql/${AUTHENTIK_PG_MAJOR}/docker`;
   a missing variable is a fatal error with the variable's name. The image creates no major-specific directory any
   more (`run.sh` creates the directory of a restore target at run time, owner 999, mode 700).
   `ensure_stanza` keeps refusing a repository whose stanza belongs to another cluster; a stanza of the **previous
   major of the same cluster** is not a refusal but the message that `stanza-upgrade` is needed (it is run by
   decision 9, never by `ensure_stanza`).
4. `deploy/compose/pgbackrest/Dockerfile` installs `pgbackrest=${PGBACKREST_VERSION}` from
   `https://apt.postgresql.org/pub/repos/apt trixie-pgdg main` with `signed-by` pointing at the key file
   `deploy/compose/pgbackrest/pgdg.asc` copied into the image. The build verifies the key file's fingerprint
   against the value written in the Dockerfile and fails on a difference. An apt preferences file pins the PGDG
   origin to priority 1 for every package and to 990 for `pgbackrest` and `libpq5` only. The key file is taken from
   the pinned official `postgres` image and compared with `https://www.postgresql.org/media/keys/ACCC4CF8.asc`
   (ADR 0064 amendment point 1).
5. `renovate.json5`: a custom manager for `PGBACKREST_VERSION` (datasource `deb`, the registry URL of decision 4);
   the package rule that holds `postgres` below 19 stays untouched in this ticket.
6. The image is scanned and signed like today (`make image-pgbackrest`, the release workflow, trivy); the SBOM
   names the PGDG packages.
7. Proof of this ticket: every existing backup and restore test, `make acceptance` shard with the backup gates and
   the CI job `upgrade` (previous release → candidate, still 18 → 18) pass with pgBackRest from PGDG against
   repositories that 2.55.1 wrote, including a mirror target and the encrypted repository; the rollback in that job
   (candidate's repository read by the previous release's 2.55.1) passes.

### 3.2 The upgrade tool and the move to 19 (PDK-1347)

8. **P6 first.** Before any other change the ticket runs, on a throwaway branch with `POSTGRES_IMAGE=<19 pin>`:
   `make lint test` and the acceptance gates. SQL or behaviour that 19 changes is fixed in forward migrations or
   code so that it runs on 18 and 19; a fix that cannot run on both is a stop condition (§11).
9. **Image `paddock-pg-upgrade`** (`deploy/compose/pg-upgrade/Dockerfile`, `make image-pg-upgrade`, variable
   `PG_UPGRADE_IMAGE`; in `build.sh`, `release-images`, the image list of the bundle, `ghcr-prune.yml`, trivy and
   signing like `paddock-pgbackrest`): `FROM ${POSTGRES_IMAGE}`; installs `postgresql-18=<18 package>` and
   `postgresql-client-18=<18 package>` from the PGDG source the base image already has (version in
   `versions.env` as `PG_UPGRADE_OLD_PACKAGE`); the build fails when the 18 minor of that package is lower than the
   18 minor of `AUTHENTIK_POSTGRES_IMAGE`'s tag or of the previous release's `POSTGRES_IMAGE` (passed as build
   argument `PG_UPGRADE_FROM_MINOR`). Entry point `deploy/compose/pg-upgrade/run.sh`, user 999:999, no network.
10. **`run.sh` of the image** (one cluster per run; the volume at `/var/lib/postgresql`; arguments `check` or
    `upgrade`, plus `--old <major> --new <major> --superuser <name> --locale <name> --encoding <name>
    --checksums on|off`):
    1. Refuses unless `/var/lib/postgresql/<old>/docker/PG_VERSION` says `<old>` and `pg_controldata` reports
       `shut down`. Refuses when `/var/lib/postgresql/<new>/docker` exists and is not empty.
    2. `initdb -D /var/lib/postgresql/<new>/docker --username=<superuser> --locale-provider=libc
       --locale=<locale> --encoding=<encoding>` with `--data-checksums` or `--no-data-checksums`.
    3. `pg_upgrade --check`, and for `upgrade` then `pg_upgrade --copy`, both with the old and new binary and data
       directories, run in the work directory `/var/lib/postgresql/pg-upgrade-work` (created, removed on success).
    4. For `upgrade`: copies `pg_hba.conf` and `postgresql.auto.conf` from the old to the new data directory.
       `postgresql.conf` is the new `initdb` file plus the lines by which the old file differs from a fresh 18
       `initdb` file, when those lines are exactly the ones the official image's entry point appends; any other
       difference → the run fails, names the lines and removes the new directory.
    5. For `check`, and on every failure: removes `/var/lib/postgresql/<new>/docker` and the work directory; the old
       cluster is never written. Exit codes: 0 ok, 1 check failed, 2 usage or precondition.
11. **`./paddock upgrade-check`** gains, when the major of `POSTGRES_IMAGE` differs between the old and the new
    `versions.env`: FAIL when the free space of the file system of a cluster's volume is below 1.5 × the size of
    `/var/lib/postgresql/<old>/docker` (write-ahead log included); FAIL when `<new>/docker` exists and is not empty;
    FAIL when the new major is not the old one plus one; FAIL when the old cluster's `template0` does not use the
    libc locale provider; a line with the measured size and the expected downtime (`size in GiB × 20 s`, at least
    2 minutes, marked as an estimate); a line with the size of every directory below `/var/lib/postgresql` that is
    neither `<old>` nor `<new>` (left-overs of decision 13).
12. **`./paddock upgrade`** with a differing major, per host (control plane: cluster `postgres`; audit host:
    `audit-postgres`; lab: both), in this order and with the record file `.pg-upgrade` (one line per finished step):
    1. the existing steps up to and including `backup now --label pre-upgrade-<release>`;
    2. reads superuser, locale, encoding and checksum setting from each running old cluster and writes them to the
       record;
    3. stops the stack (`down`); `paddock-pg-upgrade check` for every cluster of the host — a failure starts the old
       release again (`up` in the old directory), reports the check's output and exits non-zero: nothing changed;
    4. `paddock-pg-upgrade upgrade` for every cluster — a failure removes the new directories of the clusters
       already upgraded, starts the old release again and exits non-zero;
    5. writes the existing rollback record, then `up` with the new release;
    6. `vacuumdb --all --analyze-in-stages --missing-stats-only` in each upgraded cluster;
    7. on the control plane: `pgbackrest stanza-upgrade` for stanza `paddock`, then `backup now --label
       post-upgrade-<release>` (full);
    8. the existing post-checks; only then "upgrade complete". A failure in steps 5–8 leaves the new release
       running and tells the operator to run `./paddock rollback <old dir>`.
    Authentik's cluster is not touched; its stanza and pin stay on 18.
13. **`./paddock rollback`** when `.pg-upgrade` records a finished step 4: `down`; renames each
    `/var/lib/postgresql/<new>/docker` to `/var/lib/postgresql/<new>/rolled-back-<UTC timestamp>`; starts release
    N's PostgreSQL services on the untouched old clusters; runs `pgbackrest stanza-upgrade` for stanza `paddock`
    with the **new** release's pgBackRest image and the old major's data directory; then `up` in the old directory.
    No pgBackRest restore runs for an upgraded cluster (ADR 0047 amendment 2026-12-10); every other step of the
    existing rollback (Authentik's cluster, OpenBao, object stores, secrets) is unchanged. The rollback prints that
    everything written on the new major is lost and names the `rolled-back-…` directories and their size.
14. **Pins.** `POSTGRES_IMAGE=<19 pin>`; the Renovate rule becomes: `postgres` in `AUTHENTIK_POSTGRES_IMAGE` held
    below 19, `postgres` in `POSTGRES_IMAGE` held below 20 (the next major needs its own ADR, ADR 0047 decision 2).
15. **CI.** The job `upgrade` of `ci.yml` and `release.yml`: previous release (18) → `upgrade-check` → `upgrade`
    (19) → data probes → `rollback` (18) → data probes and one pgBackRest backup by the previous release → `upgrade`
    again (19; the `rolled-back-…` directory present) → restore drill on 19. The whole Go suite and the acceptance
    gates run on 19 through the pin. One case with an injected failure in step 3 and one in step 4 prove that the
    old release comes back with its data (`deploy/bundle/upgrade_test.sh`).
16. The old cluster's directory and the `rolled-back-…` directories are not removed by this release. Stub
    PDK-1349 (the release after next): removal for volumes whose running major is 19.

### 3.3 Lab upgrade and documents (PDK-1348)

17. The lab installation is upgraded from the previous release to the candidate with `./paddock upgrade`, checked
    (login flow, a device check-in, a backup, the audit index), and the result recorded in the ticket's result
    document with the measured downtime and space. This is the last gate before the release tag.
18. Documents: `docs/operations/upgrade.md` (the release's subsection: downtime, space, what the rollback loses, the
    left-over directories), `backup.md` and `restore.md` (two majors side by side, `stanza-upgrade`, restoring a
    pre-upgrade set gives an 18 cluster), `capacity.md` (measured copy times, the 1.5 × rule),
    `docs/architecture.md` (the lines that name PostgreSQL 18), `docs/operations/supply-chain.md` (PGDG as a package
    source, its key and the expiry check), changelog fragments with the `Upgrade:` line of ADR 0047 decision 4.

## 4. Non-goals

- Authentik's cluster on 19; removing the 18 cluster; `pg_upgrade --link` or `--swap`; logical replication; moving
  Fleet's MySQL or any other stateful image; changing the backup schedule, the repository layout or encryption;
  backing up the audit index.

## 5. Affected files

| Path | Action | Purpose |
| --- | --- | --- |
| `deploy/compose/versions.env` | change | `AUTHENTIK_POSTGRES_IMAGE`, `PGBACKREST_VERSION`, `PG_UPGRADE_OLD_PACKAGE`, the 19 pin |
| `deploy/compose/compose.yaml`, `compose.audit.yaml`, `compose.backup.yaml`, `compose.lab.yaml`, `compose.*.yaml` that name the path or the pin | change | variables instead of `18` |
| `deploy/compose/scripts/lib.sh` | change | `pg_major_of` |
| `deploy/compose/pgbackrest/Dockerfile`, `run.sh`, `pgbackrest_test.sh`, `pgdg.asc` (new) | change/new | decisions 3, 4 |
| `deploy/compose/pg-upgrade/Dockerfile`, `run.sh`, `run_test.sh` | new | decisions 9, 10 |
| `deploy/compose/scripts/upgrade-check.sh`, `upgrade.sh`, `rollback.sh`, `restore.sh` (data directory only) | change | decisions 11–13 |
| `deploy/bundle/paddock`, `build.sh`, `upgrade_test.sh`, `rollback_test.sh`, `upgrade-check_test.sh`, `bundle_test.sh` | change | image list, tests |
| `Makefile` (`image-pg-upgrade`, `release-images`, exports) | change | build and release |
| `.github/workflows/ci.yml`, `release.yml`, `bundle-smoke.yml`, `ghcr-prune.yml` | change | decision 15, fourth image |
| `renovate.json5` | change | decisions 5, 14 |
| `docs/operations/…`, `docs/architecture.md`, `changelog.d/` | change | decision 18 |

MUST NOT be touched: `server/migrations/` of released versions; the repository path layout
`pgbackrest/<key_id>/`; `deploy/compose/scripts/legacy-alpha8.sh`; Authentik's cluster, its stanza and its backup
set; the devstack volumes (tests use throwaway volumes).

## 6. Interfaces

```
versions.env:  POSTGRES_IMAGE, AUTHENTIK_POSTGRES_IMAGE, PGBACKREST_VERSION, PG_UPGRADE_OLD_PACKAGE
environment:   PADDOCK_PG_MAJOR, AUTHENTIK_PG_MAJOR            (derived, never set by hand)
lib.sh:        pg_major_of <image reference>  → stdout major | exit 2
image:         paddock-pg-upgrade  check|upgrade --old N --new N+1 --superuser U --locale L --encoding E --checksums on|off
               exit 0 ok · 1 check failed · 2 usage or precondition; writes only below /var/lib/postgresql/<new>/ and pg-upgrade-work/
record:        <new bundle dir>/.pg-upgrade   lines: cluster=<name> old=<N> new=<N+1> superuser=… locale=… encoding=… checksums=…
               step=<1..8> at=<RFC 3339>
directories:   /var/lib/postgresql/<major>/docker · /var/lib/postgresql/<major>/rolled-back-<YYYYMMDDTHHMMSSZ>
upgrade-check: new rows  pg-major-space · pg-major-target-empty · pg-major-step · pg-major-locale-provider · pg-major-downtime (info) · pg-major-leftovers (info)
```

## 7. Steps

| # | Ticket | Do | Result | Check |
| --- | --- | --- | --- | --- |
| 1 | PDK-1130b | decisions 1–7 | all clusters still on 18; backups by pgBackRest from PGDG; no literal `18` path | `make lint test`; `pgbackrest_test.sh`; backup acceptance gates; CI job `upgrade` |
| 2 | PDK-1347 | decision 8 (P6) | a list of findings, each fixed for 18 and 19, or a stop | `make lint test` and acceptance on the throwaway pin |
| 3 | PDK-1347 | decisions 9–10 | image builds; `run_test.sh` green on throwaway volumes | `make image-pg-upgrade`; `deploy/compose/pg-upgrade/run_test.sh` |
| 4 | PDK-1347 | decisions 11–16 | `upgrade`, `rollback`, `upgrade` again and restore drill pass | the three bundle tests; CI job `upgrade`; `make acceptance`, `make e2e` on 19 |
| 5 | PDK-1348 | decisions 17–18 | lab on 19; documents | lab checklist in the result document; `make lint` |

Each step leaves `make lint test` green. Step 1 can merge on its own; steps 2–4 merge as one pull request (a pin
on 19 without the tool MUST NOT reach the integration branch).

## 8. Tests

- **Shell unit** (`run_test.sh`, throwaway volumes, a small seeded 18 cluster): happy path; old cluster not shut
  down; target directory not empty; wrong `PG_VERSION`; `--check` failure (an injected incompatible object) leaves
  no new directory and an unchanged old one (checksum of the old directory's file list and control file before and
  after); `postgresql.conf` with a foreign line fails and names it; `pg_hba.conf` is carried over.
- **`pg_major_of`**: `postgres:18.7@sha256:…` → 18; `postgres:19.0` → 19; `ghcr.io/x/y:1` → exit 2.
- **Bundle tests**: `upgrade-check_test.sh` for each new row (space below and above 1.5 ×; non-empty target; major
  step of two; a non-libc provider); `upgrade_test.sh` with injected failures in steps 3 and 4 and 7;
  `rollback_test.sh`: after the rollback the old release's data probes pass, `rolled-back-…` exists, release N's
  backup role runs a backup, a second upgrade succeeds.
- **pgBackRest**: `pgbackrest_test.sh` on 18 and on 19; a repository written by 2.55.1 read by the PGDG build and
  back; mirror target and encrypted repository in the upgrade and rollback path (the cases P4 did not cover).
- **Go and acceptance**: the whole suite and all gates on 19 (the pin); the system gates (`make system-test
  VM=all`) once on the final candidate.
- **Lab**: decision 17.

## 9. Acceptance criteria

- **PG-1** Given an installation of the previous release on PostgreSQL 18, when the operator runs `./paddock
  upgrade`, then the control-plane database and the audit index run on 19 with all data, the operator sees the
  downtime estimate before and "upgrade complete" only after a full backup on 19 exists.
- **PG-2** Given that upgrade, when the operator runs `./paddock rollback`, then the previous release runs on the
  18 cluster as it was when the upgrade stopped the stack, its next backup succeeds, and the operator is told what
  was lost and which directories are left.
- **PG-3** Given too little free space, a non-empty target or a check failure, then `upgrade-check` or `upgrade`
  stops before any data is changed, the old release is running, and the operator sees the reason.
- **PG-4** Given a backup taken before the upgrade, when an operator restores it after the upgrade following
  `restore.md`, then the result is a working 18 cluster of the previous release.
- **PG-5** An auditor finds PGDG named as a package source with its signing key in `supply-chain.md` and the
  packages in the image's SBOM.

## 10. Freedoms

Internal function names and the layout of `run.sh`; how the scripts measure sizes; the wording of messages; how the
CI job seeds probes; whether `PG_UPGRADE_OLD_PACKAGE` is tracked by a Renovate custom manager or by the
upstream-watch list.

## 11. Stop conditions

Stop and report when: the key file from the official image and the one from postgresql.org differ, or neither matches the architect's
recorded fingerprint; the pinned Renovate has no `deb` datasource; P6 finds something that cannot run on 18 and 19
alike; `pg_upgrade --check` fails on the real schema; the PGDG suite no longer offers an 18 package whose minor is
at least the outgoing pin's; pgBackRest from PGDG cannot read a mirror target or an encrypted repository that
2.55.1 wrote, or 2.55.1 cannot continue after the rollback on them; `postgresql.conf` of a Paddock cluster differs
from the pattern of decision 10.4; a step would need the devstack volumes; any further image, package source or
tool would be needed.

## 12. Risks and open points

- Settled on 2026-12-10 (decisions-alpha13 §1 and §2): the PGDG source for pgBackRest and the image
  `paddock-pg-upgrade` are approved; the image's base is pinned by digest in `versions.env` like every image.
- PGDG removes old package versions from its index: a pinned version can stop being installable. The released
  images are built once and signed; a rebuild needs the Renovate bump first. `PG_UPGRADE_OLD_PACKAGE` follows the
  18 line while it is supported (until November 2030).
- The probes ran on a synthetic cluster (317–340 MB data): the timings are a lower bound. The lab and the CI job
  measure again; `capacity.md` marks extrapolated figures.
- The rollback loses everything written on 19; the same as every rollback after a schema change, stated in the
  command's output and the runbook.
- Two PostgreSQL majors in one installation until Authentik documents 19 (follow-up: the same tool, a new pin).
- The PGDG signing key expires like every key: PDK-1321a's expiry check covers `pgdg.asc`.
- Size: PDK-1130b about 350 lines, PDK-1347 about 900 lines including tests and workflow, PDK-1348 documents and
  a lab run. Risk high for the first two.

## Amendment 2026-12-16 a (§12: the PGDG signing key has no expiry date)

Wording only; no decision, step or acceptance criterion changes. The risk line of §12 "The PGDG signing key expires
like every key: PDK-1321a's expiry check covers `pgdg.asc`." is wrong in its first half: the PGDG repository signing
key (fingerprint `B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8`, the file `deploy/compose/pgbackrest/pgdg.asc`)
has no expiry date, as found when PDK-1130b verified the key (decisions-alpha13 §M7). The line reads: "The PGDG
signing key has no expiry date: PDK-1321a's expiry check covers `pgdg.asc` and passes a key without an expiry date."
A later version of the key that carries an expiry date is checked like every other key. The fingerprint check in the
image build is unchanged and stays the control that detects a replaced key. Same correction as ADR 0064, amendment
of 2026-12-16 a.

## Amendment 2026-12-16 b (PDK-1347: three deviations and two fixes)

Signed off by the maintainer in decisions-alpha13 §M30, on condition that the external reviewer of PDK-1347 agrees.
The decisions not named here are unchanged.

1. **"Untouched" old cluster (decision 10, §8, ticket criteria 2 and 3).** The old directory cannot stay
   byte-identical: `pg_upgrade` starts and stops the old server to read its catalog. That changes the control file's
   checkpoint, the current WAL segment (sometimes a new one), `pg_stat/`, `postmaster.opts`, `pg_internal.init` and hint
   bits in catalog pages. "Untouched" means four things:
   - the file list outside `pg_wal/` and `pg_internal.init` is unchanged;
   - the system identifier is unchanged;
   - the state is still "shut down" (both read without starting a server);
   - the cluster starts again on the old major with the same `pg_dumpall`.

   Proof: `deploy/compose/pg-upgrade/run_test.sh`, for `check`, for `upgrade` and for the injected `--check` failure.
2. **Rollback order (decision 13).** `stanza-upgrade` back to the kept cluster runs before `down` and without a
   server, with the new release's pgBackRest (`PGBACKREST_ONLINE=n`, `PADDOCK_PG_MAJOR=<old>`). Only the new major's
   `postgres` and `pgbackrest` are stopped first. The plan's order (`down`, then start release N's PostgreSQL, then an
   online `stanza-upgrade`) does not fit the code: the backup key exists only in the backup role's tmpfs, which is
   gone after `down`. Starting release N's server beside the new backup role would also let a new-release process
   write into the kept cluster. The result is the same: release N's backup role finds the stanza on the old major.
   A failure starts both services again, so nothing has changed.
   Proof: `run_test.sh`, section "pgBackRest across the major" (an archive and a backup on the kept cluster after the
   offline `stanza-upgrade`); `deploy/bundle/rollback_test.sh` (order and failure path).
3. **Authentik's cluster in the rollback (decision 13, ADR 0047 amendment 2026-12-10).** Release N's
   `restore_postgres` deletes the volume `postgres-data`, which holds the kept cluster. After a major upgrade the
   rollback therefore replaces it with a restore of Authentik's database alone. The replacement uses release N's own
   functions and steps, following the existing wrapper pattern of `rollback.sh`, and is checked before anything stops.
   Proof: `deploy/bundle/rollback_test.sh` ("the Paddock database's volume is not replaced").

Two fixes found by the round-trip test:

- **(a) Restore staging across two archives of one stanza** (`deploy/compose/pgbackrest/run.sh`). After
  `stanza-upgrade` the stanza holds one archive per cluster (`<major>-<database id>`), and their segment names overlap.
  The restore took the end of the newest archive, so restoring the pre-upgrade set (PG-4) and any restore of an old
  major backup after a rollback failed as "incomplete". It now takes the archive of the restored backup's database.
  Tests:
  - `pgbackrest_test.sh` "after a major upgrade the restore measures the staging against its backup's own archive, not
    the other database's" (two archives, the other database's last);
  - `run_test.sh` "the pre-upgrade set is restored on PostgreSQL <old> after the upgrade".
- **(b) WAL spool before the upgrade** (decision 12, step 3). On a host with pgBackRest the upgrade stops the old
  `postgres` and the old release's pgBackRest pushes the spool empty while its backup role still holds the key; only
  then comes `down`. A segment of the old cluster left in the spool is refused by the new release's pgBackRest after
  `stanza-upgrade`, and every segment behind it waits, so every backup on the new major failed (exit 82, reproduced).
  A failed push starts the old release again.
  Tests:
  - `deploy/bundle/upgrade_test.sh` "a leftover old-major WAL segment is pushed before down" and "a failed push of the
    old cluster's last WAL";
  - `run_test.sh` "the old cluster's last WAL is pushed after its shutdown".

Resulting behaviour after the first review of PDK-1347 (same date):

- **Every `down` of steps 3 and 4 goes through one helper**, including a rerun after a failed step 4. The old release
  has run again in that case. The helper:
  - stops each cluster with a 300 s stop timeout (a killed cluster is "in production", which the tool refuses);
  - on a host with pgBackRest, pushes the spool empty with the old release's pgBackRest;
  - only then runs `down`.

  A failure in any of these starts the old release again.
- **The record:** `.pg-upgrade` gets `stanza=<new major>` when step 7's `stanza-upgrade` succeeds, and
  `stanza-back=<old major>` when the rollback's succeeds. The rollback moves the stanza only for `stanza=` without
  `stanza-back=`:
  - an upgrade whose `up` failed before step 7 needs no move and no key;
  - a rollback run again after a failure past `down` does not move it twice.
- **The key without a running backup role:** the role's key is tried first. When the role does not run (exit 3), the
  restore path uses the backup key the operator entered, in a one-off container that holds it in its tmpfs only. The
  path without a restore stops with "start this release with `./paddock up`, then run `./paddock rollback` again".
- **A lab without backups** and with a schema change rolls back onto the kept clusters; no backup set is needed.
- **The rollback without a restore** raises the devices' bundle sequences past the highest before the rollback, then
  rebuilds the cache and recompiles, as `restore_paddock` does after a restore (decisions-alpha9 item 68).
- **`./paddock up` and `make up` refuse to start** when a PostgreSQL volume holds a cluster of another major but none of
  the pinned one (`scripts/pg-major-guard.sh`): the official image would create an empty database beside it. The
  message names `./paddock upgrade`, the previous release's directory after a rollback, or `make down V=1` on a
  development stack.
- **The image:**
  - removes the base image's unused `gosu` (a Go binary that fails the trivy gate);
  - checks that the base image's PGDG keyring holds exactly the fingerprint `pgdg.asc` is checked against.
- **`pg-major-space`:** still FAILs below the 1.5 × rule of ADR 0064. It WARNs when the new images (the disk row, on
  the same file system) and the post-upgrade full backup (bound: the old cluster's data without WAL) do not fit as
  well.
- **The untouched proof** adds `pg_checksums --check` on the old directory after the upgrade.

## Amendment 2026-12-16 c (PDK-1347: the installation identity of the backup set survives a major upgrade)

Source: the upgrade rehearsal of PDK-1347 (pull request #890) and main's direction in decisions-alpha13 §M45 and its hardening in §M46. The
letter b of this date is the amendment that #890 itself carries. Decisions 19–28 are added; the others are unchanged.

**Finding.** `pg_upgrade` creates the new cluster with `initdb`, so PostgreSQL's system identifier changes. The
backup role derives the `installation_id` of `manifest.json` from it (`backuprole.InstallationID`, a UUID version 5),
and the mirror refuses a target whose manifest names another `installation_id` (`foreign_set`, plan M15, mirror step
0). After `./paddock upgrade` every off-host target was refused; local backups went on. Plan M15 §6 defines the field
as "the uuid of the platform row"; the code never had such a row.

**Options.**
- A. A row in the database, written once, read from then on (chosen). `pg_upgrade` copies user tables, a pgBackRest
  restore is physical, and the kept cluster of a rollback is served by release N, which derives the same value from
  the old system identifier.
- B. A migration that records the derived value. Rejected as the only means: migrations run in step 5 of decision
  12, after `pg_upgrade`, on the new cluster, where the system identifier is already the new one.
- C. The upgrade writes the old identifier into `.pg-upgrade` and the backup role accepts both for good. Rejected
  as the definition: a list that grows with every major and configuration that must never be lost. The record is
  used once, as a seed source (decision 21 rule 3), which has neither drawback.
- D. Give the new cluster the old system identifier. Rejected: pgBackRest and the WAL archive tell clusters apart by
  it.

19. **Definition.** The installation identity is the identity of the backup set's lineage. It is stored in the
    Paddock database and never changes. A database restored from the set (same host or a new one) continues the
    same identity; an installation that starts with an empty database and an empty local repository is a new
    identity. `foreign_set` keeps protecting exactly that case: a new installation pointed at a target that holds
    another installation's set writes and deletes nothing there.
20. **Table** (migration `00203_backup_installation.sql`, the slot main assigned in §M46; platform data without `organization_id` and without RLS, the
    pattern of `00127_backup_leader.sql`; forward-only; registered wherever `backup_leader` is registered):
    ```sql
    CREATE TABLE backup_installation (
      id boolean PRIMARY KEY DEFAULT true CHECK (id),
      installation_id uuid NOT NULL,
      source text NOT NULL CHECK (source IN ('manifest', 'upgrade', 'system_identifier')),
      recorded_at timestamptz NOT NULL DEFAULT now()
    );
    GRANT SELECT, INSERT ON backup_installation TO paddock_backup;
    ```
    The migration inserts no row. No role gets `UPDATE` or `DELETE`.
21. **Resolution** (`server/internal/backuprole`, new method `(*Engine).installationID(ctx, repo *os.Root) (string,
    error)`, the only source of `Manifest.InstallationID` in `writeManifest`), in this order:
    1. the row of `backup_installation` exists → its `installation_id`;
    2. else the local repository holds a `manifest.json` that `backupset.Parse` accepts → that manifest's
       `installation_id`, `source = 'manifest'`;
    3. else the environment variable `PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER` (decision 26) is set →
       `InstallationID(<that value>)`, `source = 'upgrade'`; a value that is not a decimal 64-bit integer ends the
       role's start with a configuration error;
    4. else `InstallationID(<system identifier>)` as today, `source = 'system_identifier'`. A local `manifest.json`
       that does not parse counts as absent and is logged as a warning.
    The value of 2, 3 or 4 is stored with `INSERT … ON CONFLICT (id) DO NOTHING`, then the row is read and its value
    returned, so two processes agree. The resolution runs before `manifest.json` is written. Rule 2 carries
    an existing installation across the upgrade: the pre-upgrade backup of decision 12 step 1 left a manifest with
    the old value. Rule 3 carries it when no manifest exists (`--skip-backup`, a lost repository volume): release N
    derives its value from the old system identifier, so rules 2 and 3 give the same value. Both hold after a
    rollback and a second upgrade, because release N writes the same value. Rule 4 is reached only by an
    installation that was never upgraded across a major.
    SQL lives in `server/internal/platform/db`: new `BackupPool.InstallationID(ctx) (id string, found bool, err
    error)` and `BackupPool.RecordInstallationID(ctx, id, source string) (string, error)`;
    `BackupPool.SystemIdentifier` stays. The `Store` interface of `backuprole` changes as follows: the existing
    `InstallationID(ctx) (string, error)` (`store.go`, `pgStore` derives it from the system identifier) is
    **replaced** by `InstallationID(ctx) (id string, found bool, err error)`, which only reads the row; new
    `RecordInstallationID(ctx, id, source string) (string, error)`; new `SystemIdentifier(ctx) (int64, error)`,
    which passes `BackupPool.SystemIdentifier` through. Rule 4 is `InstallationID(<Store.SystemIdentifier>)` with
    the package function `backuprole.InstallationID(int64) string`, which stays unchanged and is the only place of
    the derivation; rule 3 calls the same function with the variable's value. No `Store` method derives anything.
22. **Unchanged:** the manifest schema `paddock.backup-set.v1`, the mirror's comparison, the class `foreign_set`,
    the Admin API, `restore.sh`, the tool `paddock-pg-upgrade`. No audit event: nothing is decided
    by a person; one `slog` line at info level names the value and its source when the row is written.
23. **Tests.**
    - Go, `backuprole` with the fake store: (a) a row wins over a local manifest; (b) no row, local manifest with
      value X → X is stored with source `manifest`, and stays X when the system identifier changes afterwards;
      (c) no row, no manifest, no variable → the derived value is stored and stays when the system identifier
      changes; (c2) no row, no manifest, the variable set to the old identifier → the old derived value with source
      `upgrade`; a manifest wins over the variable; an invalid variable is a configuration error; (d) an
      unparseable local manifest → the next rule; (e) a round after a changed system identifier mirrors to a target
      whose manifest names X without `foreign_set`; (f) an empty database and an empty repository with another
      system identifier against the same target → `foreign_set`, nothing written.
    - Go, integration on PostgreSQL: a second `RecordInstallationID` with another value returns the first;
      `paddock_backup` can neither update nor delete the row.
    - `deploy/compose/pg-upgrade/run_test.sh`: a row written to a table of the old cluster before `upgrade` is
      present with the same value in the new cluster, and in the kept cluster started on the old major.
    - Job `upgrade` (decision 15): an off-host target (a local directory target) is configured and mirrored on the
      previous release; after `upgrade`, after `rollback` and after the second `upgrade` one backup run is taken,
      the target's status shows no error, and the `installation_id` of the target's `manifest.json` equals the one
      read before the first upgrade.
    - `deploy/compose/scripts/dev-pg-upgrade_test.sh`: the same assertion once, after `make pg-upgrade` with
      `BACKUP=1`.
    - `deploy/bundle/upgrade_test.sh`: the record holds `system-identifier=`; a failed read ends step 2 with the old
      release running; the upgrade-check item of decision 26 (FAIL with targets, no manifest and no readable
      identifier; pass otherwise); the summary block of decision 27 with one failing and one healthy target.
      One run of the job `upgrade` uses `--skip-backup` on an installation without a local manifest and expects
      the same `installation_id` afterwards (rule 3).
    - The rehearsal smoke keeps `TestBackupRuns` and adds: after the upgrade `./paddock backup status` shows no
      target with `foreign_set`.
24. **Development path.** `make pg-upgrade` gets no rollback command. Reason: the old cluster stays in
    `/var/lib/postgresql/<old major>/docker`, the data directory follows the pin, and a development stack is one
    working tree, so returning is checking out the old pin and starting the stack; the only extra step, with
    `BACKUP=1`, is the offline `stanza-upgrade` of amendment b point 2. PDK-1348 writes these steps into the
    development section of `docs/operations/upgrade.md`. The identity needs nothing there: rule 21.2.
25. **Pre-upgrade identity in the record (amends decision 12 step 2).** `pgu_settings_step` also reads
    `select system_identifier from pg_control_system()` from the running old cluster `postgres` and writes the line
    `system-identifier=<decimal>` into `.pg-upgrade`; a value that is not a decimal integer fails the step like the
    other settings (nothing changed, the old release keeps running). `deploy/compose/scripts/lib.sh` exports
    `PADDOCK_BACKUP_PRIOR_SYSTEM_IDENTIFIER` with that value when the bundle directory's `.pg-upgrade` holds the
    line, and empty otherwise; `compose.backup.yaml` passes it to `paddock-backup` only. `dev-pg-upgrade.sh` writes
    the same line with the same helper before it stops the stack. The variable is ignored once the row exists.
26. **Never a silent new identity (amends decision 11).** `./paddock upgrade-check` with a differing major gains
    the item "backup identity": FAIL when the table `backup_target` of the old cluster has at least one row, the
    local repository holds no `manifest.json` and the system identifier of the old cluster cannot be read; the
    message names the remedy (start the old release's database, or run a backup first). Without a row in
    `backup_target` the same state is a WARN. In every other case the item prints which source will carry the
    identity (`manifest` or `system identifier`).
27. **Target errors after the upgrade (folded into PDK-1347; no ticket PDK-1347a).** `backup now
    --wait` reports the local outcome only, and `./paddock backup status` prints no time of a target's last
    attempt today (`last_success_at` is the newest data time of the kind; `backup_target_status.last_error_at`
    exists and is not printed). Therefore: `backup status` MUST print, per target and kind, `last_error_at` next to
    the error class (RFC 3339, UTC; empty without an error). The upgrade notes the time T right before it starts
    `backup now --label post-upgrade-<release> --wait` of decision 12 step 7 and afterwards reads the status every
    10 s for at most 120 s. Per enabled target, for the kind `postgres`: an error class with `last_error_at` ≥ T →
    that class (fresh error; stop waiting for this target); else `last_success_at` ≥ T → "mirrored"; else, after
    120 s, "not mirrored yet" (an error older than T is printed in brackets behind it). The last block of the
    summary has one line per enabled target with that result. A target with an error class makes the summary end with "upgrade complete WITH
    WARNINGS" and the hint `./paddock backup status`; the exit code stays 0 and nothing is rolled back: the local
    backup is whole. The existing alert on `paddock_backup_target_reachable == 0` MUST fire for a target whose last
    mirror ended with `foreign_set`; a Go test asserts the metric's value for that class.
    Settled by the review of this amendment: `lanes.go` `settle` sets a target unreachable for every error class
    except the empty one, so the metric is 0 for `foreign_set` and `PaddockBackupTargetUnreachable` fires; the test
    pins that.
28. **Stop conditions added to §11.** `last_success_at` of the kind `postgres` does not reach the time of the
    post-upgrade full backup after a successful mirror (then the "mirrored" rule of decision 27 needs a decision); The previous release cannot configure a target in the job `upgrade`; a local
    `manifest.json` is missing after the pre-upgrade backup of decision 12 step 1; a path other than
    `writeManifest` puts an `installation_id` into a manifest; a restore path truncates or rewrites platform tables
    so that the row would not survive.

**Risks and open points (§12).**
- A development or lab stack that already ran on the new major without this change has written the new derived
  value into its local manifest; rule 21.2 then adopts that value and its targets stay `foreign_set`. Remedy, once:
  empty the target's `paddock-backup/` (`docs/operations/backup.md`). No released version is affected.
- A fresh database on a kept local repository adopts the repository's identity (rule 21.2) and may mirror to that
  set's targets. The guards G1 and G2 of plan M15 (`set_shrunk`) still stop any write that would make a target's
  copy unrestorable, and the pgBackRest stanza check of plan M6d refuses the stanza of another cluster.
- `.pg-upgrade` is renamed by a rollback (`.pg-upgrade.rolled-back-…`); the variable is then empty, which is
  right: release N runs and derives the old value itself, and the next upgrade writes a new record.
- Dev path without a rollback command: accepted by main (§M46); PDK-1348 documents the way back.
