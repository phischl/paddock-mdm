# 0064 — PostgreSQL 19: an in-place major upgrade shipped in the bundle
Status: Accepted (proposed by the architect on 2026-12-08 with ticket PDK-1130; the probes P1–P5 ran in
0.1.0-alpha.12 (`PDK-1130`, merged as #746); the maintainer decided the pgBackRest source on 2026-12-10: the PGDG apt
repository, signed, version 2.59.2 or later, updated through the normal dependency process. The options the probes
left open are fixed in the amendment of 2026-12-10 below, which is binding where it differs from the text above it.
Implemented in 0.1.0-alpha.13, plan `docs/plans/M23-postgresql-19-upgrade.md`. The maintainer confirmed the new image
`paddock-pg-upgrade` (option B1) on 2026-12-10, decisions-alpha13 §2: it is covered by the scope decision, derived from
official images and pinned by digest in `versions.env`. Nothing is open in this ADR. Who confirmed the image is
corrected in the amendment of 2026-12-15 a)

## Context

- All three PostgreSQL clusters run one pin, `POSTGRES_IMAGE=postgres:18.7` (plan M6d decision 3): `postgres`
  (database `paddock`) and `authentik-postgres` (database `authentik`) on the control plane, `audit-postgres`
  (database `paddock_audit`, the audit index) on the audit host; a lab host runs all three. The volumes follow the
  18 image layout: mounted at `/var/lib/postgresql`, data in `/var/lib/postgresql/18/docker`; the mount point is
  `1777` so that "a later pg_upgrade in the volume can create the next major's directory" (M6d decision 4,
  `deploy/compose/pgbackrest/Dockerfile`).
- Backups: pgBackRest from Debian trixie (2.55.1) backs up the stanzas `paddock` and `authentik` into the local
  repository `pgbackrest/<key_id>/` (ADR 0046 decision 1), mirrored to the configured targets. The audit index is not
  in the backup set (ADR 0016, ADR 0046). `run.sh` hard-codes `PGBACKREST_PG1_PATH=/var/lib/postgresql/18/docker`, and
  `ensure_stanza` refuses a repository that holds the stanza for another cluster or major; `stanza-upgrade` is an
  operator step (M6d amendment 2026-10-30).
- ADR 0047 decision 1 and 2: from alpha.8 on, every release N+1 upgrades from N with `./paddock upgrade` and rolls
  back with `./paddock rollback` without data loss, proven in CI; a stateful image moves across a major only with
  its own ADR and "a migration tool shipped in the bundle (the model: a `pg_upgrade` step), never a fresh
  installation note again". The rollback after a schema change restores the pre-upgrade pgBackRest set with release
  N's own `restore.sh`.
- PostgreSQL 19.0 is released; 18 is supported upstream until November 2030. pgBackRest supports 19 from 2.59.x on
  (2.59.0: 19 beta; 19 release candidates from 2.59.2); Debian trixie ships 2.55.1. Authentik publishes no statement
  that it supports PostgreSQL 19 (checked 2026-12-08).
- The control-plane database grows with the fleet (inventory rows per device); at the reference size it is far
  larger than the other two, so a logical dump and restore takes hours where a file-level upgrade takes minutes.

## Options

### A. How the data moves to 19
- **A1 — `pg_upgrade` in copy mode, in the same volume (chosen).** The 18 cluster stays untouched in
  `18/docker`; the 19 cluster is created in `19/docker`. + Minutes instead of hours; the old cluster is the rollback.
  − Needs the 18 and 19 server binaries in one container (A-image below); needs free space of about the cluster's size.
- **A2 — `pg_upgrade --link`.** + No extra space, seconds. − The old cluster is unusable once the new one has started:
  no rollback without a restore.
- **A3 — `pg_dumpall` from 18 and restore into a fresh 19.** + No extra image. − Hours at the reference size,
  downtime grows with the fleet; the dump needs the same space.

### B. Where the two server versions come from
- **B1 — A Paddock-built image `paddock-pg-upgrade`: `FROM` the pinned `postgres:19` image plus the `postgresql-18`
  server package from the PGDG repository that the official image already configures (proposed, subject to P3; needs
  dependency approval, user via main).** + Same supply chain as the pinned images; built, scanned and signed like
  `paddock-pgbackrest`. − One more image in the release.
- **B2 — A third-party upgrade image (`tianon/postgres-upgrade`).** − Not an official image; a new third-party
  dependency for the most sensitive data. Rejected.

### C. pgBackRest across the major
- **C1 — Keep one repository path; after the upgrade run `stanza-upgrade` and a full backup.** + Smallest change.
  − A rollback to N runs N's pgBackRest (2.55.1) on a repository whose history names a 19 cluster; whether 2.55.1
  reads it is P4.
- **C2 — One repository path per PostgreSQL major (`pgbackrest/<key_id>/` stays for 18; 19 writes
  `pgbackrest-pg19/<key_id>/` with a fresh stanza).** + The 18 repository is never written by the new release, so a
  rollback continues 18's archive exactly where it stopped. − The backup set, its manifest, the mirror to targets and
  `restore.sh` learn a second path; the old path is removed with the old cluster (decision 6).
- Decision: **C1 if P4 passes, else C2.**

### D. Which clusters move
- **D1 — All three on one pin, as M6d decided.** − Authentik's cluster would run a major Authentik does not document.
- **D2 — `paddock` and `audit` move to 19; Authentik's cluster gets its own pin `AUTHENTIK_POSTGRES_IMAGE` that stays
  on 18 until Authentik documents 19, then moves with the same tool (chosen).** + No untested vendor combination.
  − Two PostgreSQL pins for a while.

## Decision

1. **Tool.** The bundle ships `paddock-pg-upgrade` (B1, once approved as a dependency). `./paddock upgrade` detects that
   the major of `POSTGRES_IMAGE` differs between the old and the new `versions.env`. After the labelled pre-upgrade
   backup and before `up`, it stops the stack, runs `pg_upgrade --check`, then `pg_upgrade` in copy mode (A1) for each
   cluster of that host (control plane: `paddock`; audit host: `audit`; lab: both), starts the new release, runs
   `vacuumdb --all --analyze-in-stages`, and only then reports success. `./paddock upgrade-check` FAILs when the free
   space of the volume's file system is below 1.1 × the cluster's size, and states the expected downtime.
2. **Backups.** pgBackRest moves to a release that supports 19.0 (P1 decides the package source). After the upgrade,
   C1 or C2 per P4, then a full backup labelled `post-upgrade-<release>` before the upgrade reports success; the
   restore drill (ADR 0047 decision 5) restores that set.
3. **Rollback.** `./paddock rollback` after a major upgrade does not restore PostgreSQL from pgBackRest: it starts
   release N on the untouched 18 cluster, which holds the state at the moment the upgrade stopped the stack (ADR
   0047's `up-started` point). Every change written on 19 is lost, as with every rollback after a schema change.
   **This amends ADR 0047 decision 3 for PostgreSQL major upgrades:** there, a rollback after a schema change restores
   the labelled pre-upgrade pgBackRest set with release N's `restore.sh`; after a PostgreSQL major upgrade it starts
   release N on the kept old cluster instead (an amendment section in ADR 0047 follows when this ADR is accepted).
4. **Parametrised paths.** The data directory `/var/lib/postgresql/<major>/docker` is derived from one variable
   (`PADDOCK_PG_MAJOR`, read from the pin) in compose, `run.sh`, the pgBackRest image and `pgbackrest_test.sh`;
   nothing hard-codes 18 or 19.
5. **Authentik** follows D2.
6. **Cleanup.** The old cluster's directory (and, under C2, the old repository path) stays until the upgrade to the
   release after next (N+2) removes it: the rollback window of ADR 0047 is one release. `upgrade-check` reports its
   size.
7. **Proof.** The CI job `upgrade` (ADR 0047 decision 5) installs the previous release on 18, upgrades to the
   candidate on 19, probes the data, rolls back, probes again, upgrades again, and runs the restore drill on 19. The
   whole Go suite runs on 19 through `POSTGRES_IMAGE`. The lab upgrade is the last gate before the release.
8. **Until this ADR is implemented,** Renovate holds `postgres` below 19 (`allowedVersions: "<19"`), so the pin
   cannot move to 19 without the tool.

**Probes that decide the open options (before acceptance):**
- **P1** — a pgBackRest build for Debian trixie whose release notes support PostgreSQL 19.0 (2.59.2 or later):
  Debian backports, or the PGDG repository (a new package source for the pgBackRest image: needs the user's
  dependency approval, via main).
- **P2** — Authentik's documented PostgreSQL support; D2 stands unless Authentik documents 19.
- **P3** — `postgresql-18` server binaries installable into the pinned `postgres:19` image with the 18 minor of the
  outgoing pin, and `pg_upgrade --check` green against a copy of the devstack volume (extensions, collations, the
  `uuidv7()` calls, the definer functions and RLS policies).
- **P4** — pgBackRest 2.55.1 (release N) reads, archives to and restores from a repository after a newer pgBackRest
  ran `stanza-upgrade` for 19 and then (rollback) for the 18 cluster again.
- **P5** — time and space of A1 on the devstack (221 000 devices): copy duration, peak disk, analyze duration.
- **P6** — PostgreSQL 19 release notes against Paddock's SQL: the Go suite and the acceptance gates on 19 (a pin
  bump on a throwaway branch).

## Consequences

- + Operators get the 19 upgrade through the same `./paddock upgrade`, with a rollback that needs no restore.
- + Data never moves through a logical dump; the downtime is the file copy plus analyze, independent of row counts.
- − Needs dependency approval (user, via main): one more image (`paddock-pg-upgrade`) and, if P1 finds no Debian
  build, the PGDG package source for the pgBackRest image. Two PostgreSQL pins until Authentik documents 19.
- − The PostgreSQL volumes need free space of about their size during the rollback window; the old cluster is removed
  one release later.
- − Size: about 600–900 lines of shell, Dockerfile, compose, workflow and tests plus the CI and lab gates; risk high.
- Follow-ups: Authentik's cluster to 19 once documented (same tool); `docs/architecture.md` names PostgreSQL 18 and
  changes with the implementation under this ADR (one line, as M6d decision 12 did).

## Amendment 2026-12-10 — probe results, pgBackRest source, final options

Source: the probe report of PDK-1130 (2026-12-08) and the maintainer's decision of 2026-12-10 (decisions-alpha13 §1).

1. **pgBackRest (decision 2, P1).** Debian trixie and trixie-backports have no pgBackRest that supports PostgreSQL
   19. The image `paddock-pgbackrest` installs `pgbackrest` from the PGDG apt repository
   (`https://apt.postgresql.org/pub/repos/apt`, suite `trixie-pgdg`, component `main`), pinned to an exact version
   that is 2.59.2 or later (2.60.1-1.pgdg13+1 at the time of the probe). The repository's signing key is a file in
   the repository (`deploy/compose/pgbackrest/pgdg.asc`), referenced with `signed-by`. The key is the one the pinned
   official `postgres:19` image already trusts (key ID `ACCC4CF8`); the implementing ticket takes it from that image,
   compares it with `https://www.postgresql.org/media/keys/ACCC4CF8.asc`, writes the full fingerprint into the
   Dockerfile, and the build fails unless the file has that fingerprint (the architect's record of it is
   `B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8`, not re-verified on 2026-12-10: a difference from both
   sources is a stop condition). The key has an expiry date; the expiry check of PDK-1321a covers this file too.
   An apt pin restricts the PGDG source to the
   packages `pgbackrest` and `libpq5`; everything else stays Debian's. The version is a line in
   `deploy/compose/versions.env` that Renovate updates (datasource `deb`); a build from the upstream tarball was the
   alternative and is rejected (a compiler tool chain in the image build, no signed package).
2. **One repository path (option C).** P4 passed: **C1 is chosen, C2 is dropped.** After the upgrade the new
   pgBackRest runs `stanza-upgrade` and a full backup. A rollback runs `stanza-upgrade` for the 18 cluster with the
   **new** pgBackRest first and only then starts release N's backup role (2.55.1); N's first incremental backup
   becomes a full one, which is expected.
3. **Tool (decision 1, P3).** `paddock-pg-upgrade` is `FROM` the pinned `postgres:19` image plus `postgresql-18` and
   `postgresql-client-18` from the PGDG source that image already configures, both pinned to the same exact
   packaging version; that version's 18 minor MUST be equal to or higher than the minor of the outgoing
   `POSTGRES_IMAGE` pin (a build check). The new cluster is created with `initdb --locale-provider=libc` and the old
   cluster's locale, encoding and checksum setting, read from the old cluster. After the start on 19 the tool runs
   `vacuumdb --all --analyze-in-stages --missing-stats-only`. `pg_upgrade` needs a cleanly shut down old cluster;
   the tool refuses an old cluster whose control file does not say `shut down`.
4. **Space (decision 1, P5).** `upgrade-check` FAILs when the free space of the volume's file system is below 1.5 ×
   the size of the whole old directory `/var/lib/postgresql/<old major>/docker`, write-ahead log included (the probe
   measured a peak of 1.43 ×; the 1.1 × of decision 1 on the data size alone would not have sufficed).
5. **Authentik (option D, P2).** D2 stands: Authentik documents no PostgreSQL 19 support. `AUTHENTIK_POSTGRES_IMAGE`
   is a pin of its own and stays on 18; the pgBackRest image backs up an 18 and a 19 cluster side by side, so the
   data directory is derived per stanza (`PADDOCK_PG_MAJOR`, `AUTHENTIK_PG_MAJOR`, each read from its pin).
6. **P6** (the Go suite and the acceptance gates on 19) was not run in 0.1.0-alpha.12 and is the first step of the
   implementation; SQL that 19 rejects is a stop condition of the plan, not a decision of this ADR.
7. **Renovate (decision 8).** The hold `allowedVersions: "<19"` is removed for `POSTGRES_IMAGE` by the ticket that
   moves the pin and stays for `AUTHENTIK_POSTGRES_IMAGE`.
8. **Dependencies.** Approved by the maintainer: the PGDG package source for the pgBackRest image. Confirmed
   by the maintainer on 2026-12-10 (decisions-alpha13 §2): the image `paddock-pg-upgrade`, built from the already
   pinned official image and its own package source.
9. **ADR 0047** gets the amendment that decision 3 announced, dated 2026-12-10.

## Amendment 2026-12-15 a — who confirmed the image `paddock-pg-upgrade`

Wording only; no decision changes. The status line and point 8 of the amendment of 2026-12-10 say that the
maintainer confirmed the new image `paddock-pg-upgrade` (option B1). The record (decisions-alpha13 §2, question 1)
says: the orchestrator confirmed it on 2026-12-10, as covered by the maintainer's scope decision of the same day to
upgrade to PostgreSQL 19 in 0.1.0-alpha.13 (decisions-alpha13 §1), with the conditions that the image is derived from
official images and pinned by digest in `versions.env`. The maintainer's own decision in this ADR is the pgBackRest
source (the PGDG apt repository, signed, version 2.59.2 or later, updated through the normal dependency process).
The image stays approved as a dependency.

## Amendment 2026-12-16 a — the PGDG signing key has no expiry date

Wording only; no decision changes. Point 1 of the amendment of 2026-12-10 says "The key has an expiry date; the
expiry check of PDK-1321a covers this file too." The first half is wrong: the PGDG repository signing key
(fingerprint `B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8`, the file `deploy/compose/pgbackrest/pgdg.asc`) has
no expiry date, as found when PDK-1130b verified the key (decisions-alpha13 §M7). The sentence reads: "The key has no
expiry date; the expiry check of PDK-1321a covers this file too and passes a key without an expiry date." A later
version of the key that carries an expiry date is checked like every other key. The fingerprint check in the image
build is unchanged and stays the control that detects a replaced key. The same correction applies to the risk line of
plan `docs/plans/M23-postgresql-19-upgrade.md` §12 ("The PGDG signing key expires like every key").
