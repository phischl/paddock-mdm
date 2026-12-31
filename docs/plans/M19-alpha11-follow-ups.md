# Implementation plan: M19 — alpha.10 follow-ups, residual risks and small items

Status: accepted (architect arch-a11, 2026-11-14), release 0.1.0-alpha.11. Binding language: **MUST** / **MUST NOT**
/ **SHOULD** / **MAY**. New tickets: PDK-1031 to PDK-1035; decided existing tickets: PDK-1011, PDK-962, PDK-971,
PDK-1003, PDK-811d; listed existing tickets: PDK-814, PDK-818, PDK-828, PDK-829, PDK-966, PDK-1007, PDK-1012.

## 1. Goal

The worker can be scaled for the ingest requirement without exhausting PostgreSQL, a restore or rollback finds the
database schema in force at its point, a paused recovery fails within minutes instead of half an hour, the device test
run is observable and splittable, and four accepted residual risks (RR-131, RR-134, RR-135, RR-136) are closed.

## 2. Context

Each item quotes its own context. Common facts:

- **Connection budget** (`docs/operations/capacity.md` "PostgreSQL connection budget", decisions-alpha10 §63):
  PostgreSQL default `max_connections` 100, 97 usable; long-running roles at most 81 (api 12, worker 30 = organization 8
  + platform 8 + leader locks 12 + readiness 2, notifier 10, compiler 8, backup 7, escrow-reader 4, revocation-issuer
  4, outbox-relay 4, unsealer 2). Raising `max_connections` was reverted in alpha.10 (4e52cd04): a backup or WAL
  written with a higher value cannot be restored or replayed on a server that starts with a lower one ("hot standby is
  not possible because of insufficient parameter settings"; recovery pauses; database stays read-only).
- **Architecture N2** (§2.3): "sustains 5 000 events/s with 3 worker replicas"; measured 2026-10-09 with
  `--scale paddock-worker=3` before the pools grew.
- **Restore** (`deploy/compose/scripts/restore.sh`): waits for `pg_is_in_recovery() = f` up to
  `RESTORE_RECOVERY_TIMEOUT` (1800 s, line ~445). **Rollback** (`deploy/compose/scripts/rollback.sh`): since
  alpha.10 overrides the old bundle's `schema.*` with the schema recorded by `./paddock upgrade` in
  `.upgrade-rollback` (decisions-alpha10 §62).
- **Manifest** (`server/internal/domain/backupset/manifest.go`): schema `paddock.backup-set.v1`, field
  `schema_versions map[string]int` (newest only); `Parse` uses `json.Unmarshal` without `DisallowUnknownFields`, so
  an additive field is ignored by alpha.10 readers. `paddock-server backup manifest --at` prints
  `schema.<name>=<n>` lines (`server/cmd/paddock-server/restore.go::printSetInfo`). Migrations are applied by goose
  (`goose_db_version`, columns `version_id`, `is_applied`, `tstamp`).
- **Backup leadership** (`server/internal/platform/db/db.go::PlatformPool.Lead`, decisions-alpha10 §50 M1): one
  dedicated connection holds `pg_try_advisory_lock`; a ping every check interval detects a lost connection; RR-134
  names the ~10 s window in which a process that lost the lock can still write.

## 3. Binding decisions

### D1 Worker replicas and the connection budget (architecture N2; PDK-1031, PDK-1032)

Options: (a) raise `max_connections` — breaks restore and rollback onto a lower setting (proven in alpha.10);
(b) a connection pooler (PgBouncer) — a new container image, and transaction pooling breaks the session advisory locks
the worker and the backup role rely on; (c) shrink pools further — the readiness and leader-lock starvation of
PDK-1010 returns; (d) **an ingest-only worker mode for additional replicas, plus a configurable `max_connections`
that every restore path honours from the backup itself, raised by default only one release later.** Chosen: (d).

1. `paddock-server serve worker` reads `PADDOCK_WORKER_MODE` = `full` (default) | `ingest`. In `ingest` mode the
   process runs only the queue consumers (enroll, heartbeat, event, command issued, command result, escrow) and opens
   only: organization pool 8, platform pool 2, readiness 1 (no lock pool, no leader-lock rounds). Its readiness
   reports `mode=ingest`. Compose gains the service `paddock-worker-ingest` (same image, `deploy.replicas: 0` by
   default, `PADDOCK_WORKER_MODE=ingest`); scaling for N2 is `--scale paddock-worker-ingest=2`.
2. The postgres service starts with `-c max_connections=${PADDOCK_PG_MAX_CONNECTIONS:-100}`. alpha.11 keeps the
   default 100.
3. `restore.sh` reads `max_connections setting` from `pg_controldata` of the restored data directory before the
   first start of the restored cluster and starts it with `max(PADDOCK_PG_MAX_CONNECTIONS, that value)`, logging
   both; the same for the audit database. A rollback from alpha.11 to alpha.10 with `PADDOCK_PG_MAX_CONNECTIONS` >
   100 is refused by alpha.11's `rollback.sh` with the message: lower it to 100, run `./paddock backup now`, then roll
   back to a point after that backup.
4. `./paddock check` computes the budget: sum of the long-running roles' maximum connections × their configured
   replicas (`docker compose config`), and FAILs when it exceeds `PADDOCK_PG_MAX_CONNECTIONS − 3 − 12` (12 = pgBackRest
   and `paddock-migrate` headroom), WARNs within 5 of it. The per-role maxima live in one table in
   `deploy/bundle/paddock` and a test compares it with the `MaxConns` values in `server/cmd/paddock-server/*.go`.
5. **N2 amended:** "5 000 events/s with one worker and two ingest workers (`paddock-worker-ingest=2`) at
   `PADDOCK_PG_MAX_CONNECTIONS=150`." alpha.12 MAY raise the default to 150 (its rollback target alpha.11 restores
   it per decision 3); that is a later decision. The N2 load test is re-run in PDK-1031 and recorded in
   `capacity.md`.

### D2 Schema history in the backup manifest (PDK-1011)

1. Additive manifest field (schema stays `paddock.backup-set.v1`):
   `schema_history: [{"since": RFC3339, "versions": {"paddock": int, "audit": int}}]`, sorted ascending by `since`,
   at most 64 entries. `schema_versions` stays and equals the last entry's `versions`.
2. The backup role appends an entry when the current `schema_versions` differ from the last entry. `since` = the
   `tstamp` of the newest applied `goose_db_version` row of each database whose version changed (the earliest of
   them when both changed). If `tstamp` cannot be read, `since` = the previous manifest's `generated_at`
   (earlier, therefore conservative: an old restorer refuses rather than accepts). A manifest without
   `schema_history` (written by alpha.10) is migrated by writing one entry with `since` = the oldest restorable point
   of the set (`oldest.<stanza>` minimum) and the current versions.
3. `backup manifest --at <t>` prints `schema.<name>` from the last entry with `since <= t`; when `t` is earlier than
   every entry it prints the first entry's versions and the additional line `schema.exact=false`; otherwise
   `schema.exact=true`. Without `--at` it prints the newest, as today.
4. alpha.11's restore preflight refuses `schema.exact=false` with an actionable message. alpha.10 readers ignore the
   field and keep their behaviour; alpha.11's `rollback.sh` keeps the record-and-override (decisions-alpha10 §62) for
   rollbacks to alpha.10. The override is removed in alpha.12, whose rollback target alpha.11 reads the history.
5. ADR 0046 gets an amendment with D2 (done in this plan's PR).

### D3 Fail fast on paused recovery (PDK-1033)

The recovery wait in `restore.sh` additionally queries `SELECT pg_get_wal_replay_pause_state()` each poll. When it
returns `paused` on two consecutive polls (≥ 10 s apart), the restore stops at once with exit 1 and prints: the pause
state, the last 20 lines of the database log containing `insufficient parameter settings` or `recovery has paused`,
and, when found, the parameter name with the hint to set `PADDOCK_PG_MAX_CONNECTIONS` (D1) and rerun the restore.
The 1800 s timeout stays for every other case.

### D4 Device test run: streaming and splitting (PDK-962)

1. Streaming: `make system-test` runs `go test -json` and pipes it through `test/cmd/testlive` (new, standard library):
   prints each `output` action line immediately, prefixed with the test name for parallel subtests, prints the
   standard `--- PASS/FAIL` lines, and keeps the zero-test guard of `test/require-tests.sh` (exit 1 when no test ran);
   the raw JSON is written to `bin/system-test/<suite>-<UTC timestamp>.json`.
2. Splitting: `test/system/suites.txt` maps suite names to `-run` regexes and timeouts: `identity`, `localadmin`,
   `software` (incl. self-service), `disk` (disk, encrypt, unlock mode), `revoke` (revoke, DMS), `lifecycle`
   (uninstall, supervisor update, update now, update policy, rollout, updates), `misc` (everything else). A
   completeness test fails when a top-level `Test*` of `test/system` matches no suite or more than one.
   `make system-test VM=all SUITE=<name>` runs one suite; `SUITE=all` runs them one after another, each with its own
   `-timeout`, continuing after a failed suite, and prints a summary table at the end. `T=` stays and excludes
   `SUITE`.
3. Every deliberate wait longer than 60 s logs its reason and duration before it starts (helper
   `vm.WaitLogged(t, reason, d)`).

### D5 RR-134 lease fence (PDK-1034)

1. Platform table `backup_leader(id boolean PRIMARY KEY DEFAULT true CHECK (id), epoch bigint NOT NULL,
   holder text NOT NULL, acquired_at timestamptz NOT NULL)`.
2. Right after `Lead` acquires the advisory lock, the backup role runs `UPDATE backup_leader SET epoch = epoch + 1,
   holder = $1, acquired_at = now() RETURNING epoch` and keeps the epoch in the lead context.
3. Every database write of the backup role (run state, target state, key confirmation effects, restore plans, the
   `mirrored` marker, audit actions it records) runs in a transaction that first executes
   `SELECT epoch FROM backup_leader FOR SHARE` and aborts with `ErrFenced` when the value differs from its own.
   `ErrFenced` is handled like `ErrLeadershipLost`: cancel all lanes and rounds, record nothing further.
4. Object-store writes are not fenced (unchanged RR-134 reasoning: they are idempotent). RR-134 is reworded to that
   remaining window and marked mitigated.

### D6 Release package control fields (PDK-1003; ADR 0043 amendment 2026-11-11 b "follow-up")

One shared check `server/internal/debcontrol.Read(r io.ReaderAt, size int64) (Fields, error)` (standard library `ar` parsing by
hand, `archive/tar`, `compress/gzip`, and `github.com/klauspost/compress/zstd`, already a dependency) reading
`Package`, `Version`, `Architecture` from `control.tar.gz`, `control.tar.zst` or `control.tar`; any other member
compression (`.xz`) is refused with `unsupported_control_compression`. Used by the upload, the host publish and the
GitHub import; refusal reasons `package_name_mismatch`, `package_version_mismatch`, `package_arch_mismatch`;
`Version` compared after mapping the release's `-` pre-release separator to `~`; fleet-osquery's `Version` compared
with the stored `package_version`. RR-136 closes.

### D7 Unread request bodies (PDK-971)

Per-route handling through a role-side marker, not a global close:

1. A shared middleware in `server/internal/platform/httpx` wraps the request body of every POST, PUT, PATCH and
   DELETE of every role; when the handler writes a 2xx or 3xx status and the body was not read to EOF (Content-Length
   > bytes read, or a chunked body without EOF), it sets the response header `X-Paddock-Body-Unread: 1` before the
   status is written.
2. `deploy/compose/caddy/guards.caddy` `(close_unread_body)`: the `@role_answer` branch also matches the response
   header `X-Paddock-Body-Unread` on HTTP/1.x, sets `Connection: close` and removes the header from the answer.
3. `docs/operations/capacity.md` "Request limits" reverts to the plain 60 s bound; RR-131 closes.
4. An acceptance gate sends `POST /api/auth/logout` with `X-Paddock-CSRF: 1`, no cookie and a body at 1 byte/s and
   asserts the connection ends within 70 s.

### D8 Software request withdrawal ordering (PDK-811d)

1. `software_request` gains `reported_seq bigint` (the device event's sequence number of the `software.request`
   that opened it; NULL for rows opened before the migration).
2. New table `software_request_withdrawal(organization_id uuid NOT NULL, device_id uuid NOT NULL, catalog_entry_id
   uuid NOT NULL, username text NOT NULL, event_seq bigint NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
   PRIMARY KEY (organization_id, device_id, catalog_entry_id, username))` with the tenant RLS policy; one row per key
   holding the highest withdrawal `event_seq`; registered in `offboarding_table` (M17).
3. `software.request` with seq `r`: opens a request only if no withdrawal row with `event_seq > r` exists for the
   key. `software.request_withdrawn` with seq `w`: upserts the withdrawal row with `greatest(event_seq, w)` and closes
   the open request of the key only if its `reported_seq < w` or `reported_seq IS NULL`.
4. Audit: the registry Description of `device.software_request_withdrawn` becomes "The device reported that a user
   withdrew a software request"; new param `closed` (boolean). Withdrawal rows follow the request retention of ADR
   0032 (same period after `received_at`). RR-135 closes.

5. **Counter reset (amendment 2026-11-14 c, PDK-811d review 1).** Inside the claim of `recordEventSeqReset`, in the
   same transaction: delete the device's `software_request_withdrawal` rows and set `reported_seq = NULL` on the
   device's open `software_request` rows (NULL means "unordered": any later withdrawal closes it). `paddock_worker`
   gets `DELETE` on `software_request_withdrawal` (tenant RLS unchanged; no other role). Integration test: withdrawal
   at seq 50, reset, request at seq 3 opens; open request with seq 40, reset, withdrawal at seq 2 closes it. The worker
   SHOULD take the per-device lock at the start of an event batch (removes a harmless, retried deadlock between
   overlapping redelivered batches).

### D9 PDK-990 residual (no work left)

Checked on `main` at `f6d59cb9`: plan M5a amendment 2026-11-11 b, P3, already records the second accepted duplicate
(an updates run without the cross-process lock may report a record twice, never lose it), and RR-133 already names
the wall-clock false positive of P2. Nothing remains for alpha.11; no ticket.

### D10 Rollout loop cancel guard (PDK-1035)

`worker.Rollouts.Run`: when `Round` returns an error and `ctx.Err() != nil`, return `nil` without logging the
warning. The same guard for every worker loop of the same shape that logs a round error before checking `ctx.Done()`
(listed by the implementer in the result document).

### Existing tickets (scope unchanged; scheduled in alpha.11)

PDK-814 patch SLA report, PDK-818 review, PDK-828 diagnostics search, PDK-829 session gate flakes, PDK-966 jsdom 31,
PDK-1007 leftover `.bundle-seq.replaced.*` removal as root, PDK-1012 DMS gate rendezvous deadlock.

## 4. Non-goals

- No PgBouncer or other new container image; no change of the default `max_connections` in alpha.11.
- No new manifest schema version; no re-verification of stored release packages (PDK-1003 scope).
- No change of what the system gates test (D4).
- No fencing of object-store writes (D5.4).
- No change under `agent/internal/revoke/` or `agent/cmd/paddock-revoke/`.

## 5. Affected files

| Path | Action | Purpose |
| --- | --- | --- |
| `server/cmd/paddock-server/worker.go` | change | D1.1 mode |
| `deploy/compose/compose.yaml`, `compose.prod.yaml`, `prod.env.example` | change | D1.1, D1.2 |
| `deploy/compose/scripts/restore.sh`, `rollback.sh` | change | D1.3, D3 |
| `deploy/bundle/paddock`, `deploy/bundle/bundle_test.sh`, `rollback_test.sh` | change | D1.3, D1.4 |
| `docs/operations/capacity.md`, `restore.md`, `upgrade.md` | change | D1, D3 |
| `docs/architecture.md` §2.3 | change (amendment, done in this PR) | N2 |
| `server/internal/domain/backupset/manifest.go`, `server/internal/backuprole/*.go`, `server/cmd/paddock-server/restore.go` | change | D2 |
| `test/cmd/testlive/`, `test/system/suites.txt`, `test/system/suites_test.go`, `Makefile` | new/change | D4 |
| `server/migrations/paddock/<next>_backup_leader.sql`, `server/internal/backuprole/*.go` | new/change | D5 |
| `server/internal/debcontrol/`, `server/internal/app/agentreleases.go`, `releaseimport.go`, host publish | new/change | D6 |
| `server/internal/platform/httpx/`, `deploy/compose/caddy/guards.caddy`, `test/acceptance/edge_limits_test.go` | change | D7 |
| `server/migrations/paddock/<next>_software_request_order.sql`, `server/internal/app/softwarerequests.go`, `domain/audit/codes.go` | change | D8 |
| `server/internal/worker/rollouts.go` (+ same-shape loops) | change | D10 |
| `docs/compliance/residual-risks.md` | change | RR-131, 133, 134, 135, 136 |

## 6. Interfaces and data model

```json
// manifest.json (additive)
"schema_history": [
  {"since": "2026-11-13T09:12:44Z", "versions": {"audit": 10, "paddock": 125}}
]
```

```text
# backup manifest --at <t> (additional line)
schema.exact=true|false
```

```go
// server/internal/debcontrol (server module only: klauspost/compress is a dependency of server, not of pkg)
type Fields struct{ Package, Version, Architecture string }
var ErrUnsupportedCompression = errors.New("debcontrol: unsupported control compression")
func Read(r io.ReaderAt, size int64) (Fields, error)

// server/internal/backuprole
var ErrFenced = errors.New("backuprole: leadership epoch changed")
```

```sql
CREATE TABLE backup_leader (id boolean PRIMARY KEY DEFAULT true CHECK (id), epoch bigint NOT NULL,
  holder text NOT NULL, acquired_at timestamptz NOT NULL);
INSERT INTO backup_leader VALUES (true, 0, '', now());
ALTER TABLE software_request ADD COLUMN reported_seq bigint;
CREATE TABLE software_request_withdrawal (...);  -- D8.2
```

## 7. Implementation steps

1. **PDK-1035** (D10). Check: unit test: cancelled context → no warning logged.
2. **PDK-1033** (D3). Check: `bash deploy/bundle/rollback_test.sh` and a restore test case with a stubbed `psql`
   answering `paused` → exit within two polls.
3. **PDK-1011** (D2). Check: unit tests of §8; `backup manifest --at` on a set with two history entries.
4. **PDK-1032** (D1.2–D1.4). Check: `bundle_test.sh` budget cases; restore drill with `PADDOCK_PG_MAX_CONNECTIONS=150`
   restored onto a configuration of 100 → starts with 150, no pause.
5. **PDK-1031** (D1.1, D1.5). Check: `make load-test SCENARIO=ingest` with `paddock-worker-ingest=2` at 150; figures
   in `capacity.md`.
6. **PDK-1034** (D5). Check: §8.
7. **PDK-1003** (D6), **PDK-971** (D7), **PDK-811d** (D8), **PDK-962** (D4) in any order.

## 8. Tests

- D1: worker in `ingest` mode starts no round and opens no lock pool (pool stats in a test); `./paddock check`
  FAIL/WARN/OK cases; the maxima table matches the code (test); restore with a control-file value above the
  configured value.
- D2: append on change only; `since` from `tstamp`; fallback to previous `generated_at`; migration of a history-less
  manifest; `--at` before, between and after entries; `exact=false` refused by the preflight; an alpha.10-format
  reader (`json.Unmarshal` into the alpha.10 struct copied into the test) still parses the new manifest.
- D3: stubbed pause → fast failure with the parameter hint; not paused → unchanged behaviour.
- D4: suites completeness test; `testlive` passes through output, fails on zero tests, keeps go test's exit code.
- D5: two processes: the second takes the lock after the first's connection is killed; the first's next write fails
  with `ErrFenced` and records nothing; the epoch increments per acquisition.
- D6: per path (upload, host publish, import) a package with a wrong `Package`, `Version`, `Architecture`, and an
  `.xz` control member → refused with the reason; fleet-osquery version mismatch refused; valid packages accepted.
- D7: middleware sets the header only for unread bodies on 2xx/3xx; Caddy acceptance gate of D7.4.
- D8: withdrawal processed before request → request never opens; A, B, W processed A, B, W and A, W, B → final
  state matches the device's order; `closed` param true/false.

## 9. Acceptance criteria

- D1 — Given `paddock-worker-ingest=2` and `PADDOCK_PG_MAX_CONNECTIONS=150`; when the ingest load test runs; then the
  operator sees 5 000 events/s with lag < 60 s in `capacity.md`, and `./paddock check` reports the budget OK; with
  `paddock-worker=3` at 100 it reports FAIL.
- D2 — Given an upgrade from alpha.11 to a release with a newer schema; when the operator runs `./paddock restore
  --at` a point before the upgrade with the alpha.11 bundle; then the preflight sees the alpha.11 schema and passes
  without a rollback record.
- D3 — Given a restore onto a lower `max_connections`; then the operator sees a failure naming the parameter within
  one minute.
- D4 — Given `make system-test VM=all SUITE=identity`; then the developer sees each test's output while it runs and
  only the identity suite executes.
- D5 — Given a backup role whose lock session was killed; then the platform administrator sees no write of the old
  process after the new one leads (no duplicate failure entry).
- D6 — Given a release upload with the supervisor package stored as `paddock-agent`; then the platform administrator
  sees it refused with `package_name_mismatch`.
- D7 — Given a slow body on `POST /api/auth/logout`; then the connection ends within 70 s.
- D8 — Given a withdrawal processed before its request; then the organization administrator sees no open request.

## 10. Degrees of freedom

- Internal structure of `testlive`, `debcontrol`, the middleware; suite assignment of tests within D4.2's names.
- Whether `./paddock check` reads replica counts from `docker compose config --format json` or `ps`.

## 11. Stop conditions

- The postgres service cannot take `-c` arguments (configuration only by a mounted file): stop and report.
- `pg_controldata` is not available in the image used by `restore.sh` at that point.
- A worker queue consumer needs a leader lock (D1.1 then not possible).
- A release package in the existing release store uses an `.xz` control member (D6 would refuse a real release).
- Device events of `software.request` carry no sequence number reachable by the worker (D8).
- Any change that would touch the revocation path.

## 12. Risks and open points

- D1 leaves the default at 100 in alpha.11, so N2 needs an explicit operator setting until alpha.12.
- D2 relies on `goose_db_version.tstamp` being the apply time (goose sets it on insert); the fallback is conservative.
- D5 adds one row lock per backup write transaction; the backup role writes rarely.
- PDK-1010 is fixed on `main` (lock pool and readiness connections, alpha.10) but its ticket file is still in
  `todo/`; its ticket is closed without further work.

## Amendment 2026-11-14 b — persistent ingest replicas (architect decision after the PDK-1031 review)

Binding; where it contradicts D1, it wins.

1. **Scaling is configuration, not `--scale`.** The service `paddock-worker-ingest` declares
   `deploy.replicas: ${PADDOCK_WORKER_INGEST_REPLICAS:-0}`; the operator sets `PADDOCK_WORKER_INGEST_REPLICAS` in the
   bundle's `.env` (documented in `prod.env.example`), so `./paddock up`, upgrades and restores keep it.
   `--scale paddock-worker-ingest=N` is no longer documented. D1.1's "scaling for N2 is `--scale …=2`" and D1.5's N2
   wording read "`PADDOCK_WORKER_INGEST_REPLICAS=2`".
2. **The budget check (D1.4)** reads the replica count of every role from the effective configuration
   (`docker compose config`, which resolves the variable) and therefore sees the ingest workers; a test covers 0, 2 and
   an unset variable.
3. **Ticket:** folded into PDK-1032 (same files: compose, `./paddock check`, `capacity.md`). PDK-1032 also rewrites the
   `capacity.md` paragraph "Do not raise `max_connections`" into the D1.2/D1.3 rule (raise only through
   `PADDOCK_PG_MAX_CONNECTIONS`; restores start with the backup's value; rollback to alpha.10 refused above 100).
4. Ingest containers after a rollback are not a risk: `rollback.sh` runs the new release's `paddock down` first.

## Amendment 2026-11-14 c — budget limit, rollback advice, audit database (architect decision after the PDK-1032 review)

Binding; where it contradicts D1.3 or D1.4, it wins.

1. **The budget limit includes the operator-command reserve.** `./paddock check` FAILs when the sum exceeds
   `PADDOCK_PG_MAX_CONNECTIONS − 3 − 12 − 4`: 3 superuser slots, 12 for pgBackRest and `paddock-migrate`, 4 for one
   operator command (`capacity.md`, "operator commands … 4"; they run one at a time). It WARNs within 5 of that limit.
   At the default 100 the limit is 81. A default install with auto-unseal sums to 81, so it WARNs and does not fail.
   That WARN is accurate and stays. Sums of 82–85 now FAIL. Test cases in `bundle_test.sh`: 76 (OK), 77 and 81
   (WARN), 82 (FAIL).
2. **Rollback refusal advice.** `./paddock rollback` always restores the pre-upgrade point, so D1.3's advice "roll back
   to a point after that backup" is wrong. The refusal message of `rollback.sh` reads: "PADDOCK_PG_MAX_CONNECTIONS is
   above 100, which the previous release does not support. Set it to 100 (or remove it) in .env and run ./paddock
   rollback again." The pre-upgrade backup was taken at the previous release's setting, so it restores as is.
3. **Audit database.** `restore.sh` restores only the control database; the audit database is never restored by it
   (ADR 0032). D1.3's "the same for the audit database" is struck: the backup-value rule applies to the control
   database only.
4. **Architecture text.** `docs/architecture.md` §2 (N2 amendment note) reads `PADDOCK_WORKER_INGEST_REPLICAS=2`
   (amendment b point 1); updated in the same PR as this amendment.

Ticket: points 1 and 2 are code changes in PDK-1032 (`deploy/bundle/paddock`, `bundle_test.sh`,
`deploy/compose/scripts/rollback.sh`, `rollback_test.sh`), before its PR is merged.

## Amendment 2026-12-08 — schema history: the rollback override until alpha.13, the start of an entry, and the preflight scope (architect, PDK-1011 review)

Status: Accepted (architect, 2026-12-08; point 1 decided by main). Binding; where it contradicts D2, it wins. PDK-1011
ships D2 in 0.1.0-alpha.12, not in alpha.11 as D2 point 4 assumed; every release name in D2 point 4 moves by one
release accordingly.

1. **The rollback record-and-override stays in alpha.12 and is removed in alpha.13.** D2 point 4 is replaced by:
   "The alpha.12 restore preflight refuses `schema.exact=false` with an actionable message. Readers before alpha.12
   ignore `schema_history` and keep their behaviour. `rollback.sh` keeps the record-and-override (decisions-alpha10
   §62) for as long as a supported rollback target predates D2; it is removed in alpha.13, whose oldest rollback
   target, alpha.12, reads the history." PDK-1011 MUST NOT change the record-and-override in
   `deploy/compose/scripts/rollback.sh` (it still overrides the old bundle's `schema.*` with the schema recorded in
   `.upgrade-rollback`). After a rollback to a release before alpha.12, the history entries that release does not
   write are lost; the old release's own startup check still refuses a newer schema. This is accepted for the alpha.
2. **`since` of a new entry is the earliest apply time among the migrations new since the previous entry.** D2 point 2's
   rule "the `tstamp` of the newest applied `goose_db_version` row" is replaced, because it fails open: in an upgrade
   that applies several migrations, a restore point after the first new migration committed and before the last one
   was reported with the old schema; the old release's restore then starts on a partly newer schema, and goose
   (v3.30.2 as pinned, `gooseutil.UpVersions`) ignores database versions above its own, so nothing stops it later. The binding
   rule, applied by the backup role when the current `schema_versions` differ from the last entry `L` of the history
   (`backupset.HistoryOf`, so a manifest from alpha.10 contributes its one migrated entry):
   - For every database name `k` in the current `schema_versions` (today only `paddock`) whose version `cur` differs
     from `prev = L.versions[k]` (0 when `L` has no `k`, and 0 when there is no previous manifest):
     - `cur > prev`: `since_k` = the earliest `tstamp` of the rows in that database's `goose_db_version` with
       `is_applied` and `version_id > prev` (the rows new since the previous entry's schema). No such row, or the
       read fails: `since_k` is unknown.
     - `cur < prev` (the database was rolled back or restored to an older schema): `since_k` = the current manifest's
       `generated_at`. Reason: the time of the change is unknown, and a later `since` keeps the older entry (the
       newer schema) in force longer, so a restorer of the older release refuses rather than accepts.
   - `since` = the earliest of the known `since_k`. When none is known, the existing fallback applies: the previous
     manifest's `generated_at` (or the current one's when there is no previous manifest).
   - `backupset.AppendSchema` keeps its rule that an entry starts strictly after the previous one (fallback, then
     previous `since` plus one second).
   The query in `server/internal/adapters/postgres/queries/upgradecheck.sql` becomes:
   ```sql
   -- The apply time of the earliest migration newer than the previous schema_history entry's version, the start of
   -- the entry the backup role appends when the schema changed (plan M19 D2, amendment 2026-12-08 point 2). goose
   -- stores tstamp without a time zone from now() in the server's default time zone; the conversion assumes the
   -- migrating and the reading session both use that default (no pool sets TimeZone; the image default is UTC).
   -- name: BackupSchemaSince :one
   SELECT (min(tstamp) AT TIME ZONE current_setting('TimeZone'))::timestamptz AS since
   FROM goose_db_version WHERE is_applied AND version_id > @previous_version::bigint;
   ```
   and the store method `SchemaSince(ctx context.Context, previousVersion int) (time.Time, error)` returns the zero
   time when the query yields NULL. `Engine.schemaHistory` passes `L.versions["paddock"]` (0 without history), and
   passes the current manifest's `generated_at` instead of reading the database when the current version is lower
   than `prev`.
3. **Tests (in addition to D2's).** `backupset`: an upgrade 164→166 with apply times `t1 < t2` appends an entry with
   `since = t1`, and `SchemaAt` at a point between `t1` and `t2` returns 166, exact; a version lower than the last
   entry appends an entry with `since` = the manifest's `generated_at`. `backuprole` store integration test: with
   rows 164 (`t0`), 165 (`t1`), 166 (`t2`) applied, `SchemaSince(ctx, 164)` returns `t1`, `SchemaSince(ctx, 166)`
   returns the zero time, and a row with `is_applied = false` and a higher version is ignored.
4. **The `schema.exact` refusal applies to every component set, and stays so.** A restore with `--only openbao` or
   `--only fleet` does not restore a database, but it is refused at a point before the history as any other restore.
   Reason: the schema version is the only record of which release ran at a point, and the OpenBao snapshot and the
   Fleet dump are tied to that release (its OpenBao policies and mounts, its pinned Fleet version); a restore whose
   release is unknown is refused rather than guessed. The same holds for the existing "schema newer than this
   bundle" refusal. The refusal message names the way out (a later point, or the bundle of the release that ran
   then); `docs/operations/restore.md` says that the check applies to every component.
5. ADR 0046 gets an amendment with points 1, 2 and 4 (same PR as this amendment).

## Amendment 2026-12-15 a — schema history after a rollback: the accepted risk ends; the rollback record stays (architect, PDK-1197)

Status: Accepted (architect, 2026-12-15; confirmed by main on the same day, decisions-alpha13 §M3). Points 1–3 are
the architect decision that PDK-1197 asked for. Point 4 replaces the removal date in point 1 of the amendment of
2026-12-08: the rollback record-and-override is kept, with no removal date. Verified against the code of tag
`v0.1.0-alpha.12` and of the integration branch at 324ff4d1 (identical for the files named here).

1. **The history needs no second place to live.** The loss described in point 1 of the amendment of 2026-12-08 (a
   backup role without D2 rewrites the manifest without `schema_history`) needs a rollback target that predates D2.
   From 0.1.0-alpha.13 on there is none:
   - a rollback that restores data goes only to the release the host was upgraded from (`rollback.sh` restores only
     with a record `.upgrade-rollback` whose `from` is the old directory's version), and `./paddock upgrade` stops on
     the FAIL of `versions adjacent`, so that release is the one directly before. A rollback that restores nothing
     (no record, `Schema: unchanged`) accepts any old directory; it is outside this argument and outside the
     supported path, and point 2 stops the next upgrade from a release without D2;
   - 0.1.0-alpha.12 writes the history (`server/internal/backuprole/engine.go`, `Engine.schemaHistory`), and when it
     finds a higher version in the previous manifest it appends an entry that starts at its own `generated_at`
     (`backupset.EntrySince`, the branch `cur < prev`). The entries of the abandoned period stay, so a point in that
     period reports the newer schema and the older release's restore refuses it.
   Rejected: a separate history object beside `manifest.json` (a second file to keep consistent, for a writer that no
   supported path contains any more) and deriving the period from `.upgrade-rollback` (the record lives in a bundle
   directory, not in the backup set, so an off-site set would not carry it).
2. **The condition is checked, not assumed.** `./paddock upgrade-check` gains the item `backup schema history`,
   directly after `versions adjacent`:
   - INFO `n/a on the audit host: it runs no backup role` when the old `.env` has `PADDOCK_HOST=audit`;
   - INFO `n/a: this lab host takes no backups` when the old `.env` has `PADDOCK_HOST=lab` and `PADDOCK_LAB_BACKUP`
     is not `yes`;
   - PASS when `<old dir>/scripts/restore.sh` contains the fixed string `schema.exact` (the restore preflight of D2,
     shipped in the same release as the writer; present in 0.1.0-alpha.12, absent in 0.1.0-alpha.11);
   - FAIL otherwise: the old release predates the schema history, and a rollback to it would lose the record of which
     schema ran when; the detail names 0.1.0-alpha.12 as the release to upgrade through.
   The item closes the one path `versions adjacent` leaves open (a bundle that is no release gets a WARN there), and
   it reads a shipped file of the verified old bundle: no container, no network.
3. **The round trip is proven for every pair of releases.** The CI job `upgrade` (`deploy/bundle/ci/upgrade.sh`,
   plan M16; for 0.1.0-alpha.13 in the order of plan M23 decision 15) asserts through `backup manifest --at`:
   - before the rollback, once the candidate's backup role has written the manifest: the candidate's schema is the
     newest;
   - after the rollback and a backup by the previous release, read with the previous release's bundle: the upgrade's
     recorded rollback point reports the previous schema, a point at which the candidate ran reports the candidate's
     schema, both with `schema.exact=true`, and the newest schema is the previous one;
   - after the upgrade again, read with the candidate's bundle: both points still report the same, and the newest
     schema is the candidate's.
   This also proves, release by release, the rule that keeps point 1 true: **a manifest written by release N+1 MUST
   parse and validate with release N's `backupset.Parse`** (the manifest schema stays `paddock.backup-set.v1`,
   changes are additive). A release that breaks it would make release N start a new history, which is the loss this
   amendment closes; the job fails on it.
   With points 2 and 3 in place the sentence "This is accepted for the alpha" of the amendment of 2026-12-08 point 1
   no longer applies: the accepted risk ends with 0.1.0-alpha.13.
4. **The rollback record-and-override is kept, with no removal date.** Point 1 of the amendment of 2026-12-08 says
   that `rollback.sh` drops the record-and-override in alpha.13, "whose oldest rollback target, alpha.12, reads the
   history". The precondition holds, but removing it would make the emergency path depend on the history where it
   depends on a recorded fact today:
   - **Remove (history only).** + One source for the schema of a point; no wrapper around the old release's
     `restore_read_set`. − The rollback point lies just before the first `up`, minutes before the new entry's
     `since`. Whenever the writer cannot read the apply time, D2's fallback dates the entry at the previous
     manifest's `generated_at`, which lies **before** the rollback point (the pre-upgrade backup wrote that
     manifest): the old release's preflight then sees the new schema at the rollback point and refuses the rollback,
     and `./paddock restore` refuses the same point. The fallback is conservative for a restore and fatal for a
     rollback. The same follows from a wrong session time zone (the assumption noted at `BackupSchemaSince`).
     − It changes `rb_restore` in the release in which PDK-1347 changes the same script for the PostgreSQL 19 path.
   - **Keep (record first). Chosen.** + The record is read from the old release's manifest before anything changes
     and is true by construction; the rollback works whatever the history says. + No change to `rollback.sh` for
     PDK-1197, so nothing collides with PDK-1347. − The wrapper stays a copy of the old release's function, as since
     0.1.0-alpha.10; `rollback_test.sh` covers it.
   The two mechanisms have different jobs: the record tells a rollback what it restores, the history tells
   `./paddock restore` what ran at any other point. A later removal needs a new architect decision that first makes
   the entry's start independent of the fallback.
5. **Left open (follow-up, not PDK-1197).** A previous manifest that exists but does not parse, or parses without
   `schema_history`, still makes the writer start a history whose first entry reaches back to the first migration or
   to the oldest restorable point. No supported path produces such a manifest from 0.1.0-alpha.13 on and point 3
   detects a release that would; making the writer fail closed there changes D2 point 2 and the reader of sets
   written before 0.1.0-alpha.12 and is a decision of its own: amendment 2026-12-15 b (PDK-1197a).
6. ADR 0046 gets an amendment with points 1–4 (same commit as this amendment). The operator document
   `docs/operations/upgrade.md` gets the new row of point 2 with PDK-1197; no operator document carries the accepted
   risk, so none loses a sentence.

## Amendment 2026-12-15 b — a manifest without usable history starts its history at its own time (architect, PDK-1197a)

Status: Accepted (architect, 2026-12-15; accepted by main on the same day with the conditions of point 5,
decisions-alpha13 §M4). It replaces the third
sentence of D2 point 2 ("A manifest without `schema_history` … is migrated by writing one entry with `since` = the
oldest restorable point of the set") and closes point 5 of amendment 2026-12-15 a for writers that implement this
amendment. A rollback target that does not (0.1.0-alpha.12, for a rollback from 0.1.0-alpha.13) keeps the old rule;
for that pair the round trip in the CI job (amendment 2026-12-15 a point 3) remains the only protection.

1. **A manifest without `schema_history` proves its schema only at its own `generated_at`.** `backupset.HistoryOf`
   returns for such a manifest the single entry `{since: generated_at, versions: schema_versions}`; the parameter
   `oldest` is dropped. Reason: dating the schema from the oldest restorable point reports a point inside an
   abandoned newer-schema period with the older schema (fails open). With the new rule `backup manifest --at <t>`
   prints `schema.exact=false` for every `t` before that `generated_at`, and the restore preflight refuses it with
   its existing message. This holds for the writer and for the reader of a set written before 0.1.0-alpha.12: a
   point-in-time restore of such a set before the manifest's time needs the bundle of the release that wrote it; a
   restore of its newest point (without `--at`) is unaffected.
2. **A previous manifest that exists but does not parse starts a new history at the new manifest's
   `generated_at`,** not at the apply time of the first migration. The backup role logs a warning and replaces the
   file. A read error other than "does not exist" fails the round's manifest step and leaves the file as it is.
3. **No previous manifest** (the file does not exist: a new repository): unchanged, the first entry starts as
   amendment 2026-12-08 point 2 says.
4. Alternatives rejected: refusing to overwrite an unparsable manifest (the set would stop describing new backups
   until an operator intervenes); keeping the old rule for the reader only (two rules for one field, and the reader
   is where the wrong schema is acted upon).
5. **Conditions of the acceptance (main, decisions-alpha13 §M4).** (a) The refusal names the reason and the way
   out: the point precedes the set's schema history, and the operator restores with the bundle of the release that
   wrote the set (or chooses a later point). The existing preflight message of `restore.sh` says both and stays as
   it is; a test pins both parts. (b) `docs/operations/upgrade.md` (the section of 0.1.0-alpha.13) and the changelog
   fragment of PDK-1197a state the side effect of point 1 for sets written before 0.1.0-alpha.12. Both are part of
   PDK-1197a's implementation.
