# 0055 — Per-execution query planning on the organization pools
Status: Accepted (architect, 2026-11-16; approved by main, main §69; implementation PDK-1079)

## Context

Every Paddock role reaches PostgreSQL through pgx pools in `server/internal/platform/db`. pgx's default execution mode
is `QueryExecModeCacheStatement`: each statement is prepared once per pooled connection and then run as a prepared
statement. Two PostgreSQL behaviours make that unstable under row-level security, where one table holds organizations
of very different sizes:

- The planner folds `current_setting('paddock.org_id')` of the RLS policy into its estimates. A **generic** plan is
  therefore costed for whichever organization the connection served when the plan was built.
- A prepared statement **without parameters** never gets a custom plan, whatever `plan_cache_mode` says: PostgreSQL's
  `choose_custom_plan` returns false when there are no parameters. 103 of Paddock's organization queries have none,
  because the organization comes from the session, not from a parameter. Statements with parameters switch to the
  generic plan after five executions.

PDK-1079 measured this read-only on the devstack (PostgreSQL 18.6, one organization with 70 000 devices and about 400
small ones), over 369 queries:
- **Five are catastrophic** when a plan built for a small organization serves the large one:
  - the attention list and count (API dashboard, more than 5 s, timeout);
  - `ListAttentionConditionKeys` (worker findings loop, about 91 s at 70 000 devices);
  - `ListDevicesWithOutdatedSchema` (compiler, timeout);
  - `ListConfigRolloutDevices` (timeout);
  - `MaxDeviceEventSeenBefore` and `ListDeviceEventSeenAbove` (heartbeat and event-gap paths, 5 000–8 500 times
    slower).
- **29 degrade** by 200 to 1 600 times, in both directions.

Earlier fixes (PDK-094, PDK-1071) rewrote single queries.

## Options

- **A — `plan_cache_mode = force_custom_plan`** on the organization roles. + One setting. − It does not reach the 103
  statements without parameters, which include several of the catastrophic ones.
- **B — Rewrite each affected query** (as PDK-094 and PDK-1071 did). + Targeted. − More than 30 queries today, and every
  new query can regress the same way; nothing enforces it.
- **C — `QueryExecModeExec`** (no preparation, text parameters). + A custom plan every time. − pgx then infers parameter
  types without a description, which is fragile with sqlc's typed parameters (uuid, arrays, enums).
- **D — `QueryExecModeCacheDescribe` on the organization pools.** pgx caches only the statement *description*, which
  keeps sqlc's parameter types exact. Every execution sends an unnamed Parse+Bind+Execute in the same single round trip,
  so PostgreSQL plans it with the real parameter values and the current organization, statements without parameters
  included. + It fixes the whole class, including future queries, with one setting in one place. − It plans every
  execution: PDK-1079 measured a median of 0.11 ms, p99 3.9 ms, maximum 5.6 ms. **Chosen.**

## Decision

1. **Organization pools plan per execution.** `db.NewOrgPool` (and every pool that opens organization transactions:
   `InOrg`, `InOrgSnapshot`, `InPendingDeletionOrg`, `InOrgOffboarding`) sets
   `ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe` in `db.openPool`. This covers the organization
   pools of api, gateway, worker (the ingest workers included), compiler, notifier, escrow-reader and
   revocation-issuer.
2. **The other pools keep the statement cache.** They run no organization-dependent plans: the platform pool and the
   leader-lock connections, the audit writer and audit reader pools, the outbox relay, the backup and restore pools,
   and migrations. Their queries are either cross-organization by design, keyed by primary keys, or on tables without
   organization RLS. Moving them would add planning cost without a benefit. A pool that later starts running
   organization-scoped queries MUST move to the organization mode with it.
3. **The ingest hot path plans per execution too.** Heartbeat and event ingest run in the worker's organization pool,
   and two of the catastrophic queries are on that path (`MaxDeviceEventSeenBefore`, `ListDeviceEventSeenAbove`), so it
   cannot stay on the statement cache. The cost is measured with the N2 method (worker plus postgres CPU per event,
   alternating A/B pairs; method of M17 amendment i). If CPU per event rises by more than 5 %, the decision goes back to
   the architect before merge; the fallback is to keep those two queries' rewrites and move only the ingest consumers'
   pool back.
4. **Defence in depth stays.** The query rewrites of PDK-094 and PDK-1071 remain.
5. **Regression test (main's condition).** An integration test runs each of the catastrophic queries six times in a
   small organization on one pooled connection, then once in the 70 000-device organization on the same connection,
   and asserts a time bound: 1 s per query, with the dataset seeded set-based. Further tests:
   - a test asserts each pool's execution mode, organization pools against the others, so a new pool cannot silently
     take the wrong one;
   - an `EXPLAIN`-based check after six executions shows a custom plan for a statement without parameters.

## Consequences

- + Plans follow the organization actually being queried. The class of "small organization planned, large
  organization served" is closed for current and future queries.
- + Round trips are unchanged: one per query, as before. M17 amendment j's rule ("no extra statement per transaction")
  still holds: describe mode adds no statement, only planning work inside the same message exchange.
- + Unnamed statements also suit a transaction-pooling proxy, should one ever be needed (M19 D1 rejected one for
  now).
- − Planning on every execution: about 0.1 ms per query at the median. The N2 measurement decides whether that is
  acceptable on the ingest path (decision 3).
- Follow-up in `docs/operations/capacity.md`:
  - The PDK-094 section ("After PDK-094") gains a dated note that organization pools plan per execution since this
    ADR, so the generic-plan trap it describes no longer applies to them, and that its rewrite stays as defence.
  - A new short section "Query planning" gives the measured planning cost, which pools use which mode, and the N2
    result.
- Re-evaluate if PostgreSQL gains a way to re-plan generic plans per RLS context, or if planning cost becomes visible
  in N1/N2.

## Amendment 2026-11-15 — JIT compilation is off on the organization pools (PDK-1081; main §72)

### Finding

The PDK-1079 regression test seeds 70 000 active devices in one organization, each with a `device_status` row. With
that data the attention view's plan costs about 630 000, above PostgreSQL's JIT thresholds (`jit_above_cost` 100 000,
`jit_optimize_above_cost` and `jit_inline_above_cost` 500 000). Every execution then spends about 2.3 s compiling: 2.7 s
in total, against 0.3–0.4 s without JIT. This is independent of plan caching, so per-execution planning (decision 1)
does not help; it would hit every planning mode. The worker's findings loop of a large organization would pay it in
every round.

### Options

- **A — `jit = off` on the organization pools.** + The standard setting for OLTP workloads; the organization roles run
  short, index-driven queries where compilation never pays off. One setting in one place, covering future queries.
  − A future organization query that genuinely benefits from JIT would not get it. **Chosen.**
- **B — Raise the JIT thresholds.** + Keeps JIT for very expensive plans. − The threshold is a guess that moves with
  data size; the next large organization crosses it again.
- **C — Only make the attention view cheaper.** + Fixes the cause for this query. − Leaves every other expensive
  organization query exposed; it stays planned as a later improvement (0.1.0-alpha.12), not as the fix.

### Decision

6. **Organization pools open their connections with `jit = off`.** It applies to the same pools as decision 1:
   `db.NewOrgPool` and `db.NewNotifierPool` (the organization pools of api, gateway, worker, compiler, notifier,
   escrow-reader and revocation-issuer).
   - It is set as a connection runtime parameter in `ConnConfig.RuntimeParams`, the same way as the planned
     `transaction_timeout` of M17 amendment r. It costs no statement per transaction, so M17 amendment j's rule
     ("no extra statement per transaction") still holds.
   - The other pools keep PostgreSQL's default: the platform, audit and backup pools may run analytical scans where
     JIT can help. The rule of decision 2 applies here too: a pool that starts running organization-scoped queries
     MUST take `jit = off` with the organization mode.
7. **Proof.** A regression test seeds status rows for all 70 000 devices and asserts that the attention view stays
   under 1 s on an organization pool. The pool-mode test of decision 5 also asserts `jit = off` on the organization
   pools and the default on the others.

### Consequences

- + The attention view and the findings loop no longer pay seconds of compilation per execution at the target scale.
- − Should an organization query ever need JIT, it must be a deliberate exception via an architect decision.
- Follow-up: the "Query planning" section in `docs/operations/capacity.md` (see Consequences above) also states that
  the organization pools run with `jit = off`, and why.
- A cheaper attention view is a later improvement (0.1.0-alpha.12).

## Amendment 2026-11-15 (2) — The heartbeat and event ingest keeps cached statements (main §76)

Status of this amendment: Accepted (architect, 2026-11-15; approved by main, main §77); it replaces decision 3. Decisions 1, 2 and 4 to 7 stay.

### Finding

The N2 ingest measurement of decision 3 (5 000 events/s, one full worker and two ingest workers, worker plus postgres
CPU per 1 000 events, A = the integration head without this ADR, B = with decisions 1 and 6) came out far above the 5 %
limit: median +28.3 % (postgres +35.8 %, workers +9.3 %); the clean pair +31.6 % (postgres +40.9 %), the second pair
+24.2 %. Transactions per event were unchanged. The cost is planning: the event path runs a handful of short, keyed
statements per event, and planning each of them is a large share of their total cost.

Checked in the code:
- The gateway opens no PostgreSQL pool; it publishes to RabbitMQ. All database work of the ingest happens in the
  worker's queue consumers.
- `ingest.heartbeat` and `ingest.event` are consumed by the full worker and by every ingest worker
  (`PADDOCK_WORKER_MODE=ingest`), so at N2 the full worker carries about a third of the events. Both reach the database
  through the worker's single organization pool and its `ActionRunner` (`app.DeviceReports`, `app.DeviceCommands`,
  `app.ActionRunner`).
- Of the catastrophic queries only `MaxDeviceEventSeenBefore` is on that path (heartbeat). `ListDeviceEventSeenAbove`
  runs only in the event-gap round.
- The cause of both is not the SQL but an index. `EXPLAIN` of the generic plan, built in a 43-row organization and
  executed in the 3 million-row one, reads the whole organization through `device_event_seen_org_idx`
  (`organization_id` only, migration 00145 of M17 amendment q): 30 000 buffers, 3 014 900 rows removed by the filter,
  380–510 ms, where the primary key `(device_id, event_seq)` needs a few buffers. Every query on that table carries the
  RLS predicate on `organization_id`, so a rewrite of the SQL cannot take that path away from the planner.
- The connection budget is used up exactly at `max_connections` 100 (81 for the long-running roles,
  `docs/operations/capacity.md`). A further pool in the full worker would break `./paddock check`.

### Options

- **A — Statement cache for the whole ingest worker role only.** + One pool option. − The full worker still runs a
  third of the events per execution, so the measured cost stays well above 5 %.
- **B — A separate pool for the ingest consumers in every worker.** + Clear boundary. − Adds connections to the full
  worker, which the budget does not have; resizing the existing pool starves the rounds (PDK-1010).
- **C — Statement cache by default, per-execution planning only for a named list of heavy queries.** + Cheapest
  everywhere. − Inverts the guarantee of decision 1: a new heavy query is unsafe until someone lists it.
- **D — A statement-cache view of the organization pool for the heartbeat and event consumers, plus organization
  indexes that cannot capture device-keyed lookups.** The view shares the pool's connections, role, organization gate
  and `jit = off`; only the execution mode of its statements differs. + No extra connection; per-execution planning
  stays the default for everything else, including future queries; the root cause of the two event-gap queries is
  removed for every mode. − Two execution modes on one pool; the queries on the view need a review list. **Chosen.**

### Decision

8. **Statement-cache view.** `(*db.OrgPool).WithStatementCache() *db.OrgPool` returns a view of the same pool. Its
   transactions (`InOrg`, `InOrgSnapshot`, `InOrgOffboarding`, `InPendingDeletionOrg`) hand the `pgstore.Queries` a
   wrapper of the transaction that passes `pgx.QueryExecModeCacheStatement` as the first query argument of every
   `Exec`, `Query` and `QueryRow`, and its `set_config` of the organization runs the same way (the gate's rare batch with a stale status cache keeps the pool's mode). pgx keeps the statement
   and the description cache side by side on each connection, so the view and the per-execution default share
   connections safely. `Close` of a view does nothing; only the pool that was opened closes.
9. **Who uses the view.** The worker's `ingest.heartbeat` and `ingest.event` consumers, in the full and in the ingest
   mode, through their own `ActionRunner`, `DeviceReports` and `DeviceCommands` on the view. Every other consumer, every
   round, and every other role keep per-execution planning (decision 1). Decision 3 is replaced by this.
10. **Organization indexes that keep the device key.** Migration 00158 replaces the single-column organization indexes
    of `device_event_seen`, `device_event_gap` and `device_event_dropped` (00143–00145) by indexes on
    `(organization_id, device_id)`, built and dropped concurrently. The organization deletion keeps an index led by
    `organization_id` (M17 amendment q), and a plan that takes the organization index now still reads only one
    device's rows. The SQL of `MaxDeviceEventSeenBefore` and `ListDeviceEventSeenAbove` stays as it is.
11. **Review list for the view.** A test keeps a closed list of the `pgstore` queries the view's code calls. A query
    may join the list only if every table it touches is reached by its primary key or by a device key that every
    index led by `organization_id` on that table contains. A new call fails the test until it is reviewed and listed.
12. **Proof.**
    - A plan test on a connection with `plan_cache_mode = force_generic_plan` runs every listed query that reads or
      writes a device-keyed table, plus `ListDeviceEventSeenAbove` and `CountDeviceEventSeenInRanges` of the event-gap
      round, six times in a small organization and then once in a 70 000-device organization through the view, and
      asserts at most 100 shared buffers for the large-organization execution. Without migration 00158 it fails for
      `MaxDeviceEventSeenBefore` and `ListDeviceEventSeenAbove`.
    - The pool-mode test of decision 5 also asserts that the view runs statements cached and still with `jit = off`.
    - N2 re-measurement (method of main §16): three clean alternating A/B pairs against A = the integration head
      7e23f0ca, CPU seconds per event of worker plus postgres, median of B at most 5 % above A. Migration 00158 is
      applied before the series, so A and B run on the same schema. The cost of the new indexes is measured in the
      second series together with the pending `outbox` index series of PDK-1068: organization-only against
      `(organization_id, device_id)` indexes, at most 5 %.

### Consequences

- + The ingest hot path costs what it cost before ADR 0055; plan stability stays the default for all other queries.
- + Device-keyed lookups on the event tables are safe in every planning mode, also in the event-gap round.
- − The heartbeat and event path keeps generic plans. Its review list (decision 11) is the guard; a heavy query on that
  path must not be added without an architect decision.
- − The composite indexes are larger than the organization-only ones; the second N2 series decides whether that is
  acceptable.
- Follow-up: the "Query planning" section of `docs/operations/capacity.md` names the view, its consumers and both N2
  results.

### Clarification 2026-11-15 (within main §77): the view caches only listed statements

Before implementation started, the call graph of the two consumers turned out to reach far more queries than the four
files decision 11 named: device transitions and tamper findings (clone quarantine, uninstall retirement), disk
conversion and configuration status events, and the software-request handling of request events. Several of them
touch tables whose organization-led indexes lack the lookup key, so they fail the rule of decision 11:
- `device_group_member`, `user_group_member` and `device_identity_key` have organization-only indexes;
- `device_owner` has `(organization_id, user_id)`, `app_user` has `(organization_id, created_at)`;
- `software_request`, `device_command`, `device_resource_status`, `device_bundle_report`, `escrow_secret` and
  `device_software_status` have organization-led indexes without the device key.

Decisions 8 and 11 are therefore made precise, so that the guarantee holds by construction, not by a closed file list:

- **8 (precise).** The view runs a `pgstore` statement with `pgx.QueryExecModeCacheStatement` only if its sqlc name
  (the `-- name:` line that starts each generated SQL text) is on an allow list in `server/internal/platform/db`.
  Every other statement on the view runs in the pool's mode, per execution. The view's own `set_config` stays cached.
  An unlisted or newly reached query is thus planned per execution, which is safe; it can only cost CPU, which N2
  shows.
- **11 (precise).** The allow list replaces the call-graph registry; nothing has to follow the call graph. A name may
  be listed only if it passes the rule of decision 11, or it is a plain `INSERT … VALUES` without a subquery. The first
  list holds the common heartbeat and event path:
  - lookups and updates of `device` by `id` and of `device_status` by `device_id`;
  - the queries on `device_event_seen`, `device_event_gap` and `device_event_dropped` (after migration 00158);
  - `InsertAction`, `FinishAction`, `InsertOutbox`;
  - plain inserts.
  Software-request handling, disk conversion, configuration status, device transitions, tamper findings, device
  commands, escrow and software status stay unlisted and run per execution. They only run for their own event types,
  and adding indexes for them would grow 00158 for little benefit. No index is added beyond decision 10.
- **12 (precise).** The plan test covers every listed name that reads or updates a table (not the plain inserts).
  Further tests check that every listed name exists among the generated queries, and that on the view a listed
  statement is cached while an unlisted one is not.

## Amendment 2026-11-16 (3) — The view's admission rule holds under worst-case statistics (main §89)

Status of this amendment: Accepted (architect, 2026-11-16; approved by main, main §90). It replaces decision 11 and its clarification, and makes
decisions 8 and 12 precise. Decisions 9 and 10 stay. Implementation: PDK-1079d, as a fix forward on the integration
head (no revert of PDK-1079b, main §89).

### Finding

Decision 11 admitted a statement to the view if it reached each table "by its primary key or by a device key that
every index led by `organization_id` on that table contains". The primary-key half of that rule is unsound:

- A generic plan is costed with the organization that is active when the plan is built: the planner evaluates
  `current_setting('paddock.org_id')` of the RLS predicate for its selectivity estimate.
- If the `ANALYZE` sample holds no row of a small organization, `organization_id` gets `n_distinct = 1` and the large
  organization as its only most common value. The small organization's estimate then clamps to one row, and any index
  led by `organization_id` costs no more than the primary key. The generic plan built in the small organization takes
  that index and, executed in the large organization, reads all of the large organization's rows in it.
- Measured on PostgreSQL 18.6 (PDK-1079c, 70 000-device organization next to a 5-device one):
  - over 120 repeated `ANALYZE` runs the generic plan flipped to an organization index **7 times**; with a sample of
    30 000 rows an organization of 5 devices is missed in about 6 % of the runs, one of 1 device nearly always;
  - with the statistics forced to that worst case (`ANALYZE` while the small organization's rows are absent), **14 of
    the 23** listed reads and updates fail the 100-buffer bound of decision 12: the 7 `device` statements by `id`
    (about 1 330 buffers via `device_org_state_idx`), the 6 `device_status` statements by `device_id` (about 2 316 via
    `device_status_disk_state_idx`) and `CloseOpenDeviceEventGaps` (1 069 via `device_event_gap_org_reported_idx`,
    which migration 00158 did not touch);
  - safe under the same worst case: the statements on `device_event_seen` and `device_event_dropped`, the inserts and
    the upserts that conflict on a unique key;
  - with `plan_cache_mode = auto`, as in production, a connection adopted the bad generic plan on the sixth
    execution.
- `FinishAction` (on `action` by `id`) passed only because the test did not analyze `action` under the worst case;
  `action` has `action_org_idx (organization_id)`, so it falls under the same failure.

The N2 numbers this rests on: per-execution planning of everything costs +28 % CPU per event; the view as merged
+0.7 % (series 1). The 14 failing statements are on the heartbeat path; the event path is mostly inserts.

### Options

- **1 — Strict rule: the view caches only statements whose plan cannot be captured.** A name stays on the list only
  if it is an insert, or every table it reads or updates has no index led by `organization_id` that lacks the lookup
  key as its second column. `device`, `device_status`, `CloseOpenDeviceEventGaps` and `FinishAction` leave the list
  and run per execution. + Sound by a static property of the schema; no new mechanism. − The heartbeat's device and
  status lookups pay planning again; estimated between +5 % and +15 % CPU per event (4 of about 7 cached statements
  of each heartbeat move back; the event path is unchanged).
- **1 + extension — replace the organization indexes of `device` and `device_status` by variants that contain the
  key, as 00158 did.** Rejected. Those indexes exist for their second column: `device_org_hostname_idx`,
  `device_org_enrolled_idx`, `device_org_state_idx`, `device_org_name_key`, `device_status_org_contact_idx` and
  `device_status_disk_state_idx` serve the portal lists, the attention view and the rounds by sorting or filtering
  within an organization. With the key in second place (`(organization_id, id, …)`) they are unique per row and can no
  longer serve that sort or filter, which brings back the timeouts ADR 0055 removed. The partial indexes
  (`device_org_uninstall_idx`, `device_org_config_mode_idx`, `device_status_org_outdated_idx`,
  `device_event_gap_org_reported_idx`) serve rounds the same way. No variant both keeps their purpose and contains the
  key.
- **2 — Cached statements with `plan_cache_mode = force_custom_plan`.** The organization pools' connections get the
  parameter `plan_cache_mode = force_custom_plan`, next to `jit = off`. It only acts on named prepared statements:
  the pool's own unnamed statements (describe mode) are planned per execution anyway, and a statement without
  parameters keeps its single plan in either mode. So it reaches exactly the view's cached statements: they keep
  parse, analysis and rewrite cached and get a custom plan, costed for the current organization and the real
  parameters, on every execution. No statement is added per transaction. + Sound for every listed statement with a
  parameter, including `device` and `device_status`; the list can stay as merged. − Planning per execution for all
  cached statements, the safe ones too; the saving over option 1 is only parse and analysis, so its cost may equal or
  exceed option 1's. Setting it per transaction instead (`set_config('plan_cache_mode', …, true)` in the view's
  existing `set_config` statement) would be equally free but adds a second mode switch to maintain; the connection
  parameter is chosen.
- **3 — Other mechanisms, judged for soundness:**
  - a higher statistics target on `organization_id`: lowers the chance of a missed organization, does not remove it,
    and fails the worst-case test; not sound;
  - extended statistics: they model correlation between columns, not a missed value in the sample; not sound;
  - an `n_distinct` override: the most common value list still holds only the large organization, so the small
    organization's estimate still clamps to one row; not sound;
  - making the organization indexes partial: they stay led by `organization_id`, so the plan can still take them;
    not sound;
  - an explicit `organization_id = $n` parameter or cast tricks in the SQL: the RLS predicate is added regardless and
    is still estimated with the folded `current_setting`; not sound;
  - planner hints (`pg_hint_plan`): a new extension in the database image, against the dependency rule; rejected.

### Decision

11. **Admission rule (replaces decision 11 and its clarification).** A sqlc name may be on the allow list of the view
    only if one of these holds, each checked mechanically by a test:
    - **(a) insert:** its SQL is an `INSERT … VALUES` without `SELECT` in its text, optionally with
      `ON CONFLICT (<columns of a unique index>) DO UPDATE | DO NOTHING`;
    - **(b) device-keyed:** its SQL compares `device_id` with a parameter, and every table in its plan has no index
      whose first column is `organization_id` unless that index's second column is `device_id` (an expression in
      second place does not count);
    - **(c) custom-planned (only if decision 13 is in force):** its SQL has at least one parameter.

    Primary-key access alone is **not** a reason for admission. No name may be added that is not on the list as merged
    in PDK-1079b; a name leaves the list only through this rule or a main decision (main §88).
12. **Proof (makes decision 12 precise).**
    - `TestIngestViewGenericPlans` analyzes, before the measured runs, **every** table with an `organization_id`
      column with the small organization's rows absent (the deterministic worst case of PDK-1079c, extended from six
      tables to all organization tables), and asserts at most 100 shared buffers in the large organization for every
      listed name that reads or updates a table. Under option 1 it runs with `plan_cache_mode = force_generic_plan`;
      once decision 13 is in force, with the pool's own setting.
    - A static test checks rules (a), (b) and (c) for every listed name against the SQL text of
      `server/internal/adapters/postgres/queries/*.sql` and, for (b), against `pg_index` of the migrated schema.
13. **Order of paths, decided by N2.**
    - **Path 1 first:** the list shrinks to the names that pass (a) or (b). N2 (main §16 method, three clean
      alternating pairs, A = the integration head with the list as merged, B = A plus path 1): median CPU per event of
      B at most 5 % above A → path 1 is final.
    - **Path 2 if path 1 exceeds 5 %:** organization pools get `plan_cache_mode = force_custom_plan` as a connection
      parameter, and the list returns to the names of PDK-1079b, each passing (a), (b) or (c). N2 again against the
      same A. The cheaper path within 5 % is final; if neither is within 5 %, main decides with both numbers.
    - Path 1 is merged to the integration branch as soon as its tests are green, before N2: it removes the unsound
      plans, and costs only CPU.

### Consequences

- + The view's guarantee no longer depends on the `ANALYZE` sample; the test checks the worst case on every run.
- + No migration and no new dependency.
- − The heartbeat may cost more CPU than series 1 showed; N2 decides between path 1 and path 2, and main between
  them and the budget if neither fits.
- − A new organization index led by `organization_id` without `device_id` second on `device_event_seen` or
  `device_event_dropped` fails the static test and takes their statements off the list; that is intended.
- Follow-up: the "Query planning" section of `docs/operations/capacity.md` names the final path and its N2 result.

## Amendment 2026-11-16 (4) — Organization foreign keys reference narrow key tables (main §92)

Status of this amendment: Accepted (architect, 2026-11-16; approved by main, main §93). It adds decisions 14 to 16, target alpha.12 (PDK-1095). For alpha.11, decision 17 mitigates the risk until then.

### Finding

The same estimate failure as in amendment 3 hits PostgreSQL's own foreign-key checks, which no execution mode of
Paddock controls:

- 53 foreign keys reference ten parents by `(organization_id, id)`: `device` (29), `device_group` (10), `app_user`,
  `software_catalog_entry` (4 each), `notification_destination` (3), `user_group` (2), `permission_profile`,
  `config_rollout`, `software_source`, `notification_delivery` (1 each). Every child insert runs
  `SELECT 1 FROM ONLY <parent> x WHERE organization_id = $1 AND id = $2 FOR KEY SHARE OF x`.
- Every one of the ten parents has further indexes led by `organization_id` (list order, sorting, names, rounds).
- PDK-1091 (PostgreSQL 18.6): 100 000 one-device organizations analyzed (`n_distinct(organization_id) = -1`), then an
  organization of 10 000 devices below the autoanalyze threshold. The check takes `device_org_state_idx` and reads
  all 10 000 devices for every checked row, in the custom and in the generic plan. A young install hits the same
  while its first large organization enrolls.
- Reproduced by the architect on the same version with the four device indexes on `(organization_id, …)`: the check
  took `device_org_name_key`, not `device_org_state_idx` (2 064 buffers, 9 999 rows removed by the filter); 2 000
  child inserts took 300 ms. Under these statistics every candidate is estimated at one row, so the planner's choice
  between them is decided by index size, and any index led by `organization_id` can win. The same check against a
  table whose only index is `(organization_id, id)` read 5 buffers; 2 000 child inserts took 13.5 ms.

### Options

- **i — Append `id` to every index led by `organization_id` on the parents.** − Not possible for the unique keys
  (`device_org_name_key`, `*_organization_id_name_key`, `*_slug_key`): with `id` appended they no longer enforce
  uniqueness. − For a high-cardinality middle column (hostname, name, dates) the check becomes a PostgreSQL 18 skip
  scan that probes every distinct value of the organization, which is the scan it should avoid. Rejected.
- **ii — Foreign keys on `(id)` alone.** + The check uses the primary key. − The database no longer guarantees that a
  child row and its parent belong to the same organization; the check bypasses row-level security, so a
  cross-organization `id` would be accepted. A trigger replacing that guarantee would query the parent under
  row-level security and face the same index choice. Rejected (organization isolation).
- **iii — Narrow key tables.** Each parent gets a key table that holds only `(organization_id, id)`; the children
  reference the key table instead of the parent. All of its indexes contain `id`, which is unique, so every plan the
  planner can choose for the check reads at most one row, whatever the statistics. The composite guarantee stays.
  + Sound by construction, checkable on the schema. − Ten tables, two triggers each, 53 foreign keys moved; one
  extra row written per parent insert. **Chosen.**
- Statistics measures (higher target, `n_distinct` override, `ANALYZE` after enrolment) are rejected for the reasons
  of amendment 3 option 3; a statistics target of 0 on `organization_id` would make every check sound but take away
  the per-organization estimates the portal and the rounds rely on (decision 1).

### Decision

14. **Key tables.** For each of the ten parents `<p>` a table `<p>_org_key`:
    - columns `organization_id uuid NOT NULL`, `id uuid NOT NULL`; `PRIMARY KEY (organization_id, id)`,
      `UNIQUE (id)`; no other index;
    - `ENABLE` and `FORCE ROW LEVEL SECURITY` with the same policies and grants as `<p>`, registered in
      `offboarding_table` after `<p>` and after all its children;
    - `<p>` gets `FOREIGN KEY (organization_id, id) REFERENCES <p>_org_key DEFERRABLE INITIALLY DEFERRED`, so every
      parent row has its key and its organization cannot change. `UNIQUE (id)` keeps a second key with the same `id`
      in another organization out, so a child cannot point across organizations;
    - an `AFTER INSERT … FOR EACH ROW` trigger on `<p>` inserts the key (`ON CONFLICT DO NOTHING`); an
      `AFTER DELETE … FOR EACH STATEMENT` trigger with a transition table deletes the keys of the deleted rows. The
      delete actions of the children (cascade or no action) move unchanged to the key table.
15. **Children reference the key table.** Each of the 53 foreign keys is re-created against `<p>_org_key` with the
    same columns and the same `ON DELETE` action, then the old one is dropped. Migration `00160` runs without a
    transaction and can be re-run: key tables and triggers first, then the backfill, then per foreign key `ADD … NOT
    VALID`, `VALIDATE`, `DROP` of the old one.
16. **Rule and proof.** A static test asserts on the migrated schema: every foreign key whose columns include
    `organization_id` references a table whose indexes are all unique and all contain the referenced `id` column.
    A worst-case test reproduces PDK-1091 (one-row organizations analyzed, then a large organization unanalyzed) and
    asserts at most 10 shared buffers for the check query on `device_org_key`, in the custom and in the generic plan.

### Consequences

- + Foreign-key checks of child inserts cost one index lookup in every statistics state; the heartbeat and event
  inserts, the uninstall commands of an offboarding request and the identity sync are no longer quadratic.
- + The organization guarantee of the composite keys stays in the database.
- − One extra insert per parent insert, one extra statement per parent delete statement.
- − Not covered: the checks of a parent delete look up the children by `(organization_id, <parent>_id)`, and many
  children have indexes led by `organization_id` without that column. Offboarding deletes children before parents,
  so the ranges scanned are empty; single deletions in a live organization scan that organization's child rows once
  per deleted parent. The offboarding gates measure it; a change needs a further decision.

### alpha.11 mitigation (main §93)

Decisions 14 to 16 ship in alpha.12. Until then, the statistics of the parents that a large organization fills in
one burst catch up within about a minute.

17. **Earlier autoanalyze for `device`, `app_user` and `user_group`.** A migration sets
    `autovacuum_analyze_scale_factor = 0.01` and `autovacuum_analyze_threshold = 50` on these three tables. They are
    the parents a single organization can fill with thousands of rows at once (enrolment, identity sync). The other
    seven parents grow by administrator action and are small, so the default trigger (50 rows plus 10 %) already
    fires early. `device_status` is not a foreign-key parent.
    - Why it works: autoanalyze runs once `n_mod_since_analyze` exceeds threshold + scale factor × rows. With
      100 000 devices the default needs 10 050 changes, so an organization of 10 000 devices never triggers it
      (PDK-1091); the new setting needs 1 050. The threshold stays at 50, because a higher one (1 000) would let a
      young install with fewer than about 10 000 devices wait longer than the default does.
    - Measured on PostgreSQL 18.6 (default `autovacuum_naptime` of 1 min): 100 000 one-device organizations
      analyzed, then 10 000 devices of one organization inserted. Autoanalyze ran 58 s later, and the check moved
      from `device_org_name_key` (2 065 buffers) to `device_organization_id_id_key` (6 buffers).
    - Cost: one `ANALYZE` of a fixed 30 000-row sample per 1 % of changed rows. `device` rows change rarely after
      enrolment (hostname and OS release only on change), so this is a few extra runs a day.
    - Residual risk: during a burst, checks still scan the organization's rows until the next autoanalyze, which is
      at most about a minute plus the 1 % of rows that trigger it. Rows of an organization added in small steps over
      a long time are covered by the regular runs. Runbook line in `docs/operations/capacity.md`: after a large
      enrolment or identity import, run `ANALYZE device;` (or `ANALYZE app_user, user_group;`) if check-ins or
      writes of that organization slow down before autoanalyze has run.

## Amendment 2026-12-08 (5) — Foreign-key list, key-table policies and the rule test (PDK-1095)

Status of this amendment: Accepted (architect, 2026-12-08). It corrects decisions 15 and 16 and makes the policy part
of decision 14 precise; decisions 14 to 17 stay otherwise. It grants no role a capability that amendment 4 did not
(see decision 19), so it does not reopen main §93.

### Finding

Derived on the fully migrated schema (migrations up to 00164, PostgreSQL 18.7, `pg_constraint`, `pg_policies`,
`pg_index`) while starting PDK-1095:

- **58 foreign keys, not 53.** The per-parent breakdown of amendment 4 sums to 56, and migration 00163 added two more
  children of `device` (`device_fleet_binding`, `device_inventory_left_host`). No parent outside the ten appears.
  Besides them, 38 single-column foreign keys `(organization_id) → organization (id)` exist.
- **Three parent policies use other columns.** `notification_delivery.platform_test` (`paddock_platform`, INSERT) and
  `notification_delivery.tenant_test` (`paddock_api`, INSERT) check `kind = 'test'`, `delivered_at`, `attempts`,
  `forward_from`, `forward_to`, `event_count` and `last_error`; `software_source.worker_paddock_source`
  (`paddock_worker`, ALL) checks `kind = 'paddock'`. A key table holds only `(organization_id, id)`, so these policies
  cannot be copied onto it.
- **The rule test of decision 16 fails by construction.** "Every foreign key whose columns include `organization_id`
  references a table whose indexes are all unique and all contain the referenced `id` column" also covers the 38
  single-column foreign keys, and `organization` has `organization_created_idx` (non-unique) and
  `organization_domains_idx` (GIN). Those indexes cannot serve the check `WHERE id = $1`, so the test fails without a
  defect. The literal rule is also too weak in the other direction: a unique index `(organization_id, x, id)` contains
  `id` and still lets the check scan the organization's range over `x`.

### Options for the three policies

- **a — Leave `notification_delivery` and `software_source` without key tables.** + No policy question. − Their two
  foreign keys (`notification_delivery_event → notification_delivery`, `software_catalog_entry → software_source`)
  keep the estimate failure; `notification_delivery_org_idx (organization_id)` is exactly the index the check can
  wrongly take. − The rule test needs an exception list, which is how such rules decay. Rejected.
- **b — Key-table policies on `organization_id` only (projection of the parent policy).** + All ten parents covered,
  one rule without exceptions. + No capability beyond the parent's policy (decision 19). − The key table's policy text
  differs from the parent's for three policies; the reason has to be recorded. **Chosen.**
- **c — `SECURITY DEFINER` trigger functions and no grants on the key tables for the application roles.** + Only the
  triggers can write keys, so no key without a parent can exist. − Changes the grant model accepted in amendment 4;
  the definer (`paddock_owner`, `BYPASSRLS`) would have to check the organization itself in every function, which is
  the pattern Paddock limits to the offboarding functions. Rejected.
- A reverse foreign key `<p>_org_key → <p>` (closing the orphan-key gap) was considered and rejected: its check is the
  parent lookup this amendment removes, once per parent insert, which makes an enrolment of 10 000 devices quadratic
  again under the statistics of amendment 3.

### Decision

18. **Foreign-key list (replaces the count in decisions 15 and in the finding of amendment 4).** The migration moves
    exactly these 58 foreign keys, written out by name in the migration; the implementer derives the list from
    `pg_constraint` on the migrated schema and stops if it differs (in names or count) from this one:
    - `device` (31): `agent_update_report`, `bundle`, `compile_warning`, `device_alert`, `device_bundle_report`,
      `device_command`, `device_diagnostics`, `device_disk_conversion`, `device_event_dropped`, `device_event_gap`,
      `device_fleet_binding`, `device_group_member`, `device_identity_key`, `device_inventory_left_host`,
      `device_inventory_ref`, `device_login_assignment`, `device_login_event`, `device_owner`,
      `device_resource_status`, `device_software_status`, `device_status`, `device_user_seen`, `escrow_refusal`,
      `escrow_secret`, `finding`, `installed_software`, `inventory_policy_result`, `revocation_request`,
      `software_request`, `software_request_withdrawal`, `vulnerability_finding` (each
      `<child>_organization_id_device_id_fkey`);
    - `device_group` (10): `config_rollout` (canary), `device_group_maintenance_window`, `device_group_member`,
      `enrollment_token`, `managed_file`, `managed_unit`, `organization_rollout_settings` (canary), `package_hold`,
      `profile_assignment`, `software_assignment`;
    - `app_user` (4): `device_owner`, `software_assignment` (`software_assignment_user_fk`), `software_request`,
      `user_group_member`;
    - `software_catalog_entry` (4): `device_software_status`, `software_assignment`, `software_request`,
      `software_request_withdrawal`;
    - `notification_destination` (3): `notification_delivery`, `notification_delivery_event`,
      `notification_destination_state`;
    - `user_group` (2): `software_assignment` (`software_assignment_user_group_fk`), `user_group_member`;
    - `permission_profile` (1): `profile_assignment`; `config_rollout` (1): `bundle`; `software_source` (1):
      `software_catalog_entry`; `notification_delivery` (1): `notification_delivery_event`.

    Each new foreign key keeps the old one's column order (the four `notification_*` keys are
    `(…_id, organization_id) → (id, organization_id)`), `ON DELETE` action including the column list of
    `ON DELETE SET NULL (col)` (`software_request.user_id`, `bundle.config_rollout_id`,
    `config_rollout.canary_device_group_id`, `organization_rollout_settings.canary_device_group_id`), `ON UPDATE`
    action and deferrability. The migration number is the next free one at implementation, not `00160` (taken by
    PDK-1096).
19. **Key-table policies (makes decision 14 precise).** For each policy of `<p>`, `<p>_org_key` gets a policy with the
    same name, permissiveness, roles and command, whose `USING` and `WITH CHECK` are the parent's expressions reduced
    to their `organization_id` conjunct. For seven parents the reduction is the identity. The three reduced policies
    are exactly:

    ```sql
    CREATE POLICY platform_test ON notification_delivery_org_key FOR INSERT TO paddock_platform
      WITH CHECK (organization_id = '00000000-0000-0000-0000-000000000000'::uuid);
    CREATE POLICY tenant_test ON notification_delivery_org_key FOR INSERT TO paddock_api
      WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
    CREATE POLICY worker_paddock_source ON software_source_org_key FOR ALL TO paddock_worker
      USING (organization_id = current_setting('paddock.org_id')::uuid)
      WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
    ```

    Grants stay as decision 14 says: the parent's grants per role, restricted to `SELECT`, `INSERT`, `DELETE`.

    Why this is safe:
    - The parent's policy is unchanged and still guards every parent row; the key-table policy guards only key rows.
      Foreign-key checks and cascades ignore row-level security (PostgreSQL runs them as the table owner with row
      security off), so the key-table policy never decides whether a child row is accepted. Isolation of children
      comes from the composite key and `UNIQUE (id)`, as in decision 14.
    - **No new capability.** The removed conjuncts constrain only columns other than `organization_id` and `id`, and
      each is satisfiable for every `(organization_id, id)` (`kind = 'test'`, the state columns `NULL` or `0`;
      `kind = 'paddock'`). So every key row a role may insert directly is a key row it could already create by
      inserting a parent row through the parent's policy, which fires the insert trigger. (Corrected 2026-12-08:
      `paddock_api` and `paddock_platform` hold a column-level `INSERT (id, destination_id, organization_id, kind,
      requested_by)` on `notification_delivery` (migration 00085), so the two `*_test` insert policies are live. The
      key table gets the matching column-level `INSERT (organization_id, id)` for both roles. The argument above
      covers live policies, so the conclusion stands.)
    - A key row deleted directly while its parent exists fails the deferred foreign key `<p> → <p>_org_key` at
      commit, so a role that may not delete the parent cannot remove its key; cascades fired before commit roll back
      with it. `paddock_worker` has no `DELETE` on `software_source`, so it gets none on `software_source_org_key`.
    - Residual (same as in amendment 4, now explicit): a role with `INSERT` on a key table can write a key of its own
      organization without a parent and then a child that references it. That is a consistency gap inside one
      organization by trusted server code, not an isolation gap; no query of Paddock writes key tables, and the
      trigger tests assert that keys and parents match.
20. **Rule test (replaces the rule of decision 16).** For every foreign key in schema `public` whose columns include
    `organization_id`, with referenced columns R on referenced table T: every index of T that has any column of R
    among its columns (key or `INCLUDE`) MUST be unique, non-partial, without expressions, and have only columns of R
    as key columns. T MUST NOT have an expression index at all. This holds for the 58 key-table foreign keys (indexes
    `(organization_id, id)` and `(id)`) and the 38 single-column ones (`organization_pkey`; the other indexes of
    `organization` contain no column of R) and fails for every one of the ten parents (each has a non-unique or a
    wider index containing `organization_id`). The test also asserts that it checked at least 96 foreign keys, so an
    empty result cannot pass.

### Consequences

- + PDK-1095 can proceed without stop: every input is fixed here.
- + The rule test covers single-column foreign keys too, so a later index on `organization (id, …)` or a new parent
  referenced directly is caught.
- − The policy text of three key tables differs from the parent's; decision 19 is the reason and the isolation tests
  of PDK-1095 cover it.
- Follow-up: none.

## Amendment 2026-12-08 (6) — The key tables do not slow the deletion's step `devices`; the parent lookup at key deletion stays (PDK-1193)

Status of this amendment: Accepted (architect, 2026-12-08; approved by main, decisions-alpha12 §19). It changes no
decision of amendments 4 and 5: decisions 14
to 20, including decision 19, the policies, the grants and the fail-closed `current_setting('paddock.org_id')` without
`missing_ok`, stay as they are. It adds decision 21 and closes the question PDK-1095 left open (the parent lookup
when a key is deleted).

### Finding

The OF3L gate on the integration head of PDK-1095 (devstack, 20 000-device organization next to a 3-device one,
grace 0) measured the step `devices` at 99 s against 34 s in the last alpha.11 run, step `database` at 47 s against
42 s. The two runs differ in more than migration 00165: migrations 00161 to 00164, the inventory work in the worker,
the images (PostgreSQL 18.6 → 18.7, Valkey 9.1.3 → 9.2.0, OpenBao 2.7.2 → 2.7.3, RustFS 1.0.4 → 1.0.6, Fleet 4.94.1 →
4.96.0) and the host load. Measured on throwaway PostgreSQL 18.7 containers (never the devstack), schema built by
`paddock-server migrate` of each revision, 20 000 active devices of one organization with status, identity key and
bundle, the same seed for every revision, runs alternated so that each pair shares the host's load:

**What the step `devices` does in the database.** It deletes no parent row. `paddock_offboard_reissue_uninstalls`
inserts 40 000 `device_command` rows and updates 20 000 `device` rows; 41 pages then read `device`, `device_command`,
`device_identity_key` and `device_status`. No trigger of a key table fires (no `device` row is inserted or deleted).
The only difference migration 00165 makes is the target of the composite foreign-key check of each new
`device_command` row: `device_org_key` instead of `device`.

| auto_explain (nested statements, triggers, buffers), reissue, 20 000 devices | goose 164 | goose 165 |
| --- | --- | --- |
| composite check per command row | `device`, 5 buffers, 40 000 calls | `device_org_key`, 4 buffers, 40 000 calls |
| single-column check `device_command (device_id) → device (id)` | 5 buffers, 40 000 calls | unchanged |
| shared buffers of the whole function | 1 380 197 | 1 340 171 |

Low-load runs (host one-minute load 4.5–9.3, recorded per run; every run under `nice -n 19`):

| Reissue alone (SQL as `paddock_worker`, statistics current; three alternated pairs) | goose 164 | goose 165 |
| --- | --- | --- |
| load 9.3 / 8.7 / 9.1 | 1.62 s, 1.67 s, 1.64 s | 1.56 s, 1.63 s, 1.65 s |

| Whole step `devices` through `app.Offboarding` (fakes for Valkey, OpenBao, Fleet, Authentik) | alpha.11 gate head (goose 160) | goose 164 | goose 165 |
| --- | --- | --- | --- |
| statistics current: time (load at start) | 3.20 s (6.9) | 2.14 s (8.4) | 2.40 s (7.1) |
| statistics current: `device` rows read in the step | 140 004 | 140 004 | 120 004 |
| statistics stale (20 000 one-device organizations analyzed, then the large one unanalyzed): time (load) | 20.4 s (4.5) | 17.3 s (7.3) | 1.83 s (4.9) |
| statistics stale: `device` rows read in the step | 201 730 125 | 201 730 125 | 1 720 041 |
| deletion request (uninstalls issued in the request), statistics stale | 16.0 s | 16.1 s | 1.14 s |

| Hand-over Valkey writes for 20 000 devices against a Valkey test container (load at start) | Valkey 9.1.3 | Valkey 9.2.0 |
| --- | --- | --- |
| today's loop, four sequential round trips per device | 3.61 s (5.7) | 3.87 s (5.8) |
| the same commands pipelined per page | 0.25 s | 0.29 s |

Earlier runs under shared load (one-minute load 13–57, other agents' suites) gave the same picture with larger
spread: step `devices` 4.0 s (164) / 4.3 s (165) at load 15–19 and 7.7 s / 5.2 s at load 50–56; step `database`
15.1 s / 15.8 s and 25.8 s / 22.5 s; with stale statistics step `database` of goose 164 was stopped after 529 s with
4 000 of 20 000 devices deleted, goose 165 finished in 49.6 s; the Valkey loop took 8.4–20.3 s (0.42–1.01 ms per
device, no version effect), pipelined 0.68–0.90 s. The load of each single Valkey run was not recorded; the series
spans one-minute load 13–57, and the slowest loop (1.01 ms per device) ran at load 43.

So the database part of the step costs about 2–3 s at 20 000 devices with or without the key tables, and the key
tables remove the quadratic behaviour of the stale-statistics case (amendment 4's purpose: 201 730 125 against
1 720 041 rows read). The rest of the gate's 99 s is outside PostgreSQL; the gate itself started at a one-minute load
of 21.5. Candidates are: OpenBao signs 40 000 commands (160 batch
calls), the hand-over writes Valkey with four sequential round trips per device (two `HSET cmd:`, `SET seq: NX`, one
`MULTI`/`DEL`/`HSET dk:`/`EXEC` pipeline), the cache sync reacts to 20 000 `device_cache` notifications, and the round
(45 s budget, 60 s interval) interleaves the small organization (3 yields of the step in alpha.11, 8 in this run).
Of these, only the Valkey loop was measured: 3.6–3.9 s at load 6 and 8.4–20.3 s under shared load (0.18 ms per device
at load 6, up to 1.01 ms at load 43), on a test container without AOF and ACL. That is the largest measured
contributor, but it explains at most about 20 s of the 65 s by which the step exceeds alpha.11's 34 s; the remaining
roughly 45 s and the step's other parts are unattributed. OpenBao, the cache sync and the round's interleaving were
not measured; the interleaving is a real candidate (in the same run the small organization's steps `sessions` 29 s,
`authentik` 17 s and `objects` 32 s shared the worker's rounds, and the step yielded 8 times against 3 in alpha.11).
Plan M17 amendment z removes the loop and makes the gate attribute every part of the step, including the remainder;
its OF3L budget is the absolute proof.

**The parent lookup at key deletion (PDK-1095's open question).** When step `database` deletes parent rows, their
keys are deleted by the statement trigger, and at commit PostgreSQL checks the deferred foreign key `<p> →
<p>_org_key` once per deleted key with `SELECT 1 FROM ONLY <p> x WHERE organization_id = $1 AND id = $2 FOR KEY SHARE
OF x`. Under stale statistics this lookup may take an index led by `organization_id` (184 buffers per check at 10 000
devices in PDK-1095's measurement; 10 000 devices in ten batches 14.5 s stale against 8.0 s analyzed). With the same
stale statistics the step `database` of goose 164 is far slower (the child lookups amendment 4 lists under "Not
covered"), and goose 165 finishes it in 49.6 s (both under shared load, see above).

### Options for the parent lookup at key deletion

- **a — Keep it (accept).** + No change to decisions 14 and 19; the check is the guarantee that a key cannot be
  removed while its parent exists (decision 19, third reason). + Cost is linear in the organization's rows per check
  only while statistics are stale, which decision 17 bounds to about a minute after a bulk load. − Up to about 2×
  slower step `database` in that window. **Chosen.**
- **b — Replace the foreign key `<p> → <p>_org_key` by triggers** (an `AFTER DELETE` trigger on the key table that
  refuses while the parent exists, an `UPDATE` guard on `organization_id`). − The trigger's parent lookup is the same
  query under the same statistics, so nothing is gained. − Changes decision 19's argument. Rejected.
- **c — `ANALYZE` (or `MAINTAIN` grant) before step `database`.** − Statistics measures were rejected by amendment 3
  option 3 and amendment 4; the worker would gain a maintenance privilege on organization tables. Rejected.

### Decision

21. **The key tables stay as decided; the parent lookup at key deletion is accepted.** Decisions 14 to 20 are
    unchanged. The step `devices` needs no database change (the measurement above). The step `database` keeps the
    deferred check; its cost is bound by the OF3L budget of plan M17 amendment z (step `database` at most 51 s for
    the 20 000-device organization, alpha.11: 42.1 s plus 20 %). A miss of that budget is a stop for the release
    and returns to the architect; it does not by itself reopen decision 19.

### Consequences

- + No change to the isolation model, the policies or the grants; nothing for main to countersign.
- + The OF3L regression is partly attributed: migration 00165 is excluded as the cause, and the sequential Valkey round
  trips are the largest measured contributor (3.6–20 s on a test container). The rest of the regression stays
  unattributed until plan M17 amendment z's per-page log, its per-step remainder and its binding budget (step
  `devices` at most 41 s, step `database` at most 51 s) settle it; the gate started at one-minute load 21.5.
- − Step `database` remains slower while a just bulk-loaded organization's statistics are stale (bounded by
  decision 17).
- Follow-up: plan M17 amendment z (PDK-1193).

## Amendment 2026-12-09 (7) — The regression test bounds tuples read, not wall-clock time (PDK-1243, PDK-1243a)

Status of this amendment: Accepted (architect, 2026-12-09; approved by main, decisions-alpha12 §27 point 1; alpha.12 blocker, §26). It restates the
proof of decision 5 (its time bound) and of decision 7. Decisions 1 to 4 and 6, the pool-mode test of decision 5 and
the `EXPLAIN` check of decision 5 stay as they are. Implemented by PDK-1243 (PR #789, merged), which this amendment
ratifies.

### Finding

Decision 5 bound each catastrophic query to 1 s of wall-clock time in the 70 000-device organization, and decision 7
bound the attention view to 1 s on an organization pool. On the shared development host the bound failed without a
regression (CountAttention 1.006 s and 2.305 s under load, decisions-alpha12 §22). It also failed to catch a real
regression: with the pool forced back to pgx's statement cache (the state before this ADR), CountAttention and
ListAttention read 1 120 000 tuples in 0.78 s and passed the 1 s bound. Elapsed time measures the host, not the plan.

Measured by PDK-1243 (70 000-device organization next to a 5-device one, every device with a status row, a bundle and
10 seen events; counts identical in every run, also at a one-minute load of 33):

| Query | per-execution plan (heap + index) | budget | plan cached in the small organization |
| --- | --- | --- | --- |
| CountAttention, ListAttention, ListAttentionConditionKeys | 490 030 + 70 028 = 560 058 | 700 000 | 1 120 000 (Count, List), 980 000 (ConditionKeys) |
| ListDevicesWithOutdatedSchema | 210 010 + 70 004 = 280 014 | 350 000 | ran into the 30 s deadline |
| ListConfigRolloutDevices | 140 000 + 140 000 = 280 000 | 350 000 | as cheap as the good plan in that run; caught by "no generic plan cached" |
| MaxDeviceEventSeenBefore, ListDeviceEventSeenAbove | 1 + 1 = 2 | 5 | 20 |

### Decision

22. **Proof of decision 5 (replaces "asserts a time bound: 1 s per query").** `TestOrganizationPoolPlansPerExecution`
    (`server/internal/platform/db/planning_test.go`) runs each catastrophic query six times in the small organization
    and then once in the 70 000-device organization on the same pooled connection, as decision 5 says. Each run is
    one `db.InOrgTx` transaction, the same transaction setup as `InOrg`. The proof consists of four checks:
    - **Tuple budget per query.** The test reads the transaction's own executor counters before and after the run in
      the large organization: heap tuples (`seq_tup_read + idx_tup_fetch` of `pg_stat_xact_user_tables`) plus index
      entries (`pg_stat_get_xact_tuples_returned` over `pg_stat_user_indexes`). The difference MUST NOT exceed the
      query's budget: 10 × the large organization's devices for the attention queries, 5 × for the device lists, half
      the events per device for the two event queries. The transaction first sets `SET LOCAL max_parallel_workers =
      0`: the counters belong to the leader backend only, and without workers a parallel plan keeps its shape while
      the leader reads every tuple itself, so the budget sees all of them. The counters depend only on the plan and
      the data, not on host load or on other sessions.
    - **Deadline as an abort.** Each run has a 30 s context deadline (`planDeadline`). It ends a plan that would run
      for minutes; it is not a cheapness bound, and elapsed time is only logged.
    - **No generic plan cached** (unchanged): after the runs, neither pool's connection holds a generic plan for a
      pgstore statement.
    - **Parameterless statement re-planned** (unchanged): a statement without parameters, run six times in the small
      organization, is planned for the large organization when it runs there (the `EXPLAIN` check of decision 5).
23. **Proof of decision 7 (replaces "stays under 1 s").** A subtest of the same test runs plain `EXPLAIN (FORMAT
    JSON)` of the attention view in the large organization on the organization pool's connection. The plan MUST NOT
    carry a `JIT` section. With `SET LOCAL jit = on` in the same transaction it MUST carry one: this positive control
    proves that the seed still exceeds PostgreSQL's JIT thresholds, so the check cannot pass vacuously. The pool-mode
    test of decision 5 keeps asserting `jit = off` on the organization pools and the default on the others.
24. **Rules for the budgets.** A budget is never raised to make a change pass, and the 1 s wall-clock bound is not
    reintroduced. A change that exceeds a budget stops and goes to the architect with the plan. A new query added to
    the test gets a budget from its measured per-execution plan plus at most 25 %, and that budget MUST lie below
    the tuples of the plan cached in the small organization (or that plan MUST run into the deadline).

### Known limitation

The tuple counters do not see work that never reaches a table or an index: in-memory rescans of a `Materialize`, CTE
or hash node, sorts, and pure CPU cost. A plan that is slow only for those reasons passes the budget. Two checks cover
it: the 30 s deadline aborts such a plan if it runs for long, and "no generic plan cached" catches the trap this ADR
exists for (a plan built in one organization reused in another) whatever the plan reads. A plan that costs more than
the old 1 s but less than 30 s only through in-memory rescans is not caught by this test; this is accepted, because
it is not the plan-reuse defect decision 5 guards against.

### Consequences

- + The test no longer fails on a loaded host without a regression, and catches a regression that finishes quickly.
- + The budgets document the expected read volume of each catastrophic query at 70 000 devices.
- − A change to a query, the view or the seed that adds reads per device needs a budget decision by the architect
  (decision 24); this is intended.
- The statement in `docs/operations/capacity.md` ("Query planning") that the test bounds each query to 1 s is
  corrected with this amendment.

## Amendment 2026-12-09 (8) — The attention view is planned without nested loops and reads each large table once (PDK-1283, PDK-1122e)

Status of this amendment: Accepted (architect, 2026-12-09; approved by main with the conditions below, decisions-alpha12 §27 points 3 to 5; alpha.12 blocker). It adds decisions
25 to 29. Decisions 1 to 24 stay; the planner setting of decision 25 is scoped to one function, like the two settings
of the deletion issue function (plan M17 amendment aa), and changes nothing on the pools. Implementation: PDK-1283,
after PDK-1122e has merged. The index of decision 27 is added by PDK-1122e (plan M5a amendment 2026-12-09 j).

### Finding

The attention view `attention_condition` (newest definition: migration 00191 of PDK-1122e) is read by six queries:
`ListAttention`, `CountAttention`, `ListAttentionDevices`, `CountAttentionDevices`, `ListAttentionConditionKeys`
(worker findings loop) and `OverviewAttention`. All of them are planned per execution (decision 1). Their plans are
bounded only while PostgreSQL's statistics know the organization.

Measured on a throwaway `postgres:18.7` container (the image of `deploy/compose/versions.env`, schema of PDK-1122e's
head 45a643db, never the devstack), autovacuum off. Seed as `planOrgs` plus plan M5a amendment i, I-5: per device a
status row, a bundle, an inventory reference and two passing inventory policy results; 3 silent and 3 binary-alerted
devices per organization of 70 000 devices; organizations of 5 and 2 000 devices next to them. Reads as `paddock_api`
in the organization, `jit = off`, `max_parallel_workers = 0`, heap tuples plus index entries of the transaction
(`tupleCount` of decision 22). States:
- **current**: `VACUUM ANALYZE` after the seed;
- **stale**: the organization of 70 000 devices was seeded after the last `ANALYZE` (the statistics know only the other
  organizations), then `VACUUM`;
- **none**: `pg_clear_relation_stats` and `pg_clear_attribute_stats` on every table (PostgreSQL 18), then `VACUUM`;
  the state of a never-analyzed database after a bulk load.

| Query, organization of 70 000 devices | current | stale | none |
| --- | --- | --- | --- |
| all six, view of 00191 | 716 113 (`CountAttention` 860 120) — over the budget of 700 000 | more than 10 s / 30 s / 60 s, aborted | more than 10 s, aborted |
| five of them (`ListAttention`, `CountAttention`, `CountAttentionDevices`, `ListAttentionConditionKeys`, `OverviewAttention`), this amendment | 420 039, 0.18–0.25 s | 420 039, 0.28–0.33 s | 420 030, 0.23–0.28 s |
| `ListAttentionDevices`, this amendment | 420 045 | 490 039 | 490 030 |
| this amendment in the 5-device organization | 52 | — | 52 |

The rows "this amendment" ran with the function of decision 25, the body of decision 26 and the index of decision 27,
each state at a one-minute host load of 9.6 to 10.2 (22 cores). In the stale state the organizations of 70 000 devices
already analyzed were neighbours of the measured one. Without decision 27 the same body read 1 260 024 tuples in the
stale state: the planner, estimating one row for the organization, took `inventory_policy_result_org_idx
(organization_id)` instead of the partial indexes for all three policy branches and read the organization's 140 000
results three times. The function's rows equal the view's rows, checked with `EXCEPT ALL` in both directions on an
organization with one device per kind (30 rows, 17 kinds, including a revocation request of a retired device).

Per branch of the 00191 view (each branch's `SELECT` alone, 10 s limit):
- **stale**: the five branches that join `device` and `device_status` (`presumed_lost`, `disk_not_compliant`,
  `login/sudo_apply_failed`, `config_behind`, `clock_drift`) run longer than 10 s. The planner estimates one row for
  an organization the statistics do not know, so every index led by `organization_id` costs as little as a key
  lookup: it builds a nested loop over the organization's devices whose inner side scans
  `device_status_disk_state_idx` by organization alone, with the device as a filter — 70 000 × 70 000 rows.
- **none**: `config_behind` runs longer than 10 s (its `LATERAL` bundle lookup takes `bundle_org_idx` per device);
  the others read 70 000 to 280 000 tuples.
- **current**: within the budget only by a small margin; the four `device_status` branches each read all status rows
  (72 005), `config_behind` 284 014, and `baseline_failed` 144 010, because it reads every inventory policy result of
  the organization to find the failing baseline ones (the PDK-1122e stop).

`SET enable_nestloop = off` alone (session-level, on the 00191 view) removes the quadratic shapes except the
`LATERAL` of `config_behind`, but every branch then hash-joins the organization's devices again: about 140 000 tuples
per branch, above the budget in every state.

### Options

- **A — Function-local `enable_nestloop = off` plus a view body that reads `device` and `device_status` once, without
  `LATERAL` or correlated subqueries.** + Every join is a hash join whatever the estimates; each large table is read
  once; the six queries keep their text. − A PL/pgSQL function between the queries and the view's SQL; filters of
  the queries no longer reach into the branches. **Chosen.**
- **B — `enable_nestloop = off` without restructuring.** − Measured above: over the budget, and `config_behind`
  stays unbounded. Rejected.
- **C — Statistics measures** (`ANALYZE` after a bulk load, `ALTER COLUMN organization_id SET STATISTICS 0` or an
  `n_distinct` override). − Amendment 3 option 3 rejected them for the same class; the worker has no maintenance
  right (amendment 6 option c); a statistics target of 0 on `organization_id` of every organization table would
  change every plan of every pool, far beyond the attention view. Rejected.
- **D — Indexes that contain the device as their second column.** − Rejected by amendment 3 for `device` and
  `device_status`: those indexes exist for their second column. Rejected.
- **E — A short `statement_timeout` for the attention queries.** − Fails the dashboard and the findings loop during
  the whole stale window instead of answering. Rejected.

### Decision

25. **The attention view is computed by one function.** Migration (PDK-1283, number at merge) creates:

    ```sql
    CREATE FUNCTION paddock_attention_conditions()
      RETURNS TABLE (kind text, device_id uuid, hostname text, since timestamptz, detail text, id text)
      LANGUAGE plpgsql STABLE SECURITY INVOKER
      SET search_path = pg_catalog, public, pg_temp
      SET enable_nestloop = off
    AS $fn$
    BEGIN
      RETURN QUERY EXECUTE '<the view body of decision 26, as one constant string>';
    END $fn$;
    REVOKE ALL ON FUNCTION paddock_attention_conditions() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION paddock_attention_conditions() TO paddock_api, paddock_worker;
    CREATE OR REPLACE VIEW attention_condition WITH (security_invoker = true) AS
      SELECT kind, device_id, hostname, since, detail, id FROM paddock_attention_conditions();
    ```

    - `SECURITY INVOKER`: the caller's role and its row-level security apply, as with the view today.
    - `RETURN QUERY EXECUTE`: the statement is planned at every call, in the caller's organization (decision 1). A
      static statement without parameters in PL/pgSQL would keep one plan per connection, the trap decision 1
      closes.
    - `enable_nestloop = off` acts only while the function runs. In PostgreSQL 18 a disabled node is counted, not
      forbidden: a nested loop remains only where no other join exists (the cross joins with the one-row release key
      and with the two login areas), and those loop over one row or two values.
    - The view keeps its name, columns, `security_invoker` and grants; the six queries are not changed.
    - `proconfig` of the function is exactly `search_path=pg_catalog, public, pg_temp` and `enable_nestloop=off`.
26. **Shape of the view body.** The body is the newest view definition with these changes and no others:
    - It starts with `WITH d AS MATERIALIZED (SELECT <the device columns the branches use> FROM device), s AS
      MATERIALIZED (SELECT <the status columns the branches use, health -> 'disk' ->> 'state' AS disk_state> FROM
      device_status)`. `d` holds every device of the organization, in every state; each branch keeps its own state
      condition unchanged (the revocation branch has none and lists requests of devices in any state).
    - Every branch reads `d` instead of `device` and `s` instead of `device_status`.
    - `config_behind` joins `(SELECT DISTINCT ON (device_id) device_id, version, created_at FROM bundle ORDER BY
      device_id, version DESC) b ON b.device_id = d.id` instead of the `LATERAL` subquery.
    - `disk_conversion_failed` reads `(SELECT DISTINCT ON (device_id) id, device_id, phase, phase_at, failure_stage,
      failure_reason FROM device_disk_conversion ORDER BY device_id, (phase IN ('requested','prepared','encrypting'))
      DESC, phase_at DESC, id DESC) c` with `c.phase = 'failed'` instead of the correlated subquery; that is the same
      row (the device's first conversion in that order, and only if it failed).
    - The body contains no `LATERAL` and no subquery that refers to an outer column.
    - A new branch follows the same rules: it reads `d` and `s`, joins by device, contains no `LATERAL` or correlated
      subquery, and reads a condition table whose rows are rare through a partial index led by `organization_id`.
27. **No index led by `organization_id` alone on `inventory_policy_result`.** `inventory_policy_result_org_idx
    (organization_id)` is replaced by `inventory_policy_result_org_passing_idx (organization_id, passing)`, built
    concurrently before the old one is dropped concurrently. Every attention branch on that table filters `NOT
    passing`, so whichever index the planner takes, it reads only the organization's failing results; the deletion's
    lookups by organization (plan M17 amendment q point 1) use the prefix. With statistics a partial index is
    preferred; without them an organization-only index looks as cheap and wins (measured above). PDK-1122e makes the
    change in its index migration, because its seed exposes the cost (plan M5a amendment j); PDK-1283 relies on it.
    The new index is created concurrently in its own migration, and an EXPLAIN test (or plan assertion) shows that the
    deletion and offboarding lookups by organization still use its prefix (main, decisions-alpha12 §27 point 2; plan M5a
    amendment j).
28. **Proof.** A new test in `server/internal/platform/db` runs the six queries once each on the organization pool in
    the organization of `planLargeDevices` devices, with the seed of `planOrgs` (including M5a amendment i, I-5), in
    the states stale, none and current as defined above, in this order, and asserts the attention budget of decision
    22 (10 × `planLargeDevices` tuples) for each query in each state, with `max_parallel_workers = 0` and the
    `planDeadline` abort. It also asserts `proconfig` of decision 25. `TestOrganizationPoolPlansPerExecution` stays as
    it is.
29. **Rules.** The budget is not raised. A change of the attention body that breaks decision 26 or the test of
    decision 28 stops and goes to the architect.

### Consequences

- + The attention page, its counts, the overview and the findings loop answer in about half a second at 70 000
  devices even before PostgreSQL has statistics of a new organization; at the measured size they read about 6 tuples
  per device instead of 8 to 12.
- + The PDK-1122e seed fits the budget without raising it (decision 27).
- − Rare-condition tables that are not rare in a given organization (`device_command` behind `uninstall_pending`
  during an organization's deletion, `vulnerability_finding` behind `patch_sla_breached`) are read once per call by a
  hash join; that is linear in their rows of the organization, not quadratic. The seed has none of them; the risk is
  named in plan M5a amendment j.
- − Filters of `ListAttention` and `CountAttention` (`q`, `kinds`) no longer skip branches; every call computes the
  whole view. The measurement above already includes that.
- − `TestAttentionDevicesGenericPlan` (PDK-094) asserts that `device_alert` is scanned by exactly one plan node of
  `ListAttentionDevices`. Behind a function scan no table node is visible; PDK-1283 restates that test as condition 6
  below requires: a tuple budget per organization call plus a check that a foreign organization's rows are never read
  or returned. The property it guarded (the filters stay outside the view's computation) now holds by construction of
  the function boundary.
- Follow-up: `docs/operations/capacity.md` ("Query planning") names the function and its setting.

### Conditions of acceptance (2026-12-09)

1. `paddock_attention_conditions()` stays `SECURITY INVOKER`, so row-level security applies to the caller.
2. An isolation test shows that the function and the view return only rows of the caller's organization and fail
   closed without organization context.
3. `REVOKE EXECUTE … FROM PUBLIC`; `GRANT EXECUTE` only to `paddock_api` and `paddock_worker`.
4. `RETURN QUERY EXECUTE` runs a constant query string; values reach it only through `USING`, never by concatenation.
5. A test asserts the function's `proconfig`.
6. `TestAttentionDevicesGenericPlan` is restated, not dropped: it asserts the same property in another form, a tuple
   budget per organization call plus a check that a foreign organization's rows are never read or returned.
7. The branches `uninstall_pending` (`device_command`) and `patch_sla_breached` (`vulnerability_finding`) are seeded
   and measured before PDK-1283 merges: their rows become part of the seed of the decision 28 test, so the tuple budget
   covers them on every run, not only in a one-time measurement.
8. A branch added to the view before PDK-1283 is implemented (for example `reboot_overdue`, PDK-1168) moves into the
   function body and is covered by the same equality test.

## Amendment 2026-12-10 (8a) — The page of `ListAttentionDevices` reads `device` and `device_status` by key lookup; the rare-branch wording of decision 26 (PDK-1283 stop)

Status of this amendment: Accepted (architect, 2026-12-10). It adds decisions 30 and 31 and corrects the wording of
decision 26. Decisions 1 to 29 stay; no function privilege, `search_path`, setting or row-level-security rule changes.
Implementation: PDK-1283.

### Finding

PDK-1283's implementation measured the function of decisions 25 to 27 with the seed of decision 28 (12 attention
devices in the organization of 70 000). Five of the six queries read 420 041 tuples (stale), 420 039 (none) and 210 055
(current), all inside the budget. `ListAttentionDevices` read 1 301 406 tuples in the stale state (none 420 090,
current 210 107). Cause: the function is bounded, but the final statement of that query runs outside it, where
`enable_nestloop` is on. It joins the `page` CTE (12 devices) to `device d` and `device_status s`. For an
organization the statistics do not know, the planner estimates one page row and takes a Nested Loop Left Join that
materializes the 70 000 devices of the organization per page row (`device_org_state_idx`, loops=12) and scans
`device_status_disk_state_idx` by organization alone (loops=12). Cost: page rows × organization devices, quadratic in
the page size (at most 50). The measurement of amendment (8) (490 039) had 6 attention devices and large analyzed
neighbours; it did not expose this.

### Options

- **A — Scalar subqueries by key in the select list** (`(SELECT d.state FROM device d WHERE d.id = p.device_id)`).
  + A subplan is executed per page row by primary-key lookup; the planner has no join order or join method to
  choose, so no estimate can turn it into a scan of the organization. At most `page_size` (50) rows × 3 lookups.
  Row-level security applies to the subselects as to any read. No new setting. − The query text of one query changes.
  **Chosen.**
- **B — Return `state`, `os_release`, `last_contact_at` from the function and the view.** + The final join
  disappears. − Changes the view's column contract and the function's signature that decision 25 and the test of
  decision 28 fix; the other five queries and the worker would carry three more columns through every branch.
  Rejected.
- **C — A second function-local setting or `SET LOCAL enable_nestloop = off` in the query.** − The query would need
  a setting at statement level that no other pool query uses, or a second PL/pgSQL wrapper around the final join; both
  add surface for a problem a key lookup does not have. Rejected.
- **D — `LEFT JOIN LATERAL (… WHERE d.id = p.device_id)`.** − The planner flattens a simple lateral subquery back
  into the join; the shape is not guaranteed. Rejected.

### Decision

30. **`ListAttentionDevices` final statement.** In `server/internal/adapters/postgres/queries/attention.sql` only the
    last `SELECT` of `ListAttentionDevices` changes (the `WITH` chain `ranked`, `grouped`, `page` stays verbatim):

    ```sql
    SELECT p.device_id, p.hostname, p.severity, p.since, p.conditions,
           (SELECT d.state FROM device d WHERE d.id = p.device_id) AS state,
           (SELECT d.os_release FROM device d WHERE d.id = p.device_id) AS os_release,
           (SELECT s.last_contact_at FROM device_status s WHERE s.device_id = p.device_id) AS last_contact_at
    FROM page p
    ORDER BY <the existing ORDER BY, unchanged>;
    ```

    - The result is unchanged: every page device exists in `device` (the conditions are computed from it; the
      revocation branch lists requests of retired devices, which are still rows of `device`), and a missing status row
      stays NULL as with the former `LEFT JOIN`.
    - The Go row type and the response of the admin API DO NOT change. If sqlc generates a different Go type for
      `state` (a scalar subquery is nullable to sqlc), the type is restored in the query by sqlc's own mechanism or
      by the adapter's mapping; the handler, the use case and `api/openapi/admin.yaml` stay untouched.
    - The statement that "the six queries' SQL is unchanged" in PDK-1283 is lifted for this one statement and for
      nothing else (decision 29 applies to the other five).
31. **Wording of decision 26 corrected.** The sentences "contains no `LATERAL` and no subquery that refers to an outer
    column" and "contains no `LATERAL` or correlated subquery" are replaced by: the two rewrites of decision 26
    (`config_behind`, `disk_conversion_failed`) are the only ones required; the existing correlated or lateral forms of
    `reboot_overdue` (correlated deadline lookup), `patch_sla_breached` (`LATERAL` on a constant `CASE`) and
    `agent_rollback_pending` (`NOT EXISTS`) stay verbatim because they probe tables whose rows are rare and the
    decision 28 test seeds those rows and holds them to the budget. A NEW branch SHOULD follow the shape rules of
    decision 26; one that needs a correlated form is allowed only when its table is rare, it is seeded in the decision
    28 test and the budget holds; otherwise it goes to the architect. The stop condition "a branch cannot be expressed
    without `LATERAL` or a correlated subquery" of PDK-1283 applies only to `config_behind` and
    `disk_conversion_failed`.

### Consequences

- + `ListAttentionDevices` reads a constant number of rows beyond the function: at most 150 key lookups per call,
  independent of statistics and of the organization's size. The expected total is the function's cost plus the page,
  in the range of the other five queries (420 000 stale), inside the budget.
- + The budget of decision 28 (10 × `planLargeDevices`) is not raised; the seed is not reduced (12 attention
  devices stay).
- − Three subplans instead of one join in one query; at 50 rows this is negligible.
- Test: `TestAttentionPlansBoundedInEveryStatisticsState` stays as specified, in particular `ListAttentionDevices` in
  state stale with `-severity`, 50; it MUST pass at the unchanged bound. Result equality with state (c) covers the
  unchanged output.

## Amendment 2026-12-10 (8b) — The function also returns the device columns of the attention page; decision 30 of (8a) is replaced (PDK-1283 second stop)

Status of this amendment: Accepted (architect, 2026-12-10). It REPLACES decision 30 of amendment (8a); decision 31 of
(8a) stays. Decisions 1 to 29 stay, except where decision 32 below extends the column list of decision 25. No change to
privileges, `SECURITY INVOKER`, `search_path`, the settings of the function or row-level security.

### Finding

Implementation measured (8a) decision 30 and it failed: `ListAttentionDevices` read 5 460 113 tuples in state stale.
The scalar subqueries are not primary-key lookups. For an organization the statistics do not know, the planner
estimates one row, and `device_org_state_idx` / `device_status_disk_state_idx` (index condition: the row-level-security
qualification `organization_id = current_setting('paddock.org_id')::uuid`) cost 0.30 against 0.42 for `device_pkey`;
`id = p.device_id` then runs as a filter over the organization's 70 000 rows, once per page row. The architect
re-measured two more candidates in the implementer's worktree (state stale, tuples = heap + index entries):
- the same subqueries with `organization_id = current_setting('paddock.org_id')::uuid` added so both columns of the
  unique index are bound: 5 460 113 became 2 730 113 (stale), still over the budget; the planner still takes the
  organization-only index;
- a second function `paddock_attention_device_rows(uuid[])` with `enable_nestloop = off`, called from the query:
  700 048 in state stale — 48 over the budget (it reads `device` and `device_status` a second time, 140 000 tuples
  each by the organization index), and a new function with its own grant.
The cause is structural: any read of `device` or `device_status` outside the attention function is planned on the
estimate "one row" and costs a second pass over the organization.

### Options

- **A — The function returns the device columns itself.** The body wraps its `UNION ALL` in a CTE `u` and ends with `SELECT
  u.kind, u.device_id, u.hostname, u.since, u.detail, u.id, d.state, d.os_release, s.last_contact_at FROM u JOIN d ON
  d.id = u.device_id LEFT JOIN s ON s.device_id = u.device_id`. `d` and `s` are the materialized CTEs the body
  already has, so the join reads no table again (only CTE scans) and, with `enable_nestloop = off`, is a hash join.
  + No extra tuples in any state; no new function, grant, setting or pool change; the query's final statement has no
  join to `device`. − The function's and the view's column list grows by three columns; the other five queries carry
  them through one more hash join over the condition rows. **Chosen.**
- **B — A second function for the page lookup.** Measured: 700 048, over the budget; a second grant surface. Rejected.
- **C — Scalar subqueries, with or without the organization bound.** Measured above, 5 460 113 and 2 730 113. Rejected.
- **D — A statement-level `SET LOCAL enable_nestloop = off` in the adapter.** − A planner setting set from Go on one
  statement; decision 25's point is that no such setting exists outside the function. Rejected.

### Decision

32. **Columns of the function and the view.** `paddock_attention_conditions()` returns
    `TABLE (kind text, device_id uuid, hostname text, since timestamptz, detail text, id text, device_state text,
    os_release jsonb, last_contact_at timestamptz)`; the three new columns are `device.state`, `device.os_release` and
    `device_status.last_contact_at` of the condition's device (`NULL` without a status row). The body is decision 26's
    body with its `UNION ALL` moved into `u AS (...)` after `s`, the CTE `d` additionally selecting `os_release`, and the
    final `SELECT` above. The inner join to `d` loses no row: every condition's device is a row of `d` (that holds for
    the revocation branch too: requests of retired devices are rows of `device`). The view `attention_condition` lists
    nine columns: the six existing ones as before and `device_state`, `os_release`, `last_contact_at`, each with a
    cast and the column alias list of the implementation (`::text`, `::jsonb`, `::timestamptz`).
33. **`ListAttentionDevices`.** `ranked` selects `c.device_state, c.os_release, c.last_contact_at`; `grouped` selects them
    and groups by them (`GROUP BY r.device_id, r.hostname, r.device_state, r.os_release, r.last_contact_at`; they are
    one value per device); `page` selects them; the final statement is `SELECT p.device_id, p.hostname, p.severity,
    p.since, p.conditions, p.device_state AS state, p.os_release, p.last_contact_at FROM page p ORDER BY <unchanged>`.
    There is no join to `device` or `device_status` in the query. The result is the same rows and values as before. The
    Go row type of `ListAttentionDevicesRow` MUST keep `LastContactAt *time.Time`: the cast in the view makes sqlc
    generate `time.Time`, so the implementer restores the pointer type with sqlc's own mechanism (a column override
    for that field or `sqlc.narg`-style nullability) and the handler, use case and API stay untouched; if that needs
    an edit outside `server/internal/adapters/postgres/`, stop.
    The other five queries are unchanged.

### Measurement (architect, implementer's worktree, then reverted)

`TestAttentionPlansBoundedInEveryStatisticsState` unchanged (bound 700 000, seed unchanged), decisions 32 and 33
applied, heap + index entries per query:

| query | stale | none | current |
| --- | --- | --- | --- |
| ListAttention | 420 042 | 420 039 | 210 055 |
| CountAttention | 420 041 | 420 039 | 210 055 |
| ListAttentionDevices | 420 041 | 420 039 | 210 055 |
| CountAttentionDevices | 420 041 | 420 039 | 210 055 |
| ListAttentionConditionKeys | 420 041 | 420 039 | 210 055 |
| OverviewAttention | 420 041 | 420 039 | 210 055 |

The test passed (results in states stale and none equal state current, 51 s). The rise of the five other queries in state
none to 560 036 that the implementer saw with the earlier view was not reproduced: all six are at 420 039 here.

### Consequences

- + All six queries read the same number of tuples in a state, at half the budget or less; the cost no longer depends
  on the page size or on the estimate for the page.
- − The function carries three more columns through the other queries' condition rows (width, not tuples).
- Tests: `TestAttentionPlansBoundedInEveryStatisticsState` stays as specified; `TestAttentionFunctionMatchesBranches`
  (AC4) also asserts the three new columns for each kind. The (8a) "Test" paragraph for decision 30 lapses. Decision 29
  applies to the new column list.

## Amendment 2026-12-10 (8c) — The JIT test plans the function's statement; the sqlc override by column name is accepted (PDK-1283 third stop)

Status of this amendment: Accepted (architect, 2026-12-10). It adds decisions 34 and 35 and restates one existing test
as condition 6 of amendment (8) allows. No change to privileges, settings or row-level security.

### Decision

34. **`TestOrganizationPoolPlansPerExecution/attention view not JIT-compiled` is restated, not dropped.** The view is
    now a Function Scan with the default estimate of 1000 rows; JIT acts on the statement the function executes, so the
    old check ("with `jit = on` the view is JIT-compiled because the seed exceeds the thresholds") cannot hold: with the
    bounded plan the seed's estimated cost is below `jit_above_cost` (the property that the plans are cheap is the
    point of amendment 8). The restated test (1) reads the constant statement from `pg_proc.prosrc` of the function
    (between `EXECUTE $q$` and the last `$q$`), (2) plans it with `EXPLAIN (FORMAT JSON)` in the large organization on
    the organization pool, with `enable_nestloop = off` (the function's setting) and `jit_above_cost = 0` so every plan
    qualifies for JIT, and asserts no `JIT` key under the pool's settings, and (3) asserts that after `SET LOCAL jit =
    on` the same plan has a `JIT` key, so the check can see JIT at all. It is stricter than before: the pool's `jit =
    off` alone must prevent JIT on a plan for which every threshold is 0, independent of the seed's size. Proven by
    running the `db` package test against the implementation: PASS. Exact subtest, replacing the old one in
    `server/internal/platform/db/planning_test.go` (the file already imports `strings`):

    ```go
    t.Run("attention view not JIT-compiled", func(t *testing.T) {
    	const open, closing = "EXECUTE $q$", "$q$"
    	statement := func(tx pgx.Tx) string {
    		var source string
    		if err := tx.QueryRow(ctx, "SELECT prosrc FROM pg_proc WHERE proname = 'paddock_attention_conditions'").Scan(&source); err != nil {
    			t.Fatalf("read the attention function: %v", err)
    		}
    		start := strings.Index(source, open)
    		end := strings.LastIndex(source, closing)
    		if start < 0 || end <= start+len(open) {
    			t.Fatalf("the attention function has no constant EXECUTE $q$ ... $q$ statement:\n%s", source)
    		}
    		return source[start+len(open) : end]
    	}
    	jitted := func(tx pgx.Tx) bool {
    		for _, setting := range []string{"enable_nestloop = off", "jit_above_cost = 0"} {
    			if _, err := tx.Exec(ctx, "SET LOCAL "+setting); err != nil {
    				t.Fatalf("set %s: %v", setting, err)
    			}
    		}
    		var raw []byte
    		if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+statement(tx)).Scan(&raw); err != nil {
    			t.Fatalf("EXPLAIN the attention function's statement: %v", err)
    		}
    		var plan []map[string]json.RawMessage
    		if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
    			t.Fatalf("EXPLAIN the attention function's statement: %s %v", raw, err)
    		}
    		_, ok := plan[0]["JIT"]
    		return ok
    	}
    	err := db.InOrgTx(pool, orgCtx(large), func(tx pgx.Tx) error {
    		if jitted(tx) {
    			t.Errorf("the organization pool JIT-compiles the attention function's statement in the large organization")
    		}
    		// The thresholds are 0 above, so every plan qualifies; without this the check would also pass if the plan
    		// could not be JIT-compiled at all, which proves nothing.
    		if _, err := tx.Exec(ctx, "SET LOCAL jit = on"); err != nil {
    			return err
    		}
    		if !jitted(tx) {
    			t.Errorf("with jit = on and jit_above_cost = 0 the attention function's statement is not JIT-compiled: the check cannot see JIT")
    		}
    		return nil
    	})
    	if err != nil {
    		t.Fatal(err)
    	}
    })
    ```

    Rejected: `auto_explain` (needs superuser and writes to the server log, which a test cannot read) and `pg_stat_database`
    JIT counters (flushed with delay, flaky).
    `ROWS n` on the function is NOT set: it changes only the outer plans' estimate, which the six queries' plans
    already handle, and any fixed n is wrong for some organization size (a small organization would get hash joins
    sized for n; a large one still not for its real size); the bound comes from the function-local setting, not from
    an estimate.
35. **sqlc override by column name accepted.** `server/sqlc.yaml` gets `column: "*.last_contact_at"` with `go_type:
    time.Time, pointer: true`. `last_contact_at` exists in one table (`device_status`, nullable) and as an output
    column of the attention function; a cast in the view types it NOT NULL for sqlc and a column-specific override is
    lost through the CTEs of `ListAttentionDevices`. The override is correct for every current use. A future NOT
    NULL column with that name would generate a pointer type and fail to compile where used, which is a visible
    failure, and `make gen` without diff is a gate. Alternatives (a `NULLIF` trick to make sqlc infer nullability, or
    mapping in the adapter) are less direct and equally global in effect. The yaml comment of the implementation stays.
