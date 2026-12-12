# Implementierungsplan: M4c.2 — Time-ticket ladder: issuance stalls do not count as silence

Status: Ready for implementation · 2026-12-09, **revised 2026-12-09** (design review 1 and the maintainer's decisions),
**revised 2026-12-09, pass 3** (design review 2 and the maintainer's decisions), **revised 2026-12-09, pass 4**
(design review 3 and the maintainer's decisions) · Author: architect
Basis: ADR 0065 (Accepted, revised 2026-12-09), ADR 0051 amendment 2026-12-09 (revised), architecture §12.6
amendment 2026-12-09 (revised), plan M4c decisions 14–17. Tickets: PDK-1328a (server), PDK-1328b (alert, runbook and
operator documentation), PDK-1328c (VM gate); follow-up stub PDK-1329 (rotation work outside this plan). Release:
0.1.0-alpha.12. The two-person rule does **not** apply: nothing in `agent/` changes (see §3 decision 1 and §11).

**Revision markers.** Every section or item changed by the revision carries **[Revised 2026-12-09]**; every new one
carries **[New 2026-12-09]**. Unmarked text is unchanged from the first version. Summary of the revision: rungs sealed
at rest with an automatically generated secret (decisions 14–17), 14-day horizon (decision 3), sign-then-swap
rebuilds for both key rotations (decisions 6, 21), immediate deletion on switch-off (decision 18), ladder and metadata
expiry (decision 19), worker reads metadata only (decisions 9, 11, 20), gateway clock guard (decision 7), added tests
(§8).

**[Revised 2026-12-09, pass 3]** Items changed or added in pass 3 carry this marker. Summary: rung spacing per
organization and the deferral bound (decisions 3, 23, 24), slot copies so the gateway needs no per-organization
knowledge (decisions 2, 7), write-then-recheck on switch-off instead of a time budget (decisions 6, 18), deletion and
pruning while OpenBao is sealed (decision 6), `read` errors alerted, `paddock_time_ticket_ladder_enabled` and
`PaddockTimeTicketLadderDisabled`, no-ladder organizations excluded from the ladder alerts (§6.4, §6.5), recovery
rounds formula, idempotent ladder-key rotation, Transit runbook order (§7 steps 15, 16), start-up log reason
(decision 15).

**[Revised 2026-12-09, pass 4]** Items changed or added in pass 4 carry this marker. Summary: organization horizon
`H_org = min(H, 7·S)`, so at most 8 distinct rungs per ladder and a deferral of at most 8 periods in steady state (up to 16 for one round
during a settings change or key rotation with several compiler replicas) (decisions 3, 6, 23,
24); `PaddockTimeTicketLadderShort` on the ratio gauge `paddock_time_ticket_ladder_min_remaining_ratio` (§6.4, §6.5);
VM gate R6b timing (§8); TT1/TT2 wait for a complete ladder (§8); a failed re-read after a write deletes the ladder
(decision 6.6); replica race noted (decision 6); token-counting rotation guard (§7 step 15); all fixed numbers
updated.

**Terms (pass 3).** *Slot*: a multiple of the fixed **slot grid** `G` (`TicketLadder.Grid`: 6 h; development 1 min)
in Unix seconds; the ladder's numeric field names are slots. *Rung*: a pre-signed time ticket; its `issued_at` is a
multiple of the organization's **rung spacing** `S` (decision 23). *Slot value*: the sealed copy of the rung due at
that slot (`issued_at = ⌊slot / S⌋ · S`). *Horizon* `H`: 14 days (development 60 min). `P`, `W`, `u`: period, largest
warning lead time (0 without warnings) and switch-day length (24 h; development 1 min). **[Revised 2026-12-09,
pass 4]** *Organization horizon* `H_org = min(H, 7·S)`: how far an organization's ladder reaches (decision 23).

## 1. Goal [Revised 2026-12-09, pass 4]

A stall in time-ticket issuance (OpenBao sealed, compiler role stopped, Transit failing) could be counted as silence
by the dead man's switch. After this plan, a device that keeps checking in does not lock because of such a stall
shorter than `H_org − S + P` (**[Revised 2026-12-09, pass 4]** at least 3 days plus the period; 19 days for period
7 with warning 3, 37 days at the default settings, 10 days for period 7 with warning 6), a device that does not reach
Paddock still locks after the period, up to a bounded residual of `⌈H_org / S⌉ + 1` periods, at most 8 in steady state (up to 16 for one round during a
settings change or key rotation with several compiler replicas; plus one pre-existing period of the regular ticket), for someone
who could read the stored ladder and also interpose on its connection (decision 24), the stored pre-signed tickets
are sealed at rest, and the platform operator is alerted within 35 minutes of a stall.

## 2. Context

- **Switch on the device** (`agent/internal/agent/dms.go`): `acceptTicket` verifies the check-in's `time_ticket` with
  `pkg/timeticket.Verify` against `bundle.Keys.TimeTicket` and resets the counter only if `issued_at` is newer than
  `dms.json`'s `ticket_at`. It has no upper bound on `issued_at`. `tickDMS` counts `CLOCK_BOOTTIME` uptime and hands
  the self-lock token to `paddock-revoke execute --elapsed-seconds N` when `elapsed ≥ period`. `paddock-revoke`
  (`agent/internal/revoke/revoke.go` `SelfLock`) checks only the token and `elapsed`. `Cycle` handles the bundle
  before the ticket. **None of this changes.**
- **Issuance** (`server/internal/compiler/tickets.go`): `RunTimeTickets` calls `IssueTimeTickets` every
  `timeticket.Interval` (10 min; development 30 s, `server/cmd/paddock-server/compiler.go`); one Transit batch
  (`signer.SignBatch(ctx, "time-ticket", pae)`) for all organizations; `cache.PutTimeTicket` → Valkey `tt:<org>`
  (string). Errors are logged and retried. Several compiler replicas each run this loop (no leader lock).
- **State changes** (`server/internal/compiler/consumer.go`, `compiler.go`): `Handle` debounces a partition for
  `Debounce = 2 * time.Second` (at most `MaxWait = 10 * time.Second`) and calls `Compile` → `compileOrg(ctx, org,
  events)`, whose first Transit call is `c.keys(ctx)` in `compileOrgOnce`. `app.DMS.Update` emits
  `rec.StateChanged(statechange.ScopeOrg, org)` on every change of the switch (not the priority lane).
- **Serving** (`server/internal/transport/http/device/handlers.go` `checkin`): `g.d.Cache.TimeTicket(ctx, org)` →
  `out.TimeTicket` for active, quarantined and outside-window devices; none for offboarded devices.
- **Valkey ACLs** (`deploy/compose/valkey/users.acl.tmpl`, tests `server/internal/platform/valkey/acl_test.go`):
  compiler `~bp:* ~tt:* … +set +del +multi +exec +hset +hgetall`; gateway `%R~tt:*` with `+get … +hgetall +hexists`
  (no `+hget`, no `+time`); worker only `(%W~bp:* %W~tt:* -@all +del)` on `tt:*`.
- **Organization deletion** (`server/internal/devicecache/offboarding.go` `DeleteOrganization`): deletes `tt:<org>`
  in the delete-only group.
- **Worker** (`server/internal/worker/`): `opsprobe.go` exports OpenBao and TLS gauges; `metrics.go`
  `RegisterMetrics` registers worker-only metrics; `dms.go` runs the presumed-self-locked round. Wiring in
  `server/cmd/paddock-server/worker.go` (`rounds`).
- **DMS settings**: `server/internal/app/dms.go` (`currentDMS`, `MarkSilent`), compiler `loadDMS(ctx, q)` in
  `tickets.go` (the `enabled` written into bundles). Production period 7–365 days; development minimum 1 day, and
  development agents count a day as one minute (`dmsDay`).
- **Secrets [New 2026-12-09]**: files in `deploy/compose/.secrets/` (development) or the bundle directory's
  `.secrets/` (production), created by `deploy/compose/scripts/gen-dev-secrets.sh` (`make dev-secrets`, also run by
  `make up`) and `deploy/compose/scripts/gen-prod-secrets.sh` (`./paddock secrets`, also the step `secrets` of
  `./paddock upgrade` in `deploy/compose/scripts/upgrade.sh`). Both define `rand()` (32 random bytes, base64url without
  padding, 43 characters) and `secret <name> [value]` (writes only a missing or empty file, mode 0644 inside the 0700
  directory, prints `created .secrets/<name>`). Compose mounts them as top-level `secrets:` entries
  (`name: { file: ./.secrets/name }`) under `/run/secrets/<name>`. Go roles read them with `config.Loader.SecretFile`
  (fails the role) or `OptionalSecretFile` (returns `ok=false`, precedent: the offboarding credentials in
  `server/cmd/paddock-server/worker.go`). `./paddock upgrade-check` lists a file the generator will create as INFO
  (`uc_item_secrets`). Regression test of the generators on an earlier installation:
  `deploy/compose/scripts/gen-secrets-upgrade_test.sh` (part of `make test`). The CI upgrade job from the previous
  release (`deploy/bundle/ci/upgrade.sh`, `upgraded_probes`; job `upgrade` in `.github/workflows/ci.yml`) installs the
  newest `v*` tag (0.1.0-alpha.11 for this release) and upgrades it to the tree.
- **Backups [New 2026-12-09]**: `.secrets/` is not in the backup set; operators keep a copy of it
  (`docs/operations/install.md` §11 step 5, `docs/operations/restore.md` checklist item 3). Valkey is not backed up
  (`docs/operations/backup.md`, table *What is backed up*).
- **Gates**: VM gate R6 `TestDeadMansSwitchGate` in `test/system/revoke_test.go` (development builds, `dmsPeriod = 8`
  minutes, `blockStack`, `dmsState`, `issue`, `target.slots`, `compose(t, …)` from `test/system/localadmin_test.go`);
  disruptive acceptance gates run with `PADDOCK_ACCEPTANCE_DISRUPTIVE=1` in the CI job `acceptance-e2e`
  (`.github/workflows/ci.yml`, step *Disruptive acceptance gates*); OpenBao helpers in
  `test/acceptance/auto_unseal_test.go` (`getAutoUnseal`, `restoreAutoUnseal`, `restartOpenBao`,
  `unsealDevelopment`, `waitAutoUnseal`); Valkey from acceptance with `valkeyCLI(t, "acceptance", args)`
  (`test/acceptance/admin_commands_test.go`).
- **[Revised 2026-12-09, pass 3] DMS settings** (`server/internal/domain/revocation/dms.go`): `DefaultPeriodDays =
  30`, `DefaultWarnDays = []int{3, 1}`, `MinPeriodDays = 7`, `DevMinPeriodDays = 1`, `MaxPeriodDays = 365`,
  `MaxWarnDays = 5`; `ValidateDMS` allows distinct warning days from 1 to period − 1 (none is allowed). The agent warns
  when its count reaches `P − w` for each warning day `w` (`agent/internal/agent/dms.go` `tickDMS`).
- **[Revised 2026-12-09, pass 3] Secret files**: `config.Loader.OptionalSecretFile(name) (string, bool)`
  (`server/internal/config/config.go`) returns `ok=false` for unset, unreadable and empty alike. Package metrics of
  roles use `promauto` (`server/internal/compiler/prune.go`, `server/internal/unsealer/unsealer.go`); Prometheus adds
  the label `role` (`paddock-gateway`, `paddock-compiler`, `paddock-worker`).
- **[Revised 2026-12-09, pass 3] Compiler batching** (`server/internal/compiler/consumer.go` `collect`): a batch closes
  `MaxWait` (10 s) after its first delivery or at `Prefetch`, with no quiet period after the last delivery, so a state
  change can reach `compileOrg` milliseconds after its commit. No ordering argument may rely on the debounce.
- **ADR 0065 is Accepted** (2026-12-09).

## 3. Binding decisions

1. The agent (`agent/**`), `paddock-revoke` (`agent/internal/revoke/**`, `agent/cmd/paddock-revoke/**`), `pkg/**`,
   the device protocol (`api/openapi/device.yaml`, `pkg/protocol`) and the bundle format **MUST NOT** change. Reason:
   rungs are ordinary time tickets; the fix must reach every deployed agent and stay outside the two-person path.
2. **[Revised 2026-12-09, pass 3]** The ladder **MUST** be a Valkey hash `tt:<org>:ladder`: numeric field = decimal
   Unix seconds of a slot, value = the sealed envelope (decision 14) of the rung due at that slot, whose `issued_at`
   is `RungAt(slot, S) = ⌊slot / S⌋ · S`; field `kv` = decimal Transit key version of every rung in the hash; field
   `kid` = the ladder key identifier (decision 15) that sealed every value in the hash; field `rs` = the rung spacing
   `S` in decimal seconds. Reason: one key per organization, deleted with one `DEL`, readable by slot with one `HGET`;
   the gateway needs no knowledge of `S` (ADR 0065 option C-S3).
3. **[Revised 2026-12-09, pass 3]** Slot grid: a slot **MUST** be `Slot(t) = time.Unix(⌊t.Unix() / G⌋ · G, 0).UTC()`
   with `G` in seconds (Unix-epoch based; `time.Time.Truncate` **MUST NOT** be used, because it rounds relative to
   year 1, which differs from the Unix epoch for spacings that do not divide a day). Production: `Grid = 6h`,
   `Horizon = 336h` (14 days); development (`common.Development()`): `Grid = 1m`, `Horizon = 60m`.
   **[Revised 2026-12-09, pass 4]** The set of wanted slots of an organization with rung spacing `S` at time `now` is
   `l.Wanted(now, l.OrgHorizon(S))` = `Slot(now) + k·Grid` for `k = 0 … OrgHorizon(S)/Grid`, with
   `OrgHorizon(S) = min(Horizon, 7·S)` (decision 23): 15 to 57 slots in production, 8 to 61 in development. Rung times use the same epoch-based floor with `S`. Reason: fixed field names keep
   the gateway, its ACL, the probe and the Valkey sizing independent of the per-organization spacing.
4. **[Revised 2026-12-09, pass 3]** A ladder **MUST** exist only for organizations whose switch is enabled
   (`loadDMS(ctx, q).Enabled`, the value the compiler writes into bundles) **and** for which
   `TicketLadder.RungSpacing(PeriodDays, WarnDays)` returns `ok == true` (decision 23); for every other organization
   the compiler deletes `tt:<org>:ladder`. Such an organization is called **laddered**. Reason: pre-signed tickets
   exist only where they matter and only where they cannot cause a warning between two rungs.
5. The compiler **MUST** run the ladder top-up in every ticket round after `IssueTimeTickets`, with errors of each
   logged separately; neither failure skips the other. Reason: a regular-issuance failure must not stop pruning, and
   a ladder failure must not stop regular tickets.
6. **[Revised 2026-12-09, pass 3]** Top-up per round (`TopUpTicketLadders`), in this order:
   1. `orgs := OrganizationIDs`; `kv, kvErr := max(versions of c.cfg.Keys.PublicKeys(ctx, "time-ticket"))`. If
      `kvErr != nil` (OpenBao sealed, Transit failing), steps 2–3 run for deletion and pruning only, exactly as with
      keyring `nil` (below), and the function returns `kvErr` wrapped after the loop. Deletion and pruning **MUST NOT**
      depend on OpenBao.
   2. Per organization, `dms := loadDMS` (one read-only `InOrgSnapshot` per organization) and
      `S, ok := l.RungSpacing(dms.PeriodDays, dms.WarnDays)`. Not laddered (`!dms.Enabled || !ok`) →
      `DeleteTicketLadder` (decision 18's operation) and continue.
   3. Laddered: `TicketLadderState`; past slots (`< Slot(now)`) are removed with `PruneTicketLadder`. Classify:
      - **fill**: no ladder (`KeyVersion == 0`) or `KeyVersion == kv && KeyID == keyring.KeyID() &&
        RungSpacing == S`: the missing wanted slots are filled and **added** to the existing hash.
      - **rebuild**: a ladder exists with `KeyVersion ≠ kv`, `KeyID ≠ keyring.KeyID()` or `RungSpacing ≠ S`:
        **every** wanted slot is filled and the hash is **replaced** atomically (decision 21). The old ladder stays
        untouched until then.
      The rungs an organization needs are the distinct `RungAt(slot, S)` of its slots to fill; each distinct rung is
      signed once per round and sealed once per slot. **[Revised 2026-12-09, pass 4]** "Wanted slots" are
      `l.Wanted(now, l.OrgHorizon(S))` (decision 3); a complete ladder therefore holds at most 8 distinct rungs.
   4. Budget `MaxRungsPerRound = 10000` distinct rungs per round: first the fill rungs of all organizations sorted by
      `issued_at` ascending (ties by organization ID; a fill slot is written only if its rung was signed), then whole
      rebuild organizations — first those whose `RungSpacing ≠ S`, then the others, each group in ascending
      organization ID order — while the organization's distinct rung count still fits. A rebuild organization that
      does not fit keeps its old ladder and is rebuilt in a later round. A fill organization whose rungs are cut by
      the budget keeps the slots it got.
   5. All selected rungs go into one `SignBatch`. Any returned `KeyVersion ≠ kv` fails the top-up of the round
      without storing anything signed in it.
   6. Per organization: `WriteTicketLadder` (fill: `Replace=false`, rebuild: `Replace=true`), **then** re-read the
      switch (one read-only `InOrgSnapshot`, `loadDMS` and `RungSpacing`); if the organization is no longer laddered,
      `DeleteTicketLadder`. **[Revised 2026-12-09, pass 4]** If the re-read fails, the round **MUST** call
      `DeleteTicketLadder` for that organization (fail safe: the next round refills it) and return the re-read error
      wrapped, joined with the delete error if that fails too (`errors.Join`); the loop continues with the next
      organization. The re-read **MUST** go through the unexported field `c.ladderRecheck func(ctx context.Context,
      org uuid.UUID) (laddered bool, err error)`, set by `New` to the read above, so a test can make it fail
      (`export_test.go` exposes `SetLadderRecheck(fn)`). A fill organization is written in **every** round, also with zero new slots (the write
      then refreshes `kv`, `kid`, `rs`, `tts:<org>` and both expiries), so the metadata is written every round (maintainer
      decision). A rebuild organization that did not fit the budget is **not** written (its `kv`/`kid`/`rs` must
      keep describing its old values).
   7. After the loop: `PutTimeTicketKeys(ctx, kv, keyring.KeyID())` (writes `tts:current`).
   - Keyring `nil` (decision 15) or `kvErr != nil`: steps 1–3 run for deletion and pruning only; no signing, no
     write, no `tts:current`; the function returns `ErrLadderKeyUnavailable` (keyring `nil`) or `kvErr` after the
     loop.
   Reason: near-term rungs first; a settings change is reflected before key rebuilds; a rebuild never leaves an
   organization without a ladder; no ladder mixes key versions, ladder keys or spacings; write-then-recheck needs no
   timing assumption (decision 18). **[Revised 2026-12-09, pass 4]** Exception, accepted (ADR 0065 decision 2): the
   fill write is not conditional on the stored `kv`/`kid`/`rs`, so with several compiler replicas a replica that
   classified "fill" on an old state can add slots of the old spacing or key after another replica's rebuild. The
   stale replica also writes its old `rs`/`kv`/`kid`, so the next round classifies the ladder as outdated and rebuilds
   it; for that one round a read can yield up to 16 distinct rungs. No `WATCH` and no `+watch` ACL (decision 9 stays
   unchanged); this is the same treatment as design review 2's note on a mixed `kv`.
7. **[Revised 2026-12-09, pass 3]** The gateway **MUST** serve as follows (`Cache.TimeTicket`), with
   `g = g.d.Now()`. It **MUST NOT** read the organization's settings, `rs` or `tts:*`; the spacing is not needed.
   1. One `DoMulti`: `GET tt:<org>`, `TIME`, `HGET tt:<org>:ladder <Slot(g)>`, `HGET tt:<org>:ladder <Slot(g) −
      Grid>`.
   2. `GET` error → return the error; the check-in fails (today's behaviour).
   3. Due slot `s := Slot(min(g, valkeyTime))` (clock guard). The candidate rung is the `HGET` reply for `s` if
      `s == Slot(g)` or `s == Slot(g) − Grid`; otherwise there is no candidate.
   4. `TIME` error or `HGET` error of the used slot → no candidate, problem `read`. Keyring `nil`, unknown `kid` in
      the sealed value, or a failed open → no candidate, problem `open`. An opened envelope whose organization is not
      `org`, or whose unverified `issued_at` `r` (decision 8) does not satisfy all of `r.Unix() % Grid == 0`,
      `r ≤ s` and `s − r < Horizon/2` → no candidate, problem `invalid`. (`Horizon/2` is the largest rung spacing,
      decision 23; a correct value has `s − r < S ≤ Horizon/2`.)
   5. Return the newer (by `issued_at`) of the regular ticket and the candidate; on equal `issued_at` the regular
      ticket. A regular ticket whose `issued_at` cannot be parsed is not a candidate; if nothing is parseable, the raw
      `tt:<org>` is returned (today's behaviour).
   6. It **MUST NOT** read, open or serve any rung whose slot is after `Slot(g)`.
   The handler increments `paddock_gateway_time_tickets_served_total{source}` once per check-in and
   `paddock_gateway_time_ticket_ladder_errors_total{reason}` once per problem; a problem is logged at warn at most
   once per minute per gateway process (rate-limited, without ticket content).
8. Parsing `issued_at` for selection and for the probe is unverified (server's own data) and **MUST** stay inside
   `server/internal/devicecache` (unexported `ticketIssuedAt`). Reason: an unverified parser must never become
   reachable from agent code in `pkg/`.
9. **[Revised 2026-12-09]** Valkey ACL changes exactly as ADR 0051 amendment 2026-12-09 (revised): compiler keys
   `~bp:* ~tt:* ~tts:*` and commands `+hget +hkeys +hdel +pexpireat`; gateway `+hget +time`; worker selectors
   `(%R~tt:* -@all +hkeys)` and `(%R~tts:* -@all +hgetall)`, delete-only selector `(%W~bp:* %W~tt:* %W~tts:* -@all
   +del)`. No other ACL change. The deny test `{"worker", "GET", "tt:x"}` **MUST** stay a deny test.
10. **[Revised 2026-12-09]** `DeleteOrganization` **MUST** delete `tt:<org>:ladder` and `tts:<org>` in the same
    delete-only group as `tt:<org>`.
11. **[Revised 2026-12-09, pass 3]** Worker probe `TimeTicketProbe` **MUST** run in every worker replica (no leader
    lock), every `TimeTicketProbeInterval = 1 * time.Minute`, read only `HGETALL tts:<org>`, `HGETALL tts:current`
    and `HKEYS tt:<org>:ladder` from Valkey and the switch settings through `app.DMS.SwitchState`, and export the
    seven gauges of §6.4. Reason: the alert must not depend on the compiler,
    which may be the failing component, and the worker must never read ticket content.
12. **[Revised 2026-12-09]** Alerts exactly as §6.5, in group `paddock-control-plane` of
    `deploy/compose/prometheus/alerts.yml`, with tests in `deploy/compose/prometheus/alerts_test.yml`.
13. Changelog, runbook, PR and comments describe the issue as "a stall in time-ticket issuance could be counted as
    silence". **[Revised 2026-12-09]** The residual of the stored ladder uses only the wording of §7 step 17 (RR-15)
    and of ADR 0065. **[Revised 2026-12-09, pass 4]** The bound is stated only
    as "at most 8 periods, up to 16 for one round during a settings change or key rotation with several compiler
    replicas" with the worked numbers of decision 24 (§7 steps 9, 15, 17, 18).
14. **[New 2026-12-09] Sealing format.** A sealed rung is the byte string
    `0x01 ‖ kid[8] ‖ nonce[12] ‖ AES-256-GCM-Seal(key, nonce, envelope, aad)` (ciphertext with the 16-byte tag), with
    `nonce` 12 bytes from `crypto/rand` per rung and
    `aad = "paddock/time-ticket-ladder/v1" ‖ org[16] (uuid.UUID bytes) ‖ slot (int64 Unix seconds, big-endian) ‖
    kid[8]`. Only `crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/sha256` of the Go standard library. Reason: a
    rung moved to another organization, another slot or presented under another key identifier fails to open; no new
    dependency.
15. **[New 2026-12-09] Ladder key.** Secret file `time_ticket_ladder_key`, variable
    `PADDOCK_TIME_TICKET_LADDER_KEY_FILE=/run/secrets/time_ticket_ladder_key`, mounted into `paddock-compiler` and
    `paddock-gateway` only. Content: one or two whitespace-separated tokens, each `base64.RawURLEncoding` of exactly 32
    bytes; the first token seals and opens, the second only opens. `kid = SHA-256("paddock time-ticket ladder key id
    v1" ‖ 0x00 ‖ key)[:8]`, written as 16 lower-case hex characters in `kv`/`kid` fields and logs. **[Revised
    2026-12-09, pass 3]** Both roles read it with the new `l.OptionalSecretFileReason` (§6.3; `OptionalSecretFile`
    becomes a wrapper of it with unchanged behaviour); a missing, empty or malformed file (zero or more than two
    tokens, a token that does not decode to 32 bytes, two equal keys) yields keyring `nil` and exactly one log line at
    error level `time-ticket ladder key unavailable; the ladder is off` with the attribute `reason`, one of `unset`
    (variable not set), `unreadable` (file missing or not readable), `empty`, `malformed` (never the content, never
    the parse detail); the role starts anyway. At start each role logs at info `time-ticket ladder key loaded` with
    `kid` and `keys` (1 or 2). `loadLadderKeyring` sets the gauge `paddock_time_ticket_ladder_enabled` to 1 when it
    returns a keyring and to 0 otherwise (decision 25). Reason: contract point 8 puts check-in availability above the
    ladder; the reason lets the operator fix the cause from one log line; the gauge and the alerts of §6.5 cover a
    missing key.
16. **[New 2026-12-09] Generation.** `gen-prod-secrets.sh` (`controlplane_secrets`, so also lab hosts) and
    `gen-dev-secrets.sh` **MUST** create the file with `secret time_ticket_ladder_key` (default value `rand`). Nothing
    else creates, prints or copies it; no operator step exists. `deploy/compose/compose.yaml` **MUST** declare the
    top-level secret `time_ticket_ladder_key: { file: ./.secrets/time_ticket_ladder_key }` and mount it into
    `paddock-gateway` and `paddock-compiler` with the variable of decision 15. Reason: the maintainer's condition "no manual
    operator step"; `./paddock upgrade` runs `./paddock secrets` before `up`.
17. **[New 2026-12-09] Not needed for a restore.** The ladder key is deliberately not part of what a restore needs:
    a restore with a different, newly generated or missing key works (`./paddock secrets` creates a missing one), the
    ladder is rebuilt by the next compiler round. Documented in §7 step 16.
18. **[Revised 2026-12-09, pass 3] Switch off deletes at once.** `compileOrg` **MUST**, before its first round and
    before any Transit call, if any event of the batch has `Scope == statechange.ScopeOrg`, read `loadDMS` in one
    read-only `InOrgSnapshot`; if the organization is not laddered (`!Enabled` or `RungSpacing` returns `ok ==
    false`) it calls `DeleteTicketLadder(ctx, org)` (`MULTI DEL tt:<org>:ladder; HDEL tts:<org> ladder_end kv kid rs;
    EXEC`). An error of the read or the delete is returned (the batch is requeued, as every compile error). There is
    no write-time budget and no constant `ladderWriteBudget`; no test may assert a relation to `Debounce`. Reason:
    deletion within seconds of the change and independent of OpenBao. Ordering with decision 6.6 (write, then
    re-read): if the round's re-read starts after the change's commit, it sees the change and deletes; otherwise the
    commit comes after the round's write, and this handler, which reads the switch after the commit, deletes after
    that write. Neither case relies on the debounce.
19. **[New 2026-12-09] Expiry.** `WriteTicketLadder` **MUST** set `PEXPIREAT tt:<org>:ladder` to (greatest slot of
    the ladder after the write + `Grid`) in milliseconds, in the same `MULTI`. `PutTimeTicket` and
    `WriteTicketLadder` **MUST** set `PEXPIREAT tts:<org>` to `now + Horizon + Grid` in the same `MULTI`.
    `tts:current` has no expiry. Reason: a key orphaned by an organization deletion between the compiler's read and
    write expires by itself. **[Revised 2026-12-09, pass 3]** Unchanged by the rung spacing: slots stay on the fixed
    grid, so the expiry is the last slot + `Grid` for every organization.
20. **[New 2026-12-09] Metadata.** `tts:<org>` is a hash with fields `issued_at` (decimal Unix seconds of the regular
    ticket in `tt:<org>`), `ladder_end` (greatest slot of the ladder), `kv`, `kid` (equal to the ladder's fields);
    **[Revised 2026-12-09, pass 3]** and `rs` (equal to the ladder's field). `PutTimeTicket` writes `issued_at` in the
    same `MULTI` as `SET tt:<org>`; `WriteTicketLadder` writes the four ladder fields; `DeleteTicketLadder` removes
    them. `tts:current` is a hash with `kv` and `kid`. Reason: the worker
    can probe without reading ticket content (maintainer decision).
21. **[New 2026-12-09] Rotation without a gap.** A rebuild (decision 6.3) **MUST** be written as one `MULTI`:
    `DEL tt:<org>:ladder; HSET tt:<org>:ladder kv <kv> kid <kid> <slot> <sealed> …; PEXPIREAT …; HSET tts:<org> …;
    PEXPIREAT tts:<org> …; EXEC`. Nothing deletes or empties a ladder of an armed organization before the replacement
    is signed and sealed. The runbooks of §7 step 15 describe the Transit and the ladder-key rotation. Reason: no
    window without a ladder (maintainer decision).
22. **[New 2026-12-09] Upgrade from 0.1.0-alpha.11.** The CI upgrade job **MUST** assert after each upgrade that
    `.secrets/time_ticket_ladder_key` exists in the candidate's control-plane directory, is non-empty, has mode 644,
    and is a single 43-character base64url token, and that the previous release's directory has no such file; and
    `gen-secrets-upgrade_test.sh` **MUST** treat the file as one of the files an earlier installation lacks.
23. **[Revised 2026-12-09, pass 3] Rung spacing per organization** (maintainer decision, option A, ADR 0065 decision 12). Exactly:
    ```text
    W     = max(WarnDays), 0 when WarnDays is empty
    gap   = (PeriodDays − W) · u                    u = 24h (production), 1m (development)
    S     = min(Horizon/2, max(Grid, ⌊gap / (2·Grid)⌋ · Grid))
    ok    = S < gap                                 false → no ladder (documented limit)
    H_org = min(Horizon, 7·S)                       [pass 4] organization horizon, OrgHorizon(S)
    ```
    `Grid` is also the floor `F`. Integer arithmetic in seconds; no floating point. Production results with today's
    validation: `S` between 12 h and 7 d, `ok` always true. Development: `ok` is false exactly when `PeriodDays − W
    == 1`. Reason: a device in contact goes at most `S` plus one check-in interval without a newer ticket, which stays
    below the first warning at `gap`; fewer rungs bound the residual (decision 24); the cap `Horizon/2` keeps at
    least two future rungs in every ladder. **[Revised 2026-12-09, pass 4]** `H_org` (maintainer decision) caps the distinct
    rungs of a ladder at 8 for every configuration; it is computed from `S`, so the stored `rs` determines it and no
    new field is stored. The cap `Horizon/2` is confirmed by the maintainer. `OrgHorizon` **MUST** be the only place that
    computes `H_org`; the compiler and the worker probe both call it.
24. **[Revised 2026-12-09, pass 4] Deferral bound (documented, tested).** One read of a laddered organization's
    ladder yields at most `N = ⌈H_org / S⌉ + 1 ≤ 8` distinct rungs; with the agent's rule (reset on every strictly
    newer ticket) the self-lock of a device that does not reach Paddock can be deferred through the ladder by at most
    `D_max = N · PeriodDays · u ≤ 8 · PeriodDays · u` of uptime in steady state (up to `16 · PeriodDays · u` for a
    read during the one round in which several compiler replicas mix two spacings, decision 6); `D_max = 0` for an organization without a ladder.
    The same read also yields the regular ticket `tt:<org>` (in clear), which can add one more reset, so `N + 1`
    resets in total; that extra period is pre-existing and not part of `D_max`. Worked numbers (production): period
    7, warnings `[3]` → `S` = 2 d, `H_org` = 14 d, `N` = 8, `D_max` = 56 d; period 30, warnings `[3, 1]` (default) →
    `S` = 7 d (cap), `H_org` = 14 d, `N` = 3, `D_max` = 90 d; period 7, warnings `[6]` → `S` = 12 h, `H_org` = 3.5 d,
    `N` = 8, `D_max` = 56 d. Development: period 2, warnings `[1]` → no ladder, `D_max` = 0; period 8, warnings
    `[3, 1]` (VM gate) → `S` = 2 min, `H_org` = 14 min, `N` = 8, `D_max` = 64 min; period 4, warnings `[1]`
    (acceptance TT1/TT2) → `S` = 1 min, `H_org` = 7 min, `N` = 8, `D_max` = 32 min. Bridging (ADR 0065 decision 12),
    with `t0` = the last successful top-up (up to one round, 10 min or development 30 s, before issuance stops): a
    device in contact receives rungs until at least `t0 + H_org − S`, shows its first warning no earlier than
    `t0 + H_org − S + (P − W)·u` and locks no earlier than `t0 + H_org − S + P·u` (production: 16 d / 19 d for 7/[3],
    34 d / 37 d for the default, 4 d / 10 d for 7/[6]; development 17 min / 20 min for the VM gate, 9 min / 10 min for
    TT1/TT2). `TestLadderDeferralBound` (§8) **MUST** verify these values against the code. Public wording of the
    bound only as in §7 steps 9, 17 and 18.
25. **[Revised 2026-12-09, pass 3] Ladder-enabled gauge.** `server/cmd/paddock-server/ladderkey.go` **MUST** define
    the gauge `paddock_time_ticket_ladder_enabled` with `promauto.NewGauge` (help: "1 when this role loaded the
    time-ticket ladder key, 0 when the ladder is off (ADR 0065)") and `loadLadderKeyring` sets it on every call. Both
    the gateway and the compiler call `loadLadderKeyring` once at start, so both export it; Prometheus adds `role`.
    Reason: maintainer decision — the alert must not depend on decrypt errors or a short ladder alone.

## 4. Non-goals

- No change to the agent, `paddock-revoke`, `pkg/timeticket`, the protocol, the bundle, or the regular 10-minute
  issuance.
- No new signing key, no gateway-held signing key, no per-check-in signature. **[Revised 2026-12-09]** The ladder key
  is a sealing key, not a signing key; it adds no trust anchor on the device.
- No portal UI, no notifier channel, no audit code for the stall.
- No change to RR-65 (blocked connection) or to the presumed-self-locked round.
- No change to OpenBao handling (auto-unseal, Transit configuration).
- **[New 2026-12-09]** No `./paddock` rotation command, no change to which `time-ticket` version signs regular
  tickets, no re-encryption of rungs without re-signing (all PDK-1329).
- **[New 2026-12-09]** No leader lock for the top-up (redundant signing by several compiler replicas is accepted, ADR
  0065 decision 2).

## 5. Affected files [Revised 2026-12-09]

| Path | Action | Purpose | Ticket |
| --- | --- | --- | --- |
| `server/internal/devicecache/timeticket.go` | change | `TicketLadder`, slots, ladder read/write, selection, status, metadata | a |
| `server/internal/devicecache/ladderseal.go` | new | `LadderKeyring`, seal/open (decisions 14, 15) | a |
| `server/internal/devicecache/ladderseal_test.go` | new | keyring parsing, AAD binding | a |
| `server/internal/devicecache/timeticket_test.go` | new | ladder, selection, expiry, fallbacks (valkeytest) | a |
| `server/internal/devicecache/offboarding.go` | change | delete `tt:<org>:ladder` and `tts:<org>` | a |
| `server/internal/devicecache/offboarding_test.go` | change | ladder and metadata keys deleted | a |
| `server/internal/compiler/tickets.go` | change | `TopUpTicketLadders`, `dropLadderIfOff`, round runs both | a |
| `server/internal/compiler/compiler.go` | change | `Config.TicketLadder`; `compileOrg` calls `dropLadderIfOff` | a |
| `server/internal/compiler/tickets_test.go` | new | top-up, rebuild, switch-off, stall simulation | a |
| `server/internal/compiler/export_test.go` | change | **[Revised 2026-12-09, pass 4]** `SetLadderRecheck` (decision 6.6) | a |
| `server/internal/transport/http/device/handlers.go` | change | serve newer ticket, count source and problems | a |
| `server/internal/transport/http/device/device.go` | change | `Deps.TicketLadder`, two counters | a |
| `server/internal/transport/http/device/device_test.go` | change | check-in serves rung during stall; fallbacks | a |
| `server/cmd/paddock-server/compiler.go`, `gateway.go` | change | load the keyring; pass `devicecache.LadderFor(common.Development(), keyring)` | a |
| `server/cmd/paddock-server/ladderkey.go` | new | `loadLadderKeyring(ctx, l)` shared by both roles (decision 15); gauge `paddock_time_ticket_ladder_enabled` (decision 25) **[Revised 2026-12-09, pass 3]** | a |
| `server/cmd/paddock-server/ladderkey_test.go` | new | missing, empty, malformed, one and two keys; reason and gauge **[Revised 2026-12-09, pass 3]** | a |
| `server/internal/config/config.go` | change | **[Revised 2026-12-09, pass 3]** `OptionalSecretFileReason`; `OptionalSecretFile` wraps it | a |
| `server/internal/config/config_test.go` | change | **[Revised 2026-12-09, pass 3]** reasons `unset`, `unreadable`, `empty`, `""` | a |
| `deploy/compose/compose.yaml` | change | secret `time_ticket_ladder_key`, mounts, variables (decision 16) | a |
| `deploy/compose/scripts/gen-prod-secrets.sh`, `gen-dev-secrets.sh` | change | `secret time_ticket_ladder_key` | a |
| `deploy/compose/scripts/gen-secrets-upgrade_test.sh` | change | decision 22 | a |
| `deploy/bundle/ci/upgrade.sh`, `deploy/bundle/ci/upgrade_test.sh` | change | `ladder_key_generated` in `upgraded_probes` (decision 22) | a |
| `deploy/compose/valkey/users.acl.tmpl` | change | ACL decision 9 | a (compiler, gateway), b (worker) |
| `server/internal/platform/valkey/acl_test.go` | change | allowed and denied cases | a, b |
| `test/acceptance/dms_ticket_ladder_test.go` | new | disruptive gate TT1/TT2; non-disruptive TT3 | a |
| `.github/workflows/ci.yml`, `Makefile` | change | add gate to the disruptive step; job timeout 40 → 50 | a |
| `docs/operations/capacity.md` | change | Valkey sizing terms (unchanged by the rung spacing, decision 3) | a |
| `changelog.d/PDK-1328a.fixed.md` | new | §7 step 9 | a |
| `server/internal/app/dms.go` | change | `SwitchState` **[Revised 2026-12-09, pass 3]** | b |
| `server/internal/worker/timeticketprobe.go` | new | probe and gauges | b |
| `server/internal/worker/timeticketprobe_test.go` | new | probe tests | b |
| `server/internal/worker/metrics.go` | change | register gauges | b |
| `server/cmd/paddock-server/worker.go` | change | `named("time-ticket-probe", …)` | b |
| `deploy/compose/prometheus/alerts.yml`, `alerts_test.yml` | change | §6.5 | b |
| `docs/operations/monitoring.md` | change | alert and metric rows | b |
| `docs/operations/revocation.md` | change | *Time-ticket issuance stalled*, *Rotating the time-ticket keys* | b |
| `docs/operations/openbao.md` | change | row *Time tickets*; pointer in §5 | b |
| `docs/operations/install.md`, `backup.md`, `restore.md`, `upgrade.md` | change | secrets overview, not needed for a restore, alpha.12 upgrade note | b |
| `docs/compliance/residual-risks.md` | change | RR-15 extension | b |
| `changelog.d/PDK-1328b.added.md` | new | §7 step 18 | b |
| `test/system/revoke_test.go` | change | gate R6b subtest | c |

**MUST NOT be touched:** `agent/**`, `pkg/**`, `api/openapi/**`, `server/migrations/**`, `docs/adr/**`,
`docs/architecture.md`, `docs/reqirements/**`, every other Valkey user line, `deploy/compose/valkey/valkey.conf`,
**[New 2026-12-09]** `deploy/bundle/paddock`, `deploy/compose/scripts/upgrade.sh`, `deploy/compose/scripts/upgrade-check.sh`
(they already run the generator and list new files generically), every Compose file other than
`deploy/compose/compose.yaml`.

## 6. Interfaces and data model

### 6.1 Valkey [Revised 2026-12-09, pass 3]

```text
tt:<org>          string  regular ticket (unchanged)                    compiler RW, gateway R (GET), worker DEL
tt:<org>:ladder   hash    field "<slot unix seconds>" -> sealed        compiler RW (HSET/HGET/HKEYS/HDEL/DEL/PEXPIREAT)
                          envelope of the rung due at that slot         gateway R (HGET), worker R (HKEYS only) + DEL
                          (issued_at = floor(slot / S) * S)
                          field "kv"  -> "<transit key version>"
                          field "kid" -> "<16 hex, ladder key id>"
                          field "rs"  -> "<rung spacing S, seconds>"    [pass 3]
                          expiry: greatest slot + Grid
tts:<org>         hash    issued_at, ladder_end (unix seconds),         compiler RW (HSET/HDEL/PEXPIREAT)
                          kv, kid, rs [pass 3]                          worker R (HGETALL) + DEL; gateway none
                          expiry: write time + Horizon + Grid
tts:current       hash    kv, kid (newest Transit version,              compiler W (HSET), worker R (HGETALL)
                          current ladder key id); no expiry
```

### 6.2 `server/internal/devicecache` [Revised 2026-12-09, pass 3]

```go
// ladderseal.go

// LadderKeyring holds the ladder key that seals rungs and an optional previous key that only opens them (ADR 0065
// decision 7).
type LadderKeyring struct { /* unexported: keys [][32]byte, ids [][8]byte, aeads []cipher.AEAD */ }

// ErrLadderKey reports a malformed ladder key file; the message never contains key material.
var ErrLadderKey = errors.New("devicecache: malformed time-ticket ladder key")

// ParseLadderKeyring parses the file content of decision 15.
func ParseLadderKeyring(content string) (*LadderKeyring, error)
// KeyID returns the 16-hex identifier of the sealing key.
func (k *LadderKeyring) KeyID() string
// Keys returns the number of keys (1 or 2).
func (k *LadderKeyring) Keys() int
func (k *LadderKeyring) seal(org uuid.UUID, slot time.Time, envelope []byte) ([]byte, error)
func (k *LadderKeyring) open(org uuid.UUID, slot time.Time, sealed []byte) ([]byte, error) // errLadderOpen on any failure

// timeticket.go

// TicketLadder is the slot grid of pre-signed time tickets and the keyring that seals them (ADR 0065 decisions 1, 7
// and 12). [pass 3: field Spacing renamed to Grid; Day added]
type TicketLadder struct {
	// Grid is the slot grid G and the floor of the rung spacing.
	Grid    time.Duration
	Horizon time.Duration
	// Day is the length of one switch day u (24h; development 1m).
	Day time.Duration
	// Keyring nil: no rung is written or served.
	Keyring *LadderKeyring
}

const (
	LadderGrid       = 6 * time.Hour
	LadderHorizon    = 14 * 24 * time.Hour
	DevLadderGrid    = time.Minute
	DevLadderHorizon = time.Hour
	// MaxRungsPerRound bounds the distinct rungs signed in one top-up round (plan M4c.2 decision 6).
	MaxRungsPerRound = 10000
	// HorizonRungs is the number of rung spacings an organization horizon spans at most, so a ladder holds at most
	// HorizonRungs + 1 distinct rungs (plan M4c.2 decision 23, maintainer decision). [pass 4]
	HorizonRungs = 7
)

// LadderFor returns the development grid (Grid 1m, Horizon 60m, Day 1m) when development is true, else the
// production grid (Grid 6h, Horizon 14d, Day 24h), with keyring.
func LadderFor(development bool, keyring *LadderKeyring) TicketLadder
// Slot returns the multiple of l.Grid in Unix seconds at or before t (decision 3). A zero TicketLadder uses the
// production grid.
func (l TicketLadder) Slot(t time.Time) time.Time
// Wanted returns Slot(now) + k·Grid for k = 0 … horizon/Grid, ascending. [pass 4: horizon parameter added; callers
// pass l.OrgHorizon(S) for an organization, l.Horizon for the full grid]
func (l TicketLadder) Wanted(now time.Time, horizon time.Duration) []time.Time
// OrgHorizon returns min(l.Horizon, 7·spacing), the organization horizon H_org (plan M4c.2 decision 23). [pass 4]
func (l TicketLadder) OrgHorizon(spacing time.Duration) time.Duration
// RungSpacing returns the organization's rung spacing S and whether it gets a ladder (plan M4c.2 decision 23).
func (l TicketLadder) RungSpacing(periodDays int, warnDays []int) (time.Duration, bool)
// RungAt returns the issued_at of the rung due at slot: the multiple of spacing in Unix seconds at or before slot.
func RungAt(slot time.Time, spacing time.Duration) time.Time

type TicketSource string

const (
	TicketIssued TicketSource = "issued"
	TicketRung   TicketSource = "ladder"
	TicketNone   TicketSource = "none"
)

// LadderProblem says why the gateway could not use the due rung (decision 7.4); "" when none.
type LadderProblem string

const (
	LadderRead    LadderProblem = "read"
	LadderOpen    LadderProblem = "open"
	LadderInvalid LadderProblem = "invalid"
)

// ServedTicket is what the gateway returns with a check-in.
type ServedTicket struct {
	Envelope []byte // nil with TicketNone
	Source   TicketSource
	Problem  LadderProblem
}

// TimeTicket returns the envelope the gateway serves at gateway time now (decision 7). The error is non-nil only
// when GET tt:<org> failed. Replaces TimeTicket(ctx, org).
func (c *Cache) TimeTicket(ctx context.Context, org uuid.UUID, now time.Time, l TicketLadder) (ServedTicket, error)

// PutTimeTicket stores the regular ticket and its issued_at in one MULTI: SET tt:<org>; HSET tts:<org> issued_at;
// PEXPIREAT tts:<org> metaExpiry (decisions 19, 20). Replaces PutTimeTicket(ctx, org, envelope).
func (c *Cache) PutTimeTicket(ctx context.Context, org uuid.UUID, envelope []byte, issuedAt, metaExpiry time.Time) error

// LadderState is what the compiler needs for a top-up. KeyVersion is 0, KeyID "" and RungSpacing 0 when absent.
type LadderState struct {
	KeyVersion  int
	KeyID       string
	RungSpacing time.Duration // field rs [pass 3]
	Slots       []time.Time   // ascending; non-numeric fields are skipped
}
func (c *Cache) TicketLadderState(ctx context.Context, org uuid.UUID) (LadderState, error) // HGET kv, kid, rs, HKEYS (one DoMulti)

// LadderWrite is one organization's write of a top-up round.
type LadderWrite struct {
	KeyVersion  int
	RungSpacing time.Duration // written as rs [pass 3]
	// Slots maps a slot to the plain DSSE envelope of the rung due at it (issued_at == RungAt(slot, RungSpacing));
	// sealed per slot inside WriteTicketLadder. [pass 3: renamed from Rungs]
	Slots      map[time.Time][]byte
	// End is the greatest slot of the ladder after the write (existing slots included for an add).
	End        time.Time
	// Replace deletes the old hash in the same MULTI (rebuild, decision 21).
	Replace    bool
	MetaExpiry time.Time
}
// WriteTicketLadder seals every slot value with l.Keyring and writes them in one MULTI: [DEL ladder]; HSET ladder kv
// kid rs slots…; PEXPIREAT ladder End+Grid; HSET tts:<org> ladder_end kv kid rs; PEXPIREAT tts:<org> MetaExpiry; EXEC.
// Returns ErrLadderKeyUnavailable when l.Keyring is nil.
func (c *Cache) WriteTicketLadder(ctx context.Context, org uuid.UUID, l TicketLadder, w LadderWrite) error
func (c *Cache) PruneTicketLadder(ctx context.Context, org uuid.UUID, slots []time.Time) error // HDEL; no-op on empty
// DeleteTicketLadder: MULTI DEL tt:<org>:ladder; HDEL tts:<org> ladder_end kv kid rs; EXEC (decision 18).
func (c *Cache) DeleteTicketLadder(ctx context.Context, org uuid.UUID) error
// PutTimeTicketKeys: HSET tts:current kv <kv> kid <kid>.
func (c *Cache) PutTimeTicketKeys(ctx context.Context, keyVersion int, keyID string) error

var ErrLadderKeyUnavailable = errors.New("devicecache: time-ticket ladder key unavailable")

// TimeTicketStatus is what the stall probe reads; a zero time or value means absent.
type TimeTicketStatus struct {
	IssuedAt    time.Time     // tts:<org> issued_at
	LadderEnd   time.Time     // greatest numeric field of HKEYS tt:<org>:ladder (authoritative)
	KeyVersion  int           // tts:<org> kv
	KeyID       string        // tts:<org> kid
	RungSpacing time.Duration // tts:<org> rs [pass 3]
}
func (c *Cache) TimeTicketStatus(ctx context.Context, org uuid.UUID) (TimeTicketStatus, error) // HGETALL tts:<org>, HKEYS ladder
// TimeTicketKeys returns tts:current; zero values when absent.
func (c *Cache) TimeTicketKeys(ctx context.Context) (keyVersion int, keyID string, err error) // HGETALL tts:current

// ticketIssuedAt parses organization_id and issued_at of an envelope without verifying it (decision 8). The
// gateway's consistency check of decision 7.4 uses it.
func ticketIssuedAt(envelope []byte) (org uuid.UUID, issuedAt time.Time, err error)
```

`tts:<org>.ladder_end` is written for operators and diagnostics; the probe uses the ladder's `HKEYS` as the
authoritative ladder end, so a deleted or lost ladder with surviving metadata reads as absent.

### 6.3 Compiler, gateway, app, config [Revised 2026-12-09, pass 3]

```go
// server/internal/compiler/compiler.go — Config gains:
	// TicketLadder is the grid and keyring of pre-signed time tickets (ADR 0065); zero grid means production, nil
	// keyring means no ladder is written.
	TicketLadder devicecache.TicketLadder

// server/internal/compiler/tickets.go  [pass 3: no ladderWriteBudget]
// TopUpTicketLadders keeps the ladder of every organization with the switch on (plan M4c.2 decisions 4–6) and
// deletes it for every other organization.
func (c *Compiler) TopUpTicketLadders(ctx context.Context) error
// dropLadderIfOff deletes the organization's ladder when it is not laddered (decision 18); called by compileOrg.
func (c *Compiler) dropLadderIfOff(ctx context.Context, org uuid.UUID) error
// RunTimeTickets: each round calls IssueTimeTickets, then TopUpTicketLadders; each error is logged on its own:
//   "issuing time tickets failed; retrying" / "topping up the time-ticket ladder failed; retrying".
// IssueTimeTickets passes issuedAt = now and metaExpiry = now + Horizon + Grid to PutTimeTicket.

// server/cmd/paddock-server/ladderkey.go
// metricLadderEnabled is paddock_time_ticket_ladder_enabled (decision 25).
var metricLadderEnabled = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "paddock_time_ticket_ladder_enabled",
	Help: "1 when this role loaded the time-ticket ladder key, 0 when the ladder is off (ADR 0065).",
})
// loadLadderKeyring reads PADDOCK_TIME_TICKET_LADDER_KEY_FILE with l.OptionalSecretFileReason and parses it
// (decision 15); nil on any problem, after logging it with reason unset|unreadable|empty|malformed. Sets
// metricLadderEnabled. Never returns an error and never logs key material.
func loadLadderKeyring(ctx context.Context, l *config.Loader) *devicecache.LadderKeyring

// server/internal/config/config.go
// OptionalSecretFileReason reads the file named by the *_FILE variable name like OptionalSecretFile and records no
// problem. reason is "" when the secret was read, else "unset" (variable not set), "unreadable" (file missing or not
// readable) or "empty" (only whitespace). It never returns file content in reason.
func (l *Loader) OptionalSecretFileReason(name string) (secret, reason string)
// OptionalSecretFile keeps its signature and behaviour: secret, reason := l.OptionalSecretFileReason(name);
// return secret, reason == "".

// server/internal/transport/http/device/device.go — Deps gains:
	// TicketLadder is the grid and keyring the compiler seals rungs with (ADR 0065); zero grid means production.
	TicketLadder devicecache.TicketLadder
// and the counters
	paddock_gateway_time_tickets_served_total{source="issued"|"ladder"|"none"}
	paddock_gateway_time_ticket_ladder_errors_total{reason="read"|"open"|"invalid"}

// server/internal/app/dms.go  [pass 3: replaces the planned Armed]
// SwitchState returns the context organization's switch settings (enabled, period, warnings) for the stall probe
// (ADR 0065 decision 5), read with currentDMS in InOrg. Callable by the system principal, like MarkSilent; fails
// closed without organization context.
func (d *DMS) SwitchState(ctx context.Context) (DMSSettings, error)
```

Compose (`deploy/compose/compose.yaml`), binding lines:

```yaml
  paddock-gateway:
    environment:
      # Seals and opens the pre-signed time tickets at rest (ADR 0065 decision 7); not needed for a restore.
      PADDOCK_TIME_TICKET_LADDER_KEY_FILE: /run/secrets/time_ticket_ladder_key
    secrets:
      - time_ticket_ladder_key
  paddock-compiler:
    environment:
      PADDOCK_TIME_TICKET_LADDER_KEY_FILE: /run/secrets/time_ticket_ladder_key
    secrets:
      - time_ticket_ladder_key
secrets:
  time_ticket_ladder_key: { file: ./.secrets/time_ticket_ladder_key }
```

Generators (both scripts), binding line with a why-comment:

```bash
# Seals the pre-signed time tickets at rest (ADR 0065 decision 7). Deliberately not needed for a restore: a new key
# only means the compiler rebuilds the ladder in its next round.
secret time_ticket_ladder_key
```

### 6.4 Worker probe (`server/internal/worker/timeticketprobe.go`) [Revised 2026-12-09, pass 4]

```go
const TimeTicketProbeInterval = time.Minute

type TicketStatusReader interface {
	TimeTicketStatus(ctx context.Context, org uuid.UUID) (devicecache.TimeTicketStatus, error)
	TimeTicketKeys(ctx context.Context) (keyVersion int, keyID string, err error)
}
// [pass 3: replaces SwitchArmed]
type SwitchReader interface {
	SwitchState(ctx context.Context) (app.DMSSettings, error)
}
// ladder is devicecache.LadderFor(common.Development(), nil): the probe needs only RungSpacing and OrgHorizon.
func NewTimeTicketProbe(dms SwitchReader, pool *db.OrgPool, cache TicketStatusReader, ladder devicecache.TicketLadder) *TimeTicketProbe
func (p *TimeTicketProbe) Run(ctx context.Context) error   // Probe at start, then every interval
func (p *TimeTicketProbe) Probe(ctx context.Context) error // one pass over pool.OrganizationIDs; per org systemContext(ctx, org, "time-ticket-probe")
```

Gauges (registered only through `RegisterMetrics`), set only after a pass without error. **[Revised 2026-12-09,
pass 3]** *Armed* = `SwitchState().Enabled`; *laddered* = armed and `ladder.RungSpacing(PeriodDays, WarnDays)`
returns `ok == true` (decision 23). The ladder gauges consider laddered organizations only, so an organization without
a ladder never fires a ladder alert.

| Metric | Value |
| --- | --- |
| `paddock_time_ticket_armed_organizations` | armed organizations |
| `paddock_time_ticket_laddered_organizations` | **[Revised 2026-12-09, pass 3]** laddered organizations |
| `paddock_time_ticket_oldest_age_seconds` | max over armed organizations with `IssuedAt` of `now − IssuedAt`; 0 if none |
| `paddock_time_ticket_missing_organizations` | armed organizations without `IssuedAt` |
| `paddock_time_ticket_ladder_min_remaining_ratio` | **[Revised 2026-12-09, pass 4]** replaces `paddock_time_ticket_ladder_min_remaining_seconds`: min over **laddered** organizations of `max(0, LadderEnd − now) / ladder.OrgHorizon(S)` as a float, `S` from `ladder.RungSpacing(PeriodDays, WarnDays)` (absent ladder = 0); 0 when no organization is laddered. Help: "Smallest share of its organization horizon that any laddered organization's pre-signed time tickets still cover (ADR 0065)." |
| `paddock_time_ticket_ladder_outdated_organizations` | **[Revised 2026-12-09, pass 3]** laddered organizations with a ladder (`LadderEnd` set) whose `KeyVersion` or `KeyID` differs from `tts:current` (0 for this part when `tts:current` is absent), or whose `RungSpacing` differs from the spacing the probe computes |
| `paddock_time_ticket_probe_last_success_timestamp_seconds` | Unix time of the last pass without error |

### 6.5 Alerts (`deploy/compose/prometheus/alerts.yml`, group `paddock-control-plane`) [Revised 2026-12-09, pass 4]

Thresholds of the stall alerts stay as in the first version; the texts name the ladder, and
`PaddockTimeTicketLadderUnreadable` is new. **[Revised 2026-12-09, pass 3]** `PaddockTimeTicketLadderShort` uses the
laddered count; `PaddockTimeTicketLadderUnreadable` includes `reason="read"`; `PaddockTimeTicketLadderDisabled` is new
(maintainer decision).

**[Revised 2026-12-09, pass 4]** The fixed 7-day threshold of `PaddockTimeTicketLadderShort` is replaced (maintainer decision): the ladder end
lies `H_org` ahead in normal operation (3.5 to 14 days in production), so `PaddockTimeTicketLadderShort` uses the
ratio gauge of §6.4 and fires below 0.5 for one hour. In normal operation the ratio stays above 0.9 in production (the
ladder end trails `Slot(now) + H_org` by at most one grid step plus one round; smallest `H_org` 84 h). In a stall it
falls below 0.5 about `H_org / 2` into it (1.75 days at the smallest spacing, 7 days at the default settings); a
device in contact shows its first warning no earlier than `H_org + S` (≥ 4 days) into the stall, so the alert keeps
at least `H_org / 2 + S` minus its hour of notice (about 2.2 days at the smallest spacing), and the 24-hour alert at
least 3 days. The stall alerts' texts say "3 to 14 days".

```yaml
      - alert: PaddockTimeTicketIssuanceStalled
        expr: max(paddock_time_ticket_oldest_age_seconds{role="paddock-worker"}) > 1800
        for: 5m
        labels: { severity: warning }
        annotations:
          summary: "Time tickets of the dead man's switch have not been issued for 30 minutes"
          description: "Devices that check in keep receiving pre-signed time tickets for 3 to 14 days after the stall began, depending on the organization's settings, and do not lock before the last of them plus the switch's period. Check OpenBao and the compiler. See docs/operations/revocation.md, \"Time-ticket issuance stalled\"."
      - alert: PaddockTimeTicketIssuanceStalledLong
        expr: max(paddock_time_ticket_oldest_age_seconds{role="paddock-worker"}) > 86400
        for: 5m
        labels: { severity: critical }
        annotations:
          summary: "Time tickets of the dead man's switch have not been issued for 24 hours"
          description: "Devices that check in stay unlocked on pre-signed time tickets until the ladder ends, 3 to 14 days after the stall began depending on the organization's settings, plus the switch's period. See docs/operations/revocation.md, \"Time-ticket issuance stalled\"."
      - alert: PaddockTimeTicketLadderShort
        expr: max(paddock_time_ticket_laddered_organizations{role="paddock-worker"}) > 0 and on() min(paddock_time_ticket_ladder_min_remaining_ratio{role="paddock-worker"}) < 0.5
        for: 1h
        labels: { severity: critical }
        annotations:
          summary: "Less than half of an organization's pre-signed time tickets are left"
          description: "An organization's pre-signed time tickets reach less than half as far ahead as they should (seven rung spacings, at most 14 days, so 3.5 to 14 days depending on its settings). When they run out, devices that check in count the time as silence and lock after the dead man's switch period. See docs/operations/revocation.md, \"Time-ticket issuance stalled\"."
      - alert: PaddockTimeTicketMissing
        expr: max(paddock_time_ticket_missing_organizations{role="paddock-worker"}) > 0
        for: 30m
        labels: { severity: critical }
        annotations:
          summary: "An organization with the dead man's switch on has no time ticket"
          description: "Its devices receive no time ticket at check-in. See docs/operations/revocation.md, \"Time-ticket issuance stalled\"."
      - alert: PaddockTimeTicketLadderUnreadable
        expr: sum(rate(paddock_gateway_time_ticket_ladder_errors_total{reason=~"read|open|invalid"}[15m])) > 0
        for: 30m
        labels: { severity: warning }
        annotations:
          summary: "The gateway cannot read or open the pre-signed time tickets"
          description: "Devices receive regular time tickets only, so an issuance stall would not be bridged. After a key change the compiler rebuilds the ladders within a few rounds; if this persists, check the gateway's log for \"time-ticket ladder\" (read errors point to Valkey or its ACL) and .secrets/time_ticket_ladder_key on the gateway and the compiler. See docs/operations/revocation.md, \"Rotating the time-ticket keys\"."
      - alert: PaddockTimeTicketProbeStale
        expr: (time() - max(paddock_time_ticket_probe_last_success_timestamp_seconds{role="paddock-worker"}) > 900) or (absent(paddock_time_ticket_probe_last_success_timestamp_seconds{role="paddock-worker"}) and on() max(up{role="paddock-worker"}) == 1)
        for: 15m
        labels: { severity: warning }
        annotations:
          summary: "The worker does not report on time-ticket issuance"
          description: "The stall alerts of the dead man's switch cannot fire. Check the worker's log for \"time-ticket probe\"."
      - alert: PaddockTimeTicketLadderDisabled
        expr: min by (role) (paddock_time_ticket_ladder_enabled{role=~"paddock-gateway|paddock-compiler"}) == 0
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "{{ $labels.role }} runs without the time-ticket ladder key"
          description: "Pre-signed time tickets are not written or not served, so an issuance stall would not be bridged. Check .secrets/time_ticket_ladder_key (./paddock secrets creates a missing one), recreate the role, and read its log line \"time-ticket ladder key unavailable\" for the reason. See docs/operations/revocation.md, \"Rotating the time-ticket keys\"."
```

The YAML of existing rules uses block style for `labels`; the coding agent writes the rules in the file's style
with exactly these expressions, durations, severities and texts. No alert uses
`paddock_gateway_time_tickets_served_total`: its `source="ladder"` share rises for up to one ticket interval after
every slot boundary in normal operation (decision 7, ADR 0065 decision 5).

## 7. Implementation steps

**PDK-1328a — server, secret and upgrade path (Risk high)**

1. **[Revised 2026-12-09] Do:** `devicecache`: `ladderseal.go` (decisions 14, 15) and the §6.2 types and functions in
   `timeticket.go`; `DeleteOrganization` adds the ladder key and `tts:<org>` to `deleteOnly`. **Result:** package
   compiles; callers fail to compile only at `TimeTicket` and `PutTimeTicket`. **Check:**
   `GOTOOLCHAIN=auto go test -count=1 ./server/internal/devicecache/`.
2. **[Revised 2026-12-09] Do:** ACL template lines for compiler (keys `~bp:* ~tt:* ~tts:*`, `+hget +hkeys +hdel
   +pexpireat`) and gateway (`+hget +time`); `acl_test.go` cases of §8 *ACL (PDK-1328a)*. **Check:**
   `GOTOOLCHAIN=auto go test -count=1 ./server/internal/platform/valkey/`.
3. **[New 2026-12-09] Do:** `deploy/compose/compose.yaml` (§6.3 Compose lines); `secret time_ticket_ladder_key` with
   the comment of §6.3 in `gen-prod-secrets.sh` (inside `controlplane_secrets`, after `escrow_reader_token`) and in
   `gen-dev-secrets.sh` (after `escrow_reader_token`); `gen-secrets-upgrade_test.sh` per §8 *Secret generation*.
   **Result:** `make dev-secrets` creates `.secrets/time_ticket_ladder_key`; `make up` mounts it. **Check:**
   `bash deploy/compose/scripts/gen-secrets-upgrade_test.sh`; `make lint-compose`.
4. **[Revised 2026-12-09, pass 3] Do:** `config.Loader.OptionalSecretFileReason` (§6.3) with its test;
   `server/cmd/paddock-server/ladderkey.go` with the gauge (decisions 15, 25); compiler `Config.TicketLadder`,
   `TopUpTicketLadders` (decisions 4–6, 19–21, 23), `dropLadderIfOff` called at the start of `compileOrg` (decision 18),
   `RunTimeTickets` runs both, `IssueTimeTickets` uses the new `PutTimeTicket`; `cmd/paddock-server/compiler.go` passes
   `devicecache.LadderFor(common.Development(), loadLadderKeyring(ctx, l))`. **Check:**
   `GOTOOLCHAIN=auto go test -count=1 ./server/internal/compiler/ -run 'Ladder|TimeTicket|TopUp|SwitchOff'`,
   `GOTOOLCHAIN=auto go test -count=1 ./server/cmd/paddock-server/ -run LadderKey` and
   `GOTOOLCHAIN=auto go test -count=1 ./server/internal/config/`.
5. **[Revised 2026-12-09] Do:** gateway `Deps.TicketLadder`, both counters, `checkin` uses
   `TimeTicket(ctx, org, g.d.Now(), g.d.TicketLadder)`, sets `out.TimeTicket = served.Envelope`, increments the
   counters and logs problems rate-limited (decision 7); `cmd/paddock-server/gateway.go` passes
   `devicecache.LadderFor(common.Development(), loadLadderKeyring(ctx, l))`. **Check:** `GOTOOLCHAIN=auto go test
   -count=1 ./server/internal/transport/http/device/`.
6. **[New 2026-12-09] Do:** `deploy/bundle/ci/upgrade.sh`: function `ladder_key_generated` (decision 22: the
   candidate's `$W/cand/cp/.secrets/time_ticket_ladder_key` is a regular file, mode 644, content matching
   `^[A-Za-z0-9_-]{43}$`, and `$W/prev/cp/.secrets/time_ticket_ladder_key` does not exist), called in
   `upgraded_probes` inside its step `"$1.1 $2: hosts"`, directly after `hosts_healthy`; never prints the content.
   `deploy/bundle/ci/upgrade_test.sh`: cases of §8 *Upgrade path*. **Check:** `make bundle-test`.
7. **[Revised 2026-12-09] Do:** `docs/operations/capacity.md`: the Valkey rule gains `+ organizations with the dead
   man's switch on × 28 KB + organizations × 0.2 KB` with one sentence naming ADR 0065. **[Revised 2026-12-09, pass
   3]** The terms do not depend on the rung spacing (57 slot values per laddered organization, decision 3); the
   sentence says so. **[Revised 2026-12-09, pass 4]** 57 is the maximum (`H_org / Grid + 1`, 15 to 57); the sentence
   says that 28 KB is an upper bound per organization. **Check:** `make lint`.
8. **[Revised 2026-12-09, pass 3] Do:** acceptance gate §8 TT1/TT2 (disruptive) and TT3/TT4 (not disruptive); add
   `TestTimeTicketLadderStall` to the CI regex of step *Disruptive acceptance gates*, to the `acceptance` help text in
   `Makefile`, and raise `timeout-minutes` of `acceptance-e2e` from 40 to 50 (comment: `+ ladder gate 10 min`).
   `TestTimeTicketLadderSwitchOff` (TT3) and `TestTimeTicketLadderNone` (TT4) run in the normal acceptance shards. **Check:** `make up dev-seed` then
   `PADDOCK_ACCEPTANCE_DISRUPTIVE=1 make acceptance T='TestTimeTicketLadder'`.
9. **[Revised 2026-12-09, pass 4] Do:** `changelog.d/PDK-1328a.fixed.md` with exactly:

   ```markdown
   - Dead man's switch: a stall in time-ticket issuance (for example a sealed OpenBao or a stopped compiler) could be
     counted as silence, so devices that kept checking in could lock themselves once the stall lasted the switch's
     period. The compiler now keeps pre-signed time tickets, sealed at rest, for every organization with the switch
     on, and the gateway hands each one out when it falls due. Their spacing follows the organization's period and
     warnings (7 days at the default settings, never less than 12 hours), and they reach seven spacings but at most
     14 days ahead, so devices in contact do not lock during a stall shorter than the period plus at least 3 days
     (7 days at the default settings). A device that does not reach Paddock still locks after the period; the stored
     tickets could extend that by at most 8 periods (3 at the default settings; up to 16 for a short time while a
     setting or key changes with several compilers, see RR-15). No agent update is
     needed. `./paddock secrets` (and so `./paddock upgrade`) creates the new secret file
     `.secrets/time_ticket_ladder_key` by itself; Valkey needs up to about 28 KB more per organization with the
     switch on.
   ```
   **Check:** `make changelog-check`.
10. **Do:** quality gate. **Check:** `make typecheck`; `nice -n 19 make test`.

**PDK-1328b — stall alert, runbooks and operator documentation (Risk medium; after PDK-1328a)**

11. **[Revised 2026-12-09, pass 3] Do:** `app.DMS.SwitchState`; worker ACL selectors `(%R~tt:* -@all +hkeys)`,
    `(%R~tts:* -@all +hgetall)` and the delete-only selector `(%W~bp:* %W~tt:* %W~tts:* -@all +del)`; `acl_test.go`
    cases of §8 *ACL (PDK-1328b)*. **Check:** `GOTOOLCHAIN=auto go test -count=1 ./server/internal/platform/valkey/
    ./server/internal/app/ -run 'ACL|DMS'`.
12. **[Revised 2026-12-09, pass 3] Do:** `TimeTicketProbe` (§6.4), registration in `RegisterMetrics`, wiring
    `named("time-ticket-probe", worker.NewTimeTicketProbe(app.NewDMS(runner, pool, cache, false, false), pool,
    cache, devicecache.LadderFor(common.Development(), nil)).Run)` next to `ops-probe`. **Check:** `GOTOOLCHAIN=auto go test -count=1 ./server/internal/worker/ -run
    TimeTicket`.
13. **[Revised 2026-12-09, pass 3] Do:** alerts §6.5 (seven rules, including `PaddockTimeTicketLadderDisabled`)
    plus promtool cases in `alerts_test.yml` (§8). **Check:** `make
    lint-prometheus` (promtool check and rule tests).
14. **[Revised 2026-12-09, pass 4] Do:** `docs/operations/monitoring.md`: one row per alert in *Alerts* (seven,
    including `PaddockTimeTicketLadderDisabled`), one row per metric (the seven worker gauges,
    `paddock_time_ticket_ladder_enabled` of gateway and compiler, `paddock_gateway_time_tickets_served_total{source}`
    and `paddock_gateway_time_ticket_ladder_errors_total{reason}`) in *Metrics Paddock adds for the alerts*. The row
    of `paddock_gateway_time_tickets_served_total` **MUST** say: "`source="ladder"` rises for up to one ticket
    interval (10 minutes) after every rung boundary (every 12 hours to 7 days, depending on the organization's
    settings) in normal operation; it is not a stall signal, the stall alerts use the issuance age." The row of
    `paddock_time_ticket_ladder_enabled` says: "1 when the role loaded `.secrets/time_ticket_ladder_key`, 0 when the
    ladder is off; set at start." The row of `paddock_gateway_time_ticket_ladder_errors_total` says that `read` means
    a Valkey read or clock error at the gateway. **[Revised 2026-12-09, pass 4]** The row of
    `paddock_time_ticket_ladder_min_remaining_ratio` (no row for `…_min_remaining_seconds`, which does not exist)
    **MUST** say: "Smallest share, over organizations with a ladder, of how far ahead their pre-signed time tickets
    reach compared with how far they should (the organization horizon: seven rung spacings, at most 14 days, so 3.5 to
    14 days). Above 0.9 in normal operation; `PaddockTimeTicketLadderShort` fires below 0.5."
15. **[Revised 2026-12-09, pass 4] Do:** runbook `docs/operations/revocation.md`:
    - New subsection `### Time-ticket issuance stalled` directly after the bullet list of `## Dead man's switch`,
      containing: what the ladder is (pre-signed tickets, sealed at rest, only organizations with the switch on,
      **[pass 4]** reaching seven rung spacings but at most 14 days ahead, so 3.5 to 14 days; **[pass 3]** one ticket
      per rung spacing, which follows the organization's period and warnings —
      about half the time from a ticket to the first warning, between 12 hours and 7 days, 7 days at the default
      settings; an organization whose settings leave no room for a rung gets regular tickets only, which today
      happens only on development installations); which alert means what (§6.5 names and thresholds, including
      `PaddockTimeTicketLadderDisabled`); the steps (1) check `PaddockOpenBaoSealed` and unseal
      (`docs/operations/openbao.md` §2), (2) check `PaddockRoleDown` for `paddock-compiler` and its log for "issuing
      time tickets failed" / "topping up the time-ticket ladder failed" / "time-ticket ladder key unavailable" (the
      line names the reason: `unset`, `unreadable`, `empty` or `malformed`), (3) confirm recovery:
      `paddock_time_ticket_oldest_age_seconds` below 900 and **[pass 4]** `paddock_time_ticket_ladder_min_remaining_ratio`
      above 0.9 within two rounds; that turning the switch off while OpenBao is sealed does not reach devices (the
      disarm and the bundle need signatures), so unsealing is the remedy; **[pass 4]** that devices that check in
      keep receiving pre-signed tickets for 3 to 14 days, depending on the organization's settings, do not lock during
      a stall shorter than that time minus one rung spacing plus the period, and show their first warning no earlier
      than 4 days into it; that organizations whose warnings come shortly before the end of the period (rung spacing
      below 2 days, for example period 7 with a warning 6 days before) are bridged for less (at least 3 days plus the
      period instead of up to 12), which keeps the stored tickets at most 8 per organization, and that the 30-minute
      and 24-hour alerts fire at least 3 days before the first warning even then; that routing these alerts to someone
      (Alertmanager) is required for unattended periods; that the served-by-source counter is not a stall signal
      (text of step 14); that after a loss of Valkey's data, devices receive no newer ticket until the compiler has
      issued one (`PaddockTimeTicketMissing`), so unseal and check the compiler, and that the ladder is then refilled
      within the rounds of the recovery formula below; that after 14 days and 6 hours without issuance the metadata
      `tts:<org>` expires (decision 19), so the two stall alerts resolve and `PaddockTimeTicketMissing` fires
      instead, next to `PaddockTimeTicketLadderShort`; **[pass 4]** the recovery formula, verbatim: "A rebuild of
      every ladder (after a lost or replaced ladder key, a Transit key rotation or a loss of Valkey's data) takes at
      most ⌈A / ⌊10 000 / N⌋⌉ rounds of 10 minutes, where A is the number of organizations with the switch on and N
      the largest number of pre-signed tickets per organization (3 at the default settings, at most 8). Example:
      10 000 organizations need 4 rounds (40 minutes) at the default settings and 8 rounds (80 minutes) when all have
      N = 8. Until an organization's ladder is rebuilt, a stall is not bridged for it."
    - New subsection `### Rotating the time-ticket keys`, directly after it, with two numbered procedures and the
      commands verbatim:
      **Transit key `time-ticket`:** **[Revised 2026-12-09, pass 3]** (1) `./paddock bao write -f
      transit/keys/time-ticket/rotate` (as the existing `bao` passthrough of the bundle is used in
      `docs/operations/openbao.md`); (2) take an OpenBao snapshot (`docs/operations/openbao.md` §5); (3) at once
      `./paddock compose run --rm --no-deps paddock-worker admin recompile --all`; (4) wait for the fleet: every
      active device of every organization with the switch on has checked in after the recompile (portal →
      *Devices*, last check-in after the time of step 3), plus the longest absence you accept; meanwhile the compiler
      rebuilds every ladder with the new version (recovery formula above), and `paddock_time_ticket_ladder_outdated_organizations`
      reaches 0; (5) only when both hold, retire the old version. The runbook **MUST** say: "Do not raise
      `min_decryption_version` or `min_available_version` of `transit/keys/time-ticket` and do not trim it before
      step 4 is complete"; the retirement commands themselves and their effect on the bundles' key list are
      follow-up PDK-1329 and are not documented here. A note: right after step 1, the compiler signs regular tickets
      and pre-signed tickets with the new version; devices that have not fetched a bundle with the new public key
      refuse both until their bundle updates, which is why step 3 comes at once (follow-up PDK-1329).
      **Ladder key `.secrets/time_ticket_ladder_key`:** **[Revised 2026-12-09, pass 4]** (1) in the bundle
      directory, write a new key in front of the current one without printing it; the command only acts on a file
      that holds exactly one key, counted as whitespace-separated tokens like the parser of decision 15 (not as
      lines), so running it twice never drops the key that sealed the stored tickets:
      `if [ "$(wc -w < .secrets/time_ticket_ladder_key)" -eq 1 ]; then { head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '='; echo; awk 'NF { print $1; exit }' .secrets/time_ticket_ladder_key; } > .secrets/time_ticket_ladder_key.new && chmod 644 .secrets/time_ticket_ladder_key.new && mv .secrets/time_ticket_ladder_key.new .secrets/time_ticket_ladder_key; else echo "The file does not hold exactly one key: finish the rotation in progress (steps 2 to 5) before starting a new one."; fi`;
      (2) `./paddock compose up -d --force-recreate paddock-gateway` and wait until it is healthy (`./paddock ps`); (3)
      `./paddock compose up -d --force-recreate paddock-compiler`; (4) wait until
      `paddock_time_ticket_ladder_outdated_organizations` is 0; (5) keep only the new key:
      `awk 'NF { print $1; exit }' .secrets/time_ticket_ladder_key > .secrets/time_ticket_ladder_key.new && chmod 644 .secrets/time_ticket_ladder_key.new && mv .secrets/time_ticket_ladder_key.new .secrets/time_ticket_ladder_key`
      (**[pass 4]** the first token, as the parser reads it),
      then `./paddock compose up -d --force-recreate paddock-gateway paddock-compiler`. Notes: the order gateway →
      compiler keeps a readable ladder at every moment (a rebuild without a gap); **[pass 3]** a lost key file needs
      no procedure: `./paddock secrets` creates a new one, recreate both roles, and the compiler rebuilds every ladder
      within the rounds of the recovery formula; `PaddockTimeTicketLadderUnreadable` can fire if that takes longer
      than about 30 minutes and resolves when the rebuild is complete.
    - **[pass 4]** In `docs/operations/openbao.md`, table *What stops while OpenBao is sealed*, add the row: `Time tickets` | "The
      compiler cannot sign; devices that check in receive pre-signed tickets for 3 to 14 days, depending on the
      organization's settings, and do not lock before the last of them plus the switch's period (ADR 0065), and the
      alerts of
      `docs/operations/revocation.md`, *Time-ticket issuance stalled*, fire." In §5, one sentence: "Rotating the
      `time-ticket` key has its own procedure: `docs/operations/revocation.md`, *Rotating the time-ticket keys*."
      The bullet *Time tickets* in `## Dead man's switch` of `revocation.md` gains one sentence pointing to the new
      subsection.
16. **[Revised 2026-12-09, pass 4] Do:** secrets overview and backup documentation:
    - `docs/operations/install.md` §4, after the paragraph "It writes random secrets …": "One file is special:
      `.secrets/time_ticket_ladder_key` seals the pre-signed time tickets of the dead man's switch at rest (ADR 0065).
      You need not keep it for a restore; when it is missing or replaced, the compiler rebuilds the tickets within a
      few rounds (see the recovery formula in `docs/operations/revocation.md`, *Time-ticket issuance stalled*).
      Rotate it as `docs/operations/revocation.md`, *Rotating the time-ticket keys*, describes."
    - `docs/operations/backup.md`, table *What is backed up*: the row `Bundles bucket, Valkey` becomes `Bundles
      bucket, Valkey (including the time-ticket ladder)`; one sentence below the table: "`.secrets/time_ticket_ladder_key`
      is deliberately not needed for a restore: a new key only makes the compiler rebuild the ladder over the next
      rounds (ADR 0065; recovery formula in `docs/operations/revocation.md`)."
    - `docs/operations/restore.md`, checklist item 3, appended: "Exception: `time_ticket_ladder_key` need not come
      from the store; `./paddock secrets` creates a new one and the compiler rebuilds the time-ticket ladder over the
      next rounds."
    - `docs/operations/upgrade.md`, section `### 0.1.0-alpha.12, from 0.1.0-alpha.11`, new paragraph **Time tickets of
      the dead man's switch (ADR 0065).** with: the step `secrets` creates `.secrets/time_ticket_ladder_key` (listed as
      INFO by the check); no operator action; after `up` the compiler fills the ladder of every organization with the
      switch on at up to 10 000 pre-signed tickets per round (10 minutes; 3 per organization at the default settings,
      **[pass 4]** at most 8), so `PaddockTimeTicketLadderShort` can fire until the fill completes when an installation
      needs more than about 60 000 of them (about 20 000 organizations at the default settings, about 7 500 at 8
      each); a
      rollback to 0.1.0-alpha.11 ignores the ladder, `tts:*` and the file, and an upgrade again creates a new file,
      which only means one rebuild.
17. **[Revised 2026-12-09, pass 4] Do:** `docs/compliance/residual-risks.md` RR-15: column *Risk*, append: "Pre-signed
    time tickets bridge a stall in time-ticket issuance; they are stored sealed on the control plane, one per rung
    spacing (about half the time from a ticket to the first warning, between 12 hours and 7 days), reaching seven
    spacings but at most 14 days ahead. Someone who could read them and also interpose on a device's connection could
    delay that device's switch by at most 8 periods: 3 periods at the default settings (period 30 days, warnings 3
    and 1 days before), 8 periods for a 7-day period with a 3-day or a 6-day warning. During the one round in which
    several compiler replicas apply a settings change or key rotation, a read could yield up to 16 periods. The regular time ticket read at
    the same time can add one more period, as it could before the pre-signed tickets existed." Column *Mitigation in
    Paddock*, append: "A stall in time-ticket issuance is bridged for at least 3 days plus the period (7 days plus the
    period at the default settings) by pre-signed time tickets, sealed at rest with a key only the compiler and the gateway hold, spaced so that few are stored, never
    served before they are due, deleted when the switch is turned off, and alerted after 30 minutes (ADR 0065)."
    Column *Record in the ISMS*, append: "React to `PaddockTimeTicketIssuanceStalled`, `PaddockTimeTicketLadderShort`,
    `PaddockTimeTicketLadderUnreadable` and `PaddockTimeTicketLadderDisabled`; restrict access to the control plane's
    `.secrets/`."
18. **[Revised 2026-12-09, pass 4] Do:** `changelog.d/PDK-1328b.added.md` with exactly:

    ```markdown
    - Alerts for the dead man's switch's time tickets: `PaddockTimeTicketIssuanceStalled` (no ticket issued for 30
      minutes), `PaddockTimeTicketIssuanceStalledLong` (24 hours), `PaddockTimeTicketLadderShort` (less than half of
      an organization's pre-signed tickets left), `PaddockTimeTicketMissing`, `PaddockTimeTicketLadderUnreadable` (the gateway cannot
      read or open the pre-signed tickets), `PaddockTimeTicketLadderDisabled` (the gateway or the compiler runs without
      `.secrets/time_ticket_ladder_key`) and `PaddockTimeTicketProbeStale`, backed by the worker's
      `paddock_time_ticket_*` metrics and the `paddock_time_ticket_ladder_enabled` gauge of the gateway and the
      compiler. The runbook sections "Time-ticket issuance stalled" and "Rotating the time-ticket keys" in
      `docs/operations/revocation.md` say what to do, including how long a rebuild of the pre-signed tickets takes;
      RR-15 states that the stored tickets could extend a device's switch by at most 8 periods (3 at the default
      settings; up to 16 for one round during a settings change or key rotation with several compilers).
    ```
    **Check:** `make changelog-check`; `make typecheck`; `nice -n 19 make test`.

**PDK-1328c — VM gate R6b (Risk high; after PDK-1328a)**

19. **[Revised 2026-12-09, pass 4] Do:** gate R6b §8 (development rung spacing 2 min and organization horizon 14 min
    for the gate's settings). **Check:** `make system-test VM=all T=TestDeadMansSwitchGate` green on both VMs, serially
    to any acceptance run; log the gate's duration. The suite `revoke` has a 2 h budget in `test/system/suites.txt`
    and R6b adds about 30 minutes per VM (VMs run in parallel; 14 minutes in contact, about 2 minutes of refresh, at
    most 10 minutes offline).

## 8. Tests

**Unit and integration (PDK-1328a)** — `devicecache` tests use `valkeytest.StartACL(t)` with the role users, so they
also prove the ACLs; setup and inspection use `srv.Client(t, "acceptance")`.

- `TestTicketLadderGrid` **[Revised 2026-12-09, pass 4]**: `l := LadderFor(false, nil)`; `l.Wanted(now, l.Horizon)` has
  57 entries, first `== Slot(now) ≤ now`, consecutive difference 6 h, `Unix() % 21600 == 0`; `l.Wanted(now,
  l.OrgHorizon(12h))` has 15 entries; for `LadderFor(true, nil)` `Wanted(now, Horizon)` 61 entries, 1 min, and
  `Wanted(now, OrgHorizon(1m))` 8 entries;
  zero `TicketLadder` behaves like production; `RungAt(slot, 3.5 d)` is a multiple of 302 400 s in Unix time (not of
  `time.Time.Truncate`'s year-1 grid), at or before the slot and less than 3.5 d before it.
- **[Revised 2026-12-09, pass 4]** `TestRungSpacing` (table, decision 23; spacing, then `OrgHorizon` of it): production
  `(7, [3])` → 48 h, ok, 336 h; `(30, [3, 1])` → 168 h (cap), ok, 336 h; `(30, [1])` → 168 h, ok, 336 h; `(7, [6])` →
  12 h, ok, 84 h; `(7, [])` → 84 h, ok, 336 h; `(365, [364])` → 12 h, ok, 84 h; `(365, [])` → 168 h, ok, 336 h;
  development `(8, [3, 1])` → 2 min, ok, 14 min; `(4, [1])` → 1 min, ok, 7 min; `(3, [1])` → 1 min, ok, 7 min;
  `(2, [1])` → ok false; `(1, [])` → ok false. For every `ok` row, `⌈OrgHorizon / S⌉ + 1 ≤ 8`.
- **[New 2026-12-09]** `TestParseLadderKeyring` (`ladderseal_test.go`): one token → `Keys() == 1`, `KeyID()` 16
  lower-case hex, stable for the same key; two tokens (newline-separated, trailing newline) → `Keys() == 2`, `KeyID()`
  of the first; empty, three tokens, a 31-byte or 33-byte token, standard base64 with `+`/`/`, two equal keys →
  `ErrLadderKey`; the error text never contains the input.
- **[New 2026-12-09]** `TestLadderSealBinding` (AAD binding): a rung sealed for (org A, slot S) opens for (A, S);
  fails for (B, S), for (A, S + spacing), for a keyring without its key, after flipping any byte of the header, nonce
  or ciphertext, and after replacing its `kid` header with another keyring's `kid`; two seals of the same input differ
  (fresh nonce).
- **[New 2026-12-09]** `TestLadderSealKeyring`: rungs sealed by keyring `[k1]` open under `[k2, k1]` and fail under
  `[k2]`; rungs sealed by `[k2, k1]` carry `kid(k2)`.
- `TestTimeTicketSelection` (gateway user) **[Revised 2026-12-09, pass 3]**: rung newer → rung, `ladder`; regular
  newer → regular, `issued`; equal → regular; no ladder → regular; no regular, rung present → rung; neither → nil,
  `none`; unparseable opened rung → regular, problem `invalid`; both unparseable → raw regular, `issued`; a slot
  value whose rung's `issued_at` is 2 d before the slot (a copy under rung spacing 2 d) → served, `ladder`; a rung's
  `issued_at` 6 h after its slot, exactly `Horizon/2` before it, or 1 s off the 6-hour grid → regular, problem
  `invalid`.
- **[New 2026-12-09]** `TestTimeTicketLadderFallbacks` (gateway user unless named): (a) `tt:<org>:ladder` holds a
  string (`SET` by the acceptance user) → `HGET` fails with `WRONGTYPE` → regular ticket, problem `read`, no error;
  (b) a `Cache` over the `acceptance` user (no `+time` in `users.acl.dev.tmpl`) → `TIME` fails with `NOPERM` →
  regular ticket, problem `read`, no error; (c) keyring `nil` with a ladder present → regular, problem `open`;
  (d) a ladder sealed with another key → regular, problem `open`; (e) a rung of org A copied into org B's ladder at
  the same slot, and a rung copied to another slot field of the same ladder → regular, problem `open`; (f) an opened
  rung whose `issued_at` is after its slot or `Horizon/2` or more before it → problem `invalid`; (g) `GET tt:<org>` failing (`tt:<org>` is a hash)
  → error returned.
- **[New 2026-12-09]** `TestTimeTicketClockGuard` (production grid; **[pass 3]** each slot value's rung has
  `issued_at` equal to its slot, a valid copy for any spacing): read Valkey's time `V` once with `TIME`;
  `X := Slot(V)`; ladder with values at `X−6h`, `X`, `X+6h`, `X+12h` and a regular ticket older than `X−6h`. Gateway
  `now = V` → rung `X`; gateway `now = V + 6h` (gateway ahead by one slot) → rung `X`, not `X+6h`; gateway
  `now = V + 12h` (ahead by two slots) → regular ticket, no problem counted; gateway `now = V − 6h` (gateway behind)
  → rung `X−6h`. No case serves `X+6h` or `X+12h`.
- `TestTimeTicketNeverAhead` **[Revised 2026-12-09, pass 4]**: ladder with every slot of `Wanted(Slot(T),
  OrgHorizon(S))`, once with rung spacing 12 h (15 slots) and once with 2 d (57 slots); for `now` from `Slot(T)` to
  `Slot(T) + OrgHorizon(S)` in steps of 7 min 13 s, the served `issued_at ≤ now` (with a fake gateway `now` ≤ Valkey time).
- **[New 2026-12-09]** `TestTicketLadderExpiry` (orphan expiry): after `WriteTicketLadder` with `End = E`,
  `PEXPIRETIME tt:<org>:ladder == (E + Grid)` in ms; after `PutTimeTicket` and `WriteTicketLadder`,
  `PEXPIRETIME tts:<org> == MetaExpiry`; an add that extends `End` moves the expiry; a ladder written with `End` 2 s
  ahead under a test grid of `Grid = 1 s` is gone after 4 s (`EXISTS == 0`), with no further write.
- **[New 2026-12-09]** `TestTimeTicketMetadata`: `PutTimeTicket` sets `tts:<org>.issued_at`; `WriteTicketLadder`
  sets `ladder_end`, `kv`, `kid`, **[pass 3]** `rs`; `DeleteTicketLadder` removes the ladder and those four fields and keeps
  `issued_at`; `PutTimeTicketKeys` writes `tts:current`; `TimeTicketStatus` with the worker user returns them and the
  `HKEYS` end.
- `TestDeleteOrganizationKeys` **[Revised 2026-12-09]**: `tt:<org>:ladder` and `tts:<org>` are gone and counted.
- Compiler, fake signer, fake clock and a real keyring (`tickets_test.go`). **[Revised 2026-12-09, pass 3]** Unless
  a test names other settings, armed organizations use period 7, warnings `[3]` (rung spacing 2 d, 8 distinct rungs).
  - `TestTopUpFillsArmedOnly` **[Revised 2026-12-09, pass 4]**: armed org gets 57 slots (`H_org` = 14 d), `kv`, `kid`
    and `rs = 172800`; the fake signer signed exactly 8 distinct `issued_at`, each a multiple of 2 d; an armed org
    with period 7, warnings `[6]` gets 15 slots (`H_org` = 3.5 d) and exactly 8 distinct rungs, each a multiple of
    12 h, the greatest slot `Slot(now) + 84 h`; every slot value opens (test
    keyring) to the rung with `issued_at == RungAt(slot, 2d)`; unarmed gets none; turning the switch off deletes the
    ladder in the next round (backstop); with the development grid, an armed org with period 2, warnings `[1]` (no
    ladder) gets none and its existing ladder is deleted.
  - `TestTopUpIncremental` **[Revised 2026-12-09, pass 3]**: after 6 h exactly one slot is added, exactly one rung is
    signed for it, and the past slot is pruned.
  - **[Revised 2026-12-09, pass 3]** `TestTopUpSpacingChange`: armed org with a complete ladder at `rs` = 2 d; its
    settings change to period 30, warnings `[3, 1]` → the next round rebuilds it out of place with `rs` = 7 d (3
    distinct rungs); with a budget too small for all rebuilds, an org with an outdated `rs` is rebuilt before an org
    with an outdated `kv`, even when its organization ID sorts later.
  - `TestTopUpKeyRotation` **[Revised 2026-12-09]**: newest version 2 while `kv` is 1 → ladder replaced, every rung
    with key id `time-ticket:v2`; a `SignBatch` result with another version stores nothing and leaves the v1 ladder
    complete.
  - **[New 2026-12-09]** `TestTopUpRotationNoGap`: (a) Transit rotation: inside the fake signer's `SignBatch`
    callback, the v1 ladder is still complete (57 slots, `kv = 1`) and `TimeTicket` serves its due rung; after the
    round the ladder is complete with `kv = 2`; a reader goroutine polling `HLEN` during the round never sees fewer
    than 60 fields (**[pass 4]** 57 slots because the test's default settings, period 7 with warnings `[3]`, give
    `H_org` = 14 d; plus `kv`, `kid`, `rs`). (b) Ladder-key rotation: ladders sealed under `[k1]`; compiler
    keyring `[k2, k1]` → round rebuilds them under `kid(k2)`; a gateway keyring `[k2, k1]` serves a rung before,
    during (inside the `SignBatch` callback) and after the round. (c) **[Revised 2026-12-09, pass 4]** Budget: 1 300
    armed orgs with period 7, warnings `[6]` (8 rungs each, `H_org` = 3.5 d) and outdated `kv` → after round 1 every
    org has a complete ladder (1 250 rebuilt, 50 still on v1), after round 2 all on v2; no org without a ladder at
    any point.
  - `TestTopUpCap` **[Revised 2026-12-09, pass 4]**: 1 300 armed orgs with period 7, warnings `[6]` and no ladder
    (8 distinct rungs each, 10 400 in total) → the first round signs exactly 10 000 distinct rungs, all with
    `issued_at` ≤ those of the unsigned remainder.
  - `TestTopUpIndependent`: signer fails for the regular batch only → ladder still pruned and topped up; fails for
    the ladder only → regular ticket stored.
  - **[New 2026-12-09]** `TestTopUpWithoutKeyring`: keyring `nil` → regular tickets stored, no ladder written, an
    unarmed org's ladder still deleted, `ErrLadderKeyUnavailable` returned.
  - **[Revised 2026-12-09, pass 3]** `TestTopUpWhileSealed`: key reader whose `PublicKeys` fails and signer that fails
    every call → an unarmed org's ladder is deleted, an armed org's past slots are pruned, nothing is signed or
    written, `tts:current` is unchanged, and the returned error wraps the `PublicKeys` error.
  - **[New 2026-12-09]** `TestSwitchOffDeletesLadderAtOnce` (deletion latency): armed org with a complete ladder;
    switch set off in the database; `Compile(ctx, []statechange.Event{{OrganizationID: org, Scope: ScopeOrg, ID:
    org}})` with a signer and key reader that fail every call (sealed OpenBao) → `Compile` returns an error, and the
    ladder key does not exist and `tts:<org>` has no `ladder_end` immediately after it returns; with the switch on,
    the same call leaves the ladder untouched; a device-scope event never reads the switch.
  - **[Revised 2026-12-09, pass 3]** `TestTopUpRechecksSwitch` (write, then re-read): the switch is turned off in the
    database between the round's first read and its write (the fake signer callback flips it) → after the round
    returns, `tt:<org>:ladder` does not exist and `tts:<org>` has no `ladder_end`; the same with settings changed to
    ones that give no ladder (development grid, period 2, warnings `[1]`). **[Revised 2026-12-09, pass 4]** Failing
    re-read: with `SetLadderRecheck` returning an error for org A only (orgs A and B armed) → after the round,
    `tt:<A>:ladder` does not exist and `tts:<A>` has no `ladder_end`, B's ladder is complete, and the returned error
    wraps the re-read error (`errors.Is`). No assertion on timing, no constant `ladderWriteBudget`, no relation to
    `Debounce`.
  - `TestLadderKeepsDeviceInContactThroughStall` (R1) **[Revised 2026-12-09, pass 3]**: period 7, warnings `[3]`
    (rung spacing 2 d); healthy rounds for 1 h, then the signer fails for good; simulate 10 days of check-ins every 5
    min with `TimeTicket(now)` and the agent's rule (`timeticket.Verify` with the fake key, accept if newer); the
    uptime since the last accepted ticket never exceeds 2 d 5 min, so the first warning (4 d) and the 7-day period are
    never reached; every served `issued_at ≤ now`.
  - **[Revised 2026-12-09, pass 4]** `TestLadderDeferralBound` (decision 24): for each configuration — production
    period 7, warnings `[3]`; production period 30, warnings `[3, 1]`; production period 7, warnings `[6]`;
    development period 2, warnings `[1]` — and for every read instant `R = T0 + j·Grid`, `j = 0 … S/Grid` (one full
    rung cycle; `j = 0 … 60` for the no-ladder case), on an empty Valkey: run one `TopUpTicketLadders` at fake time
    `R`, read every slot value of `tt:<org>:ladder` with the `acceptance` user and open it with the test keyring
    (`HGETALL`; the plain envelopes are also captured from the fake signer). Compute, with the agent's rule
    (`timeticket.Verify`, accept if newer, reset to 0), the largest deferral of the self-lock that these rungs can
    yield in any order and timing; the deferral is the uptime at the self-lock minus one period. Assert, with the bound written out in
    the test independently of the code (`H_org = min(H, 7·S)`, `N = ⌈H_org / S⌉ + 1`, `D_max = N · P · u`, with `S`
    written as a literal per configuration): `N ≤ 8` and `D_max ≤ 8 · P · u`; the deferral never exceeds `D_max` at
    any `R`; its maximum over all `R` equals the bound up to the test's one-second resolution, with `N` = 8, 3 and 8
    for the three production configurations; and it is 0 for the
    development no-ladder configuration (no ladder exists at any `R`). The regular ticket is deliberately not handed
    to the device (it is the pre-existing extra period of decision 24).
  - `TestLadderOfflineDeviceStillLocks` (R2) **[Revised 2026-12-09]**: same setup; the device stops checking in at
    day 2; the newest ticket it holds has `issued_at ≤` day 2, so with no further check-in its uptime count reaches a
    7-day period at day 9. Also: after the ladder ends (day 14 + 1 h without issuance), served tickets stop advancing
    (documents the bound).
- Gateway (`device_test.go`) **[Revised 2026-12-09]**: `tt:<org>` 2 h old, ladder present → check-in response carries
  the current-slot rung; counter `source="ladder"` incremented; a ladder that holds a string → check-in `200` with the
  regular ticket and `reason="read"` incremented; offboarded device still receives no ticket.
- **[New 2026-12-09]** `TestLoadLadderKeyring` (`server/cmd/paddock-server/ladderkey_test.go`): variable unset, file
  missing, empty or malformed → `nil` and one error log line without content; one and two keys → keyring with
  `Keys()` 1 and 2. **[Revised 2026-12-09, pass 3]** The log line's `reason` is `unset`, `unreadable`, `empty` and
  `malformed` respectively; after each case `testutil.ToFloat64(metricLadderEnabled)` is 0 for `nil` and 1 for a
  keyring (cases run sequentially; the gauge is package-global).
- **[Revised 2026-12-09, pass 3]** `TestOptionalSecretFileReason` (`server/internal/config/config_test.go`): unset →
  `("", "unset")`; path to a missing file → `("", "unreadable")`; whitespace-only file → `("", "empty")`; file with
  ` v \n` → `("v", "")`; `OptionalSecretFile` returns `ok` exactly when the reason is `""`; no case records a loader
  problem.

**ACL (PDK-1328a)** **[Revised 2026-12-09]** in `acl_test.go`: allowed compiler `HGET/HKEYS/HDEL/PEXPIREAT
tt:x:ladder`, `HSET/HDEL/PEXPIREAT tts:x`; gateway `HGET tt:x:ladder`, `TIME`; denied gateway `HSET`/`HDEL`/`DEL
tt:x:ladder`, gateway `HGETALL tts:x`.

**ACL (PDK-1328b)** **[Revised 2026-12-09]**: allowed worker `HKEYS tt:x:ladder`, `HGETALL tts:x`, `HGETALL
tts:current`, `DEL tts:x`; **keep denied** `{"worker", "GET", "tt:x"}` and `{"worker", "HGETALL", "tt:x"}`; add
denied worker `HGET tt:x:ladder`, `HGETALL tt:x:ladder`, `HSET tt:x:ladder f v`, `HSET tts:x f v`, `GET tts:x`.

**Secret generation (PDK-1328a)** **[New 2026-12-09]** in `gen-secrets-upgrade_test.sh`: the array `offboard`
becomes `added` = the four offboard files plus `time_ticket_ladder_key` (an installation of 0.1.0-alpha.11 lacks it);
every check that names "four" uses `${#added[@]}`; one more check per scenario: `time_ticket_ladder_key` is a single
43-character token of `[A-Za-z0-9_-]` that decodes (`base64 -d` after mapping `-_` to `+/` and padding) to 32 bytes.
The existing checks (every existing file byte-identical, mode 644, no value printed, a further run changes nothing)
apply to it unchanged.

**Upgrade path (PDK-1328a)** **[New 2026-12-09]**: the CI job `upgrade` (0.1.0-alpha.11 → this tree) runs
`ladder_key_generated` in steps 5 and 9 (decision 22; step 9 sees a new key, because the second upgrade copies the
previous release's `.secrets/` again, which is the "changed key" case and must leave the hosts healthy).
`deploy/bundle/ci/upgrade_test.sh` covers `ladder_key_generated`: passes for a 43-character file with mode 644 and no
file in the previous directory; fails for a missing file, mode 600, 44 characters, and a file present in the
previous directory; its output never contains the file content.

**Unit (PDK-1328b)** **[Revised 2026-12-09, pass 3]**

- `TestTimeTicketProbe` **[Revised 2026-12-09, pass 4]** (ratios compared with a tolerance of 1e-9): two armed orgs
  with period 7, warnings `[3]` (`H_org` = 14 d; ticket ages 5 min and 40 min, ladders ending in 13 d and 3 d, both on
  the current `kv`/`kid` and `rs = 172800`), one unarmed with no metadata → armed 2, laddered 2, oldest 2400, missing
  0, min remaining ratio 3/14, outdated 0; an org with period 7, warnings `[3]` and a ladder ending in 6 d (ratio 6/14)
  next to an org with period 7, warnings `[6]` (`H_org` = 3.5 d, `rs = 43200`) and a ladder ending in 3 d (ratio 6/7)
  → min remaining ratio 3/7 (the ratio, not the shorter remaining time, decides); an armed org without `issued_at` →
  missing 1; an armed org whose `kid` differs from `tts:current` → outdated 1; **[pass 3]** an armed org whose `rs`
  differs from the computed spacing → outdated 1; an armed org without a ladder whose settings give none (probe built
  with the development grid, period 2, warnings `[1]`) next to one laddered org (period 8, warnings `[3, 1]`,
  `H_org` = 14 min, `rs = 120`) whose ladder ends 7 min ahead → armed 2, laddered 1, min remaining ratio 0.5,
  outdated 0; only such no-ladder orgs armed → laddered 0, min remaining ratio 0; a laddered org without a ladder →
  min remaining ratio 0; no armed org → all 0; a Valkey error → gauges unchanged, last-success unchanged, error
  returned.
- `TestDMSSwitchState` **[Revised 2026-12-09, pass 3]**: system principal of org A reads A's settings (enabled,
  period, warnings); without organization context fails closed.
- promtool: each alert fires at its threshold and does not fire just below it; **[pass 4]**
  `PaddockTimeTicketLadderShort` fires for laddered 1 and min remaining ratio 0.49 after 1 h, does not fire for 0.5,
  and does not fire for 0.49 during 59 minutes followed by 0.95; `PaddockTimeTicketLadderShort` does not
  fire with no armed organization; **[pass 3]** `PaddockTimeTicketLadderShort` does not fire with armed > 0, laddered
  = 0 and min remaining = 0; `PaddockTimeTicketProbeStale` fires on absence while the worker is up;
  **[Revised 2026-12-09, pass 3]** `PaddockTimeTicketLadderUnreadable` fires after 30 minutes of `open` errors and
  after 30 minutes of `read` errors, not for 10 minutes of either followed by none; `PaddockTimeTicketLadderDisabled`
  fires for `paddock_time_ticket_ladder_enabled{role="paddock-gateway"} 0` after 10 minutes with label
  `role="paddock-gateway"`, the same for `role="paddock-compiler"`, does not fire for 1 or for 9 minutes of 0
  followed by 1, and does not fire for a series of another role.

**[Implementation note 2026-12-09]** Development settings use DB-valid periods ≥ 7 (`organization_dms_settings`
checks `period_days BETWEEN 7 AND 365`): 7/[4] (rung spacing 1 min, organization horizon 7 min, as 4/[1]) replaces
4/[1] in TT1/TT2, and 7/[6] (no ladder, as 2/[1]) replaces 2/[1] in TT4 and the no-ladder test cases.

**Acceptance (PDK-1328a)** — `test/acceptance/dms_ticket_ladder_test.go`. Setup: acme's switch on (org
administrator with step-up; **[Revised 2026-12-09, pass 3]** settings per test below, because the rung spacing
follows them), cleanup turns it off; one simulated device (`activeDevice`), its bundle fetched with `Fetch`, keys from
`bundle.Keys.TimeTicket`.

- `TestTimeTicketLadderStall`, skipped unless `PADDOCK_ACCEPTANCE_DISRUPTIVE=1`; **[Revised 2026-12-09, pass 3]**
  settings period 4, warnings `[1]` (development rung spacing 1 min, decision 23). **[Revised 2026-12-09, pass 4]**
  The organization horizon is 7 min, so a stall is bridged by rungs up to at least 6 min after the last successful
  top-up `t0` (decision 24). Therefore, before stopping the compiler (TT1) and before restarting OpenBao (TT2), the
  test **MUST** wait up to 90 s until `valkeyCLI(t, "acceptance", "HGET tt:<acme>:ladder rs")` is `60` and
  `HLEN tt:<acme>:ladder` is at least 11 (8 slots plus `kv`, `kid`, `rs`), and then up to 60 s until
  `HGET tts:<acme> issued_at` changes once more (a further round has begun, so the top-up of the round before is
  complete and at most about 35 s old). TT2
  records the time before `restartOpenBao`; its 4-minute loop **MUST** start within 2 minutes of it, else the test
  fails with a message naming the 7-minute organization horizon (a slower OpenBao restart would leave fewer than 3
  rungs in the loop; it is not a skip):
  - **TT1 compiler stopped:** `stack.Compose(ctx, nil, "stop", "paddock-compiler")` (cleanup: `start`); check in every
    15 s for 4 min. Every served ticket verifies with `timeticket.Verify`, has `issued_at ≤ ServerTime`, and at least
    3 distinct `issued_at` values newer than the last regular ticket appear, each a whole minute.
  - **TT2 OpenBao sealed:** state found with `getAutoUnseal`; if not `disabled`, disable it (`restoreAutoUnseal(t,
    "disabled")`); `restartOpenBao(t)`; wait until `Seal.Sealed`; same 4-minute loop and assertions. Cleanup:
    `unsealDevelopment(t)`, `restoreAutoUnseal(t, found)`.
  - **[New 2026-12-09]** In both, `valkeyCLI(t, "acceptance", "HGET tt:<acme>:ladder <a wanted slot>")` returns a value
    that does not contain the substring `"payloadType"` (the rung is sealed at rest).
- **[New 2026-12-09]** `TestTimeTicketLadderSwitchOff` (TT3, not disruptive, deletion latency; **[pass 3]** settings
  period 30, warnings `[3, 1]`, development rung spacing 13 min): switch on; wait up to
  90 s until `EXISTS tt:<acme>:ladder` is 1; turn the switch off through `PUT /api/v1/settings/dms`; poll `EXISTS`
  every second; it **MUST** be 0 within 30 s of the `PUT` response, and stay 0 at three more polls 31 s apart (one full
  development ticket round). Log the measured latency.
- **[Revised 2026-12-09, pass 3]** `TestTimeTicketLadderNone` (TT4, not disruptive, documented limit): settings period
  2, warnings `[1]` (development: no ladder); switch on; `EXISTS tt:<acme>:ladder` is 0 at four polls 31 s apart
  while the `issued_at` of the check-in's time ticket advances at least once (regular tickets still flow).

**VM gate R6b (PDK-1328c)** — new subtest `issuance stalled: in contact no lock, offline lock` of
`TestDeadMansSwitchGate`, after `warnings, then the self-lock` and before `switch off: nothing happens`:

1. Reset: `sudo rm -f /run/paddock/revoke-would-reboot /var/lib/paddock/revoke/state.json`, `target.format(t)`; wait
   (`Until`, `d.Checkin`) for a fresh ticket and `triggered == false`.
2. `vm.Together(t, "R6b", "stop compiler", …)` runs `compose(t, "stop", "paddock-compiler")`; cleanup and failure
   path start it again (`Together` "start compiler"; on failure `portal.Compose(context.Background(), "start",
   "paddock-compiler")`).
3. **In contact [Revised 2026-12-09, pass 4]:** for `dmsPeriod + 6` = 14 minutes from the stop, `d.Checkin()` every
   60 s; after each, `issue(d) == ""`, no `/run/paddock/revoke-would-reboot`. At the end: `ticket_at` advanced at
   least 6 times, `triggered == false`, `target.slots(t) == 2`. Derivation (decision 24, gate settings period 8,
   warnings `[3, 1]`: `S` = 2 min, `H_org` = 14 min): the last successful top-up `t0` lies at most about 30 s before
   the stop, and the ladder holds rungs at every even minute up to more than `t0 + 12` min, so at least 6 rung
   boundaries fall into the first 12 minutes after the stop, each followed by a check-in by minute 13; a device in
   contact shows its first warning no earlier than `t0 + 17` min, more than 16.5 minutes after the stop, so 14 minutes
   leave a margin of 2.5 minutes while the stall still exceeds the period by 6 minutes. The earlier `2*dmsPeriod + 2`
   = 18 minutes would reach the first warning and **MUST NOT** be used; the assertions themselves (no warning, no
   self-lock, 2 keyslots, advancing `ticket_at`) are unchanged.
4. **Offline, issuance stalled [Revised 2026-12-09, pass 4]:** after 14 minutes the ladder written before the stop
   may hold no further rung (its last rung can lie as early as 11.5 minutes after the stop), so the step first
   refreshes it: `Together` "start compiler"; wait (`Until`, `d.Checkin` every 5 s, at most 3 minutes) until
   `ticket_at` has advanced at least 3 times since the start (regular tickets every 30 s; at most the first advance
   can still come from the old ladder, so at least one complete round with its top-up lies before the third);
   `Together` "stop compiler" again; then wait for a fresh ticket (`Until … at.After(before)` as in R6, at most
   3 minutes; the refreshed ladder serves the next rung within 2 minutes), `blockStack(d, true)`; self-lock seen
   within `dmsPeriod + 2` minutes and not before `dmsPeriod − 0.25`; `target.slots(t) == 0`. Cleanup:
   `blockStack(d, false)`. The assertions are those of the previous version of this step; only the refresh before
   them is new.
5. `Together` "start compiler" before the subtest returns.

The existing R6 subtests and their assertions **MUST NOT** change.

## 9. Acceptance criteria [Revised 2026-12-09, pass 4]

- **DMS-STALL-1 (device user, R1):** Given acme's switch on and the compiler stopped (or OpenBao sealed) for longer
  than the period, when the device keeps checking in, then its user sees no lock warning and the device does not lock
  (R6b step 3; TT1/TT2; `TestLadderKeepsDeviceInContactThroughStall`).
- **DMS-STALL-2 (organization administrator, R2):** Given the same stall, when the device is cut off from Paddock,
  then it locks after the period of uptime, as the administrator configured (R6b step 4;
  `TestLadderOfflineDeviceStillLocks`; existing R6).
- **DMS-STALL-3 (platform operator, R4):** Given an organization with the switch on, when no time ticket is issued for
  30 minutes, then the operator sees `PaddockTimeTicketIssuanceStalled` in Prometheus (and in Alertmanager when
  routed), and `PaddockTimeTicketLadderShort` when **[Revised 2026-12-09, pass 4]** an organization's rungs reach
  less than half of its organization horizon ahead (promtool tests, `TestTimeTicketProbe`).
- **DMS-STALL-4 (platform operator):** Given the alert, when they open `docs/operations/revocation.md`, then
  *Time-ticket issuance stalled* tells them the cause checks and the remedy, and *Rotating the time-ticket keys* the
  rotation procedures.
- **DMS-STALL-5 (reviewer):** No rung is ever served before its `issued_at` by both the gateway's and
  Valkey's clock (`TestTimeTicketNeverAhead`, `TestTimeTicketClockGuard`), and `agent/`, `pkg/` and the revocation
  path are unchanged (`git diff --stat` of the PRs).
- **[New 2026-12-09] DMS-STALL-6 (reviewer):** Given a stored ladder, when its values are read from Valkey,
  then they are sealed (no `payloadType` in clear, TT1/TT2), and a rung moved to another organization or slot is not
  served (`TestLadderSealBinding`, `TestTimeTicketLadderFallbacks` (e)).
- **[New 2026-12-09] DMS-STALL-7 (organization administrator):** Given the switch on and a ladder stored, when the
  administrator turns the switch off, then the ladder is gone within 30 s and is not re-created while the switch is off
  (TT3, `TestSwitchOffDeletesLadderAtOnce`, `TestTopUpRechecksSwitch`).
- **[New 2026-12-09] DMS-STALL-8 (platform operator):** Given an installation of 0.1.0-alpha.11, when they run
  `./paddock upgrade`, then `.secrets/time_ticket_ladder_key` exists afterwards without any step of theirs (CI job
  `upgrade`, `ladder_key_generated`; `gen-secrets-upgrade_test.sh`), and a lost or replaced key only makes the gateway
  serve regular tickets until the next compiler round (`TestTimeTicketLadderFallbacks` (d),
  `TestTopUpRotationNoGap` (b)).
- **[New 2026-12-09] DMS-STALL-9 (platform operator):** Given a rotation of the `time-ticket` key or of the ladder key
  performed as the runbook says, then every armed organization has a servable ladder at every moment
  (`TestTopUpRotationNoGap`).
- **[Revised 2026-12-09, pass 4] DMS-STALL-10 (reviewer, R2):** Given a laddered organization, when all
  values of its stored ladder are read at any moment and applied in any order,
  then its self-lock is deferred by at most `⌈H_org / S⌉ + 1` periods, at most 8 for every configuration in steady
  state and up to 16 for one round during a settings change or key rotation with several compiler replicas — 8 for
  period 7 with warning 3, 3 at the default settings, 8 for period 7 with warning 6 — and an organization whose
  settings give no ladder has none (`TestLadderDeferralBound`, `TestRungSpacing`, TT4); RR-15 and the changelog state
  that bound and RR-15 names the pre-existing extra period of the regular ticket.
- **[Revised 2026-12-09, pass 3] DMS-STALL-11 (platform operator):** Given the gateway or the compiler started without
  a usable `.secrets/time_ticket_ladder_key`, then the operator sees `PaddockTimeTicketLadderDisabled` for that role
  after 10 minutes and the role's log names the reason (`TestLoadLadderKeyring`, promtool); given a gateway whose
  ladder reads fail for 30 minutes, they see `PaddockTimeTicketLadderUnreadable` (promtool).
- **[Revised 2026-12-09, pass 3] DMS-STALL-12 (platform operator):** Given an organization with the switch on whose
  settings give no ladder, then no ladder alert fires because of it (`TestTimeTicketProbe`, promtool), while
  `PaddockTimeTicketMissing` and the stall alerts still cover its regular tickets.

## 10. Degrees of freedom

- Internal helper names, the order of statements inside `TopUpTicketLadders` that the decisions do not fix, log
  field names.
- Whether `TicketLadderState` and the prune run in one `DoMulti`.
- Test table layout and helper functions in tests.
- The exact wording of the runbook prose around the binding content of steps 15 and 16.
- **[New 2026-12-09]** How the rate limit of the problem log line (decision 7) is implemented, as long as it logs at
  most once per minute per process and never logs ticket content.
- **[New 2026-12-09]** If `TIME` turns out to be allowed for the `acceptance` user, `TestTimeTicketLadderFallbacks`
  (b) **MAY** use a `Cache` over another role user that lacks `+time` and has `+get` on `tt:*`; if none exists, the
  case is dropped and the TIME branch is covered by a unit test of the selection function with an injected error.

## 11. Stop conditions

Stop and report to the maintainers if:

- any change in `agent/**`, `pkg/**`, `agent/internal/revoke/**` or `agent/cmd/paddock-revoke/**` seems necessary
  (two-person rule; report it to the maintainers before implementation);
- a Valkey ACL change beyond decision 9 seems necessary;
- the agent refuses a rung in TT1/TT2 or R6b (the design assumes rungs are indistinguishable from regular tickets);
- the initial fill of a realistic installation would exceed one minute per round with `MaxRungsPerRound`;
- a new dependency, migration, audit code or API change seems necessary;
- the CI disruptive job cannot hold the new gate within 50 minutes;
- the suite `revoke` exceeds its 2 h budget in `test/system/suites.txt` with R6b (a budget change needs the maintainers'
  approval);
- **[New 2026-12-09]** a change to `deploy/bundle/paddock`, `upgrade.sh` or `upgrade-check.sh` seems necessary for the
  secret to be generated or checked during an upgrade;
- **[New 2026-12-09]** Compose refuses the new top-level secret on the CI lab or bundle smoke topologies
  (`deploy/bundle/ci/compose.ci*.yaml`) or `make lint-compose` / `./paddock check` reject it;
- **[Revised 2026-12-09, pass 3]** the post-write re-read of decision 6.6 cannot observe a switch change committed
  before it starts (for example because `InOrgSnapshot` reuses a transaction or snapshot opened before the write);
- **[Revised 2026-12-09, pass 3]** the gateway would need the organization's settings, `rs` or any additional Valkey
  command or round trip to serve a rung (decision 7 forbids it);
- **[Revised 2026-12-09, pass 3]** `TestLadderDeferralBound` finds a deferral above the documented bound, or a
  maximum below it for a production configuration (the ADR's formula would then be wrong and needs the architect);
- **[Revised 2026-12-09, pass 4]** R6b step 3 sees fewer than 6 advances or a warning within 14 minutes, or TT1/TT2
  see fewer than 3 rungs, although the waits of §8 held (the timing derivation of decision 24 would then be wrong;
  do not lengthen or shorten the windows on your own);
- **[Revised 2026-12-09, pass 4]** closing the fill race of decision 6 would need `WATCH` or any other ACL change.

## 12. Risks and open points [Revised 2026-12-09, pass 4]

| Risk | Countermeasure |
| --- | --- |
| **[pass 4]** Someone who could read the stored ladder and also interpose on a device's connection could delay that device's switch by up to `⌈H_org / S⌉ + 1` periods (3 at the default settings, 8 for period 7 with warning 3, at most 8 in every configuration in steady state, up to 16 for one round during a settings change or key rotation with several compiler replicas; the regular ticket of the same read adds one pre-existing period) | Rung spacing and organization horizon per organization (decision 23); rungs sealed at rest with a key only compiler and gateway hold; 14-day horizon; immediate deletion on switch-off; expiry; the worker cannot read rungs; bound tested (`TestLadderDeferralBound`); RR-15 |
| **[pass 4]** Narrow warning leads (`S` below 2 days) get a shorter organization horizon, so a stall is bridged for less (at least 3 days plus the period at `S` = 12 h instead of up to 12 days) | Maintainer decision accepted it; the 30-minute and 24-hour alerts fire at least 3 days before the first warning; runbook names it (§7 step 15); no restriction of warning days in validation |
| **[pass 4]** Stall longer than `H_org − S + P` | Alerts after 30 min / 24 h / half the organization horizon left; runbook; RR-15 |
| **[pass 3]** Organizations whose settings give no ladder are not bridged | Not reachable in production with today's validation; development only; documented limit; ladder alerts exclude them (decision 23, §6.4) |
| Gateway clock ahead releases rungs early | Clock guard (earlier of gateway and Valkey clock); NTP stays the operator's duty |
| **[pass 4]** Initial fill after the upgrade (3 to 8 distinct rungs per armed organization) | Cap per round by distinct rungs, near rungs first; `PaddockTimeTicketLadderShort` waits 1 h; upgrade note with the threshold (step 16) |
| Compiler and gateway on different grids (misconfigured `PADDOCK_ENV`) | The gateway finds no rung or rejects it as `invalid` and serves the regular ticket: today's behaviour |
| **[pass 3]** Lost or replaced ladder key | Fallback to regular tickets, counted; rebuild within `⌈A / ⌊10 000 / N_max⌋⌉` rounds; `PaddockTimeTicketLadderDisabled` when a role has no key, `PaddockTimeTicketLadderUnreadable` if open or read errors persist |
| **[pass 3]** Rotation of `time-ticket` while devices lack the new public key | Runbook order (rotate, snapshot, recompile at once, wait for the fleet, then retire); devices without the new key refuse regular tickets and rungs until their bundle updates; PDK-1329 (ladder follows the regular tickets' issuing version) |
| Several compiler replicas sign the same rungs | Accepted (ADR 0065 decision 2): equal results, atomic writes |
| **[pass 4]** Several compiler replicas: a fill on an old state mixes two spacings or keys in one ladder | Accepted, self-healing in the next round (decision 6; ADR 0065 decision 2); at most 16 distinct rungs readable for that round; only during a settings change or key rotation |
| **[pass 3]** A top-up write in flight at the moment of a switch-off | Write, then re-read the switch and delete (decision 6.6); the handler's deletion after the commit (decision 18); round backstop; expiry |
| **[pass 3]** A settings change leaves the old spacing in the stored ladder until it is rebuilt | Spacing rebuilds go first (decision 6.4); `outdated` gauge includes `rs` |

Open points, with the chosen default:

1. Horizon 14 days — decided by the maintainer. **[pass 3]** Spacing per organization (maintainer decision, option A) replaces
   the fixed 6-hour spacing; the 6-hour grid stays as slot grid and floor.
2. ADR 0065 was accepted on 2026-12-09 after the review of this revision.
3. **[New 2026-12-09]** No dedicated "secrets overview" document exists; `docs/operations/install.md` §4 serves as it
   (step 16). If the maintainers want a separate page, that is a documentation follow-up.
4. **[Revised 2026-12-09, pass 3]** The cap `S ≤ H/2` is the architect's addition to the maintainer's rule (maintainer decision says "about
   (period − largest warn day)/2"): without it, a gap `P − W` above 28 days (for example period 30 with warning 1)
   gives a spacing above the horizon, and the ladder can hold no future rung. Default: the cap stays. The worst-case
   deferral of 29 periods for `P − W` = 1 day follows from maintainer decision as decided; default: documented, no further limit.
   **[Revised 2026-12-09, pass 4]** Closed by maintainer decision: the cap `H/2` is confirmed, and the organization horizon
   `H_org = min(H, 7·S)` limits every configuration to 8 rungs; the 29-period limit no longer exists.
