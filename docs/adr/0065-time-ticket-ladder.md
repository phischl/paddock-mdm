# 0065 — Pre-signed time tickets keep the dead man's switch independent of issuance stalls
Status: Accepted (maintainer decisions 2026-12-09; proposed by the architect 2026-12-09; ticket PDK-1328; revised 2026-12-09 after design review 1, see
*Revision 2026-12-09* at the end; revised again in pass 3 after design review 2, see *Revision 2026-12-09 (pass 3)*; revised in pass 4 after design
review 3 and the maintainer's decisions, see *Revision 2026-12-09 (pass 4)*).
Plan: `docs/plans/M4c.2-time-ticket-ladder.md`.

Sections changed by the revision carry the marker **[Revised 2026-12-09]**; new sections carry **[New 2026-12-09]**.
Sections changed or added in pass 3 carry **[Revised 2026-12-09, pass 3]**; in pass 4,
**[Revised 2026-12-09, pass 4]**.

## Context

- Agent design contract point 8: if the server is unreachable the device works normally; the agent never locks,
  wipes or blocks on its own initiative, except through the dead man's switch when an organization enables it. The
  switch measures *silence*: uptime in which the device did not reach Paddock (architecture §12.6, plan M4c
  decisions 14–16, RR-15, RR-65).
- The only contact proof the device accepts is a **time ticket** `{organization_id, issued_at}`, a DSSE envelope of
  payload type `application/vnd.paddock.time-ticket.v1+json` signed with the OpenBao Transit key `time-ticket`
  (Ed25519). Its public keys reach the device in every v2 bundle (`keys.time_ticket`, all key versions). The agent
  (`agent/internal/agent/dms.go`, `acceptTicket`) resets its counter only for a ticket whose signature verifies, whose
  organization matches and whose `issued_at` is newer than the last accepted one. It ignores the wall clock and has
  no upper bound on `issued_at`.
- The compiler signs one ticket per organization every 10 minutes (`RunTimeTickets`, development 30 s) into Valkey
  `tt:<org>`; the gateway returns `tt:<org>` with every successful check-in. When the compiler cannot sign (OpenBao
  sealed, compiler role stopped, Transit failure) it logs and retries; the gateway keeps returning the last ticket,
  which the device has already accepted.
- Consequence: a stall in time-ticket issuance could be counted as silence. Once a stall lasts the switch's period,
  every armed device of the organization locks itself although it checks in regularly. That contradicts contract
  point 8 for devices that are still in contact. Pre-existing since the switch was introduced (0.1.0-alpha.2, behind
  `PADDOCK_REVOCATION_ENABLED`).
- Every server signing key lives in OpenBao Transit (ADR 0006, architecture §13.1). A sealed OpenBao stops every
  server-side signature at once. TLS is not a trust anchor for integrity or for the revocation path (ADR 0040,
  RR-64).
- `paddock-revoke` checks the self-lock token's signature, device and `elapsed ≥ period_days` from the token, with
  `elapsed` passed by `paddockd` (`--elapsed-seconds`). It never sees time tickets.

Requirements this decision must meet:

- **R1** A stall of ticket issuance that is longer than the period does not lock a device that keeps checking in.
- **R2 [Revised 2026-12-09, pass 3]** A device that does not reach Paddock still locks after the period of uptime.
  Bounded residual: someone who could read the stored ladder and also interpose on a device's connection could delay
  that device's switch. The agent accepts every strictly newer ticket, so the delay is counted in periods, not in
  horizon days: at most `N = ⌈H_org / S⌉ + 1` periods, where `N` is the number of distinct pre-signed tickets one
  read of the ladder yields (decision 12; 3 periods at the default settings). Encryption at rest (decision 7) limits
  who can read the ladder; the per-organization rung spacing and horizon (decision 12) limit `N`.
  **[Revised 2026-12-09, pass 4]** With the organization horizon `H_org = min(H, 7·S)`, `N ≤ 8` for every
  configuration, so the residual is at most `8 · P` in steady state and up to `16 · P` for one round during a
  settings change or key rotation with several compiler replicas; the regular ticket returned by the same read can
  add one more period, which is pre-existing (decision 12). The residual is recorded in RR-15.
- **R3** Only existing signing keys and trust anchors; no change to the revocation path (two-person rule) unless
  unavoidable.
- **R4** Operators learn about a stall well before the shortest enabled period (7 days in production).
- **R5** No new dependency.

## Options

### A — Count an authenticated check-in as contact (agent change)

The agent resets its counter on any successful check-in, or on a check-in that repeats the stored ticket.

- \+ Simple; works whatever the signer's state.
- − The response is not signed; only TLS vouches for it, which ADR 0040 excludes as an integrity anchor. A repeated
  ticket is replayable. Breaks R2.
- Rejected.

### B — A fresh, device-bound liveness proof per check-in

The device sends a nonce; the gateway answers with `{device_id, nonce, issued_at}` signed by a Transit key.

- \+ Bound to the request; not replayable; independent of the compiler role.
- − Every existing server key is in OpenBao: a sealed OpenBao or a Transit failure, the main root cause, stops this
  proof together with the tickets. It only covers a stopped compiler.
- − One Transit signature per check-in (every device every ~5 minutes): a load OpenBao does not carry today.
- − Needs a new payload type, a new agent acceptance path and new keys in the bundle: an agent change in the switch,
  and a gateway that holds a signing capability.
- A key held by the gateway outside OpenBao would survive a seal but is a new trust anchor (breaks R3). Rejected.

### C — A ladder of pre-signed tickets, released by the gateway when due (chosen) [Revised 2026-12-09]

While signing works, the compiler signs ordinary time tickets for future instants (the **ladder**, 14 days ahead;
**[Revised 2026-12-09, pass 3]** one **rung** per *rung spacing* of the organization, between 12 hours and 7 days,
decision 12), seals them with a symmetric key held only by the compiler and the gateway, and stores them server-side
under fixed 6-hour **slots**. The gateway serves, with every check-in, the newer of the regular ticket and the rung
stored under the current slot. A rung is never served before its `issued_at`.

- \+ Survives every stall cause for the length of the ladder: signing happened before; serving needs only the gateway,
  Valkey and the ladder key file, which a check-in needs anyway (the key file is read at start).
- \+ Rungs are ordinary tickets (same key, payload type, schema): no agent change, no new signing key, no change to the
  revocation path. Every agent since 0.1.0-alpha.2 benefits as soon as the server is updated.
- \+ A device obtains a rung through the product only through a successful, device-signed check-in at or after the
  rung's time; an offline device gets nothing; a network without Paddock's keys and without the stored ladder can only
  replay old tickets, which the agent refuses as not newer.
- − Tolerance is bounded: a stall longer than `H_org − S + P` (decision 12; **[Revised 2026-12-09, pass 4]** at least
  3 days plus the period) still locks devices in contact. Covered by alerts (R4) long before.
- − **[Revised 2026-12-09, pass 3]** Future-dated signed tickets are stored server-side. The agent has no upper bound
  on `issued_at` and resets its count on every strictly newer ticket, so someone who could read the stored ladder and
  also interpose on a device's connection could delay that device's switch by up to `N` periods, `N` being the
  number of distinct tickets in the ladder (decision 12; **[Revised 2026-12-09, pass 4]** at most 8 in steady state, up to 16 for one round during a settings
  change or key rotation with several compiler replicas). This is a reusable artefact: deleting the ladder or
  rotating keys does not invalidate a rung that was already read. Sealing the rungs at rest (decision 7) narrows the
  readers from "any reader of Valkey, its volume, its AOF or a snapshot of them" to "a holder of the ladder key",
  which lives only in the compiler's and the gateway's secret files; the rung spacing bounds `N`. The compromise
  impact of the `time-ticket` key stays "dead man's switch deferral only" (architecture §13.1). Residual recorded in
  RR-15.
- − Valkey memory: 57 sealed slot values of about 450 bytes per organization with the switch on (about 28 KB with
  hash overhead). **[Revised 2026-12-09, pass 3]** Unchanged by the per-organization rung spacing: the slots stay on
  the fixed 6-hour grid and hold copies of fewer distinct rungs (decision 12, option C-S3). **[Revised 2026-12-09,
  pass 4]** 57 is the maximum: a ladder holds `H_org / G + 1` slot values, 15 to 57 in production, so 28 KB is an
  upper bound.
- − One more secret file (`time_ticket_ladder_key`), generated automatically, not needed for a restore.

### C′ — The same ladder with rungs in clear (the first draft of this ADR) [New 2026-12-09]

- \+ No key material outside OpenBao.
- − Any one-time read of Valkey, of its volume, of its append-only file or of a host snapshot yields rungs that defer a
  device's switch by up to the horizon. Rejected by design review 1 in favour of C.

### C″ — Seal the rungs with a Transit key [New 2026-12-09]

- \+ No secret file.
- − A sealed OpenBao, the main stall cause, would make the ladder unreadable exactly when it is needed. Rejected.

### Rung spacing and how the gateway finds the due rung [New 2026-12-09, pass 3]

Design review 2 showed that one read of the ladder yields one counter reset per distinct rung, so the residual of R2
is `N` periods, not the horizon. The lever is `N`, the number of distinct rungs.

- **S1 — fixed 6-hour spacing (the earlier revision).** \+ Simplest. − `N = 57`: up to 57 periods (399 days for a
  7-day period). Rejected.
- **S2 — fewer rungs by a shorter horizon.** \+ No per-organization state. − A shorter horizon shortens the bridged
  stall and the alert lead (R4); the maintainer decided to keep 14 days. Rejected.
- **S3 — rung spacing per organization from its period and warnings (chosen, maintainer decision, option A).** The spacing is
  about half the time between the last ticket and the first warning, so a device in contact never reaches a warning
  between two rungs, and `N` shrinks with longer periods (3 at the default settings). Decision 12.

**[New 2026-12-09, pass 4]** Design review 3 showed that with S3 alone `N` depends only on `P − W`, so a narrow
warning lead gives up to 29 rungs and the deferral in days grows with the period (29 × 365 days for period 365 with
warning 364). Two ways to cap `N` at 8, so that the residual is at most `8 · P` for every configuration (maintainer decision):

- **H1 — no ladder when `S < H/7`.** \+ One more condition in the spacing rule; slot count, alerts and tests unchanged.
  − Organizations with `P − W ≤ 3` days lose all bridging: period 7 with warning 6 locks after 7 days of stall
  instead of 10, so R1 fails for them. Rejected.
- **H2 — per-organization horizon `H_org = min(H, 7·S)` (chosen, maintainer decision).** \+ `N ≤ 8` for every configuration, R1
  holds for every laddered organization, derived from the stored `rs`, so no new stored field and no gateway change.
  − The bridged stall shrinks by `H − 7·S` for `S < 2` days (to 3 days plus the period at the smallest spacing,
  12 hours); the ladder-short alert must be measured against `H_org` instead of a fixed 7 days (decision 5).

The gateway must find the due rung without knowing the organization's spacing, because it has no access to the
switch settings (it reads only Valkey) and a check-in must stay one Valkey round trip:

- **C-S1 — store the spacing in the ladder, read it first.** − A second round trip on every check-in. Rejected.
- **C-S2 — read the candidate slots of every allowed spacing in one round trip.** \+ Stores only distinct rungs
  (smaller Valkey footprint). − Restricts the spacing to a short list of values (more rungs than needed for most
  settings), and every check-in issues about fifteen `HGET`s. Rejected.
- **C-S3 — keep the fixed 6-hour slot grid as field names; each slot holds a sealed copy of the rung that is due at
  that slot (chosen).** \+ The gateway's reads, its ACL and the probe's view are unchanged; the spacing is any
  multiple of 6 hours; Transit signs only distinct rungs. − Valkey memory stays at 57 sealed values per armed
  organization instead of shrinking with `N` (**[Revised 2026-12-09, pass 4]** at most 57: `H_org / G + 1`); the
  gateway's consistency check becomes "`issued_at` at or before the slot, less than `H/2` before it"
  (**[Revised 2026-12-09, pass 4]** as decision 3; `H/2` is the largest rung spacing) instead of "equal to the
  slot".

### D — Alerts only

Alert on a stall and rely on the operator.

- \+ No change to tickets.
- − Does not meet R1: an unattended stall (holidays, a forgotten seal after a reboot) still locks the fleet.
- Kept as a complement to C, not as the fix.

## Decision

Option C, complemented by D.

1. **Ladder. [Revised 2026-12-09, pass 3]** For every organization whose dead man's switch is enabled (the `enabled`
   the compiler writes into the bundle's `dms` section) and whose settings allow a ladder (decision 12), the compiler
   keeps a Valkey hash `tt:<org>:ladder`. Field = decimal Unix seconds of a **slot**; value = the **sealed** DSSE
   envelope (decision 7) of the ordinary time ticket (the **rung**) due at that slot, signed with `time-ticket`.
   Slots are the multiples of the **slot grid** `G` in Unix time: production `G` = **6 h**, horizon `H` = **14 days**
   (**[Revised 2026-12-09, pass 4]** an organization's slots run from the current slot through current slot +
   `H_org`, its organization horizon, decision 12; at most 57 slots); development (`PADDOCK_ENV=development`)
   `G` = **1 min**, `H` = **60 min** (at most 61 slots), matching the development agent whose switch days are minutes. The
   rung due at slot `f` has `issued_at = ⌊f / S⌋ · S` (Unix seconds), `S` being the organization's **rung spacing**
   (decision 12); consecutive slots therefore hold copies of the same rung until the next multiple of `S`. Field `kv`
   holds the Transit key version that signed every rung; field `kid` the identifier of the ladder key that sealed
   every value; field `rs` the rung spacing in seconds. **[Revised 2026-12-09, pass 4]** `H_org = min(H, 7·S)`, so
   a ladder holds `H_org / G + 1` slots (15 to 57 in production, 8 to 61 in development). A stall of at least
   `H_org − S + P` (at least 3 days plus the period) is bridged without a lock (decision 12).
2. **Top-up. [Revised 2026-12-09, pass 3]** Every ticket round (every 10 min, development 30 s), after the regular
   tickets, the compiler deletes slots older than the current slot and fills the missing slots, signing each distinct
   rung once in one batch. A ladder whose `kv`, `kid` or `rs` is not the current one is **rebuilt out of place**: the
   compiler signs and seals a complete new ladder first and replaces the old one in one atomic step
   (`MULTI DEL + HSET + PEXPIREAT`), so the old ladder serves until the new one is in place and there is no window
   without a ladder. The signing budget of a round counts distinct rungs (10 000); a rebuild that does not fit waits
   for the next round with the old ladder in place; ladders whose `rs` is outdated (a settings change) are rebuilt
   before those with an outdated key. The round also deletes the ladder of an organization whose switch is off or
   whose settings allow no ladder (backstop for decision 9). Deletion and pruning need no OpenBao: when the Transit
   public keys cannot be read (OpenBao sealed), the round deletes and prunes as when the ladder key is missing, signs
   nothing, and reports the error. A failed top-up never blocks regular issuance and vice versa. Several
   compiler replicas each run the round without a leader lock; they sign the same rungs redundantly (N× the Transit
   load during an initial fill or a rebuild). This is harmless for correctness, because every replica writes equal
   ladders for equal key versions and the write is atomic; it is accepted as is. **[Revised 2026-12-09, pass 4]**
   The fill path is not conditional on the stored `kv`, `kid` and `rs`: when one replica fills on a state it read
   before another replica replaced the ladder with a new spacing or key, the ladder holds values of both until the
   next round. This is accepted, like a mixed `kv`, and heals itself: the stale replica also writes its old `rs`,
   `kv` or `kid`, so the next round classifies the ladder as outdated and rebuilds it out of place. Within that one
   round (10 minutes, and only with several compiler replicas during a settings change or a key rotation) one read
   can yield the distinct rungs of both spacings, at most 16. A `WATCH`ed fill would close the window but needs a
   dedicated connection and `+watch` in the compiler's ACL; the simpler note was chosen.
3. **Serving. [Revised 2026-12-09]** The gateway reads, in one round trip, `tt:<org>`, Valkey's `TIME`, and the
   values of the gateway's current slot and of the slot before it. The due slot is the slot of the **earlier** of the gateway
   clock and Valkey's clock (clock guard); the gateway opens that slot's value (decision 7) and returns the envelope
   with the later `issued_at`; on a tie the regular ticket. **[Revised 2026-12-09, pass 3]** The gateway never needs
   the organization's rung spacing: an opened rung is used only if its organization matches and its `issued_at` is a
   multiple of `G`, at or before the slot, and less than `H / 2` before it (the largest rung spacing). It never
   serves a rung whose slot is after the due slot. A
   ladder read error, a missing or unusable ladder key, or a rung that fails to open falls back to the regular ticket
   and is counted (`paddock_gateway_time_ticket_ladder_errors_total{reason}`); only a failed read of `tt:<org>` fails
   the check-in, as today. Quarantined and outside-window devices get the ticket as today; offboarded devices get no
   ticket, as today.
4. **No agent and no revocation-path change.** The agent's acceptance rule (valid signature, matching organization,
   newer `issued_at`) and `paddock-revoke`'s inputs (token, `--elapsed-seconds`) stay as they are.
5. **Stall alert. [Revised 2026-12-09]** The worker probes, every minute, every organization whose switch is enabled:
   the `issued_at` of its regular ticket and its ladder's key state from the metadata hash `tts:<org>` (decision 11),
   and the end of its ladder from the ladder's field names (`HKEYS`). It never reads a ticket or a rung. It exports
   gauges; Prometheus alerts warn after 30 minutes of stalled issuance, turn critical after 24 hours, and fire critical
   when any armed organization's ladder **[Revised 2026-12-09, pass 4]** has less than half of its organization
   horizon `H_org` left (see below) or is missing, and warn when gateways keep failing to open rungs. The runbook (`docs/operations/revocation.md`, *Time-ticket
   issuance stalled*) tells operators what to do.
   The stall alerts rely on the issuance age, never on the gateway's served-by-source counter, which rises for up to
   one ticket interval after every rung boundary in normal operation. **[Revised 2026-12-09, pass 3]** The ladder
   alerts consider only organizations that get a ladder (switch on and decision 12 allows one); an organization
   without a ladder never fires them. The thresholds do not depend on the rung count: the ladder end is the last
   slot. **[Revised 2026-12-09, pass 4]** The ladder end lies `H_org` ahead in normal operation, 3.5 to 14 days in production, so a fixed 7-day threshold would fire permanently for
   organizations with `H_org < 7` days. The worker exports instead the ratio gauge
   `paddock_time_ticket_ladder_min_remaining_ratio` = minimum over laddered organizations of
   `(LadderEnd − now) / H_org` (0 for a missing ladder), computing `H_org` from the spacing it derives from the
   organization's settings; `PaddockTimeTicketLadderShort` fires below 0.5 for one hour. In normal operation the
   ratio stays above 0.9 in production; in a stall it falls below 0.5 about `H_org / 2` into it (1.75 days at the
   smallest spacing, 7 days at the default settings), at least `H_org / 2 + S` before the first warning on a device in
   contact (2.25 days at the smallest spacing). `PaddockTimeTicketLadderUnreadable` also covers persistent
   read errors of the ladder or of Valkey's clock at the gateway. A gauge `paddock_time_ticket_ladder_enabled` (0/1)
   of the gateway and the compiler, set at start from the ladder key, feeds `PaddockTimeTicketLadderDisabled`
   (warning after 10 minutes), so a missing key is alerted without waiting for the ladder to run short.
6. **Valkey ACLs [Revised 2026-12-09]** (amends ADR 0051): compiler gains the key pattern `~tts:*` and the commands
   `+hget +hkeys +hdel +pexpireat`; gateway gains `+hget +time` on its existing read-only `%R~tt:*`; worker gains the
   selectors `(%R~tt:* -@all +hkeys)` and `(%R~tts:* -@all +hgetall)`, and its delete-only selector extends to
   `%W~tts:*`. The worker cannot `GET` or `HGET` any `tt:*` key: the existing deny test "worker GET tt:x" stays deny.
7. **Sealing at rest. [New 2026-12-09]** Each rung value is sealed with AES-256-GCM from the Go standard library
   (`crypto/aes`, `crypto/cipher`) under the **ladder key**, with a fresh random 96-bit nonce per rung and additional
   authenticated data = a fixed label, the organization ID, the slot and the key identifier. A rung moved to another
   organization's ladder or to another slot fails to open. The ladder key is a 32-byte random value in the secret file
   `time_ticket_ladder_key`, read by the compiler and the gateway through `PADDOCK_TIME_TICKET_LADDER_KEY_FILE`, never
   by any other role and never stored in OpenBao (a sealed OpenBao is the main stall cause). The file holds one key,
   or two during a rotation: the first seals, both open. It is generated automatically by `./paddock secrets` (and so
   by `./paddock upgrade` from 0.1.0-alpha.11) and by `make dev-secrets`; there is no manual step. It is deliberately
   **not needed for a restore**: a lost or changed key only makes the stored ladder unopenable; the gateway falls back
   to the regular ticket and counts it, and the next compiler round rebuilds the ladder under the current key
   (decision 2). A missing or malformed key file does not stop either role: the compiler issues regular tickets and
   stops topping up, the gateway serves regular tickets, both log at error level, and the ladder alerts fire.
   **[Revised 2026-12-09, pass 3]** The error log names the reason (variable unset, file unreadable, file empty,
   content malformed; never the content), and the role exports `paddock_time_ticket_ladder_enabled = 0`.
8. **Rotation. [New 2026-12-09]**
   - *Transit `time-ticket` key:* after `rotate`, the next round sees the new newest version and rebuilds every ladder
     out of place (decision 2). **[Revised 2026-12-09, pass 3]** The runbook order is: rotate, take an OpenBao
     snapshot, recompile all bundles at once (`admin recompile --all`), wait until the fleet has fetched them (the
     ladder rebuild runs meanwhile), and only then retire the old key version. Regular tickets and rungs switch to the
     new version at once, as regular tickets did before this ADR: devices that have not fetched a bundle with the new
     public key refuse both regular tickets and rungs until their bundle updates. Letting the ladder follow the same
     issuing version as the regular tickets, and keeping the previous version until the fleet has the new public key,
     is follow-up PDK-1329.
   - *Ladder key:* the operator puts a new key in front of the old one in the same file, recreates the gateways, then
     the compilers; the compilers rebuild every ladder under the new key while the gateways still open the old one;
     when the probe reports no outdated ladder, the operator removes the old key and recreates the gateways again.
     This is a ladder rebuild without a gap. **[Revised 2026-12-09, pass 3]** The first step is idempotent: it adds a
     key only to a file that holds exactly one key, so running it twice never drops the key that sealed the stored
     ladders. A rotation command in `./paddock` is follow-up PDK-1329.
9. **Switch off. [New 2026-12-09]** When the compiler's state-change handler receives an organization-scope state
   change, it reads the organization's switch before any Transit call and, if the switch is off, deletes
   `tt:<org>:ladder` at once (seconds after the change, independent of OpenBao). **[Revised 2026-12-09, pass 3]** A
   top-up round writes an organization's ladder and then re-reads its switch; if the switch is off (or the settings no
   longer allow a ladder), the round deletes the ladder it just wrote. No timing assumption is needed: either the
   re-read starts after the change was committed and sees it, or the change was committed after the write, and the
   handler's deletion, which reads the switch after that commit, comes after the write.
10. **Expiry. [New 2026-12-09]** Every write of a ladder sets its expiry to the end of its last rung's slot
    (`PEXPIREAT` last slot + spacing); every write of `tts:<org>` sets its expiry to horizon + spacing from now. A
    ladder or metadata key orphaned by an organization's deletion therefore never outlives its horizon.
    **[Revised 2026-12-09, pass 3]** Unchanged by the per-organization rung spacing: "last rung's slot" is the last
    slot on the fixed grid `G`, and the expiry is that slot + `G`.
11. **Metadata. [New 2026-12-09]** The compiler keeps a hash `tts:<org>` per organization (fields `issued_at` of the
    regular ticket, and `ladder_end`, `kv`, `kid` of the ladder; **[Revised 2026-12-09, pass 3]** and `rs`, the rung
    spacing in seconds) and a hash `tts:current` (fields `kv`, `kid`: the newest Transit version and the current
    ladder key identifier). It writes `issued_at` together with every regular ticket and the ladder fields together
    with every ladder write. `tts:*` does not match `tt:*`; it holds no ticket content, so the worker can read it.
12. **Rung spacing, organization horizon and the deferral bound. [Revised 2026-12-09, pass 4]** (maintainer decisions: option A and
    the cap of 8 rungs)
    Notation: `P` = the organization's period in switch days; `W` = its largest warning lead time in switch days (0
    without warnings); `u` = one switch day (24 h; development 1 min); `G` = slot grid (6 h; development 1 min); `F`
    = floor = `G`; `H` = horizon (14 days; development 60 min). All durations are whole multiples of `G`.
    - **Rung spacing:** `S = min(H/2, max(F, ⌊(P − W)·u / (2·G)⌋ · G))` — about half the time between a ticket and
      the first warning, rounded down to the slot grid, at least the floor, at most half the horizon. The cap `H/2`
      keeps at least two rungs ahead in every ladder; a spacing beyond `H` could leave no future rung stored (the maintainer
      confirmed the cap).
    - **Organization horizon [New 2026-12-09, pass 4]:** `H_org = min(H, 7·S)`. The ladder holds the slots from the
      current slot through current slot + `H_org`. `H_org` follows from `S`, which is stored as `rs`, so no new field
      is stored. `H_org` is a multiple of `S` and of `G`, and `S ≤ H_org / 2`, so the gateway's check of decision 3
      (`less than H/2 before the slot`) still holds.
    - **Documented limit — no ladder:** if `S ≥ (P − W)·u`, the organization gets **no ladder** and regular tickets
      only; an issuance stall is then not bridged for it. With the current validation (production period ≥ 7 days,
      every warning at most period − 1 day, so `P − W ≥ 1` day and `S ≥ 12 h`) this never happens in production; in
      development it happens when `P − W = 1` (for example period 2 with warning 1, or period 1).
    - **Bound:** one read of the ladder yields at most `N = ⌈H_org / S⌉ + 1` distinct rungs (the slots span `H_org`, so
      they reach at most `⌈H_org / S⌉` multiples of `S` beyond the first). `N = 8` exactly when `7·S ≤ H` (`S ≤ 2`
      days in production); otherwise `H_org = H`, `⌈H / S⌉ ≤ 7` and `N ≤ 8`. So **`N ≤ 8` for every configuration**.
      The agent resets its count on every strictly newer ticket, so each rung extends the time to the self-lock by at
      most one period. Maximum deferral through the ladder `D_max = N · P · u ≤ 8 · P · u` of device uptime
      (`D_max = 0` without a ladder). The same read of Valkey also yields the regular ticket `tt:<org>`, stored in
      clear, which is usually newer than the first rung and gives one more reset, so one read defers by at most
      `(N + 1) · P · u` in total; that extra period is pre-existing (repeated reads of `tt:<org>` alone already defer
      a switch, which is lasting access to the control plane). The bound concerns what one read yields; reading the
      ladder again and again needs lasting access to Valkey and the ladder key, which is a compromise of the control
      plane. During one round after a settings change or key rotation with several compiler replicas, a ladder can
      briefly hold the rungs of two spacings (decision 2), at most 16 for that round. **Bound:** `D_max ≤ 8 · P · u` in
      steady state; up to `16 · P · u` for a read in that one round.
    - **Bridging:** let `t0` be the time of the last successful top-up; it lies up to one round (10 min; development
      30 s) before the moment issuance stops. A stall then leaves a device in contact receiving rungs until at least
      `t0 + H_org − S`; its first warning comes no earlier than `t0 + H_org − S + (P − W)·u`, which is at least
      `t0 + H_org + S` whenever the floor does not bind (always in production), and its lock no earlier than
      `t0 + H_org − S + P·u`.
    - **Cost of the organization horizon:** for `S < 2` days the bridged stall is `H − 7·S` shorter than with the full
      horizon; at the smallest production spacing (12 hours, period 7 with warning 6) devices in contact receive rungs
      for at least 3 days and show their first warning no earlier than 4 days into the stall. The 30-minute and
      24-hour stall alerts fire long before (at least 3 days of notice); the runbook names this. The validation of
      warning days is not restricted.
    - **Worked numbers** (production `H` = 14 d, `G` = `F` = 6 h; development `H` = 60 min, `G` = `F` = 1 min):

      | Settings | `S` | `H_org` | `N` | `D_max` | First warning / lock no earlier than |
      | --- | --- | --- | --- | --- | --- |
      | period 7, warnings `[3]` | 2 d | 14 d | 8 | 8 × 7 = 56 d | 16 d / 19 d into the stall |
      | period 30, warnings `[3, 1]` (default) | 7 d (cap) | 14 d | 3 | 3 × 30 = 90 d | 34 d / 37 d |
      | period 7, warnings `[6]` (smallest gap) | 12 h | 3.5 d | 8 | 8 × 7 = 56 d | 4 d / 10 d |
      | development, period 2, warnings `[1]` (floor case) | 1 min = `(P − W)·u` | — | — (no ladder) | 0 | not bridged |
      | development, period 8, warnings `[3, 1]` (VM gate) | 2 min | 14 min | 8 | 8 × 8 = 64 min | 17 min / 20 min |
      | development, period 4, warnings `[1]` (acceptance gate) | 1 min | 7 min | 8 | 8 × 4 = 32 min | 9 min / 10 min |

    - **Bound in days:** `N ≤ 8`, so the deferral is at most 8 periods for every configuration in steady state (for
      example 8 × 365 days for period 365), and up to 16 periods for a read in the one round of a settings change or
      key rotation with several compiler replicas; the earlier documented limit of 29 periods for `P − W` = 1 day no longer applies.
    - **Settings change:** until the ladder is rebuilt with the new spacing (decision 2, before key rebuilds), the
      stored ladder keeps its old spacing and horizon; the bound of the old spacing with the new period applies for
      that time.

Why the signal is safe **[Revised 2026-12-09]**: a rung is the same signed object the device already trusts, bound to
its organization; the device accepts it only when it is newer than anything it has seen; and the product releases it
only through a check-in that the device signed, at or after the rung's time by both the gateway's and Valkey's clock.
Nothing the device or the network can do makes the product release a rung earlier. Obtaining a newer ticket outside
the product needs the stored ladder, which is sealed with a key held only by the compiler and the gateway, and yields
at most `N = ⌈H_org / S⌉ + 1 ≤ 8` periods in steady state, up to 16 for one round during a settings change or key
rotation with several compiler replicas **[Revised 2026-12-09, pass 4]** (R2 residual, decision 12, RR-15; plus the
pre-existing period of the regular ticket of the same read). The protection
goal of the switch — a device that does not reach Paddock locks after the period — holds up to that bounded residual.

When the root cause also stops other paths: a sealed OpenBao stops bundle, command and revocation signing. Then no
organization can turn the switch off either (the disarm command and the bundle need signatures). The ladder covers
that time; unsealing is the remedy. **[Revised 2026-12-09, pass 4]** The first warning on a device in contact comes
no earlier than `H_org + S` (at least 4 days) into the stall (decision 12); the 24-hour alert therefore gives at
least 3 days, and `PaddockTimeTicketLadderShort` (fires about `H_org / 2` into the stall, plus its hour) at least
2 days, of notice before it. No separate signing path is introduced.

## Consequences

Positive:
- R1, R3, R4 and R5 hold; R2 holds up to the bounded residual named there. The fix is server-only and reaches every
  deployed agent.
- Issuance stalls become visible (alerts, runbook) instead of surfacing as locked devices.

Negative:
- **[Revised 2026-12-09, pass 4]** A stall longer than `H_org − S + P` (decision 12; 19 days for period 7 with
  warning 3, 37 days at the default settings, 10 days for period 7 with warning 6) still locks devices in contact.
  Residual, alerted, recorded in RR-15.
- **[Revised 2026-12-09, pass 3]** The control plane stores future-dated tickets of organizations with the switch
  on, sealed at rest. Someone who could read the stored ladder and also interpose on a device's connection could
  delay that device's switch by up to `N = ⌈H_org / S⌉ + 1` periods (**[Revised 2026-12-09, pass 4]** decision 12:
  3 periods at the default settings, 8 for period 7 with warning 3, at most 8 in every configuration in steady state, up to 16 for one
  round during a settings change or key rotation with several compiler replicas; plus the pre-existing period of the regular ticket of the same read); a rung once read stays usable whether the ladder is later
  deleted or rotated. Holding the ladder key is required to use a stored rung; the key lives only in the compiler's
  and the gateway's secret files. Residual recorded in RR-15.
- **[Revised 2026-12-09, pass 3]** Organizations whose settings give `S ≥ (P − W)·u` get no ladder (decision 12;
  not reachable in production today); an issuance stall is not bridged for them, and the ladder alerts ignore them.
- **[Revised 2026-12-09]** If Valkey loses its data, the ladder, `tts:*` and every device key are gone. Check-ins fail
  until `admin rebuild-cache` restores the device keys from PostgreSQL; from then on devices are in contact again, and
  until the compiler has issued a regular ticket (one round, which needs an unsealed OpenBao) they receive no newer
  ticket. **[Revised 2026-12-09, pass 3]** The ladder is refilled within `⌈A / ⌊10 000 / N_max⌋⌉` rounds (see the
  key-loss consequence below); until then a stall is not bridged. `PaddockTimeTicketMissing` fires after 30 minutes for that state; the runbook names
  unsealing and the compiler as the remedy.
- **[Revised 2026-12-09]** Rung release follows the earlier of each gateway's clock and Valkey's clock. A clock that
  runs ahead on one side no longer releases rungs early; both running ahead by the same amount (one host clock for
  both in the bundled Compose topology) still does. Keeping the control-plane clock synchronized stays the operator's
  duty, as for every other server timestamp.
- **[Revised 2026-12-09, pass 3]** A lost ladder key file is regenerated by `./paddock secrets`; the stored ladder is
  then unopenable until the compiler has rebuilt it. The rebuild is budget-limited per round (10 000 distinct rungs,
  whole organizations only), so it takes up to `⌈A / ⌊10 000 / N_max⌋⌉` rounds of 10 minutes, `A` being the armed
  organizations with a ladder and `N_max` the largest rung count among them: one round up to 3 333 organizations at
  the default settings, 4 rounds (40 minutes) for 10 000; **[Revised 2026-12-09, pass 4]** at the worst case
  `N_max = 8`, 1 250 organizations per round, 8 rounds (80 minutes) for 10 000. Until an organization's ladder is rebuilt, a stall is not
  bridged for it. The same holds after a Transit rotation and after a loss of Valkey's data. A restore never needs
  the old key, because Valkey is not restored either.
- **[Revised 2026-12-09, pass 3]** After a `time-ticket` rotation, regular tickets and rungs both carry the new
  version; devices that have not fetched a bundle with the new public key refuse both regular tickets and rungs until
  their bundle updates (pre-existing for regular tickets; the runbook recompiles all bundles right after the
  rotation; follow-up PDK-1329 lets the ladder and the regular tickets keep the previous version until the fleet has
  the new key).

Follow-up work:
- Plan `docs/plans/M4c.2-time-ticket-ladder.md` (tickets PDK-1328a server, PDK-1328b alert and runbook, PDK-1328c VM
  gate).
- Architecture §12.6 and ADR 0051 receive dated amendments pointing here.
- **[New 2026-12-09]** PDK-1329: rotation work outside this ADR (keep issuing with the previous `time-ticket` version
  until the fleet has the new public key; a `./paddock` command for the ladder key rotation). **[Revised 2026-12-09,
  pass 3]** The ladder follows the same issuing version as the regular tickets; the rotation command refuses a key
  file that already holds two keys. **[Revised 2026-12-09, pass 4]** It counts keys as whitespace-separated tokens,
  as the parser does, not as lines.

## Revision 2026-12-09

After design review 1 and the maintainer's decisions of the same day:

1. Rungs are sealed at rest with AES-256-GCM under a new automatically generated secret `time_ticket_ladder_key`
   (decision 7; options C′ and C″ added); horizon 30 → 14 days (decision 1).
2. Rotation of the Transit key and of the ladder key is sign-then-swap without a ladder gap (decisions 2 and 8).
3. Switching off deletes the ladder at once in the compiler's state-change handler (decision 9).
4. Ladder and metadata keys expire after their horizon (decision 10).
5. Worker reads only metadata `tts:*` and ladder field names; the deny test "worker GET tt:x" stays (decisions 5, 6,
   11).
6. R2, Option C and the consequences state the bounded residual neutrally; RR-15 is extended.
7. Gateway clock guard (decision 3) included; redundant signing by compiler replicas noted (decision 2); the
   served-by-source counter is not a stall signal (decision 5); the Valkey-loss consequence corrected.

## Revision 2026-12-09 (pass 3)

After design review 2 and the maintainer's decisions:

1. The residual of R2 is restated: the agent resets its count on every strictly newer ticket, so one read of the
   ladder defers a switch by up to `N = ⌈H / S⌉ + 1` periods, not by the horizon. The rung spacing is chosen per
   organization, `S = min(H/2, max(F, ⌊(P − W)·u / (2·G)⌋ · G))`, with a 6-hour floor and the 14-day horizon kept;
   organizations with `S ≥ (P − W)·u` get no ladder (documented limit). Formula, derivation and worked numbers in
   decision 12; options S1–S3 and C-S1–C-S3 added. The cap `H/2` is added to the maintainer's rule so that every ladder
   keeps a future rung.
2. The gateway learns nothing about the spacing: slots stay on the fixed 6-hour grid and each slot holds a sealed
   copy of the rung due at it (option C-S3). Gateway reads, ACLs (ADR 0051 amendment), Valkey sizing, expiry and
   alert thresholds are unchanged; the gateway's consistency check is adapted (decision 3).
3. Switching off: the time budget is replaced by "write, then re-read the switch and delete if it is off"
   (decision 9).
4. The Transit rotation runbook recompiles all bundles right after the snapshot; devices without the new public key
   lose both regular tickets and rungs until their bundle updates; PDK-1329 gains "the ladder follows the regular
   tickets' signing version" (decision 8, consequences).
5. Deletion and pruning work while OpenBao is sealed (decision 2).
6. Persistent read errors at the gateway reach `PaddockTimeTicketLadderUnreadable`; new gauge
   `paddock_time_ticket_ladder_enabled` and alert `PaddockTimeTicketLadderDisabled`; organizations without a ladder
   are excluded from the ladder alerts (decision 5).
7. Recovery after a key loss or rebuild takes `⌈A / ⌊10 000 / N_max⌋⌉` rounds (consequences).
8. The ladder-key rotation's first step is idempotent (decision 8); the start-up log names why the key is unavailable
   (decision 7).

## Revision 2026-12-09 (pass 4)

After design review 3 and the maintainer's decisions:

1. Per-organization horizon `H_org = min(H, 7·S)`, derived from `rs` with no new stored field, so `N ≤ 8` and the
   ladder's deferral is at most `8 · P` for every configuration in steady state, up to `16 · P` for one round during
   a settings change or key rotation with several compiler replicas (decision 12, option H2; option H1 rejected). The
   `H/2` cap on `S` is confirmed. Bound, worked numbers, the documented limit of 29 periods (removed), R2, option C
   and the consequences are restated; the bridging cost for narrow warning leads is named (decision 12) and the
   validation of warning days is not restricted.
2. `PaddockTimeTicketLadderShort` is measured against `H_org` through the ratio gauge
   `paddock_time_ticket_ladder_min_remaining_ratio` (below 0.5), not against a fixed 7 days (decision 5).
3. The bound names the regular ticket of the same read: `N + 1` resets in total, the extra one pre-existing
   (decision 12, R2).
4. Several compiler replicas can mix two spacings in one ladder for one round; noted and accepted, no `WATCH`
   (decision 2).
5. `t0` of the bridging claim is the last successful top-up (decision 12).
6. Option C-S3 states the gateway check as `H/2`, as decision 3.
7. Plan items with no ADR text of their own: a failed re-read of the switch after a write deletes the ladder and
   returns the error (plan decision 6.6); the ladder-key rotation guard counts tokens (plan §7 step 15; PDK-1329).
