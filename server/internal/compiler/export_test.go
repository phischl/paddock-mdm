package compiler

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// MetricPruned exposes the prune counter so a test can read its deltas.
var MetricPruned = metricPruned

// MetricBundles exposes the bundle counter so a test can read its deltas.
var MetricBundles = metricBundles

// PublishPayload signs and publishes payload as the next bundle of device at bundle seq, bypassing render and its size
// guard, so a test reaches the defensive check in publish. It publishes against the device's current judgement stamp,
// as a compile whose snapshot is the latest.
func (c *Compiler) PublishPayload(ctx context.Context, org, device uuid.UUID, seq int64, payload []byte) (committed []uuid.UUID, err error) {
	ctx = systemContext(ctx, org)
	var seen *time.Time
	if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		rows, err := q.ListCompileTargets(ctx, []uuid.UUID{device})
		if err == nil && len(rows) == 1 {
			seen = rows[0].CompileWarningsReadAt
		}
		return err
	}); err != nil {
		return nil, err
	}
	committed, _, err = c.publish(ctx, org, []rendered{{device: device, oldSeq: seq, seenReadAt: seen, schema: 2, payload: payload}})
	return committed, err
}

// RecordWarningsAt records warnings with codes for device as a compile that saw bundle seq would, so a test can
// replay an outdated compile's write after a newer one. Its snapshot stamp is now, as for a compile that reads now.
func (c *Compiler) RecordWarningsAt(ctx context.Context, org, device uuid.UUID, seq int64, codes ...string) error {
	ws := make([]compileWarning, 0, len(codes))
	for _, code := range codes {
		ws = append(ws, compileWarning{code: code, params: map[string]any{}})
	}
	ctx = systemContext(ctx, org)
	var readAt time.Time
	if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		readAt, err = q.CompileReadAt(ctx)
		return err
	}); err != nil {
		return err
	}
	_, err := c.recordWarnings(ctx, org, map[uuid.UUID]deviceWarnings{device: {seq: seq, warnings: ws, readAt: readAt}})
	return err
}

// ApprovalAgent is approvalAgent for the tests of the approval gate (A10-17).
const ApprovalAgent = approvalAgent

// SetApprovalAgent makes c compile with gate as approvalAgent, so a test can run the approval flow under another gate.
func (c *Compiler) SetApprovalAgent(gate string) { c.approvalAgent = gate }

// RecordDenialLockAt records the render time at for device as a compile that left bundle seq would, so a test can
// replay a slower compile's write after a newer one.
func (c *Compiler) RecordDenialLockAt(ctx context.Context, org, device uuid.UUID, seq int64, at time.Time) error {
	return c.recordDenialLocks(systemContext(ctx, org), []pgstore.MarkDenialLockCheckedParams{{ID: device, BundleSeq: seq, CheckedAt: at}})
}

// SetNow makes c render and reconcile with the clock now, so a test can place a compile's render time.
func (c *Compiler) SetNow(now func() time.Time) { c.now = now }

// WithheldForApproval is withheldForApproval for the tests of the approval gate.
func WithheldForApproval(intent, approval, agent, gate string) bool {
	return withheldForApproval(intent, approval, agent, gate)
}

// MaxConflictRounds is maxConflictRounds for the tests of the guarded write.
const MaxConflictRounds = maxConflictRounds

// SetWriteBatch makes c record its compile results in transactions of n devices, so a test crosses batch boundaries
// with few devices.
func (c *Compiler) SetWriteBatch(n int) { c.writeBatch = n }

// SetAfterRead makes c run fn after each snapshot read of a compile, before rendering, so a test can change a device
// between the read and the write.
func (c *Compiler) SetAfterRead(fn func()) { c.afterRead = fn }

// ReadInputs runs only the snapshot read of a compile of events in org and returns the number of devices it read.
func (c *Compiler) ReadInputs(ctx context.Context, org uuid.UUID, events []statechange.Event) (int, error) {
	in, err := c.readInputs(systemContext(ctx, org), org, events, v2Trust{}, c.now())
	return len(in.targets), err
}

// SetPruneBatch makes c's prune rounds list and delete pages of n versions.
func (c *Compiler) SetPruneBatch(n int) { c.pruneBatch = n }

// SetPrunePages makes c's prune rounds handle at most n pages per organization.
func (c *Compiler) SetPrunePages(n int) { c.prunePages = n }

// SetPruneBudget makes c's prune rounds start a page after the round's first only while the elapsed time plus the
// round's longest page stays below d.
func (c *Compiler) SetPruneBudget(d time.Duration) { c.pruneBudget = d }

// SetPruneLimit makes d the deadline of every call of c's prune rounds.
func (c *Compiler) SetPruneLimit(d time.Duration) { c.pruneLimit = d }

// SetPruneClock makes now the stopwatch of c's prune rounds (elapsed and page times).
func (c *Compiler) SetPruneClock(now func() time.Time) { c.pruneClock = now }

// SetLadderBudget makes c sign at most n distinct rungs per top-up round, so a test reaches the budget with few
// organizations.
func (c *Compiler) SetLadderBudget(n int) { c.ladderBudget = n }

// SetLadderRecheck replaces the re-read of the switch after a ladder write (plan M4c.2 decision 6 step 6), so a test
// can make it fail.
func (c *Compiler) SetLadderRecheck(fn func(ctx context.Context, org uuid.UUID) (bool, error)) {
	c.ladderRecheck = fn
}

// SecretsAgent is secretsAgent for the tests of the secrets gate.
const SecretsAgent = secretsAgent

// SetSecretUses makes every rendered bundle name the secrets uses returns for its device, as resource IDs with the
// secret IDs each names, so a test exercises sealing before a section references a secret. The spec of each use is
// {"resource": <ID>, "secrets": [<IDs>]}. A resource ID starting with "carry:" carries: carried receives the stored copy
// it is carried with. dropped receives the resource IDs the compiler left out.
func (c *Compiler) SetSecretUses(uses func(device uuid.UUID) map[string][]uuid.UUID, dropped func(device uuid.UUID, resource string),
	carried func(device uuid.UUID, resource string, prev json.RawMessage),
) {
	c.secretUses = func(device uuid.UUID, _ *bundle.Bundle, _ map[string][]string) []secretUse {
		var out []secretUse
		for resource, ids := range uses(device) {
			spec, err := json.Marshal(map[string]any{"resource": resource, "secrets": ids})
			if err != nil {
				panic(err)
			}
			u := secretUse{resource: resource, secrets: ids, spec: spec, drop: func() { dropped(device, resource) }}
			if strings.HasPrefix(resource, "carry:") {
				u.carry = func(prev json.RawMessage) error {
					carried(device, resource, prev)
					return nil
				}
			}
			out = append(out, u)
		}
		return out
	}
}

// ConsumerState is a queue consumer's state between batches, on a clock a test controls.
type ConsumerState struct{ s *consumerState }

// NewConsumerState creates the state of one queue's consumer with the clock now.
func NewConsumerState(now func() time.Time) *ConsumerState {
	return &ConsumerState{s: newConsumerState(now)}
}

// Process runs one batch through the consumer's processing with the state st.
func (c *Compiler) Process(ctx context.Context, st *ConsumerState, batch []amqp.Delivery) error {
	return c.process(ctx, batch, st.s)
}

// ProcessDue recompiles the dirty organizations whose pause ended, as the consumer's loop does, and returns how many
// there were.
func (c *Compiler) ProcessDue(ctx context.Context, st *ConsumerState) int {
	due := st.s.due()
	c.compileDirty(ctx, due, st.s)
	return len(due)
}

// Dirty is the number of dirty organizations the consumer keeps.
func (st *ConsumerState) Dirty() int { return len(st.s.dirty) }
