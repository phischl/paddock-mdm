package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/offboarding"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// offboardingLockKey is the advisory lock of the organization deletion round ("paddoffb").
const offboardingLockKey = 0x706164646f666662

// OffboardingInterval is the interval of the deletion round (plan M17 decision 5).
const OffboardingInterval = time.Minute

// OffboardingRoundBudget is the wall-clock time one round spends on all deletions together (plan M17 amendment p): it
// ends after the step that was running when the budget ran out. The budget is checked before a step and, inside every
// resumable step, after each unit of work (amendments 2026-11-16 q point 6 and s point 1), where the step yields after
// app.OffboardingStepSlice or at the budget and resumes from its stored position, so the passes interleave the
// organizations; a round therefore lasts at most the budget plus one slice plus one unit. Nothing overlaps when it
// runs longer: the ticker drops the missed tick, the next round starts at once, and other replicas skip while the
// leader lock is held. The budget never cuts a unit short (it is idempotent but may have reached an external system);
// only a lost leadership does.
const OffboardingRoundBudget = 45 * time.Second

// offboardingLeaderCheck is how often the leader connection is asked whether it still answers; when it does not, the
// round's context ends and no further step starts (db.PlatformPool.Lead).
const offboardingLeaderCheck = 5 * time.Second

// offboardingPollInterval is how often a round asks a step that waits for an acknowledgement (audit_final,
// app.ErrOffboardingPolling) again (amendment 2026-11-16 s point 2.2).
const offboardingPollInterval = 2 * time.Second

// offboardingRoundOverrun is the round duration counted as an overrun (amendment 2026-11-16 s point 2.3): longer than
// the budget plus a slice and a unit can take, so one step stopped yielding.
const offboardingRoundOverrun = 2 * OffboardingInterval

// OffboardingBackoffCap is the longest wait between two attempts of a failing step. The wait doubles from the round
// interval up to it; reaching it raises PaddockOrganizationDeletionStuck (requirement of main, 2026-11-14): the job
// keeps retrying at the cap, so a dependency that comes back still finishes the deletion by itself.
const OffboardingBackoffCap = 30 * time.Minute

var (
	metricOffboardingStepFailing = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "paddock_offboarding_step_failing",
		Help: "Organizations whose deletion step failed at the last round, by step and error code.",
	}, []string{"step", "error_code"})
	metricOffboardingRetryCapped = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_offboarding_retry_capped",
		Help: "Organizations whose failing deletion step is retried at the longest backoff.",
	})
	metricOffboardingCapReached = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "paddock_offboarding_retry_cap_reached_total",
		Help: "Times a failing deletion step reached the longest backoff.",
	})
	metricOffboardingFinalizeBusy = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "paddock_offboarding_finalize_busy_total",
		Help: "Rounds in which an organization's tombstone waited for organization transactions older than the deletion.",
	})
	metricOffboardingStepYields = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "paddock_offboarding_step_yields_total",
		Help: "Calls of a resumable organization deletion step that stored their progress and yielded to other organizations, by step.",
	}, []string{"step"})
	metricOffboardingRoundOverruns = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "paddock_offboarding_round_overruns_total",
		Help: "Organization deletion rounds that took longer than twice the round interval.",
	})
	metricOffboardingIssuing = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_offboarding_uninstalls_issuing",
		Help: "Organizations whose pending deletion is still issuing the uninstalls of its devices.",
	})
	metricOffboardingIssuingOldest = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_offboarding_uninstalls_issuing_oldest_seconds",
		Help: "Age of the oldest deletion request still issuing the uninstalls of its devices, 0 when none.",
	})
	metricOffboardingIssueFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "paddock_offboarding_issue_failures_total",
		Help: "Organizations whose issue of a pending deletion's uninstalls failed in a round.",
	})
)

// offboarder is the organization deletion (app.Offboarding).
type offboarder interface {
	IssueUninstalls(ctx context.Context, until time.Time) ([]uuid.UUID, error)
	Issuing(ctx context.Context) ([]pgstore.ListIssuingOrganizationDeletionsRow, error)
	StartDue(ctx context.Context) ([]uuid.UUID, error)
	Pending(ctx context.Context) ([]pgstore.Organization, error)
	AdvanceWithin(ctx context.Context, org uuid.UUID, deadline time.Time) (bool, error)
}

// leaderLocker runs a function under a leader lock whose context ends when the lock is lost (db.PlatformPool).
type leaderLocker interface {
	Lead(ctx context.Context, key int64, check time.Duration, fn func(ctx context.Context) error) (bool, error)
}

// offboardingRetry is the backoff of one organization's failing step, kept in memory: a new leader retries at once,
// which costs one attempt.
type offboardingRetry struct {
	failures int
	next     time.Time
	capped   bool
}

// Offboarding is the round worker.Offboarding (plan M17 decision 5 and amendment p): under its leader lock it starts
// every due deletion and carries the organizations being deleted through consecutive steps.
type Offboarding struct {
	job      offboarder
	lock     leaderLocker
	interval time.Duration
	now      func() time.Time
	retries  map[uuid.UUID]*offboardingRetry
	// sleep waits while only organizations that poll remain in a round; it returns early when ctx ends (tests replace it).
	sleep func(ctx context.Context, d time.Duration)
	// advanced is when an organization last took a step, kept in memory: the next round serves the longest-waiting
	// organizations first, so a slow deletion that uses the whole budget cannot starve the others. A new leader starts
	// again in database order.
	advanced map[uuid.UUID]time.Time
}

// NewOffboarding creates the round; lock is the worker's platform pool, whose lock pool holds the leader lock.
func NewOffboarding(job offboarder, lock leaderLocker) *Offboarding {
	return &Offboarding{job: job, lock: lock, interval: OffboardingInterval, now: time.Now, sleep: sleepContext,
		retries: map[uuid.UUID]*offboardingRetry{}, advanced: map[uuid.UUID]time.Time{}}
}

// sleepContext waits d or until ctx ends.
func sleepContext(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// WithClock replaces time.Now (tests).
func (o *Offboarding) WithClock(now func() time.Time) *Offboarding {
	o.now = now
	return o
}

// Run runs the round at start and then every interval until ctx ends.
func (o *Offboarding) Run(ctx context.Context) error {
	tick := time.NewTicker(o.interval)
	defer tick.Stop()
	for {
		if err := o.Round(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "organization deletion round failed; retrying next round", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Round first issues the uninstalls of the pending deletions in their issue phase (plan M17 amendment x), then starts
// the due deletions and advances the pending ones step by step, one step per organization in turn, until
// every organization is done, waits or fails, or OffboardingRoundBudget is used; a failing organization does not stop
// the others, and a long deletion cannot starve them. An organization whose step polls for an acknowledgement
// (audit_final) or waits for older transactions (devices, tombstone) is asked again every offboardingPollInterval; when
// only such organizations remain, the round sleeps until the next poll is due. Every step is its own transaction: the
// round holds only the leader connection between steps. The lock is held only while the round runs (amendment c point
// 3).
func (o *Offboarding) Round(ctx context.Context) error {
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "worker"})
	leader, err := o.lock.Lead(sys, offboardingLockKey, offboardingLeaderCheck, func(ctx context.Context) error {
		began := o.now()
		defer func() {
			if o.now().Sub(began) > offboardingRoundOverrun {
				metricOffboardingRoundOverruns.Inc()
			}
		}()
		deadline := o.now().Add(OffboardingRoundBudget)
		o.issue(ctx, deadline)
		started, err := o.job.StartDue(ctx)
		if err != nil {
			return err
		}
		for _, id := range started {
			slog.InfoContext(ctx, "organization deletion started", "organization", id)
		}
		orgs, err := o.job.Pending(ctx)
		if err != nil {
			return err
		}
		o.observe(orgs)
		pending := map[uuid.UUID]bool{}
		active := make([]uuid.UUID, 0, len(orgs))
		for _, org := range orgs {
			pending[org.ID] = true
			active = append(active, org.ID)
		}
		sort.SliceStable(active, func(i, j int) bool { return o.advanced[active[i]].Before(o.advanced[active[j]]) })
		polled := map[uuid.UUID]time.Time{}
		busy := map[uuid.UUID]bool{}
		for len(active) > 0 && ctx.Err() == nil && o.now().Before(deadline) {
			next := active[:0]
			progressed := false
			for _, id := range active {
				if ctx.Err() != nil || !o.now().Before(deadline) {
					break
				}
				if at, ok := polled[id]; ok && o.now().Before(at.Add(offboardingPollInterval)) {
					next = append(next, id)
					continue
				}
				switch o.advance(ctx, id, deadline, busy) {
				case stepAgain:
					delete(polled, id)
					progressed = true
					next = append(next, id)
				case stepPolling:
					polled[id] = o.now()
					next = append(next, id)
				}
			}
			active = next
			if !progressed && len(active) > 0 {
				o.awaitPoll(ctx, active, polled, deadline)
			}
		}
		capped := 0
		for id := range o.advanced {
			if !pending[id] {
				delete(o.advanced, id)
			}
		}
		for id, r := range o.retries {
			if !pending[id] {
				delete(o.retries, id)
			} else if r.capped {
				capped++
			}
		}
		metricOffboardingRetryCapped.Set(float64(capped))
		return nil
	})
	if err == nil && !leader {
		// Another replica leads now and exports the deletions' state; this one's last values would keep the alert firing.
		metricOffboardingRetryCapped.Set(0)
		metricOffboardingStepFailing.Reset()
		metricOffboardingIssuing.Set(0)
		metricOffboardingIssuingOldest.Set(0)
		clear(o.retries)
		clear(o.advanced)
	}
	return err
}

// issue issues the uninstalls of the deletions in their issue phase within the round's deadline and sets the issuing
// gauges from those still in it. A failed organization is counted and retried next round; it never stops the round.
func (o *Offboarding) issue(ctx context.Context, deadline time.Time) {
	completed, err := o.job.IssueUninstalls(ctx, deadline)
	if err != nil && ctx.Err() == nil {
		failed := 1
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			failed = len(joined.Unwrap())
		}
		metricOffboardingIssueFailures.Add(float64(failed))
		slog.WarnContext(ctx, "issuing the uninstalls of pending organization deletions failed; retried next round", "error", err)
	}
	for _, id := range completed {
		slog.InfoContext(ctx, "organization deletion: uninstalls issued", "organization", id)
	}
	issuing, err := o.job.Issuing(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.WarnContext(ctx, "listing the deletions issuing their uninstalls failed", "error", err)
		}
		return
	}
	oldest := 0.0
	for _, row := range issuing {
		if row.DeletionRequestedAt != nil {
			oldest = max(oldest, o.now().Sub(*row.DeletionRequestedAt).Seconds())
		}
	}
	metricOffboardingIssuing.Set(float64(len(issuing)))
	metricOffboardingIssuingOldest.Set(oldest)
}

// observe sets the failing gauge from the stored error codes, the ongoing view of a failure whose audit event is
// recorded once per code.
func (o *Offboarding) observe(orgs []pgstore.Organization) {
	metricOffboardingStepFailing.Reset()
	for _, org := range orgs {
		if org.Status == organization.StatusDeleting && org.OffboardingErrorCode != nil && org.OffboardingStep != nil {
			metricOffboardingStepFailing.WithLabelValues(*org.OffboardingStep, *org.OffboardingErrorCode).Inc()
		}
	}
}

// awaitPoll sleeps, when every organization left in the round polls, until the earliest poll is due or the deadline,
// whichever comes first.
func (o *Offboarding) awaitPoll(ctx context.Context, active []uuid.UUID, polled map[uuid.UUID]time.Time, deadline time.Time) {
	wake := deadline
	for _, id := range active {
		at, ok := polled[id]
		if !ok {
			return
		}
		if due := at.Add(offboardingPollInterval); due.Before(wake) {
			wake = due
		}
	}
	if d := wake.Sub(o.now()); d > 0 {
		o.sleep(ctx, d)
	}
}

// stepOutcome is what a call of advance leaves for the rest of the round.
type stepOutcome int

const (
	// stepStop: the organization takes no further step in this round (done, failing or in backoff).
	stepStop stepOutcome = iota
	// stepAgain: the step completed or yielded and the deletion is unfinished; the organization stays in the passes.
	stepAgain
	// stepPolling: the step waits for an acknowledgement (audit_final) or for older transactions (devices, tombstone); the
	// organization is asked again after offboardingPollInterval.
	stepPolling
)

// advance runs one step of org within the round's deadline unless its backoff has not elapsed and reports what the
// organization does for the rest of the round. The waiting steps and audit_final are polled; busy holds the organizations
// already counted in this round's finalize-busy metric.
func (o *Offboarding) advance(ctx context.Context, org uuid.UUID, deadline time.Time, busy map[uuid.UUID]bool) stepOutcome {
	now := o.now()
	r := o.retries[org]
	if r != nil && now.Before(r.next) {
		return stepStop
	}
	o.advanced[org] = now
	done, err := o.job.AdvanceWithin(ctx, org, deadline)
	var yield app.OffboardingYield
	switch {
	case err == nil:
		delete(o.retries, org)
		if done {
			return stepStop
		}
		return stepAgain
	case errors.As(err, &yield):
		metricOffboardingStepYields.WithLabelValues(yield.Step).Inc()
		delete(o.retries, org)
		return stepAgain
	case errors.Is(err, app.ErrOffboardingPolling):
		delete(o.retries, org)
		return stepPolling
	case errors.Is(err, app.ErrOffboardingWaiting):
		if !busy[org] {
			busy[org] = true
			metricOffboardingFinalizeBusy.Inc()
		}
		delete(o.retries, org)
		return stepPolling
	case ctx.Err() != nil:
	default:
		if r == nil {
			r = &offboardingRetry{}
			o.retries[org] = r
		}
		r.failures++
		delay := o.backoff(r.failures)
		// From the end of the attempt: a step that failed after running longer than the delay would otherwise be retried
		// at once (amendment 2026-11-16 s point 2.1).
		r.next = o.now().Add(delay)
		if delay >= OffboardingBackoffCap && !r.capped {
			r.capped = true
			metricOffboardingCapReached.Inc()
			slog.ErrorContext(ctx, "organization deletion step keeps failing; retried at the longest backoff",
				"organization", org, "failures", r.failures, "backoff", delay, "error", err)
		}
	}
	return stepStop
}

// backoff is the wait after the n-th consecutive failure: the round interval, doubled per failure, at most the cap.
func (o *Offboarding) backoff(n int) time.Duration {
	d := o.interval
	for i := 1; i < n && d < OffboardingBackoffCap; i++ {
		d *= 2
	}
	return min(d, OffboardingBackoffCap)
}

// auditFinalRecorder applies the audit writer's acknowledgements (app.Offboarding).
type auditFinalRecorder interface {
	RecordAuditFinal(ctx context.Context, ack offboarding.AuditRetired) error
}

// AuditRetirements consumes worker.offboarding, the audit writer's acknowledgements of retired organizations (plan M17
// amendment 2026-11-15 o point 6). The worker never connects to the audit database: this queue is how step audit_final
// learns the outcome of the final verification. Only the audit writer may publish to paddock.offboarding, so a message
// here is the writer's (the broker's permissions are the guarantee).
type AuditRetirements struct {
	job   auditFinalRecorder
	pause time.Duration
}

// NewAuditRetirements creates the consumer.
func NewAuditRetirements(job auditFinalRecorder) *AuditRetirements {
	return &AuditRetirements{job: job, pause: RetryPause}
}

// NewAuditRetirementsGauge registers paddock_worker_offboarding_consumer_connected with reg and returns the
// mq.Consumer OnConnection hook of queue worker.offboarding that sets it. The worker's readiness does not wait for this
// consumer (main §45), so the gauge and PaddockWorkerOffboardingConsumerDisconnected are what reports a consumer the
// broker keeps refusing. Only the worker role calls it: every role serves the default registry, and a gauge at 0 in
// the others would raise the alert without a consumer (main §46).
func NewAuditRetirementsGauge(reg prometheus.Registerer) (func(connected bool), error) {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "paddock_worker_offboarding_consumer_connected",
		Help: "1 while the worker consumes worker.offboarding (the audit writer's acknowledgements of retired organizations), else 0.",
	})
	if err := reg.Register(g); err != nil {
		return nil, fmt.Errorf("worker: register the offboarding consumer gauge: %w", err)
	}
	return func(connected bool) {
		if connected {
			g.Set(1)
		} else {
			g.Set(0)
		}
	}, nil
}

// Handle is the mq.ConsumeFunc of queue worker.offboarding.
func (a *AuditRetirements) Handle(ctx context.Context, _ *amqp.Channel, deliveries <-chan amqp.Delivery) error {
	return consume(ctx, deliveries, a.pause, func(ctx context.Context, d amqp.Delivery) outcome {
		return a.process(ctx, d.Body)
	})
}

func (a *AuditRetirements) process(ctx context.Context, body []byte) outcome {
	var m offboarding.AuditRetired
	if err := json.Unmarshal(body, &m); err != nil || m.Validate() != nil {
		return poison
	}
	if err := a.job.RecordAuditFinal(ctx, m); err != nil {
		slog.WarnContext(ctx, "recording the final audit verification failed; retrying", "organization", m.OrganizationID,
			"error", err)
		return retry
	}
	return ack
}
