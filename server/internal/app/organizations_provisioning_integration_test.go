package app_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// stallingIdP holds its first EnsureOrganization until release, the way a create whose process stopped after its
// first transaction never gets past the identity provider; every later call succeeds at once.
type stallingIdP struct {
	mu      sync.Mutex
	calls   int
	stalled chan struct{}
	release chan error
}

func newStallingIdP() *stallingIdP {
	return &stallingIdP{stalled: make(chan struct{}), release: make(chan error, 1)}
}

func (s *stallingIdP) EnsureOrganization(context.Context, string) (ports.OrgIdentityRefs, error) {
	s.mu.Lock()
	s.calls++
	first := s.calls == 1
	s.mu.Unlock()
	if !first {
		return ports.OrgIdentityRefs{}, nil
	}
	close(s.stalled)
	return ports.OrgIdentityRefs{}, <-s.release
}

func (s *stallingIdP) DeleteOrganization(context.Context, string) (ports.OrgIdentityDeletion, error) {
	return ports.OrgIdentityDeletion{}, nil
}

// failingIdP refuses every provisioning.
type failingIdP struct{}

func (failingIdP) EnsureOrganization(context.Context, string) (ports.OrgIdentityRefs, error) {
	return ports.OrgIdentityRefs{}, errors.New("authentik down")
}

func (failingIdP) DeleteOrganization(context.Context, string) (ports.OrgIdentityDeletion, error) {
	return ports.OrgIdentityDeletion{}, nil
}

// provisioningSlug is a slug no other test uses.
func provisioningSlug() string { return "prov-" + uuid.NewString()[:8] }

// ageProvisioning moves the start of org's provisioning back by age, as if the create had stopped that long ago.
func (d deletionWorld) ageProvisioning(t *testing.T, org uuid.UUID, age time.Duration) {
	t.Helper()
	d.exec(t, "UPDATE organization SET updated_at = now() - make_interval(secs => $2) WHERE id = $1", org, age.Seconds())
}

func (d deletionWorld) orgBySlug(t *testing.T, slug string) (id uuid.UUID, status string) {
	t.Helper()
	if err := d.super.QueryRow(context.Background(), "SELECT id, status FROM organization WHERE slug = $1 AND status <> 'deleted'",
		slug).Scan(&id, &status); err != nil {
		t.Fatal(err)
	}
	return id, status
}

func (d deletionWorld) statusOf(t *testing.T, org uuid.UUID) string {
	t.Helper()
	var status string
	if err := d.super.QueryRow(context.Background(), "SELECT status FROM organization WHERE id = $1", org).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

// createdAction is the status and outcome of org's organization.created action.
func (d deletionWorld) createdAction(t *testing.T, org uuid.UUID) (status, outcome string) {
	t.Helper()
	if err := d.super.QueryRow(context.Background(), `SELECT status, coalesce(outcome, '') FROM action
		WHERE code = $1 AND target->>'id' = $2 ORDER BY started_at LIMIT 1`, string(audit.CodeOrganizationCreated),
		org.String()).Scan(&status, &outcome); err != nil {
		t.Fatal(err)
	}
	return status, outcome
}

// sweep runs the worker's sweep once.
func (d deletionWorld) sweep(t *testing.T) {
	t.Helper()
	if _, err := d.orgs.AbandonStaleProvisioning(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// expectAbandoned checks the single organization.provisioning_abandoned of org: system actor, platform
// pseudo-organization, params slug and age_seconds only.
func (d deletionWorld) expectAbandoned(t *testing.T, org uuid.UUID, slug string, minAge time.Duration) {
	t.Helper()
	events := d.orgEvents(t, audit.CodeOrganizationProvisioningAbandoned, org)
	if len(events) != 1 {
		t.Fatalf("%d organization.provisioning_abandoned events, want 1", len(events))
	}
	ev := events[0]
	expectAttempt(t, ev, audit.CodeOrganizationProvisioningAbandoned, audit.OutcomeSuccess, "", audit.PlatformOrganizationID)
	if ev.Actor.Type != audit.ActorSystem || ev.Target == nil || ev.Target.Display != slug {
		t.Fatalf("actor %+v target %+v", ev.Actor, ev.Target)
	}
	age, ok := ev.Params["age_seconds"].(float64)
	if len(ev.Params) != 2 || ev.Params["slug"] != slug || !ok || age < minAge.Seconds() {
		t.Fatalf("params %v, want slug %s and age_seconds ≥ %v", ev.Params, slug, minAge.Seconds())
	}
}

// TestOrganizationProvisioningAbandoned (PDK-1340, regression): a create that stopped after its first transaction
// leaves the organization in status provisioning with its action started. Once that is older than
// StaleProvisioningAfter, one sweep moves it to provisioning_failed with exactly one organization.provisioning_abandoned;
// the create's own action and event stay as they are, and a create with the same slug re-provisions the organization.
// Without the sweep the organization stays provisioning and the re-create is refused with slug_taken.
func TestOrganizationProvisioningAbandoned(t *testing.T) {
	d := newDeletionWorld(t)
	runner := app.NewActionRunner(d.api, d.platform, httpx.RequestID)
	idp := newStallingIdP()
	orgs := app.NewOrganizations(runner, d.platform, idp, app.NewUninstalls(runner, d.api, d.cache), false)
	slug := provisioningSlug()
	createCtx := d.root(false)
	created := make(chan error, 1)
	go func() {
		_, _, err := orgs.Create(createCtx, slug, "Stalled")
		created <- err
	}()
	select {
	case <-idp.stalled:
	case <-time.After(30 * time.Second):
		t.Fatal("the create did not reach the identity provider")
	}
	org, status := d.orgBySlug(t, slug)
	if status != organization.StatusProvisioning {
		t.Fatalf("status %s after the first transaction, want provisioning", status)
	}

	d.sweep(t)
	if got := d.statusOf(t, org); got != organization.StatusProvisioning {
		t.Fatalf("a provisioning that just started is %s after the sweep", got)
	}
	d.ageProvisioning(t, org, app.StaleProvisioningAfter+time.Minute)
	actionStatus, actionOutcome := d.createdAction(t, org)

	d.sweep(t)
	if got := d.statusOf(t, org); got != organization.StatusProvisioningFailed {
		t.Fatalf("status %s after the sweep, want provisioning_failed", got)
	}
	d.expectAbandoned(t, org, slug, app.StaleProvisioningAfter)
	if s, o := d.createdAction(t, org); s != actionStatus || o != actionOutcome {
		t.Fatalf("the sweep rewrote the create's action: %s/%s → %s/%s", actionStatus, actionOutcome, s, o)
	}
	d.sweep(t)
	d.expectAbandoned(t, org, slug, app.StaleProvisioningAfter)

	recreated, reprovisioned, err := orgs.Create(d.root(false), slug, "Recreated")
	if err != nil {
		t.Fatal(err)
	}
	if !reprovisioned || recreated.ID != org || recreated.Status != organization.StatusActive {
		t.Fatalf("re-create: reprovisioned %v, id %s (want %s), status %s", reprovisioned, recreated.ID, org, recreated.Status)
	}
	// Releasing the stalled create lets its late last transaction overwrite the re-created organization's status: the
	// residual the ticket accepts for a process frozen longer than StaleProvisioningAfter. It runs only after the
	// assertions, so the goroutine ends with the test.
	idp.release <- errors.New("the stalled process never comes back")
	if err := await(t, created); err == nil {
		t.Fatal("the stalled create reported success after a failed provisioning")
	}
}

// TestOrganizationProvisioningAbandonedAfterFinalizeFailure (PDK-1340): when the create's last transaction failed, its
// action is finished with outcome failure and the status stays provisioning; the sweep recovers that the same way,
// keeps the create's event, and the organization can be deleted afterwards.
func TestOrganizationProvisioningAbandonedAfterFinalizeFailure(t *testing.T) {
	d := newDeletionWorld(t)
	runner := app.NewActionRunner(d.api, d.platform, httpx.RequestID)
	orgs := app.NewOrganizations(runner, d.platform, failingIdP{}, app.NewUninstalls(runner, d.api, d.cache), false)
	slug := provisioningSlug()
	createCtx := d.root(false)
	if _, _, err := orgs.Create(createCtx, slug, "Finalize failed"); err == nil {
		t.Fatal("the create succeeded without the identity provider")
	}
	created := d.attempt(t, createCtx)
	org, _ := d.orgBySlug(t, slug)
	// The failed last transaction committed no status: the organization stays where the first one left it.
	d.exec(t, "UPDATE organization SET status = 'provisioning' WHERE id = $1", org)
	d.ageProvisioning(t, org, app.StaleProvisioningAfter+time.Minute)

	d.sweep(t)
	if got := d.statusOf(t, org); got != organization.StatusProvisioningFailed {
		t.Fatalf("status %s after the sweep, want provisioning_failed", got)
	}
	d.expectAbandoned(t, org, slug, app.StaleProvisioningAfter)
	events := d.orgEvents(t, audit.CodeOrganizationCreated, org)
	if len(events) != 1 || events[0].EventID != created.EventID || events[0].Outcome != audit.OutcomeFailure {
		t.Fatalf("organization.created events %+v, want the create's failure unchanged", events)
	}

	in := app.DeletionInput{ConfirmSlug: slug, Reason: "abandoned provisioning", GraceDays: 30}
	if _, err := d.orgs.RequestDeletion(d.root(true), org, in); err != nil {
		t.Fatalf("deletion after the sweep: %v", err)
	}
}

// TestOrganizationProvisioningSweepLeavesOthers (PDK-1340): a provisioning younger than StaleProvisioningAfter, an
// active and a provisioning_failed organization, even with an old updated_at, are untouched and record nothing.
func TestOrganizationProvisioningSweepLeavesOthers(t *testing.T) {
	d := newDeletionWorld(t)
	old := app.StaleProvisioningAfter + time.Hour
	cases := map[string]struct {
		status string
		age    time.Duration
	}{
		"young provisioning":  {organization.StatusProvisioning, app.StaleProvisioningAfter - time.Minute},
		"active":              {organization.StatusActive, old},
		"provisioning_failed": {organization.StatusProvisioningFailed, old},
	}
	orgs := map[string]uuid.UUID{}
	for name, tc := range cases {
		org := uuid.Must(uuid.NewV7())
		d.exec(t, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, $3, $4)", org, provisioningSlug(), name, tc.status)
		d.ageProvisioning(t, org, tc.age)
		orgs[name] = org
	}

	d.sweep(t)
	for name, tc := range cases {
		if got := d.statusOf(t, orgs[name]); got != tc.status {
			t.Errorf("%s: status %s after the sweep", name, got)
		}
		if n := len(d.orgEvents(t, audit.CodeOrganizationProvisioningAbandoned, orgs[name])); n != 0 {
			t.Errorf("%s: %d organization.provisioning_abandoned events", name, n)
		}
	}
}

// TestOrganizationProvisioningConcurrentSweeps (PDK-1340): two replicas that sweep at the same time both wait for the
// organization row; one moves it and records the event, the other finds it moved and records nothing.
func TestOrganizationProvisioningConcurrentSweeps(t *testing.T) {
	d := newDeletionWorld(t)
	org := uuid.Must(uuid.NewV7())
	slug := provisioningSlug()
	d.exec(t, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'Concurrent', 'provisioning')", org, slug)
	d.ageProvisioning(t, org, app.StaleProvisioningAfter+time.Minute)

	ctx := context.Background()
	conn, err := pgx.Connect(ctx, pgtest.SharedPaddock(t).Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var pid uint32
	if err := tx.QueryRow(ctx, "SELECT pg_backend_pid() FROM organization WHERE id = $1 FOR UPDATE", org).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	runner := app.NewActionRunner(d.api, d.platform, httpx.RequestID)
	replicas := []*app.Organizations{d.orgs, app.NewOrganizations(runner, d.platform, nil, nil, false)}
	errs := make(chan error, len(replicas))
	for _, r := range replicas {
		go func() {
			_, err := r.AbandonStaleProvisioning(ctx)
			errs <- err
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	// The second waiter queues behind the first one's tuple lock, so it counts as blocked by the first waiter.
	const waiting = `WITH first AS (SELECT pid FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)))
		SELECT count(*) FROM pg_stat_activity
		WHERE $1::int = ANY(pg_blocking_pids(pid)) OR pg_blocking_pids(pid) && ARRAY(SELECT pid FROM first)`
	for d.count(t, waiting, int32(pid)) < len(replicas) { //nolint:gosec // a backend PID
		if time.Now().After(deadline) {
			t.Fatal("the two sweeps did not both wait for the organization row")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range replicas {
		if err := await(t, errs); err != nil {
			t.Fatal(err)
		}
	}

	if got := d.statusOf(t, org); got != organization.StatusProvisioningFailed {
		t.Fatalf("status %s after the sweeps, want provisioning_failed", got)
	}
	d.expectAbandoned(t, org, slug, app.StaleProvisioningAfter)
}
