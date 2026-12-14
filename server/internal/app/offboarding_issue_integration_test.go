package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/offboarding"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// issuePage runs one page of paddock_offboard_issue_uninstalls as the role of dsn in the context organization ctxOrg
// and commits it.
func issuePage(t *testing.T, dsn string, ctxOrg, org uuid.UUID, maxDevices int) (issued, skipped int, more bool, err error) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", ctxOrg.String()); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, "SELECT issued, skipped, more FROM paddock_offboard_issue_uninstalls($1, $2)", org, maxDevices).
		Scan(&issued, &skipped, &more); err != nil {
		return 0, 0, false, err
	}
	return issued, skipped, more, tx.Commit(ctx)
}

func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// bulkDevices adds n active devices to org.
func (d deletionWorld) bulkDevices(t *testing.T, org uuid.UUID, n int) {
	t.Helper()
	d.exec(t, `INSERT INTO device (id, organization_id, hostname, state)
		SELECT uuidv7(), $1, 'bulk-' || g, 'active' FROM generate_series(1, $2::int) g`, org, n)
}

// cursor is the organization's stored issue cursor and running counts.
func (d deletionWorld) cursor(t *testing.T, org uuid.UUID) (cursor *uuid.UUID, issued, skipped int) {
	t.Helper()
	if err := d.super.QueryRow(context.Background(), `SELECT deletion_issue_cursor, deletion_uninstalls_issued,
		deletion_uninstalls_skipped FROM organization WHERE id = $1`, org).Scan(&cursor, &issued, &skipped); err != nil {
		t.Fatal(err)
	}
	return cursor, issued, skipped
}

// pendingOffboardingUninstalls counts the devices of org whose offboarding uninstall is still pending.
func (d deletionWorld) pendingOffboardingUninstalls(t *testing.T, org uuid.UUID) int {
	t.Helper()
	return d.count(t, `SELECT count(*) FROM device d JOIN device_command c ON c.id = d.uninstall_command_id
		WHERE d.organization_id = $1 AND d.uninstall_reason = 'organization_offboarding' AND c.status = 'pending'`, org)
}

// TestIssueUninstallsPagesAndResumes (plan M17 amendment x-3.2, x-3.3): 2 500 active devices are issued in three pages
// of at most 1000; the cursor after each page is the last device the page locked, a fresh Offboarding value continues
// from the stored cursor, and devices with an open uninstall or an open Lock are skipped and counted.
func TestIssueUninstallsPagesAndResumes(t *testing.T) {
	d := newDeletionWorld(t)
	own, ownHost := d.newDevice(t, d.org, "active")
	locked, _ := d.newDevice(t, d.org, "active")
	d.bulkDevices(t, d.org, 2497)
	if _, err := d.uninstalls.Request(d.as(d.org, principal.RoleOrgAdmin, true), own,
		app.UninstallInput{Mode: "reset", ConfirmHostname: ownHost, Reason: "returned"}); err != nil {
		t.Fatal(err)
	}
	d.exec(t, `INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by)
		VALUES ($1, $2, $3, 'lock', 'issued', $4)`, uuid.Must(uuid.NewV7()), d.org, locked, uuid.Must(uuid.NewV7()))
	var ids []uuid.UUID
	rows, err := d.super.Query(context.Background(), "SELECT id FROM device WHERE organization_id = $1 AND state = 'active' ORDER BY id", d.org)
	if err != nil {
		t.Fatal(err)
	}
	ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(ids) != 2500 {
		t.Fatalf("%d active devices, %v", len(ids), err)
	}
	if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
		t.Fatal(err)
	}
	d.onlyIssuing(t, d.org)

	for i, want := range []int{1000, 2000, 2500} {
		clock := &stepClock{at: time.Now()}
		completed, err := d.issuer.WithClock(clock.now).IssueUninstalls(context.Background(), clock.onePage())
		if err != nil {
			t.Fatal(err)
		}
		cur, issued, skipped := d.cursor(t, d.org)
		if cur == nil || *cur != ids[want-1] || issued+skipped != want {
			t.Fatalf("page %d: cursor %v (want %s), issued %d + skipped %d (want %d)", i+1, cur, ids[want-1], issued, skipped, want)
		}
		if done := containsID(completed, d.org); done != (want == 2500) {
			t.Fatalf("page %d: completed %v", i+1, completed)
		}
	}
	if _, issued, skipped := d.cursor(t, d.org); issued != 2498 || skipped != 2 {
		t.Fatalf("issued %d, skipped %d; want 2498 and 2", issued, skipped)
	}
	if n := d.pendingOffboardingUninstalls(t, d.org); n != 2498 {
		t.Fatalf("%d offboarding uninstalls pending, want 2498", n)
	}
	if n := d.count(t, `SELECT count(*) FROM device WHERE id = ANY($1) AND uninstall_reason IS NULL`,
		[]uuid.UUID{own, locked}); n != 2 {
		t.Fatal("a skipped device got the offboarding uninstall")
	}
	ev := d.issuedEvents(t, d.org)
	if len(ev) != 1 || ev[0].Params["uninstalls_issued"] != float64(2498) || ev[0].Params["uninstalls_skipped"] != float64(2) {
		t.Fatalf("deletion_uninstalls_issued events %+v", ev)
	}
}

// TestIssueUninstallsCancelBetweenPages (plan M17 amendment x-3.6): a cancel after the first page withdraws its pending
// commands; the next call issues nothing and records nothing. A cancel concurrent with a page ends with no offboarding
// uninstall left pending, whichever of the two takes the organization row first.
func TestIssueUninstallsCancelBetweenPages(t *testing.T) {
	d := newDeletionWorld(t)
	d.bulkDevices(t, d.org, 2499)
	if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
		t.Fatal(err)
	}
	d.onlyIssuing(t, d.org)
	clock := &stepClock{at: time.Now()}
	if _, err := d.issuer.WithClock(clock.now).IssueUninstalls(context.Background(), clock.onePage()); err != nil {
		t.Fatal(err)
	}
	if n := d.pendingOffboardingUninstalls(t, d.org); n != 1000 {
		t.Fatalf("%d pending after page 1, want 1000", n)
	}
	ctx := d.root(false)
	if _, err := d.orgs.CancelDeletion(ctx, d.org); err != nil {
		t.Fatal(err)
	}
	if ev := d.attempt(t, ctx); ev.Params["uninstalls_cancelled"] != float64(1000) {
		t.Fatalf("cancelled %v", ev.Params["uninstalls_cancelled"])
	}
	commands := d.count(t, "SELECT count(*) FROM device_command WHERE organization_id = $1", d.org)
	if done := d.issueAll(t); containsID(done, d.org) {
		t.Fatal("the cancelled deletion completed its issue phase")
	}
	if n := d.count(t, "SELECT count(*) FROM device_command WHERE organization_id = $1", d.org); n != commands ||
		d.pendingOffboardingUninstalls(t, d.org) != 0 || len(d.issuedEvents(t, d.org)) != 0 {
		t.Fatalf("after the cancel: %d commands (was %d), %d pending, %d issued events", n, commands,
			d.pendingOffboardingUninstalls(t, d.org), len(d.issuedEvents(t, d.org)))
	}

	for round := range 3 {
		if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
			t.Fatal(err)
		}
		d.onlyIssuing(t, d.org)
		clock := &stepClock{at: time.Now()}
		job := d.issuer.WithClock(clock.now)
		until := clock.onePage()
		var wg sync.WaitGroup
		var issueErr, cancelErr error
		wg.Go(func() { _, issueErr = job.IssueUninstalls(context.Background(), until) })
		wg.Go(func() { _, cancelErr = d.orgs.CancelDeletion(d.root(false), d.org) })
		wg.Wait()
		if issueErr != nil || cancelErr != nil {
			t.Fatalf("round %d: issue %v, cancel %v", round, issueErr, cancelErr)
		}
		if n := d.pendingOffboardingUninstalls(t, d.org); n != 0 {
			t.Fatalf("round %d: %d offboarding uninstalls left pending", round, n)
		}
	}
}

// TestIssueUninstallsCompletionOnce (plan M17 amendment x-3.4): after a crash between the last page and the completion
// the next call completes the phase; two concurrent calls record exactly one organization.deletion_uninstalls_issued,
// and a later call records nothing.
func TestIssueUninstallsCompletionOnce(t *testing.T) {
	d := newDeletionWorld(t)
	d.bulkDevices(t, d.org, 2)
	if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
		t.Fatal(err)
	}
	d.onlyIssuing(t, d.org)
	env := pgtest.SharedPaddock(t)
	if issued, skipped, more, err := issuePage(t, env.Worker, d.org, d.org, 1000); err != nil || issued != 3 || skipped != 0 || more {
		t.Fatalf("the crashed page: %d %d %v %v", issued, skipped, more, err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := d.issuer.IssueUninstalls(context.Background(), time.Time{}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	d.issueAll(t)
	ev := d.issuedEvents(t, d.org)
	if len(ev) != 1 || ev[0].Params["uninstalls_issued"] != float64(3) {
		t.Fatalf("deletion_uninstalls_issued events %+v", ev)
	}
	if n := d.count(t, "SELECT count(*) FROM device_command WHERE organization_id = $1", d.org); n != 3 {
		t.Fatalf("%d commands, want 3", n)
	}
}

// TestIssueUninstallsGraceStartsAtIssue (plan M17 amendment x-3.5): delete_after becomes the end of the issue phase
// plus the grace period and never moves earlier than the provisional date; a deletion is not due before its issue phase
// ends, even with grace_days 0, and with 0 it starts right after it, in the same round.
func TestIssueUninstallsGraceStartsAtIssue(t *testing.T) {
	d := newDeletionWorld(t)
	org, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30))
	if err != nil {
		t.Fatal(err)
	}
	provisional := *org.DeleteAfter
	time.Sleep(1100 * time.Millisecond)
	d.issueAll(t)
	var deleteAfter, issuedAt time.Time
	if err := d.super.QueryRow(context.Background(), `SELECT delete_after, deletion_uninstalls_issued_at FROM organization
		WHERE id = $1`, d.org).Scan(&deleteAfter, &issuedAt); err != nil {
		t.Fatal(err)
	}
	if diff := deleteAfter.Sub(issuedAt.Add(30 * 24 * time.Hour)); diff < -time.Second || diff > time.Second {
		t.Fatalf("delete_after %s, issued at %s: off the grace period by %s", deleteAfter, issuedAt, diff)
	}
	if !deleteAfter.After(provisional) {
		t.Fatalf("delete_after %s is not later than the provisional %s", deleteAfter, provisional)
	}

	dev := newDeletionWorld(t)
	if _, err := dev.devOrgs.RequestDeletion(dev.root(true), dev.org, dev.input(0)); err != nil {
		t.Fatal(err)
	}
	dev.onlyIssuing(t, dev.org)
	started, err := dev.issuer.StartDue(context.Background())
	if err != nil || containsID(started, dev.org) {
		t.Fatalf("StartDue before the issue phase ended: %v, %v", started, err)
	}
	if done := dev.issueAll(t); !containsID(done, dev.org) {
		t.Fatalf("issue completed %v", done)
	}
	started, err = dev.issuer.StartDue(context.Background())
	if err != nil || !containsID(started, dev.org) {
		t.Fatalf("StartDue after the issue phase: %v, %v", started, err)
	}
}

// TestOffboardIssueFunctionRefuses (plan M17 amendment x-3.3, main §5): the function changes nothing for an organization
// without a deletion in its issue phase (none requested, completed, deleting); it refuses an organization other than
// the context's and a page size outside 1..10000; paddock_api and paddock_platform may not execute it; it is a
// SECURITY DEFINER function owned by paddock_owner whose settings are exactly the pinned search path and the two planner
// settings of plan M17 amendment aa-2.1.
func TestOffboardIssueFunctionRefuses(t *testing.T) {
	d := newDeletionWorld(t)
	env := pgtest.SharedPaddock(t)
	commands := func() int {
		return d.count(t, "SELECT count(*) FROM device_command WHERE organization_id = $1", d.org)
	}
	expectNothing := func(when string) {
		t.Helper()
		before := commands()
		issued, skipped, more, err := issuePage(t, env.Worker, d.org, d.org, 1000)
		if err != nil || issued != 0 || skipped != 0 || more || commands() != before {
			t.Fatalf("%s: %d %d %v %v, commands %d (was %d)", when, issued, skipped, more, err, commands(), before)
		}
	}
	expectNothing("without a deletion")

	if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
		t.Fatal(err)
	}
	other := d.otherOrg(t)
	if _, _, _, err := issuePage(t, env.Worker, other, d.org, 1000); sqlState(err) != "42501" {
		t.Fatalf("another context organization: %v", err)
	}
	for _, n := range []int{0, 10001} {
		if _, _, _, err := issuePage(t, env.Worker, d.org, d.org, n); sqlState(err) != "22023" {
			t.Fatalf("max_devices %d: %v", n, err)
		}
	}
	for name, dsn := range map[string]string{"paddock_api": env.API, "paddock_platform": env.Platform} {
		if _, _, _, err := issuePage(t, dsn, d.org, d.org, 1000); sqlState(err) != "42501" ||
			!strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if n := commands(); n != 0 {
		t.Fatalf("a refused call issued %d commands", n)
	}

	d.issueAll(t)
	expectNothing("after the completion")
	d.exec(t, "UPDATE organization SET status = 'deleting', deletion_uninstalls_issued_at = NULL WHERE id = $1", d.org)
	expectNothing("while deleting")

	var owner string
	var definer bool
	var config []string
	if err := d.super.QueryRow(context.Background(), `SELECT pg_get_userbyid(proowner), prosecdef, coalesce(proconfig, '{}')
		FROM pg_proc WHERE proname = 'paddock_offboard_issue_uninstalls'`).Scan(&owner, &definer, &config); err != nil {
		t.Fatal(err)
	}
	want := []string{"enable_incremental_sort=off", "enable_sort=off", "search_path=pg_catalog, public, pg_temp"}
	got := slices.Sorted(slices.Values(config))
	if owner != "paddock_owner" || !definer || !slices.Equal(got, want) {
		t.Fatalf("owner %q, security definer %v, config %v, want config %v", owner, definer, config, want)
	}
}

// TestIssueUninstallsFailureRecordedOnce (plan M17 amendment x-3.7): a failed page changes nothing and is recorded as
// organization.deletion_step_failed with step uninstalls once per error code and deletion, also when another code was
// recorded before; offboarding_error_code stays unwritten; a cancel resets the recorded codes, so a later request
// reports its own failure.
func TestIssueUninstallsFailureRecordedOnce(t *testing.T) {
	d := newDeletionWorld(t)
	fn := "fail_issue_" + strings.ReplaceAll(d.device.String(), "-", "")
	d.exec(t, `CREATE FUNCTION `+fn+`() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		  IF NEW.device_id = '`+d.device.String()+`' THEN RAISE EXCEPTION 'injected insert failure'; END IF;
		  RETURN NEW;
		END $$`)
	d.exec(t, `CREATE TRIGGER `+fn+` BEFORE INSERT ON device_command FOR EACH ROW EXECUTE FUNCTION `+fn+`()`)
	t.Cleanup(func() {
		_, _ = d.super.Exec(context.Background(), "DROP TRIGGER "+fn+" ON device_command; DROP FUNCTION "+fn+"()")
	})
	d.newDevice(t, d.org, "active")
	failed := func() []audit.Event {
		var out []audit.Event
		for _, ev := range d.orgEvents(t, audit.CodeOrganizationDeletionStepFailed, d.org) {
			if ev.Params["step"] == offboarding.StepUninstalls {
				out = append(out, ev)
			}
		}
		return out
	}
	request := func() {
		t.Helper()
		if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
			t.Fatal(err)
		}
		d.onlyIssuing(t, d.org)
	}
	request()
	// A code recorded earlier in this deletion does not hide another one.
	d.exec(t, "UPDATE organization SET offboarding_failures_recorded = ARRAY['authentik_unavailable'] WHERE id = $1", d.org)
	for range 2 {
		if _, err := d.issuer.IssueUninstalls(context.Background(), time.Time{}); err == nil {
			t.Fatal("the failing page succeeded")
		}
	}
	ev := failed()
	if len(ev) != 1 || ev[0].Outcome != audit.OutcomeFailure || ev[0].OrganizationID != audit.PlatformOrganizationID ||
		ev[0].Params["error_code"] != offboarding.ErrorDatabase || ev[0].Params["slug"] != d.slug {
		t.Fatalf("deletion_step_failed events %+v", ev)
	}
	if n := d.count(t, `SELECT count(*) FROM organization WHERE id = $1 AND offboarding_error_code IS NULL
		AND offboarding_failures_recorded = ARRAY['authentik_unavailable', 'database_error']
		AND deletion_uninstalls_issued = 0 AND deletion_issue_cursor IS NULL`, d.org); n != 1 {
		t.Fatal("the failed page changed the organization's issue state, or the code was not recorded")
	}
	if n := d.count(t, "SELECT count(*) FROM device_command WHERE organization_id = $1", d.org); n != 0 {
		t.Fatalf("the failed page left %d commands", n)
	}

	if _, err := d.orgs.CancelDeletion(d.root(false), d.org); err != nil {
		t.Fatal(err)
	}
	if n := d.count(t, "SELECT count(*) FROM organization WHERE id = $1 AND offboarding_failures_recorded = '{}'", d.org); n != 1 {
		t.Fatal("the cancel kept the recorded codes")
	}
	request()
	if _, err := d.issuer.IssueUninstalls(context.Background(), time.Time{}); err == nil {
		t.Fatal("the failing page succeeded")
	}
	if n := len(failed()); n != 2 {
		t.Fatalf("%d deletion_step_failed events after the second request, want 2", n)
	}
}

// TestOffboardIssueFunctionOnlyRequestedOrganization (main §5): issuing organization A's uninstalls leaves every device,
// command and the row of organization B unchanged.
func TestOffboardIssueFunctionOnlyRequestedOrganization(t *testing.T) {
	d := newDeletionWorld(t)
	d.bulkDevices(t, d.org, 2)
	other := d.otherOrg(t)
	d.newDevice(t, other, "active")
	d.newDevice(t, other, "active")
	snapshot := func() (org, devices string) {
		t.Helper()
		if err := d.super.QueryRow(context.Background(), `SELECT to_jsonb(o)::text,
			(SELECT coalesce(jsonb_agg(to_jsonb(v) ORDER BY v.id), '[]')::text FROM device v WHERE v.organization_id = o.id)
			FROM organization o WHERE o.id = $1`, other).Scan(&org, &devices); err != nil {
			t.Fatal(err)
		}
		return org, devices
	}
	orgBefore, devicesBefore := snapshot()

	if _, err := d.orgs.RequestDeletion(d.root(true), d.org, d.input(30)); err != nil {
		t.Fatal(err)
	}
	if done := d.issueAll(t); !containsID(done, d.org) {
		t.Fatalf("issue completed %v", done)
	}
	if n := d.pendingOffboardingUninstalls(t, d.org); n != 3 {
		t.Fatalf("%d offboarding uninstalls in A, want 3", n)
	}
	orgAfter, devicesAfter := snapshot()
	if orgAfter != orgBefore || devicesAfter != devicesBefore {
		t.Fatalf("organization B changed:\n%s\n%s\nwas\n%s\n%s", orgAfter, devicesAfter, orgBefore, devicesBefore)
	}
	if n := d.count(t, `SELECT count(*) FROM device_command WHERE organization_id = $1
		OR device_id IN (SELECT id FROM device WHERE organization_id = $1)`, other); n != 0 {
		t.Fatalf("%d commands in organization B", n)
	}
	if n := d.count(t, `SELECT count(*) FROM device WHERE organization_id = $1 AND (uninstall_requested_at IS NOT NULL
		OR uninstall_mode IS NOT NULL OR uninstall_command_id IS NOT NULL OR uninstall_reason IS NOT NULL)`, other); n != 0 {
		t.Fatal("a device of organization B carries an uninstall")
	}
}

// boundedPage runs one page of paddock_offboard_issue_uninstalls on the worker connection conn with max_devices 1000
// and returns the device rows the page read, from the transaction's own counters as tuplesRead in
// server/internal/platform/db/planning_test.go does. inTx runs before the page's transaction commits.
func boundedPage(t *testing.T, conn *pgx.Conn, org uuid.UUID, inTx func()) (issued, skipped int, more bool, reads int64) {
	t.Helper()
	ctx := context.Background()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Parallel workers count their reads in their own processes, outside this transaction's counters.
	if _, err := tx.Exec(ctx, "SET LOCAL max_parallel_workers = 0"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
		t.Fatal(err)
	}
	deviceReads := func() (n int64) {
		t.Helper()
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read + coalesce(idx_tup_fetch, 0)), 0)
			FROM pg_stat_xact_user_tables WHERE relid = 'public.device'::regclass`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := deviceReads()
	if err := tx.QueryRow(ctx, "SELECT issued, skipped, more FROM paddock_offboard_issue_uninstalls($1, 1000)", org).
		Scan(&issued, &skipped, &more); err != nil {
		t.Fatal(err)
	}
	reads = deviceReads() - before
	inTx()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return issued, skipped, more, reads
}

// TestOffboardIssueFunctionPagesBoundedAndIsolated (plan M17 amendment aa-3, main decisions-alpha12 §25 point 4): five
// organizations before < s < c < n < after; s, c and n each hold 8 000 active devices and a deletion in its issue
// phase and are walked with stale, current and no statistics, each with PL/pgSQL's custom and generic plans and reset
// after each walk. Every page
// reads at most 4 000 device rows, leaves its cursor on a device of the walked organization and locks no device of
// another organization; every walk issues all of its organization's devices and leaves the other four unchanged.
func TestOffboardIssueFunctionPagesBoundedAndIsolated(t *testing.T) {
	if testing.Short() {
		t.Skip("seeds 28 000 devices")
	}
	const walked, neighbours, maxReads = 8000, 2000, 4000
	ctx := context.Background()
	env := pgtest.SharedPaddock(t)
	d := newDeletionWorld(t)
	tables := []string{"device", "device_command", "organization", "revocation_request"}

	var orgs [5]uuid.UUID
	for i := range orgs {
		orgs[i] = uuid.Must(uuid.NewV7())
	}
	slices.SortFunc(orgs[:], func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	before, s, c, n, after := orgs[0], orgs[1], orgs[2], orgs[3], orgs[4]

	var indexDef string
	if err := d.super.QueryRow(ctx, "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'device_organization_id_id_key'").
		Scan(&indexDef); err != nil {
		t.Fatalf("index device_organization_id_id_key: %v", err)
	}
	if !strings.HasSuffix(indexDef, "ON public.device USING btree (organization_id, id)") {
		t.Fatalf("device_organization_id_id_key is %q", indexDef)
	}

	t.Cleanup(func() {
		for _, sql := range []string{
			`UPDATE device SET uninstall_requested_at = NULL, uninstall_mode = NULL, uninstall_command_id = NULL,
				uninstalled_at = NULL, uninstall_reason = NULL WHERE organization_id = ANY($1)`,
			"DELETE FROM device_command WHERE organization_id = ANY($1)",
			"DELETE FROM device WHERE organization_id = ANY($1)",
			"DELETE FROM organization_login_settings WHERE organization_id = ANY($1)",
			"DELETE FROM organization_privacy_settings WHERE organization_id = ANY($1)",
			"DELETE FROM organization_patch_sla WHERE organization_id = ANY($1)",
			"DELETE FROM organization WHERE id = ANY($1)",
		} {
			if _, err := d.super.Exec(ctx, sql, orgs[:]); err != nil {
				t.Errorf("cleanup %q: %v", sql, err)
			}
		}
		for _, table := range tables {
			if _, err := d.super.Exec(ctx, "ALTER TABLE "+table+" RESET (autovacuum_enabled)"); err != nil {
				t.Errorf("reset autovacuum on %s: %v", table, err)
			}
		}
		// VACUUM as well: the walks and resets leave about 100 000 dead device rows, and a bloated device table changes
		// the plans of later tests that pin their own statistics state (TestOffboardingDevicesStepTwentyThousandDevices).
		if _, err := d.super.Exec(ctx, "VACUUM ANALYZE "+strings.Join(tables, ", ")); err != nil {
			t.Errorf("vacuum analyze: %v", err)
		}
	})
	// An autovacuum ANALYZE during the test would replace the statistics state under test; the cleanup restores both.
	for _, table := range tables {
		d.exec(t, "ALTER TABLE "+table+" SET (autovacuum_enabled = false)")
	}
	for _, org := range orgs {
		d.exec(t, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'Bounded', 'active')", org, "pb"+org.String()[24:])
	}
	d.exec(t, `UPDATE organization SET deletion_requested_at = now(), deletion_reason = 'bounded pages',
		delete_after = now() + interval '30 days', deletion_uninstalls_issued = 0, deletion_uninstalls_skipped = 0
		WHERE id = ANY($1)`, []uuid.UUID{s, c, n})
	analyze := func() { d.exec(t, "ANALYZE "+strings.Join(tables, ", ")) }

	locker, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = locker.Close(ctx) })
	worker, err := pgx.Connect(ctx, env.Worker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close(ctx) })

	others := func(org uuid.UUID) []uuid.UUID {
		return slices.DeleteFunc(slices.Clone(orgs[:]), func(o uuid.UUID) bool { return o == org })
	}
	snapshot := func(org uuid.UUID) string {
		t.Helper()
		var row, devices, commands string
		if err := d.super.QueryRow(ctx, `SELECT to_jsonb(o)::text,
			(SELECT coalesce(jsonb_agg(to_jsonb(v) ORDER BY v.id), '[]')::text FROM device v WHERE v.organization_id = o.id),
			(SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.id), '[]')::text FROM device_command m
			 WHERE m.organization_id = o.id OR m.device_id IN (SELECT id FROM device WHERE organization_id = o.id))
			FROM organization o WHERE o.id = $1`, org).Scan(&row, &devices, &commands); err != nil {
			t.Fatal(err)
		}
		if commands != "[]" {
			t.Fatalf("organization %s has device commands %s", org, commands)
		}
		return row + "\n" + devices + "\n" + commands
	}
	lockOthers := func(walkedOrg uuid.UUID, page int) {
		t.Helper()
		tx, err := locker.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var locked, want int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM (SELECT 1 FROM device WHERE organization_id = ANY($1)
			FOR NO KEY UPDATE NOWAIT) l), (SELECT count(*) FROM device WHERE organization_id = ANY($1))`, others(walkedOrg)).
			Scan(&locked, &want); err != nil {
			t.Fatalf("page %d of %s: locking the other organizations' devices: %v", page, walkedOrg, err)
		}
		if locked != want || want == 0 {
			t.Fatalf("page %d of %s: locked %d devices of the other organizations, want %d", page, walkedOrg, locked, want)
		}
	}
	reset := func(org uuid.UUID) {
		d.exec(t, `UPDATE device SET uninstall_requested_at = NULL, uninstall_mode = NULL, uninstall_command_id = NULL,
			uninstalled_at = NULL, uninstall_reason = NULL WHERE organization_id = $1`, org)
		d.exec(t, "DELETE FROM device_command WHERE organization_id = $1", org)
		d.exec(t, `UPDATE organization SET deletion_issue_cursor = NULL, deletion_uninstalls_issued = 0,
			deletion_uninstalls_skipped = 0 WHERE id = $1`, org)
	}
	walk := func(state string, org uuid.UUID) {
		t.Helper()
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			if _, err := worker.Exec(ctx, "SET plan_cache_mode = "+mode); err != nil {
				t.Fatal(err)
			}
			snapshots := map[uuid.UUID]string{}
			for _, o := range others(org) {
				snapshots[o] = snapshot(o)
			}
			var perPage []string
			for page := 1; ; page++ {
				if page > walked/1000+2 {
					t.Fatalf("%s, %s: no end after %d pages", state, mode, page-1)
				}
				_, _, more, reads := boundedPage(t, worker, org, func() { lockOthers(org, page) })
				perPage = append(perPage, fmt.Sprint(reads))
				if reads > maxReads {
					t.Errorf("%s, %s: page %d read %d device rows, want at most %d", state, mode, page, reads, maxReads)
				}
				if cursorOrg := d.count(t, `SELECT count(*) FROM device v JOIN organization o ON o.deletion_issue_cursor = v.id
					WHERE o.id = $1 AND v.organization_id = $1`, org); cursorOrg != 1 {
					t.Fatalf("%s, %s: the cursor after page %d is not a device of the walked organization", state, mode, page)
				}
				if !more {
					break
				}
			}
			t.Logf("%s, %s: device rows read per page %s", state, mode, strings.Join(perPage, " "))
			if cur, issued, skipped := d.cursor(t, org); cur == nil || issued != walked || skipped != 0 {
				t.Fatalf("%s, %s: issued %d, skipped %d, want %d and 0", state, mode, issued, skipped, walked)
			}
			if got := d.pendingOffboardingUninstalls(t, org); got != walked {
				t.Fatalf("%s, %s: %d offboarding uninstalls, want %d", state, mode, got, walked)
			}
			for o, was := range snapshots {
				if now := snapshot(o); now != was {
					t.Fatalf("%s, %s: organization %s changed during the walk", state, mode, o)
				}
			}
			// The next walk starts from the first device again, and the later walks find no command of this
			// organization, so their neighbours carry none (aa-3 check 5).
			reset(org)
		}
	}

	d.bulkDevices(t, before, neighbours)
	d.bulkDevices(t, after, neighbours)
	analyze()
	d.bulkDevices(t, s, walked)
	walk("stale", s)

	d.bulkDevices(t, c, walked)
	analyze()
	walk("current", c)

	d.bulkDevices(t, n, walked)
	for _, table := range tables {
		d.exec(t, "SELECT pg_clear_relation_stats('public', $1)", table)
		d.exec(t, `SELECT pg_clear_attribute_stats('public', $1, a.attname, false) FROM pg_attribute a
			WHERE a.attrelid = ('public.' || $1::text)::regclass AND a.attnum > 0 AND NOT a.attisdropped`, table)
	}
	if left := d.count(t, `SELECT count(*) FROM pg_class WHERE oid = ANY($1::regclass[]) AND reltuples <> -1`, tables); left != 0 {
		t.Fatalf("%d of the four tables kept reltuples", left)
	}
	if left := d.count(t, `SELECT count(*) FROM pg_statistic WHERE starelid = ANY($1::regclass[])`, tables); left != 0 {
		t.Fatalf("%d pg_statistic rows left on the four tables", left)
	}
	walk("none", n)
}
