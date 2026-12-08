package app_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/user"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// lockFailDir is the in-memory identity provider whose user lock fails while lockErr is set and calls onLock first;
// its user deletion calls onDelete first.
type lockFailDir struct {
	*directory
	mu       sync.Mutex
	lockErr  error
	onLock   func()
	onDelete func()
}

func (d *lockFailDir) DeleteUser(ctx context.Context, pk string) error {
	d.mu.Lock()
	hook := d.onDelete
	d.mu.Unlock()
	if hook != nil {
		hook()
	}
	return d.directory.DeleteUser(ctx, pk)
}

func (d *lockFailDir) LockUser(context.Context, string, string, bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.onLock != nil {
		d.onLock()
	}
	return d.lockErr
}

func (d *lockFailDir) failLock(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lockErr = err
}

// offboardWorld is an organization with a user dave who owns two devices, was seen on a third, is a member of a local
// and a synced group, holds a direct login assignment (shared with erin) and a profile assignment, and whose
// administrator account created a live API token.
type offboardUserWorld struct {
	harness
	dir      *lockFailDir
	uc       *app.UserOffboardings
	request  *string
	adminID  uuid.UUID
	dave     uuid.UUID
	erin     uuid.UUID
	owned    []uuid.UUID
	seen     uuid.UUID
	local    uuid.UUID
	synced   uuid.UUID
	token    uuid.UUID
	pk, sub  string
	username string
}

func newOffboardUserWorld(t *testing.T) *offboardUserWorld {
	t.Helper()
	h := newHarness(t)
	ctx := context.Background()
	platform, err := db.NewPlatformPool(ctx, pgtest.SharedPaddock(t).Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	request := "req-1"
	var mu sync.Mutex
	runner := app.NewActionRunner(h.orgPool, platform, func(context.Context) string {
		mu.Lock()
		defer mu.Unlock()
		return request
	})
	w := &offboardUserWorld{harness: h, request: &request, adminID: uuid.Must(uuid.NewV7()), dave: uuid.Must(uuid.NewV7()),
		erin: uuid.Must(uuid.NewV7()), local: uuid.Must(uuid.NewV7()), synced: uuid.Must(uuid.NewV7()), token: uuid.Must(uuid.NewV7())}
	w.username = "dave-" + w.dave.String()[24:] + "@x.test"
	w.pk, w.sub = "pk-"+w.dave.String(), "sub-"+w.dave.String()
	w.dir = &lockFailDir{directory: newDirectory()}
	w.dir.roleGroups = map[string][]ports.IdentityUser{"paddock.x.admins": {{PK: w.pk, UID: w.sub, Username: w.username}}}
	w.uc = app.NewUserOffboardings(runner, h.orgPool, w.dir, app.UserOffboardingSteps{
		Users: app.NewUsers(runner, h.orgPool, w.dir), UserGroups: app.NewUserGroups(runner, h.orgPool, w.dir),
		Logins: app.NewLogins(runner, h.orgPool, w.dir), Privileges: app.NewPrivileges(runner, h.orgPool),
		Devices: app.NewDevices(runner, h.orgPool, nil), LocalAdmin: app.NewLocalAdmin(runner, h.orgPool, nil),
		APITokens: app.NewAPITokens(runner, h.orgPool),
	})
	w.owned = []uuid.UUID{h.device(t, h.org, "lt-1"), h.device(t, h.org, "lt-2")}
	w.seen = h.device(t, h.org, "lt-3")
	profile := uuid.Must(uuid.NewV7())
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
			VALUES ($1, $2, $3, 'alice@x.test', 'Alice', 'org_admin')`, []any{w.adminID, h.org, "sub-alice-" + w.adminID.String()}},
		{`INSERT INTO app_user (id, organization_id, authentik_pk, username, source) VALUES ($1, $2, $4, $3, 'local')`,
			[]any{w.dave, h.org, w.username, w.pk}},
		{`INSERT INTO app_user (id, organization_id, authentik_pk, username, source) VALUES ($1, $2, $4, $3, 'local')`,
			[]any{w.erin, h.org, "erin-" + w.erin.String()[24:] + "@x.test", "pk-" + w.erin.String()}},
		{`INSERT INTO user_group (id, organization_id, slug, name, source, authentik_pk) VALUES ($1, $2, 'staff', 'Staff', 'local', $3)`,
			[]any{w.local, h.org, "g-" + w.local.String()}},
		{`INSERT INTO user_group (id, organization_id, slug, name, source, upstream_authentik_pk, authentik_pk)
			VALUES ($1, $2, 'sales', 'Sales', 'synced', $3, $4)`, []any{w.synced, h.org, "up-" + w.synced.String(), "g-" + w.synced.String()}},
		{`INSERT INTO user_group_member (organization_id, group_id, user_id) VALUES ($1, $2, $3), ($1, $4, $3)`,
			[]any{h.org, w.local, w.dave, w.synced}},
		{`INSERT INTO device_owner (organization_id, device_id, user_id) VALUES ($1, $2, $3), ($1, $4, $3), ($1, $4, $5)`,
			[]any{h.org, w.owned[0], w.dave, w.owned[1], w.erin}},
		{`INSERT INTO device_user_seen (organization_id, device_id, username, last_seen_at) VALUES ($1, $2, $3, now() - interval '10 days')`,
			[]any{h.org, w.seen, w.username}},
		{`INSERT INTO device_login_assignment (organization_id, device_id, subject_type, subject_id) VALUES ($1, $2, 'user', $3), ($1, $2, 'user', $4)`,
			[]any{h.org, w.owned[0], w.dave, w.erin}},
		{`INSERT INTO permission_profile (id, organization_id, name, class) VALUES ($1, $2, 'dev', 'none')`, []any{profile, h.org}},
		{`INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id) VALUES ($1, $2, $3, 'user', $4)`,
			[]any{uuid.Must(uuid.NewV7()), h.org, profile, w.dave}},
		{`INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
			VALUES ($1, $2, $4, $3, 'Dave', 'org_operator')`, []any{uuid.Must(uuid.NewV7()), h.org, w.username, w.sub}},
		{`INSERT INTO api_token (id, organization_id, name, role, secret_sha256, prefix, created_by, expires_at)
			SELECT $1, $2, 'ci', 'org_operator', $3, 'pdk_abcdefgh', id, now() + interval '1 day' FROM admin_account
			WHERE authentik_sub = $4`, []any{w.token, h.org, []byte(uuid.NewString()), w.sub}},
	} {
		if _, err := h.super.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.sql, err)
		}
	}
	return w
}

func (w *offboardUserWorld) as(role principal.Role) context.Context {
	return principal.With(context.Background(), principal.Principal{
		Kind: principal.KindAdmin, ID: w.adminID, Display: "alice@x.test", Role: role, OrganizationID: w.org, IP: "192.0.2.1",
	})
}

func (w *offboardUserWorld) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// actions are the organization's actions as code:outcome under correlation, in the order they started.
func (w *offboardUserWorld) actions(t *testing.T, correlation string) []string {
	t.Helper()
	rows, err := w.super.Query(context.Background(), `SELECT code || ':' || outcome FROM action
		WHERE organization_id = $1 AND correlation_id = $2 ORDER BY started_at, id`, w.org, correlation)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func stepOf(t *testing.T, rec app.UserOffboarding, step string) user.StepResult {
	t.Helper()
	for _, r := range rec.Results {
		if r.Step == step {
			return r
		}
	}
	t.Fatalf("no step %s in %+v", step, rec.Results)
	return user.StepResult{}
}

func allStepsBut(skip ...string) []string {
	return slices.DeleteFunc(user.OffboardingSteps(), func(s string) bool { return slices.Contains(skip, s) })
}

// TestUserOffboardingPlan (AC1): the plan counts what is attached to the user, marks the synced membership as owned
// upstream and lists the eight steps in their order.
func TestUserOffboardingPlan(t *testing.T) {
	w := newOffboardUserWorld(t)
	p, err := w.uc.Plan(w.as(principal.RoleOrgAdmin), w.dave)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.OwnedDevices) != 2 || p.OwnedDevicesCount != 2 || p.SeenDevicesCount != 1 || p.LoginAssignmentsCount != 1 ||
		p.ProfileAssignmentsCount != 1 || p.APITokensCount != 1 || len(p.Groups) != 2 {
		t.Fatalf("plan %+v", p)
	}
	for _, g := range p.Groups {
		if (g.ID == w.synced) != (g.Source == "synced") {
			t.Fatalf("group %s source %s", g.Name, g.Source)
		}
	}
	var steps []string
	for _, s := range p.Steps {
		steps = append(steps, s.Step)
		if !s.Available {
			t.Errorf("step %s unavailable: %s", s.Step, s.Reason)
		}
	}
	if !slices.Equal(steps, user.OffboardingSteps()) {
		t.Fatalf("steps %v", steps)
	}
	if _, err := w.uc.Plan(w.as(principal.RoleOrgOperator), w.dave); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator: %v", err)
	}
	if _, err := w.uc.Plan(as(w.otherOrg(t), principal.Principal{ID: w.adminID}), w.dave); !errors.Is(err, problem.NotFound) {
		t.Fatalf("other organization: %v", err)
	}
}

// TestUserOffboardingRefusals (AC2, AC6): a wrong typed name or a one-character reason is 422, an operator 403,
// another organization 404, and a running offboarding 409; each attempt is recorded once.
func TestUserOffboardingRefusals(t *testing.T) {
	w := newOffboardUserWorld(t)
	good := app.OffboardRequest{Steps: []string{user.StepLockUser}, Reason: "left the company", ConfirmUsername: w.username}
	for name, tc := range map[string]struct {
		ctx    context.Context
		in     app.OffboardRequest
		want   *problem.Error
		status int
	}{
		"wrong name":   {w.as(principal.RoleOrgAdmin), app.OffboardRequest{Steps: good.Steps, Reason: good.Reason, ConfirmUsername: "erin@x.test"}, problem.InvalidRequest, http.StatusUnprocessableEntity},
		"short reason": {w.as(principal.RoleOrgAdmin), app.OffboardRequest{Steps: good.Steps, Reason: "x", ConfirmUsername: w.username}, problem.InvalidRequest, http.StatusUnprocessableEntity},
		"operator":     {w.as(principal.RoleOrgOperator), good, problem.Forbidden, http.StatusForbidden},
		"other org":    {as(w.otherOrg(t), principal.Principal{ID: w.adminID}), good, problem.NotFound, http.StatusNotFound},
	} {
		_, err := w.uc.Offboard(tc.ctx, w.dave, tc.in)
		if !errors.Is(err, tc.want) || problem.From(err).Status != tc.status {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := w.count(t, "SELECT count(*) FROM action WHERE code = 'user.offboarding_started' AND target->>'id' = $1", w.dave.String()); n != 4 {
		t.Errorf("%d user.offboarding_started events, want one per attempt", n)
	}
	if n := w.count(t, "SELECT count(*) FROM user_offboarding WHERE user_id = $1", w.dave); n != 0 {
		t.Fatalf("%d records after refused attempts", n)
	}
	if n := w.count(t, "SELECT count(*) FROM app_user WHERE id = $1 AND locked", w.dave); n != 0 {
		t.Fatal("a refused attempt locked the user")
	}

	old := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), `INSERT INTO user_offboarding (id, organization_id, user_id, username, reason,
		state, steps, requested_by, requested_by_name, correlation_id) VALUES ($1, $2, $3, $4, 'left', 'running',
		'[{"step":"lock_user","status":"pending","count":0}]', $5, 'alice', 'corr-old')`,
		old, w.org, w.dave, w.username, w.adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, good); !errors.Is(err, problem.InvalidState) ||
		problem.From(err).Status != http.StatusConflict {
		t.Fatalf("second offboarding while one runs: %v", err)
	}
	retention := app.NewRetention(app.NewActionRunner(w.orgPool, nil, httpx.RequestID), w.orgPool, nil, nil, time.Second, 400)
	if n, err := retention.CloseInterruptedOffboardings(systemCtx(w.org), time.Now()); err != nil || n != 0 {
		t.Fatalf("a run younger than an hour was closed: %d, %v", n, err)
	}
	if _, err := w.super.Exec(context.Background(),
		"UPDATE user_offboarding SET run_started_at = now() - interval '61 minutes' WHERE id = $1", old); err != nil {
		t.Fatal(err)
	}
	if _, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, good); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("an offboarding started while an unclosed one runs: %v", err)
	}
	if _, err := retention.CloseInterruptedOffboardings(w.as(principal.RoleOrgAdmin), time.Now()); !errors.Is(err, problem.Unauthenticated) {
		t.Fatalf("an admin closed interrupted runs: %v", err)
	}
	if n, err := retention.CloseInterruptedOffboardings(systemCtx(w.org), time.Now()); err != nil || n != 1 {
		t.Fatalf("closed interrupted runs: %d, %v", n, err)
	}
	if n := w.count(t, `SELECT count(*) FROM user_offboarding WHERE id = $1 AND state = 'completed_with_errors'
		AND finished_at IS NOT NULL AND steps->0->>'status' = 'failed' AND steps->0->>'detail' = 'interrupted'`, old); n != 1 {
		t.Fatal("the interrupted run was not closed with its pending step failed as interrupted")
	}
	var done []audit.Event
	for _, ev := range w.events(t, w.org, audit.CodeUserOffboardingCompleted) {
		if ev.CorrelationID == "corr-old" {
			done = append(done, ev)
		}
	}
	if len(done) != 1 || done[0].Actor.Type != audit.ActorSystem || done[0].Params["interrupted"] != true ||
		done[0].Params["offboarding_id"] != old.String() {
		t.Fatalf("interrupted completion events: %+v", done)
	}
	if n, err := retention.CloseInterruptedOffboardings(systemCtx(w.org), time.Now()); err != nil || n != 0 {
		t.Fatalf("a closed run was closed again: %d, %v", n, err)
	}
	if rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, good); err != nil || rec.State != user.OffboardingCompleted {
		t.Fatalf("offboarding after a closed one: %+v, %v", rec, err)
	}
	if rec, err := w.uc.Retry(w.as(principal.RoleOrgAdmin), old); err != nil || rec.State == user.OffboardingRunning {
		t.Fatalf("retrying the interrupted run: %+v, %v", rec, err)
	}
}

// TestUserOffboardingRun (AC3, AC7): every step but delete_user runs through its own use case under one correlation
// ID; nothing but rotate_admin_password reaches a device, and no revocation is requested.
func TestUserOffboardingRun(t *testing.T) {
	w := newOffboardUserWorld(t)
	rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
		Steps: allStepsBut(user.StepDeleteUser), Reason: "left the company", ConfirmUsername: " " + w.username,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != user.OffboardingCompleted || rec.FinishedAt == nil || len(rec.Results) != 7 || rec.CorrelationID != "req-1" {
		t.Fatalf("record %+v", rec)
	}
	for _, r := range rec.Results {
		if r.Status != user.StepDone && (r.Status != user.StepSkipped || r.Detail == "") {
			t.Errorf("step %+v", r)
		}
	}
	if r := stepOf(t, rec, user.StepRemoveGroupMemberships); r.Status != user.StepDone || r.Count != 1 || r.Detail != user.DetailOwnedUpstream {
		t.Errorf("group memberships %+v", r)
	}
	if r := stepOf(t, rec, user.StepRotateLocalAdmin); r.Count != 3 {
		t.Errorf("rotation %+v, want the two owned devices and the one the user was seen on", r)
	}
	want := []string{"user.offboarding_started:success", "user.locked:success", "user_group.member_removed:success",
		"device.login_assignment_changed:success", "profile_assignment.deleted:success", "device.owners_changed:success",
		"device.owners_changed:success", "local_admin.rotation_requested:success", "local_admin.rotation_requested:success",
		"local_admin.rotation_requested:success", "api_token.revoked:success", "user.offboarding_completed:success"}
	if got := w.actions(t, rec.CorrelationID); !slices.Equal(got, want) {
		t.Fatalf("actions\n got %v\nwant %v", got, want)
	}
	if n := w.count(t, "SELECT count(*) FROM action WHERE organization_id = $1 AND correlation_id <> $2", w.org, rec.CorrelationID); n != 0 {
		t.Fatalf("%d actions under another correlation ID", n)
	}
	for query, want := range map[string]int{
		"SELECT count(*) FROM user_group_member WHERE user_id = $1":                      1,
		"SELECT count(*) FROM device_owner WHERE user_id = $1":                           0,
		"SELECT count(*) FROM device_login_assignment WHERE subject_id = $1":             0,
		"SELECT count(*) FROM profile_assignment WHERE subject_id = $1":                  0,
		"SELECT count(*) FROM app_user WHERE id = $1 AND locked AND NOT lock_incomplete": 1,
		"SELECT count(*) FROM api_token WHERE revoked_at IS NULL AND created_by IN (SELECT id FROM admin_account WHERE username = (SELECT username FROM app_user WHERE id = $1))": 0,
	} {
		if n := w.count(t, query, w.dave); n != want {
			t.Errorf("%s: %d, want %d", query, n, want)
		}
	}
	if n := w.count(t, "SELECT count(*) FROM device_login_assignment WHERE subject_id = $1", w.erin); n != 1 {
		t.Error("the other user's login assignment was removed")
	}
	if n := w.count(t, "SELECT count(*) FROM device_owner WHERE user_id = $1", w.erin); n != 1 {
		t.Error("the other owner was removed")
	}
	if n := w.count(t, "SELECT count(*) FROM device_command WHERE organization_id = $1 AND type <> 'rotate_admin_password'", w.org); n != 0 {
		t.Fatalf("%d device commands other than rotate_admin_password", n)
	}
	if n := w.count(t, "SELECT count(*) FROM revocation_request WHERE organization_id = $1", w.org); n != 0 {
		t.Fatalf("%d revocation requests", n)
	}
	if n := w.count(t, "SELECT count(*) FROM device WHERE organization_id = $1 AND state <> 'active'", w.org); n != 0 {
		t.Fatalf("%d devices left the active state", n)
	}

	got, err := w.uc.Get(w.as(principal.RoleOrgAuditor), rec.ID)
	if err != nil || got.State != rec.State || len(got.Results) != 7 {
		t.Fatalf("auditor read: %+v, %v", got, err)
	}
	list, err := w.uc.List(w.as(principal.RoleOrgAuditor), app.OffboardingQuery{Page: app.ListPage{Sort: "-created_at", Limit: 10}})
	if err != nil || list.Count != 1 || list.Items[0].ID != rec.ID {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if _, err := w.uc.Get(w.as(principal.RoleOrgOperator), rec.ID); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator read: %v", err)
	}
	if _, err := w.uc.Get(as(w.otherOrg(t), principal.Principal{ID: w.adminID, Role: principal.RoleOrgAuditor}), rec.ID); !errors.Is(err, problem.NotFound) {
		t.Fatalf("other organization read: %v", err)
	}
}

// TestUserOffboardingRetry (AC4): a failing identity provider fails lock_user, the later steps still run; the retry
// runs only the failed step, under the retry request's correlation ID.
// TestUserOffboardingClosedWhileRunning (plan M20 decision 28): a run that the worker closed while it was still
// running writes no further step and records no completion; the closed record stays as the worker left it.
func TestUserOffboardingClosedWhileRunning(t *testing.T) {
	w := newOffboardUserWorld(t)
	w.dir.onLock = func() {
		if _, err := w.super.Exec(context.Background(), `UPDATE user_offboarding SET state = 'completed_with_errors',
			finished_at = now() WHERE organization_id = $1 AND state = 'running'`, w.org); err != nil {
			t.Error(err)
		}
	}
	rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
		Steps: allStepsBut(user.StepDeleteUser), Reason: "left the company", ConfirmUsername: w.username,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != user.OffboardingCompletedWithErrors || rec.Results[0].Status != user.StepPending {
		t.Fatalf("record %+v, want it as the worker closed it", rec)
	}
	want := []string{"user.offboarding_started:success", "user.locked:success"}
	if got := w.actions(t, rec.CorrelationID); !slices.Equal(got, want) {
		t.Fatalf("actions\n got %v\nwant %v", got, want)
	}
}

func TestUserOffboardingRetry(t *testing.T) {
	w := newOffboardUserWorld(t)
	w.dir.failLock(problem.UpstreamUnavailable)
	rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
		Steps: []string{user.StepLockUser, user.StepRemoveDeviceOwnership}, Reason: "left", ConfirmUsername: w.username,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := stepOf(t, rec, user.StepLockUser); r.Status != user.StepFailed || r.Detail != "upstream_unavailable" {
		t.Fatalf("lock %+v", r)
	}
	if r := stepOf(t, rec, user.StepRemoveDeviceOwnership); r.Status != user.StepDone || r.Count != 2 {
		t.Fatalf("ownership %+v", r)
	}
	if rec.State != user.OffboardingCompletedWithErrors {
		t.Fatalf("state %s", rec.State)
	}

	w.dir.failLock(nil)
	*w.request = "req-2"
	retried, err := w.uc.Retry(w.as(principal.RoleOrgAdmin), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if retried.State != user.OffboardingCompleted || stepOf(t, retried, user.StepLockUser).Status != user.StepDone ||
		stepOf(t, retried, user.StepRemoveDeviceOwnership).Count != 2 {
		t.Fatalf("retried %+v", retried)
	}
	want := []string{"user.offboarding_started:success", "user.locked:failure", "device.owners_changed:success",
		"device.owners_changed:success", "user.offboarding_completed:success"}
	if got := w.actions(t, rec.CorrelationID); !slices.Equal(got, want) {
		t.Fatalf("actions of the offboarding\n got %v\nwant %v", got, want)
	}
	want = []string{"user.offboarding_retried:success", "user.locked:success", "user.offboarding_completed:success"}
	if got := w.actions(t, "req-2"); !slices.Equal(got, want) || retried.CorrelationID != rec.CorrelationID {
		t.Fatalf("actions of the retry\n got %v\nwant %v", got, want)
	}
	if _, err := w.uc.Retry(w.as(principal.RoleOrgAdmin), rec.ID); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("retry without a failed step: %v", err)
	}
	if _, err := w.uc.Retry(w.as(principal.RoleOrgOperator), rec.ID); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator retry: %v", err)
	}
}

// TestUserOffboardingDeleteUser (AC5): delete_user fails with still_attached while the user owns a device, skips a
// synced user, and deletes a user once the ownership step removed what held it.
func TestUserOffboardingDeleteUser(t *testing.T) {
	w := newOffboardUserWorld(t)
	admin := w.as(principal.RoleOrgAdmin)
	rec, err := w.uc.Offboard(admin, w.dave, app.OffboardRequest{Steps: []string{user.StepDeleteUser}, Reason: "left", ConfirmUsername: w.username})
	if err != nil {
		t.Fatal(err)
	}
	if r := stepOf(t, rec, user.StepDeleteUser); r.Status != user.StepFailed || r.Detail != user.DetailStillAttached {
		t.Fatalf("delete while attached %+v", r)
	}
	if n := w.count(t, "SELECT count(*) FROM app_user WHERE id = $1", w.dave); n != 1 {
		t.Fatal("the user was deleted while attached")
	}

	rec, err = w.uc.Offboard(admin, w.dave, app.OffboardRequest{
		Steps: []string{user.StepRemoveLoginAssignments, user.StepRemoveDeviceOwnership, user.StepDeleteUser}, Reason: "left",
		ConfirmUsername: w.username,
	})
	if err != nil || rec.State != user.OffboardingCompleted || stepOf(t, rec, user.StepDeleteUser).Status != user.StepDone {
		t.Fatalf("delete after the ownership: %+v, %v", rec, err)
	}
	if n := w.count(t, "SELECT count(*) FROM app_user WHERE id = $1", w.dave); n != 0 {
		t.Fatal("the user was not deleted")
	}
	if n := w.count(t, "SELECT count(*) FROM user_offboarding WHERE user_id = $1", w.dave); n != 2 {
		t.Fatalf("%d records, want both kept after the user's deletion", n)
	}

	synced := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), `INSERT INTO app_user (id, organization_id, authentik_pk, username, source)
		VALUES ($1, $2, $3, $4, 'synced')`, synced, w.org, "pk-"+synced.String(), "sync-"+synced.String()[24:]+"@x.test"); err != nil {
		t.Fatal(err)
	}
	rec, err = w.uc.Offboard(admin, synced, app.OffboardRequest{Steps: []string{user.StepDeleteUser}, Reason: "left", ConfirmUsername: "sync-" + synced.String()[24:] + "@x.test"})
	if r := stepOf(t, rec, user.StepDeleteUser); err != nil || r.Status != user.StepSkipped || r.Detail != user.DetailOwnedUpstream {
		t.Fatalf("synced user %+v, %v", r, err)
	}
}

// TestUserOffboardingDeleteUserAttachedMeanwhile (ADR 0059 decision 1): an ownership added after delete_user's first
// check, while the identity provider deletes the user, makes the step fail; the cascade never removes it.
func TestUserOffboardingDeleteUserAttachedMeanwhile(t *testing.T) {
	w := newOffboardUserWorld(t)
	w.dir.onDelete = func() {
		if _, err := w.super.Exec(context.Background(), `INSERT INTO device_owner (organization_id, device_id, user_id)
			VALUES ($1, $2, $3)`, w.org, w.seen, w.dave); err != nil {
			t.Error(err)
		}
	}
	rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
		Steps: []string{user.StepRemoveLoginAssignments, user.StepRemoveDeviceOwnership, user.StepDeleteUser}, Reason: "left",
		ConfirmUsername: w.username,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := stepOf(t, rec, user.StepDeleteUser); r.Status != user.StepFailed || r.Detail != user.DetailStillAttached {
		t.Fatalf("delete with an ownership added meanwhile %+v", r)
	}
	if n := w.count(t, "SELECT count(*) FROM device_owner WHERE user_id = $1 AND device_id = $2", w.dave, w.seen); n != 1 {
		t.Fatal("the ownership added meanwhile was removed")
	}
	if n := w.count(t, "SELECT count(*) FROM app_user WHERE id = $1", w.dave); n != 1 {
		t.Fatal("the user was deleted while attached")
	}
}

// TestUserOffboardingRetryAfterInterruptRotatesOwned (plan M20 decision 25): the rotation targets are stored before
// the first step runs, so a retry of an interrupted run still rotates the devices the user owned before
// remove_device_ownership removed the ownership.
func TestUserOffboardingRetryAfterInterruptRotatesOwned(t *testing.T) {
	w := newOffboardUserWorld(t)
	retention := app.NewRetention(app.NewActionRunner(w.orgPool, nil, httpx.RequestID), w.orgPool, nil, nil, time.Second, 400)
	var stored string
	w.dir.onLock = func() {
		ctx := context.Background()
		if err := w.super.QueryRow(ctx, `UPDATE user_offboarding SET run_started_at = now() - interval '61 minutes'
			WHERE user_id = $1 AND state = 'running' RETURNING steps::text`, w.dave).Scan(&stored); err != nil {
			t.Error(err)
			return
		}
		if n, err := retention.CloseInterruptedOffboardings(systemCtx(w.org), time.Now()); err != nil || n != 1 {
			t.Errorf("closing the interrupted run: %d, %v", n, err)
		}
	}
	rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
		Steps: []string{user.StepLockUser, user.StepRemoveDeviceOwnership, user.StepRotateLocalAdmin}, Reason: "left",
		ConfirmUsername: w.username,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != user.OffboardingCompletedWithErrors {
		t.Fatalf("interrupted record %+v", rec)
	}
	for _, dev := range []uuid.UUID{w.owned[0], w.owned[1], w.seen} {
		if !strings.Contains(stored, dev.String()) {
			t.Fatalf("rotation targets were not stored before the first step: %s", stored)
		}
	}
	w.dir.mu.Lock()
	w.dir.onLock = nil
	w.dir.mu.Unlock()
	*w.request = "req-retry"
	retried, err := w.uc.Retry(w.as(principal.RoleOrgAdmin), rec.ID)
	if err != nil || retried.State != user.OffboardingCompleted {
		t.Fatalf("retry %+v, %v", retried, err)
	}
	if r := stepOf(t, retried, user.StepRotateLocalAdmin); r.Status != user.StepDone || r.Count != 3 {
		t.Fatalf("rotation on retry %+v, want the two owned devices and the seen one", r)
	}
	if n := w.count(t, "SELECT count(*) FROM device_owner WHERE user_id = $1", w.dave); n != 0 {
		t.Fatal("the retry did not remove the ownership")
	}
}

// TestUserOffboardingRetryPassesOverRetiredDevice: a device in the rotation's retry list that is no longer active is
// passed over, so the step does not fail on it again and delete_user can run.
func TestUserOffboardingRetryPassesOverRetiredDevice(t *testing.T) {
	w := newOffboardUserWorld(t)
	rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
		Steps: []string{user.StepRotateLocalAdmin}, Reason: "left", ConfirmUsername: w.username,
	})
	if err != nil || stepOf(t, rec, user.StepRotateLocalAdmin).Status != user.StepDone {
		t.Fatalf("rotation %+v, %v", rec, err)
	}
	if _, err := w.super.Exec(context.Background(), `UPDATE user_offboarding SET state = 'completed_with_errors',
		steps = jsonb_build_array(jsonb_build_object('step', 'rotate_local_admin', 'status', 'failed', 'detail', 'internal',
		'count', 0, 'targeted', true, 'retry', jsonb_build_array($2::text))) WHERE id = $1`, rec.ID, w.seen); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(context.Background(), "UPDATE device SET state = 'retired' WHERE id = $1", w.seen); err != nil {
		t.Fatal(err)
	}
	*w.request = "req-retry"
	retried, err := w.uc.Retry(w.as(principal.RoleOrgAdmin), rec.ID)
	if err != nil || retried.State != user.OffboardingCompleted {
		t.Fatalf("retry %+v, %v", retried, err)
	}
	if r := stepOf(t, retried, user.StepRotateLocalAdmin); r.Status != user.StepSkipped || len(r.Retry) != 0 {
		t.Fatalf("rotation of a retired device %+v, want it passed over", r)
	}
}

// TestUserOffboardingTokensOfOtherIdentity: an administrator account named like the user keeps its API tokens when
// the identity provider reports another identity for it (no_admin_account) or cannot find it
// (unconfirmed_admin_account).
func TestUserOffboardingTokensOfOtherIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		member []ports.IdentityUser
		detail string
	}{
		{"other identity", []ports.IdentityUser{{PK: "pk-impostor", UID: "", Username: ""}}, user.DetailNoAdminAccount},
		{"unknown identity", nil, user.DetailUnconfirmedAdminAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newOffboardUserWorld(t)
			members := tc.member
			if members != nil {
				members[0].UID, members[0].Username = w.sub, w.username
			}
			w.dir.mu.Lock()
			w.dir.roleGroups = map[string][]ports.IdentityUser{"paddock.x.admins": members}
			w.dir.mu.Unlock()
			rec, err := w.uc.Offboard(w.as(principal.RoleOrgAdmin), w.dave, app.OffboardRequest{
				Steps: []string{user.StepRevokeAPITokens}, Reason: "left", ConfirmUsername: w.username,
			})
			if err != nil {
				t.Fatal(err)
			}
			if r := stepOf(t, rec, user.StepRevokeAPITokens); r.Status != user.StepSkipped || r.Detail != tc.detail {
				t.Fatalf("token step %+v, want skipped/%s", r, tc.detail)
			}
			if n := w.count(t, "SELECT count(*) FROM api_token WHERE id = $1 AND revoked_at IS NULL", w.token); n != 1 {
				t.Fatal("the token of another identity was revoked")
			}
		})
	}
}
