package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/changerequest"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/domain/privilege"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

type fourEyesWorld struct {
	privilegesHarness
	dir       *directory
	approvals *app.Approvals
	requests  *app.ChangeRequests
	files     *app.ManagedConfig
	slug      string
	alice     principal.Principal // stepped-up administrator, the requester
	bob       principal.Principal // stepped-up administrator, the approver
	idle      principal.Principal // administrator without a step-up
	operator  principal.Principal
	auditor   principal.Principal
	token     principal.Principal
	profile   uuid.UUID
}

func newFourEyesWorld(t *testing.T) fourEyesWorld {
	t.Helper()
	h := newPrivilegesHarness(t)
	ctx := context.Background()
	env := pgtest.SharedPaddock(t)
	pool, err := db.NewOrgPool(ctx, env.API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	platform, err := db.NewPlatformPool(ctx, env.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	w := fourEyesWorld{privilegesHarness: h, dir: &directory{roleGroups: map[string][]ports.IdentityUser{}},
		requests: app.NewChangeRequests(h.runner, pool), files: app.NewManagedConfig(h.runner, pool)}
	w.approvals = app.NewApprovals(h.runner, pool, platform, w.dir)
	if err := h.super.QueryRow(ctx, "SELECT slug FROM organization WHERE id = $1", h.org).Scan(&w.slug); err != nil {
		t.Fatal(err)
	}
	w.alice = h.account(t, principal.RoleOrgAdmin, true)
	w.bob = h.account(t, principal.RoleOrgAdmin, true)
	w.idle = h.account(t, principal.RoleOrgAdmin, false)
	w.operator = h.account(t, principal.RoleOrgOperator, true)
	w.auditor = h.account(t, principal.RoleOrgAuditor, true)
	token := h.create(t, w.alice, "ci", principal.RoleOrgAdmin)
	if w.token, _, err = h.tokens.Authenticate(ctx, token.Secret, ""); err != nil {
		t.Fatal(err)
	}
	p, err := h.privileges.CreateProfile(w.ctx(w.operator), privilege.Profile{Name: "apt", Class: privilege.ClassRestricted,
		Commands: runnerCommands, Lecture: privilege.LectureOnce})
	if err != nil {
		t.Fatal(err)
	}
	w.profile = p.ID
	return w
}

func (w fourEyesWorld) ctx(p principal.Principal) context.Context {
	return principal.With(context.Background(), p)
}

func (w fourEyesWorld) setFourEyes(t *testing.T, on bool) {
	t.Helper()
	if _, err := w.super.Exec(context.Background(), `INSERT INTO organization_approval_settings (organization_id, four_eyes_enabled)
		VALUES ($1, $2) ON CONFLICT (organization_id) DO UPDATE SET four_eyes_enabled = excluded.four_eyes_enabled`, w.org, on); err != nil {
		t.Fatal(err)
	}
}

func (w fourEyesWorld) admins(users ...ports.IdentityUser) {
	w.dir.mu.Lock()
	defer w.dir.mu.Unlock()
	w.dir.roleGroups[organization.RoleGroup(w.slug, organization.GroupAdmins)] = users
}

func (w fourEyesWorld) profileClass(t *testing.T) string {
	t.Helper()
	var class string
	if err := w.super.QueryRow(context.Background(), "SELECT class FROM permission_profile WHERE id = $1", w.profile).Scan(&class); err != nil {
		t.Fatal(err)
	}
	return class
}

// events returns the audit events of code recorded with the harness' correlation ID.
func (w fourEyesWorld) events(t *testing.T, code audit.Code) []audit.Event {
	t.Helper()
	_, all := w.recorded(t, w.corr)
	var out []audit.Event
	for _, ev := range all {
		if ev.Code == code {
			out = append(out, ev)
		}
	}
	return out
}

// profileOperation is the registry entry updatePermissionProfile of the admin API, rebuilt on the use case.
type profileOperation struct {
	privileges *app.Privileges
	id         uuid.UUID
	patch      app.ProfilePatch
}

func (o profileOperation) Fingerprint(ctx context.Context) (string, error) {
	p, err := o.privileges.GetProfile(ctx, o.id)
	if err != nil {
		return "", err
	}
	return p.UpdatedAt.UTC().Format(time.RFC3339Nano), nil
}

func (o profileOperation) Execute(ctx context.Context) error {
	_, err := o.privileges.UpdateProfile(ctx, o.id, o.patch)
	return err
}

func (w fourEyesWorld) resolve(name string, pathParams map[string]string, body json.RawMessage) (app.ChangeOperation, error) {
	if name != "updatePermissionProfile" {
		return nil, problem.InvalidRequestUnprocessed.WithDetail("unknown operation")
	}
	id, err := uuid.Parse(pathParams["id"])
	if err != nil {
		return nil, problem.InvalidRequestUnprocessed
	}
	var b struct {
		Class *privilege.Class `json:"class"`
		Name  *string          `json:"name"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, problem.InvalidRequestUnprocessed
	}
	return profileOperation{privileges: w.privileges, id: id, patch: app.ProfilePatch{Class: b.Class, Name: b.Name}}, nil
}

func (w fourEyesWorld) fullRequest() app.ChangeRequestInput {
	return app.ChangeRequestInput{Operation: "updatePermissionProfile", PathParams: map[string]string{"id": w.profile.String()},
		Body: json.RawMessage(`{"class":"full"}`), Reason: "on-call needs root"}
}

// TestApprovalSettingsUpdate: switching four-eyes on needs two active administrators in the identity provider and a
// step-up; a failing listing changes nothing (plan M21 decision 25).
func TestApprovalSettingsUpdate(t *testing.T) {
	w := newFourEyesWorld(t)
	active := func(name string, on bool) ports.IdentityUser {
		return ports.IdentityUser{PK: name, Username: name, Active: on}
	}
	enabled := func() bool {
		t.Helper()
		s, err := w.approvals.Get(w.ctx(w.auditor))
		if err != nil {
			t.Fatal(err)
		}
		return s.FourEyesEnabled
	}

	w.admins(active("alice", true))
	if _, err := w.approvals.Update(w.ctx(w.alice), true); !errors.Is(err, problem.SecondAdminRequired) {
		t.Fatalf("one administrator = %v, want second_admin_required", err)
	}
	w.admins(active("alice", true), active("bob", false))
	if _, err := w.approvals.Update(w.ctx(w.alice), true); !errors.Is(err, problem.SecondAdminRequired) {
		t.Fatalf("second administrator deactivated = %v, want second_admin_required", err)
	}
	w.dir.mu.Lock()
	w.dir.fail = errors.New("authentik down")
	w.dir.mu.Unlock()
	if _, err := w.approvals.Update(w.ctx(w.alice), true); !errors.Is(err, problem.UpstreamUnavailable) {
		t.Fatalf("listing fails = %v, want upstream_unavailable", err)
	}
	w.dir.mu.Lock()
	w.dir.fail = nil
	w.dir.mu.Unlock()
	if enabled() {
		t.Fatal("a refused switch changed the setting")
	}
	w.admins(active("alice", true), active("bob", true))
	if _, err := w.approvals.Update(w.ctx(w.idle), true); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("without step-up = %v", err)
	}
	if _, err := w.approvals.Update(w.ctx(w.operator), true); !errors.Is(err, app.ErrForbidden) {
		t.Fatalf("operator = %v", err)
	}
	s, err := w.approvals.Update(w.ctx(w.alice), true)
	if err != nil || !s.FourEyesEnabled || !enabled() {
		t.Fatalf("two active administrators = %+v, %v", s, err)
	}
	evs := w.events(t, audit.CodeSettingsApprovalsChanged)
	last := evs[len(evs)-1]
	if last.Outcome != audit.OutcomeSuccess || last.Params["four_eyes_enabled"] != true || last.Params["active_admins"] != float64(2) {
		t.Fatalf("settings.approvals_changed = %+v", last)
	}

	// Switching off is gated while it is on.
	if _, err := w.approvals.Update(w.ctx(w.bob), false); !errors.Is(err, problem.ApprovalRequired) {
		t.Fatalf("switching off while on = %v, want approval_required", err)
	}
	if err := w.approvals.DisableByPlatform(context.Background(), w.slug, "x"); err == nil {
		t.Fatal("a one-character reason was accepted")
	}
	if err := w.approvals.DisableByPlatform(context.Background(), "no-such-org", "second admin left"); !errors.Is(err, app.ErrUnknownOrganization) {
		t.Fatalf("unknown slug = %v", err)
	}
	if err := w.approvals.DisableByPlatform(context.Background(), w.slug, "second admin left"); err != nil {
		t.Fatal(err)
	}
	if enabled() {
		t.Fatal("the platform switch-off left four-eyes on")
	}
	var params []byte
	if err := w.super.QueryRow(context.Background(), `SELECT payload->'params' FROM outbox
		WHERE payload->>'code' = 'organization.four_eyes_disabled_by_platform' AND payload->>'organization_id' = $1`,
		w.org.String()).Scan(&params); err != nil {
		t.Fatalf("organization.four_eyes_disabled_by_platform in the organization's log: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(params, &got); err != nil || got["reason"] != "second admin left" || got["was_enabled"] != true {
		t.Fatalf("params %s", params)
	}
}

// TestFourEyesGate: with four-eyes off a root grant behaves as before; with it on the stepped-up change is refused
// with approval_required and nothing changes (plan M21 decision 24, AUD-15-3).
func TestFourEyesGate(t *testing.T) {
	w := newFourEyesWorld(t)
	full := privilege.ClassFull
	w.setFourEyes(t, true)
	got := w.during(t, func() {
		if _, err := w.privileges.UpdateProfile(w.ctx(w.alice), w.profile, app.ProfilePatch{Class: &full}); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("root grant with four-eyes on = %v", err)
		}
	})
	if len(got) != 1 || got[0] != "permission_profile.updated:failure:approval_required" {
		t.Fatalf("actions %v", got)
	}
	if c := w.profileClass(t); c != string(privilege.ClassRestricted) {
		t.Fatalf("refused change left class %s", c)
	}
	// The step-up rule still answers first.
	if _, err := w.privileges.UpdateProfile(w.ctx(w.idle), w.profile, app.ProfilePatch{Class: &full}); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("without step-up = %v", err)
	}
	// A change that grants nothing passes.
	name := "apt-renamed"
	if _, err := w.privileges.UpdateProfile(w.ctx(w.alice), w.profile, app.ProfilePatch{Name: &name}); err != nil {
		t.Fatalf("rename with four-eyes on = %v", err)
	}
	// The operator roots of managed files are gated too.
	if _, err := w.files.SetOperatorRoots(w.ctx(w.alice), []string{"/etc/acme/"}); !errors.Is(err, problem.ApprovalRequired) {
		t.Fatalf("operator roots with four-eyes on = %v", err)
	}

	w.setFourEyes(t, false)
	if _, err := w.files.SetOperatorRoots(w.ctx(w.alice), []string{"/etc/acme/"}); err != nil {
		t.Fatalf("operator roots with four-eyes off = %v", err)
	}
	if _, err := w.privileges.UpdateProfile(w.ctx(w.alice), w.profile, app.ProfilePatch{Class: &full}); err != nil {
		t.Fatalf("root grant with four-eyes off = %v", err)
	}
	if c := w.profileClass(t); c != string(privilege.ClassFull) {
		t.Fatalf("class %s, want full", c)
	}
}

// TestChangeRequestLifecycle: request, self-approval refused, approval without step-up refused, approval executes the
// change under the approver with the request named in its event (plan M21 decisions 27 and 28, AUD-15-1/2).
func TestChangeRequestLifecycle(t *testing.T) {
	w := newFourEyesWorld(t)
	in := w.fullRequest()
	if _, err := w.requests.Create(w.ctx(w.alice), in, w.resolve); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("request with four-eyes off = %v, want invalid_state", err)
	}
	w.setFourEyes(t, true)
	if _, err := w.requests.Create(w.ctx(w.token), in, w.resolve); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("API token = %v", err)
	}
	if _, err := w.requests.Create(w.ctx(w.operator), in, w.resolve); !errors.Is(err, app.ErrForbidden) {
		t.Fatalf("operator = %v", err)
	}
	unknown := in
	unknown.Operation = "offboardUser"
	if _, err := w.requests.Create(w.ctx(w.alice), unknown, w.resolve); problem.From(err).Status != 422 {
		t.Fatalf("unknown operation = %v, want 422", err)
	}
	short := in
	short.Reason = "x"
	if _, err := w.requests.Create(w.ctx(w.alice), short, w.resolve); problem.From(err).Status != 422 {
		t.Fatalf("short reason = %v, want 422", err)
	}
	r, err := w.requests.Create(w.ctx(w.alice), in, w.resolve)
	if err != nil || r.State != changerequest.StateRequested || r.RequestedBy != w.alice.ID {
		t.Fatalf("create = %+v, %v", r, err)
	}
	if d := r.ExpiresAt.Sub(r.RequestedAt); d < changerequest.Validity-time.Minute || d > changerequest.Validity+time.Minute {
		t.Fatalf("expires after %s", d)
	}
	requested := w.events(t, audit.CodeChangeRequestRequested)
	ev := requested[len(requested)-1]
	if _, ok := ev.Params["body"]; ok || ev.Params["operation"] != "updatePermissionProfile" || ev.Params["body_sha256"] == nil ||
		ev.Params["change_request_id"] != r.ID.String() {
		t.Fatalf("change_request.requested params %v", ev.Params)
	}

	// The auditor reads; another organization does not see it.
	if l, err := w.requests.List(w.ctx(w.auditor), app.ChangeRequestQuery{Page: app.ListPage{Sort: "-requested_at", Limit: 10}}); err != nil || l.Count != 1 {
		t.Fatalf("auditor list = %+v, %v", l, err)
	}
	if _, err := w.requests.List(w.ctx(w.operator), app.ChangeRequestQuery{Page: app.ListPage{Sort: "-requested_at", Limit: 10}}); !errors.Is(err, app.ErrForbidden) {
		t.Fatalf("operator list = %v", err)
	}
	other := newHarness(t)
	stranger := principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Display: "eve",
		Role: principal.RoleOrgAdmin, OrganizationID: other.org, IP: "192.0.2.9", StepUpAt: time.Now()}
	if _, err := w.requests.Get(w.ctx(stranger), r.ID); !errors.Is(err, problem.NotFound) {
		t.Fatalf("other organization get = %v, want not_found", err)
	}

	if _, err := w.requests.Approve(w.ctx(w.alice), r.ID, w.resolve); !errors.Is(err, problem.SelfApproval) {
		t.Fatalf("self-approval = %v", err)
	}
	if _, err := w.requests.Approve(w.ctx(w.idle), r.ID, w.resolve); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("approval without step-up = %v", err)
	}
	if _, err := w.requests.Approve(w.ctx(w.token), r.ID, w.resolve); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("approval by API token = %v", err)
	}
	if c := w.profileClass(t); c != string(privilege.ClassRestricted) {
		t.Fatalf("class %s before the approval", c)
	}
	done, err := w.requests.Approve(w.ctx(w.bob), r.ID, w.resolve)
	if err != nil || done.State != changerequest.StateExecuted || !done.ExecutedEventID.Valid || done.ResultCode != nil {
		t.Fatalf("approval = %+v, %v", done, err)
	}
	if c := w.profileClass(t); c != string(privilege.ClassFull) {
		t.Fatalf("class %s after the approval", c)
	}
	var executed audit.Event
	for _, ev := range w.events(t, audit.CodePermissionProfileUpdated) {
		if ev.EventID == done.ExecutedEventID.UUID {
			executed = ev
		}
	}
	if executed.Outcome != audit.OutcomeSuccess || executed.Params["change_request_id"] != r.ID.String() ||
		executed.Params["requested_by"] != w.alice.Display || executed.Actor.ID != w.bob.ID.String() {
		t.Fatalf("executed permission_profile.updated = %+v", executed)
	}
	if evs := w.events(t, audit.CodeChangeRequestApproved); len(evs) == 0 || evs[len(evs)-1].Outcome != audit.OutcomeSuccess {
		t.Fatalf("change_request.approved %+v", evs)
	}
	if _, err := w.requests.Approve(w.ctx(w.bob), r.ID, w.resolve); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("second approval = %v", err)
	}
}

// TestChangeRequestUngatedExecutionIsTraceable: an approved request whose change never reaches the gate (a rename grants
// nothing) still ends executed with the executed event, and that event names the request (PDK-1339).
func TestChangeRequestUngatedExecutionIsTraceable(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	// Pins the scenario as ungated: with four-eyes on, the same actor renames directly without approval_required.
	direct := "apt-direct"
	if _, err := w.privileges.UpdateProfile(w.ctx(w.alice), w.profile, app.ProfilePatch{Name: &direct}); err != nil {
		t.Fatalf("direct rename with four-eyes on = %v, want success", err)
	}
	in := w.fullRequest()
	in.Body = json.RawMessage(`{"name":"apt-renamed"}`)
	r, err := w.requests.Create(w.ctx(w.alice), in, w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	done, err := w.requests.Approve(w.ctx(w.bob), r.ID, w.resolve)
	if err != nil || done.State != changerequest.StateExecuted || !done.ExecutedEventID.Valid {
		t.Fatalf("approval = %+v, %v", done, err)
	}
	var executed audit.Event
	for _, ev := range w.events(t, audit.CodePermissionProfileUpdated) {
		if ev.EventID == done.ExecutedEventID.UUID {
			executed = ev
		}
	}
	if executed.Outcome != audit.OutcomeSuccess || executed.Params["change_request_id"] != r.ID.String() ||
		executed.Params["requested_by"] != w.alice.Display || executed.Actor.ID != w.bob.ID.String() {
		t.Fatalf("executed permission_profile.updated = %+v", executed)
	}
}

// TestChangeRequestStale: a target changed between request and approval ends the request failed with stale_request
// and leaves the target alone (plan M21 decision 28).
func TestChangeRequestStale(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	r, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	name := "apt-moved"
	if _, err := w.privileges.UpdateProfile(w.ctx(w.operator), w.profile, app.ProfilePatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	done, err := w.requests.Approve(w.ctx(w.bob), r.ID, w.resolve)
	if err != nil || done.State != changerequest.StateFailed || done.ResultCode == nil || *done.ResultCode != changerequest.ResultStale {
		t.Fatalf("stale approval = %+v, %v", done, err)
	}
	if c := w.profileClass(t); c != string(privilege.ClassRestricted) {
		t.Fatalf("stale request changed the class to %s", c)
	}
}

// TestChangeRequestRejectCancelExpire: reject (not by the requester), cancel (only by the requester) and the worker's
// expiry end a request (plan M21 decisions 27 and 29).
func TestChangeRequestRejectCancelExpire(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	create := func() uuid.UUID {
		t.Helper()
		r, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}

	rejected := create()
	if _, err := w.requests.Reject(w.ctx(w.alice), rejected, "changed my mind"); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("reject by the requester = %v", err)
	}
	if _, err := w.requests.Reject(w.ctx(w.bob), rejected, "x"); problem.From(err).Status != 422 {
		t.Fatalf("short reject reason = %v", err)
	}
	r, err := w.requests.Reject(w.ctx(w.bob), rejected, "not during the freeze")
	if err != nil || r.State != changerequest.StateRejected || *r.DecisionReason != "not during the freeze" {
		t.Fatalf("reject = %+v, %v", r, err)
	}
	if _, err := w.requests.Approve(w.ctx(w.bob), rejected, w.resolve); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("approve a rejected request = %v", err)
	}

	cancelled := create()
	if _, err := w.requests.Cancel(w.ctx(w.bob), cancelled); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("cancel by another administrator = %v", err)
	}
	if r, err := w.requests.Cancel(w.ctx(w.alice), cancelled); err != nil || r.State != changerequest.StateCancelled {
		t.Fatalf("cancel = %+v, %v", r, err)
	}

	expiring := create()
	open := create()
	if _, err := w.super.Exec(context.Background(), "UPDATE change_request SET expires_at = now() - interval '1 minute' WHERE id = $1",
		expiring); err != nil {
		t.Fatal(err)
	}
	if _, err := w.requests.Approve(w.ctx(w.bob), expiring, w.resolve); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("approve an expired request = %v", err)
	}
	sys := principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "worker", OrganizationID: w.org})
	if _, err := w.requests.Expire(w.ctx(w.alice), time.Now()); !errors.Is(err, problem.Unauthenticated) {
		t.Fatalf("expiry by an administrator = %v", err)
	}
	n, err := w.requests.Expire(sys, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("expire = %d, %v", n, err)
	}
	if r, err := w.requests.Get(w.ctx(w.auditor), expiring); err != nil || r.State != changerequest.StateExpired {
		t.Fatalf("expired request = %+v, %v", r, err)
	}
	if r, err := w.requests.Get(w.ctx(w.auditor), open); err != nil || r.State != changerequest.StateRequested {
		t.Fatalf("open request = %+v, %v", r, err)
	}
	evs := w.events(t, audit.CodeChangeRequestExpired)
	if len(evs) != 1 || evs[0].Params["change_request_id"] != expiring.String() || evs[0].Actor.Type != audit.ActorSystem ||
		evs[0].Params["interrupted"] != false {
		t.Fatalf("change_request.expired %+v", evs)
	}
	if _, ok := evs[0].Params["body"]; ok {
		t.Fatal("change_request.expired carries the body")
	}
}

// TestPurgeChangeRequests: decided change requests go 400 days (seconds here) after their decision; open ones stay
// (plan M21 decision 32).
func TestPurgeChangeRequests(t *testing.T) {
	w := newFourEyesWorld(t)
	ctx := context.Background()
	env := pgtest.SharedPaddock(t)
	pool, err := db.NewOrgPool(ctx, env.Worker, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	retention := app.NewRetention(app.NewActionRunner(pool, nil, httpx.RequestID), pool, nil, &fakeInventoryAdmin{}, time.Second, 400)
	insert := func(state string, decidedAgo time.Duration) uuid.UUID {
		t.Helper()
		id := uuid.Must(uuid.NewV7())
		var decided any
		if state != changerequest.StateRequested {
			decided = time.Now().Add(-decidedAgo)
		}
		if _, err := w.super.Exec(ctx, `INSERT INTO change_request (id, organization_id, operation, body, reason, state,
			requested_by, requested_by_name, requested_at, expires_at, decided_at)
			VALUES ($1, $2, 'updatePermissionProfile', '{}', 'reason', $3, $4, 'alice', now() - interval '1 hour', now(), $5)`,
			id, w.org, state, w.alice.ID, decided); err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := insert(changerequest.StateExecuted, 500*time.Second)
	recent := insert(changerequest.StateRejected, 10*time.Second)
	open := insert(changerequest.StateRequested, 0)
	if _, err := retention.PurgeChangeRequests(w.ctx(w.alice), time.Now()); !errors.Is(err, problem.Unauthenticated) {
		t.Fatalf("purge by an administrator = %v", err)
	}
	n, err := retention.PurgeChangeRequests(systemCtx(w.org), time.Now())
	if err != nil || n != 1 {
		t.Fatalf("purge = %d, %v", n, err)
	}
	for id, want := range map[uuid.UUID]bool{old: false, recent: true, open: true} {
		var exists bool
		if err := w.super.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM change_request WHERE id = $1)", id).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Errorf("change request %s kept = %v, want %v", id, exists, want)
		}
	}
	var store string
	if err := w.super.QueryRow(ctx, `SELECT payload->'params'->>'store' FROM outbox WHERE payload->>'code' = 'retention.purged'
		AND payload->>'organization_id' = $1 ORDER BY id DESC LIMIT 1`, w.org.String()).Scan(&store); err != nil || store != app.StoreChangeRequest {
		t.Fatalf("retention.purged store %q, %v", store, err)
	}
}

// TestChangeRequestListFilters: requested_by_id and waiting_for_me answer by identity, not by display name, and
// waiting_for_me holds exactly what the caller can approve now (plan M21 amendment 2026-12-09 d).
func TestChangeRequestListFilters(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	if w.alice.Display != w.bob.Display {
		t.Fatalf("the fixture needs administrators with the same display name: %q, %q", w.alice.Display, w.bob.Display)
	}
	create := func(p principal.Principal) uuid.UUID {
		t.Helper()
		r, err := w.requests.Create(w.ctx(p), w.fullRequest(), w.resolve)
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	aliceOpen, aliceCancelled, aliceClaimed, aliceExpired := create(w.alice), create(w.alice), create(w.alice), create(w.alice)
	bobOpen := create(w.bob)
	if _, err := w.requests.Cancel(w.ctx(w.alice), aliceCancelled); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(context.Background(), "UPDATE change_request SET decided_by = $1 WHERE id = $2", w.bob.ID, aliceClaimed); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(context.Background(), "UPDATE change_request SET expires_at = now() - interval '1 minute' WHERE id = $1", aliceExpired); err != nil {
		t.Fatal(err)
	}

	yes, no := true, false
	page := app.ListPage{Sort: "-requested_at", Limit: 50}
	ids := func(p principal.Principal, q app.ChangeRequestQuery) []uuid.UUID {
		t.Helper()
		q.Page = page
		l, err := w.requests.List(w.ctx(p), q)
		if err != nil {
			t.Fatal(err)
		}
		if l.Count != len(l.Items) {
			t.Fatalf("count %d, items %d", l.Count, len(l.Items))
		}
		out := make([]uuid.UUID, len(l.Items))
		for i, r := range l.Items {
			out[i] = r.ID
		}
		return out
	}
	same := func(got []uuid.UUID, want ...uuid.UUID) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		seen := map[uuid.UUID]bool{}
		for _, id := range got {
			seen[id] = true
		}
		for _, id := range want {
			if !seen[id] {
				t.Fatalf("got %v, want %v", got, want)
			}
		}
	}

	same(ids(w.bob, app.ChangeRequestQuery{WaitingForMe: &yes}), aliceOpen)
	same(ids(w.alice, app.ChangeRequestQuery{WaitingForMe: &yes}), bobOpen)
	same(ids(w.auditor, app.ChangeRequestQuery{WaitingForMe: &yes}))
	notBob := ids(w.bob, app.ChangeRequestQuery{WaitingForMe: &no})
	same(notBob, bobOpen, aliceCancelled, aliceClaimed, aliceExpired)
	if all := ids(w.bob, app.ChangeRequestQuery{}); len(all) != len(notBob)+1 {
		t.Fatalf("waiting and not waiting do not add up to all %d: %d + 1", len(all), len(notBob))
	}
	same(ids(w.auditor, app.ChangeRequestQuery{WaitingForMe: &no}), aliceOpen, bobOpen, aliceCancelled, aliceClaimed, aliceExpired)

	fromAlice := uuid.NullUUID{UUID: w.alice.ID, Valid: true}
	same(ids(w.bob, app.ChangeRequestQuery{RequestedBy: fromAlice}), aliceOpen, aliceCancelled, aliceClaimed, aliceExpired)
	same(ids(w.auditor, app.ChangeRequestQuery{RequestedBy: fromAlice, States: []string{changerequest.StateRequested}}), aliceOpen, aliceClaimed, aliceExpired)
	same(ids(w.bob, app.ChangeRequestQuery{RequestedBy: fromAlice, WaitingForMe: &yes}), aliceOpen)
	same(ids(w.bob, app.ChangeRequestQuery{RequestedBy: uuid.NullUUID{UUID: uuid.New(), Valid: true}}))

	other := newHarness(t)
	stranger := principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Display: w.alice.Display,
		Role: principal.RoleOrgAdmin, OrganizationID: other.org, IP: "192.0.2.9", StepUpAt: time.Now()}
	same(ids(stranger, app.ChangeRequestQuery{WaitingForMe: &yes}))
	same(ids(stranger, app.ChangeRequestQuery{RequestedBy: fromAlice}))
}

// cancellingOperation cancels the request context once the wrapped operation returned, like a client that
// disconnects during the execution.
type cancellingOperation struct {
	app.ChangeOperation
	cancel context.CancelFunc
	err    error
}

func (o cancellingOperation) Execute(ctx context.Context) error {
	err := o.err
	if err == nil {
		err = o.ChangeOperation.Execute(ctx)
	}
	o.cancel()
	return err
}

// TestChangeRequestApproveClientDisconnect: a client that disconnects after the executor returned does not leave
// the request claimed; it ends in its truthful state with exactly one change_request.approved event (PDK-1290).
func TestChangeRequestApproveClientDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name     string
		execErr  error
		state    string
		wantCode string
	}{
		{name: "executed", state: changerequest.StateExecuted},
		{name: "failed", execErr: problem.NameTaken, state: changerequest.StateFailed, wantCode: problem.NameTaken.Code},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newFourEyesWorld(t)
			w.setFourEyes(t, true)
			r, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
			if err != nil {
				t.Fatal(err)
			}
			before := len(w.events(t, audit.CodeChangeRequestApproved))
			ctx, cancel := context.WithCancel(w.ctx(w.bob))
			defer cancel()
			resolve := func(name string, pp map[string]string, body json.RawMessage) (app.ChangeOperation, error) {
				op, err := w.resolve(name, pp, body)
				return cancellingOperation{ChangeOperation: op, cancel: cancel, err: tc.execErr}, err
			}
			done, err := w.requests.Approve(ctx, r.ID, resolve)
			if err != nil || done.State != tc.state {
				t.Fatalf("approval = %+v, %v; want state %s", done, err, tc.state)
			}
			if tc.wantCode != "" && (done.ResultCode == nil || *done.ResultCode != tc.wantCode) {
				t.Fatalf("result code = %v, want %s", done.ResultCode, tc.wantCode)
			}
			got, err := w.requests.Get(w.ctx(w.bob), r.ID)
			if err != nil || got.State != tc.state {
				t.Fatalf("stored request = %+v, %v; want state %s", got, err, tc.state)
			}
			if n := len(w.events(t, audit.CodeChangeRequestApproved)) - before; n != 1 {
				t.Fatalf("%d change_request.approved events, want 1", n)
			}
		})
	}
}
