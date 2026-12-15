package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/changerequest"
	"github.com/phischl/paddock-mdm/server/internal/domain/declarative"
	"github.com/phischl/paddock-mdm/server/internal/domain/privilege"
	"github.com/phischl/paddock-mdm/server/internal/domain/software"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// switchFourEyes sets the organization's four-eyes setting directly, as a committed PUT /api/v1/settings/approvals.
func (h tokenHarness) switchFourEyes(t *testing.T, on bool) {
	t.Helper()
	if _, err := h.super.Exec(context.Background(), `INSERT INTO organization_approval_settings (organization_id, four_eyes_enabled)
		VALUES ($1, $2) ON CONFLICT (organization_id) DO UPDATE SET four_eyes_enabled = excluded.four_eyes_enabled`, h.org, on); err != nil {
		t.Fatal(err)
	}
}

// nopCommands is a CommandCache that forgets nothing.
type nopCommands struct{}

func (nopCommands) DeleteCommand(context.Context, uuid.UUID, uuid.UUID) error { return nil }

// TestFourEyesGateRootGrants: with four-eyes on, a stepped-up administrator's assignment and user group membership that
// complete a root grant answer approval_required and store nothing; an enrollment token into a root-granting device
// group answers approval_unavailable, because it cannot be requested (plan M21 amendment 2026-12-09 b), while a token
// without a device group or with one that grants no root is created with its secret; with four-eyes off everything
// passes (ADR 0061 decision 2, plan M21 decision 30).
func TestFourEyesGateRootGrants(t *testing.T) {
	w := newCombinationWorld(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	keys := func(context.Context) ([]protocol.BundleKey, error) { return []protocol.BundleKey{{KeyID: "k1"}}, nil }
	tokens := app.NewEnrollmentTokens(w.privilegesHarness.runner, pool, keys, keys, &fakeTokenCache{}, "https://device.test")
	groups := app.NewUserGroups(w.privilegesHarness.runner, pool, newDirectory())

	// Setup with four-eyes off: the writer half for the user, the runner half on a device group and on a user group.
	scoped, userGroup := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), "INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'scoped')", scoped, w.org); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(context.Background(), `INSERT INTO user_group (id, organization_id, slug, name, source, authentik_pk)
		VALUES ($1, $2, 'pair', 'Pair', 'local', 'gpk')`, userGroup, w.org); err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.operator, w.writer, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.steppedUp, w.runner, &scoped); err != nil {
		t.Fatal(err)
	}
	if _, err := w.privileges.CreateAssignment(w.ctx(w.steppedUp), app.NewAssignment{ProfileID: w.runner,
		SubjectType: privilege.SubjectGroup, SubjectID: &userGroup}); err != nil {
		t.Fatal(err)
	}
	token := app.TokenInput{Name: "t-scoped", MaxUses: 5, ExpiresAt: time.Now().Add(time.Hour), AutoApprove: true, DeviceGroupID: &scoped}

	w.switchFourEyes(t, true)
	got := w.during(t, func() {
		if err := w.assign(w.steppedUp, w.runner, nil); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("assignment completing the pair = %v", err)
		}
		if err := groups.AddMember(w.ctx(w.steppedUp), userGroup, w.user); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("membership completing the pair = %v", err)
		}
		if _, err := tokens.Create(w.ctx(w.steppedUp), token); !errors.Is(err, problem.ApprovalUnavailable) {
			t.Errorf("enrollment token into the grant = %v", err)
		}
		// The step-up rule answers first.
		if err := w.assign(w.admin, w.runner, nil); !errors.Is(err, problem.StepUpRequired) {
			t.Errorf("assignment without step-up = %v", err)
		}
		if _, err := tokens.Create(w.ctx(w.admin), token); !errors.Is(err, problem.StepUpRequired) {
			t.Errorf("enrollment token into the grant without step-up = %v", err)
		}
	})
	want := []string{"profile_assignment.created:failure:approval_required", "user_group.member_added:failure:approval_required",
		"enrollment_token.created:failure:approval_unavailable", "profile_assignment.created:denied:step_up_required",
		"enrollment_token.created:denied:step_up_required"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions %v, want %v", got, want)
	}
	if n := w.count(t, "SELECT count(*) FROM profile_assignment WHERE profile_id = $1 AND subject_type = 'user' AND device_group_id IS NULL", w.runner); n != 0 {
		t.Fatalf("refused assignment stored: %d", n)
	}
	if n := w.count(t, "SELECT count(*) FROM enrollment_token WHERE organization_id = $1", w.org); n != 0 {
		t.Fatalf("refused enrollment token stored: %d", n)
	}

	plain := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), "INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'plain')", plain, w.org); err != nil {
		t.Fatal(err)
	}
	for name, group := range map[string]*uuid.UUID{"without a device group": nil, "with a group that grants no root": &plain} {
		in := token
		in.Name, in.DeviceGroupID = "t-"+strings.ReplaceAll(name, " ", "-"), group
		if created, err := tokens.Create(w.ctx(w.steppedUp), in); err != nil || created.Secret == "" {
			t.Fatalf("token %s with four-eyes on = %v (secret %t)", name, err, created.Secret != "")
		}
	}

	w.switchFourEyes(t, false)
	if err := w.assign(w.steppedUp, w.runner, nil); err != nil {
		t.Fatalf("assignment with four-eyes off = %v", err)
	}
	if err := groups.AddMember(w.ctx(w.steppedUp), userGroup, w.user); err != nil {
		t.Fatalf("membership with four-eyes off = %v", err)
	}
	if _, err := tokens.Create(w.ctx(w.steppedUp), token); err != nil {
		t.Fatalf("enrollment token with four-eyes off = %v", err)
	}
}

func (h tokenHarness) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := h.super.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestFourEyesGateFilesDMSSources: with four-eyes on, a sensitive file (create and update), enabling the dead man's
// switch and creating or updating a software source answer approval_required after the step-up check; switching the
// dead man's switch off and deleting a source are not gated (plan M21 decisions 24 and 30).
func TestFourEyesGateFilesDMSSources(t *testing.T) {
	h := newPrivilegesHarness(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	files := app.NewManagedConfig(h.runner, pool)
	dms := app.NewDMS(h.runner, pool, nopCommands{}, true, true)
	sources := app.NewSoftwareSources(h.runner, pool)
	admin := h.account(t, principal.RoleOrgAdmin, false)
	steppedUp := h.account(t, principal.RoleOrgAdmin, true)
	ctx := func(p principal.Principal) context.Context { return principal.With(context.Background(), p) }
	file := func(path string) app.FileInput {
		mode, content := "0644", "x"
		return app.FileInput{Path: &path, Mode: &mode, Content: &content}
	}
	vendor := software.SourceInput{
		Slug: "vendor", Name: "Vendor", URIs: []string{"https://apt.vendor.example/"}, Suites: []string{"stable"},
		Components: []string{"main"}, SigningKey: sourceKey(t, "ed25519.asc"),
		Fingerprint: strings.ToLower(sourceEd25519FP),
	}
	on := app.DMSSettings{Enabled: true, PeriodDays: 7, WarnDays: []int{1}}

	existing, err := files.CreateFile(ctx(steppedUp), file("/etc/cron.d/four-eyes"))
	if err != nil {
		t.Fatal(err)
	}
	other := vendor
	other.Slug, other.Name = "other", "Other"
	source, err := sources.Create(ctx(steppedUp), other)
	if err != nil {
		t.Fatal(err)
	}

	h.switchFourEyes(t, true)
	got := h.during(t, func() {
		if _, err := files.CreateFile(ctx(steppedUp), file("/etc/cron.d/x")); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("sensitive file create = %v", err)
		}
		content := "y"
		if _, err := files.UpdateFile(ctx(steppedUp), existing.ID, app.FileInput{Content: &content}); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("sensitive file update = %v", err)
		}
		if _, err := dms.Update(ctx(steppedUp), on); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("dead man's switch on = %v", err)
		}
		if _, err := sources.Create(ctx(steppedUp), vendor); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("source create = %v", err)
		}
		name := "Renamed"
		if _, err := sources.Update(ctx(steppedUp), source.ID, app.SourceUpdate{Name: &name}); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("source update = %v", err)
		}
		if _, err := files.CreateFile(ctx(admin), file("/etc/cron.d/x")); !errors.Is(err, problem.StepUpRequired) {
			t.Errorf("sensitive file without step-up = %v", err)
		}
	})
	want := []string{"managed_file.created:failure:approval_required", "managed_file.updated:failure:approval_required",
		"settings.dms_changed:failure:approval_required", "software_source.created:failure:approval_required",
		"software_source.updated:failure:approval_required", "managed_file.created:denied:step_up_required"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions %v, want %v", got, want)
	}
	if _, err := dms.Update(ctx(steppedUp), app.DMSSettings{Enabled: false, PeriodDays: 7, WarnDays: []int{1}}); err != nil {
		t.Fatalf("dead man's switch off with four-eyes on = %v", err)
	}
	if err := sources.Delete(ctx(steppedUp), source.ID); err != nil {
		t.Fatalf("source delete with four-eyes on = %v", err)
	}

	h.switchFourEyes(t, false)
	if _, err := files.CreateFile(ctx(steppedUp), file("/etc/cron.d/x")); err != nil {
		t.Fatalf("sensitive file with four-eyes off = %v", err)
	}
	if _, err := dms.Update(ctx(steppedUp), on); err != nil {
		t.Fatalf("dead man's switch on with four-eyes off = %v", err)
	}
	if _, err := sources.Create(ctx(steppedUp), vendor); err != nil {
		t.Fatalf("source create with four-eyes off = %v", err)
	}
}

// TestFourEyesGateDeclarative: with four-eyes on, a document whose root grant only the whole-document comparison finds
// (two profiles, each harmless) answers approval_required in the apply and in the dry run, also when another section
// of the same document needed a step-up of its own (watched units); nothing is applied. A source change is gated in
// the apply but planned in the dry run (plan M21 decision 30).
func TestFourEyesGateDeclarative(t *testing.T) {
	h := newConfigHarness(t)
	steppedUp := principal.With(context.Background(), h.account(t, principal.RoleOrgAdmin, true))
	// A global grant reaches every user of the organization; without users it grants nothing.
	user := uuid.Must(uuid.NewV7())
	if _, err := h.super.Exec(context.Background(), `INSERT INTO app_user (id, organization_id, authentik_pk, username, source)
		VALUES ($1, $2, $3, $4, 'local')`, user, h.org, "f"+user.String()[24:], "fe-"+user.String()[24:]+"@x.test"); err != nil {
		t.Fatal(err)
	}
	doc := h.export(t, h.account(t, principal.RoleOrgAuditor, false))
	units := []string{"wazuh-agent.service"}
	doc.Settings.WatchedUnits = &units
	*doc.PermissionProfiles = append(*doc.PermissionProfiles,
		declarative.PermissionProfile{Name: "writer", Class: "restricted", Commands: writerCommands, Lecture: "once"},
		declarative.PermissionProfile{Name: "runner", Class: "restricted", Commands: runnerCommands, Lecture: "once"})
	*doc.ProfileAssignments = append(*doc.ProfileAssignments,
		declarative.ProfileAssignment{Profile: "writer", Subject: declarative.Subject{Type: "global"}},
		declarative.ProfileAssignment{Profile: "runner", Subject: declarative.Subject{Type: "global"}})

	h.switchFourEyes(t, true)
	if _, _, err := h.config.Apply(steppedUp, raw(t, doc), ""); !errors.Is(err, problem.ApprovalRequired) {
		t.Fatalf("apply of a combined root grant next to watched units = %v", err)
	}
	if n := h.count(t, "SELECT count(*) FROM permission_profile WHERE organization_id = $1", h.org); n != 0 {
		t.Fatal("the refused document was applied")
	}
	if _, err := h.config.Plan(steppedUp, raw(t, doc)); !errors.Is(err, problem.ApprovalRequired) {
		t.Fatalf("dry run of a combined root grant = %v", err)
	}

	sources := declarative.Document{APIVersion: declarative.APIVersion, Kind: declarative.Kind,
		SoftwareSources: &[]declarative.SoftwareSource{{
			Slug: "vendor", Kind: "apt", Name: "Vendor", URIs: []string{"https://apt.vendor.example/"}, Suites: []string{"stable"},
			Components: []string{"main"}, Architectures: []string{}, SigningKey: sourceKey(t, "ed25519.asc"),
			Fingerprint: strings.ToLower(sourceEd25519FP),
		}}}
	if _, err := h.config.Plan(steppedUp, raw(t, sources)); err != nil {
		t.Fatalf("dry run of a source change = %v", err)
	}
	if _, _, err := h.config.Apply(steppedUp, raw(t, sources), ""); !errors.Is(err, problem.ApprovalRequired) {
		t.Fatalf("apply of a source change = %v", err)
	}

	h.switchFourEyes(t, false)
	if _, _, err := h.config.Apply(steppedUp, raw(t, doc), ""); err != nil {
		t.Fatalf("apply with four-eyes off = %v", err)
	}
}

// flakyFingerprint is the profile operation whose target changes after the first fingerprint, as a concurrent edit
// between the comparison before the execution and the execution's own transaction would.
type flakyFingerprint struct {
	profileOperation
	calls *int
}

func (o flakyFingerprint) Fingerprint(ctx context.Context) (string, error) {
	*o.calls++
	f, err := o.profileOperation.Fingerprint(ctx)
	if *o.calls > 1 {
		return f + "-moved", err
	}
	return f, err
}

// TestChangeRequestStaleInTransaction: the fingerprint is compared again inside the executing transaction, after the
// use case locked its target; a change in between rolls the execution back and fails the request with stale_request.
func TestChangeRequestStaleInTransaction(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	r, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	resolve := func(name string, pathParams map[string]string, body json.RawMessage) (app.ChangeOperation, error) {
		op, err := w.resolve(name, pathParams, body)
		if err != nil {
			return nil, err
		}
		return flakyFingerprint{profileOperation: op.(profileOperation), calls: &calls}, nil
	}
	done, err := w.requests.Approve(w.ctx(w.bob), r.ID, resolve)
	if err != nil || done.State != changerequest.StateFailed || done.ResultCode == nil || *done.ResultCode != changerequest.ResultStale {
		t.Fatalf("approval of a target moved in between = %+v, %v", done, err)
	}
	if calls < 2 {
		t.Fatalf("fingerprint read %d times, want a second read inside the execution", calls)
	}
	if c := w.profileClass(t); c != string(privilege.ClassRestricted) {
		t.Fatalf("stale execution changed the class to %s", c)
	}
}

// TestChangeRequestExecutedEndsInTheSameTransaction: the executed change and the end of its request commit together,
// so the request names the change's event and the expiry never touches it afterwards (plan M21 decision 28).
func TestChangeRequestExecutedEndsInTheSameTransaction(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	r, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	done, err := w.requests.Approve(w.ctx(w.bob), r.ID, w.resolve)
	if err != nil || done.State != changerequest.StateExecuted || !done.ExecutedEventID.Valid {
		t.Fatalf("approval = %+v, %v", done, err)
	}
	var action uuid.UUID
	if err := w.super.QueryRow(context.Background(), `SELECT id FROM action WHERE params->>'change_request_id' = $1
		AND code = 'permission_profile.updated' AND outcome = 'success'`, r.ID.String()).Scan(&action); err != nil || action != done.ExecutedEventID.UUID {
		t.Fatalf("executed action %s (%v), request names %s", action, err, done.ExecutedEventID.UUID)
	}
	if _, err := w.super.Exec(context.Background(), "UPDATE change_request SET expires_at = now() - interval '1 minute' WHERE id = $1", r.ID); err != nil {
		t.Fatal(err)
	}
	sys := principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "worker", OrganizationID: w.org})
	if n, err := w.requests.Expire(sys, time.Now().Add(2*time.Hour)); err != nil || n != 0 {
		t.Fatalf("expire after the execution = %d, %v", n, err)
	}
	if got, err := w.requests.Get(w.ctx(w.auditor), r.ID); err != nil || got.State != changerequest.StateExecuted ||
		!got.DecidedAt.Equal(*done.DecidedAt) {
		t.Fatalf("executed request after the expiry = %+v, %v", got, err)
	}
}

// TestChangeRequestInterrupted: a claimed request whose execution never finished (the server stopped between the
// approval and the execution) ends an hour later, before its expiry, failed with result_code interrupted and keeps the
// approver's decided_at; a claim younger than an hour is left alone.
func TestChangeRequestInterrupted(t *testing.T) {
	w := newFourEyesWorld(t)
	w.setFourEyes(t, true)
	r, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	decided := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Microsecond)
	// expires_at stays 7 days ahead: an interrupted approval ends an hour after it, not at the request's expiry.
	if _, err := w.super.Exec(context.Background(), `UPDATE change_request SET decided_by = $2, decided_by_name = 'bob', decided_at = $3
		WHERE id = $1`, r.ID, w.bob.ID, decided); err != nil {
		t.Fatal(err)
	}
	// A claim younger than an hour is an execution still running: the round leaves it alone, also past its expiry.
	running, err := w.requests.Create(w.ctx(w.alice), w.fullRequest(), w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(context.Background(), `UPDATE change_request SET decided_by = $2, decided_by_name = 'bob',
		decided_at = now() - interval '10 minutes', expires_at = now() - interval '1 minute' WHERE id = $1`, running.ID, w.bob.ID); err != nil {
		t.Fatal(err)
	}
	sys := principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "worker", OrganizationID: w.org})
	if n, err := w.requests.Expire(sys, time.Now()); err != nil || n != 1 {
		t.Fatalf("expire = %d, %v", n, err)
	}
	if got, err := w.requests.Get(w.ctx(w.auditor), running.ID); err != nil || got.State != changerequest.StateRequested ||
		!got.DecidedBy.Valid || got.ResultCode != nil {
		t.Fatalf("running execution after the round = %+v, %v", got, err)
	}
	got, err := w.requests.Get(w.ctx(w.auditor), r.ID)
	if err != nil || got.State != changerequest.StateFailed || got.ResultCode == nil || *got.ResultCode != changerequest.ResultInterrupted ||
		got.DecidedAt == nil || !got.DecidedAt.Equal(decided) {
		t.Fatalf("interrupted request = %+v, %v", got, err)
	}
	evs := w.events(t, audit.CodeChangeRequestExpired)
	if len(evs) != 1 || evs[0].Params["interrupted"] != true {
		t.Fatalf("change_request.expired %+v", evs)
	}
	if c := w.profileClass(t); c != string(privilege.ClassRestricted) {
		t.Fatalf("interrupted request changed the class to %s", c)
	}
}

// memberOperation is the stored addUserGroupMember operation, whose use case reaches the gate in RunExternal's
// prepare transaction and calls the identity provider afterwards.
type memberOperation struct {
	groups      *app.UserGroups
	group, user uuid.UUID
}

func (memberOperation) Fingerprint(context.Context) (string, error) { return "", nil }

func (o memberOperation) Execute(ctx context.Context) error {
	return o.groups.AddMember(ctx, o.group, o.user)
}

// TestChangeRequestExternalOutcome: an approved operation that calls the identity provider after its transaction ends
// the request with the provider's outcome. A failing provider leaves the request failed with the problem code, no
// executed event and no error from Approve, and records exactly one failed membership action; a working provider ends
// it executed with the membership action's ID (PDK-1180, ADR 0061 decision 4).
func TestChangeRequestExternalOutcome(t *testing.T) {
	w := newCombinationWorld(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	dir := newDirectory()
	groups := app.NewUserGroups(w.privilegesHarness.runner, pool, dir)
	requests := app.NewChangeRequests(w.privilegesHarness.runner, pool)
	approver := w.account(t, principal.RoleOrgAdmin, true)
	userGroup := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), `INSERT INTO user_group (id, organization_id, slug, name, source, authentik_pk)
		VALUES ($1, $2, 'pair', 'Pair', 'local', 'gpk')`, userGroup, w.org); err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.operator, w.writer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.privileges.CreateAssignment(w.ctx(w.steppedUp), app.NewAssignment{ProfileID: w.runner,
		SubjectType: privilege.SubjectGroup, SubjectID: &userGroup}); err != nil {
		t.Fatal(err)
	}
	op := memberOperation{groups: groups, group: userGroup, user: w.user}
	resolve := func(string, map[string]string, json.RawMessage) (app.ChangeOperation, error) { return op, nil }
	request := func() uuid.UUID {
		t.Helper()
		r, err := requests.Create(w.ctx(w.steppedUp), app.ChangeRequestInput{Operation: "addUserGroupMember",
			PathParams: map[string]string{"id": userGroup.String()}, Body: json.RawMessage(`{"user_id":"` + w.user.String() + `"}`),
			Reason: "pair the user"}, resolve)
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	w.switchFourEyes(t, true)

	dir.memberFail = errors.New("identity provider down")
	failing := request()
	var out pgstore.ChangeRequest
	got := w.during(t, func() {
		if out, err = requests.Approve(w.ctx(approver), failing, resolve); err != nil {
			t.Fatalf("approve with a failing identity provider = %v", err)
		}
	})
	if out.State != changerequest.StateFailed || out.ExecutedEventID.Valid || out.ResultCode == nil {
		t.Fatalf("request after a failed external call: state %s, executed %v, result %v", out.State, out.ExecutedEventID, out.ResultCode)
	}
	want := []string{"change_request.approved:success:", "user_group.member_added:failure:" + *out.ResultCode}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions %v, want %v", got, want)
	}
	if n := w.count(t, "SELECT count(*) FROM user_group_member WHERE group_id = $1", userGroup); n != 0 {
		t.Fatalf("membership stored after the failed external call: %d", n)
	}

	dir.memberFail = nil
	working := request()
	got = w.during(t, func() {
		if out, err = requests.Approve(w.ctx(approver), working, resolve); err != nil {
			t.Fatalf("approve = %v", err)
		}
	})
	if out.State != changerequest.StateExecuted || !out.ExecutedEventID.Valid || out.ResultCode != nil {
		t.Fatalf("request after a successful external call: state %s, executed %v", out.State, out.ExecutedEventID)
	}
	want = []string{"change_request.approved:success:", "user_group.member_added:success:"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions %v, want %v", got, want)
	}
	if n := w.count(t, "SELECT count(*) FROM action WHERE id = $1 AND code = 'user_group.member_added' AND outcome = 'success'",
		out.ExecutedEventID.UUID); n != 1 {
		t.Fatalf("executed event %s is not the membership action", out.ExecutedEventID.UUID)
	}
}

// sneakyRetire is the reviewer's reproduction of PDK-1180 review 1 finding M1: a handler of an operation outside the
// change request registry that reaches the gate through a helper, invisible to the static call graph.
func sneakyRetire(w combinationWorld) func(context.Context, uuid.UUID) (pgstore.Device, error) {
	return w.devices.Approve
}

// TestGateRefusesUnregisteredOperation: with four-eyes on, an operation that the registry does not know and that
// reaches the gate (here retireDevice through a helper to the device approval) is refused with approval_unavailable,
// never approval_required, and changes nothing. The same use case under a registered operation answers
// approval_required; with four-eyes off the unregistered operation passes unchanged.
func TestGateRefusesUnregisteredOperation(t *testing.T) {
	w := newCombinationWorld(t)
	ctx := context.Background()
	scoped, device := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(ctx, "INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'scoped')", scoped, w.org); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'w', 'pending')", device, w.org); err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.operator, w.writer, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.steppedUp, w.runner, &scoped); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(ctx, "INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)",
		w.org, scoped, device); err != nil {
		t.Fatal(err)
	}
	retire := sneakyRetire(w)
	as := func(operation string, registered bool) context.Context {
		return app.WithGateOperation(w.ctx(w.steppedUp), operation, registered)
	}

	w.switchFourEyes(t, true)
	got := w.during(t, func() {
		if _, err := retire(as("retireDevice", false), device); !errors.Is(err, problem.ApprovalUnavailable) {
			t.Errorf("unregistered operation through a helper = %v", err)
		}
		if _, err := w.devices.Approve(as("approveDevice", true), device); !errors.Is(err, problem.ApprovalRequired) {
			t.Errorf("registered operation = %v", err)
		}
	})
	want := []string{"device.approved:failure:approval_unavailable", "device.approved:failure:approval_required"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("actions %v, want %v", got, want)
	}
	if n := w.count(t, "SELECT count(*) FROM device WHERE id = $1 AND state = 'pending'", device); n != 1 {
		t.Fatalf("refused approval changed the device: pending rows %d", n)
	}

	w.switchFourEyes(t, false)
	if _, err := retire(as("retireDevice", false), device); err != nil {
		t.Fatalf("unregistered operation with four-eyes off = %v", err)
	}
}

// memberRequestWorld is TestChangeRequestExternalOutcome's setup with four-eyes on: adding w.user to the local group
// completes a root grant, so an approved addUserGroupMember reaches the gate in RunExternal's prepare transaction.
type memberRequestWorld struct {
	combinationWorld
	dir      *directory
	groups   *app.UserGroups
	requests *app.ChangeRequests
	approver principal.Principal
	auditor  principal.Principal
	group    uuid.UUID
	op       memberOperation
}

func newMemberRequestWorld(t *testing.T) memberRequestWorld {
	t.Helper()
	w := memberRequestWorld{combinationWorld: newCombinationWorld(t), dir: newDirectory(), group: uuid.Must(uuid.NewV7())}
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w.groups = app.NewUserGroups(w.privilegesHarness.runner, pool, w.dir)
	w.requests = app.NewChangeRequests(w.privilegesHarness.runner, pool)
	w.approver = w.account(t, principal.RoleOrgAdmin, true)
	w.auditor = w.account(t, principal.RoleOrgAuditor, false)
	if _, err := w.super.Exec(context.Background(), `INSERT INTO user_group (id, organization_id, slug, name, source, authentik_pk)
		VALUES ($1, $2, 'pair', 'Pair', 'local', 'gpk')`, w.group, w.org); err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.operator, w.writer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.privileges.CreateAssignment(w.ctx(w.steppedUp), app.NewAssignment{ProfileID: w.runner,
		SubjectType: privilege.SubjectGroup, SubjectID: &w.group}); err != nil {
		t.Fatal(err)
	}
	w.op = memberOperation{groups: w.groups, group: w.group, user: w.user}
	w.switchFourEyes(t, true)
	return w
}

func (w memberRequestWorld) resolve(string, map[string]string, json.RawMessage) (app.ChangeOperation, error) {
	return w.op, nil
}

func (w memberRequestWorld) request(t *testing.T) uuid.UUID {
	t.Helper()
	r, err := w.requests.Create(w.ctx(w.steppedUp), app.ChangeRequestInput{Operation: "addUserGroupMember",
		PathParams: map[string]string{"id": w.group.String()}, Body: json.RawMessage(`{"user_id":"` + w.user.String() + `"}`),
		Reason: "pair the user"}, w.resolve)
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

// attempt is the request's marker as the database holds it; it is not part of the API.
func (w memberRequestWorld) attempt(t *testing.T, id uuid.UUID) uuid.NullUUID {
	t.Helper()
	var a uuid.NullUUID
	if err := w.super.QueryRow(context.Background(), "SELECT attempt_action_id FROM change_request WHERE id = $1", id).Scan(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

// events returns the audit events of code recorded in the test (every action of the harness shares its correlation).
func (w memberRequestWorld) events(t *testing.T, code audit.Code) []audit.Event {
	t.Helper()
	_, all := w.recorded(t, "corr-"+t.Name())
	var out []audit.Event
	for _, ev := range all {
		if ev.Code == code {
			out = append(out, ev)
		}
	}
	return out
}

func (w memberRequestWorld) memberships(t *testing.T) int {
	t.Helper()
	return w.count(t, "SELECT count(*) FROM user_group_member WHERE group_id = $1 AND user_id = $2", w.group, w.user)
}

func systemOf(org uuid.UUID) context.Context {
	return principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "worker", OrganizationID: org})
}

// simulatedCrash is the panic of the fake identity provider after its success: the process stops between the two
// transactions of RunExternal.
const simulatedCrash = "simulated crash after the identity provider call"

// approveCrashing approves id while the identity provider's AddMember succeeds and then crashes the process.
func (w memberRequestWorld) approveCrashing(t *testing.T, id uuid.UUID) {
	t.Helper()
	w.dir.afterMember = func() { panic(simulatedCrash) }
	defer func() { w.dir.afterMember = nil }()
	crashed := func() (crashed bool) {
		defer func() {
			if r := recover(); r != nil {
				if r != simulatedCrash {
					panic(r)
				}
				crashed = true
			}
		}()
		_, _ = w.requests.Approve(w.ctx(w.approver), id, w.resolve)
		return false
	}()
	if !crashed {
		t.Fatal("the approval returned instead of crashing after the identity provider call")
	}
}

// TestChangeRequestOutcomeUnknownAfterCrash: the process stops after the identity provider added the member, so the
// membership committed in the first transaction while the request was never ended. The request carries the marker of
// the started membership action; the round leaves it alone for an hour after the claim and then ends it failed with
// outcome_unknown and change_request.outcome_unknown, never interrupted with change_request.expired, exactly once
// (PDK-1180 review 1 finding L2, plan M21 amendment 2026-12-15 a, P1, P4 and P5).
func TestChangeRequestOutcomeUnknownAfterCrash(t *testing.T) {
	w := newMemberRequestWorld(t)
	id := w.request(t)
	w.approveCrashing(t, id)

	got, err := w.requests.Get(w.ctx(w.auditor), id)
	if err != nil || got.State != changerequest.StateRequested || !got.DecidedBy.Valid || got.DecidedAt == nil {
		t.Fatalf("request after the crash = %+v, %v", got, err)
	}
	var started uuid.UUID
	if err := w.super.QueryRow(context.Background(), `SELECT id FROM action WHERE correlation_id = $1
		AND code = 'user_group.member_added' AND status = 'started'`, "corr-"+t.Name()).Scan(&started); err != nil {
		t.Fatalf("started membership action: %v", err)
	}
	if a := w.attempt(t, id); !a.Valid || a.UUID != started {
		t.Fatalf("marker %v, want the started action %s", a, started)
	}
	if n := w.memberships(t); n != 1 {
		t.Fatalf("membership rows after the crash: %d, want 1", n)
	}

	claimed := *got.DecidedAt
	sys := systemOf(w.org)
	if n, err := w.requests.Expire(sys, claimed.Add(59*time.Minute)); err != nil || n != 0 {
		t.Fatalf("round 59 minutes after the claim = %d, %v", n, err)
	}
	if got, err := w.requests.Get(w.ctx(w.auditor), id); err != nil || got.State != changerequest.StateRequested {
		t.Fatalf("request after the early round = %+v, %v", got, err)
	}
	if n, err := w.requests.Expire(sys, claimed.Add(61*time.Minute)); err != nil || n != 1 {
		t.Fatalf("round 61 minutes after the claim = %d, %v", n, err)
	}
	got, err = w.requests.Get(w.ctx(w.auditor), id)
	if err != nil || got.State != changerequest.StateFailed || got.ResultCode == nil ||
		*got.ResultCode != changerequest.ResultOutcomeUnknown || got.ExecutedEventID.Valid {
		t.Fatalf("request after the round = %+v, %v", got, err)
	}
	evs := w.events(t, audit.CodeChangeRequestOutcomeUnknown)
	if len(evs) != 1 {
		t.Fatalf("change_request.outcome_unknown recorded %d times", len(evs))
	}
	ev := evs[0]
	if ev.Actor.Type != "system" || ev.Outcome != audit.OutcomeSuccess || ev.Params["attempt_event_id"] != started.String() ||
		ev.Params["approved_by"] != w.approver.Display || ev.Params["change_request_id"] != id.String() ||
		ev.Params["operation"] != "addUserGroupMember" || ev.Target == nil || ev.Target.ID != id.String() {
		t.Fatalf("change_request.outcome_unknown %+v", ev)
	}
	if evs := w.events(t, audit.CodeChangeRequestExpired); len(evs) != 0 {
		t.Fatalf("change_request.expired recorded for a marked request: %+v", evs)
	}
	if n, err := w.requests.Expire(sys, claimed.Add(61*time.Minute)); err != nil || n != 0 {
		t.Fatalf("second round = %d, %v", n, err)
	}
	if evs := w.events(t, audit.CodeChangeRequestOutcomeUnknown); len(evs) != 1 {
		t.Fatalf("change_request.outcome_unknown recorded %d times after the second round", len(evs))
	}
}

// TestChangeRequestOutcomeUnknownSecondTransactionFailed: the identity provider added the member, but the transaction
// that records the outcome fails (the action was finished meanwhile, as the reaper does). Approve answers without an
// error with the request failed / outcome_unknown, recorded exactly once; the membership stays (P3).
func TestChangeRequestOutcomeUnknownSecondTransactionFailed(t *testing.T) {
	w := newMemberRequestWorld(t)
	id := w.request(t)
	w.dir.afterMember = func() {
		if _, err := w.super.Exec(context.Background(), `UPDATE action SET status = 'finished', outcome = 'unknown', finished_at = now()
			WHERE correlation_id = $1 AND code = 'user_group.member_added' AND status = 'started'`, "corr-"+t.Name()); err != nil {
			t.Error(err)
		}
	}
	out, err := w.requests.Approve(w.ctx(w.approver), id, w.resolve)
	w.dir.afterMember = nil
	if err != nil {
		t.Fatalf("approve with a failed second transaction = %v", err)
	}
	if out.State != changerequest.StateFailed || out.ResultCode == nil || *out.ResultCode != changerequest.ResultOutcomeUnknown ||
		out.ExecutedEventID.Valid {
		t.Fatalf("request after a failed second transaction = %+v", out)
	}
	if evs := w.events(t, audit.CodeChangeRequestOutcomeUnknown); len(evs) != 1 {
		t.Fatalf("change_request.outcome_unknown recorded %d times", len(evs))
	}
	if n := w.memberships(t); n != 1 {
		t.Fatalf("membership rows: %d, want 1", n)
	}
}

// TestChangeRequestOutcomeUnknownRoundFirst: the round ends a marked request while its execution still runs (an hour
// later in the round's clock); the late second transaction rolls back as a whole, and Approve answers without an
// error with the request as the round left it. One event in total (P3, late answers).
func TestChangeRequestOutcomeUnknownRoundFirst(t *testing.T) {
	w := newMemberRequestWorld(t)
	id := w.request(t)
	ended, roundErr := -1, error(nil)
	w.dir.afterMember = func() { ended, roundErr = w.requests.Expire(systemOf(w.org), time.Now().Add(2*time.Hour)) }
	out, err := w.requests.Approve(w.ctx(w.approver), id, w.resolve)
	w.dir.afterMember = nil
	if roundErr != nil || ended != 1 {
		t.Fatalf("round during the execution = %d, %v", ended, roundErr)
	}
	if err != nil {
		t.Fatalf("approve after the round = %v", err)
	}
	if out.State != changerequest.StateFailed || out.ResultCode == nil || *out.ResultCode != changerequest.ResultOutcomeUnknown {
		t.Fatalf("request after the round = %+v", out)
	}
	if evs := w.events(t, audit.CodeChangeRequestOutcomeUnknown); len(evs) != 1 {
		t.Fatalf("change_request.outcome_unknown recorded %d times", len(evs))
	}
	if evs := w.events(t, audit.CodeChangeRequestExpired); len(evs) != 0 {
		t.Fatalf("change_request.expired recorded: %+v", evs)
	}
}

// claimLosingOperation is the stored addUserGroupMember operation whose second fingerprint read, inside the prepare
// transaction right before the marker, finds the claim gone.
type claimLosingOperation struct {
	memberOperation
	release func()
	calls   *int
}

func (o claimLosingOperation) Fingerprint(ctx context.Context) (string, error) {
	*o.calls++
	if *o.calls > 1 {
		o.release()
	}
	return o.memberOperation.Fingerprint(ctx)
}

// TestChangeRequestMarkerMissFailsPrepare: a marker write that matches no row fails the prepare transaction, so the
// membership is never stored and the identity provider is never called (P1).
func TestChangeRequestMarkerMissFailsPrepare(t *testing.T) {
	w := newMemberRequestWorld(t)
	id := w.request(t)
	calls := 0
	op := claimLosingOperation{memberOperation: w.op, calls: &calls, release: func() {
		if _, err := w.super.Exec(context.Background(), `UPDATE change_request SET decided_by = NULL, decided_by_name = NULL,
			decided_at = NULL WHERE id = $1`, id); err != nil {
			t.Error(err)
		}
	}}
	resolve := func(string, map[string]string, json.RawMessage) (app.ChangeOperation, error) { return op, nil }
	_, _ = w.requests.Approve(w.ctx(w.approver), id, resolve)
	if calls < 2 {
		t.Fatalf("fingerprint read %d times, want a second read before the marker", calls)
	}
	if n := w.memberships(t); n != 0 {
		t.Fatalf("membership stored although the marker matched no row: %d", n)
	}
	if members, _ := w.dir.GroupMembers(context.Background(), "gpk"); len(members) != 0 {
		t.Fatalf("identity provider called although the marker matched no row: %v", members)
	}
	if a := w.attempt(t, id); a.Valid {
		t.Fatalf("marker %v committed", a)
	}
	if n := w.count(t, `SELECT count(*) FROM action WHERE correlation_id = $1 AND code = 'user_group.member_added'
		AND status = 'started'`, "corr-"+t.Name()); n != 0 {
		t.Fatalf("started membership actions: %d", n)
	}
}

// TestChangeRequestOutcomeUnknownIsolation: the round of another organization neither ends a marked, overdue request
// nor records anything; the round of its own organization does.
func TestChangeRequestOutcomeUnknownIsolation(t *testing.T) {
	w := newMemberRequestWorld(t)
	id := w.request(t)
	if _, err := w.super.Exec(context.Background(), `UPDATE change_request SET decided_by = $2, decided_by_name = 'bob',
		decided_at = now() - interval '3 hours', attempt_action_id = $3 WHERE id = $1`, id, w.approver.ID, uuid.Must(uuid.NewV7())); err != nil {
		t.Fatal(err)
	}
	other := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'Other', 'active')",
		other, "o"+other.String()[24:]); err != nil {
		t.Fatal(err)
	}
	if n, err := w.requests.Expire(systemOf(other), time.Now()); err != nil || n != 0 {
		t.Fatalf("round of another organization = %d, %v", n, err)
	}
	if got, err := w.requests.Get(w.ctx(w.auditor), id); err != nil || got.State != changerequest.StateRequested {
		t.Fatalf("request after another organization's round = %+v, %v", got, err)
	}
	if evs := w.events(t, audit.CodeChangeRequestOutcomeUnknown); len(evs) != 0 {
		t.Fatalf("another organization's round recorded %+v", evs)
	}
	if n, err := w.requests.Expire(systemOf(w.org), time.Now()); err != nil || n != 1 {
		t.Fatalf("round of the request's organization = %d, %v", n, err)
	}
}

// groupCreateOperation is the stored createUserGroup operation of a mirror group.
type groupCreateOperation struct {
	groups *app.UserGroups
	in     app.NewUserGroup
}

func (groupCreateOperation) Fingerprint(context.Context) (string, error) { return "", nil }

func (o groupCreateOperation) Execute(ctx context.Context) error {
	_, err := o.groups.Create(ctx, o.in)
	return err
}

// TestChangeRequestGroupCreateNeedsNoMarker: createUserGroup reaches the gate in its second transaction only, for the
// mirrored members that a grant staged between the two transactions gives root; the request ends executed there, so it
// never carries a marker (plan M21 amendment 2026-12-15 a, correction b).
func TestChangeRequestGroupCreateNeedsNoMarker(t *testing.T) {
	w := newMemberRequestWorld(t)
	var userPK string
	if err := w.super.QueryRow(context.Background(), "SELECT authentik_pk FROM app_user WHERE id = $1", w.user).Scan(&userPK); err != nil {
		t.Fatal(err)
	}
	upstream := "upstream-" + uuid.NewString()
	w.dir.upstream = []ports.IdentityGroup{{PK: upstream, Name: "Upstream"}}
	w.dir.members[upstream] = []string{userPK}
	op := groupCreateOperation{groups: w.groups, in: app.NewUserGroup{Slug: "mirror", Name: "Mirror", UpstreamPK: &upstream}}
	resolve := func(string, map[string]string, json.RawMessage) (app.ChangeOperation, error) { return op, nil }
	r, err := w.requests.Create(w.ctx(w.steppedUp), app.ChangeRequestInput{Operation: "createUserGroup",
		Body: json.RawMessage(`{"slug":"mirror","name":"Mirror","upstream_pk":"` + upstream + `"}`), Reason: "mirror the team"}, resolve)
	if err != nil {
		t.Fatal(err)
	}
	staged := false
	w.dir.afterMember = func() {
		if staged {
			return
		}
		staged = true
		var group uuid.UUID
		if err := w.super.QueryRow(context.Background(), "SELECT id FROM user_group WHERE organization_id = $1 AND slug = 'mirror'",
			w.org).Scan(&group); err != nil {
			t.Error(err)
			return
		}
		if _, err := w.privileges.CreateAssignment(w.ctx(w.steppedUp), app.NewAssignment{ProfileID: w.runner,
			SubjectType: privilege.SubjectGroup, SubjectID: &group}); err != nil {
			t.Errorf("grant between the transactions = %v", err)
		}
	}
	out, err := w.requests.Approve(w.ctx(w.approver), r.ID, resolve)
	w.dir.afterMember = nil
	if err != nil || !staged {
		t.Fatalf("approve = %v (grant staged: %v)", err, staged)
	}
	if out.State != changerequest.StateExecuted || !out.ExecutedEventID.Valid {
		t.Fatalf("request = %+v", out)
	}
	if a := w.attempt(t, r.ID); a.Valid {
		t.Fatalf("createUserGroup marked its request: %v", a)
	}
	if n := w.count(t, "SELECT count(*) FROM action WHERE id = $1 AND code = 'user_group.created' AND outcome = 'success'",
		out.ExecutedEventID.UUID); n != 1 {
		t.Fatalf("executed event %s is not the group creation", out.ExecutedEventID.UUID)
	}
	if n := w.count(t, `SELECT count(*) FROM user_group_member m JOIN user_group g ON g.id = m.group_id
		WHERE g.organization_id = $1 AND g.slug = 'mirror' AND m.user_id = $2`, w.org, w.user); n != 1 {
		t.Fatalf("mirrored memberships: %d, want 1", n)
	}
}
