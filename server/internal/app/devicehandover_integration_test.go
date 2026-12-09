package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

type handoverWorld struct {
	ownersWorld
	dir       *directory
	handovers *app.DeviceHandovers
	hostname  string
}

func newHandoverWorld(t *testing.T) handoverWorld {
	t.Helper()
	w := handoverWorld{ownersWorld: newOwnersWorld(t), dir: newDirectory()}
	w.handovers = app.NewDeviceHandovers(w.runner, w.pool, w.dir)
	if err := w.super.QueryRow(context.Background(), "SELECT hostname FROM device WHERE id = $1", w.device).Scan(&w.hostname); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w handoverWorld) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (w handoverWorld) assign(t *testing.T, device, user uuid.UUID) {
	t.Helper()
	if _, err := w.super.Exec(context.Background(), `INSERT INTO device_login_assignment (organization_id, device_id, subject_type, subject_id)
		VALUES ($1, $2, 'user', $3)`, w.org, device, user); err != nil {
		t.Fatal(err)
	}
}

func (w handoverWorld) assigned(t *testing.T, device uuid.UUID) []uuid.UUID {
	t.Helper()
	rows, err := w.super.Query(context.Background(), "SELECT subject_id FROM device_login_assignment WHERE device_id = $1 AND subject_type = 'user'", device)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

func (w handoverWorld) input(owners ...uuid.UUID) app.HandOverInput {
	return app.HandOverInput{NewOwnerIDs: owners, Reason: "laptop moves to a new colleague", ConfirmHostname: w.hostname,
		MoveLoginAssignments: true, RotateLocalAdmin: true}
}

// TestDeviceHandOver: an operator without step-up hands an active device over (the hand-over calls no root-grant
// guard): the owners are replaced, the previous owner's direct login assignment is replaced by the new owner's while
// another user's stays, exactly one rotate_admin_password is issued, one device.handed_over event names previous and
// new owners, and the record starts with an empty checklist.
func TestDeviceHandOver(t *testing.T) {
	w := newHandoverWorld(t)
	ctx := principal.With(context.Background(), w.account(t, principal.RoleOrgOperator, false))
	prev, next, other := w.user(t, w.org, "prev"), w.user(t, w.org, "next"), w.user(t, w.org, "other")
	if _, err := w.devices.SetOwners(ctx, w.device, []uuid.UUID{prev}); err != nil {
		t.Fatal(err)
	}
	w.assign(t, w.device, prev)
	w.assign(t, w.device, other)

	rec, err := w.handovers.HandOver(ctx, w.device, w.input(next))
	if err != nil {
		t.Fatalf("hand over = %v", err)
	}
	d, err := w.devices.Get(ctx, w.device)
	if err != nil || len(d.Owners) != 1 || d.Owners[0].ID != next {
		t.Fatalf("owners = %+v, %v", d.Owners, err)
	}
	got := w.assigned(t, w.device)
	if len(got) != 2 || !slices.Contains(got, next) || !slices.Contains(got, other) || slices.Contains(got, prev) {
		t.Fatalf("login assignments = %v, want next and other without prev", got)
	}
	if n := w.count(t, "SELECT count(*) FROM device_command WHERE device_id = $1", w.device); n != 1 {
		t.Fatalf("%d commands, want one", n)
	}
	if n := w.count(t, "SELECT count(*) FROM device_command WHERE device_id = $1 AND type = 'rotate_admin_password' AND status = 'pending'", w.device); n != 1 {
		t.Fatalf("%d pending rotations, want one", n)
	}
	var members int
	for pk, name := range w.dir.groups {
		if strings.HasSuffix(name, w.device.String()) {
			members = len(w.dir.members[pk])
		}
	}
	if members != 2 {
		t.Fatalf("device login group has %d members, want 2", members)
	}
	ev := w.lastEvent(t)
	if ev.Code != "device.handed_over" || ev.Params["handover_id"] != rec.ID.String() || ev.Params["hostname"] != w.hostname ||
		len(ev.Params["previous_owners"].([]any)) != 1 || !strings.HasPrefix(ev.Params["previous_owners"].([]any)[0].(string), "prev-") ||
		!strings.HasPrefix(ev.Params["new_owners"].([]any)[0].(string), "next-") || ev.Params["command_id"] == nil {
		t.Fatalf("event %+v", ev)
	}
	if rec.BootPinChanged || rec.PreviousUserDataHandled || !rec.MovedLoginAssignments || !rec.RotatedLocalAdmin {
		t.Fatalf("record %+v", rec)
	}
	listed, err := w.handovers.List(ctx, w.device, app.ListPage{Sort: "-created_at", Limit: 10})
	if err != nil || listed.Count != 1 || listed.Items[0].ID != rec.ID {
		t.Fatalf("list = %+v, %v", listed, err)
	}
	for q, want := range map[string]int{"%prev-%": 1, "%next-%": 1, "%laptop moves%": 1, "%no-such-name%": 0} {
		pat := q
		got, err := w.handovers.List(ctx, w.device, app.ListPage{Sort: "-created_at", Limit: 10, QPattern: &pat})
		if err != nil || got.Count != want || len(got.Items) != want {
			t.Fatalf("list q=%s = %+v, %v; want %d", q, got, err, want)
		}
	}
}

// TestDeviceHandOverWithoutMoves: with both flags false the login assignments stay and no command is issued.
func TestDeviceHandOverWithoutMoves(t *testing.T) {
	w := newHandoverWorld(t)
	ctx := principal.With(context.Background(), w.account(t, principal.RoleOrgAdmin, false))
	prev, next := w.user(t, w.org, "prev"), w.user(t, w.org, "next")
	w.assign(t, w.device, prev)
	in := w.input(next)
	in.MoveLoginAssignments, in.RotateLocalAdmin = false, false
	rec, err := w.handovers.HandOver(ctx, w.device, in)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.assigned(t, w.device); len(got) != 1 || got[0] != prev {
		t.Fatalf("login assignments = %v, want prev only", got)
	}
	if n := w.count(t, "SELECT count(*) FROM device_command WHERE device_id = $1", w.device); n != 0 {
		t.Fatalf("%d commands, want none", n)
	}
	if rec.MovedLoginAssignments || rec.RotatedLocalAdmin {
		t.Fatalf("record %+v", rec)
	}
}

// TestDeviceHandOverRefusals: preconditions, confirmation, roles and organization isolation.
func TestDeviceHandOverRefusals(t *testing.T) {
	w := newHandoverWorld(t)
	ctx := principal.With(context.Background(), w.account(t, principal.RoleOrgOperator, false))
	next := w.user(t, w.org, "next")

	if _, err := w.handovers.HandOver(principal.With(context.Background(), w.account(t, principal.RoleOrgAuditor, false)), w.device, w.input(next)); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("auditor = %v", err)
	}
	wrong := w.input(next)
	wrong.ConfirmHostname = "other-host"
	if _, err := w.handovers.HandOver(ctx, w.device, wrong); !errors.Is(err, problem.InvalidRequestUnprocessed) {
		t.Fatalf("wrong hostname = %v", err)
	}
	short := w.input(next)
	short.Reason = "x"
	if _, err := w.handovers.HandOver(ctx, w.device, short); !errors.Is(err, problem.InvalidRequestUnprocessed) {
		t.Fatalf("short reason = %v", err)
	}
	foreignUser := w.user(t, w.otherOrg(t), "mallory")
	if _, err := w.handovers.HandOver(ctx, w.device, w.input(foreignUser)); !errors.Is(err, problem.InvalidRequest) {
		t.Fatalf("foreign user = %v", err)
	}
	if _, err := w.handovers.HandOver(ctx, uuid.Must(uuid.NewV7()), w.input(next)); !errors.Is(err, problem.NotFound) {
		t.Fatalf("unknown device = %v", err)
	}
	foreign := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'foreign-host', 'active')",
		foreign, w.otherOrg(t)); err != nil {
		t.Fatal(err)
	}
	in := w.input(next)
	in.ConfirmHostname = "foreign-host"
	if _, err := w.handovers.HandOver(ctx, foreign, in); !errors.Is(err, problem.NotFound) {
		t.Fatalf("device of another organization = %v", err)
	}

	lock := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(context.Background(), `INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by)
		VALUES ($1, $2, $3, 'lock', 'issued', $4)`, lock, w.org, w.device, uuid.Must(uuid.NewV7())); err != nil {
		t.Fatal(err)
	}
	if _, err := w.handovers.HandOver(ctx, w.device, w.input(next)); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("open revocation = %v", err)
	}
	w.exec(t, "UPDATE revocation_request SET status = 'confirmed' WHERE id = $1", lock)
	w.exec(t, "UPDATE device SET uninstall_requested_at = now() WHERE id = $1", w.device)
	if _, err := w.handovers.HandOver(ctx, w.device, w.input(next)); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("open uninstall = %v", err)
	}
	w.exec(t, "UPDATE device SET uninstall_requested_at = NULL, state = 'quarantined' WHERE id = $1", w.device)
	if _, err := w.handovers.HandOver(ctx, w.device, w.input(next)); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("quarantined device = %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM device_handover WHERE device_id = $1", w.device); n != 0 {
		t.Fatalf("%d hand-overs recorded by refused requests", n)
	}
}

// TestDeviceHandoverChecklist: both items are set and audited; a hand-over under another device is not found.
func TestDeviceHandoverChecklist(t *testing.T) {
	w := newHandoverWorld(t)
	ctx := principal.With(context.Background(), w.account(t, principal.RoleOrgOperator, false))
	rec, err := w.handovers.HandOver(ctx, w.device, w.input(w.user(t, w.org, "next")))
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.handovers.SetChecklist(ctx, w.device, rec.ID, app.HandoverChecklist{BootPinChanged: true, PreviousUserDataHandled: true})
	if err != nil || !got.BootPinChanged || !got.PreviousUserDataHandled {
		t.Fatalf("checklist = %+v, %v", got, err)
	}
	ev := w.lastEvent(t)
	if ev.Code != "device.handover_checklist_changed" || ev.Params["boot_pin_changed"] != true || ev.Params["handover_id"] != rec.ID.String() {
		t.Fatalf("event %+v", ev)
	}
	second := uuid.Must(uuid.NewV7())
	w.exec(t, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'second-host', 'active')", second, w.org)
	if _, err := w.handovers.SetChecklist(ctx, second, rec.ID, app.HandoverChecklist{}); !errors.Is(err, problem.NotFound) {
		t.Fatalf("hand-over of another device = %v", err)
	}
	if _, err := w.handovers.SetChecklist(principal.With(context.Background(), w.account(t, principal.RoleOrgAuditor, false)), w.device, rec.ID, app.HandoverChecklist{}); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("auditor = %v", err)
	}
}

func (w handoverWorld) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := w.super.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}
