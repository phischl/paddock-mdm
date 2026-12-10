package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/privilege"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// privilegeTables is every profile and assignment of the organization with the values the refused calls would change.
func (h tokenHarness) privilegeTables(t *testing.T) []string {
	t.Helper()
	rows, err := h.super.Query(context.Background(), `
		SELECT 'profile ' || id || ' ' || class || ' ' || array_to_string(commands, ';') || ' ' || updated_at
		  FROM permission_profile WHERE organization_id = $1
		UNION ALL
		SELECT 'assignment ' || id || ' ' || profile_id || ' ' || subject_type || ' ' || coalesce(subject_id::text, '-') ||
		       ' ' || coalesce(device_group_id::text, '-')
		  FROM profile_assignment WHERE organization_id = $1
		ORDER BY 1`, h.org)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFourEyesReferencedGroupCannotBeRaisedAlone: with four-eyes on, a stepped-up administrator cannot make an empty
// device group or user group root-granting alone — not by assigning or re-scoping an effectively Full profile to it,
// and not by making an unassigned profile effectively Full — so an open request that names such a group cannot be
// raised to a root grant behind the approver's back (plan M21 amendment 2026-12-09 c, finding 1).
func TestFourEyesReferencedGroupCannotBeRaisedAlone(t *testing.T) {
	w := newCombinationWorld(t)
	ctx := context.Background()

	// Setup with four-eyes off.
	full, err := w.privileges.CreateProfile(w.ctx(w.steppedUp), privilege.Profile{Name: "full", Class: privilege.ClassFull,
		Lecture: privilege.LectureOnce})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.assign(w.steppedUp, full.ID, nil); err != nil {
		t.Fatal(err)
	}
	group, group0, userGroup := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'empty')", []any{group, w.org}},
		{"INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'granting')", []any{group0, w.org}},
		{`INSERT INTO user_group (id, organization_id, slug, name, source, authentik_pk)
			VALUES ($1, $2, 'empty', 'Empty', 'local', 'epk')`, []any{userGroup, w.org}},
	} {
		if _, err := w.super.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	scoped0, err := w.privileges.CreateAssignment(w.ctx(w.steppedUp), app.NewAssignment{ProfileID: full.ID,
		SubjectType: privilege.SubjectGlobal, DeviceGroupID: &group0})
	if err != nil {
		t.Fatal(err)
	}
	vim, err := w.privileges.CreateProfile(w.ctx(w.steppedUp), privilege.Profile{Name: "vim", Class: privilege.ClassRestricted,
		Commands: []string{"/usr/bin/vim"}, Lecture: privilege.LectureOnce})
	if err != nil {
		t.Fatal(err)
	}
	none, err := w.privileges.CreateProfile(w.ctx(w.steppedUp), privilege.Profile{Name: "none", Class: privilege.ClassNone,
		Lecture: privilege.LectureOnce})
	if err != nil {
		t.Fatal(err)
	}
	harmless := w.profile(t, "harmless", []string{"/usr/bin/systemctl restart nginx.service"})

	w.switchFourEyes(t, true)
	classFull, vimCommands := privilege.ClassFull, []string{"/usr/bin/vim"}
	cases := []struct {
		name string
		call func(context.Context) error
	}{
		{"a: Full profile to everyone scoped to the empty device group", func(ctx context.Context) error {
			_, err := w.privileges.CreateAssignment(ctx, app.NewAssignment{ProfileID: full.ID, SubjectType: privilege.SubjectGlobal,
				DeviceGroupID: &group})
			return err
		}},
		{"b: Full profile to the empty user group", func(ctx context.Context) error {
			_, err := w.privileges.CreateAssignment(ctx, app.NewAssignment{ProfileID: full.ID, SubjectType: privilege.SubjectGroup,
				SubjectID: &userGroup})
			return err
		}},
		{"c: Full assignment re-scoped to the empty device group", func(ctx context.Context) error {
			_, err := w.privileges.UpdateAssignmentScope(ctx, scoped0.ID, &group)
			return err
		}},
		{"d: vim profile to everyone scoped to the empty device group", func(ctx context.Context) error {
			_, err := w.privileges.CreateAssignment(ctx, app.NewAssignment{ProfileID: vim.ID, SubjectType: privilege.SubjectGlobal,
				DeviceGroupID: &group})
			return err
		}},
		{"e: unassigned profile raised from none to full", func(ctx context.Context) error {
			_, err := w.privileges.UpdateProfile(ctx, none.ID, app.ProfilePatch{Class: &classFull})
			return err
		}},
		{"f: unassigned restricted profile given vim", func(ctx context.Context) error {
			_, err := w.privileges.UpdateProfile(ctx, harmless, app.ProfilePatch{Commands: &vimCommands})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := w.privilegeTables(t)
			// A fresh step-up for every call, so that only the four-eyes gate can refuse it.
			admin := w.account(t, principal.RoleOrgAdmin, true)
			if err := c.call(w.ctx(admin)); !errors.Is(err, problem.ApprovalRequired) {
				t.Fatalf("err = %v, want approval_required", err)
			}
			after := w.privilegeTables(t)
			if len(after) != len(before) {
				t.Fatalf("rows %d, want %d", len(after), len(before))
			}
			for i := range before {
				if before[i] != after[i] {
					t.Fatalf("row changed:\n%s\n%s", before[i], after[i])
				}
			}
		})
	}
}
