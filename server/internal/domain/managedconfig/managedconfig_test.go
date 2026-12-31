package managedconfig

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestValidateContent(t *testing.T) {
	if ValidateContent(strings.Repeat("x", MaxContentBytes)) != nil {
		t.Error("64 KiB rejected")
	}
	if !errors.Is(ValidateContent(strings.Repeat("x", MaxContentBytes+1)), ErrContentTooLarge) {
		t.Error("more than 64 KiB accepted")
	}
	if !errors.Is(ValidateContent("a\x00b"), ErrInvalidContent) || !errors.Is(ValidateContent("\xff"), ErrInvalidContent) {
		t.Error("binary content accepted")
	}
}

func TestResolve(t *testing.T) {
	g1, g2, g3 := uuid.New(), uuid.New(), uuid.New()
	id := uuid.MustParse
	files := []File{
		{ID: id("00000000-0000-0000-0000-000000000001"), Path: "/etc/a", Content: "org"},
		{ID: id("00000000-0000-0000-0000-000000000002"), GroupID: &g1, Path: "/etc/a", Content: "g1"},
		{ID: id("00000000-0000-0000-0000-000000000003"), Path: "/etc/b", Content: "org only"},
		{ID: id("00000000-0000-0000-0000-000000000005"), GroupID: &g2, Path: "/etc/c", Content: "g2"},
		{ID: id("00000000-0000-0000-0000-000000000004"), GroupID: &g1, Path: "/etc/c", Content: "g1"},
		{ID: id("00000000-0000-0000-0000-000000000006"), GroupID: &g3, Path: "/etc/d", Content: "not a member"},
	}
	units := []Unit{
		{ID: id("00000000-0000-0000-0000-000000000007"), Unit: "x.service", Enabled: true},
		{ID: id("00000000-0000-0000-0000-000000000008"), GroupID: &g2, Unit: "x.service"},
	}
	e := Resolve(files, units, []uuid.UUID{g1, g2})
	got := map[string]string{}
	for _, f := range e.Files {
		got[f.Path] = f.Content
	}
	want := map[string]string{"/etc/a": "g1", "/etc/b": "org only", "/etc/c": "g1"}
	if len(got) != len(want) {
		t.Fatalf("files %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if e.Files[0].Path != "/etc/a" || e.Files[2].Path != "/etc/c" {
		t.Errorf("files not sorted: %v", e.Files)
	}
	if len(e.Units) != 1 || e.Units[0].Enabled {
		t.Errorf("group unit should override the organization unit: %+v", e.Units)
	}
	if len(e.Conflicts) != 1 || e.Conflicts[0].Resource != "file:/etc/c" ||
		e.Conflicts[0].Winner != id("00000000-0000-0000-0000-000000000004") || len(e.Conflicts[0].Losers) != 1 {
		t.Fatalf("conflicts %+v", e.Conflicts)
	}

	none := Resolve(files, units, nil)
	if len(none.Files) != 2 || len(none.Units) != 1 || len(none.Conflicts) != 0 {
		t.Fatalf("device without groups: %+v", none)
	}
}

func TestResources(t *testing.T) {
	g := uuid.New()
	e := Resolve([]File{{ID: uuid.New(), Path: "/etc/z", Mode: "0644", Owner: "root", Group: "root", Content: "z"}},
		[]Unit{{ID: uuid.New(), GroupID: &g, Unit: "a.service", Enabled: true, Active: true}}, []uuid.UUID{g})
	rs, err := Resources(e)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range rs {
		ids = append(ids, r.ID+"="+r.Type)
	}
	if strings.Join(ids, ",") != "file:/etc/z=file,time=time,unit:a.service=systemd_unit" {
		t.Fatalf("resources %v", ids)
	}
	if !strings.Contains(string(rs[0].Spec), `"content_sha256":"594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06"`) {
		t.Fatalf("file spec %s", rs[0].Spec)
	}
}

// TestDeliverable (PDK-1429): GateFiles, RefuseTriggers and RefuseUnits run in this order, so an old agent loses a
// file with a refused trigger as too old and a current agent keeps it with its valid triggers in stored order; the
// input that every device of a compile shares stays untouched.
func TestDeliverable(t *testing.T) {
	in := Effective{
		Files: []File{
			{Path: "/etc/app/a.conf", Triggers: []string{"restart_unit:-x.service", "systemd_daemon_reload", "restart_unit:app.service"}},
			{Path: "/etc/app/b.conf", Triggers: []string{"restart_unit:display-manager.service"}},
			{Path: "/etc/app/c.conf"},
		},
		Units: []Unit{{Unit: "display-manager.service"}, {Unit: "nginx.service"}},
	}
	aTriggers := slices.Clone(in.Files[0].Triggers)

	got, o := Deliverable(in, "0.1.0-alpha.13")
	if len(got.Files) != 3 || !slices.Equal(got.Files[0].Triggers, []string{"systemd_daemon_reload", "restart_unit:app.service"}) ||
		got.Files[1].Triggers != nil || got.Files[2].Triggers != nil {
		t.Errorf("current agent files %+v", got.Files)
	}
	if len(got.Units) != 1 || got.Units[0].Unit != "nginx.service" {
		t.Errorf("current agent units %+v", got.Units)
	}
	wantRefused := []RefusedTrigger{{"/etc/app/a.conf", "restart_unit:-x.service"}, {"/etc/app/b.conf", "restart_unit:display-manager.service"}}
	if o.TooOld != nil || !slices.Equal(o.Triggers, wantRefused) || len(o.Units) != 1 || o.Units[0].Unit != "display-manager.service" {
		t.Errorf("current agent omitted %+v", o)
	}
	if !slices.Equal(in.Files[0].Triggers, aTriggers) || len(in.Files[1].Triggers) != 1 || len(in.Units) != 2 {
		t.Errorf("input changed: %+v", in)
	}

	got, o = Deliverable(in, "0.1.0-alpha.12")
	if len(got.Files) != 1 || got.Files[0].Path != "/etc/app/c.conf" || len(o.TooOld) != 2 || o.Triggers != nil || len(o.Units) != 1 {
		t.Errorf("old agent: files %+v, omitted %+v", got.Files, o)
	}
}
