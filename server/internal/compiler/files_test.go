package compiler_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// fileSpecs returns the file specs of a bundle by path.
func fileSpecs(t *testing.T, b *bundle.Bundle) map[string]bundle.FileSpec {
	t.Helper()
	out := map[string]bundle.FileSpec{}
	for _, r := range b.Resources {
		if r.Type != bundle.TypeFile {
			continue
		}
		var s bundle.FileSpec
		if err := json.Unmarshal(r.Spec, &s); err != nil {
			t.Fatal(err)
		}
		out[s.Path] = s
	}
	return out
}

// TestFileTriggerGate (PDK-1183, plan M22 decision 7): a file with triggers, with base64 content or below the CA root
// reaches an agent from 0.1.0-alpha.13 on (a development build counts as current) with content_base64 and triggers;
// an older agent gets the bundle without it and one agent_too_old warning per file, and keeps every plain file.
func TestFileTriggerGate(t *testing.T) {
	w := newWorld(t)
	current := w.v2Device("{1,2}")
	dev := w.v2Device("{1,2}")
	old := w.v2Device("{1,2}")
	w.agentAt(current, "0.1.0-alpha.13")
	w.agentAt(dev, "0.0.0-dev")
	w.agentAt(old, "0.1.0-alpha.12")
	insert := func(path, content, encoding string, triggers []string) {
		w.exec(`INSERT INTO managed_file (id, organization_id, path, mode, content, content_encoding, triggers)
			VALUES ($1, $2, $3, '0644', $4, $5, $6)`, uuid.Must(uuid.NewV7()), w.org, path, content, encoding, triggers)
	}
	insert("/etc/motd", "hello", "text", []string{})
	insert("/etc/app/app.conf", "x=1", "text", []string{"restart_unit:app.service"})
	insert("/opt/app/blob", "AAEC", "base64", []string{})
	insert("/usr/local/share/ca-certificates/paddock/corp.crt", "-----BEGIN CERTIFICATE-----", "text", []string{"update_ca_certificates"})
	w.mustCompile(statechange.ScopeOrg, w.org)

	for _, d := range []uuid.UUID{current, dev} {
		files := fileSpecs(t, w.fetch(d))
		if len(files) != 4 {
			t.Fatalf("current agent got files %v", files)
		}
		if s := files["/etc/app/app.conf"]; !slices.Equal(s.Triggers, []string{"restart_unit:app.service"}) {
			t.Errorf("triggers %+v", s)
		}
		if s := files["/opt/app/blob"]; s.ContentBase64 != "AAEC" || s.Content != "" {
			t.Errorf("base64 file %+v", s)
		}
		if len(w.warnings(d)) != 0 {
			t.Errorf("current agent has warnings %+v", w.warnings(d))
		}
	}
	files := fileSpecs(t, w.fetch(old))
	if len(files) != 1 || files["/etc/motd"].Content != "hello" {
		t.Fatalf("old agent got files %v", files)
	}
	var resources []string
	for _, s := range w.warnings(old) {
		if s.code != compiler.WarningAgentTooOld || s.params["required_version"] != "0.1.0-alpha.13" || s.assignment.Valid || s.entry.Valid {
			t.Errorf("warning %+v", s)
		}
		resources = append(resources, s.params["resource"].(string))
	}
	slices.Sort(resources)
	want := []string{"file:/etc/app/app.conf", "file:/opt/app/blob", "file:/usr/local/share/ca-certificates/paddock/corp.crt"}
	if !slices.Equal(resources, want) {
		t.Errorf("warned resources %v, want %v", resources, want)
	}

	// An agent update brings the files and clears the warnings.
	w.agentAt(old, "0.1.0-alpha.13")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if files := fileSpecs(t, w.fetch(old)); len(files) != 4 || len(w.warnings(old)) != 0 {
		t.Errorf("after the update: files %d, warnings %+v", len(files), w.warnings(old))
	}
}

// TestFileTriggerGateLongPath: the warning of a file with a path near the 1024-byte limit fits compile_warning.params.
func TestFileTriggerGateLongPath(t *testing.T) {
	w := newWorld(t)
	old := w.v2Device("{1,2}")
	w.agentAt(old, "0.1.0-alpha.12")
	path := "/opt/" + strings.Repeat("<&", 500)
	w.exec(`INSERT INTO managed_file (id, organization_id, path, mode, content, triggers)
		VALUES ($1, $2, $3, '0644', 'x', '{systemd_daemon_reload}')`, uuid.Must(uuid.NewV7()), w.org, path)
	w.mustCompile(statechange.ScopeOrg, w.org)
	ws := w.warnings(old)
	if len(ws) != 1 || !strings.HasSuffix(ws[0].params["resource"].(string), "...") {
		t.Fatalf("warnings %+v", ws)
	}
}

// TestRefusedStoredUnit (plan M22 decision 72, PDK-1377): a managed unit stored before ValidateManagedUnit refused it
// is left out of every device's bundle with one unit_refused warning naming it, for an old agent as for a current one,
// while an ordinary unit stays; once deleted, the warning clears.
func TestRefusedStoredUnit(t *testing.T) {
	w := newWorld(t)
	current := w.v2Device("{1,2}")
	old := w.v2Device("{1,2}")
	w.agentAt(current, "0.1.0-alpha.13")
	w.agentAt(old, "0.1.0-alpha.12")
	refused := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO managed_unit (id, organization_id, unit, enabled, active) VALUES ($1, $2, 'display-manager.service', false, false)", refused, w.org)
	w.exec("INSERT INTO managed_unit (id, organization_id, unit, enabled, active) VALUES ($1, $2, 'nginx.service', true, true)", uuid.Must(uuid.NewV7()), w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)

	for _, d := range []uuid.UUID{current, old} {
		ids := strings.Split(resourceIDs(w.fetch(d)), ",")
		if slices.Contains(ids, "unit:display-manager.service") || !slices.Contains(ids, "unit:nginx.service") {
			t.Errorf("bundle resources %v", ids)
		}
		ws := w.warnings(d)
		if len(ws) != 1 || ws[0].code != compiler.WarningUnitRefused || ws[0].params["unit"] != "display-manager.service" ||
			ws[0].assignment.Valid || ws[0].entry.Valid {
			t.Errorf("warnings %+v", ws)
		}
	}

	w.exec("DELETE FROM managed_unit WHERE id = $1", refused)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if ws := w.warnings(current); len(ws) != 0 {
		t.Errorf("warnings after the delete %+v", ws)
	}
}

// TestRefusedStoredTrigger (plan M22 decision 123, PDK-1408): a file trigger stored before ValidateTrigger refused it
// is left out of the file, which a current agent still gets with its remaining triggers in stored order, with one
// trigger_refused warning per left-out trigger; an old agent gets agent_too_old only. Two current devices of the same
// compile get the same triggers, so the definitions they share stay untouched; once removed, the warning clears.
func TestRefusedStoredTrigger(t *testing.T) {
	w := newWorld(t)
	current := w.v2Device("{1,2}")
	second := w.v2Device("{1,2}")
	old := w.v2Device("{1,2}")
	w.agentAt(current, "0.1.0-alpha.13")
	w.agentAt(second, "0.1.0-alpha.13")
	w.agentAt(old, "0.1.0-alpha.12")
	insert := func(path string, triggers []string) {
		w.exec(`INSERT INTO managed_file (id, organization_id, path, mode, content, triggers)
			VALUES ($1, $2, $3, '0640', 'x=1', $4)`, uuid.Must(uuid.NewV7()), w.org, path, triggers)
	}
	insert("/etc/app/a.conf", []string{"restart_unit:-x.service", "systemd_daemon_reload"})
	insert("/etc/app/b.conf", []string{"restart_unit:display-manager.service"})
	insert("/etc/app/c.conf", []string{"restart_unit:app.service"})
	w.mustCompile(statechange.ScopeOrg, w.org)

	want := map[string][]string{
		"/etc/app/a.conf": {"systemd_daemon_reload"},
		"/etc/app/b.conf": nil,
		"/etc/app/c.conf": {"restart_unit:app.service"},
	}
	for _, d := range []uuid.UUID{current, second} {
		files := fileSpecs(t, w.fetch(d))
		if len(files) != 3 {
			t.Fatalf("current agent got files %v", files)
		}
		for path, triggers := range want {
			s := files[path]
			if !slices.Equal(s.Triggers, triggers) || s.Content != "x=1" || s.Mode != "0640" {
				t.Errorf("%s: %+v, want triggers %v", path, s, triggers)
			}
		}
		var got [][2]string
		for _, ws := range w.warnings(d) {
			if ws.code != compiler.WarningTriggerRefused || ws.assignment.Valid || ws.entry.Valid {
				t.Errorf("warning %+v", ws)
				continue
			}
			got = append(got, [2]string{ws.params["resource"].(string), ws.params["trigger"].(string)})
		}
		slices.SortFunc(got, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
		wantWarnings := [][2]string{
			{"file:/etc/app/a.conf", "restart_unit:-x.service"},
			{"file:/etc/app/b.conf", "restart_unit:display-manager.service"},
		}
		if !slices.Equal(got, wantWarnings) {
			t.Errorf("trigger_refused %v, want %v", got, wantWarnings)
		}
	}

	if files := fileSpecs(t, w.fetch(old)); len(files) != 0 {
		t.Errorf("old agent got files %v", files)
	}
	ws := w.warnings(old)
	if len(ws) != 3 {
		t.Errorf("old agent warnings %+v", ws)
	}
	for _, s := range ws {
		if s.code != compiler.WarningAgentTooOld {
			t.Errorf("old agent warning %+v", s)
		}
	}

	w.exec("UPDATE managed_file SET triggers = '{systemd_daemon_reload}' WHERE path = '/etc/app/a.conf'")
	w.exec("UPDATE managed_file SET triggers = '{}' WHERE path = '/etc/app/b.conf'")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if ws := w.warnings(current); len(ws) != 0 {
		t.Errorf("warnings after the removal %+v", ws)
	}
}

// TestRefusedStoredTriggerLongValues: a trigger_refused warning with a path and a trigger far beyond their bounds fits
// compile_warning.params, both values cut.
func TestRefusedStoredTriggerLongValues(t *testing.T) {
	w := newWorld(t)
	current := w.v2Device("{1,2}")
	w.agentAt(current, "0.1.0-alpha.13")
	path := "/opt/" + strings.Repeat("<&", 500)
	trigger := "restart_unit:-" + strings.Repeat("a", 240) + ".service"
	w.exec(`INSERT INTO managed_file (id, organization_id, path, mode, content, triggers)
		VALUES ($1, $2, $3, '0644', 'x', $4)`, uuid.Must(uuid.NewV7()), w.org, path, []string{trigger})
	w.mustCompile(statechange.ScopeOrg, w.org)
	ws := w.warnings(current)
	if len(ws) != 1 || ws[0].code != compiler.WarningTriggerRefused {
		t.Fatalf("warnings %+v", ws)
	}
	resource, cut := ws[0].params["resource"].(string), ws[0].params["trigger"].(string)
	if !strings.HasSuffix(resource, "...") || len(resource) > 100 || !strings.HasSuffix(cut, "...") || len(cut) > 64 {
		t.Errorf("resource %q (%d bytes), trigger %q (%d bytes)", resource, len(resource), cut, len(cut))
	}
}

// TestRefusedStoredDisplayManagerUnits (plan M22 decision 122, PDK-1407): a stored managed unit of greetd, lxdm or xdm
// is left out of the bundle with a unit_refused warning, like the older display managers.
func TestRefusedStoredDisplayManagerUnits(t *testing.T) {
	for _, unit := range []string{"greetd.service", "lxdm.service", "xdm.service"} {
		t.Run(unit, func(t *testing.T) {
			w := newWorld(t)
			d := w.v2Device("{1,2}")
			w.agentAt(d, "0.1.0-alpha.13")
			w.exec("INSERT INTO managed_unit (id, organization_id, unit, enabled, active) VALUES ($1, $2, $3, false, false)", uuid.Must(uuid.NewV7()), w.org, unit)
			w.mustCompile(statechange.ScopeOrg, w.org)
			if ids := strings.Split(resourceIDs(w.fetch(d)), ","); slices.Contains(ids, "unit:"+unit) {
				t.Errorf("bundle resources %v", ids)
			}
			ws := w.warnings(d)
			if len(ws) != 1 || ws[0].code != compiler.WarningUnitRefused || ws[0].params["unit"] != unit {
				t.Errorf("warnings %+v", ws)
			}
		})
	}
}
