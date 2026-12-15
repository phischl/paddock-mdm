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
