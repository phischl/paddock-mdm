package compiler_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// managedResources are the resources of rs that render managed files and units, decoded for comparison.
func managedResources(t *testing.T, rs []bundle.Resource) map[string]any {
	t.Helper()
	out := map[string]any{}
	for _, r := range rs {
		if !strings.HasPrefix(r.ID, "file:") && !strings.HasPrefix(r.ID, "unit:") {
			continue
		}
		var spec any
		if err := json.Unmarshal(r.Spec, &spec); err != nil {
			t.Fatal(err)
		}
		out[r.ID] = map[string]any{"type": r.Type, "spec": spec}
	}
	return out
}

// jsonEqual reports whether a and b encode the same JSON value.
func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}

// TestEffectiveConfigEqualsBundle (PDK-1429): the effective configuration of a device shows exactly the managed files
// and units its bundle carries — without a managed unit refused with unit_refused, without a stored file trigger
// refused with trigger_refused and, for an old agent, without the gated file — while the warnings name what was left
// out. A refused watched unit is left out of the bundle's watch section; the view has no watch section to differ.
func TestEffectiveConfigEqualsBundle(t *testing.T) {
	w := newWorld(t)
	current := w.v2Device("{1,2}")
	old := w.v2Device("{1,2}")
	w.agentAt(current, "0.1.0-alpha.13")
	w.agentAt(old, "0.1.0-alpha.12")
	w.exec("INSERT INTO managed_unit (id, organization_id, unit, enabled, active) VALUES ($1, $2, 'display-manager.service', false, false)",
		uuid.Must(uuid.NewV7()), w.org)
	w.exec("INSERT INTO managed_unit (id, organization_id, unit, enabled, active) VALUES ($1, $2, 'nginx.service', true, true)",
		uuid.Must(uuid.NewV7()), w.org)
	for path, triggers := range map[string][]string{
		"/etc/app/a.conf": {"restart_unit:-x.service", "systemd_daemon_reload"},
		"/etc/app/b.conf": {"restart_unit:display-manager.service"},
		"/etc/app/c.conf": {},
	} {
		w.exec(`INSERT INTO managed_file (id, organization_id, path, mode, content, triggers)
			VALUES ($1, $2, $3, '0640', 'x=1', $4)`, uuid.Must(uuid.NewV7()), w.org, path, triggers)
	}
	w.exec("INSERT INTO watched_unit (organization_id, unit) VALUES ($1, '-x.service'), ($1, 'wazuh-agent.service')", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)

	ctx := context.Background()
	pool, err := db.NewOrgPool(ctx, pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	devices := app.NewDevices(nil, pool, nil)
	auditor := principal.With(ctx, principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()),
		Role: principal.RoleOrgAuditor, OrganizationID: w.org})

	for _, tc := range []struct {
		name     string
		device   uuid.UUID
		files    []string
		warnings []string
	}{
		{"current agent", current, []string{"/etc/app/a.conf", "/etc/app/b.conf", "/etc/app/c.conf"},
			[]string{compiler.WarningTriggerRefused, compiler.WarningTriggerRefused, compiler.WarningUnitRefused, compiler.WarningWatchedUnitRefused}},
		{"old agent", old, []string{"/etc/app/c.conf"},
			[]string{compiler.WarningAgentTooOld, compiler.WarningAgentTooOld, compiler.WarningUnitRefused, compiler.WarningWatchedUnitRefused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := w.fetch(tc.device)
			cfg, err := devices.EffectiveConfig(auditor, tc.device)
			if err != nil {
				t.Fatal(err)
			}
			view, sent := managedResources(t, cfg.Resources), managedResources(t, b.Resources)
			if !reflect.DeepEqual(view, sent) {
				t.Errorf("view %v\nbundle %v", view, sent)
			}
			for _, r := range cfg.Resources {
				i := slices.IndexFunc(b.Resources, func(s bundle.Resource) bool { return s.ID == r.ID })
				if i < 0 || b.Resources[i].Type != r.Type || !jsonEqual(t, b.Resources[i].Spec, r.Spec) {
					t.Errorf("view resource %s differs from the bundle", r.ID)
				}
			}
			if _, ok := view["unit:display-manager.service"]; ok {
				t.Error("refused managed unit in the view")
			}
			if _, ok := view["unit:nginx.service"]; !ok {
				t.Error("valid managed unit missing from the view")
			}
			if len(cfg.Units) != 1 || cfg.Units[0].Unit != "nginx.service" {
				t.Errorf("view units %+v", cfg.Units)
			}
			var files []string
			for _, f := range cfg.Files {
				files = append(files, f.Path)
			}
			slices.Sort(files)
			if !slices.Equal(files, tc.files) {
				t.Errorf("view files %v, want %v", files, tc.files)
			}
			if got := b.Watch; got == nil || !slices.Equal(got.Units, []string{"wazuh-agent.service"}) {
				t.Errorf("bundle watch %+v", got)
			}
			var codes []string
			for _, ws := range w.warnings(tc.device) {
				codes = append(codes, ws.code)
			}
			if !slices.Equal(codes, tc.warnings) {
				t.Errorf("warnings %v, want %v", codes, tc.warnings)
			}
		})
	}
	if spec, ok := managedResources(t, w.fetch(current).Resources)["file:/etc/app/a.conf"].(map[string]any)["spec"].(map[string]any); !ok ||
		!reflect.DeepEqual(spec["triggers"], []any{"systemd_daemon_reload"}) {
		t.Errorf("a.conf in the bundle: %+v", spec)
	}
}
