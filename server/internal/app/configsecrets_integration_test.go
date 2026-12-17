package app_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// configMarker is a value no other row of the database holds, so finding it anywhere is a leak.
const configMarker = "cfg-marker-7a1d0f93c2"

type configSecretWorld struct {
	harness
	s    *app.ConfigSecrets
	keys *fakeKeys
}

func newConfigSecretWorld(t *testing.T) configSecretWorld {
	t.Helper()
	h := newHarness(t)
	keys := &fakeKeys{}
	return configSecretWorld{harness: h, keys: keys, s: app.NewConfigSecrets(h.runner, h.orgPool, keys)}
}

func (w configSecretWorld) column(t *testing.T, id uuid.UUID) (string, int64) {
	t.Helper()
	var ct string
	var version int64
	if err := w.super.QueryRow(context.Background(), "SELECT ciphertext, version FROM config_secret WHERE id = $1", id).Scan(&ct, &version); err != nil {
		t.Fatal(err)
	}
	return ct, version
}

// stateChanges counts the organization's queued recompiles of the whole organization.
func (w configSecretWorld) stateChanges(t *testing.T) int {
	t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(),
		"SELECT count(*) FROM outbox WHERE subject = $1 AND payload->>'scope' = 'org'", "state."+w.org.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// leaks fails when the marker appears in any action, outbox or change-set row of the organization.
func (w configSecretWorld) leaks(t *testing.T) {
	t.Helper()
	for _, query := range []string{
		"SELECT coalesce(string_agg(params::text, ''), '') FROM action WHERE organization_id = $1",
		"SELECT coalesce(string_agg(payload::text, ''), '') FROM outbox WHERE organization_id = $1",
		"SELECT coalesce(string_agg(c::text, ''), '') FROM change_set c WHERE organization_id = $1",
	} {
		var all string
		if err := w.super.QueryRow(context.Background(), query, w.org).Scan(&all); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		if strings.Contains(all, configMarker) {
			t.Fatalf("the value leaked: %s", query)
		}
	}
}

// TestConfigSecretsWriteOnly is plan M22 decision 20: an administrator with a step-up stores a value only as Transit
// ciphertext under the organization and the secret's ID, reads never return it, a replacement raises the version, and
// audit params carry name and version only.
func TestConfigSecretsWriteOnly(t *testing.T) {
	w := newConfigSecretWorld(t)
	admin := stepped(w.org, principal.RoleOrgAdmin)
	s, err := w.s.Create(admin, "office-wifi", []byte(configMarker))
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "office-wifi" || s.Version != 1 {
		t.Fatalf("created %+v", s)
	}
	ct, _ := w.column(t, s.ID)
	if !strings.HasPrefix(ct, "vault:v1:") || strings.Contains(ct, configMarker) {
		t.Fatalf("stored column %q", ct)
	}
	if want := "encrypt config-secrets config_secret:" + s.ID.String(); len(w.keys.calls) != 1 || w.keys.calls[0] != want {
		t.Fatalf("Transit calls %v, want %q", w.keys.calls, want)
	}
	if got, err := w.s.Get(admin, s.ID); err != nil || got != s {
		t.Fatalf("get %+v, %v", got, err)
	}
	list, err := w.s.List(admin, app.ListPage{Sort: "name", Limit: 25})
	if err != nil || list.Count != 1 || list.Items[0].ID != s.ID {
		t.Fatalf("list %+v, %v", list, err)
	}

	rotated, err := w.s.Rotate(admin, s.ID, []byte(configMarker+"-2"))
	if err != nil || rotated.Version != 2 {
		t.Fatalf("rotate %+v, %v", rotated, err)
	}
	if ct2, v := w.column(t, s.ID); ct2 == ct || v != 2 {
		t.Fatalf("after rotation: %q v%d", ct2, v)
	}
	for code, version := range map[audit.Code]float64{audit.CodeConfigSecretCreated: 1, audit.CodeConfigSecretRotated: 2} {
		evs := w.events(t, w.org, code)
		if len(evs) != 1 || evs[0].Params["name"] != "office-wifi" || evs[0].Params["version"] != version || len(evs[0].Params) != 2 {
			t.Fatalf("%s events %+v", code, evs)
		}
	}
	// Create queues no recompile (nothing names a new secret); a replacement recompiles the organization, so a device
	// that holds its bundle for the secret is compiled again (decisions-alpha13 §M22).
	if n := w.stateChanges(t); n != 1 {
		t.Fatalf("state changes after create and rotate: %d, want 1", n)
	}

	// The api role has no grant on device_sealed_secret; the foreign key's cascade still removes the sealed values.
	dev := w.device(t, w.org, "sealed-host")
	if _, err := w.super.Exec(context.Background(), `INSERT INTO device_sealed_secret (device_id, secret_id, organization_id,
		secret_version, device_key_sha256, enc, ciphertext) VALUES ($1, $2, $3, 2, repeat('a', 64), '\x01', '\x02')`,
		dev, s.ID, w.org); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Delete(admin, s.ID); err != nil {
		t.Fatal(err)
	}
	if n := w.stateChanges(t); n != 2 {
		t.Fatalf("state changes after the delete: %d, want 2", n)
	}
	var sealed int
	if err := w.super.QueryRow(context.Background(), "SELECT count(*) FROM device_sealed_secret WHERE secret_id = $1", s.ID).Scan(&sealed); err != nil || sealed != 0 {
		t.Fatalf("sealed rows after the delete: %d, %v", sealed, err)
	}
	if _, err := w.s.Get(admin, s.ID); !errors.Is(err, problem.NotFound) {
		t.Fatalf("get after delete: %v", err)
	}
	if evs := w.events(t, w.org, audit.CodeConfigSecretDeleted); len(evs) != 1 || evs[0].Params["version"] != float64(2) {
		t.Fatalf("delete events %+v", evs)
	}
	w.leaks(t)
}

// TestConfigSecretsRules: only an organization administrator with a fresh step-up writes; bounds and names are
// checked without naming the value; another organization's secret is not_found for every operation.
func TestConfigSecretsRules(t *testing.T) {
	w := newConfigSecretWorld(t)
	admin := stepped(w.org, principal.RoleOrgAdmin)
	s, err := w.s.Create(admin, "vpn-psk", []byte(configMarker))
	if err != nil {
		t.Fatal(err)
	}
	denied := map[string]context.Context{
		"no step-up": w.admin(principal.RoleOrgAdmin),
		"operator":   stepped(w.org, principal.RoleOrgOperator),
		"auditor":    stepped(w.org, principal.RoleOrgAuditor),
	}
	for name, ctx := range denied {
		if _, err := w.s.Create(ctx, "other-"+strings.ReplaceAll(name, " ", "-"), []byte("x")); err == nil {
			t.Errorf("%s created a secret", name)
		}
		if _, err := w.s.Rotate(ctx, s.ID, []byte("x")); err == nil {
			t.Errorf("%s replaced a value", name)
		}
		if err := w.s.Delete(ctx, s.ID); err == nil {
			t.Errorf("%s deleted a secret", name)
		}
	}
	if _, err := w.s.Create(w.admin(principal.RoleOrgAdmin), "x", []byte("x")); !errors.Is(err, problem.StepUpRequired) {
		t.Errorf("without step-up: %v", err)
	}
	for name, ctx := range map[string]context.Context{"operator": stepped(w.org, principal.RoleOrgOperator), "auditor": stepped(w.org, principal.RoleOrgAuditor)} {
		if _, err := w.s.Get(ctx, s.ID); err == nil {
			t.Errorf("%s read a secret", name)
		}
	}

	invalid := map[string]struct {
		name  string
		value []byte
	}{
		"empty value":    {"ok-name", nil},
		"value too long": {"ok-name", bytes.Repeat([]byte{'a'}, app.MaxConfigSecretValue+1)},
		"upper case":     {"Office", []byte("x")},
		"leading hyphen": {"-office", []byte("x")},
		"too long name":  {strings.Repeat("a", 64), []byte("x")},
	}
	for name, tc := range invalid {
		_, err := w.s.Create(admin, tc.name, tc.value)
		var p *problem.Error
		if !errors.As(err, &p) || p.Code != problem.InvalidRequest.Code || strings.Contains(p.Detail, string(tc.value)) && len(tc.value) > 1 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A value pasted into the name field: refused, and neither the name nor the target display records it.
	pasted := "Pasted-" + configMarker + strings.Repeat("-x", 40)
	if _, err := w.s.Create(admin, pasted, []byte("x")); !errors.Is(err, problem.InvalidRequest) {
		t.Errorf("pasted name: %v", err)
	}
	for _, ev := range w.events(t, w.org, audit.CodeConfigSecretCreated) {
		if ev.Outcome == audit.OutcomeFailure && (ev.Params["name"] != nil || ev.Target != nil && ev.Target.Display != "") {
			t.Errorf("a refused name was recorded: params %v, target %+v", ev.Params, ev.Target)
		}
	}
	if _, err := w.s.Create(admin, "max", bytes.Repeat([]byte{'a'}, app.MaxConfigSecretValue)); err != nil {
		t.Errorf("4096 bytes: %v", err)
	}
	if _, err := w.s.Create(admin, "vpn-psk", []byte("x")); !errors.Is(err, problem.NameTaken) {
		t.Errorf("duplicate name: %v", err)
	}
	if _, err := w.s.Rotate(admin, s.ID, nil); !errors.Is(err, problem.InvalidRequest) {
		t.Errorf("rotation to an empty value: %v", err)
	}

	other := w.otherOrg(t)
	foreign := stepped(other, principal.RoleOrgAdmin)
	if _, err := w.s.Get(foreign, s.ID); !errors.Is(err, problem.NotFound) {
		t.Errorf("get across organizations: %v", err)
	}
	if _, err := w.s.Rotate(foreign, s.ID, []byte("x")); !errors.Is(err, problem.NotFound) {
		t.Errorf("rotate across organizations: %v", err)
	}
	if err := w.s.Delete(foreign, s.ID); !errors.Is(err, problem.NotFound) {
		t.Errorf("delete across organizations: %v", err)
	}
	if l, err := w.s.List(foreign, app.ListPage{Sort: "name", Limit: 25}); err != nil || l.Count != 0 {
		t.Errorf("list of the other organization: %+v %v", l, err)
	}
	// The other organization may use the same name.
	if _, err := w.s.Create(foreign, "vpn-psk", []byte("x")); err != nil {
		t.Errorf("same name in another organization: %v", err)
	}
	if _, v := w.column(t, s.ID); v != 1 {
		t.Fatalf("a refused write changed the secret: version %d", v)
	}
	w.leaks(t)
}

// publish records that a device of org, named hostname, published a resource naming the secrets ids (plan M22
// decision 89), and returns the device.
func (w configSecretWorld) publish(t *testing.T, org uuid.UUID, hostname string, ids ...uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	dev := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, 'active')",
		dev, org, hostname); err != nil {
		t.Fatal(err)
	}
	if _, err := w.super.Exec(ctx, `INSERT INTO device_published_secret_use (organization_id, device_id, resource_id, spec, secret_ids)
		VALUES ($1, $2, 'network:wifi:office', '{}', $3)`, org, dev, ids); err != nil {
		t.Fatal(err)
	}
	return dev
}

// TestConfigSecretsDeletePublished is plan M22 decision 89a with the main addendum of 2026-12-15: a secret a device's
// published bundle still names is not deleted. The 409 in_use counts the devices, names the first, gives the device
// list filter that lists them all and the way out; replacing the value stays allowed, and the delete succeeds once the
// devices were compiled without it. Another organization's rows never block, and another organization's secret is
// not_found.
func TestConfigSecretsDeletePublished(t *testing.T) {
	w := newConfigSecretWorld(t)
	admin := stepped(w.org, principal.RoleOrgAdmin)
	s, err := w.s.Create(admin, "office-wifi", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	var devs []uuid.UUID
	for _, h := range []string{"pub-f", "pub-e", "pub-d", "pub-c", "pub-b", "pub-a"} {
		devs = append(devs, w.publish(t, w.org, h, s.ID))
	}
	err = w.s.Delete(admin, s.ID)
	var p *problem.Error
	if !errors.As(err, &p) || p.Code != "in_use" {
		t.Fatalf("delete of a published secret: %v", err)
	}
	for _, want := range []string{"6 devices", "pub-a, pub-b, pub-c, pub-d, pub-e and 1 more",
		"/api/v1/devices?config_secret_id=" + s.ID.String(), "secrets_carried", "encryption key", "audience"} {
		if !strings.Contains(p.Detail, want) {
			t.Errorf("the detail does not say %q: %s", want, p.Detail)
		}
	}
	listed, err := app.NewDevices(w.runner, w.orgPool, nil).List(stepped(w.org, principal.RoleOrgAuditor),
		app.DeviceQuery{Page: app.ListPage{Sort: "hostname", Limit: 25}, ConfigSecretID: &s.ID})
	if err != nil || listed.Count != 6 || listed.Items[0].Device.Hostname != "pub-a" {
		t.Fatalf("the device list filter: %d devices, %v", listed.Count, err)
	}
	if _, err := w.s.Rotate(admin, s.ID, []byte("y")); err != nil {
		t.Fatalf("a replacement was refused: %v", err)
	}

	// The devices were compiled without the secret: their copies no longer name it.
	if _, err := w.super.Exec(context.Background(), "DELETE FROM device_published_secret_use WHERE device_id = ANY($1)", devs); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Delete(admin, s.ID); err != nil {
		t.Fatalf("delete after the recompile: %v", err)
	}

	// Another organization's copy naming this organization's secret ID never blocks, and a filter by it lists nothing
	// of the other organization.
	other := w.otherOrg(t)
	mine, err := w.s.Create(admin, "guest-wifi", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	w.publish(t, other, "foreign-host", mine.ID)
	listed, err = app.NewDevices(w.runner, w.orgPool, nil).List(stepped(w.org, principal.RoleOrgAuditor),
		app.DeviceQuery{Page: app.ListPage{Sort: "hostname", Limit: 25}, ConfigSecretID: &mine.ID})
	if err != nil || listed.Count != 0 {
		t.Fatalf("the filter crossed organizations: %d devices, %v", listed.Count, err)
	}
	if err := w.s.Delete(admin, mine.ID); err != nil {
		t.Fatalf("another organization's copy blocked the delete: %v", err)
	}
	// The other organization's published secret is not_found here, not in_use.
	foreign := stepped(other, principal.RoleOrgAdmin)
	theirs, err := w.s.Create(foreign, "their-wifi", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	w.publish(t, other, "their-host", theirs.ID)
	if err := w.s.Delete(admin, theirs.ID); !errors.Is(err, problem.NotFound) {
		t.Fatalf("delete of another organization's published secret: %v", err)
	}
	if err := w.s.Delete(foreign, theirs.ID); !errors.Is(err, problem.InUse) {
		t.Fatalf("the other organization's own delete: %v", err)
	}
}

// TestConfigSecretsDeleteWaitsForPublish (PDK-1186 review 4): a compile that is committing a bundle with the secret
// holds its shared lock (LockConfigSecretsForPublish); the deletion waits for that commit and then refuses with
// in_use, because it sees the bundle's copy.
func TestConfigSecretsDeleteWaitsForPublish(t *testing.T) {
	ctx := context.Background()
	w := newConfigSecretWorld(t)
	admin := stepped(w.org, principal.RoleOrgAdmin)
	s, err := w.s.Create(admin, "office-wifi", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := w.super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended('config_secret:' || CAST($1::uuid AS text), 0))", s.ID); err != nil {
		t.Fatal(err)
	}
	dev := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'committing', 'active')",
		dev, w.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_published_secret_use (organization_id, device_id, resource_id, spec, secret_ids)
		VALUES ($1, $2, 'network:wifi:office', '{}', $3)`, w.org, dev, []uuid.UUID{s.ID}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.s.Delete(admin, s.ID) }()
	select {
	case err := <-done:
		t.Fatalf("the deletion did not wait for the publishing compile: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, problem.InUse) {
		t.Fatalf("the deletion after the publish: %v", err)
	}
}

// TestConfigSecretsDeleteIgnoresRetiredDevices (PDK-1422): a retired or rejected device is never compiled again and
// cannot release its copy, so it neither blocks the delete nor appears in the 409 count and the device list filter; a
// quarantined device can come back and keeps blocking.
func TestConfigSecretsDeleteIgnoresRetiredDevices(t *testing.T) {
	ctx := context.Background()
	w := newConfigSecretWorld(t)
	admin := stepped(w.org, principal.RoleOrgAdmin)
	s, err := w.s.Create(admin, "office-wifi", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	retired := w.publish(t, w.org, "gone-a", s.ID)
	rejected := w.publish(t, w.org, "gone-b", s.ID)
	quarantined := w.publish(t, w.org, "held", s.ID)
	for id, state := range map[uuid.UUID]string{retired: "retired", rejected: "rejected", quarantined: "quarantined"} {
		if _, err := w.super.Exec(ctx, "UPDATE device SET state = $2 WHERE id = $1", id, state); err != nil {
			t.Fatal(err)
		}
	}
	err = w.s.Delete(admin, s.ID)
	var p *problem.Error
	if !errors.As(err, &p) || p.Code != "in_use" || !strings.Contains(p.Detail, "1 devices (held)") {
		t.Fatalf("a quarantined device must block and be the only one counted: %v", err)
	}
	listed, err := app.NewDevices(w.runner, w.orgPool, nil).List(stepped(w.org, principal.RoleOrgAuditor),
		app.DeviceQuery{Page: app.ListPage{Sort: "hostname", Limit: 25}, ConfigSecretID: &s.ID})
	if err != nil || listed.Count != 1 || listed.Items[0].Device.Hostname != "held" {
		t.Fatalf("the device list filter: %d devices, %v", listed.Count, err)
	}
	if _, err := w.super.Exec(ctx, "UPDATE device SET state = 'retired' WHERE id = $1", quarantined); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Delete(admin, s.ID); err != nil {
		t.Fatalf("delete with only retired devices left: %v", err)
	}
}
