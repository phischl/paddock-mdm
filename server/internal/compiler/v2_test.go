package compiler_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/escrow"
	"github.com/phischl/paddock-mdm/pkg/sudoers"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/agentrelease"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
)

// v2Device is an active device whose agent reports schema_versions.
func (w *world) v2Device(versions string, groups ...uuid.UUID) uuid.UUID {
	w.t.Helper()
	d := w.device("active", groups...)
	w.exec("INSERT INTO device_status (device_id, organization_id, schema_versions) VALUES ($1, $2, $3::int[])", d, w.org, versions)
	return d
}

func (w *world) user(name string, locked bool) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO app_user (id, organization_id, authentik_pk, username, source, locked) VALUES ($1, $2, $3, $4, 'local', $5)",
		id, w.org, "pk-"+id.String(), name+"-"+id.String()[24:]+"@c.test", locked)
	return id
}

func (w *world) username(id uuid.UUID) string {
	w.t.Helper()
	var s string
	if err := w.super.QueryRow(context.Background(), "SELECT username FROM app_user WHERE id = $1", id).Scan(&s); err != nil {
		w.t.Fatal(err)
	}
	return s
}

func spec[T any](t *testing.T, b *bundle.Bundle, id string) T {
	t.Helper()
	var out T
	for _, r := range b.Resources {
		if r.ID == id {
			if err := json.Unmarshal(r.Spec, &out); err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	t.Fatalf("resource %s missing: %s", id, resourceIDs(b))
	return out
}

func TestSchemaNegotiation(t *testing.T) {
	w := newWorld(t)
	w.exec("UPDATE organization SET domains = '{c.test}' WHERE id = $1", w.org)
	v1, v2 := w.v2Device("{1}"), w.v2Device("{1,2}")
	old := w.device("active") // never checked in
	w.mustCompile(statechange.ScopeOrg, w.org)
	for _, d := range []uuid.UUID{v1, old} {
		if b := w.fetch(d); b.SchemaVersion != bundle.SchemaVersion || resourceIDs(b) != "time" || b.Keys != nil || b.Revocation != nil {
			t.Fatalf("v1 device got schema %d with %s, keys %+v, revocation %+v", b.SchemaVersion, resourceIDs(b), b.Keys, b.Revocation)
		}
	}
	b := w.fetch(v2)
	if b.SchemaVersion != bundle.SchemaVersion2 || resourceIDs(b) != "login,sudo,time" {
		t.Fatalf("v2 device got schema %d with %s", b.SchemaVersion, resourceIDs(b))
	}
	// Plan M4a decision 5: v2 bundles carry every version of command-signing.
	if b.Keys == nil || len(b.Keys.CommandSigning) != 1 || b.Keys.CommandSigning[0].KeyID != "command-signing:v1" ||
		len(b.Keys.CommandSigning[0].PublicKey) != 44 || b.Keys.EscrowWrap == nil || b.Keys.EscrowWrap.KeyID != "escrow-wrap:v1" {
		t.Fatalf("keys %+v", b.Keys)
	}
	if _, err := escrow.ParsePublicKey(b.Keys.EscrowWrap.PublicKeyPEM); err != nil {
		t.Fatalf("escrow-wrap key: %v", err)
	}
	// Plan M4c decisions 14 and 15: the time-ticket keys, and the dead man's switch, off with the defaults.
	if len(b.Keys.TimeTicket) != 1 || b.Keys.TimeTicket[0].KeyID != "time-ticket:v1" || b.DMS == nil || b.DMS.Enabled ||
		b.DMS.PeriodDays != 30 || !slices.Equal(b.DMS.WarnDays, []int{3, 1}) {
		t.Fatalf("time-ticket keys %+v, dms %+v", b.Keys.TimeTicket, b.DMS)
	}
	// Plan M4c decisions 1 and 3: the revocation section carries the flag (off by default) and revocation-signing.
	if r := b.Revocation; r == nil || r.Enabled || len(r.Keys) != 1 || r.Keys[0].KeyID != "revocation-signing:v1" || len(r.Keys[0].PublicKey) != 44 {
		t.Fatalf("revocation %+v", b.Revocation)
	}
	login := spec[bundle.LoginSpec](t, b, "login")
	slug := "c" + w.org.String()[24:]
	if login.Provider != "himmelblau" || login.Himmelblau.AppID != "paddock-device-"+slug || login.Himmelblau.Domain != "c.test" ||
		login.Himmelblau.OIDCIssuerURL != "https://auth.test/application/o/paddock-device-"+slug+"/" ||
		!slices.Equal(login.Himmelblau.PamAllowGroups, []string{"paddock." + slug}) || !login.Himmelblau.EnableHello ||
		login.Himmelblau.HelloPinMinLength != 6 || login.Himmelblau.PackageVersion != "4.0.4" || login.Suspended || login.SessionAction != "lock_screen" {
		t.Fatalf("login %+v", login)
	}
	sudo := spec[bundle.SudoSpec](t, b, "sudo")
	if !slices.Equal(sudo.PrivilegedGroups, []string{"sudo", "admin", "wheel"}) || !slices.Equal(sudo.SudoersDAllowlist, []string{"README"}) ||
		sudo.LectureText == "" || len(sudo.Entries) != 0 {
		t.Fatalf("sudo %+v", sudo)
	}
	// Plan M4a decision 14: the managed local administrator, a break-glass account in both resources.
	if login.LocalAdmin == nil || *login.LocalAdmin != (bundle.LocalAdminSpec{Username: "paddock-admin", RotationDays: 30}) ||
		!slices.Equal(login.BreakGlassAccounts, []string{"paddock-admin"}) || !slices.Equal(sudo.BreakGlassAccounts, []string{"paddock-admin"}) ||
		!strings.HasPrefix(login.Notice, "This device is managed by your organization.") {
		t.Fatalf("local admin %+v, break-glass %v / %v", login.LocalAdmin, login.BreakGlassAccounts, sudo.BreakGlassAccounts)
	}
	// An organization without a primary domain gets no login resource.
	w.exec("UPDATE organization SET domains = '{}' WHERE id = $1", w.org)
	w.mustCompile(statechange.ScopeDevice, v2)
	if ids := resourceIDs(w.fetch(v2)); ids != "sudo,time" {
		t.Fatalf("without domain: %s", ids)
	}
}

func TestLockSuspensionAndSudoEntries(t *testing.T) {
	w := newWorld(t)
	w.exec("UPDATE organization SET domains = '{c.test}' WHERE id = $1", w.org)
	dev := w.v2Device("{1,2}", w.g1)
	elsewhere := w.v2Device("{1,2}")
	dave, erin := w.user("dave", false), w.user("erin", false)
	profile := uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO permission_profile (id, organization_id, name, class, commands, require_password, timestamp_timeout_min, lecture)
		VALUES ($1, $2, 'nginx', 'restricted', '{"/usr/bin/systemctl restart nginx.service"}', true, 5, 'always')`, profile, w.org)
	w.exec("INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id, device_group_id) VALUES ($1, $2, $3, 'user', $4, $5)",
		uuid.Must(uuid.NewV7()), w.org, profile, dave, w.g1)
	// dave may log in on dev directly; erin logged in on elsewhere earlier (cached credentials).
	w.exec("INSERT INTO device_login_assignment (organization_id, device_id, subject_type, subject_id) VALUES ($1, $2, 'user', $3)", w.org, dev, dave)
	w.exec("INSERT INTO device_user_seen (organization_id, device_id, username, last_seen_at) VALUES ($1, $2, $3, now())", w.org, elsewhere, w.username(erin))
	w.mustCompile(statechange.ScopeOrg, w.org)

	b := w.fetch(dev)
	slug := "c" + w.org.String()[24:]
	if got := spec[bundle.LoginSpec](t, b, "login").Himmelblau.PamAllowGroups; !slices.Equal(got, []string{"paddock." + slug + ".d." + dev.String()}) {
		t.Fatalf("allow list with a direct user: %v", got)
	}
	entries := spec[bundle.SudoSpec](t, b, "sudo").Entries
	if len(entries) != 1 || entries[0].Username != w.username(dave) || entries[0].Class != sudoers.ClassRestricted ||
		entries[0].Lecture != "always" || len(entries[0].ProfileDigest) != 64 {
		t.Fatalf("sudo entries %+v", entries)
	}
	if w.validator.checked.Load() == 0 {
		t.Fatal("the sudo entry was not validated")
	}
	// The device-group-scoped assignment does not apply elsewhere (every user may log in there).
	if e := spec[bundle.SudoSpec](t, w.fetch(elsewhere), "sudo").Entries; len(e) != 0 {
		t.Fatalf("entries elsewhere %+v", e)
	}

	// Locking erin (scope user) recompiles exactly the devices where erin is affected: elsewhere (seen there and
	// allowed by the empty assignment), not dev (only dave may log in there).
	devBefore, elseBefore := w.version(dev), w.version(elsewhere)
	w.exec("UPDATE app_user SET locked = true WHERE id = $1", erin)
	w.mustCompile(statechange.ScopeUser, erin)
	if w.version(dev) != devBefore || w.version(elsewhere) != elseBefore+1 {
		t.Fatalf("versions after the lock: dev %d→%d, elsewhere %d→%d", devBefore, w.version(dev), elseBefore, w.version(elsewhere))
	}
	if got := spec[bundle.LoginSpec](t, w.fetch(elsewhere), "login").LockedUsers; !slices.Equal(got, []string{w.username(erin)}) {
		t.Fatalf("locked users %v", got)
	}

	// Suspension: the allow list is present and empty.
	w.exec("UPDATE device SET logins_suspended = true WHERE id = $1", dev)
	w.mustCompile(statechange.ScopeDevice, dev)
	login := spec[bundle.LoginSpec](t, w.fetch(dev), "login")
	if !login.Suspended || login.Himmelblau.PamAllowGroups == nil || len(login.Himmelblau.PamAllowGroups) != 0 {
		t.Fatalf("suspended login %+v", login)
	}
}

func TestRenderFailureBlocksTheBundle(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1,2}")
	dave := w.user("dave", false)
	profile := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO permission_profile (id, organization_id, name, class) VALUES ($1, $2, 'root', 'full')", profile, w.org)
	w.mustCompile(statechange.ScopeDevice, dev)
	before := w.version(dev)

	w.validator.reject = "NOPASSWD"
	w.exec("UPDATE permission_profile SET require_password = false WHERE id = $1", profile)
	w.exec("INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id) VALUES ($1, $2, $3, 'user', $4)",
		uuid.Must(uuid.NewV7()), w.org, profile, dave)
	w.mustCompile(statechange.ScopeDevice, dev)
	if w.version(dev) != before {
		t.Fatal("a bundle with an invalid sudo entry was published")
	}
	var events int
	_ = w.super.QueryRow(context.Background(), `SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'device.bundle_render_failed'
		AND outcome = 'failure' AND error_code = 'render_failed' AND target->>'id' = $2 AND params->>'username' = $3`,
		w.org, dev.String(), w.username(dave)).Scan(&events)
	if events != 1 {
		t.Fatalf("%d render failure events, want 1", events)
	}
	w.validator.reject = ""
	w.mustCompile(statechange.ScopeDevice, dev)
	if w.version(dev) != before+1 {
		t.Fatal("bundle not published after the entry became valid")
	}
}

// TestInvalidCommandOmitsTheEntry: a profile stored before the command check was tightened (plan M3.1 decision 1)
// does not block the bundle; the entries it contributes to are omitted, recorded once per bundle version.
func TestInvalidCommandOmitsTheEntry(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1,2}")
	dave, erin := w.user("dave", false), w.user("erin", false)
	legacy, nginx := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO permission_profile (id, organization_id, name, class, commands)
		VALUES ($1, $2, 'legacy', 'restricted', '{"/usr/bin/systemctl ^.*$"}')`, legacy, w.org)
	w.exec(`INSERT INTO permission_profile (id, organization_id, name, class, commands)
		VALUES ($1, $2, 'nginx', 'restricted', '{"/usr/bin/systemctl restart nginx.service"}')`, nginx, w.org)
	for _, a := range []struct{ profile, user uuid.UUID }{{legacy, dave}, {nginx, dave}, {nginx, erin}} {
		w.exec("INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id) VALUES ($1, $2, $3, 'user', $4)",
			uuid.Must(uuid.NewV7()), w.org, a.profile, a.user)
	}
	events := func() (n int, reason string) {
		t.Helper()
		err := w.super.QueryRow(context.Background(), `SELECT count(*), coalesce(max(params->>'reason'), '') FROM action
			WHERE organization_id = $1 AND code = 'device.bundle_entry_omitted' AND outcome = 'success'
			AND target->>'id' = $2 AND params->>'username' = $3`, w.org, dev.String(), w.username(dave)).Scan(&n, &reason)
		if err != nil {
			t.Fatal(err)
		}
		return n, reason
	}

	w.mustCompile(statechange.ScopeDevice, dev)
	entries := spec[bundle.SudoSpec](t, w.fetch(dev), "sudo").Entries
	if len(entries) != 1 || entries[0].Username != w.username(erin) {
		t.Fatalf("sudo entries %+v, want only erin's", entries)
	}
	n, reason := events()
	if n != 1 || !strings.Contains(reason, `"/usr/bin/systemctl ^.*$" of profile legacy`) || !strings.Contains(reason, "'^'") {
		t.Fatalf("%d omission events, reason %q", n, reason)
	}
	// An unchanged bundle records nothing again; the next bundle version records the omission once more.
	w.mustCompile(statechange.ScopeDevice, dev)
	if n, _ := events(); n != 1 {
		t.Fatalf("%d omission events after an unchanged compile", n)
	}
	before := w.version(dev)
	w.exec("UPDATE permission_profile SET timestamp_timeout_min = 1 WHERE id = $1", nginx)
	w.mustCompile(statechange.ScopeDevice, dev)
	if n, _ := events(); w.version(dev) != before+1 || n != 2 {
		t.Fatalf("version %d→%d, %d omission events", before, w.version(dev), n)
	}
	// Fixing the profile restores dave's entry.
	w.exec(`UPDATE permission_profile SET commands = '{"/usr/bin/systemctl status nginx.service"}' WHERE id = $1`, legacy)
	w.mustCompile(statechange.ScopeDevice, dev)
	if entries := spec[bundle.SudoSpec](t, w.fetch(dev), "sudo").Entries; len(entries) != 2 {
		t.Fatalf("sudo entries after the fix %+v", entries)
	}
	if n, _ := events(); n != 2 {
		t.Fatalf("%d omission events after the fix", n)
	}
}

// TestOptionLikeUsernameOmitsTheEntry: a synced user whose name starts with '-' (plan M4a step 0a) gets no sudo entry
// and does not block the bundle.
func TestOptionLikeUsernameOmitsTheEntry(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1,2}")
	dave := w.user("dave", false)
	bad := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO app_user (id, organization_id, authentik_pk, username, source) VALUES ($1, $2, $3, '-x@acme.test', 'synced')",
		bad, w.org, "pk-"+bad.String())
	profile := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO permission_profile (id, organization_id, name, class) VALUES ($1, $2, 'root', 'full')", profile, w.org)
	w.exec("INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id) VALUES ($1, $2, $3, 'global', NULL)",
		uuid.Must(uuid.NewV7()), w.org, profile)
	w.mustCompile(statechange.ScopeDevice, dev)
	entries := spec[bundle.SudoSpec](t, w.fetch(dev), "sudo").Entries
	if len(entries) != 1 || entries[0].Username != w.username(dave) {
		t.Fatalf("sudo entries %+v, want only dave's", entries)
	}
	var n int
	_ = w.super.QueryRow(context.Background(), `SELECT count(*) FROM action WHERE organization_id = $1
		AND code = 'device.bundle_entry_omitted' AND params->>'username' = '-x@acme.test'`, w.org).Scan(&n)
	if n != 1 {
		t.Fatalf("%d omission events, want 1", n)
	}
}

// TestReconcileRecompilesOutdatedSchemas: an agent that starts reporting schema 2 gets a v2 bundle from the reconcile
// loop, without any other change.
func TestReconcileRecompilesOutdatedSchemas(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1}")
	w.mustCompile(statechange.ScopeDevice, dev)
	if b := w.fetch(dev); b.SchemaVersion != 1 {
		t.Fatalf("schema %d", b.SchemaVersion)
	}
	w.exec("UPDATE device_status SET schema_versions = '{1,2}' WHERE device_id = $1", dev)
	if err := w.comp.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b := w.fetch(dev); b.SchemaVersion != bundle.SchemaVersion2 {
		t.Fatalf("after the reconcile: schema %d", b.SchemaVersion)
	}
}

// TestReconcileDeliversRotatedKeys (plan M4a decision 5): after command-signing is rotated, the reconcile loop
// recompiles the organization and v2 bundles list both versions; without a change a reconcile keeps the version.
func TestReconcileDeliversRotatedKeys(t *testing.T) {
	w := newWorldWith(t, nil, true)
	dev := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeDevice, dev)
	ctx := context.Background()
	for range 2 { // the first round after start recompiles content-equal bundles: no new version
		if err := w.comp.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	before := w.version(dev)
	if _, err := w.bao.Root.Logical().Write("transit/keys/command-signing/rotate", nil); err != nil {
		t.Fatal(err)
	}
	if err := w.comp.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	b := w.fetch(dev)
	if b.BundleVersion != before+1 || len(b.Keys.CommandSigning) != 2 || b.Keys.CommandSigning[1].KeyID != "command-signing:v2" {
		t.Fatalf("version %d→%d, keys %+v", before, b.BundleVersion, b.Keys)
	}
}

// TestReconcileDeliversRevocationFlag (plan M4c decision 1, gate R5): a compiler restarted with
// PADDOCK_REVOCATION_ENABLED switched off brings existing bundles to revocation.enabled=false with its first
// reconcile, without any change in the organization.
func TestReconcileDeliversRevocationFlag(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.RevocationEnabled = true })
	dev := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeDevice, dev)
	if r := w.fetch(dev).Revocation; r == nil || !r.Enabled {
		t.Fatalf("revocation before the restart %+v", r)
	}
	before := w.version(dev)
	w.restart(func(c *compiler.Config) { c.RevocationEnabled = false })
	if err := w.comp.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b := w.fetch(dev); b.BundleVersion != before+1 || b.Revocation == nil || b.Revocation.Enabled {
		t.Fatalf("after the reconcile: version %d→%d, revocation %+v", before, b.BundleVersion, b.Revocation)
	}
}

// TestVisudo checks the real validator with the host's visudo (the compiler image has it, gate P1).
func TestVisudo(t *testing.T) {
	path := "/usr/sbin/visudo"
	if _, err := os.Stat(path); err != nil {
		t.Skip("visudo not installed on this host")
	}
	v := compiler.Visudo{Path: path}
	good, err := sudoers.Render(sudoers.Entry{Username: "dave@c.test", Class: sudoers.ClassFull, Lecture: sudoers.LectureOnce}, sudoers.PlaceholderUID, sudoers.Classic)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate(context.Background(), good); err != nil {
		t.Fatalf("valid file refused: %v", err)
	}
	if err := v.Validate(context.Background(), []byte("#4294967294 ALL=(root) /usr/bin/a, b\n")); err == nil {
		t.Fatal("invalid file accepted")
	}
}

// TestRevocationFlag: PADDOCK_REVOCATION_ENABLED reaches v2 bundles as revocation.enabled (plan M4c decision 1).
// TestLoginHistoryFlag: the login resource asks for every session start while the organization records its login
// history; off, the field is absent (plan M8d decision 17).
func TestLoginHistoryFlag(t *testing.T) {
	w := newWorld(t)
	w.exec("UPDATE organization SET domains = '{c.test}' WHERE id = $1", w.org)
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	b := w.fetch(d)
	if spec[bundle.LoginSpec](t, b, "login").ReportEverySession {
		t.Fatal("report_every_session set while the history is off")
	}
	for _, r := range b.Resources {
		if r.ID == "login" && strings.Contains(string(r.Spec), "report_every_session") {
			t.Fatalf("login spec carries the field: %s", r.Spec)
		}
	}
	w.exec("UPDATE organization_login_settings SET login_history_enabled = true WHERE organization_id = $1", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if !spec[bundle.LoginSpec](t, w.fetch(d), "login").ReportEverySession {
		t.Fatal("report_every_session missing while the history is on")
	}
}

func TestRevocationFlag(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.RevocationEnabled = true })
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if r := w.fetch(d).Revocation; r == nil || !r.Enabled || len(r.Keys) != 1 {
		t.Fatalf("revocation %+v", r)
	}
}

// TestDMSSection: the organization's dead man's switch reaches v2 bundles (plan M4c decision 15).
func TestDMSSection(t *testing.T) {
	w := newWorld(t)
	d := w.v2Device("{1,2}")
	w.exec("INSERT INTO organization_dms_settings (organization_id, enabled, period_days, warn_days) VALUES ($1, true, 14, '{5,2}')", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if dms := w.fetch(d).DMS; dms == nil || !dms.Enabled || dms.PeriodDays != 14 || !slices.Equal(dms.WarnDays, []int{5, 2}) {
		t.Fatalf("dms %+v", dms)
	}
}

// TestTimeTickets (plan M4c decision 14): one ticket per organization, signed with time-ticket, in tt:<org>.
func TestTimeTickets(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if err := w.comp.IssueTimeTickets(ctx); err != nil {
		t.Fatal(err)
	}
	served, err := w.cache.TimeTicket(ctx, w.org, time.Now(), devicecache.TicketLadder{})
	env := served.Envelope
	if err != nil || env == nil {
		t.Fatalf("tt: %v", err)
	}
	reader, err := bao.NewWithToken(w.bao.Addr, "root")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := reader.PublicKeys(ctx, "time-ticket")
	if err != nil {
		t.Fatal(err)
	}
	tk, err := timeticket.Verify(env, map[string]ed25519.PublicKey{"time-ticket:v1": pub[1]}, w.org.String())
	if err != nil || time.Since(tk.IssuedAt) > time.Minute {
		t.Fatalf("ticket %+v %v", tk, err)
	}
}

// TestInventorySection (plan M5a decisions 3 and 4): v2 bundles carry Fleet's URL, the enroll secret and the fleetd
// package of the newest published release that has one; a new package reaches every device with the next reconcile,
// v1 bundles never get the section.
func TestInventorySection(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) {
		c.FleetURL, c.FleetEnrollSecret = "https://fleet.test", "enroll-secret"
	})
	release := func(version, fleetd string, sum byte) {
		w.exec("INSERT INTO agent_release (version, status, created_by, published_at) VALUES ($1, 'published', 'test', now())", version)
		w.exec(`INSERT INTO agent_package (version, name, arch, sha256, size, minisig, object_key, package_version)
			VALUES ($1, 'fleet-osquery', 'amd64', $2, 1, 'sig', $3, $4)`,
			version, strings.Repeat(string("0123456789abcdef"[sum]), 64), "packages/"+version+"/fleet-osquery_"+fleetd+"_amd64.deb", fleetd)
	}
	v2, v1 := w.v2Device("{1,2}"), w.v2Device("{1}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if inv := w.fetch(v2).Inventory; inv != nil {
		t.Fatalf("inventory without a fleetd package: %+v", inv)
	}
	release("90.0.1", "1.48.0", 1)
	ctx := context.Background()
	if err := w.comp.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	inv := w.fetch(v2).Inventory
	if inv == nil || inv.FleetURL != "https://fleet.test" || inv.EnrollSecret != "enroll-secret" ||
		inv.Package != (bundle.InventoryPackage{Version: "1.48.0", URLPath: "packages/90.0.1/fleet-osquery_1.48.0_amd64.deb", SHA256: strings.Repeat("1", 64)}) {
		t.Fatalf("inventory %+v", inv)
	}
	if b := w.fetch(v1); b.Inventory != nil {
		t.Fatalf("v1 bundle with inventory %+v", b.Inventory)
	}
	before := w.version(v2)
	release("90.0.2", "1.49.0", 2)
	if err := w.comp.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if b := w.fetch(v2); b.BundleVersion != before+1 || b.Inventory.Package.Version != "1.49.0" {
		t.Fatalf("after a new fleetd package: version %d→%d, inventory %+v", before, b.BundleVersion, b.Inventory)
	}
}

// TestUpdatesSection (plan M5b decision 4): v2 bundles carry the organization's update schedule and the holds of the
// organization and the device's groups, one per package (the smallest version wins); v1 bundles never get it.
func TestUpdatesSection(t *testing.T) {
	w := newWorld(t)
	g1, g2 := w.g1, w.g2
	in, out, v1 := w.v2Device("{1,2}", g1, g2), w.v2Device("{1,2}"), w.v2Device("{1}", g1)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if u := w.fetch(out).Updates; u == nil || u.SecurityDailyAt != "03:00" || u.RegularSchedule != "Sat 04:00" || !u.RegularUpdatesEnabled ||
		u.MaxRandomDelayMin != 60 || u.Holds == nil || len(u.Holds) != 0 {
		t.Fatalf("defaults %+v", u)
	}
	w.exec(`INSERT INTO organization_update_settings (organization_id, security_daily_at, regular_schedule, regular_updates_enabled,
		max_random_delay_min) VALUES ($1, '02:30', 'Mon,Thu 12:30', false, 0)`, w.org)
	hold := func(group any, pkg string, version any) {
		w.exec("INSERT INTO package_hold (id, organization_id, device_group_id, package, version) VALUES ($1, $2, $3, $4, $5)",
			uuid.Must(uuid.NewV7()), w.org, group, pkg, version)
	}
	hold(nil, "linux-generic", nil)
	hold(g1, "openssl", "3.0.13-0ubuntu3.4")
	hold(g2, "openssl", "3.0.13-0ubuntu3.1")
	w.mustCompile(statechange.ScopeOrg, w.org)
	u := w.fetch(in).Updates
	if u == nil || u.SecurityDailyAt != "02:30" || u.RegularSchedule != "Mon,Thu 12:30" || u.RegularUpdatesEnabled || u.MaxRandomDelayMin != 0 ||
		len(u.Holds) != 2 || u.Holds[0].Package != "linux-generic" || u.Holds[0].Version != nil ||
		u.Holds[1].Package != "openssl" || *u.Holds[1].Version != "3.0.13-0ubuntu3.1" {
		t.Fatalf("updates of the member %+v", u)
	}
	if u := w.fetch(out).Updates; len(u.Holds) != 1 || u.Holds[0].Package != "linux-generic" {
		t.Fatalf("updates of the non-member %+v", u)
	}
	if b := w.fetch(v1); b.Updates != nil {
		t.Fatalf("v1 bundle with updates %+v", b.Updates)
	}
}

// TestAgentUpdatePolicy (plan M8d decision 22): organization manual renders manual; a group with automatic lifts it;
// a group with manual wins over automatic; automatic without overrides is absent.
func TestAgentUpdatePolicy(t *testing.T) {
	w := newWorld(t)
	g1, g2 := w.g1, w.g2
	both, auto, plain := w.v2Device("{1,2}", g1, g2), w.v2Device("{1,2}", g1), w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if p := w.fetch(plain).Agent.UpdatePolicy; p != "" {
		t.Fatalf("default policy %q", p)
	}
	w.exec("INSERT INTO organization_update_settings (organization_id, agent_update_policy) VALUES ($1, 'manual')", w.org)
	w.exec("UPDATE device_group SET agent_update_policy = 'automatic' WHERE id = $1", g1)
	w.exec("UPDATE device_group SET agent_update_policy = 'manual' WHERE id = $1", g2)
	w.mustCompile(statechange.ScopeOrg, w.org)
	for d, want := range map[uuid.UUID]string{plain: "manual", auto: "automatic", both: "manual"} {
		if got := w.fetch(d).Agent.UpdatePolicy; got != want {
			t.Errorf("policy %q, want %q", got, want)
		}
	}
	w.exec("UPDATE organization_update_settings SET agent_update_policy = 'automatic' WHERE organization_id = $1", w.org)
	w.exec("UPDATE device_group SET agent_update_policy = NULL")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if p := w.fetch(both).Agent.UpdatePolicy; p != "" {
		t.Fatalf("back to automatic: %q", p)
	}
}

// TestSupervisorPackages (plan M8d decision 30): v2 bundles of devices with a semantic agent version carry the
// paddock-supervisor package of the current release per arch once its waves reached the device; none while the
// rollout is halted, and none for an agent version that is not semantic.
func TestSupervisorPackages(t *testing.T) {
	w := newWorld(t)
	v := "7.0." + strconv.FormatInt(time.Now().UnixNano()%1000000, 10)
	sum := strings.Repeat("ab", 32)
	w.exec("INSERT INTO agent_release (version, status, created_by, published_at) VALUES ($1, 'published', 't', now())", v)
	w.exec(`INSERT INTO agent_package (version, name, arch, sha256, size, minisig, object_key)
		VALUES ($1, 'paddock-supervisor', 'amd64', $2, 10, 'm', $3)`, v, sum, "packages/"+v+"/paddock-supervisor_"+v+"_amd64.deb")
	w.exec("INSERT INTO agent_rollout (version, status, started_by, started_at) VALUES ($1, 'completed', 't', now() + interval '1 day')", v)
	t.Cleanup(func() { w.exec("UPDATE agent_rollout SET status = 'halted' WHERE version = $1", v) })
	semantic, other := w.v2Device("{1,2}"), w.v2Device("{1,2}")
	w.exec("UPDATE device_status SET agent_version = $2 WHERE device_id = $1", semantic, v)
	w.exec("UPDATE device_status SET agent_version = '0.0.0dev' WHERE device_id = $1", other)
	w.mustCompile(statechange.ScopeOrg, w.org)
	got := w.fetch(semantic).Agent.SupervisorPackages
	want := bundle.PackageRef{Version: v, URLPath: "packages/" + v + "/paddock-supervisor_" + v + "_amd64.deb", SHA256: sum}
	if len(got) != 1 || got["amd64"] != want {
		t.Fatalf("supervisor packages %+v", got)
	}
	if p := w.fetch(other).Agent.SupervisorPackages; p != nil {
		t.Fatalf("device without a semantic agent version got %+v", p)
	}
	w.exec("UPDATE agent_rollout SET status = 'halted' WHERE version = $1", v)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if p := w.fetch(semantic).Agent.SupervisorPackages; p != nil {
		t.Fatalf("halted release still rendered: %+v", p)
	}

	// A running rollout carries the package only once its waves reached the device's bucket (design contract 6,
	// ADR 0037 amendment 2026-10-18).
	b := agentrelease.Bucket(semantic)
	w.exec("UPDATE agent_rollout SET status = 'running', waves = $2, current_wave_index = 0 WHERE version = $1", v, []int{b, b + 1})
	w.mustCompile(statechange.ScopeOrg, w.org)
	if p := w.fetch(semantic).Agent.SupervisorPackages; p != nil {
		t.Fatalf("device outside the current wave got %+v", p)
	}

	// An open update-now request for the release lifts the wave gate for the device, as for the agent offer; a
	// request for another version or an expired one does not, and a halted rollout carries nothing (review 2
	// finding C).
	for _, tc := range []struct {
		version, age string
		want         bool
	}{
		{v, "1 hour", true}, {"6.9.9", "1 hour", false}, {v, "25 hours", false},
	} {
		w.exec("UPDATE device SET agent_update_requested_version = $2, agent_update_requested_at = now() - $3::interval WHERE id = $1",
			semantic, tc.version, tc.age)
		w.mustCompile(statechange.ScopeDevice, semantic)
		if got := w.fetch(semantic).Agent.SupervisorPackages; (len(got) == 1 && got["amd64"] == want) != tc.want {
			t.Fatalf("request %s %s ago: supervisor packages %+v", tc.version, tc.age, got)
		}
	}
	w.exec("UPDATE device SET agent_update_requested_version = $2, agent_update_requested_at = now() WHERE id = $1", semantic, v)
	w.exec("UPDATE agent_rollout SET status = 'halted' WHERE version = $1", v)
	w.mustCompile(statechange.ScopeDevice, semantic)
	if p := w.fetch(semantic).Agent.SupervisorPackages; p != nil {
		t.Fatalf("halted rollout with an update-now request rendered %+v", p)
	}
	w.exec("UPDATE device SET agent_update_requested_version = NULL, agent_update_requested_at = NULL WHERE id = $1", semantic)
	w.exec("UPDATE agent_rollout SET status = 'running' WHERE version = $1", v)

	w.exec("UPDATE agent_rollout SET current_wave_index = 1 WHERE version = $1", v)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if got := w.fetch(semantic).Agent.SupervisorPackages; len(got) != 1 || got["amd64"] != want {
		t.Fatalf("device inside the current wave got %+v", got)
	}
}

// TestDiskUnlockMode (plan M8d decision 46): every v2 bundle carries disk.unlock_mode, the organization's mode unless
// a group of the device overrides it; tpm_pin wins across groups.
func TestDiskUnlockMode(t *testing.T) {
	w := newWorld(t)
	g1, g2 := w.g1, w.g2
	both, only, plain := w.v2Device("{1,2}", g1, g2), w.v2Device("{1,2}", g2), w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if d := w.fetch(plain).Disk; d == nil || d.UnlockMode != "tpm_pin" {
		t.Fatalf("default disk section %+v", d)
	}
	w.exec("UPDATE organization_login_settings SET disk_unlock_mode = 'tpm_only' WHERE organization_id = $1", w.org)
	w.exec("UPDATE device_group SET disk_unlock_mode = 'tpm_pin' WHERE id = $1", g1)
	w.exec("UPDATE device_group SET disk_unlock_mode = 'tpm_only' WHERE id = $1", g2)
	w.mustCompile(statechange.ScopeOrg, w.org)
	for d, want := range map[uuid.UUID]string{plain: "tpm_only", only: "tpm_only", both: "tpm_pin"} {
		if got := w.fetch(d).Disk; got == nil || got.UnlockMode != want {
			t.Errorf("disk %+v, want %s", got, want)
		}
	}
}

// TestDiskBootPINMinLength (plan M8e decision 11): every v2 bundle carries the organization's boot PIN length.
func TestDiskBootPINMinLength(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1,2}", w.g1)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if d := w.fetch(dev).Disk; d == nil || d.BootPINMinLength != 8 {
		t.Fatalf("default disk section %+v", d)
	}
	w.exec("UPDATE organization_login_settings SET boot_pin_min_length = 10 WHERE organization_id = $1", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if d := w.fetch(dev).Disk; d == nil || d.BootPINMinLength != 10 {
		t.Fatalf("disk section %+v, want boot_pin_min_length 10", d)
	}
}

// TestHimmelblauTarget (plan M8d decision 53): the reconcile round records the compiler's Himmelblau version as the
// component target.
func TestHimmelblauTarget(t *testing.T) {
	w := newWorld(t)
	w.exec("DELETE FROM component_target WHERE component = 'himmelblau'")
	if err := w.comp.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	var version, source string
	if err := w.super.QueryRow(context.Background(), "SELECT version, source FROM component_target WHERE component = 'himmelblau'").
		Scan(&version, &source); err != nil || version != "4.0.4" || source != "PADDOCK_HIMMELBLAU_VERSION" {
		t.Fatalf("target %q %q, %v", version, source, err)
	}
}

// TestComponentTargetGrants (PDK-328): only the platform role writes component_target; the compiler writes the
// himmelblau row through its function only, and the worker and the compiler have no direct access to the table.
func TestComponentTargetGrants(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		role, privilege string
		want            bool
	}{
		{"paddock_platform", "INSERT", true}, {"paddock_platform", "DELETE", true},
		{"paddock_compiler", "SELECT", false}, {"paddock_compiler", "INSERT", false}, {"paddock_compiler", "UPDATE", false},
		{"paddock_compiler", "DELETE", false},
		{"paddock_worker", "SELECT", false}, {"paddock_worker", "INSERT", false}, {"paddock_worker", "UPDATE", false},
		{"paddock_worker", "DELETE", false},
	} {
		var got bool
		if err := w.super.QueryRow(context.Background(), "SELECT has_table_privilege($1, 'component_target', $2)", tc.role, tc.privilege).
			Scan(&got); err != nil || got != tc.want {
			t.Errorf("%s %s on component_target: %v (%v), want %v", tc.role, tc.privilege, got, err, tc.want)
		}
	}
	var config []string
	if err := w.super.QueryRow(context.Background(), `SELECT proconfig FROM pg_proc WHERE proname = 'paddock_component_targets'`).
		Scan(&config); err != nil || len(config) != 1 || config[0] != "search_path=public, pg_temp" {
		t.Fatalf("paddock_component_targets() config %v, %v", config, err)
	}
}

// TestHostnameSection (ADR 0041 decision 3): a v2 bundle carries the device's managed name, a device without one
// gets no section, a v1 bundle never does, and a changed name publishes a new version.
func TestHostnameSection(t *testing.T) {
	w := newWorld(t)
	named, unnamed, v1 := w.v2Device("{1,2}"), w.v2Device("{1,2}"), w.v2Device("{1}")
	w.exec("UPDATE device SET name = 'lap-0421' WHERE id = $1", named)
	w.exec("UPDATE device SET name = 'lap-v1' WHERE id = $1", v1)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if h := w.fetch(named).Hostname; h == nil || h.Name != "lap-0421" {
		t.Fatalf("named device: hostname %+v", h)
	}
	if h := w.fetch(unnamed).Hostname; h != nil {
		t.Fatalf("unnamed device: hostname %+v", h)
	}
	if b := w.fetch(v1); b.Hostname != nil {
		t.Fatalf("v1 bundle with hostname %+v", b.Hostname)
	}
	before := w.version(named)
	w.mustCompile(statechange.ScopeDevice, named)
	if w.version(named) != before {
		t.Fatal("an unchanged name published a new version")
	}
	w.exec("UPDATE device SET name = 'lap-0422' WHERE id = $1", named)
	w.mustCompile(statechange.ScopeDevice, named)
	if w.version(named) != before+1 || w.fetch(named).Hostname.Name != "lap-0422" {
		t.Fatalf("renamed: version %d after %d, hostname %+v", w.version(named), before, w.fetch(named).Hostname)
	}
	w.exec("UPDATE device SET name = NULL WHERE id = $1", named)
	w.mustCompile(statechange.ScopeDevice, named)
	if b := w.fetch(named); w.version(named) != before+2 || b.Hostname != nil {
		t.Fatalf("cleared: version %d, hostname %+v", w.version(named), b.Hostname)
	}
}

// TestWatchSection (plan M9 decision 39): a v2 bundle carries the organization's watched units, an organization
// without any has no section, a v1 bundle never does, and a changed list publishes a new version.
func TestWatchSection(t *testing.T) {
	w := newWorld(t)
	v2, v1 := w.v2Device("{1,2}"), w.v2Device("{1}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	if b := w.fetch(v2); b.Watch != nil {
		t.Fatalf("no watched units: watch %+v", b.Watch)
	}
	before := w.version(v2)
	w.exec("INSERT INTO watched_unit (organization_id, unit) VALUES ($1, 'wazuh-agent.service'), ($1, 'falcon-sensor.service')", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if got := w.fetch(v2).Watch; got == nil || !slices.Equal(got.Units, []string{"falcon-sensor.service", "wazuh-agent.service"}) {
		t.Fatalf("watch %+v", got)
	}
	if w.version(v2) != before+1 {
		t.Fatalf("version %d, want %d", w.version(v2), before+1)
	}
	if b := w.fetch(v1); b.Watch != nil {
		t.Fatalf("v1 bundle with watch %+v", b.Watch)
	}
	w.exec("DELETE FROM watched_unit WHERE organization_id = $1", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if b := w.fetch(v2); b.Watch != nil || w.version(v2) != before+2 {
		t.Fatalf("cleared: version %d, watch %+v", w.version(v2), b.Watch)
	}
}

// TestRefusedStoredWatchedUnit (plan M22 decision 124, PDK-1408): a stored watched unit the agent would refuse (a
// leading "-", not a service) is left out of the watch section of a v2 device with one watched_unit_refused warning
// each, while every other unit stays, a critical one included (decision 121); a v1 device gets neither section nor
// warning. Once deleted, the warning clears; with only refused units the bundle has no watch section.
func TestRefusedStoredWatchedUnit(t *testing.T) {
	w := newWorld(t)
	v2, v1 := w.v2Device("{1,2}"), w.v2Device("{1}")
	w.exec(`INSERT INTO watched_unit (organization_id, unit) VALUES ($1, '-x.service'), ($1, 'wazuh-agent.service'),
		($1, 'display-manager.service'), ($1, 'backup.timer')`, w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if got := w.fetch(v2).Watch; got == nil || !slices.Equal(got.Units, []string{"display-manager.service", "wazuh-agent.service"}) {
		t.Fatalf("watch %+v", got)
	}
	var units []string
	for _, ws := range w.warnings(v2) {
		if ws.code != compiler.WarningWatchedUnitRefused || ws.assignment.Valid || ws.entry.Valid {
			t.Errorf("warning %+v", ws)
			continue
		}
		units = append(units, ws.params["unit"].(string))
	}
	slices.Sort(units)
	if !slices.Equal(units, []string{"-x.service", "backup.timer"}) {
		t.Errorf("watched_unit_refused %v", units)
	}
	if b := w.fetch(v1); b.Watch != nil || len(w.warnings(v1)) != 0 {
		t.Errorf("v1: watch %+v, warnings %+v", b.Watch, w.warnings(v1))
	}

	w.exec("DELETE FROM watched_unit WHERE organization_id = $1 AND unit IN ('-x.service', 'backup.timer')", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if ws := w.warnings(v2); len(ws) != 0 {
		t.Errorf("warnings after the delete %+v", ws)
	}

	w.exec("DELETE FROM watched_unit WHERE organization_id = $1", w.org)
	w.exec("INSERT INTO watched_unit (organization_id, unit) VALUES ($1, '-x.service')", w.org)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if b := w.fetch(v2); b.Watch != nil {
		t.Errorf("only refused units: watch %+v", b.Watch)
	}
	if ws := w.warnings(v2); len(ws) != 1 || ws[0].code != compiler.WarningWatchedUnitRefused || ws[0].params["unit"] != "-x.service" {
		t.Errorf("only refused units: warnings %+v", ws)
	}
}

// TestReconcileRecompilesOnPlatformChange (PDK-695): a device whose reported architecture or stored os-release no
// longer match what its latest compile saw is recompiled by the reconcile loop, once; the compile records what it saw
// (also when no bundle changed); without a change and with an architecture the agent stopped reporting the loop does
// nothing.
func TestReconcileRecompilesOnPlatformChange(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1}")
	w.exec(`UPDATE device SET os_release = '{"id":"ubuntu","version_id":"24.04"}' WHERE id = $1`, dev)
	w.mustCompile(statechange.ScopeDevice, dev)
	seen := func() string {
		t.Helper()
		var s string
		if err := w.super.QueryRow(context.Background(), `SELECT compiled_arch || '|' || compiled_os_id || '|' || compiled_os_version_id
			FROM device WHERE id = $1`, dev).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// outdated is what the next reconcile round would recompile.
	outdated := func() int {
		t.Helper()
		ids, err := pgstore.New(w.super).ListDevicesWithOutdatedPlatform(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return len(ids)
	}
	reconcile := func() int64 {
		t.Helper()
		if err := w.comp.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		return w.fetch(dev).BundleVersion
	}
	if got := seen(); got != "|ubuntu|24.04" || outdated() != 0 {
		t.Fatalf("after the first compile: %q, %d outdated", got, outdated())
	}
	version := reconcile()
	if seen() != "|ubuntu|24.04" || outdated() != 0 {
		t.Fatal("a reconcile without a change touched the device")
	}

	w.exec("UPDATE device_status SET arch = 'amd64' WHERE device_id = $1", dev)
	if outdated() != 1 {
		t.Fatal("a newly reported architecture is not outdated")
	}
	reconcile()
	if got := seen(); got != "amd64|ubuntu|24.04" || outdated() != 0 {
		t.Fatalf("after the architecture change: %q, %d outdated", got, outdated())
	}

	w.exec(`UPDATE device SET os_release = '{"id":"ubuntu","version_id":"26.04"}' WHERE id = $1`, dev)
	if outdated() != 1 {
		t.Fatal("a changed os-release is not outdated")
	}
	reconcile()
	if got := seen(); got != "amd64|ubuntu|26.04" || outdated() != 0 {
		t.Fatalf("after the os-release change: %q, %d outdated", got, outdated())
	}

	// An agent that stops reporting the architecture is no change; a device that is not active is not recompiled.
	w.exec("UPDATE device_status SET arch = '' WHERE device_id = $1", dev)
	if outdated() != 0 {
		t.Fatal("an unreported architecture counts as a change")
	}
	if after := reconcile(); after < version {
		t.Fatalf("bundle version went back from %d to %d", version, after)
	}
}

// TestReconcileRecordsPlatformOfBlockedDevice (PDK-695): a device whose render is blocked still records the platform
// its compile saw, so an os-release change makes one failed attempt and later reconcile rounds leave it alone.
func TestReconcileRecordsPlatformOfBlockedDevice(t *testing.T) {
	w := newWorld(t)
	dev := w.v2Device("{1,2}")
	w.exec(`UPDATE device SET os_release = '{"id":"ubuntu","version_id":"24.04"}' WHERE id = $1`, dev)
	dave := w.user("dave", false)
	profile := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO permission_profile (id, organization_id, name, class) VALUES ($1, $2, 'root', 'full')", profile, w.org)
	w.mustCompile(statechange.ScopeDevice, dev)
	before := w.version(dev)

	w.validator.reject = "NOPASSWD"
	w.exec("UPDATE permission_profile SET require_password = false WHERE id = $1", profile)
	w.exec("INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id) VALUES ($1, $2, $3, 'user', $4)",
		uuid.Must(uuid.NewV7()), w.org, profile, dave)
	w.exec(`UPDATE device SET os_release = '{"id":"ubuntu","version_id":"26.04"}' WHERE id = $1`, dev)
	for range 2 {
		if err := w.comp.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	var failed int
	if err := w.super.QueryRow(context.Background(), `SELECT count(*) FROM action WHERE organization_id = $1
		AND code = 'device.bundle_render_failed' AND target->>'id' = $2`, w.org, dev.String()).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if failed != 1 || w.version(dev) != before {
		t.Fatalf("%d device.bundle_render_failed after two rounds (want 1), version %d -> %d", failed, before, w.version(dev))
	}
}
