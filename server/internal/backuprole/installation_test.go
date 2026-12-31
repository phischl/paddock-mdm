package backuprole

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/domain/backupset"
)

// writeLocalManifest puts a manifest.json of installation into the fixture's local repository, as the backup role of
// the release before wrote it.
func (f *fixture) writeLocalManifest(t *testing.T, body []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.cfg.RepoDir, backupset.ManifestPath), body, 0o640); err != nil {
		t.Fatal(err)
	}
}

// targetClasses returns the error classes of every target result the store recorded.
func (s *fakeStore) targetClasses() []string {
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	var out []string
	for _, r := range s.runs {
		for _, rt := range r.Targets {
			out = append(out, rt.ErrorClass)
		}
	}
	return out
}

func wantInstallation(t *testing.T, f *fixture, id, source string) {
	t.Helper()
	if f.store.installation != id || f.store.installationSource != source {
		t.Errorf("recorded %s (%s), want %s (%s)", f.store.installation, f.store.installationSource, id, source)
	}
	if m := f.manifest(t); m.InstallationID != id {
		t.Errorf("manifest installation_id %s, want %s", m.InstallationID, id)
	}
}

// TestInstallationIDRowWins (plan M23 amendment 2026-12-16 c, decision 21.1): a recorded identity is used, whatever
// the local manifest and the system identifier say.
func TestInstallationIDRowWins(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	recorded := InstallationID(1)
	f.store.installation, f.store.installationSource = recorded, "manifest"
	f.writeLocalManifest(t, testManifest(t, InstallationID(7), nil))
	f.round(t)
	wantInstallation(t, f, recorded, "manifest")
}

// TestInstallationIDAdoptsLocalManifest (decision 21.2): without a row the local manifest's identity is recorded, and
// stays when the system identifier changes afterwards (pg_upgrade).
func TestInstallationIDAdoptsLocalManifest(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	before := InstallationID(7)
	f.writeLocalManifest(t, testManifest(t, before, nil))
	f.round(t)
	wantInstallation(t, f, before, "manifest")
	f.store.systemIdentifier = 99
	f.now = f.now.Add(25 * time.Hour)
	f.round(t)
	wantInstallation(t, f, before, "manifest")
}

// TestInstallationIDDerivedOnce (decision 21.3): without a row and a local manifest the identity is derived from the
// system identifier once and stays when it changes.
func TestInstallationIDDerivedOnce(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	f.round(t)
	wantInstallation(t, f, InstallationID(42), "system_identifier")
	f.store.systemIdentifier = 99
	f.now = f.now.Add(25 * time.Hour)
	f.round(t)
	wantInstallation(t, f, InstallationID(42), "system_identifier")
}

// TestInstallationIDFromUpgrade (decision 21.3): without a row and a local manifest, the system identifier the upgrade
// recorded before pg_upgrade carries the identity (source upgrade); a local manifest wins over it.
func TestInstallationIDFromUpgrade(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	f.engine.cfg.PriorSystemIdentifier, f.engine.cfg.HasPriorSystemIdentifier = 42, true
	f.store.systemIdentifier = 99
	f.round(t)
	wantInstallation(t, f, InstallationID(42), "upgrade")

	m := newFixture(t)
	m.confirmKey()
	m.engine.cfg.PriorSystemIdentifier, m.engine.cfg.HasPriorSystemIdentifier = 42, true
	m.writeLocalManifest(t, testManifest(t, InstallationID(7), nil))
	m.round(t)
	wantInstallation(t, m, InstallationID(7), "manifest")
}

// TestInstallationIDUnparseableManifest (decision 21.3): a local manifest.json that does not parse counts as absent.
func TestInstallationIDUnparseableManifest(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	f.store.systemIdentifier = 5
	f.writeLocalManifest(t, []byte("{not json"))
	f.round(t)
	wantInstallation(t, f, InstallationID(5), "system_identifier")
}

// TestInstallationIDSurvivesUpgradeOnTargets (decision 23 e and f): a set mirrored by the release before, whose role
// derived the identity and recorded nothing, keeps mirroring after pg_upgrade changed the system identifier; a fresh
// installation (empty database and repository, another system identifier) pointed at that target is still refused as
// foreign_set and writes nothing there.
func TestInstallationIDSurvivesUpgradeOnTargets(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	dst := newMemTarget()
	dst.now = func() time.Time { return f.now }
	f.addTarget(t, backupset.TypeLocal, dst)
	f.round(t)
	before := f.manifest(t).InstallationID
	// The release before had no row; pg_upgrade gives the cluster a new system identifier.
	f.store.installation, f.store.installationSource = "", ""
	f.store.systemIdentifier = 99
	f.now = f.now.Add(25 * time.Hour)
	f.round(t)
	for _, class := range f.store.targetClasses() {
		if class == ClassForeignSet {
			t.Fatalf("a target was refused as foreign_set after the system identifier changed: %v", f.store.targetClasses())
		}
	}
	theirs, err := backupset.Parse(dst.files[backupset.ManifestPath])
	if err != nil || theirs.InstallationID != before || f.store.installation != before {
		t.Errorf("target manifest %s %v, recorded %s, want %s", theirs.InstallationID, err, f.store.installation, before)
	}

	fresh := newFixture(t)
	fresh.confirmKey()
	fresh.store.systemIdentifier = 7
	held := newMemTarget()
	held.now = func() time.Time { return fresh.now }
	held.files, held.mod = maps.Clone(dst.files), maps.Clone(dst.mod)
	fresh.addTarget(t, backupset.TypeLocal, held)
	fresh.round(t)
	refused := false
	for _, class := range fresh.store.targetClasses() {
		refused = refused || class == ClassForeignSet
	}
	if !refused {
		t.Errorf("a fresh installation was not refused as foreign_set: %v", fresh.store.targetClasses())
	}
	// Decision 27: the alert on paddock_backup_target_reachable == 0 fires for foreign_set.
	if v := testutil.ToFloat64(fresh.metrics.reachable.WithLabelValues(fresh.store.targets[0].Name)); v != 0 {
		t.Errorf("paddock_backup_target_reachable %v for a foreign_set target, want 0", v)
	}
	if !maps.EqualFunc(held.files, dst.files, func(a, b []byte) bool { return string(a) == string(b) }) {
		t.Error("the fresh installation changed the other installation's set")
	}
}
