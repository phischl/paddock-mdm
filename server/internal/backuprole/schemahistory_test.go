package backuprole

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/domain/backupset"
)

func (f *fixture) manifest(t *testing.T) backupset.Manifest {
	t.Helper()
	m, err := backupset.Parse(f.repoFiles(t)[backupset.ManifestPath])
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func wantHistory(t *testing.T, got []backupset.SchemaEntry, want ...backupset.SchemaEntry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("history %+v, want %+v", got, want)
	}
	for i := range want {
		if !got[i].Since.Equal(want[i].Since) || got[i].Versions["paddock"] != want[i].Versions["paddock"] {
			t.Fatalf("history %+v, want %+v", got, want)
		}
	}
}

func paddockSchema(since time.Time, v int) backupset.SchemaEntry {
	return backupset.SchemaEntry{Since: since, Versions: map[string]int{"paddock": v}}
}

// TestManifestSchemaHistoryAppendsOnChange: the first manifest starts the history at the apply time of the
// migrations after version 0; a round with the same schema keeps it; a schema change appends an entry from the apply
// time of the migrations after the last entry's version, and schema_versions stays the newest (plan M19 D2, amendment
// 2026-12-08 point 2).
func TestManifestSchemaHistoryAppendsOnChange(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	installed := f.now.Add(-48 * time.Hour)
	f.store.schemaSince = installed
	f.round(t)
	wantHistory(t, f.manifest(t).SchemaHistory, paddockSchema(installed, 107))

	f.now = f.now.Add(time.Hour)
	f.round(t)
	wantHistory(t, f.manifest(t).SchemaHistory, paddockSchema(installed, 107))

	f.now = f.now.Add(time.Hour)
	upgraded := f.now.Add(-time.Minute)
	f.store.schema, f.store.schemaSince = 108, upgraded
	f.round(t)
	m := f.manifest(t)
	wantHistory(t, m.SchemaHistory, paddockSchema(installed, 107), paddockSchema(upgraded, 108))
	if m.SchemaVersions["paddock"] != 108 {
		t.Fatalf("schema_versions %v", m.SchemaVersions)
	}
	if want := []int{0, 107}; !slices.Equal(f.store.sincePrevious, want) {
		t.Fatalf("SchemaSince read with previous versions %v, want %v", f.store.sincePrevious, want)
	}
}

// TestManifestSchemaHistoryDowngradeUsesGeneratedAt: a schema lower than the last entry (a database rolled back or
// restored to an older schema) starts at the manifest's own generated_at without reading an apply time (amendment
// 2026-12-08 point 2).
func TestManifestSchemaHistoryDowngradeUsesGeneratedAt(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	installed := f.now.Add(-48 * time.Hour)
	f.store.schema, f.store.schemaSince = 108, installed
	f.round(t)

	f.now = f.now.Add(2 * time.Hour)
	f.store.schema, f.store.schemaSince = 107, f.now.Add(-time.Hour)
	f.round(t)
	m := f.manifest(t)
	wantHistory(t, m.SchemaHistory, paddockSchema(installed, 108), paddockSchema(m.GeneratedAt, 107))
	if want := []int{0}; !slices.Equal(f.store.sincePrevious, want) {
		t.Fatalf("SchemaSince read with previous versions %v, want %v", f.store.sincePrevious, want)
	}
}

// TestManifestSchemaHistorySurvivesRollbackRoundTrip: upgrade, rollback, upgrade again on one repository (schema 164,
// 166, 164, 166): the abandoned newer-schema period keeps its entry, so a point in it reports the newer schema and a
// point after the rollback the older one, both exact (plan M19 amendment 2026-12-15 a point 1, PDK-1197).
func TestManifestSchemaHistorySurvivesRollbackRoundTrip(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	installed := f.now.Add(-48 * time.Hour)
	f.store.schema, f.store.schemaSince = 164, installed
	f.round(t)
	g0 := f.manifest(t).GeneratedAt

	f.now = f.now.Add(2 * time.Hour)
	t1 := f.now.Add(-time.Hour)
	f.store.schema, f.store.schemaSince = 166, t1
	f.round(t)

	f.now = f.now.Add(2 * time.Hour)
	f.store.schema, f.store.schemaSince = 164, f.now.Add(-time.Hour)
	f.round(t)
	g2 := f.manifest(t).GeneratedAt

	f.now = f.now.Add(2 * time.Hour)
	t3 := f.now.Add(-time.Hour)
	f.store.schema, f.store.schemaSince = 166, t3
	f.round(t)
	m := f.manifest(t)
	if !g0.Before(t1) || !t1.Before(g2) || !g2.Before(t3) || !t3.Before(m.GeneratedAt) {
		t.Fatalf("times out of order: g0 %v t1 %v g2 %v t3 %v g3 %v", g0, t1, g2, t3, m.GeneratedAt)
	}
	wantHistory(t, m.SchemaHistory, paddockSchema(installed, 164), paddockSchema(t1, 166), paddockSchema(g2, 164),
		paddockSchema(t3, 166))
	for _, c := range []struct {
		name string
		at   time.Time
		want int
	}{
		{"the upgraded period", t1.Add(30 * time.Minute), 166},
		{"just before the rollback", g2.Add(-time.Second), 166},
		{"after the rollback", g2.Add(30 * time.Minute), 164},
		{"just before the upgrade again", t3.Add(-time.Second), 164},
		{"after the upgrade again", t3.Add(time.Second), 166},
	} {
		got, exact := backupset.SchemaAt(m.SchemaHistory, c.at)
		if got["paddock"] != c.want || !exact {
			t.Errorf("%s (%v): schema %v exact %v, want paddock %d exact", c.name, c.at, got, exact, c.want)
		}
	}
}

// TestManifestSchemaHistoryFallsBackToPreviousManifest: when the apply time cannot be read, the new entry starts at
// the previous manifest's generated_at, which is earlier than the change.
func TestManifestSchemaHistoryFallsBackToPreviousManifest(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	f.store.schemaSince = f.now.Add(-48 * time.Hour)
	f.round(t)
	previous := f.manifest(t).GeneratedAt

	f.now = f.now.Add(2 * time.Hour)
	f.store.schema, f.store.schemaSinceErr = 108, errors.New("permission denied for goose_db_version")
	f.round(t)
	wantHistory(t, f.manifest(t).SchemaHistory, paddockSchema(f.now.Add(-50*time.Hour), 107), paddockSchema(previous, 108))
}

// writePreviousManifest writes a manifest without schema_history, as releases before 0.1.0-alpha.12 wrote it, with
// paddock at version paddock and generated at generatedAt, and full backups older than generatedAt.
func (f *fixture) writePreviousManifest(t *testing.T, generatedAt time.Time, paddock int) {
	t.Helper()
	old := backupset.Manifest{Schema: backupset.ManifestSchema, InstallationID: InstallationID(42),
		ServerVersion: "0.1.0-alpha.10", GeneratedAt: generatedAt, KeyID: testKeyID,
		KeyFingerprint: backupset.Fingerprint(testKey), SchemaVersions: map[string]int{"paddock": paddock}}
	old.Contents.PgBackRest.Path = backupset.RepoPath(testKeyID)
	raw, err := old.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.cfg.RepoDir, backupset.ManifestPath), raw, 0o640); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"paddock/20261102-010000F", "authentik/20261101-230000F"} {
		if err := os.MkdirAll(filepath.Join(f.cfg.RepoDir, old.Contents.PgBackRest.Path, "backup", d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
}

// TestManifestSchemaHistoryMigratesAlpha10Manifest: a previous manifest without history proves its schema only from
// its own generated_at on, not from the set's oldest backup; the current schema follows from the migration's apply
// time (plan M19 amendment 2026-12-15 b point 1).
func TestManifestSchemaHistoryMigratesAlpha10Manifest(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	g0 := f.now.Add(-time.Hour)
	f.writePreviousManifest(t, g0, 164)
	t1 := f.now.Add(-time.Minute)
	f.store.schema, f.store.schemaSince = 166, t1
	f.round(t)
	wantHistory(t, f.manifest(t).SchemaHistory, paddockSchema(g0, 164), paddockSchema(t1, 166))
	if want := []int{164}; !slices.Equal(f.store.sincePrevious, want) {
		t.Fatalf("SchemaSince read with previous versions %v, want %v", f.store.sincePrevious, want)
	}
}

// TestManifestSchemaHistoryWithoutHistoryFailsClosed: a history-less previous manifest with schema 164, written after
// an abandoned 166 period the set still holds backups of (PDK-1197), does not claim 164 for points before its
// generated_at: such a point reports an inexact schema, so the restore preflight refuses it.
func TestManifestSchemaHistoryWithoutHistoryFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	g0 := f.now.Add(-time.Hour)
	f.writePreviousManifest(t, g0, 164)
	f.store.schema = 164
	f.round(t)
	h := f.manifest(t).SchemaHistory
	wantHistory(t, h, paddockSchema(g0, 164))
	if _, exact := backupset.SchemaAt(h, time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)); exact {
		t.Error("a point in the abandoned period before the manifest's generated_at reports an exact schema")
	}
	if v, exact := backupset.SchemaAt(h, g0); !exact || v["paddock"] != 164 {
		t.Errorf("at generated_at: %v exact %t", v, exact)
	}
}

// TestManifestSchemaHistoryInvalidPreviousStartsNow: a previous manifest that does not parse is replaced with a
// warning; the new history has one entry from the new manifest's generated_at, without reading an apply time (plan
// M19 amendment 2026-12-15 b point 2).
func TestManifestSchemaHistoryInvalidPreviousStartsNow(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	f := newFixture(t)
	f.confirmKey()
	if err := os.WriteFile(filepath.Join(f.cfg.RepoDir, backupset.ManifestPath), []byte("{not json"), 0o640); err != nil {
		t.Fatal(err)
	}
	f.store.schemaSince = f.now.Add(-48 * time.Hour)
	f.round(t)
	m := f.manifest(t)
	wantHistory(t, m.SchemaHistory, paddockSchema(m.GeneratedAt, 107))
	if len(f.store.sincePrevious) != 0 {
		t.Errorf("SchemaSince read with previous versions %v, want no read", f.store.sincePrevious)
	}
	if !strings.Contains(logs.String(), "manifest: the previous manifest is invalid, the schema history starts now") {
		t.Errorf("no warning in the log:\n%s", logs.String())
	}
}

// TestManifestSchemaHistoryReadErrorKeepsFile: a previous manifest that exists but cannot be read fails the round's
// manifest step and is left as it is; the first round records the installation identity, so the second reads the
// manifest only for the history (plan M19 amendment 2026-12-15 b point 2).
func TestManifestSchemaHistoryReadErrorKeepsFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file without read permission")
	}
	f := newFixture(t)
	f.confirmKey()
	f.round(t)
	f.now = f.now.Add(time.Hour)
	path := filepath.Join(f.cfg.RepoDir, backupset.ManifestPath)
	content := []byte("unreadable previous manifest")
	if err := os.WriteFile(path, content, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	err := f.engine.Round(context.Background())
	f.engine.waitLanes()
	if err == nil || !strings.Contains(err.Error(), "manifest: read previous") || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("round: %v, want the manifest read error", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) { //nolint:gosec // test file
		t.Fatalf("manifest %q (%v), want it unchanged", got, err)
	}
}

// TestManifestSchemaHistoryNewRepository: without a previous manifest the first entry starts at the apply time of
// the migrations after version 0, as before (plan M19 amendment 2026-12-15 b point 3).
func TestManifestSchemaHistoryNewRepository(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	installed := f.now.Add(-48 * time.Hour)
	f.store.schemaSince = installed
	f.round(t)
	wantHistory(t, f.manifest(t).SchemaHistory, paddockSchema(installed, 107))
	if want := []int{0}; !slices.Equal(f.store.sincePrevious, want) {
		t.Fatalf("SchemaSince read with previous versions %v, want %v", f.store.sincePrevious, want)
	}
}
