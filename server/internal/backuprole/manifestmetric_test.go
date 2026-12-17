package backuprole

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/domain/backupset"
)

// TestManifestOKMetricFollowsTheManifestStep: paddock_backup_manifest_ok is 1 after a round that wrote the manifest,
// 0 after a round whose manifest step failed (PDK-1430), and 1 again once the step works.
func TestManifestOKMetricFollowsTheManifestStep(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	f.round(t)
	if v := testutil.ToFloat64(f.metrics.manifestOK); v != 1 {
		t.Fatalf("manifest_ok %v after a good round, want 1", v)
	}

	// A directory at the manifest's path makes the write fail.
	path := filepath.Join(f.cfg.RepoDir, backupset.ManifestPath)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Round(context.Background()); err == nil {
		t.Fatal("round succeeded although the manifest could not be written")
	}
	f.engine.waitLanes()
	if v := testutil.ToFloat64(f.metrics.manifestOK); v != 0 {
		t.Fatalf("manifest_ok %v after a failed manifest step, want 0", v)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.round(t)
	if v := testutil.ToFloat64(f.metrics.manifestOK); v != 1 {
		t.Fatalf("manifest_ok %v after recovery, want 1", v)
	}
}
