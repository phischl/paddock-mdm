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
	if n := testutil.CollectAndCount(f.metrics.manifestOK); n != 0 {
		t.Fatalf("manifest_ok has %d series before the first manifest step, want none", n)
	}
	f.round(t)
	if n := testutil.CollectAndCount(f.metrics.manifestOK); n != 0 {
		t.Fatalf("manifest_ok has %d series in a round without a confirmed key, want none", n)
	}
	f.confirmKey()
	f.round(t)
	if v := testutil.ToFloat64(f.metrics.manifestOK.WithLabelValues()); v != 1 {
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
	if v := testutil.ToFloat64(f.metrics.manifestOK.WithLabelValues()); v != 0 {
		t.Fatalf("manifest_ok %v after a failed manifest step, want 0", v)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.round(t)
	if v := testutil.ToFloat64(f.metrics.manifestOK.WithLabelValues()); v != 1 {
		t.Fatalf("manifest_ok %v after recovery, want 1", v)
	}
}

// TestManifestOKMetricGoesWithTheKeyAndTheLead: the series disappears when the confirmed key is gone and when the
// process stops leading, so a former leader's value cannot mask the current leader's under max() (PDK-1430).
func TestManifestOKMetricGoesWithTheKeyAndTheLead(t *testing.T) {
	f := newFixture(t)
	f.confirmKey()
	f.round(t)
	if n := testutil.CollectAndCount(f.metrics.manifestOK); n != 1 {
		t.Fatalf("manifest_ok has %d series after a good round, want 1", n)
	}
	f.store.key = nil
	f.round(t)
	if n := testutil.CollectAndCount(f.metrics.manifestOK); n != 0 {
		t.Fatalf("manifest_ok has %d series after the key is gone, want none", n)
	}

	f.confirmKey()
	f.round(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.engine.lead(ctx); err != nil {
		t.Fatalf("lead: %v", err)
	}
	if n := testutil.CollectAndCount(f.metrics.manifestOK); n != 0 {
		t.Fatalf("manifest_ok has %d series after leadership ended, want none", n)
	}
}
