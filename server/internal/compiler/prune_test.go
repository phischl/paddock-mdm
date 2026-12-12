package compiler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/objectstore"
)

// pruneWorld is a world whose compiler runs on a clock three days in the past. Every other test of the package
// publishes with a clock near the wall clock, so their superseded versions are never due on this clock, and a round
// of these tests sees only its own due versions in the shared database.
type pruneWorld struct {
	*world
	at time.Time
}

func newPruneWorld(t *testing.T) *pruneWorld {
	t.Helper()
	w := &pruneWorld{world: newWorld(t), at: time.Now().Add(-72 * time.Hour).Truncate(time.Second)}
	w.comp.SetNow(func() time.Time { return w.at })
	t.Cleanup(func() {
		// The marks of these tests lie days in the past; left in place they would be due in the next prune test.
		_, _ = w.super.Exec(context.Background(),
			"UPDATE bundle SET object_prune_due_at = NULL WHERE object_prune_due_at < now() - interval '1 day'")
	})
	return w
}

// newOrg adds an active organization.
func (w *pruneWorld) newOrg() uuid.UUID {
	w.t.Helper()
	org := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'P', 'active')", org, "p"+org.String()[24:])
	return org
}

// orgDevice adds an active device to org.
func (w *pruneWorld) orgDevice(org uuid.UUID) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')", id, org)
	return id
}

// publish publishes n new versions of dev in org with forced state changes.
func (w *pruneWorld) publish(org, dev uuid.UUID, n int) {
	w.t.Helper()
	for range n {
		if err := w.comp.Compile(context.Background(), []statechange.Event{
			{OrganizationID: org, Scope: statechange.ScopeDevice, ID: dev, Force: true},
		}); err != nil {
			w.t.Fatal(err)
		}
	}
}

// due returns the prune marks of dev's versions, by version; an unmarked version is absent.
func (w *pruneWorld) due(dev uuid.UUID) map[int64]time.Time {
	w.t.Helper()
	rows, err := w.super.Query(context.Background(),
		"SELECT version, object_prune_due_at FROM bundle WHERE device_id = $1 AND object_prune_due_at IS NOT NULL", dev)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	out := map[int64]time.Time{}
	for rows.Next() {
		var v int64
		var at time.Time
		if err := rows.Scan(&v, &at); err != nil {
			w.t.Fatal(err)
		}
		out[v] = at
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// exists reports whether the object key is in the bucket.
func (w *pruneWorld) exists(key string) bool {
	w.t.Helper()
	_, found, err := w.store.store.Size(context.Background(), key)
	if err != nil {
		w.t.Fatal(err)
	}
	return found
}

// put writes an object directly.
func (w *pruneWorld) put(key string) {
	w.t.Helper()
	if err := w.store.store.Put(context.Background(), key, "application/octet-stream", "no-store", []byte(key)); err != nil {
		w.t.Fatal(err)
	}
}

// versionsLeft lists which of dev's versions 1..n still have their object.
func (w *pruneWorld) versionsLeft(org, dev uuid.UUID, n int64) []int64 {
	w.t.Helper()
	var left []int64
	for v := int64(1); v <= n; v++ {
		if w.exists(compiler.ObjectKey(org, dev, v)) {
			left = append(left, v)
		}
	}
	return left
}

func (w *pruneWorld) prune() compiler.PruneResult {
	w.t.Helper()
	res, err := w.comp.Prune(context.Background())
	if err != nil {
		w.t.Fatal(err)
	}
	return res
}

func sameMarks(got map[int64]time.Time, want map[int64]time.Time) bool {
	if len(got) != len(want) {
		return false
	}
	for v, at := range want {
		if g, ok := got[v]; !ok || !g.Equal(at) {
			return false
		}
	}
	return true
}

// TestPublishMarksTheThirdNewestVersion (PDK-1100b test 1): publishes 1 and 2 mark nothing, publish 3 marks version 1
// at now + PruneGrace, publish 4 marks version 2; the newest two are never marked.
func TestPublishMarksTheThirdNewestVersion(t *testing.T) {
	w := newPruneWorld(t)
	d := w.device("active")
	w.publish(w.org, d, 2)
	if m := w.due(d); len(m) != 0 {
		t.Fatalf("marks after two publishes: %v", m)
	}
	first := w.at
	w.publish(w.org, d, 1)
	if m := w.due(d); !sameMarks(m, map[int64]time.Time{1: first.Add(compiler.PruneGrace)}) {
		t.Fatalf("marks after publish 3: %v, want version 1 at %v", m, first.Add(compiler.PruneGrace))
	}
	w.at = w.at.Add(time.Minute)
	w.publish(w.org, d, 1)
	want := map[int64]time.Time{1: first.Add(compiler.PruneGrace), 2: w.at.Add(compiler.PruneGrace)}
	if m := w.due(d); !sameMarks(m, want) {
		t.Fatalf("marks after publish 4: %v, want %v", m, want)
	}
}

// TestPublishMarksAcrossAVersionGap (PDK-1100b test 2): after a raised bundle_seq (a restore), the version marked is the
// third-newest row, never the new version minus two.
func TestPublishMarksAcrossAVersionGap(t *testing.T) {
	w := newPruneWorld(t)
	d := w.device("active")
	w.publish(w.org, d, 2)
	w.exec("UPDATE device SET bundle_seq = 49 WHERE id = $1", d)
	w.publish(w.org, d, 1)
	if m := w.due(d); len(m) != 1 || !m[1].Equal(w.at.Add(compiler.PruneGrace)) {
		t.Fatalf("marks after publish 50 above 1, 2: %v, want version 1", m)
	}
	w.publish(w.org, d, 1)
	if w.version(d) != 51 {
		t.Fatalf("version %d, want 51", w.version(d))
	}
	if m := w.due(d); len(m) != 2 || m[1].IsZero() || m[2].IsZero() {
		t.Fatalf("marks after publish 51 above 1, 2, 50: %v, want versions 1 and 2", m)
	}
}

// TestFailedUploadLeavesNoMark (PDK-1100b test 3): a failed upload rolls the mark back with the row; the retry's commit
// marks the third-newest version once.
func TestFailedUploadLeavesNoMark(t *testing.T) {
	w := newPruneWorld(t)
	d := w.device("active")
	w.publish(w.org, d, 2)
	w.store.broken.Store(true)
	if err := w.comp.Compile(context.Background(), []statechange.Event{
		{OrganizationID: w.org, Scope: statechange.ScopeDevice, ID: d, Force: true},
	}); err == nil {
		t.Fatal("the compile with a failing upload succeeded")
	}
	if m := w.due(d); len(m) != 0 || w.version(d) != 2 {
		t.Fatalf("after the failed upload: marks %v, version %d; want none and 2", m, w.version(d))
	}
	w.store.broken.Store(false)
	w.publish(w.org, d, 1)
	if m := w.due(d); !sameMarks(m, map[int64]time.Time{1: w.at.Add(compiler.PruneGrace)}) {
		t.Fatalf("marks after the retry: %v, want version 1 once", m)
	}
}

// TestPruneDeletesDueVersionsAfterTheGrace (PDK-1100b tests 4 and 6): before the grace a round deletes nothing; after
// it the round deletes exactly the due objects (one already missing counts as deleted) and clears their marks, and
// the newest two objects and the organization's icons stay.
func TestPruneDeletesDueVersionsAfterTheGrace(t *testing.T) {
	w := newPruneWorld(t)
	d := w.device("active")
	w.publish(w.org, d, 5)
	icon := compiler.IconObjectKey(w.org, strings.Repeat("ab", 32))
	w.put(icon)
	// An operator prune removed version 1 already.
	if failed, err := w.store.store.DeleteObjects(context.Background(), []string{compiler.ObjectKey(w.org, d, 1)}); err != nil || failed != nil {
		t.Fatal(failed, err)
	}
	publishedAt := w.at
	w.at = publishedAt.Add(compiler.PruneGrace - time.Minute)
	if res := w.prune(); res.Deleted != 0 || res.Failed != 0 {
		t.Fatalf("round before the grace: %+v", res)
	}
	if left := w.versionsLeft(w.org, d, 5); !slices.Equal(left, []int64{2, 3, 4, 5}) {
		t.Fatalf("objects before the grace: %v", left)
	}
	w.at = publishedAt.Add(compiler.PruneGrace + time.Minute)
	if res := w.prune(); res.Deleted != 3 || res.Failed != 0 || res.Organizations != 1 {
		t.Fatalf("round after the grace: %+v, want 3 deleted in one organization", res)
	}
	if left := w.versionsLeft(w.org, d, 5); !slices.Equal(left, []int64{4, 5}) {
		t.Fatalf("objects after the round: %v, want the newest two", left)
	}
	if m := w.due(d); len(m) != 0 {
		t.Fatalf("marks after the round: %v", m)
	}
	if !w.exists(icon) {
		t.Fatal("the round deleted an icon")
	}
	if res := w.prune(); res.Deleted != 0 || res.Organizations != 0 {
		t.Fatalf("second round: %+v", res)
	}
}

// TestPruneStaysInsideEachOrganization (PDK-1100b test 5): every DeleteObjects request names keys of one organization,
// each organization's versions are deleted through its own rows, and an object below the first organization's prefix
// for the other organization's device is never touched.
func TestPruneStaysInsideEachOrganization(t *testing.T) {
	w := newPruneWorld(t)
	other := w.newOrg()
	d, e := w.device("active"), w.orgDevice(other)
	w.publish(w.org, d, 3)
	w.publish(other, e, 3)
	stray := compiler.ObjectKey(w.org, e, 1)
	w.put(stray)
	var mu sync.Mutex
	var requests [][]string
	w.store.deletes = func(ctx context.Context, keys []string) (map[string]string, error) {
		mu.Lock()
		requests = append(requests, slices.Clone(keys))
		mu.Unlock()
		return w.store.store.DeleteObjects(ctx, keys)
	}
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	if res := w.prune(); res.Deleted != 2 || res.Organizations != 2 {
		t.Fatalf("round: %+v, want one version deleted in each organization", res)
	}
	for _, keys := range requests {
		prefix := keys[0][:len("org/")+36]
		for _, k := range keys {
			if !strings.HasPrefix(k, prefix) {
				t.Fatalf("one request names keys of two organizations: %v", keys)
			}
		}
	}
	if w.exists(compiler.ObjectKey(w.org, d, 1)) || w.exists(compiler.ObjectKey(other, e, 1)) {
		t.Fatal("a due version is left")
	}
	if !w.exists(stray) {
		t.Fatal("the round deleted an object below the first organization's prefix for the other organization's device")
	}
}

// prunedCounters reads the global prune counter; tests compare deltas because the counter is shared by the package.
func prunedCounters() (deleted, failed float64) {
	return testutil.ToFloat64(compiler.MetricPruned.WithLabelValues("deleted")),
		testutil.ToFloat64(compiler.MetricPruned.WithLabelValues("failed"))
}

// TestPruneDefersRefusedKeysAndStopsOnARefusedPage (PDK-1100b test 7, AC4): keys the store refuses individually are
// deferred by PruneRetryAfter and the rest cleared; a page on which every key fails with one code, and a refused
// request, end the round without deferring or clearing anything.
func TestPruneDefersRefusedKeysAndStopsOnARefusedPage(t *testing.T) {
	w := newPruneWorld(t)
	d, e := w.device("active"), w.device("active")
	w.publish(w.org, d, 3)
	w.publish(w.org, e, 3)
	refused := compiler.ObjectKey(w.org, e, 1)
	w.store.deletes = func(ctx context.Context, keys []string) (map[string]string, error) {
		var rest []string
		for _, k := range keys {
			if k != refused {
				rest = append(rest, k)
			}
		}
		if _, err := w.store.store.DeleteObjects(ctx, rest); err != nil {
			return nil, err
		}
		return map[string]string{refused: "InternalError"}, nil
	}
	published := w.at
	w.at = published.Add(compiler.PruneGrace + time.Minute)
	deleted0, failed0 := prunedCounters()
	if res := w.prune(); res.Deleted != 1 || res.Failed != 1 {
		t.Fatalf("round with one refused key: %+v, want 1 deleted and 1 failed", res)
	}
	if deleted1, failed1 := prunedCounters(); deleted1-deleted0 != 1 || failed1-failed0 != 1 {
		t.Fatalf("counter deltas with one refused key: deleted %v, failed %v, want 1 and 1", deleted1-deleted0, failed1-failed0)
	}
	if m := w.due(d); len(m) != 0 || w.exists(compiler.ObjectKey(w.org, d, 1)) {
		t.Fatalf("the deleted version: marks %v", m)
	}
	if m := w.due(e); !sameMarks(m, map[int64]time.Time{1: w.at.Add(compiler.PruneRetryAfter)}) || !w.exists(refused) {
		t.Fatalf("the refused version: marks %v, want it deferred to %v", m, w.at.Add(compiler.PruneRetryAfter))
	}

	// Two more due versions in each of two organizations; the store refuses every key, then the whole request.
	other := w.newOrg()
	f := w.orgDevice(other)
	w.publish(w.org, d, 1)
	w.publish(other, f, 3)
	before := map[uuid.UUID]map[int64]time.Time{d: w.due(d), f: w.due(f)}
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	for name, deletes := range map[string]func(context.Context, []string) (map[string]string, error){
		"every key AccessDenied": func(_ context.Context, keys []string) (map[string]string, error) {
			failed := map[string]string{}
			for _, k := range keys {
				failed[k] = "AccessDenied"
			}
			return failed, nil
		},
		"request refused": func(context.Context, []string) (map[string]string, error) {
			return nil, errors.New("injected request failure")
		},
	} {
		var calls int
		w.store.deletes = func(ctx context.Context, keys []string) (map[string]string, error) {
			calls++
			return deletes(ctx, keys)
		}
		deleted0, failed0 := prunedCounters()
		res, err := w.comp.Prune(context.Background())
		if deleted1, failed1 := prunedCounters(); deleted1-deleted0 != 0 || failed1-failed0 != float64(res.Failed) {
			t.Fatalf("%s: counter deltas: deleted %v, failed %v, want 0 and %d", name, deleted1-deleted0, failed1-failed0, res.Failed)
		}
		if err == nil || res.Deleted != 0 || res.Failed != 1 || calls != 1 {
			t.Fatalf("%s: %+v, %v after %d requests; want an error, 1 failed and the round ended after one request", name, res, err, calls)
		}
		for dev, marks := range before {
			if m := w.due(dev); !sameMarks(m, marks) {
				t.Fatalf("%s: marks of %s changed from %v to %v", name, dev, marks, m)
			}
		}
		if !w.exists(compiler.ObjectKey(w.org, d, 2)) || !w.exists(compiler.ObjectKey(other, f, 1)) {
			t.Fatalf("%s: a due object was deleted", name)
		}
	}
}

// TestPruneRoundBounds (PDK-1100b test 8): with pages of 2 and 2 pages per organization a round deletes at most 4
// objects per organization; with the budget crossed after the first organization, the next round starts with the
// second.
func TestPruneRoundBounds(t *testing.T) {
	w := newPruneWorld(t)
	w.comp.SetPruneBatch(2)
	w.comp.SetPrunePages(2)
	d := w.device("active")
	w.publish(w.org, d, 8)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	if res := w.prune(); res.Deleted != 4 {
		t.Fatalf("first round: %+v, want 4 deleted", res)
	}
	if res := w.prune(); res.Deleted != 2 {
		t.Fatalf("second round: %+v, want the remaining 2", res)
	}
	if left := w.versionsLeft(w.org, d, 8); !slices.Equal(left, []int64{7, 8}) {
		t.Fatalf("objects left: %v", left)
	}

	// Two organizations created one after the other are neighbours in the ID order of the rotation.
	a, b := w.newOrg(), w.newOrg()
	da, db := w.orgDevice(a), w.orgDevice(b)
	w.publish(a, da, 4)
	w.publish(b, db, 4)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	w.comp.SetPruneBudget(0)
	var ids []uuid.UUID
	rows, err := w.super.Query(context.Background(), "SELECT id FROM organization WHERE status NOT IN ('deleting', 'deleted')")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	rounds := 0
	for len(w.versionsLeft(a, da, 4)) == 4 {
		if rounds++; rounds > len(ids)+1 {
			t.Fatal("no round reached the first organization")
		}
		w.prune()
	}
	if left := w.versionsLeft(a, da, 4); !slices.Equal(left, []int64{3, 4}) || len(w.versionsLeft(b, db, 4)) != 4 {
		t.Fatalf("the round that crossed the budget: a has %v, b has %v; want a pruned and b untouched",
			left, w.versionsLeft(b, db, 4))
	}
	if res := w.prune(); res.Deleted != 2 || !slices.Equal(w.versionsLeft(b, db, 4), []int64{3, 4}) {
		t.Fatalf("the next round: %+v, b has %v; want it to start with the second organization", res, w.versionsLeft(b, db, 4))
	}
}

// TestPruneSkipsADeletingOrganization (PDK-1100b test 9): an organization the offboarding gate refuses is skipped and
// the round goes on with the next one.
func TestPruneSkipsADeletingOrganization(t *testing.T) {
	w := newPruneWorld(t)
	a, b, c := w.newOrg(), w.newOrg(), w.newOrg()
	da, db, dc := w.orgDevice(a), w.orgDevice(b), w.orgDevice(c)
	for org, dev := range map[uuid.UUID]uuid.UUID{a: da, b: db, c: dc} {
		w.publish(org, dev, 3)
	}
	t.Cleanup(func() { w.exec("UPDATE organization SET status = 'active' WHERE id = $1", b) })
	var once sync.Once
	w.store.deletes = func(ctx context.Context, keys []string) (map[string]string, error) {
		// b turns deleting after the round listed the organizations and before it reaches b.
		once.Do(func() {
			w.exec("UPDATE organization SET status = 'deleting' WHERE id = $1", b)
			if err := w.pool.RefreshOrganizationStatus(context.Background()); err != nil {
				t.Error(err)
			}
		})
		return w.store.store.DeleteObjects(ctx, keys)
	}
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	res := w.prune()
	if res.Deleted != 2 || res.Organizations != 2 {
		t.Fatalf("round: %+v, want a and c pruned", res)
	}
	if w.exists(compiler.ObjectKey(a, da, 1)) || w.exists(compiler.ObjectKey(c, dc, 1)) {
		t.Fatal("a or c kept its due version")
	}
	if !w.exists(compiler.ObjectKey(b, db, 1)) || len(w.due(db)) != 1 {
		t.Fatal("the deleting organization was pruned")
	}
}

// TestPruneLogsOneLinePerOrganizationWithWork (main §4.2): a round writes one info line per organization with work,
// with organization, deleted, failed, backlog and duration; a round without work writes no such line.
func TestPruneLogsOneLinePerOrganizationWithWork(t *testing.T) {
	w := newPruneWorld(t)
	w.comp.SetPruneBatch(2)
	w.comp.SetPrunePages(1)
	d := w.device("active")
	w.publish(w.org, d, 5)
	var buf bytes.Buffer
	captureSlog(t, &buf)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	w.prune()
	lines := prunedLines(t, &buf)
	if len(lines) != 1 {
		t.Fatalf("%d lines for one organization with work: %v", len(lines), lines)
	}
	l := lines[0]
	if l["organization"] != w.org.String() || l["deleted"] != float64(2) || l["failed"] != float64(0) ||
		l["backlog"] != float64(1) || l["level"] != "INFO" {
		t.Fatalf("line %v, want organization %s, deleted 2, failed 0, backlog 1", l, w.org)
	}
	if _, ok := l["duration"].(float64); !ok {
		t.Fatalf("line %v has no duration", l)
	}
	w.prune()
	buf.Reset()
	if res := w.prune(); res.Deleted != 0 {
		t.Fatalf("round without work: %+v", res)
	}
	if lines := prunedLines(t, &buf); len(lines) != 0 {
		t.Fatalf("a round without work logged %v", lines)
	}
}

// captureSlog sends every log record of the test to buf as JSON.
func captureSlog(t *testing.T, buf *bytes.Buffer) {
	t.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
}

// prunedLines returns the records with the message "bundle versions pruned".
func prunedLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(buf.Bytes(), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if rec["msg"] == "bundle versions pruned" {
			out = append(out, rec)
		}
	}
	return out
}

// linesWith returns the records with the message msg.
func linesWith(t *testing.T, buf *bytes.Buffer, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(buf.Bytes(), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if rec["msg"] == msg {
			out = append(out, rec)
		}
	}
	return out
}

// slowPages makes every DeleteObjects request of w take step on a fake stopwatch of w's prune rounds.
func (w *pruneWorld) slowPages(step time.Duration) {
	clock := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	w.comp.SetPruneClock(func() time.Time { return clock })
	w.store.deletes = func(ctx context.Context, keys []string) (map[string]string, error) {
		clock = clock.Add(step)
		return w.store.store.DeleteObjects(ctx, keys)
	}
}

// TestPruneDefaultCapIsTwoPages (PDK-1100d test 1): a compiler from New deletes at most PrunePagesPerOrg pages of an
// organization per round, 2 000 objects with the store's page size.
func TestPruneDefaultCapIsTwoPages(t *testing.T) {
	if compiler.PrunePagesPerOrg*objectstore.PurgeBatch != 2000 {
		t.Fatalf("cap %d × %d, want 2 000 objects per organization and round", compiler.PrunePagesPerOrg, objectstore.PurgeBatch)
	}
	w := newPruneWorld(t)
	w.comp.SetPruneBatch(1)
	d := w.device("active")
	w.publish(w.org, d, 6)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	if res := w.prune(); res.Deleted != 2 || res.Pages != 2 {
		t.Fatalf("round over four due versions: %+v, want 2 deleted in 2 pages", res)
	}
	if left := w.versionsLeft(w.org, d, 6); !slices.Equal(left, []int64{3, 4, 5, 6}) {
		t.Fatalf("objects left: %v", left)
	}
}

// TestPruneStartGate (PDK-1100d tests 2 and 4): a page after the round's first starts only while the elapsed time
// plus the round's longest page stays below the budget; an organization whose first page is refused is where the next
// round starts; organizations with an empty listing add no page.
func TestPruneStartGate(t *testing.T) {
	w := newPruneWorld(t)
	w.comp.SetPruneBatch(1)
	w.slowPages(7 * time.Second)
	// Empty organizations before a: an organization without due versions, and w.org with versions none of them due.
	w.newOrg()
	w.publish(w.org, w.device("active"), 2)
	a, b := w.newOrg(), w.newOrg()
	da, db := w.orgDevice(a), w.orgDevice(b)
	w.publish(a, da, 5)
	w.publish(b, db, 4)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	res := w.prune()
	if res.Deleted != 2 || res.Pages != 2 || res.MaxPage != 7*time.Second || res.Ended != compiler.PruneEndBudget ||
		res.Organizations != 1 {
		t.Fatalf("first round: %+v, want a's 2 in 2 pages of 7 s, ended by the budget", res)
	}
	if left := w.versionsLeft(a, da, 5); !slices.Equal(left, []int64{3, 4, 5}) || len(w.versionsLeft(b, db, 4)) != 4 {
		t.Fatalf("first round: a has %v, b has %v; want a capped at two and b untouched", left, w.versionsLeft(b, db, 4))
	}
	if len(w.due(db)) != 2 {
		t.Fatalf("b's marks after the refused page: %v", w.due(db))
	}
	res = w.prune()
	if res.Deleted != 2 || !slices.Equal(w.versionsLeft(b, db, 4), []int64{3, 4}) {
		t.Fatalf("second round: %+v, b has %v; want it to start with b", res, w.versionsLeft(b, db, 4))
	}
}

// TestPruneFirstPageAlwaysRuns (PDK-1100d test 3): with no budget at all the round's first page still runs and the
// round ends by the budget.
func TestPruneFirstPageAlwaysRuns(t *testing.T) {
	w := newPruneWorld(t)
	w.comp.SetPruneBatch(1)
	w.comp.SetPruneBudget(0)
	d := w.device("active")
	w.publish(w.org, d, 4)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	if res := w.prune(); res.Deleted != 1 || res.Pages != 1 || res.Ended != compiler.PruneEndBudget {
		t.Fatalf("round: %+v, want one page and ended by the budget", res)
	}
	if left := w.versionsLeft(w.org, d, 4); !slices.Equal(left, []int64{2, 3, 4}) {
		t.Fatalf("objects left: %v", left)
	}
}

// TestPruneRoundLimit (PDK-1100d tests 5 and 7): a page that outlasts the round limit ends the round at once without
// an error; its keys count as failed and their rows stay due, and the next round deletes them. The round line of a
// round ended by the limit is a warning.
func TestPruneRoundLimit(t *testing.T) {
	w := newPruneWorld(t)
	// A round ended by the budget right after p's page makes the next round start with q, so the limit cuts q's page
	// and not the listings of the organizations before it.
	p, q := w.newOrg(), w.newOrg()
	dp, dq := w.orgDevice(p), w.orgDevice(q)
	w.publish(p, dp, 3)
	w.publish(q, dq, 5)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	w.comp.SetPruneBudget(0)
	for rounds := 0; len(w.versionsLeft(p, dp, 3)) == 3; rounds++ {
		if rounds > 100 {
			t.Fatal("no round reached p")
		}
		w.prune()
	}
	if len(w.versionsLeft(q, dq, 5)) != 5 {
		t.Fatal("the round that pruned p went on to q")
	}
	w.comp.SetPruneBudget(compiler.PruneRoundBudget)
	w.comp.SetPruneLimit(300 * time.Millisecond)
	w.store.deletes = func(ctx context.Context, _ []string) (map[string]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var buf bytes.Buffer
	captureSlog(t, &buf)
	_, failed0 := prunedCounters()
	began := time.Now()
	res, err := w.comp.Prune(context.Background())
	if took := time.Since(began); err != nil || res.Ended != compiler.PruneEndLimit || took > 2*time.Second {
		t.Fatalf("round with a page past the limit: %+v, %v after %v; want ended by the limit, no error, within 2 s", res, err, took)
	}
	if _, failed1 := prunedCounters(); failed1-failed0 != 3 || res.Failed != 3 || res.Deleted != 0 {
		t.Fatalf("cut page: %+v, failed counter +%v; want its 3 keys failed", res, failed1-failed0)
	}
	if len(w.due(dq)) != 3 || len(w.versionsLeft(q, dq, 5)) != 5 {
		t.Fatalf("q after the cut page: marks %v, objects %v; want everything still due", w.due(dq), w.versionsLeft(q, dq, 5))
	}
	rounds := linesWith(t, &buf, "bundle prune round")
	if len(rounds) != 1 || rounds[0]["level"] != "WARN" || rounds[0]["ended"] != "limit" || rounds[0]["failed"] != float64(3) {
		t.Fatalf("round lines %v, want one warning ended by the limit", rounds)
	}

	w.store.deletes = nil
	w.comp.SetPruneLimit(compiler.PruneRoundLimit)
	_, failed0 = prunedCounters()
	for rounds := 0; len(w.versionsLeft(q, dq, 5)) == 5; rounds++ {
		if rounds > 2 {
			t.Fatal("no round deleted q's versions")
		}
		if res := w.prune(); res.Ended != compiler.PruneEndDone {
			t.Fatalf("round without the hook: %+v, want done", res)
		}
	}
	if _, failed1 := prunedCounters(); failed1-failed0 != 0 || !slices.Equal(w.versionsLeft(q, dq, 5), []int64{4, 5}) {
		t.Fatalf("after the retry: failed +%v, q has %v", failed1-failed0, w.versionsLeft(q, dq, 5))
	}
}

// TestPruneShutdownIsNoLimit (PDK-1100d test 6): the caller's context ending during a page returns the context error,
// not a round ended by the limit.
func TestPruneShutdownIsNoLimit(t *testing.T) {
	w := newPruneWorld(t)
	d := w.device("active")
	w.publish(w.org, d, 3)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.store.deletes = func(dctx context.Context, _ []string) (map[string]string, error) {
		cancel()
		<-dctx.Done()
		return nil, dctx.Err()
	}
	res, err := w.comp.Prune(ctx)
	if !errors.Is(err, context.Canceled) || res.Ended == compiler.PruneEndLimit {
		t.Fatalf("round cancelled during a page: %+v, %v; want the context error and not the limit", res, err)
	}
	if len(w.due(d)) != 1 || !w.exists(compiler.ObjectKey(w.org, d, 1)) {
		t.Fatal("the cancelled page changed the due version")
	}
}

// TestPruneLogsTheRoundLine (PDK-1100d test 7): the per-organization line carries pages and max_page, a round with a
// page writes one round line, and a round without a page writes none.
func TestPruneLogsTheRoundLine(t *testing.T) {
	w := newPruneWorld(t)
	w.comp.SetPruneBatch(1)
	w.slowPages(7 * time.Second)
	// A budget the two pages cannot exhaust lets the round visit every organization.
	w.comp.SetPruneBudget(time.Minute)
	d := w.device("active")
	w.publish(w.org, d, 4)
	var buf bytes.Buffer
	captureSlog(t, &buf)
	w.at = w.at.Add(compiler.PruneGrace + time.Minute)
	w.prune()
	orgs := linesWith(t, &buf, "bundle versions pruned")
	if len(orgs) != 1 || orgs[0]["pages"] != float64(2) || orgs[0]["max_page"] != float64(7*time.Second) {
		t.Fatalf("organization lines %v, want one with 2 pages and max_page 7 s", orgs)
	}
	rounds := linesWith(t, &buf, "bundle prune round")
	if len(rounds) != 1 {
		t.Fatalf("%d round lines: %v", len(rounds), rounds)
	}
	r := rounds[0]
	if r["level"] != "INFO" || r["organizations"] != float64(1) || r["pages"] != float64(2) || r["deleted"] != float64(2) ||
		r["failed"] != float64(0) || r["max_page"] != float64(7*time.Second) || r["ended"] != "done" {
		t.Fatalf("round line %v, want INFO, 1 organization, 2 pages, 2 deleted, 0 failed, max_page 7 s, done", r)
	}
	if r["duration"] != float64(14*time.Second) {
		t.Fatalf("round line %v, want the duration of the two pages, 14 s", r)
	}
	buf.Reset()
	if res := w.prune(); res.Pages != 0 {
		t.Fatalf("round without work: %+v", res)
	}
	if rounds := linesWith(t, &buf, "bundle prune round"); len(rounds) != 0 {
		t.Fatalf("a round without a page logged %v", rounds)
	}
}
