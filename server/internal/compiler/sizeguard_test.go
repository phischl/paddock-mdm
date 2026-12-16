package compiler_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// guardLimit is the lowered MaxEnvelopeBytes of the size guard tests: a v2 bundle with the small files of a test
// stays below it, one with a file of bigFile bytes does not.
const (
	guardLimit = 48 << 10
	bigFile    = 64 << 10
)

// tooLargeRow is the bundle_too_large row of a device.
type tooLargeRow struct {
	bytes, limit int
	createdAt    time.Time
}

// tooLarge returns the bundle_too_large rows of dev.
func (w *world) tooLarge(dev uuid.UUID) []tooLargeRow {
	w.t.Helper()
	rows, err := w.super.Query(context.Background(),
		"SELECT params, created_at FROM compile_warning WHERE device_id = $1 AND code = 'bundle_too_large'", dev)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []tooLargeRow
	for rows.Next() {
		var params []byte
		var r tooLargeRow
		if err := rows.Scan(&params, &r.createdAt); err != nil {
			w.t.Fatal(err)
		}
		var p struct{ Bytes, Limit int }
		if err := json.Unmarshal(params, &p); err != nil {
			w.t.Fatal(err)
		}
		r.bytes, r.limit = p.Bytes, p.Limit
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// listed returns the compile warnings of dev as GET /compile-warnings lists them.
func (w *world) listed(dev uuid.UUID) []pgstore.ListCompileWarningsRow {
	w.t.Helper()
	rows, err := pgstore.New(w.super).ListCompileWarnings(context.Background(), pgstore.ListCompileWarningsParams{
		DeviceID: uuid.NullUUID{UUID: dev, Valid: true}, Sort: "created_at", MaxRows: 1000})
	if err != nil {
		w.t.Fatal(err)
	}
	return rows
}

// attentionSince returns the since of the bundle_too_large attention condition of dev, or nil without one.
func (w *world) attentionSince(dev uuid.UUID) *time.Time {
	w.t.Helper()
	var since []time.Time
	rows, err := w.super.Query(context.Background(),
		"SELECT since FROM attention_condition WHERE kind = 'bundle_too_large' AND device_id = $1", dev)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s time.Time
		if err := rows.Scan(&s); err != nil {
			w.t.Fatal(err)
		}
		since = append(since, s)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	switch len(since) {
	case 0:
		return nil
	case 1:
		return &since[0]
	}
	w.t.Fatalf("%d bundle_too_large conditions for %s", len(since), dev)
	return nil
}

// bundleRows returns the number of bundle rows of dev.
func (w *world) bundleRows(dev uuid.UUID) int {
	w.t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), "SELECT count(*) FROM bundle WHERE device_id = $1", dev).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) managedFile(path, content string) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO managed_file (id, organization_id, path, mode, content) VALUES ($1, $2, $3, '0644', $4)", id, w.org, path, content)
	return id
}

func tooLargeMetric() float64 {
	return testutil.ToFloat64(compiler.MetricBundles.WithLabelValues("too_large"))
}

// TestBundleSizeGuard (plan M22 decisions 66 and 67): a bundle above MaxEnvelopeBytes is not published. The device
// keeps its bundle_seq, its bundle and the 100 warnings of that bundle, and gets one bundle_too_large row outside the
// cap; a second refusal updates its bytes and keeps its created_at, which is the attention since. No render failure is
// audited. Once the configuration shrinks below the limit the next compile publishes and every warning row of the
// device, bundle_too_large included, is replaced.
func TestBundleSizeGuard(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	ctx := context.Background()
	w.managedFile("/etc/acme/small.conf", "small")
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	seq := w.bundleSeq(d)
	if seq != 1 || len(w.tooLarge(d)) != 0 {
		t.Fatalf("first compile: seq %d, bundle_too_large %+v", seq, w.tooLarge(d))
	}
	codes := make([]string, 100)
	for i := range codes {
		codes[i] = compiler.WarningAudienceTruncated
	}
	if err := w.comp.RecordWarningsAt(ctx, w.org, d, seq, codes...); err != nil {
		t.Fatal(err)
	}

	big := w.managedFile("/etc/acme/big.conf", strings.Repeat("x", bigFile))
	metric := tooLargeMetric()
	w.mustCompile(statechange.ScopeOrg, w.org)
	if got := w.bundleSeq(d); got != seq || w.bundleRows(d) != 1 {
		t.Fatalf("refused bundle: seq %d (want %d), %d bundle rows", got, seq, w.bundleRows(d))
	}
	if got := tooLargeMetric() - metric; got != 1 {
		t.Fatalf("too_large counted %v times, want 1", got)
	}
	if w.fetch(d).BundleVersion != seq {
		t.Fatal("the bundle pointer moved")
	}
	first := w.tooLarge(d)
	if len(first) != 1 || first[0].bytes <= first[0].limit || first[0].limit != guardLimit {
		t.Fatalf("bundle_too_large %+v", first)
	}
	if got := w.listed(d); len(got) != 101 {
		t.Fatalf("listed %d compile warnings, want the 100 of the current bundle and bundle_too_large", len(got))
	}
	if n := w.renderFailures(d, ""); n != 0 {
		t.Fatalf("%d device.bundle_render_failed events for a refused bundle", n)
	}
	if s := w.attentionSince(d); s == nil || !s.Equal(first[0].createdAt) {
		t.Fatalf("attention since %v, want %v", s, first[0].createdAt)
	}

	w.exec("UPDATE managed_file SET content = $2 WHERE id = $1", big, strings.Repeat("y", bigFile+4096))
	w.mustCompile(statechange.ScopeOrg, w.org)
	second := w.tooLarge(d)
	if len(second) != 1 || second[0].bytes <= first[0].bytes || !second[0].createdAt.Equal(first[0].createdAt) {
		t.Fatalf("second refusal %+v after %+v: want one row with the larger bytes and the first created_at", second, first)
	}
	if got := w.listed(d); len(got) != 101 || w.bundleSeq(d) != seq {
		t.Fatalf("second refusal: listed %d, seq %d", len(got), w.bundleSeq(d))
	}
	if s := w.attentionSince(d); s == nil || !s.Equal(first[0].createdAt) {
		t.Fatalf("attention since %v after the second refusal, want %v", s, first[0].createdAt)
	}

	w.exec("UPDATE managed_file SET content = 'shrunk' WHERE id = $1", big)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if got := w.bundleSeq(d); got != seq+1 {
		t.Fatalf("seq %d after the configuration shrank, want %d", got, seq+1)
	}
	if got := w.listed(d); len(got) != 0 {
		t.Fatalf("warnings after the publish %+v", got)
	}
	if s := w.attentionSince(d); s != nil {
		t.Fatalf("bundle_too_large still listed since %v after the publish", s)
	}
}

// TestBundleSizeGuardSkipsUnchanged (plan M22 decision 67): a bundle whose content hash equals the published one is
// not checked again, even when the limit is now below its size: no too_large count, no warning change.
func TestBundleSizeGuardSkipsUnchanged(t *testing.T) {
	w := newWorld(t)
	w.managedFile("/etc/acme/big.conf", strings.Repeat("x", bigFile))
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	seq := w.bundleSeq(d)
	if seq != 1 {
		t.Fatalf("seq %d", seq)
	}
	w.restart(func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	metric := tooLargeMetric()
	w.mustCompile(statechange.ScopeDevice, d)
	if got := tooLargeMetric() - metric; got != 0 {
		t.Fatalf("too_large counted %v times for an unchanged bundle", got)
	}
	if got := w.warnings(d); len(got) != 0 || w.bundleSeq(d) != seq {
		t.Fatalf("unchanged bundle: warnings %+v, seq %d", got, w.bundleSeq(d))
	}
}

// TestBundleSizeGuardRolloutBackstop (plan M22 decision 70): a device outside the wave of an open configuration rollout
// gets the before-state of the staged files; when that makes its bundle too large it gets no bundle and is listed as
// bundle_too_large, while a device inside the wave publishes.
func TestBundleSizeGuardRolloutBackstop(t *testing.T) {
	w := newStagedWorld(t)
	w.restart(func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	w.exec(`UPDATE change_set SET before = jsonb_set(before, '{managed_files,"[null,\"/etc/acme/a.conf\"]",content}', to_jsonb($2::text))
		WHERE id = $1`, w.changeSet, strings.Repeat("o", bigFile))
	w.mustCompile(statechange.ScopeOrg, w.org)
	if w.bundleSeq(w.in) != 1 || len(w.tooLarge(w.in)) != 0 {
		t.Fatalf("device in the wave: seq %d, bundle_too_large %+v", w.bundleSeq(w.in), w.tooLarge(w.in))
	}
	if w.bundleSeq(w.out) != 0 || w.bundleRows(w.out) != 0 {
		t.Fatalf("device outside the wave got bundle seq %d", w.bundleSeq(w.out))
	}
	if got := w.tooLarge(w.out); len(got) != 1 || got[0].bytes <= guardLimit {
		t.Fatalf("device outside the wave: bundle_too_large %+v", got)
	}
	if w.attentionSince(w.out) == nil {
		t.Fatal("device outside the wave is not listed as bundle_too_large")
	}
}

// TestPublishRefusesOversizedEnvelope (plan M22 decision 66): publish does not commit an envelope above
// MaxEnvelopeBytes even when render did not refuse it; it counts the bundle as failed.
func TestPublishRefusesOversizedEnvelope(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	d := w.v2Device("{1,2}")
	failed := testutil.ToFloat64(compiler.MetricBundles.WithLabelValues("failed"))
	committed, err := w.comp.PublishPayload(context.Background(), w.org, d, 0, []byte(`{"x":"`+strings.Repeat("p", guardLimit)+`"}`))
	if err == nil || len(committed) != 0 {
		t.Fatalf("committed %v, error %v", committed, err)
	}
	if got := testutil.ToFloat64(compiler.MetricBundles.WithLabelValues("failed")) - failed; got != 1 {
		t.Fatalf("failed counted %v times, want 1", got)
	}
	if w.bundleSeq(d) != 0 || w.bundleRows(d) != 0 {
		t.Fatalf("oversized envelope committed: seq %d", w.bundleSeq(d))
	}
}

// outdatedRace runs an organization compile of a second compiler whose snapshot is read before change and whose writes
// follow a full compile of the first compiler after change, as an outdated compile at the same bundle_seq would
// (PDK-923). Both compilers run with guardLimit.
func (w *world) outdatedRace(change func()) {
	w.t.Helper()
	ctx := context.Background()
	compNew := w.comp
	w.restart(func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	compOld := w.comp
	events := []statechange.Event{{OrganizationID: w.org, Scope: statechange.ScopeOrg, ID: w.org}}
	read, release := pauseOnce(compOld)
	done := make(chan error, 1)
	go func() { done <- compOld.Compile(ctx, events) }()
	<-read
	change()
	newErr := compNew.Compile(ctx, events)
	release()
	if err := <-done; err != nil {
		w.t.Fatalf("the outdated compile: %v", err)
	}
	if newErr != nil {
		w.t.Fatalf("the newer compile: %v", newErr)
	}
}

// TestBundleTooLargeSurvivesOutdatedUnchangedCompile (PDK-923): an outdated compile renders the unchanged bundle and
// writes after a newer compile refused the grown one at the same bundle_seq; the bundle_too_large row and its attention
// condition stay.
func TestBundleTooLargeSurvivesOutdatedUnchangedCompile(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	w.managedFile("/etc/acme/small.conf", "small")
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	seq := w.bundleSeq(d)

	w.outdatedRace(func() { w.managedFile("/etc/acme/big.conf", strings.Repeat("x", bigFile)) })
	if got := w.bundleSeq(d); got != seq {
		t.Fatalf("seq %d, want the unchanged %d", got, seq)
	}
	if got := w.tooLarge(d); len(got) != 1 || got[0].bytes <= guardLimit {
		t.Fatalf("bundle_too_large %+v after the outdated compile, want the newer compile's row", got)
	}
	if w.attentionSince(d) == nil {
		t.Fatal("the device lost its bundle_too_large attention condition")
	}
}

// TestOutdatedBundleTooLargeIsNotRecorded (PDK-923): an outdated compile refuses a grown bundle and writes after a
// newer compile found the configuration shrunk back to the unchanged bundle at the same bundle_seq; no bundle_too_large
// row and no attention condition appear.
func TestOutdatedBundleTooLargeIsNotRecorded(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	w.managedFile("/etc/acme/small.conf", "small")
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	seq := w.bundleSeq(d)
	big := w.managedFile("/etc/acme/big.conf", strings.Repeat("x", bigFile))

	w.outdatedRace(func() { w.exec("DELETE FROM managed_file WHERE id = $1", big) })
	if got := w.bundleSeq(d); got != seq {
		t.Fatalf("seq %d, want the unchanged %d", got, seq)
	}
	if got := w.tooLarge(d); len(got) != 0 {
		t.Fatalf("an outdated compile recorded bundle_too_large %+v", got)
	}
	if s := w.attentionSince(d); s != nil {
		t.Fatalf("false bundle_too_large attention condition since %v", s)
	}
}

// TestOutdatedPublishAfterNewerTooLargeCompile (PDK-923a, order 1): an outdated compile renders a changed bundle below
// the limit and publishes after a newer compile refused the grown one at the same bundle_seq. The publish finds the
// newer judgement stamp, commits nothing and recompiles; the device keeps its bundle_seq and its bundle_too_large row.
func TestOutdatedPublishAfterNewerTooLargeCompile(t *testing.T) {
	w := newWorldConfig(t, func(c *compiler.Config) { c.MaxEnvelopeBytes = guardLimit })
	w.managedFile("/etc/acme/small.conf", "small")
	d := w.v2Device("{1,2}")
	w.mustCompile(statechange.ScopeOrg, w.org)
	seq := w.bundleSeq(d)
	w.managedFile("/etc/acme/other.conf", "other")

	w.outdatedRace(func() { w.managedFile("/etc/acme/big.conf", strings.Repeat("x", bigFile)) })
	if got := w.bundleSeq(d); got != seq || w.bundleRows(d) != 1 {
		t.Fatalf("seq %d (want the kept %d), %d bundle rows: the outdated compile published", got, seq, w.bundleRows(d))
	}
	if got := w.tooLarge(d); len(got) != 1 || got[0].bytes <= guardLimit {
		t.Fatalf("bundle_too_large %+v, want the newer compile's row", got)
	}
}
