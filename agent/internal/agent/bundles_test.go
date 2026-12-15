package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/apply"
	"github.com/phischl/paddock-mdm/agent/internal/commands"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// withSystem gives the agent an applier on a fake system with timesyncd running.
func withSystem(t *testing.T, a *Agent) *fakesys.System {
	t.Helper()
	sys := fakesys.New()
	sys.Packages["systemd-timesyncd"] = true
	sys.Units["systemd-timesyncd.service"] = &fakesys.Unit{State: "enabled", Active: true}
	sys.NTP = true
	m, err := reconcile.LoadManaged(a.d.Layout.Managed())
	if err != nil {
		t.Fatal(err)
	}
	a.d.Events = &reconcile.Events{Emit: a.event}
	a.d.Applier = apply.New(sys, m, a.d.Events).WithClock(func() time.Time { return a.d.Now() })
	a.d.Sys = sys
	return sys
}

func testBundle(t *testing.T, version int64, device string, content string) bundle.Bundle {
	t.Helper()
	tr, _ := bundle.TimeResource(bundle.TimeSpec{NTP: true})
	fr, _ := bundle.FileResource(bundle.FileSpec{Path: "/etc/motd", Mode: "0644", Owner: "root", Group: "root", Content: content})
	return bundle.Bundle{
		SchemaVersion: 1, BundleVersion: version, DeviceID: device, OrganizationID: testgw.OrgID,
		IssuedAt: time.Now(), Resources: []bundle.Resource{fr, tr},
	}
}

func eventsOf(g *testgw.Gateway, typ string) []protocol.Event {
	g.Mu.Lock()
	defer g.Mu.Unlock()
	var out []protocol.Event
	for _, e := range g.Events {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func TestBundleApplyAndEvents(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	g.OfferBundle(testgw.SignedBundleOffer(t, testBundle(t, 4, testgw.DeviceID, "hello\n")))

	a.Cycle(ctx)
	if string(sys.Files["/etc/motd"].Data) != "hello\n" || a.st.AppliedBundleVersion != 4 {
		t.Fatalf("bundle not applied: applied %d", a.st.AppliedBundleVersion)
	}
	applied := eventsOf(g, protocol.EventBundleApplied)
	if len(applied) != 1 || string(applied[0].Data) != `{"version":4,"changed":1,"errors":[],"mode":"enforce","resources":[{"id":"time","status":"applied"},{"id":"file:/etc/motd","status":"applied"}]}` {
		t.Fatalf("bundle.applied events %+v", applied)
	}
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("accepted events still spooled: %+v", pending)
	}
	st, _ := state.Load(a.d.Layout.State())
	if st.AppliedBundleVersion != 4 || st.EventSeq != 1 {
		t.Fatalf("persisted state %+v", st)
	}
	if _, err := os.Stat(a.d.Layout.Bundle()); err != nil {
		t.Fatalf("bundle not cached: %v", err)
	}

	// The next check-ins offer the same version: nothing is downloaded or applied again.
	sys.TakeCalls()
	a.Cycle(ctx)
	if calls := sys.TakeCalls(); len(calls) != 0 || len(eventsOf(g, protocol.EventBundleApplied)) != 1 {
		t.Fatalf("applied again: %v", calls)
	}

	// A restarted agent picks up the cached bundle for the drift loop.
	b, err := New(a.d)
	if err != nil || b.current == nil || b.current.BundleVersion != 4 {
		t.Fatalf("restart: current %+v, %v", b.current, err)
	}
}

func TestBundleRejected(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	g.OfferBundle(testgw.SignedBundleOffer(t, testBundle(t, 2, "0190f000-0000-7000-8000-0000000000ee", "x")))
	a.Cycle(ctx)
	a.Cycle(ctx)
	rejected := eventsOf(g, protocol.EventBundleRejected)
	if len(rejected) != 1 || string(rejected[0].Data) != `{"reason":"wrong_device","version":2}` {
		t.Fatalf("bundle.rejected events (want exactly one) %+v", rejected)
	}
	if a.st.AppliedBundleVersion != 0 || len(sys.TakeCalls()) != 0 {
		t.Fatal("a rejected bundle changed state or system")
	}

	env, _ := testgw.SignedBundle(t, testBundle(t, 3, testgw.DeviceID, "x"))
	g.OfferBundle(3, env, "0000")
	a.Cycle(ctx)
	if r := eventsOf(g, protocol.EventBundleRejected); len(r) != 2 || string(r[1].Data) != `{"reason":"sha256_mismatch","version":3}` {
		t.Fatalf("sha256 mismatch: %+v", r)
	}
}

// TestBundleWithUnknownResourceType: a bundle with a resource type the agent has no reconciler for is rejected as a
// whole; none of its known resources is applied (plan M3b decision 4).
func TestBundleWithUnknownResourceType(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	b := testBundle(t, 2, testgw.DeviceID, "x")
	b.SchemaVersion = bundle.SchemaVersion2
	b.Resources = append(b.Resources, bundle.Resource{ID: "firewall", Type: "firewall", Spec: json.RawMessage(`{}`)})
	g.OfferBundle(testgw.SignedBundleOffer(t, b))
	a.Cycle(ctx)
	rejected := eventsOf(g, protocol.EventBundleRejected)
	if len(rejected) != 1 || string(rejected[0].Data) != `{"reason":"unknown_resource_type","version":2}` {
		t.Fatalf("bundle.rejected events %+v", rejected)
	}
	if a.st.AppliedBundleVersion != 0 || len(sys.TakeCalls()) != 0 {
		t.Fatal("a bundle with an unknown resource type was applied partially")
	}
}

func TestEventsStaySpooledUntilAccepted(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	withSystem(t, a)
	g.EventsFail = http.StatusServiceUnavailable
	g.OfferBundle(testgw.SignedBundleOffer(t, testBundle(t, 1, testgw.DeviceID, "x")))
	a.Cycle(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 1 {
		t.Fatalf("spool %+v", pending)
	}
	g.Mu.Lock()
	g.EventsFail = 0
	g.Mu.Unlock()
	a.Cycle(ctx)
	a.Cycle(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 || len(eventsOf(g, protocol.EventBundleApplied)) != 1 {
		t.Fatalf("spool %+v, sent %v", pending, g.EventTypes())
	}
}

func TestDriftLoop(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	g.OfferBundle(testgw.SignedBundleOffer(t, testBundle(t, 1, testgw.DeviceID, "managed\n")))
	a.Cycle(ctx)
	a.drift(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("drift without changes spooled %+v", pending)
	}
	sys.Files["/etc/motd"].Data = []byte("local edit\n")
	sys.NTP = false
	a.drift(ctx)
	if string(sys.Files["/etc/motd"].Data) != "managed\n" || !sys.NTP {
		t.Fatal("drift not corrected")
	}
	pending, _ := a.d.Spool.Pending()
	if len(pending) != 1 || pending[0].Type != protocol.EventConfigDriftCorrected {
		t.Fatalf("spool %+v", pending)
	}
	var data struct {
		ResourceIDs []string `json:"resource_ids"`
	}
	_ = json.Unmarshal(pending[0].Data, &data)
	if !slices.Equal(data.ResourceIDs, []string{"time", "file:/etc/motd"}) {
		t.Fatalf("resource_ids %v", data.ResourceIDs)
	}
}

// TestDriftRetriesPendingTriggers: a failed trigger backs off, is retried by a drift pass after its backoff although
// no resource drifted, and its success is sent as a drift correction of the file (plan M22 decisions 12, 75 and 77).
func TestDriftRetriesPendingTriggers(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	now := time.Now()
	a.d.Now = func() time.Time { return now }
	sys.Units["app.service"] = &fakesys.Unit{State: "enabled", Active: true}
	b := testBundle(t, 1, testgw.DeviceID, "managed\n")
	fr, err := bundle.FileResource(bundle.FileSpec{Path: "/etc/app.conf", Mode: "0644", Owner: "root", Group: "root", Content: "x",
		Triggers: []string{"restart_unit:app.service"}})
	if err != nil {
		t.Fatal(err)
	}
	b.Resources = append(b.Resources, fr)
	sys.FailCmd = "systemctl try-restart app.service"
	g.OfferBundle(testgw.SignedBundleOffer(t, b))
	a.Cycle(ctx)
	sys.FailCmd = ""
	sys.TakeCalls()
	before, _ := a.d.Spool.Pending()
	a.drift(ctx)
	if calls := sys.TakeCalls(); len(calls) != 0 || a.d.Applier.TriggersDue() {
		t.Fatalf("a drift pass within the backoff ran %v", calls)
	}
	now = now.Add(5 * time.Minute)
	a.drift(ctx)
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl try-restart app.service"}) {
		t.Fatalf("drift ran %v", calls)
	}
	after, _ := a.d.Spool.Pending()
	if len(after) != len(before)+1 || after[len(after)-1].Type != protocol.EventConfigDriftCorrected {
		t.Fatalf("spool %+v", after[len(before):])
	}
	var data struct {
		ResourceIDs []string `json:"resource_ids"`
	}
	_ = json.Unmarshal(after[len(after)-1].Data, &data)
	if !slices.Equal(data.ResourceIDs, []string{"file:/etc/app.conf"}) {
		t.Fatalf("resource_ids %v", data.ResourceIDs)
	}
}

// TestReportOnlyBundle (plan M11 decision 9): a report-only bundle is recorded and cached like an enforced one and
// reported with mode report_only, but changes nothing, and the drift loop leaves the device alone while it is
// current; the next enforced bundle applies normally.
func TestReportOnlyBundle(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	sys.Files["/etc/motd"] = &fakesys.File{Data: []byte("local\n"), Mode: 0o644}
	sys.NTP = false
	b := testBundle(t, 4, testgw.DeviceID, "managed\n")
	b.Mode = bundle.ModeReportOnly
	g.OfferBundle(testgw.SignedBundleOffer(t, b))

	a.Cycle(ctx)
	if calls := sys.TakeCalls(); len(calls) != 0 || string(sys.Files["/etc/motd"].Data) != "local\n" || sys.NTP {
		t.Fatalf("report-only bundle changed the device: %v", calls)
	}
	if st, _ := state.Load(a.d.Layout.State()); st.AppliedBundleVersion != 4 || a.current == nil || a.current.Mode != bundle.ModeReportOnly {
		t.Fatalf("state %+v", st)
	}
	if _, err := os.Stat(a.d.Layout.Bundle()); err != nil {
		t.Fatalf("bundle not cached: %v", err)
	}
	applied := eventsOf(g, protocol.EventBundleApplied)
	var rep apply.Report
	if len(applied) != 1 || json.Unmarshal(applied[0].Data, &rep) != nil || rep.Mode != protocol.BundleModeReportOnly || rep.Changed != 0 ||
		len(rep.Resources) != 2 || rep.Resources[0].Status != protocol.ResourcePending || rep.Resources[1].Status != protocol.ResourcePending {
		t.Fatalf("bundle.applied %+v", applied)
	}

	a.drift(ctx)
	if calls := sys.TakeCalls(); len(calls) != 0 || string(sys.Files["/etc/motd"].Data) != "local\n" {
		t.Fatalf("drift corrected a report-only bundle: %v", calls)
	}
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("drift spooled %+v", pending)
	}
	if r, err := New(a.d); err != nil || !r.reportOnly() {
		t.Fatalf("restart: the cached bundle is not report-only (%v)", err)
	}

	enforced := testBundle(t, 5, testgw.DeviceID, "managed\n")
	g.OfferBundle(testgw.SignedBundleOffer(t, enforced))
	a.Cycle(ctx)
	if string(sys.Files["/etc/motd"].Data) != "managed\n" || !sys.NTP || a.st.AppliedBundleVersion != 5 {
		t.Fatal("the enforced bundle after a report-only one was not applied")
	}
	sys.Files["/etc/motd"].Data = []byte("local\n")
	a.drift(ctx)
	if string(sys.Files["/etc/motd"].Data) != "managed\n" {
		t.Fatal("drift not corrected under the enforced bundle")
	}
}

// readCounter counts the file reads of the reconcilers, which every plan does.
type readCounter struct {
	*fakesys.System
	reads int
}

func (r *readCounter) ReadFile(path string) ([]byte, fs.FileInfo, error) {
	r.reads++
	return r.System.ReadFile(path)
}

// TestDriftSkipsReportOnlyBundle: the drift loop does not even plan a report-only bundle; it does an enforced one.
func TestDriftSkipsReportOnlyBundle(t *testing.T) {
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	m, err := reconcile.LoadManaged(a.d.Layout.Managed())
	if err != nil {
		t.Fatal(err)
	}
	counter := &readCounter{System: sys}
	a.d.Applier = apply.New(counter, m, a.d.Events)
	b := testBundle(t, 1, testgw.DeviceID, "managed\n")
	b.Mode = bundle.ModeReportOnly
	a.current = &b
	a.drift(context.Background())
	if counter.reads != 0 {
		t.Fatalf("drift planned a report-only bundle: %d reads", counter.reads)
	}
	b.Mode = bundle.ModeEnforce
	a.drift(context.Background())
	if counter.reads == 0 {
		t.Fatal("drift did not plan an enforced bundle")
	}
}

// TestSessionLogins: a directory user's session is reported once per 24 h with username and time only; local
// accounts and the greeter are never reported (plan M3b decision 11).
func TestSessionLogins(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	sys.Files["/etc/passwd"] = &fakesys.File{Data: []byte("paddock:x:1000:1000::/home/paddock:/bin/bash\n"), Mode: 0o644}
	// Himmelblau lists users of its domain by their short name.
	sys.Sessions = []fakesys.Session{
		{ID: "c1", UID: 60578, User: "gdm-greeter", Class: "greeter"},
		{ID: "4", UID: 1000, User: "paddock", Class: "user"},
		{ID: "7", UID: 811622788, User: "dave", Class: "user"},
	}
	now := time.Date(2026, 10, 4, 8, 0, 0, 0, time.UTC)
	a.d.Now = func() time.Time { return now }
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("reported without a login resource: %+v", pending)
	}
	login, err := bundle.LoginResource(bundle.LoginSpec{Provider: bundle.ProviderHimmelblau, Himmelblau: bundle.HimmelblauSpec{Domain: "acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	a.current = &bundle.Bundle{Resources: []bundle.Resource{login}}
	// The short name is reported as the UPN only once NSS resolves the UPN to the session's UID.
	sys.Passwd = map[string]int{"dave@acme.test": 1234}
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("reported with a UPN of another UID: %+v", pending)
	}
	delete(a.st.SessionsReported, "dave")
	sys.Passwd["dave@acme.test"] = 811622788
	a.trackSessions(ctx)
	a.trackSessions(ctx)
	pending, _ := a.d.Spool.Pending()
	if len(pending) != 1 || pending[0].Type != protocol.EventSessionLogin || string(pending[0].Data) != `{"username":"dave@acme.test","at":"2026-10-04T08:00:00Z"}` {
		t.Fatalf("spool %+v", pending)
	}
	st, _ := state.Load(a.d.Layout.State())
	if !st.SessionsReported["dave"].Equal(now) {
		t.Fatalf("persisted %v", st.SessionsReported)
	}
	now = now.Add(24 * time.Hour)
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 2 {
		t.Fatalf("not reported again after 24 h: %+v", pending)
	}
}

// TestSessionLoginsRejectForeignGetentOutput: a log line on getent's stdout (PDK-892) is not read as the UPN's entry;
// the session is reported once getent answers cleanly.
func TestSessionLoginsRejectForeignGetentOutput(t *testing.T) {
	ctx := context.Background()
	a := newAgent(t, testgw.New(t))
	sys := withSystem(t, a)
	sys.Files["/etc/passwd"] = &fakesys.File{Data: []byte("paddock:x:1000:1000::/home/paddock:/bin/bash\n"), Mode: 0o644}
	sys.Sessions = []fakesys.Session{{ID: "7", UID: 811622788, User: "dave", Class: "user"}}
	a.d.Now = func() time.Time { return time.Date(2026, 10, 4, 8, 0, 0, 0, time.UTC) }
	login, err := bundle.LoginResource(bundle.LoginSpec{Provider: bundle.ProviderHimmelblau, Himmelblau: bundle.HimmelblauSpec{Domain: "acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	a.current = &bundle.Bundle{Resources: []bundle.Resource{login}}
	sys.Passwd = map[string]int{"dave@acme.test": 811622788}
	sys.GetentNoise = "2026-11-08T05:01:13.152453Z ERROR Unix socket stream setup error while connecting to " +
		"/var/run/himmelblaud/socket -> Os { code: 111, kind: ConnectionRefused, message: \"Connection refused\" }\n"
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("reported from foreign getent output: %+v", pending)
	}
	delete(a.st.SessionsReported, "dave")
	sys.GetentNoise = ""
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 1 || string(pending[0].Data) != `{"username":"dave@acme.test","at":"2026-10-04T08:00:00Z"}` {
		t.Fatalf("spool %+v", pending)
	}
}

// TestSessionLoginsUnresolvedLogsUIDOnly: a session whose UPN does not resolve is logged with a fixed message and its
// UID, never with the user's name or getent's passwd output (CodeQL go/clear-text-logging).
func TestSessionLoginsUnresolvedLogsUIDOnly(t *testing.T) {
	ctx := context.Background()
	a := newAgent(t, testgw.New(t))
	sys := withSystem(t, a)
	sys.Files["/etc/passwd"] = &fakesys.File{Data: []byte("paddock:x:1000:1000::/home/paddock:/bin/bash\n"), Mode: 0o644}
	sys.Sessions = []fakesys.Session{{ID: "7", UID: 811622788, User: "dave", Class: "user"}}
	a.d.Now = func() time.Time { return time.Date(2026, 10, 4, 8, 0, 0, 0, time.UTC) }
	login, err := bundle.LoginResource(bundle.LoginSpec{Provider: bundle.ProviderHimmelblau, Himmelblau: bundle.HimmelblauSpec{Domain: "acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	a.current = &bundle.Bundle{Resources: []bundle.Resource{login}}
	sys.Passwd = map[string]int{"dave@acme.test": 1234}
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("reported with a UPN of another UID: %+v", pending)
	}
	out := buf.String()
	if !strings.Contains(out, "session.login not reported") || !strings.Contains(out, "uid=811622788") {
		t.Fatalf("no warning with the session's UID: %q", out)
	}
	// The second poll logs the session as skipped ("already reported"); that line must not carry the name either.
	a.trackSessions(ctx)
	out = buf.String()
	if !strings.Contains(out, "session not reported") || !strings.Contains(out, "already reported") {
		t.Fatalf("no skip line on the second poll: %q", out)
	}
	for _, leak := range []string{"dave", "1234", "error="} {
		if strings.Contains(out, leak) {
			t.Fatalf("log carries %q: %q", leak, out)
		}
	}
}

// TestSkippedSessionsLoggedOncePerSessionAndReason (PDK-774): a skipped session is logged on the first poll that sees
// it, not on the polls after, and again when its reason changes.
func TestSkippedSessionsLoggedOncePerSessionAndReason(t *testing.T) {
	ctx := context.Background()
	a := newAgent(t, testgw.New(t))
	sys := withSystem(t, a)
	sys.Files["/etc/passwd"] = &fakesys.File{Data: []byte("paddock:x:1000:1000::/home/paddock:/bin/bash\n"), Mode: 0o644}
	sys.Sessions = []fakesys.Session{
		{ID: "c1", UID: 60578, User: "gdm-greeter", Class: "greeter"},
		{ID: "4", UID: 1000, User: "paddock", Class: "user"},
	}
	a.d.Now = func() time.Time { return time.Date(2026, 10, 4, 8, 0, 0, 0, time.UTC) }
	login, err := bundle.LoginResource(bundle.LoginSpec{Provider: bundle.ProviderHimmelblau, Himmelblau: bundle.HimmelblauSpec{Domain: "acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	a.current = &bundle.Bundle{Resources: []bundle.Resource{login}}
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for range 3 {
		a.trackSessions(ctx)
	}
	out := buf.String()
	if n := strings.Count(out, "reason=\"local account\""); n != 1 {
		t.Fatalf("local account skip logged %d times, want 1: %q", n, out)
	}
	if n := strings.Count(out, "reason=\"not a user session\""); n != 1 {
		t.Fatalf("greeter skip logged %d times, want 1: %q", n, out)
	}
	buf.Reset()
	sys.Sessions = sys.Sessions[:1]
	a.trackSessions(ctx)
	if strings.Contains(buf.String(), "session not reported") {
		t.Fatalf("a session already logged was logged again: %q", buf.String())
	}
}

// TestSessionLoginsEverySession (plan M8d decision 17): with report_every_session two sessions of the same user are
// two session.login events with their session start times; a session that ends is pruned, and a new one is reported.
func TestSessionLoginsEverySession(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	sys.Files["/etc/passwd"] = &fakesys.File{Data: []byte("paddock:x:1000:1000::/home/paddock:/bin/bash\n"), Mode: 0o644}
	sys.Passwd = map[string]int{"dave@acme.test": 811622788}
	sys.Sessions = []fakesys.Session{
		{ID: "7", UID: 811622788, User: "dave", Class: "user", Timestamp: "Sun 2026-10-04 07:30:00 UTC"},
		{ID: "9", UID: 811622788, User: "dave", Class: "user"},
		{ID: "4", UID: 1000, User: "paddock", Class: "user"},
	}
	now := time.Date(2026, 10, 4, 8, 0, 0, 0, time.UTC)
	a.d.Now = func() time.Time { return now }
	login, err := bundle.LoginResource(bundle.LoginSpec{Provider: bundle.ProviderHimmelblau,
		Himmelblau: bundle.HimmelblauSpec{Domain: "acme.test"}, ReportEverySession: true})
	if err != nil {
		t.Fatal(err)
	}
	a.current = &bundle.Bundle{Resources: []bundle.Resource{login}}
	a.trackSessions(ctx)
	a.trackSessions(ctx)
	pending, _ := a.d.Spool.Pending()
	if len(pending) != 2 || string(pending[0].Data) != `{"username":"dave@acme.test","at":"2026-10-04T07:30:00Z"}` ||
		string(pending[1].Data) != `{"username":"dave@acme.test","at":"2026-10-04T08:00:00Z"}` {
		t.Fatalf("spool %+v", pending)
	}
	sys.Sessions = sys.Sessions[1:]
	now = now.Add(time.Minute)
	a.trackSessions(ctx)
	if _, ok := a.st.SessionsReported["dave\x007"]; ok {
		t.Fatal("the ended session was not pruned")
	}
	sys.Sessions = append(sys.Sessions, fakesys.Session{ID: "11", UID: 811622788, User: "dave", Class: "user"})
	a.trackSessions(ctx)
	if pending, _ := a.d.Spool.Pending(); len(pending) != 3 {
		t.Fatalf("a new session was not reported: %+v", pending)
	}
}

// TestCheckinReportsRevokeCapabilities (PDK-009): the check-in health carries what the installed paddock-revoke
// understands; when the call fails — a build before PDK-009 (unknown command), a missing paddock-revoke — the field
// is not reported at all, so that the server keeps the last value (review round 1).
func TestCheckinReportsRevokeCapabilities(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	binary := a.d.Layout.RevokeBinary()
	a.Cycle(ctx)
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n[ \"$1\" = capabilities ] && echo '{\"capabilities\":[\"volumes\"]}' && exit 0\nexit 1\n"
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil { //nolint:gosec // a test executable
		t.Fatal(err)
	}
	a.Cycle(ctx)
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'usage' >&2\nexit 1\n"), 0o755); err != nil { //nolint:gosec // a test executable
		t.Fatal(err)
	}
	a.Cycle(ctx)
	var got []string
	for _, c := range g.Checkins {
		var h map[string]json.RawMessage
		if err := json.Unmarshal(c.Req.Health, &h); err != nil {
			t.Fatalf("health %s: %v", c.Req.Health, err)
		}
		raw, ok := h["revoke_capabilities"]
		if !ok {
			raw = []byte("absent")
		}
		got = append(got, string(raw))
	}
	if !slices.Equal(got, []string{"absent", `["volumes"]`, "absent"}) {
		t.Fatalf("capabilities %q", got)
	}
}

// TestCheckinReportsSudoFlavor: the check-in health carries the active sudo implementation.
func TestCheckinReportsSudoFlavor(t *testing.T) {
	ctx := context.Background()
	g := testgw.New(t)
	a := newAgent(t, g)
	sys := withSystem(t, a)
	a.Cycle(ctx)
	sys.Links = map[string]string{"/usr/bin/sudo": "/usr/lib/cargo/bin/sudo", "/usr/sbin/visudo": "/usr/lib/cargo/bin/visudo"}
	sys.SudoVersions = map[string]string{"/usr/lib/cargo/bin/sudo": "sudo-rs 0.2.13-0ubuntu1.2\n"}
	a.Cycle(ctx)
	var flavors []string
	for _, c := range g.Checkins {
		var h struct {
			SudoFlavor string `json:"sudo_flavor"`
		}
		if err := json.Unmarshal(c.Req.Health, &h); err != nil {
			t.Fatalf("health %s: %v", c.Req.Health, err)
		}
		flavors = append(flavors, h.SudoFlavor)
	}
	if !slices.Equal(flavors, []string{"classic", "sudo-rs"}) {
		t.Fatalf("sudo flavors %v", flavors)
	}
}

// snapshotTree records the mode, mtime and content of every entry under root.
func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := info.Mode().String() + " " + info.ModTime().Format(time.RFC3339Nano)
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path) //nolint:gosec // test temp dir
			if err != nil {
				return err
			}
			entry += " " + string(data)
		}
		out[path] = entry
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPlanCurrentWritesNothing (PDK-081): `paddockd plan` runs next to the daemon, so it must not report the daemon's
// running install_now as interrupted or write any file under the layout.
func TestPlanCurrentWritesNothing(t *testing.T) {
	g := testgw.New(t)
	a := newAgent(t, g)
	withSystem(t, a)
	g.OfferBundle(testgw.SignedBundleOffer(t, testBundle(t, 4, testgw.DeviceID, "hello\n")))
	a.Cycle(context.Background())
	params, _ := json.Marshal(command.InstallNowParams{Packages: []string{"htop"}})
	if status, _ := a.installNowCommand(context.Background(), &command.Command{CommandID: "c-running", Params: params}); status != commands.Deferred {
		t.Fatalf("status %q", status)
	}
	stateBefore, err := os.ReadFile(a.d.Layout.State())
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, a.d.Layout.Root)

	plan, version, err := PlanCurrent(context.Background(), a.d.Layout)
	if err != nil || version != 4 || len(plan) == 0 {
		t.Fatalf("PlanCurrent = %+v, %d, %v", plan, version, err)
	}

	stateAfter, err := os.ReadFile(a.d.Layout.State())
	if err != nil || string(stateAfter) != string(stateBefore) {
		t.Fatalf("state file changed:\n%s\nwant\n%s (%v)", stateAfter, stateBefore, err)
	}
	after := snapshotTree(t, a.d.Layout.Root)
	for path, entry := range before {
		if after[path] != entry {
			t.Errorf("%s changed: %q -> %q", path, entry, after[path])
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s created", path)
		}
	}
	st, err := state.Load(a.d.Layout.State())
	if err != nil || len(st.PendingInstalls) != 1 || st.PendingInstalls[0].CommandID != "c-running" || len(st.CommandResults) != 0 {
		t.Fatalf("pending install_now lost: %+v %v", st, err)
	}
}
