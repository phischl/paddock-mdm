package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/reboot"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/bundle"
)

// rebootSys records the restart calls the fake system does not know.
type rebootSys struct {
	*fakesys.System
	reboots [][]string
}

func (s *rebootSys) Systemctl(ctx context.Context, args ...string) (string, int, error) {
	if len(args) > 0 && args[0] == "reboot" {
		s.reboots = append(s.reboots, args)
		return "", 0, nil
	}
	return s.System.Systemctl(ctx, args...)
}

// rebootAgent is an enrolled agent with a fake clock, a pending restart since two days and an enforce policy with a
// one-day deadline.
func rebootAgent(t *testing.T) (*Agent, *rebootSys, *time.Time) {
	t.Helper()
	a := newAgent(t, testgw.New(t))
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	sys := &rebootSys{System: fakesys.New()}
	a.d.Sys = sys
	a.d.Now = func() time.Time { return now }
	start := now
	a.d.Uptime = func() (time.Duration, string, error) { return time.Hour + now.Sub(start), "boot-1", nil }
	a.d.RebootInhibitors = func(context.Context) ([]reboot.Inhibitor, error) { return nil, nil }
	a.current = &bundle.Bundle{BundleVersion: 1, Reboot: &bundle.Reboot{Mode: bundle.RebootModeEnforce, DeadlineDays: 1,
		MaxDeferrals: 1, DeferralHours: 24}}
	a.reboot = a.newRebootManager()
	if err := fsutil.WriteFile(a.d.Layout.RebootRequired(), nil, 0o644, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.WriteFile(a.d.Layout.Join(reboot.StateFile),
		[]byte(`{"pending_since":"`+now.Add(-48*time.Hour).Format(time.RFC3339)+`"}`), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	a.reboot.Start(context.Background())
	return a, sys, &now
}

// TestRebootWiring: the run loop's tick warns, restarts at the restart moment with the one allowed command line and
// reports the pending restart in health; without the flag health carries no reboot object (plan M20 decisions 8a and
// 13).
func TestRebootWiring(t *testing.T) {
	a, sys, now := rebootAgent(t)
	ctx := context.Background()
	a.tickReboot(ctx)
	r := a.d.Health.Report()
	if !r.RebootRequired || r.Reboot == nil || r.Reboot.State != reboot.StateScheduled || r.Reboot.DueAt == nil ||
		!r.Reboot.DueAt.Equal(now.Add(reboot.FinalWarning)) || len(sys.reboots) != 0 {
		t.Fatalf("health %+v / %+v, reboots %q", r, r.Reboot, sys.reboots)
	}
	*now = now.Add(reboot.FinalWarning)
	a.tickReboot(ctx)
	if len(sys.reboots) != 1 || !slices.Equal(sys.reboots[0], []string{"reboot", "--check-inhibitors=no"}) {
		t.Fatalf("reboots %q", sys.reboots)
	}
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("events before the restart: %+v", pending)
	}
	if err := os.Remove(a.d.Layout.RebootRequired()); err != nil {
		t.Fatal(err)
	}
	a.tickReboot(ctx)
	if r := a.d.Health.Report(); r.RebootRequired || r.Reboot != nil {
		t.Fatalf("health without the flag %+v", r)
	}
}

// TestRebootHeldByAgentCondition: a condition of decision 9 the agent knows holds the restart off at the restart
// moment, without an event.
func TestRebootHeldByAgentCondition(t *testing.T) {
	a, sys, now := rebootAgent(t)
	a.st.PendingUninstall = &state.PendingUninstall{CommandID: "c-1"}
	a.tickReboot(context.Background())
	*now = now.Add(reboot.FinalWarning)
	a.tickReboot(context.Background())
	if len(sys.reboots) != 0 || a.d.Health.Report().Reboot.State != reboot.StateBlocked {
		t.Fatalf("reboots %q, health %+v", sys.reboots, a.d.Health.Report().Reboot)
	}
	if pending, _ := a.d.Spool.Pending(); len(pending) != 0 {
		t.Fatalf("events %+v", pending)
	}
}

// TestRebootBlocked: each condition of plan M20 decision 9 alone holds a restart off; none holds it on an idle device.
func TestRebootBlocked(t *testing.T) {
	ctx := context.Background()
	for name, set := range map[string]func(t *testing.T, a *Agent){
		"conversion prepared": func(_ *testing.T, a *Agent) {
			a.st.Conversion = &state.DiskConversion{Phase: state.ConversionPrepared}
		},
		"conversion encrypting": func(_ *testing.T, a *Agent) {
			a.st.Conversion = &state.DiskConversion{Phase: state.ConversionEncrypting}
		},
		"conversion cleanup":   func(_ *testing.T, a *Agent) { a.st.Conversion = &state.DiskConversion{CleanupPending: true} },
		"conversion queued":    func(_ *testing.T, a *Agent) { a.conversionBusy = true },
		"reencryption running": func(_ *testing.T, a *Agent) { a.helperRunning = true },
		"agent update requested": func(t *testing.T, a *Agent) {
			writeTestFile(t, a.d.Layout.UpdateRequest(), "{}")
		},
		"agent update on probation": func(t *testing.T, a *Agent) { writeTestFile(t, a.d.Layout.Probation(), "{}") },
		"supervisor upgrade": func(t *testing.T, a *Agent) {
			writeTestFile(t, a.d.Layout.SupervisorUpgrade(), `{"started_at":"`+a.d.Now().Format(time.RFC3339)+`"}`)
		},
		"uninstall": func(_ *testing.T, a *Agent) { a.st.PendingUninstall = &state.PendingUninstall{CommandID: "c-1"} },
		"revocation handed over": func(_ *testing.T, a *Agent) {
			a.st.HandedRevocations = map[string]time.Time{"h": a.d.Now().Add(-23 * time.Hour)}
		},
		"install_now running": func(_ *testing.T, a *Agent) {
			a.st.PendingInstalls = []state.PendingInstall{{CommandID: "c-2", Packages: []string{"nano"}}}
		},
		"dpkg lock held": func(t *testing.T, a *Agent) { holdLock(t, a.d.Layout.Join(reconcile.DpkgFrontendLock)) },
		"report only":    func(_ *testing.T, a *Agent) { a.current.Mode = bundle.ModeReportOnly },
	} {
		t.Run(name, func(t *testing.T) {
			a, _, _ := rebootAgent(t)
			if got := a.rebootBlocked(ctx); got != "" {
				t.Fatalf("idle device held: %q", got)
			}
			set(t, a)
			if got := a.rebootBlocked(ctx); got == "" {
				t.Fatal("not held")
			}
		})
	}
	t.Run("old revocation and stored self-lock", func(t *testing.T) {
		a, _, _ := rebootAgent(t)
		a.st.HandedRevocations = map[string]time.Time{"old": a.d.Now().Add(-25 * time.Hour), "lock": a.d.Now()}
		a.st.StoredRevocations = map[string]bool{"lock": true}
		if got := a.rebootBlocked(ctx); got != "" {
			t.Fatalf("held: %q", got)
		}
	})
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := fsutil.WriteFile(path, []byte(content), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
}

// holdLock takes an open-file-description write lock on path for the test: dpkg's record lock as another process
// would hold it (the probe's own F_GETLK ignores the traditional locks of its own process).
func holdLock(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // test file below t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	lk := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lk); err != nil {
		t.Fatal(err)
	}
}
