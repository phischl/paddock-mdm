// Command paddockd is the Paddock agent (plan M2b §3.1). `paddockd run` is started only by paddock-supervisor;
// `paddockd enroll` is run once by an operator; `paddockd self-test` is run by the supervisor before it switches to
// a new version; `paddockd disk-setup` is run once at the first boot by paddock-disk-setup.service (plan M4b).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/agent"
	"github.com/phischl/paddock-mdm/agent/internal/buildinfo"
	"github.com/phischl/paddock-mdm/agent/internal/client"
	"github.com/phischl/paddock-mdm/agent/internal/config"
	"github.com/phischl/paddock-mdm/agent/internal/disksetup"
	"github.com/phischl/paddock-mdm/agent/internal/encrypt"
	"github.com/phischl/paddock-mdm/agent/internal/enroll"
	"github.com/phischl/paddock-mdm/agent/internal/identity"
	"github.com/phischl/paddock-mdm/agent/internal/luks"
	"github.com/phischl/paddock-mdm/agent/internal/osupdates"
	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/agent/internal/preflight"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/release"
	"github.com/phischl/paddock-mdm/agent/internal/selftest"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/supervisorpkg"
	"github.com/phischl/paddock-mdm/agent/internal/triggers"
	"github.com/phischl/paddock-mdm/agent/internal/uninstall"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

const usage = `usage: paddockd [--root DIR] <command> [flags]

commands:
  enroll --config FILE [--remove-config] [--no-wait] [--proxy URL]
                 enroll this device (root only); exit 0 active, 2 pending, 3 rejected, 1 error
  preflight [--json] [--config FILE] [--proxy URL]
                 check this device before adopting it (read-only; with --config also the server); exit 0 when no
                 check fails, 1 otherwise
  run            run the agent (started by paddock-supervisor)
  self-test      check this binary against the device's configuration; JSON report, exit 0 or 1
  plan           show what applying the last applied bundle again would change (read-only); JSON report
  updates run    install the regular updates and record the result for the agent (paddock-updates.timer)
  disk-setup     ask for the boot PIN on the console and enroll TPM2+PIN (first boot, paddock-disk-setup.service)
  supervisor-upgrade --deb FILE --from VERSION
                 install a staged paddock-supervisor package and roll it back when the agent does not check in
                 (started by the agent in the transient unit paddock-supervisor-upgrade)
  uninstall --plan FILE
                 remove Paddock from this device as the accepted uninstall command says and report it
                 (started by the agent in the transient unit paddock-uninstall)
  unenroll --release FILE
                 remove Paddock with a release file an administrator downloaded (root only): the running agent
                 verifies the signed command and starts the removal; exit 0 started, 1 refused or error (the file
                 was not used and the device showed no removal when checked; also not root or another run busy,
                 without that check), 2 usage, 3 accepted and deferred (the removal starts
                 on its own once the cause has passed, also without a connection, or a removal accepted earlier
                 waits for the server), 4 the file was not used but the device shows a removal pending, running
                 or ran, 5 the agent took the file but its answer did not arrive (outcome unknown); a removal
                 already pending is always reported
  encrypt-abort  abandon a prepared in-place encryption before the restart (root only): the running agent removes
                 the module and the conversion key and rebuilds the initrd; exit 0 aborted, 2 refused, 1 error
  encrypt-resume [--partition DEV]
                 encrypt the rest of the disk after the conversion restart, pausing on battery (started by the agent
                 in the transient unit paddock-encrypt-resume); exit 0 completed, 1 failed, 143 stopped by SIGTERM
  version        print the version
`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, stdout io.Writer) int {
	global := flag.NewFlagSet("paddockd", flag.ContinueOnError)
	global.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	root := global.String("root", "/", "resolve all device paths below DIR (tests only)")
	if err := global.Parse(args); err != nil || global.NArg() == 0 {
		global.Usage()
		return 1
	}
	layout := paths.Layout{Root: *root}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd, rest := global.Arg(0), global.Args()[1:]
	switch cmd {
	case "version":
		_, _ = fmt.Fprintln(stdout, buildinfo.Version)
		return 0
	case "enroll":
		return runEnroll(ctx, layout, rest)
	case "preflight":
		return runPreflight(ctx, layout, rest, stdout)
	case "run":
		return runAgent(ctx, layout)
	case "plan":
		return runPlan(ctx, layout, stdout)
	case "disk-setup":
		return runDiskSetup(ctx, layout)
	case "updates":
		return runUpdates(ctx, layout, rest)
	case "supervisor-upgrade":
		return runSupervisorUpgrade(ctx, layout, rest)
	case "uninstall":
		return runUninstall(ctx, layout, rest)
	case "unenroll":
		return runUnenroll(ctx, layout, rest, stdout, unenrollDeps{now: time.Now, sleep: sleep, unitState: uninstallUnitState})
	case "encrypt-abort":
		return runEncryptAbort(ctx, layout, rest)
	case "encrypt-resume":
		return runEncryptResume(ctx, layout, rest)
	case "self-test":
		r := selftest.Run(ctx, layout)
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		if !r.OK {
			return 1
		}
		return 0
	default:
		global.Usage()
		return 1
	}
}

func runEnroll(ctx context.Context, layout paths.Layout, args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	cfg := fs.String("config", "", "enrollment configuration (JSON from the portal)")
	remove := fs.Bool("remove-config", false, "delete the enrollment configuration once the device is enrolled or pending")
	noWait := fs.Bool("no-wait", false, "return with exit code 2 while the enrollment waits for approval")
	proxy := fs.String("proxy", "", "HTTP(S) proxy for the device API")
	if err := fs.Parse(args); err != nil {
		return enroll.ExitError
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		slog.Error("paddockd enroll must run as root")
		return enroll.ExitError
	}
	code, err := enroll.Run(ctx, enroll.Options{
		Layout: layout, ConfigPath: *cfg, RemoveConfig: *remove, NoWait: *noWait, Proxy: *proxy,
		Method: protocol.EnrollmentAdopted,
	})
	if err != nil {
		slog.Error("enrollment failed", "error", err)
	}
	return code
}

func runPreflight(ctx context.Context, layout paths.Layout, args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the checks as JSON")
	cfg := fs.String("config", "", "enrollment configuration; enables the server check")
	proxy := fs.String("proxy", "", "HTTP(S) proxy for the server check")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 1
	}
	checks := preflight.Run(ctx, preflight.Options{
		Sys: reconcile.OS{Root: layout.Root}, LUKS: luks.OS{}, Root: layout.Root, EUID: os.Geteuid(), ConfigPath: *cfg, Proxy: *proxy,
	})
	if *asJSON {
		if err := preflight.WriteJSON(stdout, checks); err != nil {
			return 1
		}
	} else {
		preflight.WriteTable(stdout, checks)
	}
	if preflight.Failed(checks) {
		return 1
	}
	return 0
}

// runAgent enrolls a device installed with the Paddock autoinstall (plan M4b decision 7) and waits until the
// configuration is readable (fail safe: a device that is not enrolled yet, or whose configuration is broken, keeps
// working and the supervisor does not restart in a loop), then runs the agent.
func runAgent(ctx context.Context, layout paths.Layout) int {
	if buildinfo.BrokenProbation {
		go func() {
			time.Sleep(20 * time.Second)
			slog.Error("paddock_testbroken_probation build: exiting")
			os.Exit(1)
		}()
	}
	var deps agent.Deps
	var busyLogged bool
	for logged := false; ; {
		var err error
		enrolled := enroll.Autoinstalled(ctx, enroll.Options{Layout: layout, ConfigPath: layout.EnrollConfig(), BusyLogged: &busyLogged})
		if deps, err = agent.Load(layout); err == nil && enrolled {
			break
		}
		if !logged {
			slog.WarnContext(ctx, "agent not configured yet; waiting", "error", err)
			logged = true
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(30 * time.Second):
		}
	}
	trig := make(chan struct{}, 1)
	deps.Triggers = trig
	go triggers.Watch(ctx, trig)
	go forwardHangup(ctx, trig)
	a, err := agent.New(deps)
	if err != nil {
		slog.ErrorContext(ctx, "agent start failed", "error", err)
		return 1
	}
	slog.InfoContext(ctx, "agent started", "version", buildinfo.Version, "server_url", deps.Config.ServerURL)
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.ErrorContext(ctx, "agent stopped", "error", err)
		return 1
	}
	return 0
}

// runPlan prints the plan of the cached, verified bundle: the "second run" of plan M2b gate S2 without changing
// anything.
func runPlan(ctx context.Context, layout paths.Layout, stdout io.Writer) int {
	plan, version, err := agent.PlanCurrent(ctx, layout)
	if err != nil {
		slog.ErrorContext(ctx, "plan failed", "error", err)
		return 1
	}
	changes := 0
	for _, p := range plan {
		changes += len(p.Changes)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{"bundle_version": version, "changes": changes, "resources": plan})
	return 0
}

// runUpdates runs the regular updates (`updates run`, plan M5b decision 6) and stores the result, which the agent
// reports; it exits 1 when the run did not succeed.
func runUpdates(ctx context.Context, layout paths.Layout, args []string) int {
	if len(args) != 1 || args[0] != "run" {
		fmt.Fprint(os.Stderr, usage)
		return 1
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		slog.Error("paddockd updates run must run as root")
		return 1
	}
	sys := reconcile.OS{Root: layout.Root}
	// The regular updates are one of Paddock's own package transactions (plan M5a N6): the dist-upgrade runs as one
	// hold of himmelblaud, with the agent's marker, timer and maximum hold, serialized with the agent's holds by the
	// shield lock. The shield waits for the dpkg lock as long as apt does; the agent emits the records it leaves.
	shield := &reconcile.NSSShield{Sys: sys, Events: reconcile.NSSShieldRecorder(sys), LockWait: osupdates.LockWait,
		LockFile: layout.Join(reconcile.NSSShieldLock), DpkgBusy: reconcile.FrontendLockBusy(layout.Join(reconcile.DpkgFrontendLock)),
		Actions: &reconcile.UnitActions{Sys: sys, LockFile: layout.Join(reconcile.UnitActionsLock)}}
	agent.ApplyDevShieldDurations(shield)
	r := osupdates.RunRegular(ctx, sys.AptGetWithin, sys.DpkgWithin, shield.Run, time.Now,
		func() bool { return osupdates.RebootRequired(layout) })
	if err := osupdates.WriteResult(layout, r); err != nil {
		slog.ErrorContext(ctx, "storing the update result failed", "error", err)
		return 1
	}
	slog.InfoContext(ctx, "regular updates finished", "result", r.Result, "upgraded", r.Upgraded, "held_back", len(r.HeldBack),
		"reboot_required", r.RebootRequired, "error", r.Error)
	if r.Result != protocol.UpdatesResultOK {
		return 1
	}
	return 0
}

// runSupervisorUpgrade installs a staged supervisor package (plan M8d decision 31). It runs in a transient unit
// outside the supervisor's cgroup and exits 0 once it wrote its result; the agent reports the outcome.
func runSupervisorUpgrade(ctx context.Context, layout paths.Layout, args []string) int {
	fs := flag.NewFlagSet("supervisor-upgrade", flag.ContinueOnError)
	deb := fs.String("deb", "", "the staged paddock-supervisor package")
	from := fs.String("from", "", "the installed paddock-supervisor version")
	if err := fs.Parse(args); err != nil || *deb == "" {
		fmt.Fprint(os.Stderr, usage)
		return 1
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		slog.Error("paddockd supervisor-upgrade must run as root")
		return 1
	}
	u := supervisorpkg.Upgrader{Sys: reconcile.OS{Root: layout.Root}, Layout: layout, Now: time.Now, Sleep: sleep,
		Poll: 10 * time.Second, Wait: supervisorpkg.CheckinWait, Hold: supervisorpkg.Stable}
	u.Run(ctx, *deb, *from)
	return 0
}

// runUninstall removes Paddock from the device (plan M8d decision 40). It runs from a copy in /root/paddock-uninstall
// in a transient unit, outside the supervisor, and exits 0 once it wrote its summary; the device is retired by its
// report.
func runUninstall(ctx context.Context, layout paths.Layout, args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	planFile := fs.String("plan", "", "the plan the agent wrote when it accepted the command")
	if err := fs.Parse(args); err != nil || *planFile == "" {
		fmt.Fprint(os.Stderr, usage)
		return 1
	}
	preparation := []string{layout.UninstallPlan(), layout.UninstallBinary()}
	// The agent launches the helper once and never again, so a helper that gives up early would leave its preparation
	// below /root for good. A plan other than the agent's is a manual run: the agent's preparation is not its to drop.
	giveUp := func() int {
		if filepath.Clean(*planFile) == layout.UninstallPlan() {
			uninstall.Discard(ctx, preparation...)
		}
		return 1
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		slog.Error("paddockd uninstall must run as root")
		return giveUp()
	}
	plan, err := uninstall.ReadPlan(*planFile)
	if err != nil {
		slog.ErrorContext(ctx, "uninstall plan unreadable; nothing removed", "error", err)
		return giveUp()
	}
	h := &uninstall.Helper{Root: layout.Root, Run: uninstall.RunOS, Now: time.Now, Sleep: sleep, ReportFor: uninstall.ReportFor,
		TPM:         uninstall.DeviceTPM{Tools: luks.OS{}, Root: layout.Root, Run: uninstall.RunOS},
		Preparation: preparation}
	// The identity, configuration and state are read before anything is removed: the report needs them at the end.
	st, err := state.Load(layout.State())
	if err != nil {
		slog.WarnContext(ctx, "agent state unreadable; the local administrator is kept", "error", err)
	}
	h.LocalAdmin = st.LocalAdmin.Username
	h.EventSeq = func() int64 {
		now, err := state.Load(layout.State())
		if err != nil {
			slog.WarnContext(ctx, "agent state unreadable at the report; using the sequence read at the start", "error", err)
		}
		return max(st.EventSeq, now.EventSeq)
	}
	if cfg, err := config.LoadAgent(layout.AgentConfig()); err != nil {
		slog.ErrorContext(ctx, "agent configuration unreadable; the removal is not reported", "error", err)
	} else if key, err := identity.Load(layout.IdentityKey()); err != nil {
		slog.ErrorContext(ctx, "device identity unreadable; the removal is not reported", "error", err)
	} else if c, err := client.New(cfg.ServerURL, cfg.Proxy, key); err != nil {
		slog.ErrorContext(ctx, "device API client failed; the removal is not reported", "error", err)
	} else {
		h.Send = func(ctx context.Context, events []protocol.Event) error {
			return c.Events(ctx, plan.DeviceID, st.Seq, events)
		}
	}
	h.Execute(ctx, plan)
	return 0
}

// runUnenroll hands an offline release file to the running agent (plan M20 decision 38, ADR 0059 decision 3) and
// prints one line per check the agent passed. Exit 0: the removal started; 1: refused or no agent answered, and the
// device showed no removal when checked (not root and another run busy are exit 1 without that check); 2: usage error; 3: accepted and deferred — the agent starts the removal by itself
// once the cause has passed (review 1 finding 2) — or accepted earlier and waiting for the server; 4: this file was
// not used, but the device itself shows a removal pending, running or ran (unusedFile); 5: the agent took the file but
// its answer did not arrive, so whether the removal started is unknown. A removal pending on the device is always
// reported, also when this file is refused (reviews 2 to 5).
func runUnenroll(ctx context.Context, layout paths.Layout, args []string, stdout io.Writer, d unenrollDeps) int {
	fs := flag.NewFlagSet("unenroll", flag.ContinueOnError)
	file := fs.String("release", "", "the release file downloaded from the portal")
	if err := fs.Parse(args); err != nil || *file == "" || fs.NArg() != 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "paddockd unenroll must run as root")
		return 1
	}
	data, err := readLimited(*file, command.MaxReleaseFileSize)
	if err == nil {
		var f command.ReleaseFile
		if f, err = command.ParseReleaseFile(data); err == nil {
			// The hints are unsigned; only the agent's verification of the command counts.
			_, _ = fmt.Fprintf(stdout, "file    says: for %s (device %s), expires %s - not verified yet\n", f.Hostname, f.DeviceID,
				f.ExpiresAt.UTC().Format(time.RFC3339))
			data = f.Command
		}
	}
	if err != nil {
		return unusedFile(ctx, layout, d, stdout, fmt.Sprintf("refused release file: %v", err), "nothing was removed", 1)
	}
	resp, err := release.Hand(ctx, layout, data, d.now, d.sleep)
	switch {
	case errors.Is(err, release.ErrBusy):
		_, _ = fmt.Fprintln(stdout, "refused another paddockd unenroll --release is running; nothing was handed over")
		return 1
	case errors.Is(err, release.ErrNoAgent):
		return unusedFile(ctx, layout, d, stdout, "refused no running Paddock agent answered",
			"this file was not used and no removal was started (systemctl status paddock-supervisor)", 1)
	case errors.Is(err, release.ErrOutcomeUnknown):
		// The agent took the file and may still accept it and start the removal, so nothing here may say the file
		// was not used or nothing was removed (review 5 finding 1).
		_, _ = fmt.Fprintf(stdout, "unknown %v - check journalctl -u paddock-supervisor and journalctl -u %s, and %s\n",
			err, agent.UninstallUnit, filepath.Dir(layout.UninstallSummary()))
		if evidence := removalEvidence(ctx, layout, d.unitState); len(evidence) > 0 {
			_, _ = fmt.Fprintf(stdout, "removal the device already shows a removal (%s)\n", strings.Join(evidence, "; "))
		}
		return 5
	case err != nil:
		return unusedFile(ctx, layout, d, stdout, fmt.Sprintf("refused %v", err), "the file was not handed over", 1)
	}
	for _, c := range resp.Checks {
		_, _ = fmt.Fprintln(stdout, "ok     ", c)
	}
	pending := resp.Started || resp.Deferred || resp.AwaitsServer
	switch {
	case resp.Failed != "" && pending:
		_, _ = fmt.Fprintf(stdout, "refused %s: %s - this file was not used; a removal accepted earlier is pending\n", resp.Failed, resp.Reason)
	case resp.Failed != "":
		return unusedFile(ctx, layout, d, stdout, fmt.Sprintf("refused %s: %s", resp.Failed, resp.Reason), "nothing was removed", 1)
	}
	if resp.AwaitsServer {
		_, _ = fmt.Fprintf(stdout, "pending the removal of Paddock (command %s, mode %s) was accepted earlier and starts once the "+
			"server confirms it or the same, unexpired release file is run again, unless the request is cancelled in the portal "+
			"before it starts\n", resp.CommandID, resp.Mode)
		return 3
	}
	if resp.Deferred && resp.Online {
		_, _ = fmt.Fprintf(stdout, "deferred %s: the removal of Paddock (command %s, mode %s) was requested online and confirmed "+
			"by the server; it starts after the agent's next check-in once this has passed, unless the request is cancelled "+
			"in the portal before it starts\n", resp.Hold, resp.CommandID, resp.Mode)
		return 3
	}
	if resp.Deferred {
		_, _ = fmt.Fprintf(stdout, "deferred %s: the removal of Paddock (command %s, mode %s) is released by file and starts on its own "+
			"once this has passed, also without a connection to the server, unless the request is cancelled in the portal "+
			"before it starts\n", resp.Hold, resp.CommandID, resp.Mode)
		return 3
	}
	if !resp.Started {
		return unusedFile(ctx, layout, d, stdout, fmt.Sprintf("refused %s: %s", resp.Failed, resp.Reason), "nothing was removed", 1)
	}
	_, _ = fmt.Fprintf(stdout, "Paddock is being removed (command %s, mode %s)\n", resp.CommandID, resp.Mode)
	return 0
}

// unenrollDeps are the clock, the wait and the uninstall unit's state of runUnenroll, replaced in tests.
type unenrollDeps struct {
	now       func() time.Time
	sleep     func(ctx context.Context, d time.Duration) error
	unitState func(ctx context.Context) string
}

// unusedFile ends a run whose file was not used. Before it claims anything about the device it checks the local
// evidence of a removal, because the agent may not answer exactly while a removal runs (the helper stops the
// supervisor first) or after one ran partly (review 4 finding 1): with evidence, it reports that and exits 4;
// without, it prints line with suffix and exits code.
func unusedFile(ctx context.Context, layout paths.Layout, d unenrollDeps, stdout io.Writer, line, suffix string, code int) int {
	evidence := removalEvidence(ctx, layout, d.unitState)
	if len(evidence) == 0 {
		_, _ = fmt.Fprintf(stdout, "%s - %s\n", line, suffix)
		return code
	}
	_, _ = fmt.Fprintf(stdout, "%s - this file was not used\n", line)
	_, _ = fmt.Fprintf(stdout, "removal a removal of Paddock is pending, running or ran on this device (%s); see %s and "+
		"journalctl -u %s\n", strings.Join(evidence, "; "), layout.UninstallSummary(), agent.UninstallUnit)
	return 4
}

// removalEvidence lists what on this device shows a removal of Paddock pending, running or ran, read without the
// agent: the uninstall unit's state, the helper's plan, a removal pending in the agent's state (an unreadable state
// counts), and the helper's summary when it belongs to that removal or Paddock is no longer enrolled. A summary of an
// earlier removal after which Paddock kept running or was enrolled again does not count (review 5 finding 2).
func removalEvidence(ctx context.Context, layout paths.Layout, unitState func(ctx context.Context) string) []string {
	var evidence []string
	switch s := unitState(ctx); s {
	case "active", "activating", "deactivating", "reloading", "failed":
		evidence = append(evidence, agent.UninstallUnit+".service is "+s)
	}
	if _, err := os.Lstat(layout.UninstallPlan()); err == nil {
		evidence = append(evidence, "removal plan "+layout.UninstallPlan())
	}
	st, err := state.Load(layout.State())
	switch {
	case err != nil:
		evidence = append(evidence, "agent state unreadable: "+err.Error())
	case st.PendingUninstall != nil:
		evidence = append(evidence, "agent state holds removal command "+st.PendingUninstall.CommandID)
	}
	if s, ok := readSummary(layout); ok && err == nil &&
		(st.DeviceID == "" || (st.PendingUninstall != nil && st.PendingUninstall.CommandID == s.CommandID)) {
		evidence = append(evidence, fmt.Sprintf("removal summary %s (command %s, outcome %s, %s)", layout.UninstallSummary(),
			s.CommandID, s.Outcome, s.At.UTC().Format(time.RFC3339)))
	}
	return evidence
}

// readSummary reads the uninstall helper's summary; false when there is none or it cannot be read.
func readSummary(layout paths.Layout) (uninstall.Summary, bool) {
	var s uninstall.Summary
	data, err := os.ReadFile(layout.UninstallSummary())
	if err != nil || json.Unmarshal(data, &s) != nil {
		return s, false
	}
	return s, true
}

// uninstallUnitState is the ActiveState of the uninstall unit, "" when systemd cannot tell.
func uninstallUnitState(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=ActiveState", "--value", agent.UninstallUnit+".service").Output() //nolint:gosec // fixed tool, fixed arguments and a constant unit name
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// readLimited reads at most limit bytes of a file and fails when it is larger.
func readLimited(name string, limit int) ([]byte, error) {
	f, err := os.Open(name) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, limit)
	}
	return data, nil
}

// runEncryptAbort hands an abort of the prepared in-place encryption to the running agent and waits for its answer
// (plan M8e decision 14 as corrected on 2026-10-21: the agent is the only writer of its state and its spool). Exit 0:
// aborted; 2: refused (no prepared conversion, or the disk converted already); 1: no running agent or an error — then
// nothing on the device was changed, unless the message says that the outcome is unknown (the agent took the request).
func runEncryptAbort(ctx context.Context, layout paths.Layout, args []string) int {
	if len(args) != 0 {
		fmt.Fprint(os.Stderr, usage)
		return 1
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "paddockd encrypt-abort must run as root")
		return 1
	}
	id := ""
	if st, err := state.Load(layout.State()); err == nil && st.Conversion != nil {
		id = st.Conversion.ID
	}
	resp, err := encrypt.RequestAbort(ctx, layout, id, time.Now, sleep)
	switch {
	case errors.Is(err, encrypt.ErrNoAgent):
		fmt.Fprintln(os.Stderr, "no running Paddock agent answered; nothing was changed. See the runbook "+
			"docs/operations/in-place-encryption.md, section \"Aborting without a running agent\".")
		return 1
	case errors.Is(err, encrypt.ErrOutcomeUnknown):
		fmt.Fprintln(os.Stderr, "encrypt-abort:", err, "- the agent may still abort; check its log (journalctl -u paddock-supervisor)")
		return 1
	case err != nil:
		fmt.Fprintln(os.Stderr, "encrypt-abort failed:", err, "- nothing was changed")
		return 1
	case !resp.Aborted:
		fmt.Fprintln(os.Stderr, "encrypt-abort refused:", resp.Reason)
		return 2
	}
	fmt.Fprintln(os.Stderr, "in-place encryption aborted; the disk stays unencrypted")
	return 0
}

// runEncryptResume runs the background phase of the in-place encryption (plan M8e decision 21). SIGTERM (ctx) is
// forwarded to cryptsetup; the helper then writes no result.
func runEncryptResume(ctx context.Context, layout paths.Layout, args []string) int {
	fs := flag.NewFlagSet("encrypt-resume", flag.ContinueOnError)
	partition := fs.String("partition", "", "the conversion's partition (/dev/disk/by-partuuid/<uuid>)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprint(os.Stderr, usage)
		return 1
	}
	if layout.Root == "/" && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "paddockd encrypt-resume must run as root")
		return 1
	}
	r := &encrypt.Resumer{Sys: encrypt.OS{}, Layout: layout, Partition: *partition, Start: encrypt.StartProcess, Now: time.Now,
		Sleep: sleep}
	return r.Run(ctx)
}

// sleep waits d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// runDiskSetup runs the first-boot disk setup on the console (stdin and stdout are the TTY of the unit). It always
// exits 0 unless the console is unusable, so the boot continues (fail safe).
func runDiskSetup(ctx context.Context, layout paths.Layout) int {
	if layout.Root == "/" && os.Geteuid() != 0 {
		slog.Error("paddockd disk-setup must run as root")
		return 1
	}
	err := disksetup.Run(ctx, disksetup.Options{Layout: layout, Tools: luks.OS{}, In: os.Stdin, Out: os.Stdout, Echo: ttyEcho})
	if err != nil {
		slog.ErrorContext(ctx, "disk setup failed", "error", err)
		return 1
	}
	return 0
}

// ttyEcho turns the echo of the terminal on stdin on or off.
func ttyEcho(on bool) error {
	cmd := exec.Command("stty", "-echo")
	if on {
		cmd = exec.Command("stty", "echo")
	}
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

// forwardHangup turns SIGHUP (sent by the supervisor after an update result) into an immediate check-in.
func forwardHangup(ctx context.Context, out chan<- struct{}) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}
}
