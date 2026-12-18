package uninstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// world is a device below a temporary root with a fake tool runner and TPM.
type world struct {
	t     *testing.T
	root  string
	calls []string
	fail  map[string]int // command line prefix → exit code
	tpm   *fakeTPM
	sent  [][]protocol.Event
	now   time.Time
	// eventSeq is the agent state's last event sequence number.
	eventSeq int64
	// out is the output of a tool run by command line prefix.
	out map[string]string
	// onRun is called with every tool run before its result.
	onRun func(line string)
	// sendErr fails the next sends.
	sendErr int
	// unknown are the package names apt-cache pkgnames does not list; it lists every other name.
	unknown map[string]bool
}

type fakeTPM struct {
	inUse     bool
	inUseErr  error
	clearErr  error
	cleared   bool
	requested bool
}

func (f *fakeTPM) InUse(context.Context) (bool, error) { return f.inUse, f.inUseErr }
func (f *fakeTPM) Clear(context.Context) error {
	if f.clearErr == nil {
		f.cleared = true
	}
	return f.clearErr
}
func (f *fakeTPM) RequestClear() error { f.requested = true; return nil }

const (
	passwd = "root:x:0:0:root:/root:/bin/bash\n" +
		"paddock-admin:x:1001:1001::/home/paddock-admin:/bin/bash\n" +
		"vagrant:x:1000:1000::/home/vagrant:/bin/bash\n"
	shadow = "root:!:19000::::::\npaddock-admin:$6$a:19000::::::\nvagrant:$6$v:19000::::::\n"
	group  = "root:x:0:\nsudo:x:27:vagrant,paddock-admin\nvagrant:x:1000:\npaddock-admin:x:1001:\n"
)

func newWorld(t *testing.T) *world {
	w := &world{t: t, root: t.TempDir(), fail: map[string]int{}, tpm: &fakeTPM{}, now: time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC),
		eventSeq: 9}
	managed := "unchanged content"
	sum := sha256.Sum256([]byte(managed))
	managedJSON, _ := json.Marshal(map[string]any{"files": map[string]string{
		"/etc/motd": hex.EncodeToString(sum[:]), "/etc/changed.conf": hex.EncodeToString(sum[:]),
		"/etc/sudoers.d/denied": hex.EncodeToString(sum[:]),
	}})
	for file, data := range map[string]string{
		"/etc/passwd": passwd, "/etc/shadow": shadow, "/etc/group": group,
		"/etc/sudoers.d/paddock-u-alice": "alice ALL=(ALL) ALL\n", "/etc/sudoers.d/paddock-u-bob": "bob ALL=(ALL) ALL\n",
		"/etc/sudoers.d/vagrant":  "vagrant ALL=(ALL) NOPASSWD: ALL\n",
		"/etc/paddock/login-deny": "x\n", "/etc/paddock/notice": "n\n", "/etc/paddock/agent.yml": "server_url: x\n",
		"/etc/issue.d/90-paddock.issue": "n", "/etc/ssh/sshd_config.d/90-paddock-banner.conf": "Banner x",
		"/etc/dconf/db/gdm.d/90-paddock-notice": "n", "/etc/apt/preferences.d/50paddock": "p",
		"/etc/apt/apt.conf.d/52paddock-unattended": "u", "/etc/systemd/system/paddock-updates.timer": "t",
		"/var/lib/paddock/state/held-packages": "curl\nvim\n", "/var/lib/paddock/state/managed.json": string(managedJSON),
		"/var/lib/paddock/quarantine/paddock-q-1": "quarantined\n", "/var/lib/paddock/identity/sign.key": "key",
		"/var/lib/paddock/diagnostics/0190f000-0000-7000-8000-0000000000c1.tar.gz": "bundle",
		"/etc/motd": managed, "/etc/changed.conf": "changed by hand", "/etc/sudoers.d/denied": managed,
		"/etc/himmelblau/himmelblau.conf": "c", "/var/cache/himmelblau/cache": "c", "/var/lib/himmelblau/db": "d",
		"/opt/paddock/agent/A/paddockd": "bin", "/opt/orbit/secret.txt": "s",
		"/var/lib/AccountsService/users/paddock-admin": "a",
		"/home/alice/thesis.odt":                       "user data", "/home/paddock-admin/notes": "admin data", "/srv/share/x": "data",
		"/root/.bashrc": "rc", "/root/paddock-uninstall/paddockd": "helper", "/root/paddock-uninstall/plan.json": "{}",
	} {
		w.write(file, data)
	}
	return w
}

func (w *world) write(file, data string) {
	w.t.Helper()
	p := filepath.Join(w.root, file)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exists(file string) bool {
	_, err := os.Stat(filepath.Join(w.root, file))
	return err == nil
}

func (w *world) helper() *Helper {
	return &Helper{Root: w.root, Now: func() time.Time { return w.now }, TPM: w.tpm, ReportFor: ReportFor, LocalAdmin: "paddock-admin",
		EventSeq:    func() int64 { return w.eventSeq },
		Preparation: []string{filepath.Join(w.root, "/root/paddock-uninstall/plan.json"), filepath.Join(w.root, "/root/paddock-uninstall/paddockd")},
		Run: func(_ context.Context, _ time.Duration, name string, args ...string) (string, int, error) {
			line := strings.Join(append([]string{name}, args...), " ")
			w.calls = append(w.calls, line)
			if w.onRun != nil {
				w.onRun(line)
			}
			if name, ok := strings.CutPrefix(line, "apt-cache pkgnames "); ok {
				if w.unknown[name] {
					return "", 0, nil
				}
				return name + "\n", 0, nil
			}
			for prefix, out := range w.out {
				if strings.HasPrefix(line, prefix) {
					return out, 0, nil
				}
			}
			for prefix, exit := range w.fail {
				if strings.HasPrefix(line, prefix) {
					return "error: " + line, exit, nil
				}
			}
			return "", 0, nil
		},
		Sleep: func(_ context.Context, d time.Duration) error { w.now = w.now.Add(d); return nil },
		Send: func(_ context.Context, events []protocol.Event) error {
			if w.sendErr > 0 {
				w.sendErr--
				return errors.New("offline")
			}
			w.sent = append(w.sent, events)
			return nil
		},
	}
}

func (w *world) called(prefix string) bool {
	return slices.ContainsFunc(w.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// userDataIntact asserts that nothing below /home, /srv and /root (except the helper's own directory) changed.
func (w *world) userDataIntact() {
	w.t.Helper()
	for _, f := range []string{"/home/alice/thesis.odt", "/home/paddock-admin/notes", "/srv/share/x", "/root/.bashrc"} {
		if !w.exists(f) {
			w.t.Fatalf("%s was removed", f)
		}
	}
}

// TestLeave (plan M8d decision 40, mode leave): Paddock's services, update configuration, sudoers files, deny list,
// notices and packages go; Himmelblau, managed files, the local administrator and every user file stay; the outcome
// is reported once and Paddock's directories are removed afterwards.
func TestLeave(t *testing.T) {
	w := newWorld(t)
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if s.Outcome != protocol.UninstallCompleted || s.LocalAdmin != LocalAdminKept || s.TPM != TPMNotRequested || !s.Delivered {
		t.Fatalf("summary %+v", s)
	}
	for step, want := range map[string]string{StepStop: "done", StepUpdates: "done", StepSoftware: "done", StepAccess: "done", StepQuarantine: "done",
		StepManaged: "skipped", StepHimmelblau: "skipped", StepLocalAdmin: "skipped", StepPackages: "done", StepTPM: "skipped"} {
		if s.Steps[step] != want {
			t.Fatalf("step %s = %q, want %q (%v)", step, s.Steps[step], want, s.Steps)
		}
	}
	for _, gone := range []string{"/etc/sudoers.d/paddock-u-alice", "/etc/sudoers.d/paddock-u-bob", "/etc/paddock", "/var/lib/paddock",
		"/etc/issue.d/90-paddock.issue", "/etc/ssh/sshd_config.d/90-paddock-banner.conf", "/etc/dconf/db/gdm.d/90-paddock-notice",
		"/etc/apt/preferences.d/50paddock", "/etc/apt/apt.conf.d/52paddock-unattended", "/etc/systemd/system/paddock-updates.timer",
		"/opt/paddock", "/opt/orbit", "/root/paddock-uninstall/paddockd", "/root/paddock-uninstall/plan.json"} {
		if w.exists(gone) {
			t.Fatalf("%s left", gone)
		}
	}
	for _, kept := range []string{"/etc/sudoers.d/vagrant", "/etc/himmelblau/himmelblau.conf", "/etc/motd", "/etc/changed.conf",
		"/var/lib/AccountsService/users/paddock-admin", "/root/paddock-uninstall/quarantine/paddock-q-1", "/root/paddock-uninstall/result.json"} {
		if !w.exists(kept) {
			t.Fatalf("%s removed", kept)
		}
	}
	w.userDataIntact()
	for _, call := range []string{"systemctl stop paddock-supervisor.service", "systemctl disable paddock-supervisor.service",
		"apt-mark unhold curl vim", "visudo -c", "systemctl try-reload-or-restart ssh.service", "dconf update",
		"apt-get remove --purge -y -o DPkg::Lock::Timeout=600 fleet-osquery paddock-revoke paddock-agent paddock-supervisor"} {
		if !w.called(call) {
			t.Fatalf("no %q in %v", call, w.calls)
		}
	}
	if w.called("userdel") || w.called("apt-get remove --purge -y -o DPkg::Lock::Timeout=600 himmelblau") {
		t.Fatalf("leave touched the account or Himmelblau: %v", w.calls)
	}
	if len(w.sent) != 1 || len(w.sent[0]) != 1 || w.sent[0][0].Type != protocol.EventAgentUninstalled || w.sent[0][0].EventSeq != 10 {
		t.Fatalf("sent %+v", w.sent)
	}
	var data protocol.AgentUninstalled
	if err := json.Unmarshal(w.sent[0][0].Data, &data); err != nil || data.CommandID != "c1" || data.Outcome != "completed" ||
		len(data.Steps) != 11 {
		t.Fatalf("event data %+v, %v", data, err)
	}
	var summary Summary
	raw, _ := os.ReadFile(filepath.Join(w.root, "/root/paddock-uninstall/result.json"))
	if err := json.Unmarshal(raw, &summary); err != nil || !summary.Delivered || summary.CommandID != "c1" {
		t.Fatalf("result.json %s (%v)", raw, err)
	}
	if info, _ := os.Stat(filepath.Join(w.root, "/root/paddock-uninstall/result.json")); info.Mode().Perm() != 0o600 {
		t.Fatalf("result.json mode %v", info.Mode())
	}
}

// TestReset (mode reset): additionally Himmelblau with its caches, the unchanged managed files (never a changed one
// or one on a denied path) and the managed local administrator — without its home directory — are removed.
func TestReset(t *testing.T) {
	w := newWorld(t)
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c2", Mode: "reset", DeviceID: "d1"})
	if s.Outcome != protocol.UninstallCompleted || s.LocalAdmin != LocalAdminRemoved || s.Steps[StepManaged] != "done" ||
		s.Steps[StepHimmelblau] != "done" || s.Steps[StepLocalAdmin] != "done" {
		t.Fatalf("summary %+v", s)
	}
	for _, gone := range []string{"/etc/motd", "/etc/himmelblau", "/var/cache/himmelblau", "/var/lib/himmelblau",
		"/var/lib/AccountsService/users/paddock-admin"} {
		if w.exists(gone) {
			t.Fatalf("%s left", gone)
		}
	}
	for _, kept := range []string{"/etc/changed.conf", "/etc/sudoers.d/denied"} {
		if !w.exists(kept) {
			t.Fatalf("%s removed", kept)
		}
	}
	w.userDataIntact()
	if !w.called("userdel -- paddock-admin") || w.called("userdel --remove") ||
		!w.called("apt-get remove --purge -y -o DPkg::Lock::Timeout=600 himmelblau pam-himmelblau nss-himmelblau himmelblau-qr-greeter himmelblau-sshd-config") {
		t.Fatalf("calls %v", w.calls)
	}
	if w.tpm.cleared {
		t.Fatal("TPM cleared without clear_tpm")
	}
}

// TestFailedVisudoRestoresTheLastFile: a failing check puts the file removed last back and marks the step failed; the
// following steps still run and the outcome is partial.
func TestFailedVisudoRestoresTheLastFile(t *testing.T) {
	w := newWorld(t)
	w.fail["visudo -c"] = 1
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c3", Mode: "leave", DeviceID: "d1"})
	if !strings.HasPrefix(s.Steps[StepAccess], "failed:") || s.Outcome != protocol.UninstallPartial || s.Steps[StepPackages] != "done" {
		t.Fatalf("summary %+v", s)
	}
	if w.exists("/etc/sudoers.d/paddock-u-alice") || !w.exists("/etc/sudoers.d/paddock-u-bob") {
		t.Fatal("not the last removed file was restored")
	}
}

// TestLastAdminGuard (plan M8d decision 40 step 7): the managed local administrator is removed only when another
// local account can administer the device.
func TestLastAdminGuard(t *testing.T) {
	for _, tc := range []struct {
		name, passwd, shadow, group, want string
	}{
		{name: "another sudo member", passwd: passwd, shadow: shadow, group: group, want: LocalAdminRemoved},
		{name: "only the managed administrator", passwd: passwd, shadow: shadow,
			group: "sudo:x:27:paddock-admin\nvagrant:x:1000:\n", want: LocalAdminKeptLastAdmin},
		{name: "only a locked account", passwd: passwd, shadow: "paddock-admin:$6$a::\nvagrant:!$6$v::\n", group: group,
			want: LocalAdminKeptLastAdmin},
		{name: "only an account without a password", passwd: passwd, shadow: "paddock-admin:$6$a::\nvagrant:*::\n", group: group,
			want: LocalAdminKeptLastAdmin},
		{name: "only a nologin shell", passwd: "paddock-admin:x:1001:1001::/h:/bin/bash\nvagrant:x:1000:1000::/h:/usr/sbin/nologin\n",
			shadow: shadow, group: group, want: LocalAdminKeptLastAdmin},
		{name: "only a system account", passwd: "paddock-admin:x:1001:1001::/h:/bin/bash\nsvc:x:999:27::/h:/bin/bash\n",
			shadow: "paddock-admin:$6$a::\nsvc:$6$s::\n", group: group, want: LocalAdminKeptLastAdmin},
		{name: "wheel member", passwd: passwd, shadow: shadow, group: "wheel:x:10:vagrant\n", want: LocalAdminRemoved},
		{name: "admin group as primary group", passwd: "paddock-admin:x:1001:1001::/h:/bin/bash\nops:x:1002:116::/h:/bin/zsh\n",
			shadow: "paddock-admin:$6$a::\nops:$6$o::\n", group: "admin:x:116:\n", want: LocalAdminRemoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.write("/etc/passwd", tc.passwd)
			w.write("/etc/shadow", tc.shadow)
			w.write("/etc/group", tc.group)
			got, _ := w.helper().localAdmin(context.Background())
			if got != tc.want || (got == LocalAdminRemoved) != w.called("userdel") {
				t.Fatalf("local_admin %s (calls %v), want %s", got, w.calls, tc.want)
			}
		})
	}
	t.Run("keep_local_admin", func(t *testing.T) {
		w := newWorld(t)
		s := w.helper().Execute(context.Background(), Plan{CommandID: "c4", Mode: "reset", KeepLocalAdmin: true, DeviceID: "d1"})
		if s.LocalAdmin != LocalAdminKept || w.called("userdel") {
			t.Fatalf("summary %+v, calls %v", s, w.calls)
		}
	})
}

// TestTPM (plan M8d decision 40 step 9): a disk that unlocks with the TPM is never cleared; an authorization failure
// asks the firmware; another failure is reported.
func TestTPM(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tpm     fakeTPM
		want    string
		cleared bool
		ppi     bool
	}{
		{name: "in use", tpm: fakeTPM{inUse: true}, want: TPMSkippedInUse},
		{name: "volume unreadable", tpm: fakeTPM{inUseErr: errors.New("luksDump failed")}, want: TPMSkippedInUse},
		{name: "cleared", want: TPMCleared, cleared: true},
		{name: "authorization", tpm: fakeTPM{clearErr: ErrTPMAuth}, want: TPMRequestedAtNextBoot, ppi: true},
		{name: "other failure", tpm: fakeTPM{clearErr: errors.New("no TPM")}, want: TPMFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			*w.tpm = tc.tpm
			s := w.helper().Execute(context.Background(), Plan{CommandID: "c5", Mode: "reset", ClearTPM: true, DeviceID: "d1"})
			if s.TPM != tc.want || w.tpm.cleared != tc.cleared || w.tpm.requested != tc.ppi {
				t.Fatalf("tpm %s (cleared %v, ppi %v), want %s", s.TPM, w.tpm.cleared, w.tpm.requested, tc.want)
			}
		})
	}
}

// TestReport: the spooled events go first, then agent.uninstalled with the next sequence number; failed sends are
// retried with a back-off, and after 30 minutes the helper gives up and still removes Paddock's directories.
func TestReport(t *testing.T) {
	w := newWorld(t)
	spooled := `{"event_seq":11,"type":"bundle.applied","occurred_at":"2026-10-18T08:00:00Z","data":{}}` + "\n" +
		`{"event_seq":12,"type":"bundle.applied","occurred_at":"2026-10-18T08:01:00Z","data":{}}` + "\n"
	w.write("/var/lib/paddock/spool/events.jsonl", spooled)
	w.sendErr = 2
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c6", Mode: "leave", DeviceID: "d1"})
	if !s.Delivered || len(w.sent) != 2 || len(w.sent[0]) != 2 || w.sent[1][0].EventSeq != 13 {
		t.Fatalf("delivered %v, sent %+v", s.Delivered, w.sent)
	}

	w = newWorld(t)
	w.sendErr = 1000
	start := w.now
	s = w.helper().Execute(context.Background(), Plan{CommandID: "c7", Mode: "leave", DeviceID: "d1"})
	if s.Delivered || w.now.Sub(start) > ReportFor || w.exists("/var/lib/paddock") || w.exists("/etc/paddock") ||
		!w.exists("/root/paddock-uninstall/result.json") {
		t.Fatalf("delivered %v after %s", s.Delivered, w.now.Sub(start))
	}
}

// TestResetPurgesHimmelblauDependencies: packages named himmelblau* that dpkg lists as installed or with configuration
// files left (himmelblau-apparmor, a dependency on Ubuntu 26.04) are purged with the installer's selection; one dpkg
// knows only as not installed is not named.
func TestResetPurgesHimmelblauDependencies(t *testing.T) {
	w := newWorld(t)
	w.out = map[string]string{"dpkg-query -W": "himmelblau ii \nhimmelblau-apparmor ii \nhimmelblau-old rc \n" +
		"himmelblau-qr-greeter ii \nhimmelblau-unused un \n"}
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c9", Mode: "reset", DeviceID: "d1"})
	want := "apt-get remove --purge -y -o DPkg::Lock::Timeout=600 himmelblau pam-himmelblau nss-himmelblau himmelblau-qr-greeter himmelblau-sshd-config " +
		"himmelblau-apparmor himmelblau-old"
	if s.Steps[StepHimmelblau] != "done" || !slices.Contains(w.calls, want) {
		t.Fatalf("step %s, calls %v", s.Steps[StepHimmelblau], w.calls)
	}
}

// TestReportSequenceAfterStop: the agent keeps running until the helper stops it and may spool and deliver events in
// that window; the final event takes the sequence number the agent state has after the stop, so it never repeats one
// the server has already seen (and would drop). Hardening: suspected but not the cause of the S-UN1 failure of
// 2026-10-19, whose reports used the next free number.
func TestReportSequenceAfterStop(t *testing.T) {
	w := newWorld(t)
	w.onRun = func(line string) {
		if strings.HasPrefix(line, "systemctl stop paddock-supervisor.service") {
			w.eventSeq = 14
		}
	}
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c8", Mode: "leave", DeviceID: "d1", EventSeqBase: 9})
	if !s.Delivered || len(w.sent) != 1 || w.sent[0][0].EventSeq != 15 {
		t.Fatalf("delivered %v, sent %+v", s.Delivered, w.sent)
	}
}

func TestPlanValidate(t *testing.T) {
	for _, p := range []Plan{{CommandID: "c", DeviceID: "d", Mode: "wipe"}, {CommandID: "c", DeviceID: "d", Mode: "leave", ClearTPM: true},
		{DeviceID: "d", Mode: "leave"}} {
		if p.Validate() == nil {
			t.Fatalf("%+v accepted", p)
		}
	}
}

// TestSoftwareSources (plan M13a decision 29, plan M13c decision 15): in both modes the software catalog's sources,
// keyrings, forbid pins and the Paddock repository's credential go and the package lists are refreshed; the Himmelblau source and keyring stay for the himmelblau step (reset) or
// the device (leave), the installed applications stay, and a failing refresh is reported without stopping the rest.
func TestSoftwareSources(t *testing.T) {
	software := []string{"/etc/apt/sources.list.d/paddock-vendor.sources", "/etc/apt/sources.list.d/paddock-other.sources",
		"/etc/apt/keyrings/paddock-vendor.gpg", "/etc/apt/keyrings/paddock-other.gpg", "/etc/apt/preferences.d/51paddock-software",
		"/etc/apt/auth.conf.d/paddock-repo.conf"}
	foreign := []string{"/etc/apt/sources.list.d/ubuntu.sources", "/etc/apt/keyrings/docker.gpg", "/etc/apt/auth.conf.d/vendor.conf"}
	for _, mode := range []string{"leave", "reset"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			for _, f := range append(append([]string{"/etc/apt/sources.list.d/paddock-himmelblau.list", "/etc/apt/keyrings/himmelblau.gpg"},
				software...), foreign...) {
				w.write(f, "x")
			}
			s := w.helper().Execute(context.Background(), Plan{CommandID: "c6", Mode: mode, DeviceID: "d1"})
			if s.Steps[StepSoftware] != "done" {
				t.Fatalf("step %s = %q (%v)", StepSoftware, s.Steps[StepSoftware], s.Steps)
			}
			for _, gone := range software {
				if w.exists(gone) {
					t.Errorf("%s left", gone)
				}
			}
			for _, kept := range foreign {
				if !w.exists(kept) {
					t.Errorf("%s removed", kept)
				}
			}
			if himmelblau := w.exists("/etc/apt/keyrings/himmelblau.gpg"); himmelblau != (mode == "leave") {
				t.Errorf("Himmelblau keyring present %v in mode %s", himmelblau, mode)
			}
			update := slices.Index(w.calls, "apt-get update -q")
			if update < 0 || update < slices.Index(w.calls, "apt-mark unhold curl vim") {
				t.Fatalf("no apt-get update after the update configuration: %v", w.calls)
			}
			if w.called("apt-get remove -y") {
				t.Fatalf("installed applications removed: %v", w.calls)
			}
		})
	}
	w := newWorld(t)
	w.write(software[0], "x")
	w.fail["apt-get update -q"] = 100
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c7", Mode: "leave", DeviceID: "d1"})
	if !strings.HasPrefix(s.Steps[StepSoftware], "failed:") || s.Steps[StepPackages] != "done" || w.exists(software[0]) {
		t.Fatalf("failing refresh: %+v", s)
	}
}

// TestSoftwareSourcesFlatpakRemotes (PDK-800): the step removes every paddock-* system remote with --force, so that the
// applications installed from it stay, and leaves the device's own remotes; it releases the recorded masks that are
// still in place and leaves the device's own; a failing removal fails the step.
func TestSoftwareSourcesFlatpakRemotes(t *testing.T) {
	const masks = "/var/lib/paddock/state/flatpak-masks"
	w := newWorld(t)
	w.write(masks, "org.gimp.GIMP\norg.mozilla.firefox\norg.example.Gone\n")
	w.out = map[string]string{"flatpak remotes --system --show-disabled --columns=name": "flathub\npaddock-flathub\npaddock-rogue\n",
		"flatpak mask --system": "  org.example.Own\n  org.gimp.GIMP\n  org.mozilla.firefox\n"}
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c9", Mode: "leave", DeviceID: "d1"})
	if s.Steps[StepSoftware] != "done" {
		t.Fatalf("step %s = %q", StepSoftware, s.Steps[StepSoftware])
	}
	var unmasks []string
	for _, c := range w.calls {
		if strings.HasPrefix(c, "flatpak mask --remove") {
			unmasks = append(unmasks, c)
		}
	}
	if !slices.Equal(unmasks, []string{"flatpak mask --remove --system org.gimp.GIMP", "flatpak mask --remove --system org.mozilla.firefox"}) {
		t.Fatalf("unmasks %q", unmasks)
	}
	if w.exists(masks) {
		t.Fatal("the mask record is left")
	}
	var deletes []string
	for _, c := range w.calls {
		if strings.HasPrefix(c, "flatpak remote-delete") {
			deletes = append(deletes, c)
		}
	}
	if !slices.Equal(deletes, []string{"flatpak remote-delete --system --force paddock-flathub", "flatpak remote-delete --system --force paddock-rogue"}) {
		t.Fatalf("deletes %q", deletes)
	}
	w = newWorld(t)
	w.out = map[string]string{"flatpak remotes --system --show-disabled --columns=name": "paddock-flathub\n"}
	w.fail["flatpak remote-delete"] = 1
	s = w.helper().Execute(context.Background(), Plan{CommandID: "c10", Mode: "leave", DeviceID: "d1"})
	if !strings.HasPrefix(s.Steps[StepSoftware], "failed:") || !strings.Contains(s.Steps[StepSoftware], "remote-delete") {
		t.Fatalf("failing remote-delete: %q", s.Steps[StepSoftware])
	}
	w = newWorld(t)
	w.write(masks, "org.gimp.GIMP\n")
	w.out = map[string]string{"flatpak mask --system": "  org.gimp.GIMP\n"}
	w.fail["flatpak mask --remove"] = 1
	s = w.helper().Execute(context.Background(), Plan{CommandID: "c11", Mode: "leave", DeviceID: "d1"})
	if !strings.HasPrefix(s.Steps[StepSoftware], "failed:") || !strings.Contains(s.Steps[StepSoftware], "mask --remove") {
		t.Fatalf("failing mask --remove: %q", s.Steps[StepSoftware])
	}
}

// TestUnholdOnlyExactNames (architect decision 2026-11-03, PDK-706): a recorded hold apt has no package of is never
// passed to apt-mark, which would read it as a pattern; the step reports it and releases the others.
func TestUnholdOnlyExactNames(t *testing.T) {
	w := newWorld(t)
	w.write("/var/lib/paddock/state/held-packages", "curl\npaddock-agen++t\nvim\n")
	w.unknown = map[string]bool{"paddock-agen++t": true}
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c8", Mode: "leave", DeviceID: "d1"})
	if !w.called("apt-mark unhold curl vim") || slices.ContainsFunc(w.calls, func(c string) bool { return strings.HasPrefix(c, "apt-mark") && strings.Contains(c, "paddock-agen") }) {
		t.Fatalf("calls %v", w.calls)
	}
	if !strings.HasPrefix(s.Steps[StepUpdates], "failed:") || !strings.Contains(s.Steps[StepUpdates], "paddock-agen++t") {
		t.Fatalf("step %q", s.Steps[StepUpdates])
	}
}

// TestPackagesRemovesDiagnostics (plan M12 decision 12): the packages step of both modes removes a diagnostics bundle
// left by an interrupted collection, before Paddock's directories go at the end.
func TestPackagesRemovesDiagnostics(t *testing.T) {
	w := newWorld(t)
	if got := w.helper().packages(context.Background()); got != stepDone {
		t.Fatalf("step %q", got)
	}
	if w.exists("/var/lib/paddock/diagnostics") || !w.exists("/var/lib/paddock/state/managed.json") {
		t.Fatal("the diagnostics directory is left, or the state went with it")
	}
}

// TestPurgeWaitsForDpkgLock: both package removals wait for a dpkg lock that another process holds (an unattended
// upgrade, a user's apt) instead of failing at once and ending the uninstall as partial.
func TestPurgeWaitsForDpkgLock(t *testing.T) {
	w := newWorld(t)
	w.helper().Execute(context.Background(), Plan{CommandID: "c10", Mode: "reset", DeviceID: "d1"})
	removals := 0
	for _, call := range w.calls {
		if !strings.HasPrefix(call, "apt-get remove --purge") {
			continue
		}
		removals++
		if !strings.Contains(call, " -o DPkg::Lock::Timeout=600 ") {
			t.Fatalf("removal without a dpkg lock wait: %q", call)
		}
	}
	if removals != 2 {
		t.Fatalf("%d purge removals, want the Himmelblau and the Paddock packages: %v", removals, w.calls)
	}
}

// nsswitchUbuntu is Ubuntu's /etc/nsswitch.conf after nss-himmelblau's postinst appended its source.
const nsswitchUbuntu = "# /etc/nsswitch.conf\n\npasswd:         files systemd sss himmelblau\ngroup:          files systemd sss himmelblau\n" +
	"shadow:         files systemd sss himmelblau\ngshadow:        files systemd\n\nhosts:          files mdns4_minimal [NOTFOUND=return] dns\n" +
	"initgroups:     files himmelblau\n"

// TestResetRemovesHimmelblauLeftovers (PDK-1126): the purge leaves the himmelblau NSS sources, the stale socket nodes
// and Paddock's socket drop-in; the himmelblau step removes the exact token from the lines the postinst wrote, keeps
// the file's mode and owner, removes the drop-in and the socket directory and reloads systemd. The drop-in directory
// goes only when empty.
func TestResetRemovesHimmelblauLeftovers(t *testing.T) {
	w := newWorld(t)
	w.write("/etc/nsswitch.conf", nsswitchUbuntu)
	if err := os.Chmod(filepath.Join(w.root, "/etc/nsswitch.conf"), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, p := range reconcile.HimmelblauSocketDropIns {
		w.write(p, "[Socket]\nRemoveOnStop=yes\n")
	}
	for _, s := range []string{"socket", "broker_sock", "task_sock"} {
		w.write("/run/himmelblaud/"+s, "")
	}
	if got := w.helper().himmelblau(context.Background()); got != stepDone {
		t.Fatalf("step %s", got)
	}
	want := strings.ReplaceAll(nsswitchUbuntu, " himmelblau\n", "\n")
	if got := w.read("/etc/nsswitch.conf"); got != want {
		t.Fatalf("nsswitch.conf\n%s\nwant\n%s", got, want)
	}
	info, err := os.Stat(filepath.Join(w.root, "/etc/nsswitch.conf"))
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("nsswitch.conf mode %v %v", info, err)
	}
	if st := info.Sys().(*syscall.Stat_t); int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid() {
		t.Fatalf("owner %d:%d", st.Uid, st.Gid)
	}
	gone := []string{"/run/himmelblaud", "/etc/systemd/system/himmelblaud-tasks.socket.d", "/etc/systemd/system/himmelblaud-broker.socket.d"}
	for _, p := range reconcile.HimmelblauSocketDropIns {
		gone = append(gone, p, filepath.Dir(p))
	}
	for _, gone := range gone {
		if w.exists(gone) {
			t.Fatalf("%s left", gone)
		}
	}
	if i := slices.Index(w.calls, "systemctl daemon-reload"); i < 0 || i < slices.IndexFunc(w.calls, func(c string) bool {
		return strings.HasPrefix(c, "apt-get remove --purge")
	}) {
		t.Fatalf("no daemon-reload after the purge: %v", w.calls)
	}

	// An administrator's own drop-in keeps its directory.
	w = newWorld(t)
	w.write(reconcile.HimmelblaudSocketDropIn, "x")
	w.write("/etc/systemd/system/himmelblaud.socket.d/50-local.conf", "y")
	if got := w.helper().himmelblau(context.Background()); got != stepDone || w.exists(reconcile.HimmelblaudSocketDropIn) ||
		!w.exists("/etc/systemd/system/himmelblaud.socket.d/50-local.conf") {
		t.Fatalf("step %s with a local drop-in", got)
	}
}

// TestResetLeavesEditedNSSLines (PDK-1126): only the exact trailing token of a database line as the postinst writes it
// goes. A line an administrator edited — the source elsewhere, with an action or a comment, as the only source, indented, a
// similar name, another database, trailing blanks — stays and is logged; a file without the source is not rewritten.
func TestResetLeavesEditedNSSLines(t *testing.T) {
	var logs strings.Builder
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	edited := "passwd: files himmelblau systemd\ngroup: files himmelblau [NOTFOUND=return]\nshadow: files himmelblau # Entra\n" +
		"initgroups: himmelblau\n  passwd: files himmelblau\nhosts: files himmelblau\nnetgroup: nis himmelblau\n" +
		"passwd: files himmelblau  \ngroup: files himmelblau2\ngroup: files himmelblau himmelblau\npasswd: files # local himmelblau\n"
	for _, content := range []string{edited, "passwd: files systemd\ngroup: files systemd\n"} {
		w := newWorld(t)
		w.write("/etc/nsswitch.conf", content)
		path := filepath.Join(w.root, "/etc/nsswitch.conf")
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := w.helper().himmelblau(context.Background()); got != stepDone {
			t.Fatalf("step %s", got)
		}
		after, err := os.Stat(path)
		if err != nil || w.read("/etc/nsswitch.conf") != content || !os.SameFile(before, after) {
			t.Fatalf("nsswitch.conf rewritten:\n%s", w.read("/etc/nsswitch.conf"))
		}
	}
	for _, line := range []string{"line=1", "line=2", "line=3", "line=4", "line=5", "line=8", "line=10", "line=11"} {
		if !strings.Contains(logs.String(), "names himmelblau; left as it is") || !strings.Contains(logs.String(), line+"\n") {
			t.Errorf("no log for %s:\n%s", line, logs.String())
		}
	}
	for _, line := range []string{"line=6", "line=7", "line=9"} {
		if strings.Contains(logs.String(), line+"\n") {
			t.Errorf("logged %s, which is no himmelblau database line:\n%s", line, logs.String())
		}
	}
}

// TestResetSkipsASymlinkedNSSFile (PDK-1126): a symlinked /etc/nsswitch.conf is neither followed nor replaced, and
// the skip is logged.
func TestResetSkipsASymlinkedNSSFile(t *testing.T) {
	var logs strings.Builder
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	w := newWorld(t)
	w.write("/etc/nsswitch.real", nsswitchUbuntu)
	if err := os.Symlink("nsswitch.real", filepath.Join(w.root, "/etc/nsswitch.conf")); err != nil {
		t.Fatal(err)
	}
	if got := w.helper().himmelblau(context.Background()); got != stepDone {
		t.Fatalf("step %s", got)
	}
	info, err := os.Lstat(filepath.Join(w.root, "/etc/nsswitch.conf"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 || w.read("/etc/nsswitch.real") != nsswitchUbuntu {
		t.Fatalf("symlink replaced or target changed: %v %v", info, err)
	}
	if !strings.Contains(logs.String(), "not a regular file; left as it is") {
		t.Fatalf("no log:\n%s", logs.String())
	}
}

func (w *world) read(file string) string {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.root, file))
	if err != nil {
		w.t.Fatal(err)
	}
	return string(data)
}

// TestStoredSelfLockDeletedFirst (PDK-1150, M17 amendment u point 1): a stored self-lock token and the dead man's
// switch warning are gone before the first tool that is not systemctl runs, so no package goes while the device is
// still armed.
func TestStoredSelfLockDeletedFirst(t *testing.T) {
	w := newWorld(t)
	w.write("/var/lib/paddock/revoke/self-lock.dsse", "token")
	w.write("/etc/issue.d/80-paddock-dms.issue", "warning")
	checked := false
	w.onRun = func(line string) {
		if checked || strings.HasPrefix(line, "systemctl ") {
			return
		}
		checked = true
		if w.exists("/var/lib/paddock/revoke/self-lock.dsse") || w.exists("/etc/issue.d/80-paddock-dms.issue") {
			t.Errorf("self-lock token or warning still stored at %q", line)
		}
	}
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1"})
	if !checked || s.Outcome != protocol.UninstallCompleted || s.Steps[StepStop] != stepDone || !w.called("apt-mark unhold") {
		t.Fatalf("checked %v, summary %+v, calls %v", checked, s, w.calls)
	}
}

// TestSelfLockDeletionFailedRemovesNothing (PDK-1150, M17 amendment u point 2): a token that cannot be deleted stops
// the removal: no later step, no report, Paddock's directories and the sudoers files stay, the preparation goes before
// the supervisor and the update timer are started again.
func TestSelfLockDeletionFailedRemovesNothing(t *testing.T) {
	w := newWorld(t)
	w.write("/var/lib/paddock/revoke/self-lock.dsse/blocker", "x")
	w.onRun = func(line string) {
		if line == "systemctl enable --now paddock-supervisor.service" &&
			(w.exists("/root/paddock-uninstall/plan.json") || w.exists("/root/paddock-uninstall/paddockd")) {
			t.Errorf("supervisor restarted before the preparation was removed")
		}
	}
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "reset", ClearTPM: true, DeviceID: "d1"})
	if s.Outcome != protocol.UninstallHelperFailed || !strings.HasPrefix(s.Steps[StepStop], stepFailedLabel+"self-lock token not deleted") ||
		len(s.Steps) != 1 || s.Delivered || len(w.sent) != 0 {
		t.Fatalf("summary %+v, sent %v", s, w.sent)
	}
	for _, prefix := range []string{"apt", "userdel", "visudo", "dconf", "flatpak"} {
		if w.called(prefix) {
			t.Fatalf("%s ran: %v", prefix, w.calls)
		}
	}
	for _, call := range []string{"systemctl enable --now paddock-supervisor.service", "systemctl start paddock-updates.timer"} {
		if !w.called(call) {
			t.Fatalf("no %q in %v", call, w.calls)
		}
	}
	if w.called("systemctl start paddock-disk-setup") || w.tpm.cleared {
		t.Fatalf("disk setup started or TPM cleared: %v", w.calls)
	}
	for _, kept := range []string{"/etc/sudoers.d/paddock-u-alice", "/etc/sudoers.d/paddock-u-bob", "/etc/paddock/agent.yml",
		"/var/lib/paddock/identity/sign.key", "/var/lib/paddock/revoke/self-lock.dsse/blocker", "/etc/issue.d/90-paddock.issue",
		"/opt/paddock/agent/A/paddockd", "/root/paddock-uninstall/result.json"} {
		if !w.exists(kept) {
			t.Fatalf("%s removed", kept)
		}
	}
	for _, gone := range []string{"/root/paddock-uninstall/plan.json", "/root/paddock-uninstall/paddockd"} {
		if w.exists(gone) {
			t.Fatalf("%s left", gone)
		}
	}
	w.userDataIntact()
}

const (
	netVPNUUID   = "f3c2c3c1-71df-589a-8279-82058cdf861f"
	netIdleUUID  = "e3c2c3c1-71df-589a-8279-82058cdf861f"
	netWiFiUUID  = "a1c2c3c1-71df-589a-8279-82058cdf861f"
	netOtherUUID = "bbbbbbbb-0000-4000-8000-000000000000"
	netDir       = "/etc/NetworkManager/system-connections/"
	netCA        = "/usr/local/share/ca-certificates/paddock/net-corp-ca.crt"
)

// withNetwork gives the world Paddock's network: an active WireGuard keyfile, an inactive one, an active Wi-Fi
// keyfile, a CA certificate, the network directory, and a foreign keyfile plus a paddock-* keyfile without Paddock's
// header (both with active connections).
func (w *world) withNetwork() {
	h := reconcile.ManagedHeader
	w.write(netDir+"paddock-vpn.nmconnection", h+"[connection]\nid=paddock-vpn\nuuid="+netVPNUUID+"\ntype=wireguard\nautoconnect=true\n")
	w.write(netDir+"paddock-idle.nmconnection", h+"[connection]\nid=paddock-idle\nuuid="+netIdleUUID+"\ntype=wireguard\nautoconnect=true\n")
	w.write(netDir+"paddock-office.nmconnection", h+"[connection]\nid=paddock-office\nuuid="+netWiFiUUID+"\ntype=wifi\nautoconnect=true\n")
	w.write(netDir+"paddock-mine.nmconnection", "[connection]\nid=paddock-mine\nuuid="+netOtherUUID+"\ntype=wireguard\n")
	w.write(netDir+"home.nmconnection", "[connection]\nid=home\ntype=wifi\n")
	w.write(netCA, "pem")
	w.write("/usr/local/share/ca-certificates/own.crt", "pem")
	w.write("/var/lib/paddock/network/state.json", "{}")
	w.write("/var/lib/paddock/network/wg-x.key", "k")
	w.out = map[string]string{"nmcli -t -f UUID connection show --active": netVPNUUID + "\n" + netWiFiUUID + "\n" + netOtherUUID + "\n"}
}

func (w *world) summary() Summary {
	var s Summary
	if err := json.Unmarshal([]byte(w.read(filepath.Join(ResultDir, "result.json"))), &s); err != nil {
		w.t.Fatal(err)
	}
	return s
}

// TestNetworkProfilesAfterReport (plan M22 decision 100 points 1, 1a and 5, main §M53): in both modes the report is
// sent while every Paddock keyfile, the CA file and the network directory are still there; before it the helper only
// sets the WireGuard keyfiles to autoconnect=false, reloads, lists the active connections and brings the active Paddock
// WireGuard connection down; the report says after_report.
func TestNetworkProfilesAfterReport(t *testing.T) {
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		h := w.helper()
		var before []string
		send := h.Send
		h.Send = func(ctx context.Context, events []protocol.Event) error {
			before = slices.Clone(w.calls)
			for _, f := range []string{netDir + "paddock-vpn.nmconnection", netDir + "paddock-office.nmconnection", netCA, "/var/lib/paddock/network/wg-x.key"} {
				if !w.exists(f) {
					t.Errorf("%s: %s gone before the report", mode, f)
				}
			}
			return send(ctx, events)
		}
		h.Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		var net []string
		for _, c := range before {
			if strings.HasPrefix(c, "nmcli") || strings.HasPrefix(c, "update-ca-certificates") {
				net = append(net, c)
			}
		}
		if !slices.Equal(net, []string{"nmcli connection reload", "nmcli -t -f UUID connection show --active", "nmcli connection down uuid " + netVPNUUID}) {
			t.Fatalf("%s: network calls before the report %v", mode, net)
		}
		var data protocol.AgentUninstalled
		if err := json.Unmarshal(w.sent[0][0].Data, &data); err != nil || data.Steps[StepNetwork] != "after_report" || data.Outcome != "completed" {
			t.Fatalf("%s: report %+v", mode, data)
		}
		if s := w.summary(); s.Steps[StepNetwork] != "done" {
			t.Fatalf("%s: summary %v", mode, s.Steps)
		}
	}
}

// TestNetworkProfilesModes (decision 100 points 3 and 4): leave removes only the WireGuard keyfiles and the network
// directory and keeps the Wi-Fi keyfile and the CA file byte for byte, without update-ca-certificates; reset removes
// all three kinds and runs both commands. A foreign keyfile and a paddock-* file without Paddock's header stay in both.
func TestNetworkProfilesModes(t *testing.T) {
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		wifi, ca := w.read(netDir+"paddock-office.nmconnection"), w.read(netCA)
		w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		for _, gone := range []string{netDir + "paddock-vpn.nmconnection", netDir + "paddock-idle.nmconnection", "/var/lib/paddock/network"} {
			if w.exists(gone) {
				t.Fatalf("%s: %s left", mode, gone)
			}
		}
		for _, kept := range []string{netDir + "paddock-mine.nmconnection", netDir + "home.nmconnection", "/usr/local/share/ca-certificates/own.crt"} {
			if !w.exists(kept) {
				t.Fatalf("%s: %s removed", mode, kept)
			}
		}
		if !w.called("nmcli connection down uuid "+netVPNUUID) || w.called("nmcli connection down uuid "+netIdleUUID) ||
			w.called("nmcli connection down uuid "+netWiFiUUID) || w.called("nmcli connection down uuid "+netOtherUUID) ||
			!w.called("nmcli connection reload") {
			t.Fatalf("%s: calls %v", mode, w.calls)
		}
		if mode == "leave" {
			if w.read(netDir+"paddock-office.nmconnection") != wifi || w.read(netCA) != ca || w.called("update-ca-certificates") {
				t.Fatalf("leave changed the Wi-Fi keyfile or the CA: calls %v", w.calls)
			}
		} else if w.exists(netDir+"paddock-office.nmconnection") || w.exists(netCA) || !w.called("update-ca-certificates") {
			t.Fatalf("reset kept Wi-Fi or CA: calls %v", w.calls)
		}
		if s := w.summary(); s.Steps[StepNetwork] != "done" {
			t.Fatalf("%s: summary %v", mode, s.Steps)
		}
	}
}

// TestNetworkProfilesReportOutcomes (decision 100 point 2): the step runs whatever the report returned — sends failing
// for the whole window, no identity, a cancelled context — and a report whose successful sends run past the window
// stops before the send that would start after it.
func TestNetworkProfilesReportOutcomes(t *testing.T) {
	removed := func(t *testing.T, w *world, name string) {
		t.Helper()
		if w.exists(netDir+"paddock-vpn.nmconnection") || w.exists("/var/lib/paddock/network") {
			t.Fatalf("%s: the WireGuard keyfile or the network directory is left", name)
		}
	}
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		w.sendErr = 1 << 20
		s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		if s.Delivered || w.now.Sub(time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC)) < 25*time.Minute {
			t.Fatalf("%s: delivered %v at %v", mode, s.Delivered, w.now)
		}
		removed(t, w, mode+" offline")
	}
	w := newWorld(t)
	w.withNetwork()
	h := w.helper()
	h.Send = nil
	h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	removed(t, w, "no identity")

	w = newWorld(t)
	w.withNetwork()
	h = w.helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.Send = func(context.Context, []protocol.Event) error { cancel(); return errors.New("offline") }
	h.Sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	h.Execute(ctx, Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	removed(t, w, "cancelled")

	w = newWorld(t)
	w.withNetwork()
	var spooled strings.Builder
	for i := 1; i <= 4*protocol.MaxEventsPerBatch; i++ {
		fmt.Fprintf(&spooled, `{"event_seq":%d,"type":"bundle.applied","occurred_at":"2026-10-18T08:00:00Z","data":{}}`+"\n", i)
	}
	w.write("/var/lib/paddock/spool/events.jsonl", spooled.String())
	h = w.helper()
	sends := 0
	h.Send = func(context.Context, []protocol.Event) error {
		sends++
		w.now = w.now.Add(10 * time.Minute)
		return nil
	}
	if s := h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5}); s.Delivered || sends != 3 {
		t.Fatalf("delivered %v after %d sends, want false after 3", s.Delivered, sends)
	}
	removed(t, w, "slow spool")
}

// TestNetworkProfilesResults (decision 100 points 1a and 5): nothing of Paddock's network → skipped in the event and in
// result.json; a failing down before the report still sends the report and makes the summary failed and partial; a
// WireGuard connection active again after the report is brought down by the step.
func TestNetworkProfilesResults(t *testing.T) {
	w := newWorld(t)
	w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "reset", DeviceID: "d1", EventSeqBase: 5})
	var data protocol.AgentUninstalled
	if err := json.Unmarshal(w.sent[0][0].Data, &data); err != nil || data.Steps[StepNetwork] != "skipped" ||
		w.summary().Steps[StepNetwork] != "skipped" || w.called("nmcli") {
		t.Fatalf("without network: report %v calls %v", data.Steps, w.calls)
	}

	w = newWorld(t)
	w.withNetwork()
	w.fail["nmcli connection down uuid "+netVPNUUID] = 4
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if err := json.Unmarshal(w.sent[0][0].Data, &data); err != nil || data.Steps[StepNetwork] != "after_report" || data.Outcome != "completed" {
		t.Fatalf("report %+v", data)
	}
	if sum := w.summary(); !strings.HasPrefix(sum.Steps[StepNetwork], "failed:") || sum.Outcome != protocol.UninstallPartial || s.Outcome != protocol.UninstallPartial {
		t.Fatalf("summary %+v", sum)
	}

	w = newWorld(t)
	w.withNetwork()
	w.out["nmcli -t -f UUID connection show --active"] = netWiFiUUID + "\n"
	h := w.helper()
	send := h.Send
	h.Send = func(ctx context.Context, events []protocol.Event) error {
		w.out["nmcli -t -f UUID connection show --active"] = netVPNUUID + "\n"
		return send(ctx, events)
	}
	h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if i := slices.Index(w.calls, "nmcli connection down uuid "+netVPNUUID); i < 0 || w.sent == nil {
		t.Fatalf("the connection active again after the report was not brought down: %v", w.calls)
	}
}

// TestNetworkProfilesRebootDuringReport (decision 100 point 1a, main §M53): a reboot during the report window, after
// which no helper runs, finds no Paddock WireGuard connection that starts by itself: both WireGuard keyfiles are there
// with autoconnect=false, the Wi-Fi keyfile is unchanged, and nothing was brought up.
func TestNetworkProfilesRebootDuringReport(t *testing.T) {
	w := newWorld(t)
	w.withNetwork()
	wifi := w.read(netDir + "paddock-office.nmconnection")
	h := w.helper()
	checked := false
	h.Send = func(context.Context, []protocol.Event) error {
		if checked {
			return errors.New("offline")
		}
		checked = true
		for _, f := range []string{"paddock-vpn.nmconnection", "paddock-idle.nmconnection"} {
			if k := w.read(netDir + f); !strings.Contains(k, "\nautoconnect=false\n") || strings.Contains(k, "autoconnect=true") {
				t.Errorf("%s at the report: %q", f, k)
			}
		}
		if w.read(netDir+"paddock-office.nmconnection") != wifi || slices.ContainsFunc(w.calls, func(c string) bool { return strings.Contains(c, "connection up") }) {
			t.Errorf("Wi-Fi changed or a connection brought up before the report: %v", w.calls)
		}
		return errors.New("offline")
	}
	h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if !checked {
		t.Fatal("no report attempted")
	}
}

// TestNetworkProfilesBeforeReportDetails (Amendment 2026-12-17 b): only the autoconnect line of a WireGuard keyfile
// changes; a WireGuard keyfile that already says autoconnect=false is not written and, being the only one, needs no
// reload; a keyfile that cannot be written does not prevent the down or the report, and the summary is failed and
// partial.
func TestNetworkProfilesBeforeReportDetails(t *testing.T) {
	w := newWorld(t)
	w.withNetwork()
	before := w.read(netDir + "paddock-vpn.nmconnection")
	h := w.helper()
	send := h.Send
	h.Send = func(ctx context.Context, events []protocol.Event) error {
		if got := w.read(netDir + "paddock-vpn.nmconnection"); got != strings.Replace(before, "\nautoconnect=true\n", "\nautoconnect=false\n", 1) {
			t.Errorf("keyfile at the report %q", got)
		}
		return send(ctx, events)
	}
	h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})

	w = newWorld(t)
	w.write(netDir+"paddock-vpn.nmconnection", reconcile.ManagedHeader+"[connection]\nid=paddock-vpn\nuuid="+netVPNUUID+"\ntype=wireguard\nautoconnect=false\n")
	w.out = map[string]string{"nmcli -t -f UUID connection show --active": netVPNUUID + "\n"}
	h = w.helper()
	send = h.Send
	var calls []string
	h.Send = func(ctx context.Context, events []protocol.Event) error {
		calls = slices.Clone(w.calls)
		return send(ctx, events)
	}
	h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if slices.Contains(calls, "nmcli connection reload") || !slices.Contains(calls, "nmcli connection down uuid "+netVPNUUID) {
		t.Fatalf("calls before the report %v", calls)
	}

	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory; the failing write needs an unprivileged run")
	}
	w = newWorld(t)
	w.withNetwork()
	dir := filepath.Join(w.root, netDir)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if !w.called("nmcli connection down uuid "+netVPNUUID) || len(w.sent) == 0 {
		t.Fatalf("no down or no report: %v", w.calls)
	}
	if sum := w.summary(); !strings.HasPrefix(sum.Steps[StepNetwork], "failed:") || sum.Outcome != protocol.UninstallPartial || s.Outcome != protocol.UninstallPartial {
		t.Fatalf("summary %+v", sum)
	}
}

// netplanCopy returns the files of the netplan copy of the connection u (plan M22 decisions 106a point 1 and 126): the
// YAML and the /run file in the form expected for the type — with the SSID after the UUID for the Paddock Wi-Fi
// connection, nothing after it for the WireGuard ones, and both forms for the foreign connection.
func netplanCopy(u string) []string {
	run := "/run/NetworkManager/system-connections/netplan-NM-" + u
	files := []string{"/etc/netplan/90-NM-" + u + ".yaml"}
	switch u {
	case netWiFiUUID:
		return append(files, run+"-office.nmconnection")
	case netOtherUUID:
		return append(files, run+".nmconnection", run+"-home.nmconnection")
	}
	return append(files, run+".nmconnection")
}

// withNetplanCopies gives the world's Paddock VPN connections, Paddock Wi-Fi and foreign connection the netplan copy a
// user's edit through NetworkManager leaves (Amendment 2026-12-17 e, fact 2), plus a netplan file of the device's own.
func (w *world) withNetplanCopies() {
	for _, u := range []string{netVPNUUID, netIdleUUID, netWiFiUUID, netOtherUUID} {
		for _, f := range netplanCopy(u) {
			w.write(f, "copy of "+u+"\n")
		}
	}
	w.write("/etc/netplan/01-own.yaml", "network: {}\n")
}

// filesNaming lists the files below the netplan directory, NetworkManager's /run connections and its keyfile directory
// whose name or content names the UUID u.
func (w *world) filesNaming(u string) []string {
	var found []string
	for _, dir := range []string{"/etc/netplan", "/run/NetworkManager/system-connections", netDir} {
		entries, _ := os.ReadDir(filepath.Join(w.root, dir))
		for _, e := range entries {
			data, _ := os.ReadFile(filepath.Join(w.root, dir, e.Name()))
			if strings.Contains(e.Name(), u) || strings.Contains(string(data), "uuid="+u) {
				found = append(found, filepath.Join(dir, e.Name()))
			}
		}
	}
	return found
}

// files lists every file below the world's root, relative to it.
func (w *world) files() []string {
	var all []string
	_ = filepath.WalkDir(w.root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			all = append(all, strings.TrimPrefix(p, w.root))
		}
		return nil
	})
	return all
}

// TestNetplanCopiesBeforeReport (plan M22 decisions 106a point 2 and 106b, unit tests 1, 2 and 5 of Amendment
// 2026-12-17 e): in both modes the netplan copy of the Paddock VPN connection is gone when the report is sent, the copy
// of the Paddock Wi-Fi connection is still there, and the network calls before it are one reload, the active list and
// the down; at the reload the copy is gone and the keyfile already rewritten. A copy alone, without a keyfile to
// rewrite, still makes the helper reload.
func TestNetplanCopiesBeforeReport(t *testing.T) {
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		w.withNetplanCopies()
		reloaded := false
		w.onRun = func(line string) {
			if line != "nmcli connection reload" || reloaded {
				return
			}
			reloaded = true
			for _, f := range netplanCopy(netVPNUUID) {
				if w.exists(f) {
					t.Errorf("%s: %s still there at the reload", mode, f)
				}
			}
			if !strings.Contains(w.read(netDir+"paddock-vpn.nmconnection"), "\nautoconnect=false\n") {
				t.Errorf("%s: keyfile not rewritten at the reload", mode)
			}
		}
		h := w.helper()
		var before []string
		send := h.Send
		h.Send = func(ctx context.Context, events []protocol.Event) error {
			before = slices.Clone(w.calls)
			for _, f := range netplanCopy(netVPNUUID) {
				if w.exists(f) {
					t.Errorf("%s: %s still there at the report", mode, f)
				}
			}
			for _, f := range netplanCopy(netWiFiUUID) {
				if !w.exists(f) {
					t.Errorf("%s: %s gone before the report", mode, f)
				}
			}
			return send(ctx, events)
		}
		h.Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		var net []string
		for _, c := range before {
			if strings.HasPrefix(c, "nmcli") {
				net = append(net, c)
			}
		}
		if !slices.Equal(net, []string{"nmcli connection reload", "nmcli -t -f UUID connection show --active", "nmcli connection down uuid " + netVPNUUID}) {
			t.Fatalf("%s: network calls before the report %v", mode, net)
		}
	}

	w := newWorld(t)
	w.write(netDir+"paddock-vpn.nmconnection", reconcile.ManagedHeader+"[connection]\nid=paddock-vpn\nuuid="+netVPNUUID+"\ntype=wireguard\nautoconnect=false\n")
	w.write(netplanCopy(netVPNUUID)[0], "copy\n")
	h := w.helper()
	send := h.Send
	var calls []string
	h.Send = func(ctx context.Context, events []protocol.Event) error {
		calls = slices.Clone(w.calls)
		return send(ctx, events)
	}
	h.Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if n := slices.Index(calls, "nmcli connection reload"); n < 0 || slices.Contains(calls[n+1:], "nmcli connection reload") {
		t.Fatalf("want one reload before the report for a removed copy: %v", calls)
	}
}

// TestNetplanCopiesAfterReport (decisions 106a point 3 and 106b, unit test 3): after the helper no file of the Paddock
// VPN connection is left in either mode; mode leave keeps the copy of the Paddock Wi-Fi connection byte for byte, mode
// reset removes it; the foreign connection's copy and the device's own netplan file stay byte for byte in both.
func TestNetplanCopiesAfterReport(t *testing.T) {
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		w.withNetplanCopies()
		kept := map[string]string{"/etc/netplan/01-own.yaml": w.read("/etc/netplan/01-own.yaml")}
		keptUUIDs := []string{netOtherUUID}
		if mode == "leave" {
			keptUUIDs = append(keptUUIDs, netWiFiUUID)
		}
		for _, u := range keptUUIDs {
			for _, f := range netplanCopy(u) {
				kept[f] = w.read(f)
			}
		}
		w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		if left := w.filesNaming(netVPNUUID); len(left) > 0 {
			t.Fatalf("%s: files of the VPN connection left %v", mode, left)
		}
		if left := w.filesNaming(netWiFiUUID); mode == "reset" && len(left) > 0 {
			t.Fatalf("reset: files of the Wi-Fi connection left %v", left)
		}
		for f, data := range kept {
			if !w.exists(f) || w.read(f) != data {
				t.Fatalf("%s: %s changed", mode, f)
			}
		}
		if s := w.summary(); s.Steps[StepNetwork] != "done" {
			t.Fatalf("%s: summary %v", mode, s.Steps)
		}
	}
}

// TestNetplanCopiesFailures (decision 106a point 4, unit test 4): a copy file that cannot be removed does not prevent
// the down or the report and makes the step failed and the outcome partial; a /run directory that cannot be listed is
// a failure, and the YAML file is still removed.
func TestNetplanCopiesFailures(t *testing.T) {
	w := newWorld(t)
	w.withNetwork()
	w.write("/run/NetworkManager/system-connections", "not a directory")
	w.write(netplanCopy(netVPNUUID)[0], "copy\n")
	w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if sum := w.summary(); !strings.HasPrefix(sum.Steps[StepNetwork], "failed:") || sum.Outcome != protocol.UninstallPartial {
		t.Fatalf("unlistable /run directory: summary %+v", sum)
	}
	if w.exists(netplanCopy(netVPNUUID)[0]) {
		t.Fatal("unlistable /run directory: the YAML file was not removed")
	}

	if os.Geteuid() == 0 {
		t.Skip("root removes from a read-only directory; the failing removal needs an unprivileged run")
	}
	w = newWorld(t)
	w.withNetwork()
	w.withNetplanCopies()
	dir := filepath.Join(w.root, "/etc/netplan")
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	s := w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "leave", DeviceID: "d1", EventSeqBase: 5})
	if !w.called("nmcli connection down uuid "+netVPNUUID) || len(w.sent) == 0 {
		t.Fatalf("no down or no report: %v", w.calls)
	}
	if sum := w.summary(); !strings.HasPrefix(sum.Steps[StepNetwork], "failed:") || sum.Outcome != protocol.UninstallPartial || s.Outcome != protocol.UninstallPartial {
		t.Fatalf("summary %+v", sum)
	}
}

// TestNetplanCopiesReportWindow (decision 106a points 3 and 6): a copy that appears during the report while Paddock's
// keyfile is still there is removed after the report in both modes; an edit during the report window that deletes
// Paddock's keyfile leaves a connection the helper does not know, and its copy stays (the documented limit, PDK-1446).
func TestNetplanCopiesReportWindow(t *testing.T) {
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		w.withNetplanCopies()
		h := w.helper()
		send := h.Send
		h.Send = func(ctx context.Context, events []protocol.Event) error {
			for _, f := range netplanCopy(netVPNUUID) {
				w.write(f, "copy again\n")
			}
			return send(ctx, events)
		}
		h.Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		if left := w.filesNaming(netVPNUUID); len(left) > 0 {
			t.Fatalf("%s: retry left %v", mode, left)
		}

		w = newWorld(t)
		w.withNetwork()
		h = w.helper()
		send = h.Send
		h.Send = func(ctx context.Context, events []protocol.Event) error {
			if err := os.Remove(filepath.Join(w.root, netDir, "paddock-vpn.nmconnection")); err != nil {
				t.Error(err)
			}
			for _, f := range netplanCopy(netVPNUUID) {
				w.write(f, "edited\n")
			}
			return send(ctx, events)
		}
		h.Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		for _, f := range netplanCopy(netVPNUUID) {
			if !w.exists(f) || w.read(f) != "edited\n" {
				t.Fatalf("%s: %s of an unknown connection changed", mode, f)
			}
		}
		if s := w.summary(); s.Steps[StepNetwork] != "done" {
			t.Fatalf("%s: summary %v", mode, s.Steps)
		}
	}
}

// TestNetplanCopiesNonCanonicalUUID (decision 106b, interface point 1, unit test 6): a Paddock Wi-Fi keyfile whose
// uuid= value is a path or a pattern removes nothing but itself in mode reset, and the step is done.
func TestNetplanCopiesNonCanonicalUUID(t *testing.T) {
	setup := func(bad bool) *world {
		w := newWorld(t)
		w.withNetplanCopies()
		for _, f := range []string{"/etc/netplan/x.yaml", "/etc/netplan/90-NM-*.yaml", "/x.yaml", "/run/NetworkManager/system-connections/netplan-NM-*-x.nmconnection",
			"/run/NetworkManager/system-connections/netplan-NM-*.nmconnection"} {
			w.write(f, "bait\n")
		}
		if bad {
			h := reconcile.ManagedHeader
			w.write(netDir+"paddock-a.nmconnection", h+"[connection]\nid=paddock-a\nuuid=../../x\ntype=wifi\n")
			w.write(netDir+"paddock-b.nmconnection", h+"[connection]\nid=paddock-b\nuuid=*\ntype=wifi\n")
		}
		w.helper().Execute(context.Background(), Plan{CommandID: "c1", Mode: "reset", DeviceID: "d1", EventSeqBase: 5})
		return w
	}
	w, base := setup(true), setup(false)
	if got, want := w.files(), base.files(); !slices.Equal(got, want) {
		t.Fatalf("files after the helper %v, want %v", got, want)
	}
	if w.exists(netDir+"paddock-a.nmconnection") || w.exists(netDir+"paddock-b.nmconnection") {
		t.Fatal("a Paddock keyfile with a non-canonical UUID was left")
	}
	if s := w.summary(); s.Steps[StepNetwork] != "done" {
		t.Fatalf("summary %v", s.Steps)
	}
}

// TestNetplanCopiesRunNameForms (plan M22 decision 126): a WireGuard connection whose copy has a /run file of each form
// loses both before the report already, in both modes; a file whose name only looks like the copy's stays byte for
// byte, and the step is done.
func TestNetplanCopiesRunNameForms(t *testing.T) {
	run := "/run/NetworkManager/system-connections/netplan-NM-" + netVPNUUID
	both := append(netplanCopy(netVPNUUID), run+"-x.nmconnection")
	lookalikes := []string{run + ".nmconnection.bak", run + "x.nmconnection"}
	for _, mode := range []string{"leave", "reset"} {
		w := newWorld(t)
		w.withNetwork()
		for _, f := range append(slices.Clone(both), lookalikes...) {
			w.write(f, "file "+f+"\n")
		}
		h := w.helper()
		send := h.Send
		h.Send = func(ctx context.Context, events []protocol.Event) error {
			for _, f := range both {
				if w.exists(f) {
					t.Errorf("%s: %s still there at the report", mode, f)
				}
			}
			return send(ctx, events)
		}
		h.Execute(context.Background(), Plan{CommandID: "c1", Mode: mode, DeviceID: "d1", EventSeqBase: 5})
		for _, f := range both {
			if w.exists(f) {
				t.Fatalf("%s: %s left", mode, f)
			}
		}
		for _, f := range lookalikes {
			if !w.exists(f) || w.read(f) != "file "+f+"\n" {
				t.Fatalf("%s: %s changed", mode, f)
			}
		}
		if s := w.summary(); s.Steps[StepNetwork] != "done" {
			t.Fatalf("%s: summary %v", mode, s.Steps)
		}
	}
}
