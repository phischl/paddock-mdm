package reconcile_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/bundle"
)

func desktopFixture(t *testing.T) (*fakesys.System, *reconcile.Desktop) {
	t.Helper()
	sys := fakesys.New()
	sys.Packages["dconf-cli"] = true
	sys.Packages["gdm3"] = true
	return sys, &reconcile.Desktop{Sys: sys}
}

func desktopResource(t *testing.T, s bundle.Desktop) bundle.Resource {
	t.Helper()
	r, err := bundle.DesktopResource(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const desktopAllKeyfile = `# Managed by Paddock. Do not edit: local changes are reverted.
[org/gnome/desktop/session]
idle-delay=uint32 600

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
ubuntu-lock-on-suspend=true

[org/gnome/desktop/notifications]
show-in-lock-screen=false

[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/gnome/desktop/lockdown]
mount-removable-storage-devices-as-read-only=true

[org/gnome/system/location]
enabled=false

[org/gnome/desktop/privacy]
report-technical-problems=false
send-software-usage-stats=false
`

const desktopAllLocks = `# Managed by Paddock. Do not edit: local changes are reverted.
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/screensaver/ubuntu-lock-on-suspend
/org/gnome/desktop/notifications/show-in-lock-screen
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
/org/gnome/desktop/media-handling/autorun-never
/org/gnome/desktop/lockdown/mount-removable-storage-devices-as-read-only
/org/gnome/system/location/enabled
/org/gnome/desktop/privacy/report-technical-problems
/org/gnome/desktop/privacy/send-software-usage-stats
`

// TestDesktopGolden: the keyfile and the lock file of the full policy equal plan M22 section 6.6.
func TestDesktopGolden(t *testing.T) {
	sys, d := desktopFixture(t)
	all := bundle.Desktop{IdleLockSeconds: 600, LockOnSuspend: true, HideLockScreenNotifications: true, DisableAutomount: true,
		RemovableMediaReadOnly: true, DisableLocation: true, DisableTelemetry: true, HideUserList: true}
	if res := d.Apply(context.Background(), desktopResource(t, all)); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	if got := string(sys.Files[reconcile.DesktopLocal].Data); got != desktopAllKeyfile {
		t.Fatalf("keyfile\n%s", got)
	}
	if got := string(sys.Files[reconcile.DesktopLocks].Data); got != desktopAllLocks {
		t.Fatalf("locks\n%s", got)
	}
	if got := string(sys.Files[reconcile.DesktopGDM].Data); got != "# Managed by Paddock. Do not edit: local changes are reverted.\n[org/gnome/login-screen]\ndisable-user-list=true\n" {
		t.Fatalf("gdm keyfile\n%s", got)
	}
	if got := string(sys.Files[reconcile.DesktopUserProfile].Data); got != "user-db:user\nsystem-db:local\n" {
		t.Fatalf("profile %q", got)
	}
	for _, f := range []string{reconcile.DesktopLocal, reconcile.DesktopLocks, reconcile.DesktopGDM} {
		if sys.Files[f].Mode != 0o644 {
			t.Errorf("%s mode %v", f, sys.Files[f].Mode)
		}
	}
	if calls := sys.TakeCalls(); !slices.Contains(calls, "dconf update") {
		t.Fatalf("calls %v", calls)
	}
}

// TestDesktopSingleSettings: each setting alone writes exactly its keyfile and one lock line per written key.
func TestDesktopSingleSettings(t *testing.T) {
	const h = "# Managed by Paddock. Do not edit: local changes are reverted.\n"
	cases := map[string]struct {
		spec    bundle.Desktop
		keyfile string
		locks   string
	}{
		"idle": {bundle.Desktop{IdleLockSeconds: 300},
			"[org/gnome/desktop/session]\nidle-delay=uint32 300\n\n[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n",
			"/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n/org/gnome/desktop/screensaver/lock-delay\n"},
		"suspend": {bundle.Desktop{LockOnSuspend: true}, "[org/gnome/desktop/screensaver]\nubuntu-lock-on-suspend=true\n",
			"/org/gnome/desktop/screensaver/ubuntu-lock-on-suspend\n"},
		"notify": {bundle.Desktop{HideLockScreenNotifications: true}, "[org/gnome/desktop/notifications]\nshow-in-lock-screen=false\n",
			"/org/gnome/desktop/notifications/show-in-lock-screen\n"},
		"automount": {bundle.Desktop{DisableAutomount: true},
			"[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n",
			"/org/gnome/desktop/media-handling/automount\n/org/gnome/desktop/media-handling/automount-open\n/org/gnome/desktop/media-handling/autorun-never\n"},
		"readonly": {bundle.Desktop{RemovableMediaReadOnly: true},
			"[org/gnome/desktop/lockdown]\nmount-removable-storage-devices-as-read-only=true\n",
			"/org/gnome/desktop/lockdown/mount-removable-storage-devices-as-read-only\n"},
		"location": {bundle.Desktop{DisableLocation: true}, "[org/gnome/system/location]\nenabled=false\n", "/org/gnome/system/location/enabled\n"},
		"telemetry": {bundle.Desktop{DisableTelemetry: true},
			"[org/gnome/desktop/privacy]\nreport-technical-problems=false\nsend-software-usage-stats=false\n",
			"/org/gnome/desktop/privacy/report-technical-problems\n/org/gnome/desktop/privacy/send-software-usage-stats\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sys, d := desktopFixture(t)
			d.Apply(context.Background(), desktopResource(t, c.spec))
			if sys.Files[reconcile.DesktopGDM] != nil {
				t.Error("greeter file written without hide_user_list")
			}
			if got := string(sys.Files[reconcile.DesktopLocal].Data); got != h+c.keyfile {
				t.Errorf("keyfile %q", got)
			}
			if got := string(sys.Files[reconcile.DesktopLocks].Data); got != h+c.locks {
				t.Errorf("locks %q", got)
			}
		})
	}
}

// TestDesktopHideUserListOnly: the greeter setting writes the greeter database and profile, no session keys.
func TestDesktopHideUserListOnly(t *testing.T) {
	sys, d := desktopFixture(t)
	d.Apply(context.Background(), desktopResource(t, bundle.Desktop{HideUserList: true}))
	if sys.Files[reconcile.DesktopLocal] != nil || sys.Files[reconcile.DesktopLocks] != nil || sys.Files[reconcile.DesktopUserProfile] != nil {
		t.Fatal("session files written for the greeter setting")
	}
	if sys.Files[reconcile.DesktopGDM] == nil || !strings.Contains(string(sys.Files[reconcile.GDMProfile].Data), "system-db:gdm") {
		t.Fatal("greeter database or profile missing")
	}
}

// TestDesktopUserProfile: created, extended once and kept otherwise.
func TestDesktopUserProfile(t *testing.T) {
	ctx := context.Background()
	r := desktopResource(t, bundle.Desktop{LockOnSuspend: true})
	for name, c := range map[string]struct{ before, after string }{
		"user only":    {"user-db:user\n", "user-db:user\nsystem-db:local\n"},
		"other db":     {"user-db:user\nsystem-db:site\n", "user-db:user\nsystem-db:local\nsystem-db:site\n"},
		"has local":    {"user-db:user\nsystem-db:site\nsystem-db:local\n", "user-db:user\nsystem-db:site\nsystem-db:local\n"},
		"no newline":   {"user-db:user", "user-db:user\nsystem-db:local\n"},
		"absent file":  {"", "user-db:user\nsystem-db:local\n"},
		"two user dbs": {"user-db:user\nuser-db:extra\nsystem-db:site\n", "user-db:user\nuser-db:extra\nsystem-db:local\nsystem-db:site\n"},
	} {
		t.Run(name, func(t *testing.T) {
			sys, d := desktopFixture(t)
			if c.before != "" {
				sys.Files[reconcile.DesktopUserProfile] = &fakesys.File{Data: []byte(c.before), Mode: 0o644}
			}
			d.Apply(ctx, r)
			if got := string(sys.Files[reconcile.DesktopUserProfile].Data); got != c.after {
				t.Fatalf("profile %q", got)
			}
			sys.TakeCalls()
			if res := d.Apply(ctx, r); res.Status != reconcile.OK {
				t.Fatalf("second apply %+v", res)
			}
			if calls := sys.TakeCalls(); slices.Contains(calls, "dconf update") {
				t.Fatalf("second apply compiled dconf: %v", calls)
			}
		})
	}
}

// TestDesktopRemoval: without a section the three files go, dconf is compiled and the session profile stays.
func TestDesktopRemoval(t *testing.T) {
	ctx := context.Background()
	sys, d := desktopFixture(t)
	d.Apply(ctx, desktopResource(t, bundle.Desktop{IdleLockSeconds: 600, HideUserList: true}))
	if !d.Residue() {
		t.Fatal("no residue after apply")
	}
	sys.TakeCalls()
	if res := d.Apply(ctx, desktopResource(t, bundle.Desktop{})); res.Status != reconcile.Changed {
		t.Fatalf("removal %+v", res)
	}
	for _, f := range []string{reconcile.DesktopLocal, reconcile.DesktopLocks, reconcile.DesktopGDM} {
		if sys.Files[f] != nil {
			t.Errorf("%s left", f)
		}
	}
	if sys.Files[reconcile.DesktopUserProfile] == nil || sys.Files[reconcile.GDMProfile] == nil {
		t.Error("a profile was removed")
	}
	if calls := sys.TakeCalls(); !slices.Contains(calls, "dconf update") {
		t.Fatalf("calls %v", calls)
	}
	if d.Residue() {
		t.Fatal("residue after removal")
	}
	if res := d.Apply(ctx, desktopResource(t, bundle.Desktop{})); res.Status != reconcile.OK {
		t.Fatalf("second removal %+v", res)
	}
}

// TestDesktopDrift: a local edit of the keyfile is planned and corrected.
func TestDesktopDrift(t *testing.T) {
	ctx := context.Background()
	sys, d := desktopFixture(t)
	r := desktopResource(t, bundle.Desktop{IdleLockSeconds: 600})
	d.Apply(ctx, r)
	if changes, err := d.Plan(ctx, r); err != nil || len(changes) != 0 {
		t.Fatalf("plan after apply %v %v", changes, err)
	}
	sys.Files[reconcile.DesktopLocal].Data = []byte("[org/gnome/desktop/session]\nidle-delay=uint32 0\n")
	if changes, _ := d.Plan(ctx, r); !slices.Equal(changes, []string{"desktop " + reconcile.DesktopLocal}) {
		t.Fatalf("plan %v", changes)
	}
	if got := string(sys.Files[reconcile.DesktopLocal].Data); !strings.Contains(got, "idle-delay=uint32 0") {
		t.Fatal("plan changed the file")
	}
	if res := d.Apply(ctx, r); res.Status != reconcile.Changed || !strings.Contains(string(sys.Files[reconcile.DesktopLocal].Data), "uint32 600") {
		t.Fatalf("apply %+v", res)
	}
}

// TestDesktopFailures: an invalid spec writes nothing; a failed dconf update is an error.
func TestDesktopFailures(t *testing.T) {
	ctx := context.Background()
	sys, d := desktopFixture(t)
	if res := d.Apply(ctx, desktopResource(t, bundle.Desktop{IdleLockSeconds: 30})); res.Status != reconcile.Error || res.Message != "invalid_spec" || len(sys.Files) != 0 {
		t.Fatalf("invalid %+v", res)
	}
	sys.FailCmd = "dconf update"
	if res := d.Apply(ctx, desktopResource(t, bundle.Desktop{LockOnSuspend: true})); res.Status != reconcile.Error {
		t.Fatalf("dconf failure %+v", res)
	}
}

// TestDesktopRetriesDconfUpdate: a failed `dconf update`, or dconf-cli installed later, leaves the compiled database
// missing or stale; the next pass plans and runs the update and reports Changed, then nothing.
func TestDesktopRetriesDconfUpdate(t *testing.T) {
	ctx := context.Background()
	sys, d := desktopFixture(t)
	r := desktopResource(t, bundle.Desktop{LockOnSuspend: true, HideUserList: true})
	sys.FailCmd = "dconf update"
	if res := d.Apply(ctx, r); res.Status != reconcile.Error {
		t.Fatalf("first apply %+v", res)
	}
	sys.FailCmd = ""
	sys.TakeCalls()
	if changes, _ := d.Plan(ctx, r); !slices.Equal(changes, []string{"desktop dconf update"}) {
		t.Fatalf("plan %v", changes)
	}
	if res := d.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("retry %+v", res)
	}
	if calls := sys.TakeCalls(); !slices.Contains(calls, "dconf update") {
		t.Fatalf("calls %v", calls)
	}
	if res := d.Apply(ctx, r); res.Status != reconcile.OK {
		t.Fatalf("third apply %+v", res)
	}
	// A compiled database older than the keyfile is stale as well.
	sys.Files[reconcile.DesktopLocal].ModTime = time.Now().Add(time.Hour)
	if changes, _ := d.Plan(ctx, r); !slices.Equal(changes, []string{"desktop dconf update"}) {
		t.Fatalf("stale plan %v", changes)
	}
	// Without dconf-cli there is nothing to compile with, so nothing is pending.
	sys.Packages["dconf-cli"] = false
	if changes, _ := d.Plan(ctx, r); len(changes) != 0 {
		t.Fatalf("plan without dconf-cli %v", changes)
	}
}

// TestDesktopUnreadableProfile: a profile that exists but cannot be read is an error, never overwritten.
func TestDesktopUnreadableProfile(t *testing.T) {
	ctx := context.Background()
	sys, d := desktopFixture(t)
	sys.Files[reconcile.DesktopUserProfile] = &fakesys.File{Symlink: true, Mode: 0o777}
	r := desktopResource(t, bundle.Desktop{LockOnSuspend: true})
	if res := d.Apply(ctx, r); res.Status != reconcile.Error || sys.Files[reconcile.DesktopLocal] != nil || !sys.Files[reconcile.DesktopUserProfile].Symlink {
		t.Fatalf("apply %+v", res)
	}
	if _, err := d.Plan(ctx, r); err == nil {
		t.Fatal("plan accepted an unreadable profile")
	}
	delete(sys.Files, reconcile.DesktopUserProfile)
	sys.Files[reconcile.GDMProfile] = &fakesys.File{Symlink: true, Mode: 0o777}
	if res := d.Apply(ctx, desktopResource(t, bundle.Desktop{HideUserList: true})); res.Status != reconcile.Error {
		t.Fatalf("greeter profile %+v", res)
	}
}

// TestDesktopHideUserListWithoutGDM: without gdm3 the greeter profile is not written, as for the login notice.
func TestDesktopHideUserListWithoutGDM(t *testing.T) {
	sys, d := desktopFixture(t)
	sys.Packages["gdm3"] = false
	d.Apply(context.Background(), desktopResource(t, bundle.Desktop{HideUserList: true}))
	if sys.Files[reconcile.GDMProfile] != nil {
		t.Fatal("greeter profile written without gdm3")
	}
}
