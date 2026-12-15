package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/phischl/paddock-mdm/pkg/bundle"
)

// The dconf files of the desktop policy (plan M22 §6.6). DesktopUserProfile is the profile of every session; it is
// created or extended but never removed, because other software may rely on its system database.
const (
	DesktopUserProfile = "/etc/dconf/profile/user"
	DesktopLocal       = "/etc/dconf/db/local.d/00-paddock"
	DesktopLocks       = "/etc/dconf/db/local.d/locks/00-paddock"
	DesktopGDM         = "/etc/dconf/db/gdm.d/91-paddock-desktop"
	desktopSystemDB    = "system-db:local"
)

// desktopFiles are the files the policy owns; removed once the section is gone.
var desktopFiles = []string{DesktopLocal, DesktopLocks, DesktopGDM}

// Desktop reconciles the desktop resource: GNOME settings as a dconf system database whose keys are locked, so that
// users cannot change them in their session (plan M22 decisions 39 to 41).
type Desktop struct{ Sys System }

// Type implements Reconciler.
func (d *Desktop) Type() string { return bundle.TypeDesktop }

// dconfKey is one setting: its group path, key and GVariant value.
type dconfKey struct{ group, key, value string }

// desktopKeys returns the keys of the policy in the order of plan M22 §6.6; the locks follow the same order.
func desktopKeys(s bundle.Desktop) []dconfKey {
	var k []dconfKey
	if s.IdleLockSeconds > 0 {
		k = append(k,
			dconfKey{"org/gnome/desktop/session", "idle-delay", fmt.Sprintf("uint32 %d", s.IdleLockSeconds)},
			dconfKey{"org/gnome/desktop/screensaver", "lock-enabled", "true"},
			dconfKey{"org/gnome/desktop/screensaver", "lock-delay", "uint32 0"})
	}
	if s.LockOnSuspend {
		k = append(k, dconfKey{"org/gnome/desktop/screensaver", "ubuntu-lock-on-suspend", "true"})
	}
	if s.HideLockScreenNotifications {
		k = append(k, dconfKey{"org/gnome/desktop/notifications", "show-in-lock-screen", "false"})
	}
	if s.DisableAutomount {
		k = append(k,
			dconfKey{"org/gnome/desktop/media-handling", "automount", "false"},
			dconfKey{"org/gnome/desktop/media-handling", "automount-open", "false"},
			dconfKey{"org/gnome/desktop/media-handling", "autorun-never", "true"})
	}
	if s.RemovableMediaReadOnly {
		k = append(k, dconfKey{"org/gnome/desktop/lockdown", "mount-removable-storage-devices-as-read-only", "true"})
	}
	if s.DisableLocation {
		k = append(k, dconfKey{"org/gnome/system/location", "enabled", "false"})
	}
	if s.DisableTelemetry {
		k = append(k,
			dconfKey{"org/gnome/desktop/privacy", "report-technical-problems", "false"},
			dconfKey{"org/gnome/desktop/privacy", "send-software-usage-stats", "false"})
	}
	return k
}

// renderDesktop returns the desired content of every file the policy owns; nil means absent. GDMProfile is
// included while the greeter setting needs it, as the login notice does.
func (d *Desktop) renderDesktop(s bundle.Desktop) map[string][]byte {
	want := map[string][]byte{}
	if keys := desktopKeys(s); len(keys) > 0 {
		var keyfile, locks strings.Builder
		keyfile.WriteString(managedHeader)
		locks.WriteString(managedHeader)
		prev := ""
		for _, k := range keys {
			if k.group != prev {
				if prev != "" {
					keyfile.WriteString("\n")
				}
				keyfile.WriteString("[" + k.group + "]\n")
				prev = k.group
			}
			keyfile.WriteString(k.key + "=" + k.value + "\n")
			locks.WriteString("/" + k.group + "/" + k.key + "\n")
		}
		want[DesktopLocal] = []byte(keyfile.String())
		want[DesktopLocks] = []byte(locks.String())
		want[DesktopUserProfile] = d.userProfile()
	}
	if s.HideUserList {
		want[DesktopGDM] = []byte(managedHeader + "[org/gnome/login-screen]\ndisable-user-list=true\n")
		// The greeter reads gdm.d only through its own profile; the login notice keeps the same one.
		want[GDMProfile] = gdmProfile(d.Sys)
	}
	return want
}

// userProfile is the session profile with the local system database: the existing one, else a user database only.
func (d *Desktop) userProfile() []byte {
	data, _, err := d.Sys.ReadFile(DesktopUserProfile)
	if err != nil || data == nil {
		data = []byte("user-db:user\n")
	}
	return withSystemDB(data, desktopSystemDB)
}

func (d *Desktop) spec(r bundle.Resource) (bundle.Desktop, error) {
	var s bundle.Desktop
	if err := json.Unmarshal(r.Spec, &s); err != nil {
		return s, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
	}
	if err := bundle.ValidateDesktop(s); err != nil {
		return s, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
	}
	return s, nil
}

// Residue reports whether files of an earlier desktop policy are on the device.
func (d *Desktop) Residue() bool {
	for _, path := range desktopFiles {
		if _, _, err := d.Sys.ReadFile(path); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

// changes lists the files that differ from want; the profiles are only judged while the policy needs them and are
// never removed.
func (d *Desktop) changes(want map[string][]byte) []string {
	var out []string
	for _, path := range desktopFiles {
		if !fileIs(d.Sys, path, want[path]) {
			out = append(out, path)
		}
	}
	for _, path := range []string{DesktopUserProfile, GDMProfile} {
		if want[path] != nil && !fileIs(d.Sys, path, want[path]) {
			out = append(out, path)
		}
	}
	return out
}

// Plan implements Reconciler.
func (d *Desktop) Plan(_ context.Context, r bundle.Resource) ([]string, error) {
	s, err := d.spec(r)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, path := range d.changes(d.renderDesktop(s)) {
		out = append(out, "desktop "+path)
	}
	return out, nil
}

// Apply implements Reconciler: the databases and profiles, then `dconf update`, which compiles them.
func (d *Desktop) Apply(ctx context.Context, r bundle.Resource) Result {
	s, err := d.spec(r)
	if err != nil {
		return errorResult(r.ID, err)
	}
	want := d.renderDesktop(s)
	changes := d.changes(want)
	if len(changes) == 0 {
		return Result{ID: r.ID, Status: OK}
	}
	var errs []error
	for _, path := range changes {
		var err error
		if want[path] == nil {
			if err = d.Sys.Remove(path); errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		} else {
			err = d.Sys.WriteFileAtomic(path, want[path], 0o644, 0, 0)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("desktop %s: %w", path, err))
		}
	}
	if d.Sys.PackageInstalled("dconf-cli") {
		if out, exit, err := d.Sys.Dconf(ctx, "update"); err != nil || exit != 0 {
			errs = append(errs, fmt.Errorf("dconf update: exit %d: %s %v", exit, lastLine(out), err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return errorResult(r.ID, err)
	}
	return Result{ID: r.ID, Status: Changed}
}
