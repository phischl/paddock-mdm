package system

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// desktopUser is the account of TestDesktopGates whose graphical session reads the policy: a local account named like
// a UPN, in Himmelblau's idmap range, as rebootUser.
var desktopUser = ssUser{name: "desktop-user@" + ssDomain, uid: 208075}

// TestDesktopGates is the desktop gate of plan M22 §8 (decisions 36–41, ADR 0062) on each VM, release-blocking on both
// (main, 2026-12-15). With desktopUser's graphical session signed in: the device is in two groups whose policies set
// an idle lock of 15 and 5 minutes; the session reads 300 s (strictest wins, F-13-2), cannot change the locked key,
// the screen lock is on and the login screen hides its user list; the operator sees desktop as applied (F-13-1).
// Removing the 5-minute policy gives 900 s; removing the last one removes the lock, the files of decision 40 and the
// login screen's setting, and keeps /etc/dconf/profile/user.
func TestDesktopGates(t *testing.T) {
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		vm.Fresh()
		// The account exists before enrollment, while no Himmelblau answers its name (PDK-983).
		vm.MustRootIn([]byte(ssUserScript), "bash -s -- "+shellQuote(desktopUser.name)+" "+strconv.Itoa(desktopUser.uid))
		d := Install(t, s, vm, debDir(s))
		var org struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(s.Call(t, http.MethodGet, "/api/v1/settings/desktop", nil, http.StatusOK).Body, &org); err != nil || org.Enabled {
			t.Fatalf("the organization's desktop policy is enabled (%v): the gate needs it off to see a removal", err)
		}
		t.Logf("%s: graphical session of %s: %+v", vm.Name, desktopUser.name, d.Autologin(t, desktopUser.name))

		strict := s.ID(t, s.Call(t, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": "systest desktop " + d.run}, http.StatusCreated))
		s.DeleteOnCleanup(t, "/api/v1/device-groups/"+strict)
		s.StepUp(t)
		s.Call(t, http.MethodPut, "/api/v1/devices/"+d.ID+"/groups", map[string]any{"device_group_ids": []string{d.Group, strict}}, http.StatusOK)
		own, other := "/api/v1/device-groups/"+d.Group+"/desktop-policy", "/api/v1/device-groups/"+strict+"/desktop-policy"
		s.DeleteOnCleanup(t, own)
		s.DeleteOnCleanup(t, other)

		t.Run("strictest policy applies and is locked", func(t *testing.T) {
			d.Bind(t)
			before := d.bundleVersion()
			s.Call(t, http.MethodPut, own, map[string]any{"enabled": true, "idle_lock_minutes": 15, "lock_on_suspend": true, "hide_user_list": true}, http.StatusOK)
			s.Call(t, http.MethodPut, other, map[string]any{"enabled": true, "idle_lock_minutes": 5}, http.StatusOK)
			waitDesktop(t, d, before, "uint32 300")
			if got := sessionGsettings(t, d, "writable org.gnome.desktop.session idle-delay"); got != "false" {
				t.Errorf("idle-delay writable %q, want false", got)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if out, err := d.SSH(ctx, nil, sessionCommand("gsettings set org.gnome.desktop.session idle-delay 900")); err == nil {
				t.Errorf("gsettings set on the locked idle-delay succeeded: %s", out)
			}
			if got := sessionGsettings(t, d, "get org.gnome.desktop.session idle-delay"); got != "uint32 300" {
				t.Errorf("idle-delay %q after the refused change, want uint32 300", got)
			}
			if got := sessionGsettings(t, d, "get org.gnome.desktop.screensaver lock-enabled"); got != "true" {
				t.Errorf("lock-enabled %q", got)
			}
			// Plan M22 §11: a release whose schema lacks the key gets no such line; the finding is reported.
			if strings.Contains(sessionGsettings(t, d, "list-keys org.gnome.desktop.screensaver"), "ubuntu-lock-on-suspend") {
				if got := sessionGsettings(t, d, "get org.gnome.desktop.screensaver ubuntu-lock-on-suspend"); got != "true" {
					t.Errorf("ubuntu-lock-on-suspend %q", got)
				}
			} else {
				t.Logf("%s: the schema has no ubuntu-lock-on-suspend (stop condition of plan M22 §11: report it)", vm.Name)
			}
			if got := d.MustRoot("cat /etc/dconf/db/gdm.d/91-paddock-desktop"); !strings.Contains(got, "disable-user-list=true") {
				t.Errorf("login screen file: %q", got)
			}
			d.Shot(t, "desktop-policy")
		})
		t.Run("removal of the strict policy", func(t *testing.T) {
			d.Bind(t)
			before := d.bundleVersion()
			s.Call(t, http.MethodDelete, other, nil, http.StatusNoContent)
			waitDesktop(t, d, before, "uint32 900")
		})
		t.Run("removal of the last policy removes the lock", func(t *testing.T) {
			d.Bind(t)
			before := d.bundleVersion()
			s.Call(t, http.MethodDelete, own, nil, http.StatusNoContent)
			Until(t, vm.Name+": bundle compiled without a desktop section", 2*time.Minute, 2*time.Second, nil, func() bool {
				return d.bundleVersion() > before
			})
			Until(t, vm.Name+": desktop files removed", 5*time.Minute, 5*time.Second, d.checkinTick(), func() bool {
				return d.MustRoot("ls /etc/dconf/db/local.d/00-paddock /etc/dconf/db/local.d/locks/00-paddock "+
					"/etc/dconf/db/gdm.d/91-paddock-desktop 2>/dev/null | wc -l") == "0"
			})
			if got := sessionGsettings(t, d, "writable org.gnome.desktop.session idle-delay"); got != "true" {
				t.Errorf("idle-delay writable %q after the removal, want true", got)
			}
			sessionGsettings(t, d, "set org.gnome.desktop.session idle-delay 600")
			if got := sessionGsettings(t, d, "get org.gnome.desktop.session idle-delay"); got != "uint32 600" {
				t.Errorf("idle-delay %q after the user's change, want uint32 600", got)
			}
			if got := d.MustRoot("grep -cx 'system-db:local' /etc/dconf/profile/user || true"); got != "1" {
				t.Errorf("/etc/dconf/profile/user lost system-db:local: %q", got)
			}
		})
	})
}

// sessionCommand runs a command in desktopUser's session (its systemd user manager, so it sees the session's D-Bus).
func sessionCommand(command string) string {
	return "sudo systemd-run --machine=" + strconv.Itoa(desktopUser.uid) + "@.host --user --quiet --pipe --wait " + command
}

// sessionGsettings runs gsettings with args in desktopUser's session and returns its output.
func sessionGsettings(t *testing.T, d *Device, args string) string {
	t.Helper()
	return d.Must(sessionCommand("gsettings " + args))
}

// waitDesktop waits for the bundle compiled after before, its desktop row applied, and the session's idle-delay want.
func waitDesktop(t *testing.T, d *Device, before float64, want string) {
	t.Helper()
	var version float64
	Until(t, d.Name+": bundle compiled for the desktop policy", 2*time.Minute, 2*time.Second, nil, func() bool {
		version = d.bundleVersion()
		return version > before
	})
	waitConfig(t, d, "desktop applied", "desktop", 5*time.Minute, func(rows []ResourceStatus) bool {
		for _, r := range rows {
			if r.ResourceID == "desktop" && r.Status == "applied" && r.BundleVersion >= version {
				return true
			}
		}
		return false
	})
	Until(t, d.Name+": idle-delay "+want+" in the session", time.Minute, 5*time.Second, nil, func() bool {
		return sessionGsettings(t, d, "get org.gnome.desktop.session idle-delay") == want
	})
}
