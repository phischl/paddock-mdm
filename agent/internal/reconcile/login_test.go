package reconcile_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // OpenPGP v4 fingerprints are SHA-1 by definition (RFC 4880 §12.2)
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

const (
	pamAuth = "auth\trequisite\tpam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed\n" +
		"auth\t[success=3 default=ignore]    pam_himmelblau.so ignore_unknown_user set_authtok\n" +
		"auth\t[success=2 default=ignore]\tpam_unix.so nullok try_first_pass\n"
	pamAccount = "# comment\naccount\trequired\tpam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed\n" +
		"account\t[success=2 auth_err=die default=ignore]    pam_himmelblau.so ignore_unknown_user\n"
	passwd = "root:x:0:0:root:/root:/bin/bash\ngdm:x:120:125::/var/lib/gdm3:/bin/false\npaddock:x:1000:1000::/home/paddock:/bin/bash\n" +
		"dave:x:1001:1001::/home/dave:/bin/bash\nbob:x:70000:70000::/home/bob:/bin/bash\n"
)

// event is a device event a reconciler emitted.
type event struct {
	typ  string
	data string
}

// loginFixture is an Ubuntu 24.04 device with the paddock-agent PAM profile in effect and no Himmelblau.
func loginFixture(t *testing.T) (*fakesys.System, *reconcile.Login, *[]event) {
	t.Helper()
	sys := fakesys.New()
	sys.AptVersion = "4.0.4-ubuntu24.04"
	for path, content := range map[string]string{
		"/usr/lib/os-release": "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n", "/etc/passwd": passwd,
		"/etc/pam.d/common-auth": pamAuth, "/etc/pam.d/common-account": pamAccount,
	} {
		sys.Files[path] = &fakesys.File{Data: []byte(content), Mode: 0o644}
	}
	sys.Files["/etc/os-release"] = &fakesys.File{Symlink: true} // → ../usr/lib/os-release, as on Ubuntu
	for _, u := range []string{"himmelblaud.service", "himmelblaud-tasks.service"} {
		sys.Units[u] = &fakesys.Unit{State: "enabled"}
	}
	var events []event
	emit := func(typ string, data any) {
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, event{typ, string(b)})
	}
	return sys, &reconcile.Login{Sys: sys, Events: &reconcile.Events{Emit: emit}}, &events
}

func loginSpec() bundle.LoginSpec {
	return bundle.LoginSpec{
		Provider: bundle.ProviderHimmelblau,
		Himmelblau: bundle.HimmelblauSpec{
			OIDCIssuerURL: "https://auth.paddock.localhost:8443/application/o/paddock-device-acme/", AppID: "paddock-device-acme",
			Domain: "acme.test", PamAllowGroups: []string{"paddock.acme"}, EnableHello: true, HelloPinMinLength: 6,
			PackageVersion: "4.0.4",
		},
		SessionAction: bundle.SessionActionLockScreen, BreakGlassAccounts: []string{"paddock"},
	}
}

func loginResource(t *testing.T, s bundle.LoginSpec) bundle.Resource {
	t.Helper()
	r, err := bundle.LoginResource(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func takeEvents(e *[]event) []event {
	out := *e
	*e = nil
	return out
}

const wantConf = `# Managed by Paddock. Do not edit: local changes are reverted.
[global]
oidc_issuer_url = https://auth.paddock.localhost:8443/application/o/paddock-device-acme/
app_id = paddock-device-acme
domain = acme.test
pam_allow_groups = paddock.acme
allow_console_password_only = false
enable_hello = true
hello_pin_min_length = 6
local_groups = users
local_sudo_group = paddock-no-sudo
local_groups_reconcile_interval = 0
idmap_range = 200000-999999999
cache_timeout = 2592000
`

func TestLoginInstallsAndConfigures(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	r := loginResource(t, loginSpec())
	changes, err := l.Plan(ctx, r)
	if err != nil || !slices.Equal(changes, []string{"package", "config", "deny_list"}) {
		t.Fatalf("plan %v %v", changes, err)
	}
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	calls := sys.TakeCalls()
	want := []string{
		// The configuration precedes the packages, whose installation starts himmelblaud (plan M4b.1 step 6).
		"write /etc/himmelblau/himmelblau.conf",
		// The socket drop-in is in place before the packages start the socket unit (PDK-1126).
		"write /etc/systemd/system/himmelblaud.socket.d/90-paddock.conf",
		"write /etc/systemd/system/himmelblaud-tasks.socket.d/90-paddock.conf",
		"write /etc/systemd/system/himmelblaud-broker.socket.d/90-paddock.conf", "systemctl daemon-reload",
		"write /etc/apt/keyrings/himmelblau.gpg", "write /etc/apt/sources.list.d/paddock-himmelblau.list", "apt-get update",
		"apt-get install himmelblau pam-himmelblau nss-himmelblau himmelblau-qr-greeter himmelblau-sshd-config",
		"write /etc/paddock/login-deny", "write /var/lib/paddock/state/login-pending.json", "write /etc/himmelblau/himmelblau.conf",
		"systemctl reset-failed himmelblaud.service", "systemctl reset-failed himmelblaud-tasks.service",
		"systemctl restart himmelblaud.service", "systemctl restart himmelblaud-tasks.service",
		"remove /var/lib/paddock/state/login-pending.json",
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls\n%q\nwant\n%q", calls, want)
	}
	if got := string(sys.Files["/etc/apt/sources.list.d/paddock-himmelblau.list"].Data); got !=
		"deb [signed-by=/etc/apt/keyrings/himmelblau.gpg] https://packages.himmelblau-idm.org/stable/4.0.4/deb/ubuntu24.04/ ./\n" {
		t.Fatalf("source %q", got)
	}
	if f := sys.Files["/etc/himmelblau/himmelblau.conf"]; string(f.Data) != wantConf || f.Mode != 0o644 || f.UID != 0 {
		t.Fatalf("himmelblau.conf %o %d\n%s", f.Mode, f.UID, f.Data)
	}
	// Without locked users the deny list is empty, never absent: pam_listfile logs every authentication without it.
	if f := sys.Files["/etc/paddock/login-deny"]; f == nil || len(f.Data) != 0 || f.Mode != 0o644 || f.UID != 0 {
		t.Fatalf("deny list without locked users: %+v", f)
	}
	if got := takeEvents(events); !slices.Equal(got, []event{{protocol.EventLoginApplied, `{"changed":["package","deny_list","config"]}`}}) {
		t.Fatalf("events %v", got)
	}

	// A second run changes nothing and restarts nothing.
	if changes, err := l.Plan(ctx, r); err != nil || len(changes) != 0 {
		t.Fatalf("second plan %v %v", changes, err)
	}
	if res := l.Apply(ctx, r); res.Status != reconcile.OK || len(sys.TakeCalls()) != 0 || len(takeEvents(events)) != 0 {
		t.Fatalf("second apply %+v", res)
	}

	// A local edit is reverted with a restart.
	sys.Files["/etc/himmelblau/himmelblau.conf"].Data = []byte("[global]\npam_allow_groups = everyone\n")
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed || !slices.Contains(sys.TakeCalls(), "systemctl restart himmelblaud.service") {
		t.Fatalf("drift %+v", res)
	}

	// A configuration without cache_timeout (an agent before PDK-292) or with a locally lowered value gets the
	// Paddock value back with a restart: the default 300 s rotates the refresh token behind the Hello PIN (RR-40).
	for _, conf := range []string{
		strings.Replace(wantConf, "cache_timeout = 2592000\n", "", 1),
		strings.Replace(wantConf, "cache_timeout = 2592000", "cache_timeout = 300", 1),
	} {
		sys.Files["/etc/himmelblau/himmelblau.conf"].Data = []byte(conf)
		if changes, err := l.Plan(ctx, r); err != nil || !slices.Equal(changes, []string{"config"}) {
			t.Fatalf("plan with %q: %v %v", conf, changes, err)
		}
		if res := l.Apply(ctx, r); res.Status != reconcile.Changed || !slices.Contains(sys.TakeCalls(), "systemctl restart himmelblaud.service") {
			t.Fatalf("cache_timeout drift %+v", res)
		}
		if got := string(sys.Files["/etc/himmelblau/himmelblau.conf"].Data); got != wantConf ||
			strings.Count(got, "cache_timeout = ") != 1 {
			t.Fatalf("himmelblau.conf after the apply\n%s", got)
		}
	}

	// A configuration without the sudo lines (an agent before PDK-294) or with a locally added sudo_groups line gets
	// the Paddock configuration back with a restart: Himmelblau would otherwise remove every account from sudo.
	for _, conf := range []string{
		strings.Replace(wantConf, "local_sudo_group = paddock-no-sudo\nlocal_groups_reconcile_interval = 0\n", "", 1),
		wantConf + "sudo_groups = paddock.acme\n",
		strings.Replace(wantConf, "local_sudo_group = paddock-no-sudo", "local_sudo_group = sudo", 1),
	} {
		sys.Files["/etc/himmelblau/himmelblau.conf"].Data = []byte(conf)
		if changes, err := l.Plan(ctx, r); err != nil || !slices.Equal(changes, []string{"config"}) {
			t.Fatalf("plan with %q: %v %v", conf, changes, err)
		}
		if res := l.Apply(ctx, r); res.Status != reconcile.Changed || !slices.Contains(sys.TakeCalls(), "systemctl restart himmelblaud.service") {
			t.Fatalf("sudo drift %+v", res)
		}
		if got := string(sys.Files["/etc/himmelblau/himmelblau.conf"].Data); got != wantConf {
			t.Fatalf("himmelblau.conf after the apply\n%s", got)
		}
	}
}

const wantSocketDropIn = "# Managed by Paddock. Do not edit: local changes are reverted.\n[Socket]\nRemoveOnStop=yes\n"

// TestLoginManagesTheSocketDropIn (PDK-1126): the drop-ins that make systemd remove the nodes of Himmelblau's three
// socket units when they stop are written root:root 0644 with the configuration; a missing, edited or loosened drop-in
// is drift, rewritten with a daemon-reload and reported as login.applied (config) without a daemon restart; intact
// ones are left alone.
func TestLoginManagesTheSocketDropIn(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	r := loginResource(t, loginSpec())
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	want := []string{"/etc/systemd/system/himmelblaud.socket.d/90-paddock.conf",
		"/etc/systemd/system/himmelblaud-tasks.socket.d/90-paddock.conf", "/etc/systemd/system/himmelblaud-broker.socket.d/90-paddock.conf"}
	if !slices.Equal(reconcile.HimmelblauSocketDropIns, want) {
		t.Fatalf("drop-ins %q", reconcile.HimmelblauSocketDropIns)
	}
	for _, p := range want {
		if f := sys.Files[p]; f == nil || string(f.Data) != wantSocketDropIn || f.Mode != 0o644 || f.UID != 0 || f.GID != 0 {
			t.Fatalf("%s %+v", p, f)
		}
	}
	sys.TakeCalls()
	takeEvents(events)
	for _, p := range want {
		for name, damage := range map[string]func(f *fakesys.File){
			"removed": nil,
			"edited":  func(f *fakesys.File) { f.Data = []byte("[Socket]\nRemoveOnStop=no\n") },
			"mode":    func(f *fakesys.File) { f.Mode = 0o666 },
		} {
			name = p + " " + name
			if damage == nil {
				delete(sys.Files, p)
			} else {
				damage(sys.Files[p])
			}
			if changes, err := l.Plan(ctx, r); err != nil || !slices.Equal(changes, []string{"config"}) {
				t.Fatalf("%s: plan %v %v", name, changes, err)
			}
			if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
				t.Fatalf("%s: apply %+v", name, res)
			}
			if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"write " + p, "systemctl daemon-reload"}) {
				t.Fatalf("%s: calls %q", name, calls)
			}
			if f := sys.Files[p]; string(f.Data) != wantSocketDropIn || f.Mode != 0o644 {
				t.Fatalf("%s: drop-in %+v", name, f)
			}
			if got := takeEvents(events); !slices.Equal(got, []event{{protocol.EventLoginApplied, `{"changed":["config"]}`}}) {
				t.Fatalf("%s: events %v", name, got)
			}
			if changes, err := l.Plan(ctx, r); err != nil || len(changes) != 0 {
				t.Fatalf("%s: plan after the apply %v %v", name, changes, err)
			}
		}
	}
}

// The policy denies the drop-in to managed files (protected area 4), so an operator's resource cannot override it.
func TestSocketDropInIsDenied(t *testing.T) {
	for _, p := range reconcile.HimmelblauSocketDropIns {
		if err := policy.ValidatePath(p); !errors.Is(err, policy.ErrPathNotAllowed) {
			t.Fatalf("ValidatePath(%s) = %v", p, err)
		}
	}
}

func TestHimmelblauConfLeavesSudoToPaddock(t *testing.T) {
	suspended := loginSpec()
	suspended.Himmelblau.PamAllowGroups = nil
	for _, spec := range []bundle.LoginSpec{loginSpec(), suspended} {
		sys, l, _ := loginFixture(t)
		if res := l.Apply(context.Background(), loginResource(t, spec)); res.Status != reconcile.Changed {
			t.Fatalf("apply %+v", res)
		}
		got := string(sys.Files["/etc/himmelblau/himmelblau.conf"].Data)
		if strings.Contains(got, "sudo_groups") {
			t.Fatalf("sudo_groups rendered\n%s", got)
		}
		groups := strings.Index(got, "local_groups = users\n")
		sudo := strings.Index(got, "local_sudo_group = paddock-no-sudo\n")
		interval := strings.Index(got, "local_groups_reconcile_interval = 0\n")
		idmap := strings.Index(got, "idmap_range = ")
		if strings.Count(got, "local_sudo_group = ") != 1 || strings.Count(got, "local_groups_reconcile_interval = ") != 1 ||
			groups < 0 || groups >= sudo || sudo >= interval || interval >= idmap {
			t.Fatalf("sudo lines missing or misplaced\n%s", got)
		}
	}
}

func TestLoginAllowListLineIsAlwaysWritten(t *testing.T) {
	ctx := context.Background()
	sys, l, _ := loginFixture(t)
	s := loginSpec()
	s.Suspended, s.Himmelblau.PamAllowGroups = true, nil
	if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	conf := string(sys.Files["/etc/himmelblau/himmelblau.conf"].Data)
	if !strings.Contains(conf, "\npam_allow_groups =\n") {
		t.Fatalf("suspended configuration lacks the empty allow list:\n%s", conf)
	}
	s.Suspended, s.Himmelblau.PamAllowGroups = false, []string{"paddock.acme.d.0f8fad5b-d9cb-469f-a165-70867728950e", "paddock.acme.g.ops"}
	l.Apply(ctx, loginResource(t, s))
	if conf := string(sys.Files["/etc/himmelblau/himmelblau.conf"].Data); !strings.Contains(conf, "\npam_allow_groups = paddock.acme.d.0f8fad5b-d9cb-469f-a165-70867728950e,paddock.acme.g.ops\n") {
		t.Fatalf("allow list:\n%s", conf)
	}
}

func TestLoginDenyListNames(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	r := loginResource(t, loginSpec())
	l.Apply(ctx, r)
	sys.TakeCalls()
	takeEvents(events)

	s := loginSpec()
	// dave is also a local account (UID 1001): its short name is never denied. bob's local UID is a directory UID.
	// paddock is a break-glass account and is never denied.
	s.LockedUsers = []string{"bob@acme.test", "dave@acme.test", "erin@acme.test", "paddock"}
	r = loginResource(t, s)
	if changes, _ := l.Plan(ctx, r); !slices.Equal(changes, []string{"deny_list"}) {
		t.Fatalf("plan %v", changes)
	}
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	f := sys.Files["/etc/paddock/login-deny"]
	if got := string(f.Data); got != "bob@acme.test\nbob\ndave@acme.test\nerin@acme.test\nerin\n" || f.Mode != 0o644 {
		t.Fatalf("deny list %o:\n%s", f.Mode, got)
	}
	if calls := sys.TakeCalls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "systemctl") }) {
		t.Fatalf("a deny list change restarted the daemon: %v", calls)
	}
	// Unlocking everyone empties the file.
	l.Apply(ctx, loginResource(t, loginSpec()))
	if f := sys.Files["/etc/paddock/login-deny"]; f == nil || len(f.Data) != 0 {
		t.Fatalf("deny list after the unlock: %+v", f)
	}
	// A deleted file is written again, empty (system gate L4 checks that logins work without it meanwhile).
	delete(sys.Files, "/etc/paddock/login-deny")
	if changes, _ := l.Plan(ctx, r); !slices.Equal(changes, []string{"deny_list"}) {
		t.Fatalf("plan without the file %v", changes)
	}
	if res := l.Apply(ctx, loginResource(t, loginSpec())); res.Status != reconcile.Changed {
		t.Fatalf("apply without the file %+v", res)
	}
	if f := sys.Files["/etc/paddock/login-deny"]; f == nil || len(f.Data) != 0 {
		t.Fatalf("deny list restored as %+v", f)
	}
}

// deviceSessions: the local admin over SSH and its service manager, the GDM greeter (Ubuntu 26.04: a dynamic user
// above UID 60000), dave at the console and on a TTY, erin.
var deviceSessions = []fakesys.Session{
	{ID: "5", UID: 1000, User: "paddock", Class: "user"},
	{ID: "6", UID: 1000, User: "paddock", Class: "manager"},
	{ID: "c1", UID: 60578, User: "gdm-greeter", Class: "greeter"},
	{ID: "7", UID: 811622788, User: "dave@acme.test", Class: "user"},
	{ID: "8", UID: 811622788, User: "dave@acme.test", Class: "manager"},
	{ID: "9", UID: 811622788, User: "dave@acme.test", Class: "user"},
	{ID: "11", UID: 923001122, User: "erin@acme.test", Class: "user"},
}

func TestLoginLocksSessionsOfNewlyLockedUsers(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	sys.Sessions = deviceSessions
	l.Apply(ctx, loginResource(t, loginSpec()))
	sys.TakeCalls()
	takeEvents(events)

	s := loginSpec()
	s.LockedUsers = []string{"dave@acme.test"}
	l.Apply(ctx, loginResource(t, s))
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"write /etc/paddock/login-deny", "loginctl lock-session 7", "loginctl lock-session 9"}) {
		t.Fatalf("calls %v", calls)
	}
	want := []event{
		{protocol.EventLoginApplied, `{"changed":["deny_list"]}`},
		{protocol.EventUserLockApplied, `{"username":"dave@acme.test","sessions_locked":2,"sessions_terminated":0}`},
	}
	if got := takeEvents(events); !slices.Equal(got, want) {
		t.Fatalf("events %v", got)
	}
	// dave stays locked: nothing happens again. erin is locked with session action terminate.
	l.Apply(ctx, loginResource(t, s))
	if calls := sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("locked again: %v", calls)
	}
	s.LockedUsers, s.SessionAction = []string{"dave@acme.test", "erin@acme.test"}, bundle.SessionActionTerminate
	l.Apply(ctx, loginResource(t, s))
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"write /etc/paddock/login-deny", "loginctl terminate-user 923001122"}) {
		t.Fatalf("calls %v", calls)
	}
	if got := takeEvents(events); len(got) != 2 || got[1] != (event{protocol.EventUserLockApplied, `{"username":"erin@acme.test","sessions_locked":0,"sessions_terminated":1}`}) {
		t.Fatalf("events %v", got)
	}
}

// TestLoginLockSurvivesConfigFailures (PDK-1126d): once the deny list is written, a failing configuration write, socket
// drop-in write, daemon-reload or daemon restart no longer ends the apply before the sessions. The next pass sees the
// user as denied already and would never lock them; the failure is reported after the session action instead.
func TestLoginLockSurvivesConfigFailures(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, stage, failWrite, failCmd string
		damage                          string // the managed file made to drift
	}{
		{"config write", protocol.LoginStageConfig, reconcile.HimmelblauConf, "", reconcile.HimmelblauConf},
		{"drop-in write", protocol.LoginStageConfig, reconcile.HimmelblaudSocketDropIn, "", reconcile.HimmelblaudSocketDropIn},
		{"daemon-reload", protocol.LoginStageConfig, "", "systemctl daemon-reload", reconcile.HimmelblaudSocketDropIn},
		{"restart", protocol.LoginStageRestart, "", "systemctl restart himmelblaud.service", reconcile.HimmelblauConf},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys, l, events := loginFixture(t)
			sys.Sessions = deviceSessions
			l.Apply(ctx, loginResource(t, loginSpec()))
			sys.TakeCalls()
			takeEvents(events)

			if tc.damage == reconcile.HimmelblauConf {
				sys.Files[tc.damage].Data = []byte("[global]\n")
			} else {
				delete(sys.Files, tc.damage)
			}
			sys.FailWrite, sys.FailCmd = tc.failWrite, tc.failCmd
			s := loginSpec()
			s.LockedUsers = []string{"dave@acme.test"}
			res := l.Apply(ctx, loginResource(t, s))
			if res.Status != reconcile.Error || !strings.HasPrefix(res.Message, tc.stage+": ") {
				t.Fatalf("apply %+v, want an error of stage %s", res, tc.stage)
			}
			calls := sys.TakeCalls()
			if !slices.Contains(calls, "loginctl lock-session 7") || !slices.Contains(calls, "loginctl lock-session 9") {
				t.Fatalf("the lock's sessions were not locked: %q", calls)
			}
			var failed bool
			for _, e := range takeEvents(events) {
				failed = failed || (e.typ == protocol.EventLoginApplyFailed && strings.Contains(e.data, `"stage":"`+tc.stage+`"`))
			}
			if !failed {
				t.Fatalf("no login.apply_failed of stage %s", tc.stage)
			}

			// The failure goes away: the next pass completes the configuration and does not lock again.
			sys.FailWrite, sys.FailCmd = "", ""
			if res := l.Apply(ctx, loginResource(t, s)); res.Status == reconcile.Error {
				t.Fatalf("retry %+v", res)
			}
			calls = sys.TakeCalls()
			if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "loginctl") }) {
				t.Fatalf("locked again: %q", calls)
			}
			if tc.name == "restart" && !slices.Contains(calls, "systemctl restart himmelblaud.service") {
				t.Fatalf("the deferred restart was not retried: %q", calls)
			}
			if changes, err := l.Plan(ctx, loginResource(t, s)); err != nil || len(changes) != 0 {
				t.Fatalf("plan after the retry %v %v", changes, err)
			}
		})
	}
}

func countConfigFailures(evs []event) int {
	n := 0
	for _, e := range evs {
		if e.typ == protocol.EventLoginApplyFailed && strings.Contains(e.data, `"stage":"config"`) {
			n++
		}
	}
	return n
}

// TestLoginApplyFailedIgnoresTheChangingTemporaryName (PDK-1282): the error text of a failing file write carries a new
// temporary name on every pass; the same cause is reported once, a different cause is reported again.
func TestLoginApplyFailedIgnoresTheChangingTemporaryName(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	r := loginResource(t, loginSpec())
	sys.FailWrite = reconcile.HimmelblauConf
	for range 3 {
		l.Apply(ctx, r)
	}
	if n := countConfigFailures(takeEvents(events)); n != 1 {
		t.Fatalf("%d events over three passes with the same cause, want 1", n)
	}
	sys.FailWriteErr = syscall.ENOSPC
	for range 2 {
		l.Apply(ctx, r)
	}
	evs := takeEvents(events)
	if n := countConfigFailures(evs); n != 1 || !strings.Contains(evs[len(evs)-1].data, "no space left") {
		t.Fatalf("a different cause gave %d events: %+v", n, evs)
	}
}

// TestLoginLockSurvivesAConfigFailureBeforeTheInstallation (PDK-1126e): while himmelblau.conf cannot be written before
// a first installation or an upgrade (read-only or full /etc/himmelblau), the deny list is written and the lock's
// session action runs; the packages are left alone and the failure is reported as stage config. Once the write
// succeeds the next pass installs the packages and does not lock again.
func TestLoginLockSurvivesAConfigFailureBeforeTheInstallation(t *testing.T) {
	ctx := context.Background()
	for _, upgrade := range []bool{false, true} {
		t.Run(map[bool]string{false: "install", true: "upgrade"}[upgrade], func(t *testing.T) {
			sys, l, events := loginFixture(t)
			sys.Sessions = deviceSessions
			s := loginSpec()
			if upgrade {
				l.Apply(ctx, loginResource(t, s))
				sys.TakeCalls()
				takeEvents(events)
				s.Himmelblau.PackageVersion, s.Himmelblau.HelloPinMinLength = "4.0.5", 8
				sys.AptVersion = "4.0.5-ubuntu24.04"
			}
			sys.FailWrite = reconcile.HimmelblauConf
			s.LockedUsers = []string{"dave@acme.test"}
			r := loginResource(t, s)
			res := l.Apply(ctx, r)
			if res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageConfig+": ") {
				t.Fatalf("apply %+v, want an error of stage config", res)
			}
			if f := sys.Files[reconcile.DenyList]; f == nil || string(f.Data) != "dave@acme.test\n" {
				t.Fatalf("deny list %+v", f)
			}
			calls := sys.TakeCalls()
			if !slices.Contains(calls, "loginctl lock-session 7") || !slices.Contains(calls, "loginctl lock-session 9") {
				t.Fatalf("the lock's sessions were not locked: %q", calls)
			}
			if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "apt-get install") }) {
				t.Fatalf("installed without the configuration: %q", calls)
			}
			if n := countConfigFailures(takeEvents(events)); n != 1 {
				t.Fatalf("%d login.apply_failed of stage config, want 1", n)
			}
			l.Apply(ctx, r)
			if n := countConfigFailures(takeEvents(events)); n != 0 {
				t.Fatalf("%d login.apply_failed of stage config on the second failing pass, want none", n)
			}

			sys.FailWrite = ""
			if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
				t.Fatalf("retry %+v", res)
			}
			calls = sys.TakeCalls()
			if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "loginctl") }) {
				t.Fatalf("locked again: %q", calls)
			}
			if v := sys.PackageVersion("himmelblau"); v != sys.AptVersion {
				t.Fatalf("himmelblau %q after the retry", v)
			}
			if changes, err := l.Plan(ctx, r); err != nil || len(changes) != 0 {
				t.Fatalf("plan after the retry %v %v", changes, err)
			}
		})
	}
}

// TestLoginInstallsDespiteADropInFailure (PDK-1126): a drop-in that cannot be written before the installation does not
// stop the apply before the deny list; the packages are installed and the failure is reported as stage config.
func TestLoginInstallsDespiteADropInFailure(t *testing.T) {
	sys, l, _ := loginFixture(t)
	sys.FailWrite = reconcile.HimmelblaudSocketDropIn
	s := loginSpec()
	s.LockedUsers = []string{"dave@acme.test"}
	res := l.Apply(context.Background(), loginResource(t, s))
	if res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageConfig+": ") {
		t.Fatalf("apply %+v", res)
	}
	if f := sys.Files[reconcile.DenyList]; f == nil || string(f.Data) != "dave@acme.test\n" || !l.Sys.PackageInstalled("himmelblau") {
		t.Fatalf("deny list %+v, himmelblau installed %v", f, l.Sys.PackageInstalled("himmelblau"))
	}
}

// TestLoginRetriesAFailedReload (PDK-1126): drop-ins written while the daemon-reload failed are retried by the next
// pass, which only reloads; Plan reports it meanwhile.
func TestLoginRetriesAFailedReload(t *testing.T) {
	ctx := context.Background()
	sys, l, _ := loginFixture(t)
	r := loginResource(t, loginSpec())
	l.Apply(ctx, r)
	delete(sys.Files, reconcile.HimmelblaudSocketDropIn)
	sys.FailCmd = "systemctl daemon-reload"
	if res := l.Apply(ctx, r); res.Status != reconcile.Error {
		t.Fatalf("apply %+v", res)
	}
	sys.FailCmd = ""
	sys.TakeCalls()
	if changes, err := l.Plan(ctx, r); err != nil || !slices.Equal(changes, []string{"config"}) {
		t.Fatalf("plan with the reload pending %v %v", changes, err)
	}
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("retry %+v", res)
	}
	if calls := sys.TakeCalls(); !slices.Equal(calls, []string{"systemctl daemon-reload"}) {
		t.Fatalf("retry calls %q", calls)
	}
	if changes, err := l.Plan(ctx, r); err != nil || len(changes) != 0 {
		t.Fatalf("plan after the retry %v %v", changes, err)
	}
}

func TestLoginSuspensionTerminatesDirectorySessions(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	sys.Sessions = deviceSessions
	l.Apply(ctx, loginResource(t, loginSpec()))
	sys.TakeCalls()
	takeEvents(events)

	s := loginSpec()
	s.Suspended, s.Himmelblau.PamAllowGroups = true, []string{}
	l.Apply(ctx, loginResource(t, s))
	calls := sys.TakeCalls()
	if got := terminations(calls); !slices.Equal(got, bothTerminations) {
		t.Fatalf("calls %v", calls)
	}
	if slices.ContainsFunc(calls, func(c string) bool {
		return strings.Contains(c, "terminate-user 1000") || strings.Contains(c, "terminate-user 60578")
	}) {
		t.Fatalf("a local account was terminated: %v", calls)
	}
	if got := takeEvents(events); got[len(got)-1] != (event{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":3}`}) {
		t.Fatalf("events %v", got)
	}
	// Still suspended: no second termination.
	l.Apply(ctx, loginResource(t, s))
	if calls := sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("terminated again: %v", calls)
	}
}

// TestLoginSuspensionWaitsForTheConfiguration (PDK-1126): while the himmelblau.conf write fails, a suspension neither
// terminates the sessions nor reports logins.suspension_applied, pass after pass; once the write succeeds it is applied
// once. A lock in the same state still runs its session action once.
func TestLoginSuspensionWaitsForTheConfiguration(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	sys.Sessions = deviceSessions
	l.Apply(ctx, loginResource(t, loginSpec()))
	sys.TakeCalls()
	takeEvents(events)

	sys.FailWrite = reconcile.HimmelblauConf
	s := loginSpec()
	s.Suspended, s.Himmelblau.PamAllowGroups, s.LockedUsers = true, []string{}, []string{"dave@acme.test"}
	r := loginResource(t, s)
	for pass := range 3 {
		if res := l.Apply(ctx, r); res.Status != reconcile.Error {
			t.Fatalf("pass %d: apply %+v", pass, res)
		}
		var terminated, locked int
		for _, c := range sys.TakeCalls() {
			if strings.HasPrefix(c, "loginctl terminate-user") {
				terminated++
			}
			if strings.HasPrefix(c, "loginctl lock-session") {
				locked++
			}
		}
		if terminated != 0 || (pass == 0) != (locked == 2) || (pass > 0 && locked != 0) {
			t.Fatalf("pass %d: %d terminated, %d locked", pass, terminated, locked)
		}
		for _, e := range takeEvents(events) {
			if e.typ == protocol.EventLoginsSuspensionApplied {
				t.Fatalf("pass %d: suspension reported while himmelblau.conf is not written", pass)
			}
		}
	}
	sys.FailWrite = ""
	l.Apply(ctx, r)
	if calls := sys.TakeCalls(); !slices.Contains(calls, "loginctl terminate-user 923001122") {
		t.Fatalf("suspension not applied after the write: %v", calls)
	}
	var applied int
	for _, e := range takeEvents(events) {
		if e.typ == protocol.EventLoginsSuspensionApplied {
			applied++
		}
	}
	if applied != 1 {
		t.Fatalf("%d logins.suspension_applied, want 1", applied)
	}
	l.Apply(ctx, r)
	if calls := sys.TakeCalls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "loginctl") }) {
		t.Fatalf("applied again: %v", calls)
	}
}

// suspensionPass counts what one Apply did about a suspension: terminate-user calls, himmelblaud restarts and
// logins.suspension_applied events.
func suspensionPass(sys *fakesys.System, events *[]event) (terminated, restarts, applied int) {
	for _, c := range sys.TakeCalls() {
		terminated += btoi(strings.HasPrefix(c, "loginctl terminate-user"))
		restarts += btoi(c == "systemctl restart himmelblaud.service")
	}
	for _, e := range takeEvents(events) {
		applied += btoi(e.typ == protocol.EventLoginsSuspensionApplied)
	}
	return terminated, restarts, applied
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestLoginSuspensionDoesNotWaitForAFailingUpgrade (PDK-1126f): while the upgrade of an installed Himmelblau fails,
// pass after pass or within the back-off after a timeout, a suspension still writes the suspended himmelblau.conf,
// restarts himmelblaud and terminates the directory sessions with one logins.suspension_applied; the next pass does
// nothing again, and lifting the suspension takes effect the same way. Once the upgrade succeeds nothing is repeated.
func TestLoginSuspensionDoesNotWaitForAFailingUpgrade(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"failure", "backoff"} {
		t.Run(mode, func(t *testing.T) {
			sys, l, events := loginFixture(t)
			sys.Sessions = deviceSessions
			now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
			l.Now = func() time.Time { return now }
			l.Apply(ctx, loginResource(t, loginSpec()))
			sys.TakeCalls()
			takeEvents(events)

			s := loginSpec()
			s.Himmelblau.PackageVersion = "4.0.5"
			sys.AptVersion = "4.0.5-ubuntu24.04"
			if mode == "failure" {
				sys.FailCmd = "apt-get install"
			} else {
				sys.AptTimeout = true
				if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Error {
					t.Fatalf("timed-out upgrade %+v", res)
				}
				sys.AptTimeout = false
				sys.TakeCalls()
				takeEvents(events)
				now = now.Add(time.Minute)
			}
			suspended := s
			suspended.Suspended, suspended.Himmelblau.PamAllowGroups = true, []string{}
			r := loginResource(t, suspended)
			suspendedConf := strings.Replace(wantConf, "pam_allow_groups = paddock.acme", "pam_allow_groups =", 1)

			for pass := range 2 {
				if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageApt+": ") {
					t.Fatalf("pass %d: apply %+v, want an error of stage apt", pass, res)
				}
				if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != suspendedConf {
					t.Fatalf("pass %d: himmelblau.conf\n%s\nwant the suspended configuration", pass, got)
				}
				terminated, restarts, applied := suspensionPass(sys, events)
				want := btoi(pass == 0)
				if terminated != 2*want || restarts != want || applied != want {
					t.Fatalf("pass %d: %d terminated, %d restarts, %d logins.suspension_applied", pass, terminated, restarts, applied)
				}
			}
			if v := sys.PackageVersion("himmelblau"); !strings.HasPrefix(v, "4.0.4") {
				t.Fatalf("himmelblau %q, want the failing upgrade to leave 4.0.4", v)
			}

			lifted := loginResource(t, s)
			if res := l.Apply(ctx, lifted); res.Status != reconcile.Error {
				t.Fatalf("lift: apply %+v", res)
			}
			if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != wantConf {
				t.Fatalf("lift: himmelblau.conf\n%s\nwant the allow list back", got)
			}
			if terminated, restarts, applied := suspensionPass(sys, events); terminated != 0 || restarts != 1 || applied != 0 {
				t.Fatalf("lift: %d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
			}

			if l.Apply(ctx, r); suspendedConf != string(sys.Files[reconcile.HimmelblauConf].Data) {
				t.Fatal("suspended again: himmelblau.conf not suspended")
			}
			suspensionPass(sys, events)
			sys.FailCmd = ""
			now = now.Add(5 * time.Hour)
			if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
				t.Fatalf("upgrade %+v", res)
			}
			if v := sys.PackageVersion("himmelblau"); v != sys.AptVersion {
				t.Fatalf("himmelblau %q after the upgrade", v)
			}
			if terminated, _, applied := suspensionPass(sys, events); terminated != 0 || applied != 0 {
				t.Fatalf("upgrade: suspension applied again: %d terminated, %d events", terminated, applied)
			}
			if changes, err := l.Plan(ctx, r); err != nil || len(changes) != 0 {
				t.Fatalf("plan after the upgrade %v %v", changes, err)
			}
		})
	}
}

// TestLoginSuspensionRetriesAFailedRestartDuringAFailingUpgrade (PDK-1126f review 1): when the himmelblaud restart
// fails on the pass that suspends or lifts, the next pass retries it although the upgrade is still waiting for its
// back-off; himmelblaud reads pam_allow_groups only at start.
func TestLoginSuspensionRetriesAFailedRestartDuringAFailingUpgrade(t *testing.T) {
	ctx := context.Background()
	for _, lift := range []bool{false, true} {
		t.Run(map[bool]string{false: "suspend", true: "lift"}[lift], func(t *testing.T) {
			sys, l, events := loginFixture(t)
			sys.Sessions = deviceSessions
			now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
			l.Now = func() time.Time { return now }
			allowed, suspended := loginSpec(), loginSpec()
			suspended.Suspended, suspended.Himmelblau.PamAllowGroups = true, []string{}
			from, to := allowed, suspended
			if lift {
				from, to = suspended, allowed
			}
			l.Apply(ctx, loginResource(t, from))
			from.Himmelblau.PackageVersion, to.Himmelblau.PackageVersion = "4.0.5", "4.0.5"
			sys.AptVersion, sys.AptTimeout = "4.0.5-ubuntu24.04", true
			if res := l.Apply(ctx, loginResource(t, from)); res.Status != reconcile.Error {
				t.Fatalf("timed-out upgrade %+v", res)
			}
			sys.AptTimeout = false
			sys.TakeCalls()
			takeEvents(events)
			now = now.Add(time.Minute)

			r := loginResource(t, to)
			sys.FailCmd = "systemctl restart himmelblaud.service"
			if res := l.Apply(ctx, r); res.Status != reconcile.Error {
				t.Fatalf("pass with the failing restart %+v", res)
			}
			sys.TakeCalls()
			sys.FailCmd = ""
			if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageApt+": ") {
				t.Fatalf("retry %+v, want only the apt error", res)
			}
			if calls := sys.TakeCalls(); !slices.Contains(calls, "systemctl restart himmelblaud.service") {
				t.Fatalf("the failed restart was not retried: %q", calls)
			}
			if changes, err := l.Plan(ctx, r); err != nil || slices.Contains(changes, "restart himmelblaud") {
				t.Fatalf("plan after the retry %v %v", changes, err)
			}
		})
	}
}

// TestLoginSuspensionWithASuccessfulUpgrade (PDK-1126f): a suspension in the same bundle as a successful upgrade is
// applied once, as before.
func TestLoginSuspensionWithASuccessfulUpgrade(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	sys.Sessions = deviceSessions
	l.Apply(ctx, loginResource(t, loginSpec()))
	sys.TakeCalls()
	takeEvents(events)

	s := loginSpec()
	s.Himmelblau.PackageVersion, sys.AptVersion = "4.0.5", "4.0.5-ubuntu24.04"
	s.Suspended, s.Himmelblau.PamAllowGroups = true, []string{}
	r := loginResource(t, s)
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	if v := sys.PackageVersion("himmelblau"); v != sys.AptVersion {
		t.Fatalf("himmelblau %q", v)
	}
	if terminated, restarts, applied := suspensionPass(sys, events); terminated != 2 || restarts != 1 || applied != 1 {
		t.Fatalf("%d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
	}
	if res := l.Apply(ctx, r); res.Status != reconcile.OK {
		t.Fatalf("second apply %+v", res)
	}
	if terminated, restarts, applied := suspensionPass(sys, events); terminated+restarts+applied != 0 {
		t.Fatalf("second apply: %d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
	}
}

// TestLoginSuspensionWaitsForAFirstInstallation (PDK-1126f): without an installed Himmelblau a failed installation
// still takes the configuration back; there is no directory login to suspend.
func TestLoginSuspensionWaitsForAFirstInstallation(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	sys.Sessions = deviceSessions
	sys.FailCmd = "apt-get install"
	s := loginSpec()
	s.Suspended, s.Himmelblau.PamAllowGroups = true, []string{}
	if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Error {
		t.Fatalf("apply %+v", res)
	}
	if _, ok := sys.Files[reconcile.HimmelblauConf]; ok {
		t.Fatal("configuration written without the package")
	}
	if terminated, restarts, applied := suspensionPass(sys, events); terminated+restarts+applied != 0 {
		t.Fatalf("%d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
	}
}

func TestLoginAptFailureIsReportedOnceAndLocksStillApply(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	sys.FailCmd = "apt-get install"
	s := loginSpec()
	s.LockedUsers = []string{"erin@acme.test"}
	r := loginResource(t, s)
	for range 2 {
		if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, "apt: apt-get install: exit 100") {
			t.Fatalf("apply %+v", res)
		}
	}
	if _, ok := sys.Files["/etc/paddock/login-deny"]; !ok {
		t.Fatal("a failed installation kept the deny list from being written")
	}
	if _, ok := sys.Files["/etc/himmelblau/himmelblau.conf"]; ok {
		t.Fatal("configuration written without the package")
	}
	got := takeEvents(events)
	var failed []event
	for _, e := range got {
		if e.typ == protocol.EventLoginApplyFailed {
			failed = append(failed, e)
		}
	}
	if len(failed) != 1 || !strings.HasPrefix(failed[0].data, `{"stage":"apt","message":"apt-get install: exit 100`) {
		t.Fatalf("login.apply_failed events %v (all %v)", failed, got)
	}
	sys.FailCmd = ""
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("after the lock was released: %+v", res)
	}
}

// A configuration left from an earlier installation is restored when the installation fails, so the configuration
// written before the packages (plan M4b.1 step 6) never outlives a failed installation.
func TestLoginAptFailureRestoresTheConfiguration(t *testing.T) {
	ctx := context.Background()
	sys, l, _ := loginFixture(t)
	sys.FailCmd = "apt-get install"
	sys.Files["/etc/himmelblau/himmelblau.conf"] = &fakesys.File{Data: []byte("[global]\n"), Mode: 0o644}
	if res := l.Apply(ctx, loginResource(t, loginSpec())); res.Status != reconcile.Error {
		t.Fatalf("apply %+v", res)
	}
	if f := sys.Files["/etc/himmelblau/himmelblau.conf"]; f == nil || string(f.Data) != "[global]\n" {
		t.Fatalf("configuration after the failed installation: %+v", f)
	}
}

// An installation killed at its timeout (plan M4b.1 step 6) is reported once as login.apply_failed with reason
// timeout, locks still apply, the configuration stays for the half-configured packages, and the installation waits
// for its back-off; the next attempt lets dpkg finish the interrupted run first.
func TestLoginAptTimeoutBacksOff(t *testing.T) {
	ctx := context.Background()
	sys, l, events := loginFixture(t)
	now := time.Date(2026, 10, 7, 9, 0, 0, 0, time.UTC)
	l.Now = func() time.Time { return now }
	sys.AptTimeout = true
	s := loginSpec()
	s.LockedUsers = []string{"erin@acme.test"}
	r := loginResource(t, s)
	if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.Contains(res.Message, "deadline exceeded") {
		t.Fatalf("apply %+v", res)
	}
	if !strings.Contains(string(sys.Files["/etc/paddock/login-deny"].Data), "erin@acme.test") {
		t.Fatal("the timeout kept the deny list from being written")
	}
	if f := sys.Files["/etc/himmelblau/himmelblau.conf"]; f == nil || string(f.Data) != wantConf {
		t.Fatal("the configuration was taken back after a timeout")
	}
	var failed []event
	for _, e := range takeEvents(events) {
		if e.typ == protocol.EventLoginApplyFailed {
			failed = append(failed, e)
		}
	}
	if len(failed) != 1 || !strings.Contains(failed[0].data, `"stage":"apt"`) || !strings.Contains(failed[0].data, `"reason":"timeout"`) {
		t.Fatalf("login.apply_failed events %v", failed)
	}

	// Within the back-off nothing runs and nothing is reported again.
	sys.AptTimeout = false
	sys.TakeCalls()
	now = now.Add(reconcile.PackageTimeout - time.Minute)
	if res := l.Apply(ctx, r); res.Status != reconcile.Error {
		t.Fatalf("apply within the back-off %+v", res)
	}
	for _, c := range sys.TakeCalls() {
		if strings.HasPrefix(c, "apt-get") || strings.HasPrefix(c, "dpkg") {
			t.Fatalf("package operation within the back-off: %s", c)
		}
	}
	if got := takeEvents(events); len(got) != 0 {
		t.Fatalf("reported again within the back-off: %v", got)
	}

	// After it, dpkg finishes the interrupted installation and the packages are installed.
	now = now.Add(2 * time.Minute)
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply after the back-off %+v", res)
	}
	calls := strings.Join(sys.TakeCalls(), "\n")
	if !strings.Contains(calls, "dpkg --configure -a") || !sys.Packages["himmelblau"] {
		t.Fatalf("calls after the back-off:\n%s", calls)
	}
}

// TestLoginAptUpdatesEverySourceOnDependencyFailure: stale Ubuntu package lists make the installation fail on a
// dependency; the agent updates every source once and retries (plan M3.1 decision 4). A failure that is not about
// dependencies (here: the dpkg lock) is not retried.
func TestLoginAptUpdatesEverySourceOnDependencyFailure(t *testing.T) {
	ctx := context.Background()
	sys, l, _ := loginFixture(t)
	sys.StaleLists = true
	r := loginResource(t, loginSpec())
	if res := l.Apply(ctx, r); res.Status != reconcile.Changed {
		t.Fatalf("apply %+v", res)
	}
	install := "apt-get install himmelblau pam-himmelblau nss-himmelblau himmelblau-qr-greeter himmelblau-sshd-config"
	var apt []string
	for _, c := range sys.TakeCalls() {
		if strings.HasPrefix(c, "apt-get") {
			apt = append(apt, c)
		}
	}
	if want := []string{"apt-get update", install, "apt-get update", install}; !slices.Equal(apt, want) {
		t.Fatalf("apt calls\n%q\nwant\n%q", apt, want)
	}
	if sys.StaleLists || sys.Versions["himmelblau"] != "4.0.4-ubuntu24.04" {
		t.Fatal("the retry did not follow an update of every source")
	}

	sys, l, _ = loginFixture(t)
	sys.FailCmd = "apt-get install"
	if res := l.Apply(ctx, r); res.Status != reconcile.Error {
		t.Fatalf("apply with the dpkg lock held %+v", res)
	}
	apt = nil
	for _, c := range sys.TakeCalls() {
		if strings.HasPrefix(c, "apt-get") {
			apt = append(apt, c)
		}
	}
	if want := []string{"apt-get update", install}; !slices.Equal(apt, want) {
		t.Fatalf("apt calls with the dpkg lock held\n%q\nwant\n%q", apt, want)
	}
}

func TestLoginVerifiesThePAMProfile(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name, auth, account, file string
	}{
		{"auth line missing", "auth\t[success=2 default=ignore]    pam_himmelblau.so\n", pamAccount, "/etc/pam.d/common-auth"},
		{"auth line after himmelblau", "auth [success=3 default=ignore] pam_himmelblau.so\n" +
			"auth requisite pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed\n", pamAccount, "/etc/pam.d/common-auth"},
		{"account line missing", pamAuth, "account [success=2] pam_himmelblau.so\n", "/etc/pam.d/common-account"},
		{"commented out", pamAuth, strings.ReplaceAll(pamAccount, "account", "#account"), "/etc/pam.d/common-account"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sys, l, events := loginFixture(t)
			r := loginResource(t, loginSpec())
			l.Apply(ctx, r)
			takeEvents(events)
			// The profile is removed after Himmelblau was set up.
			sys.Files["/etc/pam.d/common-auth"].Data = []byte(tt.auth)
			sys.Files["/etc/pam.d/common-account"].Data = []byte(tt.account)
			if changes, _ := l.Plan(ctx, r); !slices.Equal(changes, []string{"pam " + tt.file}) {
				t.Fatalf("plan %v", changes)
			}
			sys.TakeCalls()
			for range 2 {
				if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, "pam: ") {
					t.Fatalf("apply %+v", res)
				}
			}
			if calls := sys.TakeCalls(); len(calls) != 0 {
				t.Fatalf("the agent changed the system: %v", calls)
			}
			want := []event{
				{protocol.EventTamperProtectedFileChanged, `{"file":"` + tt.file + `"}`},
				{protocol.EventLoginApplyFailed, `{"stage":"pam","message":"the paddock-deny PAM profile is not in effect in ` + tt.file +
					`; run dpkg-reconfigure paddock-agent"}`},
			}
			if got := takeEvents(events); !slices.Equal(got, want) {
				t.Fatalf("events %v", got)
			}
			// dpkg-reconfigure paddock-agent restored the profile.
			sys.Files["/etc/pam.d/common-auth"].Data = []byte(pamAuth)
			sys.Files["/etc/pam.d/common-account"].Data = []byte(pamAccount)
			if res := l.Apply(ctx, r); res.Status != reconcile.OK || len(takeEvents(events)) != 0 {
				t.Fatalf("after the restore %+v", res)
			}
		})
	}
}

func TestLoginRefusesInvalidSpecs(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(*bundle.LoginSpec){
		"provider":         func(s *bundle.LoginSpec) { s.Provider = "sssd" },
		"version":          func(s *bundle.LoginSpec) { s.Himmelblau.PackageVersion = "4.0.4/../x" },
		"session action":   func(s *bundle.LoginSpec) { s.SessionAction = "logout" },
		"newline":          func(s *bundle.LoginSpec) { s.Himmelblau.Domain = "acme.test\npam_allow_groups =" },
		"group separator":  func(s *bundle.LoginSpec) { s.Himmelblau.PamAllowGroups = []string{"a,b"} },
		"locked user line": func(s *bundle.LoginSpec) { s.LockedUsers = []string{"eve\nroot"} },
	} {
		t.Run(name, func(t *testing.T) {
			sys, l, _ := loginFixture(t)
			s := loginSpec()
			mutate(&s)
			if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Error || len(sys.TakeCalls()) != 0 {
				t.Fatalf("apply %+v", res)
			}
		})
	}
}

// TestHimmelblauKeyFingerprint verifies the embedded repository key at build time: one public key packet whose v4
// fingerprint is E87F D8D4 63A5 E481 4B9C DBA9 0CC0 D400 2C42 5E03 (PoC M1, plan M3b decision 6).
func TestHimmelblauKeyFingerprint(t *testing.T) {
	key := reconcile.HimmelblauKey()
	if len(key) < 3 || key[0]&0x80 == 0 {
		t.Fatal("not a binary OpenPGP key")
	}
	var body []byte
	switch {
	case key[0]&0x40 != 0: // new format: tag 6, one- or two-octet length
		if key[0]&0x3f != 6 {
			t.Fatalf("first packet has tag %d, want 6 (public key)", key[0]&0x3f)
		}
		n, off := int(key[1]), 2
		if n >= 192 && n < 224 {
			n, off = (n-192)<<8+int(key[2])+192, 3
		}
		body = key[off : off+n]
	default: // old format: tag in bits 5–2, length type in bits 1–0
		if (key[0]>>2)&0x0f != 6 {
			t.Fatalf("first packet has tag %d, want 6 (public key)", (key[0]>>2)&0x0f)
		}
		switch key[0] & 0x03 {
		case 0:
			body = key[2 : 2+int(key[1])]
		case 1:
			body = key[3 : 3+(int(key[1])<<8|int(key[2]))]
		default:
			t.Fatal("unsupported packet length type")
		}
	}
	if body[0] != 4 {
		t.Fatalf("key version %d, want 4", body[0])
	}
	h := sha1.New() //nolint:gosec // see import
	h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	h.Write(body)
	if got := strings.ToUpper(hex.EncodeToString(h.Sum(nil))); got != "E87FD8D463A5E4814B9CDBA90CC0D4002C425E03" {
		t.Fatalf("fingerprint %s", got)
	}
}

// TestLoginRefusesInvalidSpec: a login spec that fails the server's rules (pkg/policy.ValidateLoginSpec) fails the
// resource with invalid_spec; nothing is installed or written, an existing himmelblau.conf stays as it is (plan M12h
// decision 14).
func TestLoginRefusesInvalidSpec(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(*bundle.LoginSpec){
		"domain injecting a line":  func(s *bundle.LoginSpec) { s.Himmelblau.Domain = "acme.test\npam_allow_groups = everyone" },
		"foreign application":      func(s *bundle.LoginSpec) { s.Himmelblau.AppID = "other" },
		"issuer of another app":    func(s *bundle.LoginSpec) { s.Himmelblau.OIDCIssuerURL = "https://evil.example/application/o/x/" },
		"group of another org":     func(s *bundle.LoginSpec) { s.Himmelblau.PamAllowGroups = []string{"paddock.other"} },
		"locked user with a comma": func(s *bundle.LoginSpec) { s.LockedUsers = []string{"a,b"} },
		"break-glass with a dash":  func(s *bundle.LoginSpec) { s.BreakGlassAccounts = []string{"-x"} },
	} {
		for _, existing := range []bool{false, true} {
			sys, l, _ := loginFixture(t)
			if existing {
				sys.Files[reconcile.HimmelblauConf] = &fakesys.File{Data: []byte("[global]\n"), Mode: 0o644}
			}
			s := loginSpec()
			mutate(&s)
			r := loginResource(t, s)
			if _, err := l.Plan(ctx, r); !errors.Is(err, reconcile.ErrInvalidSpec) || reconcile.Message(err) != "invalid_spec" {
				t.Fatalf("%s: plan %v", name, err)
			}
			if res := l.Apply(ctx, r); res.Status != reconcile.Error || res.Message != "invalid_spec" {
				t.Fatalf("%s: apply %+v", name, res)
			}
			f := sys.Files[reconcile.HimmelblauConf]
			if existing != (f != nil) || (f != nil && string(f.Data) != "[global]\n") {
				t.Fatalf("%s: himmelblau.conf touched: %+v", name, f)
			}
			if len(sys.Calls) != 0 {
				t.Fatalf("%s: changed the system: %v", name, sys.Calls)
			}
		}
	}
}

// bothTerminations are the terminations of the two directory users of deviceSessions (three sessions).
var bothTerminations = []string{"loginctl terminate-user 811622788", "loginctl terminate-user 923001122"}

// terminations are the terminate-user calls among calls, in order.
func terminations(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "loginctl terminate-user") {
			out = append(out, c)
		}
	}
	return out
}

// eventsOf are the events of type typ among evs.
func eventsOf(evs []event, typ string) []event {
	var out []event
	for _, e := range evs {
		if e.typ == typ {
			out = append(out, e)
		}
	}
	return out
}

// suspendedSpec is loginSpec with logins suspended.
func suspendedSpec() bundle.LoginSpec {
	s := loginSpec()
	s.Suspended, s.Himmelblau.PamAllowGroups = true, []string{}
	return s
}

// suspensionFixture is loginFixture with deviceSessions after one Apply of loginSpec, its calls and events taken.
func suspensionFixture(t *testing.T) (*fakesys.System, *reconcile.Login, *[]event) {
	t.Helper()
	sys, l, events := loginFixture(t)
	sys.Sessions = deviceSessions
	if res := l.Apply(context.Background(), loginResource(t, loginSpec())); res.Status != reconcile.Changed {
		t.Fatalf("installation %+v", res)
	}
	sys.TakeCalls()
	takeEvents(events)
	return sys, l, events
}

// agentRestart is the Login of a new agent process on the same system.
func agentRestart(l *reconcile.Login) *reconcile.Login {
	return &reconcile.Login{Sys: l.Sys, Events: l.Events}
}

// pendingRecord is the content of the LoginPendingRecord, "" when there is none.
func pendingRecord(sys *fakesys.System) string {
	if f, ok := sys.Files[reconcile.LoginPendingRecord]; ok {
		return string(f.Data)
	}
	return ""
}

var suspendedConfText = strings.Replace(wantConf, "pam_allow_groups = paddock.acme", "pam_allow_groups =", 1)

// TestLoginSuspensionIsReportedAfterTheRestart (PDK-1126g): a suspension whose himmelblaud restart fails terminates
// the directory sessions at once but is not reported; the restart failure is. The pass that restarts himmelblaud
// terminates again and reports the suspension once with the total.
func TestLoginSuspensionIsReportedAfterTheRestart(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	r := loginResource(t, suspendedSpec())
	sys.FailCmd = "systemctl restart himmelblaud.service"
	if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageRestart+": ") {
		t.Fatalf("apply with the failing restart %+v", res)
	}
	if got := terminations(sys.TakeCalls()); !slices.Equal(got, bothTerminations) {
		t.Fatalf("terminations %v", got)
	}
	evs := takeEvents(events)
	if got := eventsOf(evs, protocol.EventLoginsSuspensionApplied); len(got) != 0 {
		t.Fatalf("suspension reported before the restart: %v", got)
	}
	if got := eventsOf(evs, protocol.EventLoginApplyFailed); len(got) != 1 || !strings.Contains(got[0].data, `"stage":"restart"`) {
		t.Fatalf("login.apply_failed %v", got)
	}
	if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != suspendedConfText {
		t.Fatalf("himmelblau.conf\n%s", got)
	}
	if got := pendingRecord(sys); got != `{"restart":true,"suspension":true,"sessions_terminated":3,"terminated_sessions":["7","9","11"]}` {
		t.Fatalf("record %q", got)
	}
	if changes, err := l.Plan(ctx, r); err != nil || !slices.Contains(changes, "restart himmelblaud") {
		t.Fatalf("plan %v %v", changes, err)
	}

	sys.FailCmd = ""
	if res := l.Apply(ctx, r); res.Status == reconcile.Error {
		t.Fatalf("apply with the restart %+v", res)
	}
	calls := sys.TakeCalls()
	restart, first := slices.Index(calls, "systemctl restart himmelblaud.service"), slices.Index(calls, bothTerminations[0])
	if restart < 0 || first < restart {
		t.Fatalf("calls %v, want the restart before the terminations", calls)
	}
	if got := terminations(calls); !slices.Equal(got, bothTerminations) {
		t.Fatalf("terminations %v", got)
	}
	if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); !slices.Equal(got,
		[]event{{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":3}`}}) {
		t.Fatalf("logins.suspension_applied %v", got)
	}
	if got := pendingRecord(sys); got != "" {
		t.Fatalf("record left: %q", got)
	}
	l.Apply(ctx, r)
	if calls, evs := sys.TakeCalls(), takeEvents(events); len(calls) != 0 || len(evs) != 0 {
		t.Fatalf("a further pass: calls %v, events %v", calls, evs)
	}
}

// TestLoginSuspensionKeepsTerminatingWhileTheRestartFails (PDK-1126g): every pass with a failing restart terminates
// the directory sessions again without reporting the suspension, and the restart failure is reported once. Within an
// upgrade's back-off the restart failure is reported instead of the upgrade, until the suspension is reported.
func TestLoginSuspensionKeepsTerminatingWhileTheRestartFails(t *testing.T) {
	ctx := context.Background()
	t.Run("restart", func(t *testing.T) {
		sys, l, events := suspensionFixture(t)
		r := loginResource(t, suspendedSpec())
		sys.FailCmd = "systemctl restart himmelblaud.service"
		var failed int
		for pass := range 3 {
			if res := l.Apply(ctx, r); res.Status != reconcile.Error {
				t.Fatalf("pass %d: apply %+v", pass, res)
			}
			if got := terminations(sys.TakeCalls()); !slices.Equal(got, bothTerminations) {
				t.Fatalf("pass %d: terminations %v", pass, got)
			}
			evs := takeEvents(events)
			if got := eventsOf(evs, protocol.EventLoginsSuspensionApplied); len(got) != 0 {
				t.Fatalf("pass %d: suspension reported %v", pass, got)
			}
			for _, e := range eventsOf(evs, protocol.EventLoginApplyFailed) {
				failed += btoi(strings.Contains(e.data, `"stage":"restart"`))
			}
		}
		if failed != 1 {
			t.Fatalf("%d login.apply_failed of stage restart, want 1", failed)
		}
	})
	t.Run("backoff", func(t *testing.T) {
		sys, l, events := suspensionFixture(t)
		now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
		l.Now = func() time.Time { return now }
		s := loginSpec()
		s.Himmelblau.PackageVersion = "4.0.5"
		sys.AptVersion, sys.AptTimeout = "4.0.5-ubuntu24.04", true
		if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Error {
			t.Fatalf("timed-out upgrade %+v", res)
		}
		sys.AptTimeout = false
		sys.TakeCalls()
		takeEvents(events)
		now = now.Add(time.Minute)

		suspended := suspendedSpec()
		suspended.Himmelblau.PackageVersion = "4.0.5"
		r := loginResource(t, suspended)
		sys.FailCmd = "systemctl restart himmelblaud.service"
		if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageRestart+": ") {
			t.Fatalf("failing restart %+v, want the error of stage restart", res)
		}
		if terminated, _, applied := suspensionPass(sys, events); terminated != 2 || applied != 0 {
			t.Fatalf("failing restart: %d terminated, %d logins.suspension_applied", terminated, applied)
		}
		sys.FailCmd = ""
		if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageApt+": ") {
			t.Fatalf("restart %+v, want the error of stage apt", res)
		}
		if terminated, restarts, applied := suspensionPass(sys, events); terminated != 2 || restarts != 1 || applied != 1 {
			t.Fatalf("restart: %d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
		}
	})
}

// TestLoginSuspensionLiftedBeforeTheRestart (PDK-1126g): a suspension lifted while its restart is still outstanding
// terminates nothing more and is never reported; the allow list comes back with one restart.
func TestLoginSuspensionLiftedBeforeTheRestart(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	sys.FailCmd = "systemctl restart himmelblaud.service"
	l.Apply(ctx, loginResource(t, suspendedSpec()))
	sys.TakeCalls()
	takeEvents(events)

	sys.FailCmd = ""
	r := loginResource(t, loginSpec())
	if res := l.Apply(ctx, r); res.Status == reconcile.Error {
		t.Fatalf("lift %+v", res)
	}
	if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != wantConf {
		t.Fatalf("himmelblau.conf\n%s", got)
	}
	if terminated, restarts, applied := suspensionPass(sys, events); terminated != 0 || restarts != 1 || applied != 0 {
		t.Fatalf("lift: %d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
	}
	if got := pendingRecord(sys); got != "" {
		t.Fatalf("record left: %q", got)
	}
	l.Apply(ctx, r)
	if calls := sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("a further pass: %v", calls)
	}
}

// TestLoginPendingSuspensionSurvivesAnAgentRestart (PDK-1126g): a new agent process finishes the suspension the
// previous one could not: restart, terminations, one report with the total.
func TestLoginPendingSuspensionSurvivesAnAgentRestart(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	r := loginResource(t, suspendedSpec())
	sys.FailCmd = "systemctl restart himmelblaud.service"
	l.Apply(ctx, r)
	sys.TakeCalls()
	takeEvents(events)

	sys.FailCmd = ""
	l = agentRestart(l)
	if res := l.Apply(ctx, r); res.Status == reconcile.Error {
		t.Fatalf("apply after the agent restart %+v", res)
	}
	calls := sys.TakeCalls()
	if !slices.Contains(calls, "systemctl restart himmelblaud.service") || !slices.Equal(terminations(calls), bothTerminations) {
		t.Fatalf("calls %v", calls)
	}
	if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); !slices.Equal(got,
		[]event{{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":3}`}}) {
		t.Fatalf("logins.suspension_applied %v", got)
	}
	if got := pendingRecord(sys); got != "" {
		t.Fatalf("record left: %q", got)
	}
}

// TestLoginSuspensionRetriesAFailedSessionList (PDK-1126g): when the sessions cannot be listed on the suspension
// pass, the suspension stays pending and the next pass terminates and reports it without another restart.
func TestLoginSuspensionRetriesAFailedSessionList(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	r := loginResource(t, suspendedSpec())
	sys.FailCmd = "loginctl list-sessions"
	if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageSessions+": ") {
		t.Fatalf("apply with the failing list %+v", res)
	}
	if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); len(got) != 0 {
		t.Fatalf("suspension reported %v", got)
	}
	if got := pendingRecord(sys); got != `{"restart":false,"suspension":true,"sessions_terminated":0}` {
		t.Fatalf("record %q", got)
	}
	sys.TakeCalls()

	sys.FailCmd = ""
	l.Apply(ctx, r)
	calls := sys.TakeCalls()
	if slices.Contains(calls, "systemctl restart himmelblaud.service") || !slices.Equal(terminations(calls), bothTerminations) {
		t.Fatalf("calls %v", calls)
	}
	if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); !slices.Equal(got,
		[]event{{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":3}`}}) {
		t.Fatalf("logins.suspension_applied %v", got)
	}
}

// TestLoginPendingRestartSurvivesAnAgentRestart (PDK-1126h): a himmelblaud restart owed for a lifted suspension or a
// changed allow list is done by the first pass of a new agent process, whether it failed or a hold deferred it.
func TestLoginPendingRestartSurvivesAnAgentRestart(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []string{"lift", "allow list", "deferred"} {
		t.Run(tc, func(t *testing.T) {
			sys, l, events := suspensionFixture(t)
			from, to := suspendedSpec(), loginSpec()
			if tc == "allow list" {
				from, to = loginSpec(), loginSpec()
				to.Himmelblau.PamAllowGroups = []string{"paddock.acme.g.staff"}
			}
			l.Apply(ctx, loginResource(t, from))
			sys.TakeCalls()
			takeEvents(events)

			var lock string
			if tc == "deferred" {
				lock = filepath.Join(t.TempDir(), "nss-shield.lock")
				l.Shield = &reconcile.NSSShield{Sys: sys, Events: l.Events, LockFile: lock, LockWait: 10 * time.Millisecond}
				release := holdLock(t, lock)
				if res := l.Apply(ctx, loginResource(t, to)); res.Status == reconcile.Error {
					t.Fatalf("apply behind the held lock %+v", res)
				}
				release()
			} else {
				sys.FailCmd = "systemctl restart himmelblaud.service"
				if res := l.Apply(ctx, loginResource(t, to)); res.Status != reconcile.Error {
					t.Fatalf("apply with the failing restart %+v", res)
				}
				sys.FailCmd = ""
			}
			if pendingRecord(sys) == "" {
				t.Fatal("no record of the owed restart")
			}
			sys.TakeCalls()
			takeEvents(events)

			l = agentRestart(l)
			if lock != "" {
				l.Shield = &reconcile.NSSShield{Sys: sys, Events: l.Events, LockFile: lock, LockWait: 10 * time.Millisecond}
			}
			r := loginResource(t, to)
			if res := l.Apply(ctx, r); res.Status == reconcile.Error {
				t.Fatalf("apply after the agent restart %+v", res)
			}
			calls := sys.TakeCalls()
			if !slices.Contains(calls, "systemctl restart himmelblaud.service") || len(terminations(calls)) != 0 {
				t.Fatalf("calls %v, want the restart and no termination", calls)
			}
			if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); len(got) != 0 {
				t.Fatalf("suspension reported %v", got)
			}
			if got := pendingRecord(sys); got != "" {
				t.Fatalf("record left: %q", got)
			}
			if changes, err := l.Plan(ctx, r); err != nil || len(changes) != 0 {
				t.Fatalf("plan %v %v", changes, err)
			}
		})
	}
}

// TestLoginRestartIntentIsRecordedBeforeTheConfigurationWrite (PDK-1126h): the owed restart is on disk before
// himmelblau.conf changes; a write that fails leaves nothing owed.
func TestLoginRestartIntentIsRecordedBeforeTheConfigurationWrite(t *testing.T) {
	ctx := context.Background()
	sys, l, _ := suspensionFixture(t)
	s := loginSpec()
	s.Himmelblau.PamAllowGroups = []string{"paddock.acme.g.staff"}
	l.Apply(ctx, loginResource(t, s))
	calls := sys.TakeCalls()
	record, conf := slices.Index(calls, "write "+reconcile.LoginPendingRecord), slices.Index(calls, "write "+reconcile.HimmelblauConf)
	if record < 0 || conf < 0 || record > conf {
		t.Fatalf("calls %v, want the record before the configuration", calls)
	}

	sys.FailWrite = reconcile.HimmelblauConf
	s.Himmelblau.PamAllowGroups = []string{"paddock.acme.g.ops"}
	r := loginResource(t, s)
	if res := l.Apply(ctx, r); res.Status != reconcile.Error {
		t.Fatalf("failing write %+v", res)
	}
	if got := pendingRecord(sys); got != "" {
		t.Fatalf("record after the failed write: %q", got)
	}
	if changes, err := l.Plan(ctx, r); err != nil || slices.Contains(changes, "restart himmelblaud") {
		t.Fatalf("plan %v %v", changes, err)
	}
}

// TestLoginUnreadablePendingRecord (PDK-1126h): a record that does not decode costs one restart and is removed.
func TestLoginUnreadablePendingRecord(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	sys.Files[reconcile.LoginPendingRecord] = &fakesys.File{Data: []byte("{not json"), Mode: 0o600}
	l = agentRestart(l)
	r := loginResource(t, loginSpec())
	if res := l.Apply(ctx, r); res.Status == reconcile.Error {
		t.Fatalf("apply %+v", res)
	}
	if terminated, restarts, applied := suspensionPass(sys, events); terminated != 0 || restarts != 1 || applied != 0 {
		t.Fatalf("%d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
	}
	if _, ok := sys.Files[reconcile.LoginPendingRecord]; ok {
		t.Fatal("record not removed")
	}
	l.Apply(ctx, r)
	if terminated, restarts, applied := suspensionPass(sys, events); terminated+restarts+applied != 0 {
		t.Fatalf("a further pass: %d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
	}
}

// TestLoginSuspensionIntentIsRecordedBeforeTheConfigurationWrite (PDK-1126g review 1): the record carries the
// suspension before the suspended himmelblau.conf is written, by Apply and before a package installation; a failed
// write leaves nothing owed.
func TestLoginSuspensionIntentIsRecordedBeforeTheConfigurationWrite(t *testing.T) {
	ctx := context.Background()
	const intent = `{"restart":true,"suspension":true,"sessions_terminated":0}`
	for _, tc := range []string{"apply", "upgrade", "write fails"} {
		t.Run(tc, func(t *testing.T) {
			sys, l, events := suspensionFixture(t)
			var atWrite []string
			sys.WriteHook = func(path string) {
				if path == reconcile.HimmelblauConf {
					var rec string
					if f, ok := sys.Files[reconcile.LoginPendingRecord]; ok {
						rec = string(f.Data)
					}
					atWrite = append(atWrite, rec)
				}
			}
			s := suspendedSpec()
			switch tc {
			case "upgrade":
				s.Himmelblau.PackageVersion, sys.AptVersion, sys.FailCmd = "4.0.5", "4.0.5-ubuntu24.04", "apt-get install"
			case "write fails":
				sys.FailWrite = reconcile.HimmelblauConf
			}
			l.Apply(ctx, loginResource(t, s))
			calls := sys.TakeCalls()
			if len(atWrite) == 0 || atWrite[0] != intent {
				t.Fatalf("record at the configuration writes %q, want %s at the first", atWrite, intent)
			}
			conf := slices.Index(calls, "write "+reconcile.HimmelblauConf)
			if n := slices.Index(calls, "write "+reconcile.LoginPendingRecord); n < 0 || n > conf ||
				slices.Contains(calls[n+1:conf], "write "+reconcile.LoginPendingRecord) {
				t.Fatalf("calls %v, want the record written once before the configuration", calls)
			}
			switch tc {
			case "upgrade":
				install := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, "apt-get install") })
				if install < 0 || conf > install {
					t.Fatalf("calls %v, want the configuration before the installation", calls)
				}
			case "write fails":
				if got := pendingRecord(sys); got != "" {
					t.Fatalf("record after the failed write: %q", got)
				}
				if got := terminations(calls); len(got) != 0 {
					t.Fatalf("terminations %v", got)
				}
				if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); len(got) != 0 {
					t.Fatalf("suspension reported %v", got)
				}
			}
		})
	}
}

// TestLoginSuspensionSurvivesAnAgentRestartAfterTheConfigurationWrite (PDK-1126g review 1): a process that ended
// after the suspension intent, with the suspended configuration written (the record as the pass left it at that
// write) or not yet written, leaves a successor that restarts himmelblaud, terminates the directory sessions and
// reports the suspension once.
func TestLoginSuspensionSurvivesAnAgentRestartAfterTheConfigurationWrite(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []string{"died after the write", "died before the write"} {
		t.Run(tc, func(t *testing.T) {
			sys, l, events := suspensionFixture(t)
			r := loginResource(t, suspendedSpec())
			record := []byte(`{"restart":true,"suspension":true,"sessions_terminated":0}`)
			if tc == "died after the write" {
				// The state the pass leaves at its configuration write, whatever its record holds then.
				var atWrite []byte
				sys.WriteHook = func(path string) {
					if f, ok := sys.Files[reconcile.LoginPendingRecord]; ok && path == reconcile.HimmelblauConf && atWrite == nil {
						atWrite = append([]byte{}, f.Data...)
					}
				}
				l.Apply(ctx, r)
				sys.WriteHook = nil
				sys.TakeCalls()
				takeEvents(events)
				record = atWrite
			}
			sys.Files[reconcile.LoginPendingRecord] = &fakesys.File{Data: record, Mode: 0o600}
			l = agentRestart(l)
			if res := l.Apply(ctx, r); res.Status == reconcile.Error {
				t.Fatalf("apply %+v", res)
			}
			calls := sys.TakeCalls()
			if tc == "died before the write" && !slices.Contains(calls, "write "+reconcile.HimmelblauConf) {
				t.Fatalf("calls %v, want the suspended configuration written", calls)
			}
			restart, first := slices.Index(calls, "systemctl restart himmelblaud.service"), slices.Index(calls, bothTerminations[0])
			if restart < 0 || first < restart || !slices.Equal(terminations(calls), bothTerminations) {
				t.Fatalf("calls %v, want the restart, then both terminations", calls)
			}
			if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); !slices.Equal(got,
				[]event{{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":3}`}}) {
				t.Fatalf("logins.suspension_applied %v", got)
			}
			if got := pendingRecord(sys); got != "" {
				t.Fatalf("record left: %q", got)
			}
			l.Apply(ctx, r)
			if calls, evs := sys.TakeCalls(), takeEvents(events); len(calls) != 0 || len(evs) != 0 {
				t.Fatalf("a further pass: calls %v, events %v", calls, evs)
			}
		})
	}
}

// TestLoginPendingSuspensionWithoutASuspendedBundleEndsNothing (agent design contract 8): a record of a pending
// suspension, stale or written by someone else, never ends or locks a session when the bundle is not suspended.
func TestLoginPendingSuspensionWithoutASuspendedBundleEndsNothing(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []string{"allow list", "suspended configuration"} {
		t.Run(tc, func(t *testing.T) {
			sys, l, events := suspensionFixture(t)
			if tc == "suspended configuration" {
				sys.Files[reconcile.HimmelblauConf].Data = []byte(suspendedConfText)
			}
			sys.Files[reconcile.LoginPendingRecord] = &fakesys.File{
				Data: []byte(`{"restart":false,"suspension":true,"sessions_terminated":0}`), Mode: 0o600,
			}
			l = agentRestart(l)
			if res := l.Apply(ctx, loginResource(t, loginSpec())); res.Status == reconcile.Error {
				t.Fatalf("apply %+v", res)
			}
			calls := sys.TakeCalls()
			if slices.ContainsFunc(calls, func(c string) bool {
				return strings.HasPrefix(c, "loginctl terminate-user") || strings.HasPrefix(c, "loginctl lock-session")
			}) {
				t.Fatalf("a session ended without a suspended bundle: %v", calls)
			}
			if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); len(got) != 0 {
				t.Fatalf("suspension reported %v", got)
			}
			if got := pendingRecord(sys); got != "" {
				t.Fatalf("record left: %q", got)
			}
			restarts := 0
			for _, c := range calls {
				restarts += btoi(c == "systemctl restart himmelblaud.service")
			}
			if tc == "suspended configuration" {
				if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != wantConf || restarts != 1 {
					t.Fatalf("%d restarts, himmelblau.conf\n%s\nwant the allow list back and one restart", restarts, got)
				}
			}
		})
	}
}

// TestLoginSuspensionCountsEachSessionOnce (PDK-1126g review of the plan, L2): a session logind still lists on the
// next pass of a pending suspension is terminated again but counted once, also across an agent restart; a session
// that appears later is added.
func TestLoginSuspensionCountsEachSessionOnce(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	r := loginResource(t, suspendedSpec())
	sys.FailCmd = "systemctl restart himmelblaud.service"
	l.Apply(ctx, r)
	if got := terminations(sys.TakeCalls()); !slices.Equal(got, bothTerminations) {
		t.Fatalf("first pass: terminations %v", got)
	}
	sys.Sessions = append(slices.Clone(deviceSessions), fakesys.Session{ID: "12", UID: 923001122, User: "erin@acme.test", Class: "user"})
	l.Apply(ctx, r)
	if got := terminations(sys.TakeCalls()); !slices.Equal(got, bothTerminations) {
		t.Fatalf("second pass: terminations %v", got)
	}
	if got := pendingRecord(sys); got != `{"restart":true,"suspension":true,"sessions_terminated":4,"terminated_sessions":["7","9","11","12"]}` {
		t.Fatalf("record %q", got)
	}
	takeEvents(events)

	sys.FailCmd = ""
	l = agentRestart(l)
	l.Apply(ctx, r)
	if got := terminations(sys.TakeCalls()); !slices.Equal(got, bothTerminations) {
		t.Fatalf("pass with the restart: terminations %v", got)
	}
	if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); !slices.Equal(got,
		[]event{{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":4}`}}) {
		t.Fatalf("logins.suspension_applied %v", got)
	}
	if got := pendingRecord(sys); got != "" {
		t.Fatalf("record left: %q", got)
	}
}

// TestLoginSuspensionSurvivesADenyListFailureDuringAnUpgrade (PDK-1126i): installPackages writes a suspension or its
// lifting before the deny list; when the deny list then fails, the next pass of the same process still restarts
// himmelblaud and, for a suspension, terminates and reports it once (plan M3b amendment 2026-12-09 b, rule 13).
func TestLoginSuspensionSurvivesADenyListFailureDuringAnUpgrade(t *testing.T) {
	ctx := context.Background()
	upgrade := func(sys *fakesys.System, s bundle.LoginSpec) bundle.LoginSpec {
		s.LockedUsers, s.Himmelblau.PackageVersion = []string{"dave@acme.test"}, "4.0.5"
		sys.AptVersion, sys.FailCmd, sys.FailWrite = "4.0.5-ubuntu24.04", "apt-get install", reconcile.DenyList
		return s
	}
	t.Run("suspend", func(t *testing.T) {
		sys, l, events := suspensionFixture(t)
		r := loginResource(t, upgrade(sys, suspendedSpec()))
		if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageDenyList+": ") {
			t.Fatalf("pass 1 %+v", res)
		}
		if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != suspendedConfText {
			t.Fatalf("himmelblau.conf\n%s", got)
		}
		if got := terminations(sys.TakeCalls()); len(got) != 0 {
			t.Fatalf("pass 1 terminations %v", got)
		}
		if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); len(got) != 0 {
			t.Fatalf("pass 1 suspension reported %v", got)
		}
		if got := pendingRecord(sys); got != `{"restart":true,"suspension":true,"sessions_terminated":0}` {
			t.Fatalf("record %q", got)
		}

		sys.FailWrite = ""
		if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageApt+": ") {
			t.Fatalf("pass 2 %+v", res)
		}
		calls := sys.TakeCalls()
		restart, first := slices.Index(calls, "systemctl restart himmelblaud.service"), slices.Index(calls, bothTerminations[0])
		if restart < 0 || first < restart {
			t.Fatalf("pass 2 calls %v, want the restart before the terminations", calls)
		}
		if got := terminations(calls); !slices.Equal(got, bothTerminations) {
			t.Fatalf("pass 2 terminations %v", got)
		}
		if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); !slices.Equal(got,
			[]event{{protocol.EventLoginsSuspensionApplied, `{"sessions_terminated":3}`}}) {
			t.Fatalf("pass 2 logins.suspension_applied %v", got)
		}

		l.Apply(ctx, r)
		calls = sys.TakeCalls()
		if slices.Contains(calls, "systemctl restart himmelblaud.service") || len(terminations(calls)) != 0 {
			t.Fatalf("pass 3 calls %v", calls)
		}
		if got := eventsOf(takeEvents(events), protocol.EventLoginsSuspensionApplied); len(got) != 0 {
			t.Fatalf("pass 3 suspension reported %v", got)
		}
	})
	t.Run("lift", func(t *testing.T) {
		sys, l, events := suspensionFixture(t)
		l.Apply(ctx, loginResource(t, suspendedSpec()))
		sys.TakeCalls()
		takeEvents(events)

		r := loginResource(t, upgrade(sys, loginSpec()))
		if res := l.Apply(ctx, r); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, protocol.LoginStageDenyList+": ") {
			t.Fatalf("pass 1 %+v", res)
		}
		if got := string(sys.Files[reconcile.HimmelblauConf].Data); got != wantConf {
			t.Fatalf("himmelblau.conf\n%s", got)
		}
		if got := pendingRecord(sys); got != `{"restart":true,"suspension":false,"sessions_terminated":0}` {
			t.Fatalf("record %q", got)
		}
		sys.TakeCalls()
		takeEvents(events)

		sys.FailWrite = ""
		l.Apply(ctx, r)
		if terminated, restarts, applied := suspensionPass(sys, events); terminated != 0 || restarts != 1 || applied != 0 {
			t.Fatalf("pass 2: %d terminated, %d restarts, %d logins.suspension_applied", terminated, restarts, applied)
		}
		if changes, err := l.Plan(ctx, r); err != nil || slices.Contains(changes, "restart himmelblaud") {
			t.Fatalf("plan %v %v", changes, err)
		}
	})
}

// TestLoginDenyListFailureStaysVisible (PDK-1126i): the server shows only the latest login.* event of a device, so a
// lasting deny-list failure is reported again once another login.* event replaced it, and never on every pass.
func TestLoginDenyListFailureStaysVisible(t *testing.T) {
	ctx := context.Background()
	sys, l, events := suspensionFixture(t)
	l.Shield = &reconcile.NSSShield{Sys: sys, Events: l.Events, LockFile: filepath.Join(t.TempDir(), "nss-shield.lock"),
		LockWait: 10 * time.Millisecond}
	s := loginSpec()
	s.LockedUsers = []string{"dave@acme.test"}
	r := loginResource(t, s)
	sys.FailWrite = reconcile.DenyList
	failures := func() int {
		n := 0
		for _, e := range eventsOf(takeEvents(events), protocol.EventLoginApplyFailed) {
			if strings.Contains(e.data, `"stage":"deny_list"`) {
				n++
			}
		}
		return n
	}
	l.Apply(ctx, r)
	if n := failures(); n != 1 {
		t.Fatalf("first pass: %d login.apply_failed deny_list", n)
	}
	l.Apply(ctx, r)
	if n := failures(); n != 0 {
		t.Fatalf("unchanged failure reported again: %d", n)
	}

	sys.Files[reconcile.NSSShieldReport] = &fakesys.File{Data: []byte(`[{"action":"dpkg -i","outcome":"restored"}]`), Mode: 0o600}
	l.Apply(ctx, r)
	evs := takeEvents(events)
	shield, failed := slices.IndexFunc(evs, func(e event) bool { return e.typ == protocol.EventLoginNSSShield }),
		slices.IndexFunc(evs, func(e event) bool { return e.typ == protocol.EventLoginApplyFailed })
	if shield < 0 || failed < shield || !strings.Contains(evs[failed].data, `"stage":"deny_list"`) {
		t.Fatalf("events %v, want login.apply_failed deny_list after login.nss_shield", evs)
	}
	l.Apply(ctx, r)
	if n := failures(); n != 0 {
		t.Fatalf("reported again without a replacement: %d", n)
	}
}

// TestLoginDenyListFailureWithoutAChangeLeavesTheRecord (PDK-1126i): a deny-list failure on a pass on which no writer
// changed the suspension state of the configuration neither writes nor removes the LoginPendingRecord (rule 13 and
// the sentence after rule 12 of plan M3b amendment 2026-12-09).
func TestLoginDenyListFailureWithoutAChangeLeavesTheRecord(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []string{"nothing pending", "restart pending"} {
		t.Run(tc, func(t *testing.T) {
			sys, l, _ := suspensionFixture(t)
			s := loginSpec()
			if tc == "restart pending" {
				s.Himmelblau.PamAllowGroups = []string{"paddock.acme.g.staff"}
				sys.FailCmd = "systemctl restart himmelblaud.service"
				if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Error {
					t.Fatalf("apply with the failing restart %+v", res)
				}
				sys.FailCmd = ""
				sys.TakeCalls()
			}
			before := pendingRecord(sys)
			if (before != "") != (tc == "restart pending") {
				t.Fatalf("record before %q", before)
			}
			s.LockedUsers = []string{"dave@acme.test"}
			sys.FailWrite = reconcile.DenyList
			if res := l.Apply(ctx, loginResource(t, s)); res.Status != reconcile.Error ||
				!strings.HasPrefix(res.Message, protocol.LoginStageDenyList+": ") {
				t.Fatalf("apply %+v", res)
			}
			for _, c := range sys.TakeCalls() {
				if strings.HasSuffix(c, " "+reconcile.LoginPendingRecord) {
					t.Fatalf("record touched: %s", c)
				}
			}
			if got := pendingRecord(sys); got != before {
				t.Fatalf("record %q, want %q", got, before)
			}
		})
	}
}

// TestLoginFailureStaysVisibleForEveryStage (PDK-1126j): a lasting failure of any stage is reported again once, after
// another login.* event replaced it, and not on the pass after that; a failure that ended is not reported again.
func TestLoginFailureStaysVisibleForEveryStage(t *testing.T) {
	stages := []string{protocol.LoginStageRestart, protocol.LoginStageConfig, protocol.LoginStageApt, protocol.LoginStagePAM,
		protocol.LoginStageSessions, protocol.LoginStageNotice, protocol.LoginStageDenyList}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			_, l, events := suspensionFixture(t)
			failures := func() int {
				return len(eventsOf(takeEvents(events), protocol.EventLoginApplyFailed))
			}
			fail := func() { reconcile.LoginFail(l, stage, errors.New("boom")) }
			replace := func() {
				reconcile.LoginEmit(l, protocol.EventLoginNSSShield, protocol.LoginNSSShield{Action: "dpkg -i", Outcome: protocol.NSSShieldRestored})
			}
			fail()
			if n := failures(); n != 1 {
				t.Fatalf("first pass: %d reports", n)
			}
			fail()
			if n := failures(); n != 0 {
				t.Fatalf("unchanged failure reported again: %d", n)
			}
			replace()
			takeEvents(events)
			fail()
			if n := failures(); n != 1 {
				t.Fatalf("after the replacement: %d reports", n)
			}
			fail()
			if n := failures(); n != 0 {
				t.Fatalf("reported again without a replacement: %d", n)
			}
		})
	}
}

// TestLoginEndedFailureIsNotReportedAgain (PDK-1126j): once the failure is gone, a later login.* event does not bring
// it back.
func TestLoginEndedFailureIsNotReportedAgain(t *testing.T) {
	ctx := context.Background()
	_, l, events := suspensionFixture(t)
	reconcile.LoginFail(l, protocol.LoginStageRestart, errors.New("boom"))
	if res := l.Apply(ctx, loginResource(t, loginSpec())); res.Status == reconcile.Error {
		t.Fatalf("pass after the failure %+v", res)
	}
	takeEvents(events)
	reconcile.LoginEmit(l, protocol.EventLoginNSSShield, protocol.LoginNSSShield{Action: "dpkg -i", Outcome: protocol.NSSShieldRestored})
	l.Apply(ctx, loginResource(t, loginSpec()))
	if n := len(eventsOf(takeEvents(events), protocol.EventLoginApplyFailed)); n != 0 {
		t.Fatalf("%d login.apply_failed after the failure ended", n)
	}
}
