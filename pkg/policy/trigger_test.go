package policy

import (
	"errors"
	"testing"
)

func TestValidateTrigger(t *testing.T) {
	accepted := []string{
		"systemd_daemon_reload", "update_ca_certificates", "dconf_update", "reload_unit:nginx.service",
		"restart_unit:cups.service",
		// The three exceptions of plan M22 decision 2.
		"reload_unit:ssh.service", "restart_unit:systemd-resolved.service", "restart_unit:systemd-timesyncd.service",
		// Plan M22 decision 71: deliberately allowed.
		"restart_unit:NetworkManager.service", "reload_unit:polkit.service",
	}
	for _, tr := range accepted {
		if err := ValidateTrigger(tr); err != nil {
			t.Errorf("%q refused: %v", tr, err)
		}
	}
	refused := []string{
		"restart_unit:paddock-supervisor.service", "reload_unit:systemd-logind.service", "restart_unit:ssh.service",
		"reload_unit:systemd-resolved.service", "restart_unit:systemd-timesyncd", "reboot", "", "restart_unit:",
		"restart_unit:my unit.service", "restart_unit:nginx", "reload_unit:gdm.service", "restart_unit:fleet.service",
		"Systemd_daemon_reload", "update_ca_certificates ", "restart_unit:nginx.service --now", "stop_unit:nginx.service",
		"restart_unit:nginx.service;reboot",
		// PDK-1183 review 1 M3: aliases of refused units, the message bus, session- and system-critical units, and
		// every unit type but .service.
		"restart_unit:dbus-org.freedesktop.login1.service", "reload_unit:dbus-org.freedesktop.resolve1.service",
		"restart_unit:dbus-org.freedesktop.timesync1.service", "restart_unit:dbus-org.freedesktop.hostname1.service",
		"restart_unit:display-manager.service", "restart_unit:Display-Manager.service", "restart_unit:dbus.service",
		"reload_unit:dbus-broker.service", "restart_unit:user@1000.service", "restart_unit:user-runtime-dir@1000.service",
		"restart_unit:getty@tty1.service", "restart_unit:autovt@tty2.service", "restart_unit:serial-getty@ttyS0.service",
		"restart_unit:container-getty@1.service", "restart_unit:console-getty.service", "restart_unit:emergency.service",
		"restart_unit:rescue.service", "restart_unit:dbus.socket", "restart_unit:cups.socket", "restart_unit:backup.timer",
		"reload_unit:backup.path", "restart_unit:multi-user.target", "restart_unit:user.slice", "restart_unit:emergency.target",
		// Plan M22 decision 71: every display manager.
		"restart_unit:lightdm.service", "reload_unit:sddm.service", "restart_unit:LightDM.service", "restart_unit:foo.socket",
		// Plan M22 decision 122: greetd, lxdm and xdm.
		"restart_unit:greetd.service", "reload_unit:lxdm.service", "restart_unit:xdm.service", "restart_unit:Greetd.service",
	}
	for _, tr := range refused {
		if err := ValidateTrigger(tr); !errors.Is(err, ErrInvalidTrigger) {
			t.Errorf("%q accepted (%v)", tr, err)
		}
	}
}

func TestValidateTriggers(t *testing.T) {
	for _, tc := range []struct {
		name string
		list []string
		want error
	}{
		{"empty", nil, nil},
		{"four", []string{"systemd_daemon_reload", "update_ca_certificates", "dconf_update", "reload_unit:nginx.service"}, nil},
		{"five", []string{"systemd_daemon_reload", "update_ca_certificates", "dconf_update", "reload_unit:nginx.service", "restart_unit:nginx.service"}, ErrTriggerList},
		{"duplicate", []string{"dconf_update", "dconf_update"}, ErrTriggerList},
		{"invalid entry", []string{"dconf_update", "reboot"}, ErrInvalidTrigger},
	} {
		if err := ValidateTriggers(tc.list); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestCARoot(t *testing.T) {
	for _, tc := range []struct {
		path, mode string
		want       Tier
	}{
		{"/usr/local/share/ca-certificates/paddock/corp.crt", "0644", TierSensitive},
		{"/usr/local/share/ca-certificates/paddock/corp-root-2.crt", "0644", TierSensitive},
		{"/usr/local/share/ca-certificates/paddock/corp.crt", "0600", TierDenied},
		{"/usr/local/share/ca-certificates/paddock/corp.crt", "0755", TierDenied},
		{"/usr/local/share/ca-certificates/paddock/net-x.crt", "0644", TierDenied},
		{"/usr/local/share/ca-certificates/paddock/Corp.crt", "0644", TierDenied},
		{"/usr/local/share/ca-certificates/paddock/corp.pem", "0644", TierDenied},
		{"/usr/local/share/ca-certificates/paddock/-corp.crt", "0644", TierDenied},
		{"/usr/local/share/ca-certificates/paddock/sub/corp.crt", "0644", TierDenied},
		{"/usr/local/share/ca-certificates/other.crt", "0644", TierDenied},
		{"/etc/dconf/profile/user", "0644", TierDenied},
		{"/etc/dconf/db/local.d/00-paddock", "0644", TierDenied},
		{"/etc/dconf/db/local.d/locks/00-paddock", "0644", TierDenied},
		{"/etc/dconf/db/gdm.d/91-paddock-desktop", "0644", TierDenied},
		{"/etc/dconf/db/gdm.d/90-paddock-notice", "0644", TierDenied},
		{"/etc/NetworkManager/system-connections/paddock-office.nmconnection", "0600", TierDenied},
		{"/etc/NetworkManager/system-connections/office.nmconnection", "0600", TierSensitive},
		{"/etc/dconf/db/local.d/10-site", "0644", TierSensitive},
		// Plan M22 decision 71: unit files and drop-ins of the units no trigger may touch.
		{"/etc/systemd/system/display-manager.service", "0644", TierDenied},
		{"/etc/systemd/system/dbus-org.freedesktop.login1.service", "0644", TierDenied},
		{"/etc/systemd/system/user@.service.d/override.conf", "0644", TierDenied},
		{"/etc/systemd/system/getty@tty1.service.d/x.conf", "0644", TierDenied},
		{"/etc/systemd/system/lightdm.service", "0644", TierDenied},
		{"/etc/systemd/system/sddm.service.d/x.conf", "0644", TierDenied},
		{"/etc/systemd/system/greetd.service", "0644", TierDenied},
		{"/etc/systemd/system/lxdm.service.d/x.conf", "0644", TierDenied},
		{"/etc/systemd/system/xdm.service", "0644", TierDenied},
		{"/etc/systemd/system/emergency.service", "0644", TierDenied},
		{"/etc/systemd/system/NetworkManager.service.d/x.conf", "0644", TierSensitive},
	} {
		got, err := Classify(tc.path, tc.mode, []string{"/etc/dconf/", "/etc/myapp/"})
		if err != nil || got != tc.want {
			t.Errorf("Classify(%s, %s) = %s, %v; want %s", tc.path, tc.mode, got, err, tc.want)
		}
	}
	if err := ValidatePath("/usr/local/share/ca-certificates/paddock/corp.crt"); err != nil {
		t.Errorf("CA file refused by ValidatePath: %v", err)
	}
	for _, p := range []string{"/usr/local/share/ca-certificates/paddock/net-x.crt", "/usr/local/share/ca-certificates/paddock/", "/usr/local/share/ca-certificates/paddock/x.txt"} {
		if err := ValidatePath(p); !errors.Is(err, ErrPathNotAllowed) {
			t.Errorf("%s accepted by ValidatePath", p)
		}
	}
	if err := ValidateOperatorRoot(CARoot); err == nil {
		t.Error("the CA root is accepted as an operator root")
	}
	if err := ValidateCAFile("/usr/local/share/ca-certificates/paddock/corp.crt", "0644", "root", "root"); err != nil {
		t.Errorf("valid CA file refused: %v", err)
	}
	for _, f := range [][3]string{{"0640", "root", "root"}, {"0644", "app", "root"}, {"0644", "root", "ssl-cert"}} {
		if err := ValidateCAFile("/usr/local/share/ca-certificates/paddock/corp.crt", f[0], f[1], f[2]); !errors.Is(err, ErrCAFile) {
			t.Errorf("CA file with %v accepted", f)
		}
	}
	if err := ValidateCAFile("/etc/app.conf", "0600", "app", "app"); err != nil {
		t.Errorf("file outside the CA root refused: %v", err)
	}
}

// TestRefusedUnitPathsFollowTheList: every entry of triggerRefusedUnits denies its unit file below
// /etc/systemd/system/, so trigger list and path catalog cannot drift (plan M22 decision 71).
func TestRefusedUnitPathsFollowTheList(t *testing.T) {
	for _, u := range triggerRefusedUnits {
		p := "/etc/systemd/system/" + u + "x.service"
		if err := ValidatePath(p); !errors.Is(err, ErrPathNotAllowed) {
			t.Errorf("%s accepted", p)
		}
		if err := ValidateTrigger(TriggerRestartUnit + u + "x.service"); !errors.Is(err, ErrInvalidTrigger) {
			t.Errorf("trigger for %s accepted", u)
		}
	}
}
