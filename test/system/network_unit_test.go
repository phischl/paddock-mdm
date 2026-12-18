package system

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/test/acceptance/portal"
)

// TestGatewaySyncScriptUnit: the runbook's reference sync script, which TestNetworkGates runs on the gateway, is
// found between its markers, is valid sh, sends the ETag back and applies the list with wg syncconf.
func TestGatewaySyncScriptUnit(t *testing.T) {
	root, err := portal.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	script, err := gatewaySyncScript(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"If-None-Match", "wg syncconf", "/peers/export", "PADDOCK_TOKEN_FILE"} {
		if !strings.Contains(script, want) {
			t.Errorf("the sync script lacks %q", want)
		}
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v: %s", err, out)
	}
}

// TestWireGuardKeysUnit: the public key the gate derives from a device's key file is the key pair's public half.
func TestWireGuardKeysUnit(t *testing.T) {
	private, public := wgKeyPair(t)
	got, err := wgPublicOf(private + "\n")
	if err != nil || got != public {
		t.Fatalf("wgPublicOf = %q, %v; want %q", got, err, public)
	}
	if _, err := wgPublicOf("not base64"); err == nil {
		t.Fatal("wgPublicOf accepted a value that is no key")
	}
	if len(fingerprint(public)) != 8 {
		t.Fatalf("fingerprint %q", fingerprint(public))
	}
}

// TestEAPActivationFailureUnit: the EAP case tells a failed IP configuration (a harness failure: the simulated access
// point serves no addresses) from a failed authentication (the amendment's stop condition), and the refused-keyfile
// pattern matches NetworkManager's measured wording.
func TestEAPActivationFailureUnit(t *testing.T) {
	for _, c := range []struct {
		states string
		ip     bool
	}{
		{"device (wlan1): state change: ip-config -> failed (reason 'ip-config-unavailable', managed-type: 'full')", true},
		{"device (wlan1): state change: ip-check -> failed (reason 'ip-config-unavailable', managed-type: 'full')", true},
		{"device (wlan1): state change: config -> failed (reason 'supplicant-timeout', managed-type: 'full')", false},
		{"device (wlan1): state change: need-auth -> failed (reason 'no-secrets', managed-type: 'full')", false},
		{"device (wlan1): supplicant interface state: associating -> disconnected", false},
		{"", false},
		{"device (wg0): state change: ip-config -> failed (reason 'ip-config-unavailable', managed-type: 'full')", false},
		{"device (wg0): state change: ip-config -> failed (reason 'ip-config-unavailable', managed-type: 'full')\n" +
			"device (wlan1): state change: need-auth -> failed (reason 'no-secrets', managed-type: 'full')", false},
		{"device (eth0): activation of paddock-eap: state change: ip-check -> failed (reason 'x')", true},
	} {
		if got := activationIPFailure(c.states, "paddock-eap"); got != c.ip {
			t.Errorf("activationIPFailure(%q) = %v, want %v", c.states, got, c.ip)
		}
	}
	for line, want := range map[string]bool{
		`settings: load: failure to load "/etc/NetworkManager/system-connections/paddock-x.nmconnection": invalid connection`:            true,
		`audit: op="connections-load" args="/etc/NetworkManager/system-connections/paddock-x.nmconnection" pid=1 uid=0 result="fail"`:    true,
		`audit: op="connections-load" args="/etc/NetworkManager/system-connections/paddock-x.nmconnection" pid=1 uid=0 result="success"`: false,
		`audit: op="connections-reload" pid=1 uid=0 result="success"`:                                                                    false,
	} {
		if got := refusedLoad.MatchString(line); got != want {
			t.Errorf("refusedLoad(%q) = %v, want %v", line, got, want)
		}
	}
}
