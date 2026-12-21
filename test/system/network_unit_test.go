package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// TestGatewaySyncResolveUnit: the gateway's sync reaches the admin API at the address the guest reaches the stack as,
// under its own name (TLS verified for it), because curl reads the gateway's .curlrc (PDK-1455).
func TestGatewaySyncResolveUnit(t *testing.T) {
	for _, c := range []struct{ url, want string }{
		{"https://admin.paddock.localhost:8443", "resolve = admin.paddock.localhost:8443:10.0.2.2\n"},
		{"https://admin.paddock.localhost:9443/", "resolve = admin.paddock.localhost:9443:10.0.2.2\n"},
		{"https://admin.paddock.localhost", "resolve = admin.paddock.localhost:443:10.0.2.2\n"},
	} {
		if got, err := gwCurlrc(c.url); err != nil || got != c.want {
			t.Errorf("gwCurlrc(%q) = %q, %v; want %q", c.url, got, err, c.want)
		}
	}
	for _, bad := range []string{"http://admin.paddock.localhost:8443", "https://:8443", "::"} {
		if got, err := gwCurlrc(bad); err == nil {
			t.Errorf("gwCurlrc(%q) = %q, want an error", bad, got)
		}
	}

	g := &netGate{adminURL: "https://admin.paddock.localhost:8443"}
	cmd := g.syncCommand(&wgProfile{ID: "p1", gwIface: "gw1"})
	for _, want := range []string{
		"ip netns exec pdkgw env ", " CURL_HOME=/root/paddock-gate ", " PADDOCK_URL=https://admin.paddock.localhost:8443 ",
		" PADDOCK_PROFILE_ID=p1 ", " WG_INTERFACE=gw1 ", " WG_BASE_CONF=/root/paddock-gate/gw1.conf ",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("sync command %q lacks %q", cmd, want)
		}
	}

	root, err := portal.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	script, err := gatewaySyncScript(root)
	if err != nil {
		t.Fatal(err)
	}
	// -q / --disable as curl's first argument would skip the .curlrc and with it the pinned address.
	for _, line := range strings.Split(script, "\n") {
		if f := strings.Fields(line); slices.Contains(f, "-q") || slices.Contains(f, "--disable") {
			t.Errorf("the sync script disables curl's config file: %q", line)
		}
	}
}

// wgConfinedStub is a wg that behaves like wg under Ubuntu 26.04's AppArmor profile: it may not open a configuration
// file outside /etc/wireguard, so only /dev/stdin on a pipe works. It records what it read in $WG_STUB_OUT.
const wgConfinedStub = `#!/bin/sh
case "$1" in setconf|syncconf) ;; *) exit 2 ;; esac
if [ "$3" != /dev/stdin ] || [ ! -p /dev/stdin ]; then echo "fopen: Permission denied" >&2; exit 1; fi
cat >"$WG_STUB_OUT"
`

// stubBin writes executable stubs into a new directory and returns a PATH that finds them first.
func stubBin(t *testing.T, stubs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// TestGatewayWireGuardStdinUnit: the runbook's sync script and the gate's gateway start hand wg the configuration on
// a pipe, which Ubuntu 26.04's AppArmor profile for wg allows ("fopen: Permission denied" for a path, PDK-1457), and
// the gateway's base configuration is the [Interface] section, never the text of gwAddScript (PDK-1457).
func TestGatewayWireGuardStdinUnit(t *testing.T) {
	const base = "[Interface]\nPrivateKey = test\nListenPort = 51821\n"
	const peers = "[Peer]\nPublicKey = peer\nAllowedIPs = 10.231.1.2/32\n"

	root, err := portal.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	script, err := gatewaySyncScript(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{"token": "t\n", "gw1.conf": base} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "wg.out")
	curl := `#!/bin/sh
while [ $# -gt 0 ]; do
	case "$1" in --output) o=$2; shift ;; --dump-header) h=$2; shift ;; esac
	shift
done
printf 'HTTP/1.1 200 OK\r\nETag: "e1"\r\n\r\n' >"$h"
printf '%s' "$CURL_STUB_BODY" >"$o"
printf 200
`
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), "PATH="+stubBin(t, map[string]string{"wg": wgConfinedStub, "curl": curl}),
		"WG_STUB_OUT="+out, "CURL_STUB_BODY="+peers, "PADDOCK_URL=https://admin.example.org", "PADDOCK_PROFILE_ID=p1",
		"PADDOCK_TOKEN_FILE="+filepath.Join(dir, "token"), "WG_INTERFACE=gw1", "WG_BASE_CONF="+filepath.Join(dir, "gw1.conf"),
		"PADDOCK_STATE_DIR="+filepath.Join(dir, "state"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the sync script under a confined wg: %v: %s", err, b)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != base+peers {
		t.Fatalf("wg syncconf read %q, %v; want %q", got, err, base+peers)
	}

	gw := t.TempDir()
	local := func(s string) string { return strings.ReplaceAll(s, gwStateDir, gw) }
	write, add := gwStartCommands(&wgProfile{gwIface: "gw1", gwAddr: "10.231.1.1/24"})
	path := stubBin(t, map[string]string{"wg": wgConfinedStub, "ip": "#!/bin/sh\n" +
		`[ "$1" = netns ] && [ "$2" = exec ] && { shift 3; exec "$@"; }` + "\nexit 0\n"})
	out = filepath.Join(gw, "wg.out")
	for _, step := range []struct{ command, stdin string }{{write, base}, {add, gwAddScript}} {
		cmd := exec.Command("sh", "-c", local(step.command))
		cmd.Stdin = strings.NewReader(local(step.stdin))
		cmd.Env = append(os.Environ(), "PATH="+path, "WG_STUB_OUT="+out)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%q: %v: %s", step.command, err, b)
		}
	}
	if got, err := os.ReadFile(filepath.Join(gw, "gw1.conf")); err != nil || string(got) != base {
		t.Fatalf("the gateway's base configuration is %q, %v; want the [Interface] section", got, err)
	}
	if fi, err := os.Stat(filepath.Join(gw, "gw1.conf")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the gateway's base configuration: %v, %v; want mode 0600", fi, err)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != base {
		t.Fatalf("wg setconf read %q, %v; want %q", got, err, base)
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

// TestNetplanCopyNameUnit: the gate recognises both /run name forms of a netplan copy (plan M22 decision 126) and
// nothing of another UUID or another form.
func TestNetplanCopyNameUnit(t *testing.T) {
	const u = "0f1e2d3c-4b5a-5968-8776-a5b4c3d2e1f0"
	for name, want := range map[string]bool{
		"netplan-NM-" + u + ".nmconnection":                            true,
		"netplan-NM-" + u + "-paddock-gate-x.nmconnection":             true,
		"netplan-NM-" + u + ".nmconnection.bak":                        false,
		"netplan-NM-" + u + "x.nmconnection":                           false,
		"netplan-NM-" + u + "-a.nmconnection~":                         false,
		"xnetplan-NM-" + u + "-a.nmconnection":                         false,
		"netplan-NM-9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d.nmconnection": false,
		"": false,
	} {
		if got := netplanCopyName(name, u); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// TestNetplanMovedFileUnit: the gate accepts a FILENAME below NetworkManager's /run directory in either form of plan M22
// decision 126 and, given Paddock's interface name, the measured WireGuard form netplan-<interface-name>.nmconnection
// (PDK-1461); nothing of another UUID, interface or directory.
func TestNetplanMovedFileUnit(t *testing.T) {
	const u, iface = "0f1e2d3c-4b5a-5968-8776-a5b4c3d2e1f0", "wg-83c97847"
	for _, c := range []struct {
		file, iface string
		want        bool
	}{
		{nmRunDir + "/netplan-wg-83c97847.nmconnection", iface, true},
		{nmRunDir + "/netplan-NM-" + u + ".nmconnection", iface, true},
		{nmRunDir + "/netplan-NM-" + u + "-paddock-gate-x.nmconnection", "", true},
		{nmRunDir + "/netplan-wg-83c97847.nmconnection", "", false},
		{nmRunDir + "/netplan-wg-6875189b.nmconnection", iface, false},
		{nmRunDir + "/netplan-wg-83c97847.nmconnection~", iface, false},
		{nmRunDir + "/x/netplan-wg-83c97847.nmconnection", iface, false},
		{keyfileDir + "/netplan-wg-83c97847.nmconnection", iface, false},
		{keyfileDir + "/paddock-gate-x-wg1.nmconnection", iface, false},
		{"", iface, false},
	} {
		if got := movedFile(c.file, u, c.iface); got != c.want {
			t.Errorf("movedFile(%q, iface %q) = %v, want %v", c.file, c.iface, got, c.want)
		}
	}
	if got := wgCopyRunName(iface); got != "netplan-wg-83c97847.nmconnection" {
		t.Errorf("wgCopyRunName = %q", got)
	}
}

// TestNetplanCopyFilesUnit: a copy is listed by its YAML, its /run names and every file whose content names the UUID,
// so a rendering under an unmeasured name still counts as left (PDK-1461); an empty listing means nothing is left.
func TestNetplanCopyFilesUnit(t *testing.T) {
	const u, iface = "0f1e2d3c-4b5a-5968-8776-a5b4c3d2e1f0", "wg-83c97847"
	runNames := []string{"lo.nmconnection", "netplan-enp0s3.nmconnection", "netplan-wg-handmade.nmconnection", "netplan-wg-83c97847.nmconnection"}
	got := copyFiles(u, iface, true, runNames, nmRunDir+"/netplan-wg-83c97847.nmconnection\n"+nmRunDir+"/netplan-renamed.nmconnection\n\n")
	want := []string{netplanDir + "/90-NM-" + u + ".yaml", nmRunDir + "/netplan-renamed.nmconnection", nmRunDir + "/netplan-wg-83c97847.nmconnection"}
	if !slices.Equal(got, want) {
		t.Errorf("copyFiles = %v, want %v", got, want)
	}
	if got := copyFiles(u, iface, false, []string{"lo.nmconnection", "netplan-wg-handmade.nmconnection", ""}, " \n"); len(got) != 0 {
		t.Errorf("copyFiles without a copy = %v, want none", got)
	}
	if got := copyFiles(u, iface, false, nil, nmRunDir+"/lo.nmconnection"); !slices.Equal(got, []string{nmRunDir + "/lo.nmconnection"}) {
		t.Errorf("copyFiles with a content hit only = %v", got)
	}
}

// TestEAPJournalUnit: the EAP case finds a secrets request and a Wi-Fi device leaving the activated state in
// NetworkManager's measured journal wording, and only for a Wi-Fi device or the connection.
func TestEAPJournalUnit(t *testing.T) {
	const journal = "device (wlan1): state change: prepare -> config (reason 'none', managed-type: 'full')\n" +
		"device (wlan1): state change: config -> need-auth (reason 'none', managed-type: 'full')\n" +
		"device (wlan1): state change: need-auth -> prepare (reason 'none', managed-type: 'full')\n" +
		"device (pdkgw0): state change: config -> need-auth (reason 'none', managed-type: 'full')\n" +
		"device (wlan1): Activation: (wifi) asking for new secrets\n" +
		"device (wg-x): state change: activated -> deactivating (reason 'user-requested', managed-type: 'full')\n" +
		"device (wlan1): state change: activated -> deactivating (reason 'connection-removed', managed-type: 'full')\n"
	if got := wlanLines(journal, "paddock-eap", passwordRequest); len(got) != 2 || !strings.Contains(got[0], "config -> need-auth") {
		t.Errorf("secrets requests %q", got)
	}
	if got := wlanLines(journal, "paddock-eap", wlanDropped); len(got) != 1 || !strings.Contains(got[0], "wlan1") {
		t.Errorf("drops %q", got)
	}
	if got := wlanLines("policy: auto-activating connection 'paddock-eap' -> need-auth", "paddock-eap", passwordRequest); len(got) != 1 {
		t.Errorf("a line naming the connection: %q", got)
	}
	if got := wlanLines("device (wlan1): state change: config -> ip-config (reason 'none', managed-type: 'full')", "paddock-eap",
		passwordRequest); len(got) != 0 {
		t.Errorf("no request: %q", got)
	}
}
