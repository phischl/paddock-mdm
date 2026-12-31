package system

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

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
// point serves no addresses) and a client that found no access point before any authentication (a harness failure,
// PDK-1469; with or without the BSS in the kernel's scan results, round 2) from a failed authentication (the amendment's stop condition), and the refused-keyfile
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
	for _, c := range []struct {
		states   string
		notFound bool
	}{
		{"device (wlan1): supplicant interface state: disconnected -> scanning\n" +
			"device (wlan1): state change: config -> failed (reason 'ssid-not-found', managed-type: 'full')\n" +
			"device (wlan1): supplicant interface state: scanning -> disconnected", true},
		{"device (wlan1): supplicant interface state: scanning -> associating\n" +
			"device (wlan1): state change: config -> failed (reason 'ssid-not-found', managed-type: 'full')", false},
		{"device (wlan1): supplicant interface state: scanning -> authenticating\n" +
			"device (wlan1): state change: config -> failed (reason 'ssid-not-found', managed-type: 'full')", false},
		{"device (wlan1): state change: need-auth -> failed (reason 'no-secrets', managed-type: 'full')", false},
		{"device (wlan1): state change: config -> failed (reason 'supplicant-timeout', managed-type: 'full')", false},
		{"device (eth0): state change: config -> failed (reason 'ssid-not-found', managed-type: 'full')", false},
		{"", false},
	} {
		if got := activationSSIDNotFound(c.states, "paddock-eap"); got != c.notFound {
			t.Errorf("activationSSIDNotFound(%q) = %v, want %v", c.states, got, c.notFound)
		}
	}
	dump := "BSS 02:00:00:00:00:00(on wlan1)\n\tfreq: 2412\n\tlast seen: 1200 ms ago\n\tSSID: paddock-gate-unit\n"
	for ssid, want := range map[string]bool{"paddock-gate-unit": true, "paddock-gate-uni": false, "paddock-gate-unit-x": false} {
		if got := scanDumpHasSSID(dump, ssid); got != want {
			t.Errorf("scanDumpHasSSID(dump, %q) = %v, want %v", ssid, got, want)
		}
	}
	if scanDumpHasSSID("", "paddock-gate-unit") {
		t.Error("scanDumpHasSSID of an empty dump = true")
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

// TestWireGuardCopyNameUnit: the gate recognises the rendering of a WireGuard connection's netplan copy by its interface
// name (plan M22 decision 127) and nothing else; movedTo accepts it and the forms of decision 126 only below nmRunDir.
func TestWireGuardCopyNameUnit(t *testing.T) {
	const u, iface = "0f1e2d3c-4b5a-5968-8776-a5b4c3d2e1f0", "wg-83c97847"
	for name, want := range map[string]bool{
		"netplan-" + iface + ".nmconnection":     true,
		"netplan-" + iface + ".nmconnection.bak": false,
		"netplan-" + iface + "x.nmconnection":    false,
		"netplan-NM-" + u + ".nmconnection":      false,
		"netplan-wg-6875189b.nmconnection":       false,
		"":                                       false,
	} {
		if got := wireGuardCopyName(name, iface); got != want {
			t.Errorf("wireGuardCopyName(%q) = %v, want %v", name, got, want)
		}
	}
	if wireGuardCopyName("netplan-.nmconnection", "") {
		t.Error("wireGuardCopyName accepts a name without an interface")
	}
	for file, want := range map[string]bool{
		nmRunDir + "/netplan-" + iface + ".nmconnection":               true,
		nmRunDir + "/netplan-NM-" + u + ".nmconnection":                true,
		nmRunDir + "/netplan-NM-" + u + "-paddock-gate-x.nmconnection": true,
		nmRunDir + "/netplan-wg-6875189b.nmconnection":                 false,
		nmRunDir + "/x/netplan-" + iface + ".nmconnection":             false,
		keyfileDir + "/netplan-" + iface + ".nmconnection":             false,
		keyfileDir + "/paddock-gate-x-wg1.nmconnection":                false,
		"": false,
	} {
		if got := movedTo(file, u, iface); got != want {
			t.Errorf("movedTo(%q) = %v, want %v", file, got, want)
		}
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

// eapAPStubs returns the commands eapAPScript runs, driven by files in $STUB: nmcli reports the radio unmanaged from its
// $NM_UNMANAGED_AT-th state query on once it has had $NM_SETS requests (default 1) to release it and shows the radio's
// GENERAL view, journalctl prints a line of each radio, hostapd exits 1 on the attempts listed in $HOSTAPD_EXIT1 and
// otherwise leaves a real process whose PID it records, and iw reports type AP with the SSID from attempt $AP_AT on ($IW_TYPE and $IW_SSID
// override the type and the SSID it reports). Every call is appended to $STUB/trace.
func eapAPStubs() map[string]string {
	return map[string]string{
		"modprobe": "#!/bin/sh\nexit 0\n",
		"sleep":    "#!/bin/sh\nexit 0\n",
		"ls":       "#!/bin/sh\nprintf 'eth0\\nlo\\nwlan1\\nwlan0\\n'\n",
		"nmcli": `#!/bin/sh
case "$*" in
"device set wlan0 managed no")
	echo "set unmanaged" >>"$STUB/trace"
	echo $(($(cat "$STUB/sets" 2>/dev/null || echo 0) + 1)) >"$STUB/sets" ;;
"-g GENERAL.STATE device show wlan0")
	n=$(($(cat "$STUB/nm" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STUB/nm"
	if [ "$n" -ge "$NM_UNMANAGED_AT" ] && [ "$(cat "$STUB/sets")" -ge "${NM_SETS:-1}" ]; then echo "state unmanaged" >>"$STUB/trace"; echo "10 (unmanaged)"
	else echo "state connected" >>"$STUB/trace"; echo "100 (connected)"; fi ;;
"-f GENERAL device show wlan0") echo "general" >>"$STUB/trace"; printf 'GENERAL.DEVICE: wlan0\nGENERAL.STATE: 30 (disconnected)\n' ;;
*) echo "nmcli: unexpected $*" >&2; exit 2 ;;
esac
`,
		"journalctl": `#!/bin/sh
echo "journal" >>"$STUB/trace"
printf '<info> device (wlan0): state change: unavailable -> disconnected\n<info> device (wlan1): stub other radio\n'
`,
		"hostapd": `#!/bin/sh
n=$(($(cat "$STUB/attempts" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STUB/attempts"
echo "hostapd $n" >>"$STUB/trace"
[ "$1 $2 $4" = "-B -P $DIR/hostapd.conf" ] && grep -qx 'interface=wlan0' "$4" || { echo "hostapd: bad arguments $*"; exit 2; }
case " $HOSTAPD_EXIT1 " in *" $n "*) echo "stub hostapd attempt $n: nl80211: Could not configure driver mode"; exit 1 ;; esac
echo "stub hostapd attempt $n: started"
"$REAL_SLEEP" 60 >/dev/null 2>&1 &
echo $! >"$3"
echo $! >>"$STUB/pids"
`,
		"iw": `#!/bin/sh
n=$(cat "$STUB/attempts" 2>/dev/null || echo 0)
echo "iw $n" >>"$STUB/trace"
if [ "$n" -ge "$AP_AT" ]; then printf 'Interface wlan0\n\tifindex 5\n\ttype %s\n\tssid %s\n' "${IW_TYPE:-AP}" "${IW_SSID:-paddock-gate-unit}"
else printf 'Interface wlan0\n\tifindex 5\n\ttype managed\n'; fi
`,
	}
}

// TestEAPAccessPointScriptUnit: the EAP case's access point (PDK-1465) waits until NetworkManager has released the
// radio before hostapd runs, accepts the radio only as type AP with the case's SSID, stops hostapd and starts it again
// up to three times, and prints hostapd's log when it gives up.
func TestEAPAccessPointScriptUnit(t *testing.T) {
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	path := stubBin(t, eapAPStubs())
	alive := func(pid string) bool {
		stat, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			return false
		}
		_, rest, _ := strings.Cut(string(stat), ") ")
		return !strings.HasPrefix(rest, "Z")
	}
	run := func(t *testing.T, env ...string) (stdout, stderr string, trace, pids []string, err error) {
		t.Helper()
		dir, stub := t.TempDir(), t.TempDir()
		conf := "driver=nl80211\nssid=paddock-gate-unit\nhw_mode=g\n"
		if err := os.WriteFile(filepath.Join(dir, "hostapd.conf.in"), []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-s", "--", dir)
		cmd.Stdin = strings.NewReader(eapAPScript)
		cmd.Env = append(os.Environ(), "PATH="+path, "STUB="+stub, "DIR="+dir, "REAL_SLEEP="+realSleep)
		cmd.Env = append(cmd.Env, env...)
		var out, errb strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errb
		err = cmd.Run()
		tr, _ := os.ReadFile(filepath.Join(stub, "trace"))
		p, _ := os.ReadFile(filepath.Join(stub, "pids"))
		pids = strings.Fields(string(p))
		t.Cleanup(func() {
			for _, pid := range pids {
				_ = exec.Command("kill", pid).Run()
			}
		})
		return out.String(), errb.String(), strings.Split(strings.TrimSpace(string(tr)), "\n"), pids, err
	}
	gone := func(pid string) bool {
		for range 40 {
			if !alive(pid) {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	count := func(trace []string, prefix string) int {
		n := 0
		for _, l := range trace {
			if strings.HasPrefix(l, prefix) {
				n++
			}
		}
		return n
	}

	t.Run("waits for unmanaged", func(t *testing.T) {
		out, errOut, trace, _, err := run(t, "NM_UNMANAGED_AT=4", "AP_AT=1")
		if err != nil || out != "wlan0\n" {
			t.Fatalf("exit %v, stdout %q, stderr %q", err, out, errOut)
		}
		want := []string{"set unmanaged", "state connected", "set unmanaged", "state connected", "set unmanaged", "state connected",
			"set unmanaged", "state unmanaged", "hostapd 1", "iw 1"}
		if !slices.Equal(trace, want) {
			t.Errorf("trace %q, want %q", trace, want)
		}
	})
	t.Run("never unmanaged", func(t *testing.T) {
		out, errOut, trace, _, err := run(t, "NM_UNMANAGED_AT=99", "AP_AT=1")
		if err == nil || out != "" || !strings.Contains(errOut, "did not release wlan0 within 30 s of requests every second") {
			t.Fatalf("exit %v, stdout %q, stderr %q; want a failure that names the radio", err, out, errOut)
		}
		if count(trace, "state ") != 30 || count(trace, "set unmanaged") != 30 || count(trace, "hostapd") != 0 {
			t.Errorf("trace %q: want 30 requests and state queries and no hostapd", trace)
		}
		for _, want := range []string{"GENERAL.STATE: 30 (disconnected)", "device (wlan0): state change: unavailable -> disconnected"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q (NetworkManager's view of the radio):\n%s", want, errOut)
			}
		}
		if strings.Contains(errOut, "stub other radio") {
			t.Errorf("stderr holds the journal lines of the other radio:\n%s", errOut)
		}
	})
	t.Run("unmanaged after the second set", func(t *testing.T) {
		out, errOut, trace, _, err := run(t, "NM_UNMANAGED_AT=1", "NM_SETS=2", "AP_AT=1")
		if err != nil || out != "wlan0\n" {
			t.Fatalf("exit %v, stdout %q, stderr %q", err, out, errOut)
		}
		want := []string{"set unmanaged", "state connected", "set unmanaged", "state unmanaged", "hostapd 1", "iw 1"}
		if !slices.Equal(trace, want) {
			t.Errorf("trace %q, want %q", trace, want)
		}
	})
	t.Run("type AP on the third attempt", func(t *testing.T) {
		out, errOut, trace, pids, err := run(t, "NM_UNMANAGED_AT=1", "HOSTAPD_EXIT1=1", "AP_AT=3")
		if err != nil || out != "wlan0\n" {
			t.Fatalf("exit %v, stdout %q, stderr %q", err, out, errOut)
		}
		if count(trace, "hostapd") != 3 || len(pids) != 2 {
			t.Fatalf("trace %q, pids %q: want three attempts, two of them started", trace, pids)
		}
		if !gone(pids[0]) || !alive(pids[1]) {
			t.Errorf("the not-AP hostapd %s alive %v, the AP hostapd %s alive %v; want only the latter running",
				pids[0], alive(pids[0]), pids[1], alive(pids[1]))
		}
	})
	for _, missing := range []string{"iw", "hostapd"} {
		t.Run("without "+missing, func(t *testing.T) {
			// The PATH holds the stubs alone: the host's own iw or hostapd must not stand in for the missing one.
			only := t.TempDir()
			for name, body := range eapAPStubs() {
				if name == missing {
					continue
				}
				if err := os.WriteFile(filepath.Join(only, name), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			out, errOut, trace, _, err := run(t, "PATH="+only, "NM_UNMANAGED_AT=1", "AP_AT=1")
			if err == nil || out != "" || !strings.Contains(errOut, missing+" is not installed") {
				t.Fatalf("exit %v, stdout %q, stderr %q; want a failure that names %s", err, out, errOut, missing)
			}
			if len(trace) != 1 || trace[0] != "" {
				t.Errorf("trace %q: want no command run after the missing %s", trace, missing)
			}
		})
	}
	for name, env := range map[string][]string{
		"never type AP":         {"NM_UNMANAGED_AT=1", "HOSTAPD_EXIT1=2", "AP_AT=99"},
		"another SSID up":       {"NM_UNMANAGED_AT=1", "AP_AT=1", "IW_SSID=paddock-gate-other"},
		"managed with the SSID": {"NM_UNMANAGED_AT=1", "AP_AT=1", "IW_TYPE=managed"},
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, trace, pids, err := run(t, env...)
			if err == nil || out != "" {
				t.Fatalf("exit %v, stdout %q: want a failure", err, out)
			}
			if count(trace, "hostapd") != 3 {
				t.Errorf("trace %q: want exactly three hostapd attempts", trace)
			}
			for _, want := range []string{"in 3 attempts", "--- hostapd attempt 3", "stub hostapd attempt 1:", "stub hostapd attempt 3: started",
				"iw dev wlan0 info after attempt 3:"} {
				if !strings.Contains(errOut, want) {
					t.Errorf("stderr lacks %q (hostapd's log):\n%s", want, errOut)
				}
			}
			for _, pid := range pids {
				if !gone(pid) {
					t.Errorf("hostapd %s still runs after the script gave up", pid)
				}
			}
		})
	}
}

// fakeNetVM is a VM for the rotation helpers: the gate's commands run through sh with fake wg, nmcli and ip that
// answer from files, and a non-zero exit fails the test as VM.MustRoot ends it.
type fakeNetVM struct {
	t     *testing.T
	state string
	env   []string
}

const (
	fakeWG = `#!/bin/sh
[ "$1 $3" = "show public-key" ] || exit 99
[ -f "$NETSTATE/key.$2" ] || { echo "Unable to access interface: No such device" >&2; exit 1; }
cat "$NETSTATE/key.$2"
`
	fakeNmcli = `#!/bin/sh
if [ "$*" = "-t -f NAME connection show --active" ]; then cat "$NETSTATE/active"; exit 0; fi
[ "$1 $3 $4" = "-g connection show" ] || exit 99
fields=$2
shift 4
f=
if [ "$1" = uuid ]; then
	[ -f "$NETSTATE/conn/$2" ] && f="$NETSTATE/conn/$2"
else
	for c in "$NETSTATE"/conn/*; do [ "$(head -n1 "$c")" = "$1" ] && f=$c && break; done
fi
[ -n "$f" ] || { echo "Error: $* - no such connection profile." >&2; exit 10; }
case $fields in
connection.interface-name) sed -n 2p "$f" ;;
connection.uuid) sed -n 3p "$f" ;;
connection.id,connection.interface-name,connection.uuid,connection.autoconnect) cat "$f" ;;
*) exit 99 ;;
esac
`
	fakeIP = `#!/bin/sh
[ "$*" = "-o link show type wireguard" ] || exit 99
cat "$NETSTATE/links"
`
)

// newFakeNetVM starts with the connection paddock-w0 (UUID u-1, interface wg-a, autoconnect yes) active and running
// key OLD, next to the active hand-made connection on wg-handmade.
func newFakeNetVM(t *testing.T) *fakeNetVM {
	bin, state := t.TempDir(), t.TempDir()
	for name, script := range map[string]string{"wg": fakeWG, "nmcli": fakeNmcli, "ip": fakeIP} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(state, "conn"), 0o755); err != nil {
		t.Fatal(err)
	}
	v := &fakeNetVM{t: t, state: state, env: append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "NETSTATE="+state)}
	v.write("conn/u-1", "paddock-w0\nwg-a\nu-1\nyes\n")
	v.write("conn/u-h", "paddock-handmade\nwg-handmade\nu-h\nyes\n")
	v.write("key.wg-a", "OLD\n")
	v.write("key.wg-handmade", "HANDMADE\n")
	v.write("active", "paddock-handmade\npaddock-w0\n")
	v.write("links", "7: wg-handmade: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n9: wg-a: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n")
	return v
}

func (v *fakeNetVM) write(name, content string) {
	if err := os.WriteFile(filepath.Join(v.state, name), []byte(content), 0o644); err != nil {
		v.t.Fatal(err)
	}
}

func (v *fakeNetVM) remove(name string) {
	if err := os.Remove(filepath.Join(v.state, name)); err != nil {
		v.t.Fatal(err)
	}
}

// root runs command as VM.MustRoot does: the trimmed standard output, the test ends on a non-zero exit.
func (v *fakeNetVM) root(command string) string {
	cmd := exec.Command("sh", "-c", command)
	cmd.Env = v.env
	out, err := cmd.Output()
	if err != nil {
		v.t.Fatalf("%s: %v", command, err)
	}
	return strings.TrimSpace(string(out))
}

// TestImmediateRotationReturnUnit: the checks of the case "rotation while the tunnel is up" (plan M22 decision 132):
// a missing interface runs no key and does not end the test (G1), the facts are read by UUID before the request (G2),
// the wait ends only on the new key (G4), and every way the connection can come back wrong is a failure (G5).
func TestImmediateRotationReturnUnit(t *testing.T) {
	if immediateReturnLimit != 8*time.Minute {
		t.Errorf("the return limit is %s, the plan says 8m0s", immediateReturnLimit)
	}

	t.Run("before", func(t *testing.T) {
		v := newFakeNetVM(t)
		b, err := readRotationBefore(v.root, "paddock-w0")
		if err != nil {
			t.Fatal(err)
		}
		want := rotationBefore{iface: "wg-a", uuid: "u-1", facts: "paddock-w0\nwg-a\nu-1\nyes", old: "OLD", interfaces: "2"}
		if b != want {
			t.Errorf("before = %+v, want %+v", b, want)
		}
		v.remove("key.wg-a")
		if _, err := readRotationBefore(v.root, "paddock-w0"); err == nil {
			t.Error("an interface that runs no key before the request is accepted")
		}
		v = newFakeNetVM(t)
		v.write("conn/u-1", "paddock-w0\nwg-a\nu-9\nyes\n")
		if _, err := readRotationBefore(v.root, "paddock-w0"); err == nil {
			t.Error("a UUID that no connection has before the request is accepted")
		}
	})

	returned := func(v *fakeNetVM) {
		v.write("key.wg-a", "FRESH\n")
	}
	for _, c := range []struct {
		name      string
		immediate bool
		after     func(v *fakeNetVM)
		running   string // what the wait of G4 sees
		failures  []string
	}{
		{name: "returned as before", immediate: true, after: returned, running: "FRESH"},
		{name: "without immediate", after: returned, running: "FRESH"},
		{name: "never returns", immediate: true, running: "", after: func(v *fakeNetVM) {
			v.remove("key.wg-a")
			v.remove("conn/u-1")
			v.write("active", "paddock-handmade\n")
			v.write("links", "7: wg-handmade: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n")
		}, failures: []string{"UUID or autoconnect changed", "not active", `runs "", not the new key`, "0 interfaces named wg-a", "1 WireGuard interfaces after the rotation, 2 before"}},
		{name: "old key", immediate: true, running: "OLD", failures: []string{`runs "OLD", not the new key`}},
		{name: "another key", immediate: true, running: "OTHER", after: func(v *fakeNetVM) { v.write("key.wg-a", "OTHER\n") },
			failures: []string{`runs "OTHER", not the new key`}},
		{name: "another UUID", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.remove("conn/u-1")
			v.write("conn/u-2", "paddock-w0\nwg-a\nu-2\nyes\n")
		}, failures: []string{`changed with the rotation: "" by UUID u-1`}},
		{name: "another name", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.write("conn/u-1", "paddock-w0-2\nwg-a\nu-1\nyes\n")
			v.write("active", "paddock-handmade\npaddock-w0-2\n")
		}, failures: []string{"UUID or autoconnect changed", "paddock-w0 is not active"}},
		{name: "another interface name", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.write("conn/u-1", "paddock-w0\nwg-b\nu-1\nyes\n")
		}, failures: []string{"UUID or autoconnect changed"}},
		{name: "another autoconnect", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.write("conn/u-1", "paddock-w0\nwg-a\nu-1\nno\n")
		}, failures: []string{"UUID or autoconnect changed"}},
		{name: "not active", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.write("active", "paddock-handmade\n")
		}, failures: []string{"paddock-w0 is not active"}},
		{name: "a second interface of the profile", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.write("links", "7: wg-handmade: <UP> mtu 1420\n9: wg-a: <UP> mtu 1420\n11: wg-a: <UP> mtu 1420\n")
		}, failures: []string{"2 interfaces named wg-a", "3 WireGuard interfaces after the rotation, 2 before"}},
		{name: "one WireGuard interface more", immediate: true, running: "FRESH", after: func(v *fakeNetVM) {
			returned(v)
			v.write("links", "7: wg-handmade: <UP> mtu 1420\n9: wg-a: <UP> mtu 1420\n11: wg-c: <UP> mtu 1420\n")
		}, failures: []string{"3 WireGuard interfaces after the rotation, 2 before"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := newFakeNetVM(t)
			before, err := readRotationBefore(v.root, "paddock-w0")
			if err != nil {
				t.Fatal(err)
			}
			if c.after != nil {
				c.after(v)
			}
			running := runningKeyOf(v.root, before.iface)
			if running != c.running {
				t.Errorf("the wait sees %q, want %q", running, c.running)
			}
			got := rotationReturnFailures(v.root, before, "paddock-w0", "FRESH", c.immediate)
			if len(got) != len(c.failures) {
				t.Fatalf("failures %q, want %d matching %q", got, len(c.failures), c.failures)
			}
			for i, want := range c.failures {
				if !strings.Contains(got[i], want) {
					t.Errorf("failure %d is %q, want it to contain %q", i, got[i], want)
				}
			}
		})
	}
}

// netGateBaseTools are the commands of the gate's scripts that the desktop-minimal installs of Ubuntu 24.04 and 26.04
// ship, with their package (audit of PDK-1467; shell builtins under "bash").
var netGateBaseTools = map[string]string{
	"apt-get": "apt", "break": "bash", "busctl": "systemd", "cat": "coreutils", "command": "bash", "echo": "bash", "exec": "bash", "exit": "bash", "expr": "coreutils", "grep": "grep",
	"head": "coreutils", "install": "coreutils", "ip": "iproute2", "iptables": "iptables", "journalctl": "systemd", "kill": "bash",
	"ls": "coreutils", "mkdir": "coreutils", "modprobe": "kmod", "mv": "coreutils", "nmcli": "network-manager",
	"pgrep": "procps", "printf": "bash", "rm": "coreutils", "sed": "sed", "seq": "coreutils", "set": "bash", "sleep": "coreutils",
	"sort": "coreutils", "sysctl": "procps", "tr": "coreutils", "true": "bash", "umask": "bash", "uname": "coreutils",
}

// netGateInstalledTools are the commands of the gate's scripts that only netGatePackages provides.
var netGateInstalledTools = map[string]string{"curl": "curl", "hostapd": "hostapd", "iw": "iw", "wg": "wireguard-tools"}

// shellCommands returns the command names a shell script runs: the first word of every simple command, behind
// keywords and variable assignments, and the command `ip netns exec` runs. It reads the gate's own scripts, not
// arbitrary shell: comments, single-quoted text and ${...} expansions are dropped and double quotes are ignored. A
// command it cannot name (a path, or a redirection before the command) is an error rather than skipped; a redirection
// behind a closing } or ) belongs to the group and is no command. Not detected: a first word starting with a digit or
// & redirection (2>, &>), one after a case arm's ), a command starting with an uppercase letter, and text after a ' #'
// or an apostrophe inside double quotes; the gate's scripts use none of these.
func shellCommands(script string) ([]string, error) {
	keywords := map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true,
		"while": true, "until": true, "esac": true, "!": true}
	name := regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)
	// Comments go first: an apostrophe in a comment would otherwise pair with the next quote and hide the commands
	// between them.
	text := regexp.MustCompile(`(?m)(^|\s)#.*$`).ReplaceAllString(script, "$1")
	text = regexp.MustCompile(`'[^']*'|\$\{[^}]*\}`).ReplaceAllString(text, "''")
	text = strings.ReplaceAll(text, `"`, " ")
	var cmds []string
	var errs []error
	seps := regexp.MustCompile("\\$\\(|&&|\\|\\||[|;{}()`\n]")
	pos, after := 0, ""
	for _, m := range append(seps.FindAllStringIndex(text, -1), []int{len(text), len(text)}) {
		f, prev := text[pos:m[0]], after
		pos, after = m[1], text[m[0]:m[1]]
		words := strings.Fields(f)
		for len(words) > 0 && (keywords[words[0]] || strings.Contains(words[0], "=")) {
			words = words[1:]
		}
		if len(words) == 0 || words[0] == "for" || words[0] == "case" {
			continue
		}
		switch first := words[0]; {
		case strings.HasPrefix(first, "/"):
			errs = append(errs, fmt.Errorf("command by path %q: name it by its name", first))
		case strings.ContainsAny(first[:1], "<>") && prev != "}" && prev != ")":
			errs = append(errs, fmt.Errorf("redirection %q before the command in %q", first, strings.TrimSpace(f)))
		case name.MatchString(first):
			cmds = append(cmds, first)
			if first == "ip" && len(words) > 4 && words[1] == "netns" && words[2] == "exec" {
				cmds = append(cmds, words[4])
			}
		}
	}
	return cmds, errors.Join(errs...)
}

// TestNetGateToolsUnit: every command of the scripts TestNetworkGates runs on the VM (namespace setup, gateway
// interface, the runbook's sync script, the EAP access point) is shipped by the base install or installed by the gate
// (PDK-1467: iw was missing on Ubuntu 24.04, and the access point's check failed with "command not found").
func TestNetGateToolsUnit(t *testing.T) {
	root, err := portal.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	sync, err := gatewaySyncScript(root)
	if err != nil {
		t.Fatal(err)
	}
	installed := strings.Fields(netGatePackages)
	seen := map[string]bool{}
	for name, script := range map[string]string{"gwSetupScript": gwSetupScript, "gwAddScript": gwAddScript,
		"eapAPScript": eapAPScript, "eapConnectScript": eapConnectScript,
		"eapFailureDiag": eapFailureDiag("wlan1", "/run/x.nmconnection", 1), "wpaDebugLevel": wpaDebugLevel("debug"),
		"the sync script": sync} {
		cmds, err := shellCommands(script)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, cmd := range cmds {
			seen[cmd] = true
			if _, ok := netGateBaseTools[cmd]; ok {
				continue
			}
			pkg, ok := netGateInstalledTools[cmd]
			switch {
			case !ok:
				t.Errorf("%s runs %q, which is neither a base tool nor installed by the gate: classify it in netGateBaseTools "+
					"or add its package to netGatePackages and netGateInstalledTools", name, cmd)
			case !slices.Contains(installed, pkg):
				t.Errorf("%s runs %q from package %s, which netGatePackages (%q) lacks", name, cmd, pkg, netGatePackages)
			}
		}
	}
	for _, want := range []string{"iw", "hostapd", "wg", "curl", "nmcli", "iptables", "modprobe", "sysctl"} {
		if !seen[want] {
			t.Errorf("the scripts' commands lack %q: shellCommands misses commands (%v)", want, seen)
		}
	}
}

// TestEAPFailureDiagUnit: the dump of an EAP activation that found no access point (PDK-1469) is valid sh, quotes the
// client radio and the rendering, shows the scan entries' age, both journals unfiltered with sub-second times and
// hostapd's process, and leaves the secret lines of the rendering out; wpa_supplicant's debug level is set over D-Bus.
func TestEAPFailureDiagUnit(t *testing.T) {
	cmd := eapFailureDiag("wlan 1", "/run/NetworkManager/system-connections/netplan-NM-x.nmconnection", 1798447034)
	if out, err := exec.Command("sh", "-n", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("not valid sh: %v: %s\n%s", err, out, cmd)
	}
	for _, want := range []string{"iw reg get", "pgrep -x hostapd", "iw dev 'wlan 1' scan dump", "last seen",
		"journalctl -u NetworkManager --since @1798447034 --no-pager -o short-precise;",
		"journalctl -u wpa_supplicant --since @1798447034 --no-pager -o short-precise;",
		"'/run/NetworkManager/system-connections/netplan-NM-x.nmconnection'"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command lacks %q: %s", want, cmd)
		}
	}
	if strings.Contains(cmd, "--show-secrets") || strings.Contains(cmd, "grep -F 'wlan'") {
		t.Errorf("command asks nmcli for secrets or filters NetworkManager's journal: %s", cmd)
	}
	for level, want := range map[string]string{
		"debug": "busctl set-property fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 DebugLevel s 'debug'",
		"info":  "busctl set-property fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 DebugLevel s 'info'",
	} {
		if got := wpaDebugLevel(level); got != want {
			t.Errorf("wpaDebugLevel(%q) = %q, want %q", level, got, want)
		}
	}
	rendering := "[802-1x]\neap=peap;\nidentity=gate-user\npassword=hunter2\npassword-flags=0\nprivate-key-password=k\n" +
		"ca-cert=/root/ca.pem\n[wifi]\nssid=paddock-gate-unit\n[wifi-security]\nkey-mgmt=wpa-eap\npsk=p\nwep-key0=w\npin=1\n"
	f := filepath.Join(t.TempDir(), "r.nmconnection")
	if err := os.WriteFile(f, []byte(rendering), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("grep", "-vE", renderingSecretLines, f).Output()
	if err != nil {
		t.Fatal(err)
	}
	want := "[802-1x]\neap=peap;\nidentity=gate-user\nca-cert=/root/ca.pem\n[wifi]\nssid=paddock-gate-unit\n[wifi-security]\nkey-mgmt=wpa-eap\n"
	if string(out) != want {
		t.Errorf("rendering without secret lines:\n%s\nwant:\n%s", out, want)
	}
}

// TestEAPConnectScriptUnit: the EAP case's activation (PDK-1469 rounds 1 and 2) reads the client's LastScan, asks for
// a scan for the SSID, waits until LastScan changes, requires the SSID in the client's scan list, waits until
// wpa_supplicant reports Scanning false (both waits share 60 s) and then activates once with nmcli's exit code; without
// a finished scan, the SSID or an idle radio it says so and never activates.
func TestEAPConnectScriptUnit(t *testing.T) {
	path := stubBin(t, map[string]string{
		"sleep": "#!/bin/sh\nexit 0\n",
		"nmcli": `#!/bin/sh
case "$*" in
"-g GENERAL.DBUS-PATH device show wlan1") echo "path" >>"$STUB/trace"; echo "$DBUS_PATH" ;;
"device wifi rescan ifname wlan1 ssid paddock-gate-unit") echo "rescan" >>"$STUB/trace"; : >"$STUB/rescanned" ;;
"-t -f SSID device wifi list ifname wlan1 --rescan no")
	echo "list" >>"$STUB/trace"
	echo "paddock-gate-unit-other"
	[ "$SSID_SEEN" = 1 ] && echo "paddock-gate-unit" ;;
"--wait 90 connection up paddock-x-eap passwd-file /root/eap.pass") echo "up" >>"$STUB/trace"; exit "$UP_EXIT" ;;
*) echo "nmcli: unexpected $*" >&2; exit 2 ;;
esac
exit 0
`,
		"busctl": `#!/bin/sh
case "$*" in
"call fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 GetInterface s wlan1")
	echo "wpaiface" >>"$STUB/trace"
	[ -n "$WPA_PATH" ] || exit 1
	echo "o \"$WPA_PATH\""; exit 0 ;;
"get-property fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1/Interfaces/3 fi.w1.wpa_supplicant1.Interface Scanning")
	n=$(($(cat "$STUB/scans" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STUB/scans"
	echo "scanning" >>"$STUB/trace"
	if [ "$n" -gt "$SCANNING_READS" ]; then echo "b false"; else echo "b true"; fi
	exit 0 ;;
esac
[ "$*" = "get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager/Devices/7 org.freedesktop.NetworkManager.Device.Wireless LastScan" ] || {
	echo "busctl: unexpected $*" >&2; exit 2; }
echo "lastscan" >>"$STUB/trace"
[ -n "$LASTSCAN_UNREADABLE" ] && exit 1
if [ -f "$STUB/rescanned" ]; then
	n=$(($(cat "$STUB/polls" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STUB/polls"
	[ "$n" -ge "$SCAN_DONE_AT" ] && { echo "x 2000"; exit 0; }
fi
echo "x 1000"
`,
	})
	run := func(t *testing.T, env ...string) (string, []string, error) {
		t.Helper()
		stub := t.TempDir()
		cmd := exec.Command("bash", "-s", "--", "wlan1", "paddock-gate-unit", "paddock-x-eap", "/root/eap.pass")
		cmd.Stdin = strings.NewReader(eapConnectScript)
		cmd.Env = append(os.Environ(), "PATH="+path, "STUB="+stub, "DBUS_PATH=/org/freedesktop/NetworkManager/Devices/7",
			"LASTSCAN_UNREADABLE=", "SCAN_DONE_AT=1", "SSID_SEEN=1", "UP_EXIT=0", "WPA_PATH=/fi/w1/wpa_supplicant1/Interfaces/3",
			"SCANNING_READS=0")
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		tr, _ := os.ReadFile(filepath.Join(stub, "trace"))
		return string(out), strings.Split(strings.TrimSpace(string(tr)), "\n"), err
	}
	refused := func(t *testing.T, out string, err error, marker string) {
		t.Helper()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 97 || !strings.Contains(out, marker) {
			t.Fatalf("exit %v, output %q; want exit 97 and %q", err, out, marker)
		}
	}
	t.Run("activates right after the scan finished", func(t *testing.T) {
		out, trace, err := run(t, "SCAN_DONE_AT=3")
		if err != nil {
			t.Fatalf("exit %v: %s", err, out)
		}
		want := []string{"path", "lastscan", "rescan", "lastscan", "lastscan", "lastscan", "list", "wpaiface", "scanning", "up"}
		if !slices.Equal(trace, want) {
			t.Errorf("trace %q, want %q", trace, want)
		}
	})
	t.Run("activation fails once", func(t *testing.T) {
		out, trace, err := run(t, "UP_EXIT=4")
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 4 || strings.Contains(out, "paddock-gate:") {
			t.Fatalf("exit %v, output %q; want nmcli's exit code 4 and no line of the script", err, out)
		}
		if want := []string{"path", "lastscan", "rescan", "lastscan", "list", "wpaiface", "scanning", "up"}; !slices.Equal(trace, want) {
			t.Errorf("trace %q, want %q: one activation, never repeated", trace, want)
		}
	})
	t.Run("scan never finishes", func(t *testing.T) {
		out, trace, err := run(t, "SCAN_DONE_AT=99")
		refused(t, out, err, eapNoScan+" wlan1 within 60 s")
		if n := strings.Count(strings.Join(trace, "\n"), "lastscan"); n != 61 || slices.Contains(trace, "list") || slices.Contains(trace, "up") {
			t.Errorf("trace %q: want the first read and 60 polls of LastScan, no scan list and no activation", trace)
		}
	})
	t.Run("waits until wpa_supplicant stops scanning", func(t *testing.T) {
		out, trace, err := run(t, "SCANNING_READS=2")
		if err != nil {
			t.Fatalf("exit %v: %s", err, out)
		}
		want := []string{"path", "lastscan", "rescan", "lastscan", "list", "wpaiface", "scanning", "scanning", "scanning", "up"}
		if !slices.Equal(trace, want) {
			t.Errorf("trace %q, want %q", trace, want)
		}
	})
	scanningReads := func(trace []string) int { return strings.Count(strings.Join(trace, "\n"), "scanning") }
	t.Run("still scanning", func(t *testing.T) {
		out, trace, err := run(t, "SCANNING_READS=999")
		refused(t, out, err, eapScanBusy+" wlan1 within 60 s of the scan request: wpa_supplicant interface "+
			"/fi/w1/wpa_supplicant1/Interfaces/3, Scanning b true")
		if n := scanningReads(trace); n != 61 || slices.Contains(trace, "up") {
			t.Errorf("trace %q: want 61 reads of Scanning and no activation", trace)
		}
	})
	t.Run("one 60 s budget for both waits", func(t *testing.T) {
		out, trace, err := run(t, "SCAN_DONE_AT=41", "SCANNING_READS=999")
		refused(t, out, err, eapScanBusy+" wlan1")
		if n := scanningReads(trace); n != 21 || slices.Contains(trace, "up") {
			t.Errorf("trace %q: want 21 reads of Scanning after 40 s waiting for LastScan, and no activation", trace)
		}
	})
	t.Run("no wpa_supplicant interface", func(t *testing.T) {
		out, trace, err := run(t, "WPA_PATH=")
		refused(t, out, err, eapScanBusy+" wlan1 within 60 s of the scan request: wpa_supplicant interface unknown, Scanning unreadable")
		if slices.Contains(trace, "scanning") || slices.Contains(trace, "up") {
			t.Errorf("trace %q: want no read of Scanning and no activation", trace)
		}
	})
	t.Run("SSID missing after the scan", func(t *testing.T) {
		out, trace, err := run(t, "SSID_SEEN=0")
		refused(t, out, err, eapSSIDMissing+" paddock-gate-unit on wlan1")
		if slices.Contains(trace, "up") {
			t.Errorf("trace %q: want no activation", trace)
		}
	})
	for name, env := range map[string]string{"LastScan unreadable": "LASTSCAN_UNREADABLE=1", "no D-Bus path": "DBUS_PATH="} {
		t.Run(name, func(t *testing.T) {
			out, trace, err := run(t, env)
			refused(t, out, err, eapNoScan+" wlan1: LastScan")
			if slices.Contains(trace, "rescan") || slices.Contains(trace, "up") {
				t.Errorf("trace %q: want neither a scan request nor an activation", trace)
			}
		})
	}
}

// TestShellCommandsUnit: shellCommands finds commands behind keywords, assignments, pipes and command substitutions,
// ignores comments, quoted text and parameter expansions, and reports a command it cannot name instead of skipping it.
func TestShellCommandsUnit(t *testing.T) {
	got, err := shellCommands("set -eu\n# curl in a comment\nx=$(ip -o route get 1 | sed -n 's/a|b/c/p')\n" +
		"y=\"${Y:?Y is not set (a file)}\"\nif hostapd -B \"$(cat \"$f\")\"; then echo \"a b\"; fi\nfor _ in $(seq 3); do :; done\n" +
		"ip netns exec ns wg show && DEBIAN_FRONTEND=x apt-get install y\n{ echo a; cat b; } >\"$f\"\n")
	want := []string{"set", "ip", "sed", "hostapd", "cat", "echo", "seq", "ip", "wg", "apt-get", "echo", "cat"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("shellCommands = %v, %v; want %v, no error", got, err, want)
	}
	t.Run("trailing comment with an apostrophe", func(t *testing.T) {
		got, err := shellCommands("echo x # the radio's type\nhostapd -B 'c'\n")
		if err != nil || !slices.Equal(got, []string{"echo", "hostapd"}) {
			t.Errorf("shellCommands = %v, %v; want [echo hostapd], no error", got, err)
		}
	})
	for name, script := range map[string]string{
		"command by path":                "echo x\n/usr/sbin/iw dev wlan0 info\n",
		"output redirection first":       "echo x; >\"$f\" iw dev wlan0 info\n",
		"input redirection first":        "echo x && <\"$f\" iw dev wlan0 info\n",
		"redirection after a plain word": "echo x | >/dev/null iw dev wlan0 info\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := shellCommands(script); err == nil {
				t.Errorf("shellCommands = %v, no error; want an error for the command it cannot name", got)
			}
		})
	}
}

// TestHoldsKeyUnit: holdsKey's command says yes for a file with the device's private key, no for one without it or
// when the device has no key, and missing for a file that does not exist, which grep -s alone would report as no
// (PDK-1474).
func TestHoldsKeyUnit(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	key := write("private.key", "device-key-marker-1\n")
	with := write("with key.yaml", "wireguard:\n  private-key: device-key-marker-1\n")
	without := write("without.yaml", "wireguard:\n  private-key: other-key-marker\n")
	for name, c := range map[string]struct{ key, file, want string }{
		"key in the file":    {key, with, "yes"},
		"other key":          {key, without, "no"},
		"no device key":      {filepath.Join(dir, "none.key"), with, "no"},
		"file missing":       {key, filepath.Join(dir, "gone.yaml"), "missing"},
		"no FILENAME at all": {key, "", "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := exec.Command("sh", "-c", holdsKeyCommand(c.key, c.file)).CombinedOutput()
			if got := strings.TrimSpace(string(out)); err != nil || got != c.want {
				t.Errorf("holdsKeyCommand(%q, %q) = %q, %v; want %q", c.key, c.file, got, err, c.want)
			}
		})
	}
}
