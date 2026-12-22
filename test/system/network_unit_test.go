package system

import (
	"os"
	"os/exec"
	"path/filepath"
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
// $NM_UNMANAGED_AT-th state query on, hostapd exits 1 on the attempts listed in $HOSTAPD_EXIT1 and otherwise leaves a
// real process whose PID it records, and iw reports type AP with the SSID from attempt $AP_AT on ($IW_TYPE and $IW_SSID
// override the type and the SSID it reports). Every call is appended to $STUB/trace.
func eapAPStubs() map[string]string {
	return map[string]string{
		"modprobe": "#!/bin/sh\nexit 0\n",
		"sleep":    "#!/bin/sh\nexit 0\n",
		"ls":       "#!/bin/sh\nprintf 'eth0\\nlo\\nwlan1\\nwlan0\\n'\n",
		"nmcli": `#!/bin/sh
case "$*" in
"device set wlan0 managed no") echo "set unmanaged" >>"$STUB/trace" ;;
"-g GENERAL.STATE device show wlan0")
	n=$(($(cat "$STUB/nm" 2>/dev/null || echo 0) + 1)); echo "$n" >"$STUB/nm"
	if [ "$n" -ge "$NM_UNMANAGED_AT" ]; then echo "state unmanaged" >>"$STUB/trace"; echo "10 (unmanaged)"
	else echo "state connected" >>"$STUB/trace"; echo "100 (connected)"; fi ;;
*) echo "nmcli: unexpected $*" >&2; exit 2 ;;
esac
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
	run := func(t *testing.T, env ...string) (stdout, stderr string, err error, trace []string, pids []string) {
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
		return out.String(), errb.String(), err, strings.Split(strings.TrimSpace(string(tr)), "\n"), pids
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
		out, errOut, err, trace, _ := run(t, "NM_UNMANAGED_AT=4", "AP_AT=1")
		if err != nil || out != "wlan0\n" {
			t.Fatalf("exit %v, stdout %q, stderr %q", err, out, errOut)
		}
		want := []string{"set unmanaged", "state connected", "state connected", "state connected", "state unmanaged", "hostapd 1", "iw 1"}
		if !slices.Equal(trace, want) {
			t.Errorf("trace %q, want %q", trace, want)
		}
	})
	t.Run("never unmanaged", func(t *testing.T) {
		out, errOut, err, trace, _ := run(t, "NM_UNMANAGED_AT=99", "AP_AT=1")
		if err == nil || out != "" || !strings.Contains(errOut, "did not release wlan0") {
			t.Fatalf("exit %v, stdout %q, stderr %q; want a failure that names the radio", err, out, errOut)
		}
		if count(trace, "state ") != 30 || count(trace, "hostapd") != 0 {
			t.Errorf("trace %q: want 30 state queries and no hostapd", trace)
		}
	})
	t.Run("type AP on the third attempt", func(t *testing.T) {
		out, errOut, err, trace, pids := run(t, "NM_UNMANAGED_AT=1", "HOSTAPD_EXIT1=1", "AP_AT=3")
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
	for name, env := range map[string][]string{
		"never type AP":         {"NM_UNMANAGED_AT=1", "HOSTAPD_EXIT1=2", "AP_AT=99"},
		"another SSID up":       {"NM_UNMANAGED_AT=1", "AP_AT=1", "IW_SSID=paddock-gate-other"},
		"managed with the SSID": {"NM_UNMANAGED_AT=1", "AP_AT=1", "IW_TYPE=managed"},
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, err, trace, pids := run(t, env...)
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
