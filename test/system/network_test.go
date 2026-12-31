package system

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/test/acceptance/portal"
)

// TestNetworkGates is the network gate of plan M22 §8 with its amendments (decisions 94–101; PDK-1192 addenda) on each
// VM, from a fresh base-installed. The VPN gateway is a WireGuard interface in a network namespace of the VM, applied
// from the export with the runbook's reference sync script (network.go). The cases run in order on one device:
//   - profiles: a CA, a WPA-PSK and a WPA-EAP Wi-Fi profile and two WireGuard profiles created back to back reach the
//     device with the expected properties, the passphrase is the secret's value, the two interfaces have different
//     names, and the device's key is the key of the peer list and of the running interface;
//   - EAP identity: with the agent stopped the user sets their identity by editing the connection through
//     NetworkManager and connects to an EAP access point (mac80211_hwsim and hostapd) with a password file that names
//     another identity, so the activation proves the copy's identity is used (decision 130); the
//     agent then takes the connection back from NetworkManager's netplan copy with the user's identity while it stays
//     connected, again after a second edit, keeps the identity through a profile change and leaves nothing behind when
//     the profile is deleted (Amendment 2026-12-17 f, decisions 108 to 110);
//   - a moved VPN connection (every VM): an edit through NetworkManager is taken back, the tunnel is up again with
//     the key the server lists, and the netplan copy's names are logged (decision 127);
//   - rotation (keepalive 0, without and with immediate) while the tunnel is up: without immediate the running
//     interface takes the new key by itself with name, interface name, UUID and autoconnect unchanged; with immediate
//     the connection is removed with the first bundle and returns by autoconnect with the same name, UUID and
//     autoconnect value and the new key (decision 132); after the gateway's sync a ping from the VM answers within
//     90 s and the gateway's handshake is newer than the sync;
//   - rotation with keepalive 25 and no traffic: the gateway's handshake is newer than the sync within 60 s;
//   - probe (first VM only, logged for the result document): whether `nmcli device reapply` takes over a new key;
//   - a Destroy request (never approved) takes the device out of the export within a minute, its cancellation brings
//     it back;
//   - an administrator's revocation removes keyfile, key file and interface;
//   - guard hold end: routes that cover the server and a dead endpoint → disabled after three failed check-ins,
//     attention, the endpoint repaired during the real first hold of 300 s → active within 60 s after its end,
//     enabled (connected), attention ends;
//   - guard hold end after the user's connect and disconnect during the hold → still down 60 s after its end;
//   - the stack unreachable with a healthy tunnel of its own profile (after the hold cases: a failed probe silences the
//     guard for 60 minutes): the guard's probe fails, the tunnel is up again with its autoconnect, routed, passing
//     traffic and handshaking after the probe, and no network.profile_disabled is reported after a proven check-in;
//   - uninstall: leave on the first VM (Wi-Fi keyfiles and CA kept), reset on the second (nothing kept), the VPN gone;
//   - on the last VM, from a fresh install: a reboot while the removal's report is retried brings no Paddock VPN back.
//
// A connection made by hand (named paddock-handmade, without Paddock's header) stays unchanged throughout.
func TestNetworkGates(t *testing.T) {
	order := vms(t)
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		idx := slices.Index(order, vm.Name)
		vm.Fresh()
		d := Install(t, s, vm, debDir(s))
		g := newNetGate(t, d, idx)
		var w netWorld
		run := func(name string, fn func(t *testing.T)) bool {
			return t.Run(name, func(t *testing.T) { d.Bind(t); fn(t) })
		}
		if !run("profiles", func(t *testing.T) { w = g.profiles(t) }) {
			return
		}
		run("EAP identity is the user's", func(t *testing.T) { g.eapIdentity(t, &w) })
		run("a moved VPN connection is taken back", func(t *testing.T) { g.vpnTakeBack(t, w.p0) })
		run("rotation while the tunnel is up", func(t *testing.T) {
			g.rotateUp(t, w.p0, false, true)
			g.rotateUp(t, w.p0, true, true)
		})
		run("rotation with keepalive 25", func(t *testing.T) { g.rotateUp(t, w.p25, false, false) })
		if idx == 0 {
			run("probe: device reapply", func(t *testing.T) { g.probeReapply(t, w.p0) })
		}
		run("Destroy request blocks the peer", func(t *testing.T) { g.destroyBlocks(t, w.p0) })
		run("administrator's revocation", func(t *testing.T) { g.revoke(t, w.p25) })
		run("remove the VPN profiles", func(t *testing.T) {
			for _, p := range []*wgProfile{w.p0, w.p25} {
				g.remove(t, p.path())
			}
			Until(t, vm.Name+": keyfile of "+w.p0.Name+" removed", 8*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
				return !g.exists(w.p0.keyfile())
			})
		})
		// The hold-end cases run before the server outage: the outage ends with a failed probe, after which the guard
		// stays idle for 60 minutes (plan M22 decision 62).
		var guarded *wgProfile
		if !run("guard: hold end", func(t *testing.T) { guarded = g.holdEnd(t) }) {
			return
		}
		run("guard: hold end after the user's disconnect", func(t *testing.T) { g.holdEndUserDown(t, guarded) })
		run("remove the guarded profile", func(t *testing.T) {
			g.remove(t, guarded.path())
			Until(t, vm.Name+": keyfile of "+guarded.Name+" removed", 8*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
				return !g.exists(guarded.keyfile())
			})
		})
		run("server unreachable", func(t *testing.T) { g.serverDown(t) })
		run("uninstall", func(t *testing.T) {
			mode := "leave"
			if idx%2 == 1 {
				mode = "reset"
			}
			g.uninstall(t, w, mode)
		})
		if idx == len(order)-1 {
			vm.Fresh()
			d2 := Install(t, s, vm, debDir(s))
			g2 := newNetGate(t, d2, idx)
			t.Run("reboot during the removal report", func(t *testing.T) { d2.Bind(t); g2.rebootInReportWindow(t) })
		}
	})
}

// netWorld are the resources of the profiles case that later cases use.
type netWorld struct {
	ca                  testCA
	caName, psk, eap    string // names of the CA and of the two Wi-Fi profiles
	caID, eapID         string
	eapSSID, passphrase string
	p0, p25             *wgProfile // keepalive 0 and keepalive 25
}

// profiles creates the CA, the two Wi-Fi profiles and two WireGuard profiles back to back and checks them on the VM.
func (g *netGate) profiles(t *testing.T) netWorld {
	w := netWorld{
		caName: "gate-" + g.run + "-ca", psk: "gate-" + g.run + "-psk", eap: "gate-" + g.run + "-eap",
		eapSSID: "paddock-gate-" + g.run, passphrase: "gate-" + unique() + unique(),
		ca: newTestCA(t, "radius."+g.run+".gate.test"),
	}
	since := g.vmNow(t)
	w.caID = g.create(t, "/api/v1/network/ca-certificates", map[string]any{"name": w.caName, "device_group_id": g.Group, "pem": w.ca.CAPEM})
	sealed := g.create(t, "/api/v1/config-secrets", map[string]any{
		"name": "gate-" + g.run + "-wifi", "value": base64.StdEncoding.EncodeToString([]byte(w.passphrase)),
	})
	g.create(t, "/api/v1/network/wifi-profiles", map[string]any{
		"name": w.psk, "device_group_id": g.Group, "ssid": "paddock-psk-" + g.run, "security": "wpa_psk", "psk_secret_id": sealed,
	})
	w.eapID = g.create(t, "/api/v1/network/wifi-profiles", g.eapProfile(w, "gate.test"))
	w.p0 = g.wireguard(t, wgOptions{keepalive: 0, autoconnect: true})
	w.p25 = g.wireguard(t, wgOptions{keepalive: 25, autoconnect: true})

	pskFile := keyfileDir + "/paddock-" + w.psk + ".nmconnection"
	Until(t, g.Name+": Wi-Fi keyfiles", 6*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		return g.exists(pskFile) && g.exists(keyfileDir+"/paddock-"+w.eap+".nmconnection")
	})
	if got := g.MustRoot("nmcli -g connection.type,802-11-wireless.ssid,802-11-wireless-security.key-mgmt connection show paddock-" + w.psk); got != "802-11-wireless\npaddock-psk-"+g.run+"\nwpa-psk" {
		t.Errorf("Wi-Fi profile %s: %q", w.psk, got)
	}
	if g.MustRoot("sed -n 's/^psk=//p' "+pskFile) != w.passphrase {
		t.Error("the passphrase in the Wi-Fi keyfile is not the secret's value")
	}
	if got := g.MustRoot("nmcli -g 802-11-wireless-security.key-mgmt,802-1x.eap,802-1x.domain-suffix-match,802-1x.password-flags connection show paddock-" + w.eap); !strings.HasPrefix(got, "wpa-eap\npeap\ngate.test\n") {
		t.Errorf("EAP profile %s: %q", w.eap, got)
	}
	// Decision 105: NetworkManager refuses a PEAP or TTLS keyfile without identity=, so the agent writes a placeholder.
	if got := g.MustRoot("nmcli -g 802-1x.identity connection show paddock-" + w.eap); got != eapIdentityUnset {
		t.Errorf("EAP profile %s: 802-1x.identity %q, want %q", w.eap, got, eapIdentityUnset)
	}
	// NetworkManager 1.46 and 1.54 log a refused keyfile as "failure to load" (measured for Amendment 2026-12-17 e), not
	// as the plan's "failed to load"; both are matched, and so is the audit line of the refused load. The agent's
	// `nmcli connection reload` is the positive control: without its audit line the window proves nothing.
	journal := g.MustRoot("journalctl -u NetworkManager --since @" + strconv.FormatInt(since, 10) + " --no-pager -o cat")
	if !strings.Contains(journal, `op="connections-reload"`) {
		t.Errorf("NetworkManager's journal since the case started has no connections-reload audit line; the refused-keyfile check saw nothing")
	}
	for _, line := range strings.Split(journal, "\n") {
		if strings.Contains(line, keyfileDir+"/paddock-") && refusedLoad.MatchString(line) {
			t.Errorf("NetworkManager refused a Paddock keyfile since the case started: %s", line)
		}
	}
	caFile := caDir + "/net-" + w.caName + ".crt"
	pemLine := strings.Split(w.ca.CAPEM, "\n")[1]
	if !g.exists(caFile) || g.MustRoot("grep -cF "+shellQuote(pemLine)+" /etc/ssl/certs/ca-certificates.crt || true") == "0" {
		t.Errorf("CA %s is not trusted system-wide", w.caName)
	}

	for _, p := range []*wgProfile{w.p0, w.p25} {
		g.bring(t, p)
		if got := g.MustRoot("nmcli -g connection.type,ipv4.method connection show " + p.connection()); got != "wireguard\nmanual" {
			t.Errorf("%s: %q", p.connection(), got)
		}
		key := g.deviceKey(t, p)
		if running := g.runningKey(g.iface(p)); running != key {
			t.Errorf("%s: the interface runs key %s, the key file holds %s", p.Name, fingerprint(running), fingerprint(key))
		}
		if !strings.Contains(g.export(t, p), "PublicKey = "+key) {
			t.Errorf("%s: the export lacks the device's key", p.Name)
		}
	}
	if a, b := g.iface(w.p0), g.iface(w.p25); a == "" || a == b {
		t.Errorf("two profiles created back to back have interface names %q and %q", a, b)
	}
	g.requireHandmade(t, "after the profiles arrived")
	return w
}

// eapProfile is the body of the gate's WPA-EAP profile with the given domain suffix match.
func (g *netGate) eapProfile(w netWorld, domain string) map[string]any {
	return map[string]any{
		"name": w.eap, "device_group_id": g.Group, "ssid": w.eapSSID, "security": "wpa_eap", "autoconnect": false,
		"eap": map[string]any{"method": "peap", "ca_certificate_id": w.caID, "domain_suffix_match": domain},
	}
}

// netplanCopyName reports whether name, an entry of nmRunDir, belongs to the netplan copy of the connection uuid: both
// name forms of plan M22 decision 126, for every connection type.
func netplanCopyName(name, uuid string) bool {
	return name == "netplan-NM-"+uuid+".nmconnection" ||
		(strings.HasPrefix(name, "netplan-NM-"+uuid+"-") && strings.HasSuffix(name, ".nmconnection"))
}

// wireGuardCopyName reports whether name, an entry of nmRunDir, is the rendering of the netplan copy of a WireGuard
// connection with the interface name iface: netplan names a tunnel after its interface (plan M22 decision 127).
func wireGuardCopyName(name, iface string) bool {
	return iface != "" && name == "netplan-"+iface+".nmconnection"
}

// movedTo reports whether file, NetworkManager's FILENAME of the connection uuid, is a rendering of its netplan copy:
// a form of decision 126 or, for a WireGuard connection with the interface name iface, that of decision 127.
func movedTo(file, uuid, iface string) bool {
	name, ok := strings.CutPrefix(file, nmRunDir+"/")
	return ok && !strings.Contains(name, "/") && (wireGuardCopyName(name, iface) || netplanCopyName(name, uuid))
}

// copyLeft lists, one path per line, what is left on the VM of the netplan copy of the WireGuard connection uuid with
// the interface name iface (plan M22 decision 127): the YAML file, the interface-named rendering, every file below the
// netplan directory and NetworkManager's /run directory that names the UUID, and every entry of the /run directory
// whose content has the line uuid=<uuid>, so a rendering under a name nobody measured cannot pass as gone.
func (g *netGate) copyLeft(uuid, iface string) string {
	var left []string
	if yaml := netplanDir + "/90-NM-" + uuid + ".yaml"; g.exists(yaml) {
		left = append(left, yaml)
	}
	if run := nmRunDir + "/netplan-" + iface + ".nmconnection"; g.exists(run) {
		left = append(left, run)
	}
	for _, out := range []string{
		g.MustRoot("find " + netplanDir + " " + nmRunDir + " -name '*" + uuid + "*' 2>/dev/null || true"),
		g.MustRoot("grep -lsF " + shellQuote("uuid="+uuid) + " " + nmRunDir + "/* || true"),
	} {
		if out != "" {
			left = append(left, out)
		}
	}
	return strings.Join(left, "\n")
}

// keyCopies counts the files below the netplan directory and NetworkManager's /run directory that hold the device's
// private key of the profile, compared on the VM so that the key never reaches the test log; "no key" when the device
// has no key file.
func (g *netGate) keyCopies(p *wgProfile) string {
	return g.MustRoot("k=$(cat " + p.keyPath() + " 2>/dev/null); [ -n \"$k\" ] || { echo 'no key'; exit 0; }; " +
		"grep -rlsF -- \"$k\" " + netplanDir + " " + nmRunDir + " | wc -l")
}

// holdsKey reports, as yes, no or missing, whether file holds the device's private key of the profile, compared on
// the VM.
func (g *netGate) holdsKey(p *wgProfile, file string) string {
	return g.MustRoot(holdsKeyCommand(p.keyPath(), file))
}

// holdsKeyCommand is holdsKey's command: "missing" when file does not exist, because grep -s would report a file the
// agent's take-back just removed as one without the key (PDK-1474), otherwise "yes" or "no".
func holdsKeyCommand(keyPath, file string) string {
	return "[ -e " + shellQuote(file) + " ] || { echo missing; exit 0; }; k=$(cat " + keyPath + " 2>/dev/null); " +
		"[ -n \"$k\" ] && grep -qsF -- \"$k\" " + shellQuote(file) + " && echo yes || echo no"
}

// netplanCopy lists the files of the connection's netplan copy on the VM (decision 126).
func (g *netGate) netplanCopy(uuid string) []string {
	var out []string
	if yaml := netplanDir + "/90-NM-" + uuid + ".yaml"; g.exists(yaml) {
		out = append(out, yaml)
	}
	for _, name := range strings.Split(g.MustRoot("ls -1 "+nmRunDir+" 2>/dev/null || true"), "\n") {
		if netplanCopyName(name, uuid) {
			out = append(out, nmRunDir+"/"+name)
		}
	}
	return out
}

// connFile is NetworkManager's FILENAME of the connection, "" without one.
func (g *netGate) connFile(conn string) string {
	return g.MustRoot("nmcli -t -f NAME,FILENAME connection show | sed -n 's/^" + conn + ":\\(.*\\)$/\\1/p'")
}

// passwordRequest matches NetworkManager's journal lines of a connection that asks for its secrets; wlanDropped
// matches a Wi-Fi device leaving the activated state.
var (
	passwordRequest = regexp.MustCompile(`-> need-auth|asking for new secrets|no secrets`)
	wlanDropped     = regexp.MustCompile(`state change: activated -> `)
)

// wlanLines returns the lines of NetworkManager's journal that re matches and that name a Wi-Fi device (the simulated
// radios are wlan*) or the connection. The journal is matched here, not with grep on the VM, so that a pattern the
// shell or grep would misread cannot make the check see nothing.
func wlanLines(journal, conn string, re *regexp.Regexp) []string {
	var out []string
	for _, line := range strings.Split(journal, "\n") {
		if re.MatchString(line) && (strings.Contains(line, "device (wlan") || strings.Contains(line, conn)) {
			out = append(out, line)
		}
	}
	return out
}

// nmJournal is NetworkManager's journal on the VM since the VM time since.
func (g *netGate) nmJournal(since int64) string {
	return g.MustRoot("journalctl -u NetworkManager --since @" + strconv.FormatInt(since, 10) + " --no-pager -o cat")
}

// connState is the connection's GENERAL.STATE ("activated" when it is up, "" when it is not active).
func (g *netGate) connState(conn string) string {
	return g.MustRoot("nmcli -g GENERAL.STATE connection show " + shellQuote(conn) + " 2>/dev/null || true")
}

// identityQuery runs the agent's identity read of plan M22 decision 109 point 4 on the VM and returns its exit code
// and its standard output, byte for byte.
func (g *netGate) identityQuery(t *testing.T, uuid string) (int, string) {
	t.Helper()
	out := g.MustRoot("f=" + gwStateDir + "/identity.out; nmcli --escape no -g 802-1x.identity connection show uuid " + uuid +
		" >\"$f\" 2>/dev/null; e=$?; printf '%s ' \"$e\"; base64 -w0 <\"$f\"; rm -f \"$f\"")
	code, b64, _ := strings.Cut(out, " ")
	exit, err := strconv.Atoi(code)
	raw, derr := base64.StdEncoding.DecodeString(b64)
	if err != nil || derr != nil {
		t.Fatalf("%s: identity query: unreadable result %q", g.Name, out)
	}
	return exit, string(raw)
}

// eapAPScript starts the EAP case's simulated access point on the first of two mac80211_hwsim radios and prints its
// name. hostapd -B exits 1 without a word on standard error while NetworkManager still holds the radio, and can leave
// it in type managed (PDK-1465, a13f windows 15 and 17): the script waits until NetworkManager reports the radio
// unmanaged. It repeats the request every second because on Ubuntu 26.04 a single request stayed without effect for
// 30 s while the radio sat in disconnected (PDK-1469), and when the radio stays managed it prints NetworkManager's
// GENERAL view of the radio and its journal lines for it. It keeps hostapd's output in $dir/hostapd.log and starts hostapd up
// to three times until the radio is an access point that sends the SSID. When it gives up it prints the log on
// standard error. A missing iw or hostapd ends it at once with the tool's name: without iw the AP check fails three
// times as if hostapd never came up (PDK-1467).
const eapAPScript = `set -eu
for tool in iw hostapd; do
	command -v "$tool" >/dev/null || { echo "$tool is not installed: the AptInstall of the gate lacks it" >&2; exit 1; }
done
dir=$1
modprobe mac80211_hwsim radios=2 2>/dev/null || {
	DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -q "linux-modules-extra-$(uname -r)" >/dev/null
	modprobe mac80211_hwsim radios=2
}
for _ in $(seq 30); do
	[ "$(ls /sys/class/net | grep -c '^wlan')" -ge 2 ] && break
	sleep 1
done
ap=$(ls /sys/class/net | grep '^wlan' | sort | head -n1)
state=
for _ in $(seq 30); do
	nmcli device set "$ap" managed no || true
	state=$(nmcli -g GENERAL.STATE device show "$ap" 2>/dev/null || true)
	case $state in *unmanaged*) break ;; esac
	sleep 1
done
case $state in *unmanaged*) ;; *)
	echo "NetworkManager did not release $ap within 30 s of requests every second: GENERAL.STATE $state" >&2
	nmcli -f GENERAL device show "$ap" >&2 || true
	journalctl -u NetworkManager -n 300 --no-pager -o cat 2>/dev/null | grep -F "($ap)" >&2 || true
	exit 1 ;;
esac
{ echo "interface=$ap"; cat "$dir/hostapd.conf.in"; } >"$dir/hostapd.conf"
ssid=$(sed -n 's/^ssid=//p' "$dir/hostapd.conf.in")
log=$dir/hostapd.log
: >"$log"
for attempt in 1 2 3; do
	echo "--- hostapd attempt $attempt" >>"$log"
	if hostapd -B -P "$dir/hostapd.pid" "$dir/hostapd.conf" >>"$log" 2>&1; then
		for _ in $(seq 10); do
			info=$(iw dev "$ap" info 2>&1 || true)
			if printf '%s\n' "$info" | grep -qx '[[:space:]]*type AP' && printf '%s\n' "$info" | grep -qx "[[:space:]]*ssid $ssid"; then
				echo "$ap"
				exit 0
			fi
			sleep 1
		done
		printf 'iw dev %s info after attempt %s:\n%s\n' "$ap" "$attempt" "$info" >>"$log"
	fi
	if [ -f "$dir/hostapd.pid" ]; then
		kill "$(cat "$dir/hostapd.pid")" 2>/dev/null || true
		rm -f "$dir/hostapd.pid"
	fi
	sleep 2
done
echo "hostapd did not bring up $ap as access point $ssid in 3 attempts; $log:" >&2
cat "$log" >&2
exit 1
`

// eapConnectScript activates the EAP case's connection on the client radio ($1 client radio, $2 SSID, $3 connection,
// $4 password file). The SSID check of the case's setup lies minutes before the activation. A rescan that is still
// running when the activation starts makes wpa_supplicant postpone the connect scan, and NetworkManager's 25 s
// association timer then ran out with ssid-not-found on Ubuntu 26.04 (PDK-1469 round 2). So the script reads the
// client's LastScan, asks for a scan for the SSID, waits up to 60 s until LastScan changes (the scan finished),
// requires the SSID in the client's scan list, and, because a changed LastScan proves only that a scan finished and a
// queued rescan may start right after it, waits within the same 60 s until wpa_supplicant's interface reports
// Scanning false; then it activates at once. Without a finished scan, without the SSID or without an idle radio it
// prints eapNoScan, eapSSIDMissing or eapScanBusy and exits 97 without activating; otherwise nmcli's activation runs once, with its
// own exit code. The activation is never repeated: a second attempt would hide a failure (flake rule).
const eapConnectScript = `set -u
client=$1 ssid=$2 conn=$3 pass=$4
path=$(nmcli -g GENERAL.DBUS-PATH device show "$client" 2>/dev/null)
iface=org.freedesktop.NetworkManager.Device.Wireless
before=$(busctl get-property org.freedesktop.NetworkManager "$path" "$iface" LastScan 2>/dev/null)
if [ -z "$path" ] || [ -z "$before" ]; then
	echo "` + eapNoScan + ` $client: LastScan of NetworkManager's device ${path:-(no D-Bus path)} is unreadable"
	exit 97
fi
nmcli device wifi rescan ifname "$client" ssid "$ssid" >/dev/null 2>&1 || true
left=60
scanned=
while [ "$left" -gt 0 ]; do
	now=$(busctl get-property org.freedesktop.NetworkManager "$path" "$iface" LastScan 2>/dev/null)
	if [ -n "$now" ] && [ "$now" != "$before" ]; then
		scanned=1
		break
	fi
	left=$(expr "$left" - 1)
	sleep 1
done
if [ -z "$scanned" ]; then
	echo "` + eapNoScan + ` $client within 60 s of a scan request (LastScan still $before)"
	exit 97
fi
if ! nmcli -t -f SSID device wifi list ifname "$client" --rescan no 2>/dev/null | grep -qxF "$ssid"; then
	echo "` + eapSSIDMissing + ` $ssid on $client after a finished scan"
	exit 97
fi
wpath=$(busctl call fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 GetInterface s "$client" 2>/dev/null |
	sed -n 's/^o "\(.*\)"$/\1/p')
idle=
while true; do
	scanning=
	[ -n "$wpath" ] && scanning=$(busctl get-property fi.w1.wpa_supplicant1 "$wpath" fi.w1.wpa_supplicant1.Interface Scanning 2>/dev/null)
	if [ "$scanning" = "b false" ]; then
		idle=1
		break
	fi
	[ "$left" -gt 0 ] || break
	left=$(expr "$left" - 1)
	sleep 1
done
if [ -z "$idle" ]; then
	echo "` + eapScanBusy + ` $client within 60 s of the scan request: wpa_supplicant interface ${wpath:-unknown}, Scanning ${scanning:-unreadable}"
	exit 97
fi
exec nmcli --wait 90 connection up "$conn" passwd-file "$pass"
`

// eapScanBusy starts eapConnectScript's line for a client radio that wpa_supplicant still reports scanning.
const eapScanBusy = "paddock-gate: still scanning on"

// eapNoScan starts eapConnectScript's line for a client radio whose scan did not finish.
const eapNoScan = "paddock-gate: no finished scan on"

// eapSSIDMissing starts eapConnectScript's line for an SSID the client radio does not see.
const eapSSIDMissing = "paddock-gate: no scan entry for"

// renderingSecretLines matches the lines of a NetworkManager keyfile that carry a secret (the 802-1x passwords, a PSK,
// WEP keys, a PIN), which the EAP case's failure dump leaves out.
const renderingSecretLines = `^[a-z0-9-]*(password|psk|wep-key[0-9]|pin)[a-z0-9-]*=`

// eapFailureDiag is the command that shows, for an EAP activation that found no access point, why (PDK-1469): the
// regulatory domain, the radios, whether hostapd runs, the client's scan entries with frequency and age, the client's
// scan list, NetworkManager's and wpa_supplicant's whole journals since the VM time since with sub-second times (the
// Config: lines and the order of scan and association events count, PDK-1469 round 2), and the connection's rendering
// file without its secret lines.
func eapFailureDiag(client, rendering string, since int64) string {
	at := strconv.FormatInt(since, 10)
	c := shellQuote(client)
	return "iw reg get; iw dev; echo \"hostapd: $(pgrep -x hostapd || echo not running)\"; " +
		"echo " + shellQuote("scan entries of "+client+":") + "; iw dev " + c + " scan dump | grep -E '^BSS |freq:|SSID:|last seen'; " +
		"nmcli -f SSID,BSSID,CHAN,SECURITY device wifi list ifname " + c + " --rescan no; " +
		"echo 'NetworkManager:'; journalctl -u NetworkManager --since @" + at + " --no-pager -o short-precise; " +
		"echo 'wpa_supplicant:'; journalctl -u wpa_supplicant --since @" + at + " --no-pager -o short-precise; " +
		"echo " + shellQuote("rendering "+rendering+" without secret lines:") + "; grep -vE " + shellQuote(renderingSecretLines) + " " +
		shellQuote(rendering)
}

// eapIdentity is the case "EAP identity is the user's" of Amendment 2026-12-17 f (decisions 108 to 110), in the order
// of 2026-12-18. Paddock's keyfile says method=auto and the simulated access point serves no DHCP and no router
// advertisement, so the connection can only be brought up from the user's netplan copy with its link-local settings:
// the case connects before the take-back, requires the connection to stay up through it and never brings it up again
// after step (ii). The amendment's unverified points are stop conditions (§11): reported to the architect, never
// relaxed here. The profile is deleted in step (vi) and created again for the later cases.
func (g *netGate) eapIdentity(t *testing.T, w *netWorld) {
	dir := gwStateDir + "/eap"
	g.MustRoot("install -d -m 0700 " + dir)
	g.MustRootIn([]byte(w.ca.CAPEM), "cat >"+dir+"/ca.pem")
	g.MustRootIn([]byte(w.ca.ServerPEM), "cat >"+dir+"/server.pem")
	g.MustRootIn([]byte(w.ca.ServerKeyPEM), "umask 077 && cat >"+dir+"/server.key")
	userPass := unique() + unique()
	g.MustRootIn([]byte("* PEAP\n\"gate-user\" MSCHAPV2 \""+userPass+"\" [2]\n"), "umask 077 && cat >"+dir+"/eap_user")
	// nmcli's own secret agent asks for the prefilled identity as well as the password and cancels the request when the
	// file lacks either (fact 10, plan M22 decision 130). The file's identity is one hostapd does not know, so the
	// activation succeeds only when NetworkManager authenticates with the identity of the netplan copy.
	g.MustRootIn([]byte("802-1x.identity:not-the-user\n802-1x.password:"+userPass+"\n"), "umask 077 && cat >"+dir+"/eap.pass")
	conf := "driver=nl80211\nssid=" + w.eapSSID + "\nhw_mode=g\nchannel=1\nieee8021x=1\neap_server=1\n" +
		"eap_user_file=" + dir + "/eap_user\nca_cert=" + dir + "/ca.pem\nserver_cert=" + dir + "/server.pem\n" +
		"private_key=" + dir + "/server.key\nwpa=2\nwpa_key_mgmt=WPA-EAP\nrsn_pairwise=CCMP\n"
	g.MustRootIn([]byte(conf), "cat >"+dir+"/hostapd.conf.in")
	ap := g.MustRootIn([]byte(eapAPScript), "bash -s -- "+dir)
	t.Logf("%s: access point on %s", g.Name, ap)
	conn := "paddock-" + w.eap
	keyfile := keyfileDir + "/" + conn + ".nmconnection"
	uuid := g.MustRoot("nmcli -g connection.uuid connection show " + conn)
	netplanFile := netplanDir + "/90-NM-" + uuid + ".yaml"
	// The clean-up of a stopped case: the later cases need a running agent and no access point. No netplan copy is
	// removed by hand: taking it back is the agent's job.
	restore := "nmcli connection down " + conn + " >/dev/null 2>&1; " +
		"if [ -f " + dir + "/hostapd.pid ]; then kill \"$(cat " + dir + "/hostapd.pid)\" 2>/dev/null; rm -f " + dir + "/hostapd.pid; fi; " +
		"systemctl start paddock-supervisor"
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := g.SSH(context.Background(), nil, "sudo sh -c "+shellQuote("iw dev "+ap+" info; cat "+dir+"/hostapd.log"))
			t.Logf("%s: access point %s and hostapd's log at the failure:\n%s", g.Name, ap, out)
		}
		if out, err := g.SSH(context.Background(), nil, "sudo sh -c "+shellQuote(restore)); err != nil {
			t.Errorf("%s: clean-up of the EAP case: %v: %s", g.Name, err, out)
		}
	})
	Until(t, g.Name+": SSID "+w.eapSSID+" visible", 2*time.Minute, 5*time.Second, nil, func() bool {
		return strings.Contains(g.MustRoot("nmcli device wifi rescan >/dev/null 2>&1; nmcli -t -f SSID device wifi list 2>/dev/null || true"), w.eapSSID)
	})

	// Still connected: activated now, and no Wi-Fi device left the activated state since the given time (a drop
	// followed by a new activation would otherwise pass).
	stayedUp := func(since int64) (bool, []string) {
		dropped := wlanLines(g.nmJournal(since), conn, wlanDropped)
		return g.connState(conn) == "activated" && len(dropped) == 0, dropped
	}
	askedAgain := func(since int64) []string { return wlanLines(g.nmJournal(since), conn, passwordRequest) }
	caseAt := g.vmNow(t)
	keyfileHas := func(line string) bool { return g.MustRoot("grep -cxF "+shellQuote(line)+" "+keyfile+" || true") == "1" }
	// A network drift of the profiles case still in the agent's spool would otherwise count as this case's.
	g.auditBarrier(t)
	drift := len(g.networkDrift())

	// Stop condition (1a), its control: a stop and start of the supervisor alone sends no network drift.
	g.Must("sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd")
	g.Must("sudo systemctl start paddock-supervisor")
	WaitLogged(t, "two drift passes of 30 s after the supervisor's restart", 75*time.Second)
	g.auditBarrier(t)
	if n := len(g.networkDrift()) - drift; n != 0 {
		t.Fatalf("stop condition (1a): a stop and start of the supervisor alone sent %d config.drift_corrected for network; "+
			"report to the architect", n)
	}

	// (i) The user's edit with the agent stopped, so that no pass falls between the edit and the connection. The
	// link-local settings are part of the same edit (Amendment 2026-12-17 e, gate case 2 step (i)).
	g.Must("sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd")
	g.MustRoot("nmcli connection modify " + conn + " 802-1x.identity gate-user ipv4.method link-local ipv6.method link-local")
	file := g.connFile(conn)
	t.Logf("%s: after the user's edit %s runs from %s; netplan copy %v", g.Name, conn, file, g.netplanCopy(uuid))
	if !g.exists(netplanFile) || !strings.HasPrefix(file, nmRunDir+"/") || !netplanCopyName(strings.TrimPrefix(file, nmRunDir+"/"), uuid) {
		t.Fatalf("stop condition (3): the edit did not move %s to NetworkManager's netplan copy of decision 126 "+
			"(%s exists: %v, FILENAME %q); report to the architect", conn, netplanFile, g.exists(netplanFile), file)
	}
	// (ii) Connect from the netplan copy with another identity and the password in the file, then start the agent.
	client := g.MustRoot("ls /sys/class/net | grep '^wlan' | grep -vxF " + shellQuote(ap) + " | sort | head -n1")
	if client == "" {
		t.Fatalf("harness failure, not a product stop condition: no client radio next to the access point %s", ap)
	}
	// Debug output only feeds the failure dump, so a refusal must not fail the case.
	if out, err := g.SSH(t.Context(), nil, "sudo sh -c "+shellQuote(wpaDebugLevel("debug"))); err != nil {
		t.Logf("%s: wpa_supplicant's debug level stays unchanged: %v: %s", g.Name, err, out)
	} else {
		t.Cleanup(func() {
			if out, err := g.SSH(context.Background(), nil, "sudo sh -c "+shellQuote(wpaDebugLevel("info"))); err != nil {
				t.Errorf("%s: wpa_supplicant's debug level back to info: %v: %s", g.Name, err, out)
			}
		})
	}
	upAt := g.vmNow(t)
	if out, err := g.SSH(t.Context(), []byte(eapConnectScript), "sudo bash -s -- "+shellQuote(client)+" "+shellQuote(w.eapSSID)+" "+
		shellQuote(conn)+" "+shellQuote(dir+"/eap.pass")); err != nil {
		diag := func() string {
			d, _ := g.SSH(context.Background(), nil, "sudo sh -c "+shellQuote(eapFailureDiag(client, file, upAt)))
			return d
		}
		if strings.Contains(out, eapNoScan) {
			t.Fatalf("harness failure, not a product stop condition: no scan of client radio %s finished before the activation; "+
				"the activation was not attempted: %v: %s\n%s", client, err, out, diag())
		}
		if strings.Contains(out, eapScanBusy) {
			t.Fatalf("harness failure, not a product stop condition: wpa_supplicant does not report client radio %s idle 60 s after "+
				"the scan request (still scanning or interface unknown); the activation was not attempted: %v: %s\n%s", client, err, out, diag())
		}
		if strings.Contains(out, eapSSIDMissing) {
			t.Fatalf("harness failure, not a product stop condition: client radio %s does not see %s after a finished scan before "+
				"the activation; the activation was not attempted: %v: %s\n%s", client, w.eapSSID, err, out, diag())
		}
		states := g.MustRoot("journalctl -u NetworkManager --since @" + strconv.FormatInt(upAt, 10) +
			" --no-pager -o cat | grep -E 'state change: .* -> failed|supplicant|ip-config' | tail -n 40 || true")
		if activationSSIDNotFound(states, conn) {
			label := "client radio found no BSS for the SSID"
			if dump, derr := g.SSH(context.Background(), nil, "sudo iw dev "+shellQuote(client)+" scan dump"); derr == nil && scanDumpHasSSID(dump, w.eapSSID) {
				label = "association did not start within NM's timeout (BSS visible)"
			}
			t.Fatalf("harness failure, not a product stop condition: %s; authentication never attempted: %s: %v: %s\n%s\n%s",
				label, conn, err, out, states, diag())
		}
		if activationIPFailure(states, conn) {
			t.Fatalf("harness failure, not a product stop condition: %s authenticated but its IP configuration failed: %v: %s\n%s",
				conn, err, out, states)
		}
		t.Fatalf("stop condition (1a): %s does not come up from the netplan copy with not-the-user and the password in the file; "+
			"report to the architect: %v: %s\n%s", conn, err, out, states)
	}
	// Positive control of the password check: the activation with passwd-file goes through need-auth, so a check that
	// finds nothing here could not see a request after the take-back either.
	if len(askedAgain(upAt)) == 0 {
		t.Fatalf("harness failure: NetworkManager's journal since the activation of %s has no secrets request; the password check "+
			"would see nothing", conn)
	}
	if got := g.MustRoot("nmcli -g 802-1x.identity connection show " + conn); got != "gate-user" {
		t.Fatalf("%s: 802-1x.identity %q after the activation with not-the-user in the file, want the copy's gate-user", conn, got)
	}
	startAt := g.vmNow(t)
	g.Must("sudo systemctl start paddock-supervisor")

	// (iii) The take-back while connected.
	Until(t, g.Name+": "+conn+" taken back within two drift passes after the agent's start", 2*time.Minute, 5*time.Second, nil, func() bool {
		return g.connFile(conn) == keyfile && !g.exists(netplanFile)
	})
	if up, dropped := stayedUp(startAt); !up {
		t.Fatalf("stop condition (1): %s dropped with the take-back (state %q); report to the architect:\n%s", conn, g.connState(conn),
			strings.Join(dropped, "\n"))
	}
	if asked := askedAgain(startAt); len(asked) != 0 {
		t.Fatalf("stop condition (1): NetworkManager asked for the password of %s again after the take-back; report to the architect:\n%s",
			conn, strings.Join(asked, "\n"))
	}
	if left := g.netplanCopy(uuid); len(left) != 0 {
		t.Fatalf("stop condition (3): the netplan copy of %s is still there or came back after the reload: %v; report to the architect", conn, left)
	}
	if got := g.MustRoot("nmcli -g 802-1x.identity connection show " + conn); got != "gate-user" {
		t.Errorf("%s: 802-1x.identity %q after the take-back, want the user's gate-user", conn, got)
	}
	// Stop condition (2): the agent's exact query prints the identity and a newline, and exits 10 for an unknown UUID.
	if exit, out := g.identityQuery(t, uuid); exit != 0 || out != "gate-user\n" {
		t.Fatalf("stop condition (2): the identity query for %s exits %d and prints %q, want 0 and \"gate-user\\n\"; report to the architect",
			conn, exit, out)
	}
	if exit, _ := g.identityQuery(t, "00000000-0000-4000-8000-000000000000"); exit != 10 {
		t.Fatalf("stop condition (2): the identity query for an unknown UUID exits %d, want 10; report to the architect", exit)
	}
	ipv4Auto := g.MustRoot("sed -n '/^\\[ipv4\\]/,/^\\[/p' " + keyfile + " | grep -cx method=auto || true")
	if !keyfileHas("identity=gate-user") || ipv4Auto != "1" {
		t.Errorf("Paddock's keyfile %s lacks identity=gate-user or method=auto in [ipv4]:\n%s", keyfile,
			g.MustRoot("grep -v '^psk=\\|^password=' "+keyfile+" || true"))
	}
	g.auditBarrier(t)
	if n := len(g.networkDrift()) - drift; n != 1 {
		t.Errorf("%d config.drift_corrected for network since the user's edit, want exactly one", n)
	}

	// (iv) A second edit while connected and with the agent running.
	drift = len(g.networkDrift())
	editAt := g.vmNow(t)
	g.MustRoot("nmcli connection modify " + conn + " connection.autoconnect yes")
	t.Logf("%s: after the second edit %s runs from %s; netplan copy %v", g.Name, conn, g.connFile(conn), g.netplanCopy(uuid))
	WaitLogged(t, "two drift passes of 30 s after the second edit", 75*time.Second)
	if up, dropped := stayedUp(editAt); !up {
		t.Fatalf("stop condition (1): %s dropped with the second take-back (state %q); report to the architect:\n%s", conn,
			g.connState(conn), strings.Join(dropped, "\n"))
	}
	if asked := askedAgain(editAt); len(asked) != 0 {
		t.Fatalf("stop condition (1): NetworkManager asked for the password of %s again after the second take-back; report to the architect:\n%s",
			conn, strings.Join(asked, "\n"))
	}
	if file := g.connFile(conn); file != keyfile || len(g.netplanCopy(uuid)) != 0 {
		t.Errorf("%s not taken back after the second edit: FILENAME %q, netplan copy %v", conn, file, g.netplanCopy(uuid))
	}
	if !keyfileHas("identity=gate-user") || !keyfileHas("autoconnect=false") {
		t.Errorf("Paddock's keyfile %s after the second edit lacks identity=gate-user or autoconnect=false", keyfile)
	}
	g.auditBarrier(t)
	if n := len(g.networkDrift()) - drift; n != 1 {
		t.Errorf("%d config.drift_corrected for network after the second edit, want exactly one", n)
	}
	drift = len(g.networkDrift())
	WaitLogged(t, "two further drift passes of 30 s", 75*time.Second)
	g.auditBarrier(t)
	if n := len(g.networkDrift()) - drift; n != 0 {
		t.Errorf("%d config.drift_corrected for network in two passes after the take-back, want none", n)
	}

	// (v) The administrator changes the domain suffix match; the user's identity stays.
	path := "/api/v1/network/wifi-profiles/" + w.eapID
	domain := g.run + ".gate.test"
	g.s.StepUp(t)
	g.s.Call(t, http.MethodPut, path, g.eapProfile(*w, domain), http.StatusOK)
	Until(t, g.Name+": the new domain suffix match in "+keyfile, 6*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		return keyfileHas("domain-suffix-match=" + domain)
	})
	if !keyfileHas("identity=gate-user") {
		t.Errorf("Paddock's keyfile %s lost the user's identity with the profile change", keyfile)
	}

	// (vi) The profile is deleted: no connection and no netplan copy are left.
	g.remove(t, path)
	Until(t, g.Name+": "+conn+" deleted", 6*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		return g.MustRoot("nmcli connection show "+conn+" >/dev/null 2>&1; echo $?") == "10"
	})
	if left := g.netplanCopy(uuid); len(left) != 0 {
		t.Errorf("the deleted profile left its netplan copy: %v", left)
	}
	// Decision 109 point 5: the user's identity is never in the agent's log.
	// The journal of a case that stopped and started the supervisor is never empty; empty means it was not read.
	agentLog := g.MustRoot("journalctl -u paddock-supervisor --since @" + strconv.FormatInt(caseAt, 10) + " --no-pager -o cat")
	if strings.TrimSpace(agentLog) == "" {
		t.Errorf("the agent's journal since the case started is empty; the identity check saw nothing")
	}
	if n := strings.Count(agentLog, "gate-user"); n != 0 {
		t.Errorf("the agent's journal names the user's identity %d times since the case started", n)
	}

	// The later cases (the removal) expect the profile; it comes back under its name with a new connection UUID.
	w.eapID = g.create(t, "/api/v1/network/wifi-profiles", g.eapProfile(*w, "gate.test"))
	Until(t, g.Name+": "+keyfile+" again", 6*time.Minute, 5*time.Second, g.checkinTick(), func() bool { return g.exists(keyfile) })
}

// vpnTakeBack is the case "a moved VPN connection is taken back" of Amendment 2026-12-17 f (decision 110), on every
// VM: an edit of an active WireGuard connection through NetworkManager is taken back within two drift passes, the
// tunnel is up again with the key the server lists, no file of the netplan copy is left (by name or by content) and
// no file below the netplan directory and NetworkManager's /run directory holds the device's private key. The edit is
// made with the agent stopped, so that no pass takes it back before the copy's names are logged (decision 127).
func (g *netGate) vpnTakeBack(t *testing.T, p *wgProfile) {
	if !g.active(p) {
		t.Fatalf("%s: the tunnel of %s is not up before the edit", g.Name, p.Name)
	}
	conn := p.connection()
	uuid := g.MustRoot("nmcli -g connection.uuid connection show " + conn)
	yaml := netplanDir + "/90-NM-" + uuid + ".yaml"
	iface := g.iface(p)
	run := nmRunDir + "/netplan-" + iface + ".nmconnection"
	t.Cleanup(func() {
		if out, err := g.SSH(context.Background(), nil, "sudo systemctl start paddock-supervisor"); err != nil {
			t.Errorf("%s: starting the supervisor again: %v: %s", g.Name, err, out)
		}
	})
	g.Must("sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd")
	g.MustRoot("nmcli connection modify " + conn + " ipv4.dns 192.0.2.53")
	file := g.connFile(conn)
	measured := fmt.Sprintf("MEASURED (decision 127): on %s the edit of the WireGuard connection %s left FILENAME %s; YAML %s exists: %v; "+
		"private key in the YAML: %s, in the rendering %s: %s; the edit deleted Paddock's keyfile: %v", g.Name, conn, file, yaml,
		g.exists(yaml), g.holdsKey(p, yaml), file, g.holdsKey(p, file), !g.exists(p.keyfile()))
	gone := "not checked"
	defer func() { t.Logf("%s; the rendering gone after the take-back: %s", measured, gone) }()
	if !g.exists(yaml) || !movedTo(file, uuid, iface) {
		t.Fatalf("stop condition (3): the edit did not move %s to NetworkManager's netplan copy of decisions 126 and 127 "+
			"(%s exists: %v, FILENAME %q); report to the architect", conn, yaml, g.exists(yaml), file)
	}
	g.Must("sudo systemctl start paddock-supervisor")
	Until(t, g.Name+": "+conn+" taken back within two drift passes", 2*time.Minute, 5*time.Second, nil, func() bool {
		return g.connFile(conn) == p.keyfile() && g.copyLeft(uuid, iface) == ""
	})
	gone = strconv.FormatBool(!g.exists(run))
	if n := g.keyCopies(p); n != "0" {
		t.Errorf("%s: files below %s and %s holding the device's private key after the take-back: %s", g.Name, netplanDir, nmRunDir, n)
	}
	Until(t, g.Name+": the tunnel of "+p.Name+" activated after the take-back", time.Minute, 3*time.Second, nil, func() bool {
		return g.connState(conn) == "activated"
	})
	if g.MustRoot("grep -c 192.0.2.53 "+p.keyfile()+" || true") != "0" {
		t.Errorf("Paddock's keyfile %s carries the user's edit", p.keyfile())
	}
	if peer := g.peer(t, p); peer.PublicKey == nil || g.runningKey(g.iface(p)) != *peer.PublicKey {
		t.Errorf("%s: the interface does not run the key the server lists", p.Name)
	}
}

// refusedLoad matches NetworkManager's journal lines of a keyfile it refused to load.
var refusedLoad = regexp.MustCompile(`fail(ure|ed) to load|op="connections-load".*result="fail"`)

// activationIPFailure reports whether NetworkManager's device state lines show an activation that failed at or after
// the IP configuration (authentication passed), as opposed to one that failed while authenticating.
//
// Only lines of a Wi-Fi device (the simulated radios are wlan*) or naming the connection count, so an IP failure of
// another interface (WireGuard, say) cannot relabel an authentication failure.
func activationIPFailure(states, conn string) bool {
	for _, line := range strings.Split(states, "\n") {
		if !strings.Contains(line, "-> failed") || (!strings.Contains(line, "device (wlan") && !strings.Contains(line, conn)) {
			continue
		}
		if strings.Contains(line, "state change: ip-config -> failed") || strings.Contains(line, "state change: ip-check -> failed") ||
			strings.Contains(line, "reason 'ip-config-unavailable'") {
			return true
		}
	}
	return false
}

// scanDumpHasSSID reports whether the output of `iw dev <radio> scan dump` holds a BSS with the SSID ssid: an
// ssid-not-found with the BSS in the kernel's scan results means the association did not start in time, not that the
// access point was missing (PDK-1469 round 2).
func scanDumpHasSSID(dump, ssid string) bool {
	for _, line := range strings.Split(dump, "\n") {
		if strings.TrimSpace(line) == "SSID: "+ssid {
			return true
		}
	}
	return false
}

// wpaDebugLevel is the command that sets wpa_supplicant's debug level over D-Bus. The EAP case runs with debug, so its
// failure dump shows the scan and association steps; debug leaves keys out of the log as long as DebugShowKeys stays
// off, which the gate never changes.
func wpaDebugLevel(level string) string {
	return "busctl set-property fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 DebugLevel s " + shellQuote(level)
}

// activationSSIDNotFound reports whether NetworkManager's device state lines show an activation that failed because
// the client radio found no access point for the SSID before any authentication (PDK-1469): a Wi-Fi device or the
// connection failed with reason ssid-not-found, and no supplicant line of a Wi-Fi device reached authenticating,
// associating or a later state. Like activationIPFailure it reads only lines of a Wi-Fi device or naming the connection.
func activationSSIDNotFound(states, conn string) bool {
	notFound := false
	for _, line := range strings.Split(states, "\n") {
		if !strings.Contains(line, "device (wlan") && !strings.Contains(line, conn) {
			continue
		}
		if strings.Contains(line, "-> failed") && strings.Contains(line, "reason 'ssid-not-found'") {
			notFound = true
		}
		if _, to, ok := strings.Cut(line, "supplicant interface state: "); ok {
			_, next, _ := strings.Cut(to, " -> ")
			switch strings.TrimSpace(next) {
			case "authenticating", "associating", "associated", "4way_handshake", "group_handshake", "completed":
				return false
			}
		}
	}
	return notFound
}

// rotateUp requests a new key for the device while the profile's tunnel is up (plan M22 decision 99): without
// immediate the running interface takes it with no action on the VM; with immediate the connection is removed with the
// first bundle and returns by autoconnect with the second (decision 132). Either way the connection keeps its name,
// interface name, UUID and autoconnect. With ping, a ping sent from the VM after the gateway's sync answers within 90 s;
// without (keepalive 25, no traffic), the keepalive alone handshakes within 60 s. Either way the gateway's handshake
// with the new key is newer than the sync.
func (g *netGate) rotateUp(t *testing.T, p *wgProfile, immediate, ping bool) {
	if !g.active(p) || !g.pings(p) {
		t.Fatalf("%s: the tunnel of %s does not work before the rotation", g.Name, p.Name)
	}
	before, err := readRotationBefore(g.MustRoot, p.connection())
	if err != nil {
		t.Fatalf("%s: %s before the rotation: %v", g.Name, p.Name, err)
	}
	iface, old := before.iface, before.old
	g.s.StepUp(t)
	g.s.Call(t, http.MethodPost, p.path()+"/peers/"+g.ID+"/rotate-key", map[string]any{"immediate": immediate}, http.StatusOK)
	var fresh string
	Until(t, g.Name+": new key file of "+p.Name, 8*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		fresh = g.deviceKey(t, p)
		return fresh != "" && fresh != old
	})
	if immediate {
		// Only check-ins while waiting: an action on the VM would hide a connection that does not return by itself
		// (decision 132, G4).
		missing := false
		Until(t, g.Name+": "+p.connection()+" returns and "+iface+" runs the new key (decision 132)", immediateReturnLimit, 5*time.Second,
			g.checkinTick(), func() bool {
				running := g.runningKey(iface)
				missing = missing || running == ""
				return running == fresh
			})
		t.Logf("%s: %s seen missing while the connection returned: %t", g.Name, iface, missing)
	} else {
		// Stop condition of decision 99: connection up does not take over the new key.
		Until(t, g.Name+": "+iface+" runs the new key (stop condition of decision 99 when it does not)", time.Minute, 3*time.Second, nil,
			func() bool { return g.runningKey(iface) == fresh })
	}
	for _, failure := range rotationReturnFailures(g.MustRoot, before, p.connection(), fresh, immediate) {
		t.Errorf("%s: %s: %s", g.Name, p.Name, failure)
	}
	g.waitPeerKey(t, p, fresh)
	synced := g.sync(t, p)
	if strings.Contains(g.export(t, p), old) {
		t.Errorf("%s: the old key is still in the export", p.Name)
	}
	limit := 60 * time.Second
	if ping {
		g.waitPing(t, p, 90*time.Second)
		limit = 10 * time.Second
	}
	Until(t, g.Name+": gateway handshake with the new key of "+p.Name, limit, 3*time.Second, nil, func() bool {
		return g.handshake(p, fresh) >= synced
	})
}

// probeReapply answers once whether `nmcli device reapply` alone takes over a new private key (plan M22 decision 99,
// probe for the result document; not a pass criterion). The agent is stopped meanwhile and the keyfile restored, so
// nothing of it reaches Paddock.
func (g *netGate) probeReapply(t *testing.T, p *wgProfile) {
	iface := g.iface(p)
	original := g.MustRoot("cat " + p.keyfile())
	g.Must("sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd")
	t.Cleanup(func() {
		g.MustRootIn([]byte(original+"\n"), "cat >"+p.keyfile()+" && nmcli connection reload && nmcli --wait 30 connection up "+p.connection()+" >/dev/null")
		g.Must("sudo systemctl start paddock-supervisor")
	})
	private, public := wgKeyPair(t)
	out, err := g.SSH(t.Context(), []byte(private), "k=$(cat) && sudo sed -i \"s|^private-key=.*|private-key=$k|\" "+p.keyfile()+
		" && sudo nmcli connection reload && sudo nmcli device reapply "+iface)
	took := err == nil && g.runningKey(iface) == public
	t.Logf("PROBE (plan M22 decision 99, for the result document): on %s `nmcli device reapply %s` took over the new private key: %v (reapply: %v %s)",
		g.Name, iface, took, err, strings.TrimSpace(out))
}

// destroyBlocks requests a Destroy, which waits for a second administrator and is never issued, and cancels it: the
// device leaves the export within a minute and returns after the cancellation (plan M22 decision 58). A Lock would do
// the same, but it is approved at once and reaches the issuer within seconds, so a cancellation "before issuance"
// would race a real Lock of the VM.
func (g *netGate) destroyBlocks(t *testing.T, p *wgProfile) {
	host := g.Must("hostname")
	before := g.deviceKey(t, p)
	if !strings.Contains(g.export(t, p), g.ID) {
		t.Fatalf("%s: the device is not in the export before the request", p.Name)
	}
	g.s.StepUp(t)
	req := g.s.ID(t, g.s.Call(t, http.MethodPost, "/api/v1/devices/"+g.ID+"/destroy", map[string]any{
		"confirm_hostname": host, "reason": "network gate " + g.run,
	}, http.StatusCreated))
	cancelled := false
	t.Cleanup(func() {
		if !cancelled {
			g.s.StepUp(t)
			g.s.cleanupCall(t, http.MethodPost, "/api/v1/revocation-requests/"+req+"/cancel", http.StatusOK, http.StatusConflict)
		}
	})
	Until(t, g.Name+": out of the export after the Destroy request", time.Minute, 5*time.Second, nil, func() bool {
		return !strings.Contains(g.export(t, p), g.ID)
	})
	if r := g.peer(t, p); r.Status != "lock_requested" {
		t.Errorf("peer status %q during the request, want lock_requested", r.Status)
	}
	g.sync(t, p)
	if peers := g.MustRoot("ip netns exec " + gwNS + " wg show " + p.gwIface + " peers"); strings.Contains(peers, before) {
		t.Errorf("the gateway kept the device's key after syncing during the request")
	}
	if g.pings(p) {
		t.Errorf("a ping through %s answered while the request blocks the device", p.connection())
	}
	g.s.StepUp(t)
	g.s.Call(t, http.MethodPost, "/api/v1/revocation-requests/"+req+"/cancel", map[string]any{"confirm_hostname": host}, http.StatusOK)
	cancelled = true
	Until(t, g.Name+": back in the export after the cancellation", time.Minute, 5*time.Second, nil, func() bool {
		return strings.Contains(g.export(t, p), g.ID)
	})
	// A compile between request and cancellation removes the profile from the device; it then returns with a new key.
	g.waitKeyfile(t, p)
	key := g.deviceKey(t, p)
	g.waitPeerKey(t, p, key)
	synced := g.sync(t, p)
	g.waitPing(t, p, 90*time.Second)
	if hs := g.handshake(p, key); hs < synced {
		t.Errorf("gateway handshake at %d, before the sync after the cancellation at %d", hs, synced)
	}
}

// revoke revokes the device's peer: keyfile, key file and interface leave the device, the device leaves the export.
func (g *netGate) revoke(t *testing.T, p *wgProfile) {
	iface := g.iface(p)
	g.s.StepUp(t)
	g.s.Call(t, http.MethodPost, p.path()+"/peers/"+g.ID+"/revoke", map[string]any{"reason": "network gate " + g.run}, http.StatusOK)
	if strings.Contains(g.export(t, p), g.ID) {
		t.Errorf("%s: the revoked device is still in the export", p.Name)
	}
	Until(t, g.Name+": "+p.Name+" removed from the device", 8*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		return !g.exists(p.keyfile()) && !g.exists(p.keyPath()) && !g.exists("/sys/class/net/"+iface)
	})
	if r := g.peer(t, p); r.Status != "revoked" {
		t.Errorf("peer status %q after the revocation, want revoked", r.Status)
	}
	g.requireHandmade(t, "after the revocation")
}

// serverDown makes the stack unreachable while a tunnel of its own profile works: the guard takes the tunnel down
// after three failed check-ins, its probe fails, and it brings the tunnel up again with its autoconnect — routed
// through the interface, passing traffic, with a handshake after the probe; nothing is reported.
func (g *netGate) serverDown(t *testing.T) {
	p := g.wireguard(t, wgOptions{autoconnect: true})
	g.bring(t, p)
	iface := g.iface(p)
	_, before := g.guard(t, p)
	seen := g.eventIDs("device.network_profile_disabled")
	blockStack(g.Device, true)
	t.Cleanup(func() { blockStack(g.Device, false) })
	var failed *time.Time
	Until(t, g.Name+": a new failed probe of the guard", 15*time.Minute, 10*time.Second, g.checkinTick(), func() bool {
		_, failed = g.guard(t, p)
		return failed != nil && (before == nil || failed.After(*before))
	})
	Until(t, g.Name+": "+p.connection()+" up again after the failed probe", 2*time.Minute, 5*time.Second, nil, func() bool { return g.active(p) })
	if got := g.MustRoot("nmcli -g connection.autoconnect connection show " + p.connection()); got != "yes" {
		t.Errorf("autoconnect %q after the failed probe, want yes", got)
	}
	if series, _ := g.guard(t, p); series != nil {
		t.Errorf("a guard series for %s after a failed probe: %+v", p.Name, *series)
	}
	g.waitPing(t, p, 90*time.Second)
	if hs := g.handshake(p, g.deviceKey(t, p)); hs < failed.Unix() {
		t.Errorf("gateway handshake at %d, before the failed probe at %d", hs, failed.Unix())
	}
	if dev := g.routeDev(p.target()); dev != iface {
		t.Errorf("%s routed via %q after the failed probe, want %s", p.target(), dev, iface)
	}
	blockStack(g.Device, false)
	g.waitContact(t, time.Now())
	g.auditBarrier(t)
	if ev := g.newEvents("device.network_profile_disabled", seen, nil); len(ev) != 0 {
		t.Errorf("network.profile_disabled reported for an unreachable server: %v", ev[0].Params)
	}
	g.requireHandmade(t, "after the outage")
}

// vmNow is the VM's clock in Unix seconds: the guard's times are the VM's.
func (g *netGate) vmNow(t *testing.T) int64 {
	t.Helper()
	n, err := strconv.ParseInt(g.Must("date +%s"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// waitDisabled waits for the device's new network.profile_disabled of p and returns the guard's series.
func (g *netGate) waitDisabled(t *testing.T, p *wgProfile, seen []string) *guardSeries {
	t.Helper()
	ev := g.waitNewEvent(t, "device.network_profile_disabled", seen, 20*time.Minute, func(params map[string]any) bool {
		return params["profile_id"] == p.ID
	})
	if ev["reason"] != "server_unreachable" || fmt.Sprint(ev["hold_seconds"]) != "300" {
		t.Errorf("network.profile_disabled %v, want reason server_unreachable, hold_seconds 300", ev)
	}
	series, _ := g.guard(t, p)
	if series == nil || series.HoldUntil == nil || series.HoldStartedAt == nil {
		t.Fatalf("%s: no running hold for %s after profile_disabled: %+v", g.Name, p.Name, series)
	}
	if d := series.HoldUntil.Sub(*series.HoldStartedAt); d != 300*time.Second {
		t.Errorf("first hold of %s, want 300 s", d)
	}
	return series
}

// watchHold polls until the hold's end that NetworkManager neither brings the held connection up nor moves its
// activation time past the hold's start (stop conditions of decision 101).
func (g *netGate) watchHold(t *testing.T, p *wgProfile, series *guardSeries) {
	t.Helper()
	start, end := series.HoldStartedAt.Unix(), series.HoldUntil.Unix()
	t.Logf("%s: hold of %s until %s", g.Name, p.Name, series.HoldUntil.UTC().Format(time.TimeOnly))
	for g.vmNow(t) < end-5 {
		if g.active(p) {
			t.Fatalf("stop condition (decision 101): NetworkManager brought the held connection %s up by itself", p.connection())
		}
		if ts := g.nmTimestamp(p); ts > start {
			t.Fatalf("stop condition (decision 101): connection.timestamp %d moved past the hold's start %d without an activation", ts, start)
		}
		time.Sleep(10 * time.Second)
	}
}

// holdEnd is the guard case with the real first hold: a profile whose routes cover the server and whose endpoint is
// dead is taken down, the device is listed under attention, the endpoint is repaired during the hold, and the hold's
// end brings the connection up within 60 s, a check-in succeeds through it and the attention entry ends.
func (g *netGate) holdEnd(t *testing.T) *wgProfile {
	seen := g.eventIDs("device.network_profile_disabled")
	enabled := g.eventIDs("device.network_profile_enabled")
	p := g.wireguard(t, wgOptions{autoconnect: true, coverServer: true})
	g.waitKeyfile(t, p)
	series := g.waitDisabled(t, p, seen)
	Until(t, g.Name+": attention lists the held profile", 2*time.Minute, 10*time.Second, nil, func() bool { return g.attentionListed(t) })
	if got := g.MustRoot("nmcli -g connection.autoconnect connection show " + p.connection()); got != "no" {
		t.Errorf("autoconnect %q during the hold, want no", got)
	}
	g.requireHandmade(t, "after the guard took the tunnel down")

	key := g.deviceKey(t, p)
	g.waitPeerKey(t, p, key)
	g.startGateway(p)
	g.sync(t, p)
	if now := g.vmNow(t); now >= series.HoldUntil.Unix() {
		t.Fatalf("the endpoint was repaired at %d, not during the hold (until %d)", now, series.HoldUntil.Unix())
	}
	g.watchHold(t, p, series)
	deadline := series.HoldUntil.Unix() + 60
	for !g.active(p) {
		if g.vmNow(t) > deadline {
			t.Fatalf("stop condition (decision 101): %s not active 60 s after the hold's end", p.connection())
		}
		time.Sleep(3 * time.Second)
	}
	// The check-in that ends the series must have gone through the tunnel: the server's address routes via it.
	if dev, iface := g.routeDev("10.0.2.2"), g.iface(p); dev != iface {
		t.Errorf("10.0.2.2 routed via %q after the hold, want %s", dev, iface)
	}
	ev := g.waitNewEvent(t, "device.network_profile_enabled", enabled, 10*time.Minute, func(params map[string]any) bool {
		return params["profile_id"] == p.ID
	})
	if ev["reason"] != "connected" {
		t.Errorf("network.profile_enabled %v, want reason connected", ev)
	}
	Until(t, g.Name+": attention entry ended", 2*time.Minute, 10*time.Second, nil, func() bool { return !g.attentionListed(t) })
	g.waitPing(t, p, 90*time.Second)
	if hs := g.handshake(p, key); hs < series.HoldUntil.Unix() {
		t.Errorf("gateway handshake at %d, before the hold's end at %d", hs, series.HoldUntil.Unix())
	}
	return p
}

// holdEndUserDown kills the profile's endpoint again; during the new series' hold the user connects and, 5 s later,
// disconnects: the hold's end brings nothing up, so the connection is still down 60 s after it.
func (g *netGate) holdEndUserDown(t *testing.T, p *wgProfile) {
	seen := g.eventIDs("device.network_profile_disabled")
	g.stopGateway(p)
	series := g.waitDisabled(t, p, seen)
	inHold := func(when string) {
		if now := g.vmNow(t); now >= series.HoldUntil.Unix() {
			t.Fatalf("the user's connect and disconnect must fall inside the hold: %s at %d, hold until %d", when, now, series.HoldUntil.Unix())
		}
	}
	inHold("before the connect")
	g.Must("sudo nmcli --wait 30 connection up " + p.connection() + " >/dev/null && sleep 5 && sudo nmcli connection down " + p.connection() + " >/dev/null")
	inHold("after the disconnect")
	end := series.HoldUntil.Unix() + 60
	for g.vmNow(t) <= end {
		if g.active(p) {
			t.Fatalf("%s: %s came up after the user's disconnect during the hold", g.Name, p.connection())
		}
		time.Sleep(10 * time.Second)
	}
	g.requireHandmade(t, "after the second hold")
}

// uninstall removes Paddock from the device in mode (leave or reset) with an active VPN, the two Wi-Fi profiles and the
// CA on it (plan M22 decision 100): the report arrives; the VPN is gone in both modes; leave keeps the Wi-Fi keyfiles
// and the CA, reset keeps nothing of them; the hand-made connection stays. In mode leave the user edits the VPN
// connection through NetworkManager first and one drift pass follows (plan M22 decision 106a, Amendment 2026-12-17 e):
// after the removal no file names the connection's UUID, NetworkManager does not know the connection, and no
// interface of it exists, also after a reboot.
func (g *netGate) uninstall(t *testing.T, w netWorld, mode string) {
	p := g.wireguard(t, wgOptions{autoconnect: true})
	g.bring(t, p)
	iface := g.iface(p)
	uuid := g.MustRoot("nmcli -g connection.uuid connection show " + shellQuote(p.connection()))
	if mode == "leave" {
		g.editVPN(t, p, uuid, iface)
	}
	kept := []string{
		keyfileDir + "/paddock-" + w.psk + ".nmconnection", keyfileDir + "/paddock-" + w.eap + ".nmconnection",
		caDir + "/net-" + w.caName + ".crt",
	}
	for _, f := range kept {
		if !g.exists(f) {
			t.Fatalf("%s missing before the removal", f)
		}
	}
	g.RequestUninstall(mode, nil, http.StatusOK)
	report := g.WaitRetired(t, 20*time.Minute)
	t.Logf("%s: device.uninstalled (%s) %v", g.Name, mode, report)
	if steps, ok := report["steps"].(map[string]any); !ok || steps["network_profiles"] != "after_report" {
		t.Errorf("steps %v, want network_profiles after_report", report["steps"])
	}
	Until(t, g.Name+": the VPN removed after the report", 5*time.Minute, 5*time.Second, nil, func() bool {
		return !g.exists(p.keyfile()) && !g.exists(netDir) && !g.exists("/sys/class/net/"+iface)
	})
	for _, f := range kept {
		if have := g.exists(f); have != (mode == "leave") {
			t.Errorf("mode %s: %s present %v", mode, f, have)
		}
	}
	g.requireHandmade(t, "after the removal")
	if mode == "leave" {
		g.editedVPNGone(t, uuid, iface)
	}
}

// editVPN edits the VPN connection as a user would through NetworkManager and waits one drift pass, until Paddock's
// keyfile is back (plan M22 decision 106a, gate of Amendment 2026-12-17 e). It logs, for the result document, whether
// the netplan copy holds the device's private key and whether it still exists when the removal is requested. The edit
// is made with the agent stopped and every fact is read once, so that no pass takes the edit back between the reads
// (decision 127; PDK-1474: a take-back between two reads logged the YAML as present and then failed the stop condition
// with it missing). The supervisor starts again after the measurement and before the stop condition is evaluated.
func (g *netGate) editVPN(t *testing.T, p *wgProfile, uuid, iface string) {
	t.Helper()
	yaml := netplanDir + "/90-NM-" + uuid + ".yaml"
	restarted := false
	t.Cleanup(func() {
		if restarted {
			return
		}
		// The cleanup runs when the subtest ends, after a removal that may have taken the unit away; then there is nothing
		// to start.
		if out, err := g.SSH(context.Background(), nil,
			"! systemctl cat paddock-supervisor >/dev/null 2>&1 || sudo systemctl start paddock-supervisor"); err != nil {
			t.Errorf("%s: starting the supervisor again: %v: %s", g.Name, err, out)
		}
	})
	g.Must("sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd")
	g.MustRoot("nmcli connection modify " + shellQuote(p.connection()) + " ipv4.dns 192.0.2.53")
	deleted := !g.exists(p.keyfile())
	listing := g.MustRoot("find " + netplanDir + " " + nmRunDir + " -name '*" + uuid + "*' 2>/dev/null || true")
	file := g.MustRoot("nmcli -t -f UUID,FILENAME connection show | sed -n 's/^" + uuid + ":\\(.*\\)$/\\1/p'")
	yamlExists := g.exists(yaml)
	keyInYAML := g.holdsKey(p, yaml)
	keyInRendering := g.holdsKey(p, file)
	t.Logf("%s: files naming %s after the edit:\n%s", g.Name, uuid, listing)
	t.Logf("MEASURED (decision 127): on %s the edit of the WireGuard connection %s left FILENAME %s; YAML %s exists: %v; "+
		"private key in the YAML: %s, in the rendering %s: %s; the edit deleted Paddock's keyfile: %v", g.Name, p.connection(), file,
		yaml, yamlExists, keyInYAML, file, keyInRendering, deleted)
	g.Must("sudo systemctl start paddock-supervisor")
	restarted = true
	if !yamlExists || !movedTo(file, uuid, iface) {
		t.Fatalf("stop condition (PDK-1444, plan M22 decisions 126 and 127): the edit did not move %s to NetworkManager's netplan copy "+
			"(%s exists: %v, FILENAME %q); report to the architect", p.connection(), yaml, yamlExists, file)
	}
	Until(t, g.Name+": Paddock's keyfile of "+p.Name+" back after one drift pass", 3*time.Minute, 5*time.Second, nil, func() bool {
		return g.exists(p.keyfile())
	})
	t.Logf("%s: the netplan copy of %s exists when the removal is requested: %v", g.Name, p.connection(), g.exists(yaml))
}

// editedVPNGone checks the end state of a removal after the user's edit of the VPN connection (plan M22 decisions 106a
// and 127): nothing of the netplan copy is left (copyLeft), no file below Paddock's keyfile directory names the UUID,
// NetworkManager does not know the connection, and no interface of it exists, also after a reboot.
func (g *netGate) editedVPNGone(t *testing.T, uuid, iface string) {
	t.Helper()
	left := func() string {
		named := g.MustRoot("find " + keyfileDir + " -name '*" + uuid + "*' 2>/dev/null || true")
		if copied := g.copyLeft(uuid, iface); copied != "" {
			named = strings.TrimPrefix(named+"\n"+copied, "\n")
		}
		return named
	}
	if files := left(); files != "" {
		t.Errorf("%s: files naming %s after the removal:\n%s", g.Name, uuid, files)
	}
	if exit := g.MustRoot("nmcli connection show uuid " + uuid + " >/dev/null 2>&1; echo $?"); exit != "10" {
		t.Fatalf("stop condition (PDK-1444, Amendment 2026-12-17 e, fact 3): NetworkManager keeps %s after the removal (exit %s); "+
			"report to the architect", uuid, exit)
	}
	g.RebootWithPassphrase(t)
	if out, err := g.SSH(t.Context(), nil, "nm-online -s -q --timeout=180"); err != nil {
		t.Logf("%s: nm-online after the boot: %v %s", g.Name, err, out)
	}
	start := time.Now()
	for time.Since(start) < 90*time.Second {
		if g.exists("/sys/class/net/" + iface) {
			t.Fatalf("%s: %s is up after the boot", g.Name, iface)
		}
		time.Sleep(5 * time.Second)
	}
	if files := left(); files != "" {
		t.Errorf("%s: files naming %s after the boot:\n%s", g.Name, uuid, files)
	}
}

// rebootInReportWindow starts a removal (leave) with an active autoconnect VPN while the stack is unreachable and
// reboots while the helper retries the report: after the boot no Paddock WireGuard interface exists and the keyfile,
// if still there, says autoconnect=false (plan M22 Amendment 2026-12-17 b).
func (g *netGate) rebootInReportWindow(t *testing.T) {
	p := g.wireguard(t, wgOptions{autoconnect: true})
	g.bring(t, p)
	iface := g.iface(p)
	t.Cleanup(func() {
		g.s.cleanupCall(t, http.MethodPost, "/api/v1/devices/"+g.ID+"/retire", http.StatusOK, http.StatusConflict)
	})
	// The block must outlast the reboot: without it the stack is reachable again at boot, and nothing would keep the
	// report window open while NetworkManager starts. It is enabled now and started by the VM itself the moment the
	// removal helper runs: the helper starts only after the server accepted the command's result, so blocking earlier
	// would keep it from starting, and blocking from the host later could let the report through first.
	rule := "OUTPUT -d 10.0.2.2 -p tcp --dport " + portal.HTTPSPort() + " -j REJECT"
	g.MustRootIn([]byte("[Unit]\nDescription=Paddock gate: the stack unreachable\nBefore=network-pre.target\nWants=network-pre.target\n\n"+
		"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/iptables -I "+rule+"\nExecStop=/usr/sbin/iptables -D "+rule+
		"\n\n[Install]\nWantedBy=multi-user.target\n"), "cat >/etc/systemd/system/paddock-gate-block.service && systemctl daemon-reload && "+
		"systemctl enable paddock-gate-block.service >/dev/null 2>&1 && systemd-run --unit=paddock-gate-arm --collect --quiet "+
		"sh -c 'for _ in $(seq 6000); do systemctl is-active -q paddock-uninstall.service && exec systemctl start paddock-gate-block.service; sleep 0.1; done'")
	t.Cleanup(func() {
		_, _ = g.SSH(context.Background(), nil, "sudo systemctl stop paddock-gate-arm.service; sudo systemctl disable --now paddock-gate-block.service; "+
			"sudo rm -f /etc/systemd/system/paddock-gate-block.service; sudo systemctl daemon-reload")
	})
	g.RequestUninstall("leave", nil, http.StatusOK)
	Until(t, g.Name+": the stack blocked once the removal helper runs", 10*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		return g.MustRoot("systemctl is-active paddock-gate-block.service || true") == "active"
	})
	if ev := g.s.Events(t, "device.uninstalled", g.ID); len(ev) != 0 {
		t.Fatalf("%s: the removal report arrived before the block; the case did not test the report window", g.Name)
	}
	Until(t, g.Name+": the helper reached the report", 20*time.Minute, 10*time.Second, nil, func() bool {
		return g.MustRoot("grep -cx 'autoconnect=false' "+p.keyfile()+" 2>/dev/null || true") == "1" && !g.active(p)
	})
	WaitLogged(t, "the helper retries the report", 45*time.Second)
	// The reboot must hit the report window: the helper still runs and has not removed the VPN keyfile.
	if g.MustRoot("systemctl is-active paddock-uninstall.service || true") != "active" || !g.exists(p.keyfile()) {
		t.Fatalf("%s: the removal helper ended or removed the keyfile before the reboot; the case did not test the report window", g.Name)
	}
	g.RebootWithPassphrase(t)
	if out, err := g.SSH(t.Context(), nil, "nm-online -s -q --timeout=180"); err != nil {
		t.Logf("%s: nm-online after the boot: %v %s", g.Name, err, out)
	}
	if g.MustRoot("iptables -C "+rule+" 2>/dev/null && echo yes || echo no") != "yes" {
		t.Fatalf("%s: the stack is reachable after the boot; the block did not survive it", g.Name)
	}
	start := time.Now()
	for time.Since(start) < 90*time.Second {
		if g.exists("/sys/class/net/" + iface) {
			t.Fatalf("stop condition (Amendment 2026-12-17 b): %s is up after the boot", iface)
		}
		if g.exists(p.keyfile()) {
			if got := g.MustRoot("nmcli -g connection.autoconnect connection show " + p.connection()); got != "no" {
				t.Fatalf("autoconnect %q after the boot, want no", got)
			}
		}
		time.Sleep(5 * time.Second)
	}
	// The block held through the case: a report that reached the server despite it means the window was not tested.
	if ev := g.s.Events(t, "device.uninstalled", g.ID); len(ev) != 0 {
		t.Fatalf("%s: the removal report reached the server during the case; the report window was not tested", g.Name)
	}
	// NetworkManager's autoconnect of the hand-made connection may lag behind SSH after the boot.
	Until(t, g.Name+": the hand-made connection as before the reboot", 2*time.Minute, 5*time.Second, nil, func() bool {
		return g.handmadeFacts() == g.handmade
	})
}
