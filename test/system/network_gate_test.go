package system

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/test/acceptance/portal"
)

// Helpers of TestNetworkGates (plan M22 §8). The VPN gateway of the gate is a WireGuard interface in the network
// namespace gwNS on the VM itself, reached over a veth pair: the guest's NAT network cannot reach a listener on the
// test host's loopback by UDP without host privileges, and a namespace of its own keeps the gateway out of
// NetworkManager's sight, so neither the reconciler nor the guard can touch it. The namespace forwards what comes out
// of a tunnel to the stack (10.0.2.2) through the guest's NAT uplink, so a profile whose routes cover the server works
// once its gateway does.

const (
	gwNS       = "pdkgw"
	gwHostEnd  = "192.168.231.1"
	gwNSEnd    = "192.168.231.2"
	gwStateDir = "/root/paddock-gate"
	// gwTable is the routing table of the guest's NAT uplink: the gateway's forwarded traffic and SSH replies use it,
	// so a tunnel whose routes cover 10.0.2.2 neither loops the gateway's own traffic nor cuts the harness off.
	gwTable = "231"
	// gwStackAddr is the address the guest reaches the stack's host as (guestHosts).
	gwStackAddr = "10.0.2.2"
	// runbookPath holds the reference sync script between gwScriptBegin and gwScriptEnd.
	runbookPath   = "docs/operations/network-profiles.md"
	gwScriptBegin = "<!-- paddock-wg-sync begin -->"
	gwScriptEnd   = "<!-- paddock-wg-sync end -->"
	// keyfileDir and caDir are where the network reconciler writes (plan M22 decision 31).
	keyfileDir = "/etc/NetworkManager/system-connections"
	caDir      = "/usr/local/share/ca-certificates/paddock"
	netDir     = "/var/lib/paddock/network"
	// netplanDir and nmRunDir hold NetworkManager's netplan copy of a connection a user edited (Amendment
	// 2026-12-17 d, fact 2).
	netplanDir = "/etc/netplan"
	nmRunDir   = "/run/NetworkManager/system-connections"
	// eapIdentityUnset is the placeholder identity the agent writes into every wpa_eap keyfile (decision 105).
	eapIdentityUnset = "username-not-set"
)

// netGatePackages are the packages TestNetworkGates installs: wireguard-tools for `wg` (device and gateway), curl for
// the sync script, hostapd and iw for the EAP access point. The desktop-minimal installs of Ubuntu 24.04 ship no iw
// (PDK-1467); TestNetGateToolsUnit fails for a command of the gate's scripts that neither the base install nor this
// list provides.
const netGatePackages = "wireguard-tools curl hostapd iw"

// gwSetupScript creates the gateway namespace, its veth pair, NAT in both directions and the routing rules of gwTable.
const gwSetupScript = `set -eu
uplink=$(ip -o route get 10.0.2.2 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
[ -n "$uplink" ]
ip netns add ` + gwNS + `
ip link add pdkgw-h type veth peer name pdkgw-g
ip link set pdkgw-g netns ` + gwNS + `
nmcli device set pdkgw-h managed no 2>/dev/null || true
ip addr add ` + gwHostEnd + `/30 dev pdkgw-h
ip link set pdkgw-h up
ip -n ` + gwNS + ` addr add ` + gwNSEnd + `/30 dev pdkgw-g
ip -n ` + gwNS + ` link set lo up
ip -n ` + gwNS + ` link set pdkgw-g up
ip -n ` + gwNS + ` route add default via ` + gwHostEnd + `
ip netns exec ` + gwNS + ` sysctl -qw net.ipv4.ip_forward=1
ip netns exec ` + gwNS + ` iptables -t nat -A POSTROUTING -o pdkgw-g -j MASQUERADE
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s ` + gwHostEnd + `/30 -o "$uplink" -j MASQUERADE
ip route add default via 10.0.2.2 dev "$uplink" table ` + gwTable + `
ip rule add iif pdkgw-h lookup ` + gwTable + ` pref 1231
ip rule add ipproto tcp sport 22 lookup ` + gwTable + ` pref 1232
install -d -m 0700 ` + gwStateDir + `
`

// gwAddScript creates gateway interface $1 in the namespace with the [Interface] section in gwStateDir/$1.conf and
// address $2. wg reads the section on a pipe, as the runbook's script does: Ubuntu 26.04's AppArmor profile for wg
// denies it every path outside /etc/wireguard (PDK-1457).
const gwAddScript = `set -eu
ip -n ` + gwNS + ` link add "$1" type wireguard
cat ` + gwStateDir + `/"$1".conf | ip netns exec ` + gwNS + ` wg setconf "$1" /dev/stdin
ip -n ` + gwNS + ` addr add "$2" dev "$1"
ip -n ` + gwNS + ` link set "$1" up
`

// wgKeyPair returns a new X25519 key pair in WireGuard's encoding (standard base64 of 32 bytes).
func wgKeyPair(t *testing.T) (private, public string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// wgPublicOf derives the public key of a private key in WireGuard's encoding.
func wgPublicOf(private string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(private))
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// gatewaySyncScript returns the reference sync script of the runbook: the gate applies the export with the very
// script operators are given.
func gatewaySyncScript(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(root, runbookPath))
	if err != nil {
		return "", err
	}
	doc := string(raw)
	_, rest, ok := strings.Cut(doc, gwScriptBegin)
	if !ok {
		return "", fmt.Errorf("%s: no %q", runbookPath, gwScriptBegin)
	}
	block, _, ok := strings.Cut(rest, gwScriptEnd)
	if !ok {
		return "", fmt.Errorf("%s: no %q", runbookPath, gwScriptEnd)
	}
	_, body, ok := strings.Cut(block, "```sh\n")
	if !ok {
		return "", errors.New("the sync script is not a sh code block")
	}
	script, _, ok := strings.Cut(body, "```")
	if !ok || !strings.Contains(script, "wg syncconf") {
		return "", errors.New("the sync script block is not closed or runs no wg syncconf")
	}
	return script, nil
}

// testCA is a throwaway CA with one server certificate for the EAP access point of the gate.
type testCA struct {
	CAPEM, ServerPEM, ServerKeyPEM string
}

// newTestCA creates a CA and a server certificate for serverName, both valid for a day.
func newTestCA(t *testing.T, serverName string) testCA {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "Paddock gate CA " + serverName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano() + 1), Subject: pkix.Name{CommonName: serverName}, DNSNames: []string{serverName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	return testCA{CAPEM: enc("CERTIFICATE", caDER), ServerPEM: enc("CERTIFICATE", srvDER), ServerKeyPEM: enc("PRIVATE KEY", keyDER)}
}

// wgProfile is a WireGuard profile of the gate and its gateway in the namespace.
type wgProfile struct {
	ID, Name, Pool string
	gwAddr         string // the pool's first host address with the pool's prefix, held by the gateway
	gwIface        string
	port           int
	gwConf         string // [Interface] section of the gateway
	gwPublic       string
	gwRunning      bool
}

// target is the gateway's tunnel address, which a ping from the VM goes to.
func (p *wgProfile) target() string { return strings.Split(p.gwAddr, "/")[0] }

// keyfile is the profile's NetworkManager keyfile.
func (p *wgProfile) keyfile() string { return keyfileDir + "/paddock-" + p.Name + ".nmconnection" }

// connection is the profile's NetworkManager connection name.
func (p *wgProfile) connection() string { return "paddock-" + p.Name }

// keyPath is the device's private key file of the profile.
func (p *wgProfile) keyPath() string { return netDir + "/wg-" + p.ID + ".key" }

// path is the profile's admin API path.
func (p *wgProfile) path() string { return "/api/v1/network/wireguard-profiles/" + p.ID }

// wgPeerRow is a row of the profile's peer list (plan M22 decision 52).
type wgPeerRow struct {
	DeviceID  string  `json:"device_id"`
	Address   string  `json:"address"`
	PublicKey *string `json:"public_key"`
	KeyEpoch  float64 `json:"key_epoch"`
	Status    string  `json:"status"`
}

// netGate is one VM's run of TestNetworkGates.
type netGate struct {
	*Device
	idx      int    // index of the VM in the run; it keeps the address pools of the VMs apart
	seq      int    // profiles created so far
	adminURL string // the admin API as the guest reaches it
	script   []byte // the runbook's sync script
	// handmade is the facts of the WireGuard connection the gate created by hand; it must never change.
	handmade string
	// created are the admin API paths of the gate's network resources, deleted (with a step-up) when it ends.
	created []string
}

// newNetGate prepares an enrolled device: the tools of the gate, the gateway namespace, an org_auditor API token for
// the gateway's pull and a hand-made WireGuard connection.
func newNetGate(t *testing.T, d *Device, idx int) *netGate {
	t.Helper()
	script, err := gatewaySyncScript(d.s.root)
	if err != nil {
		t.Fatal(err)
	}
	g := &netGate{Device: d, idx: idx, script: []byte(script), adminURL: "https://admin.paddock.localhost:" + portal.HTTPSPort()}
	t.Cleanup(func() { g.deleteCreated(t) })
	d.AptInstall(600, netGatePackages)
	d.MustRootIn([]byte(gwSetupScript), "bash -s")

	d.s.StepUp(t)
	res := d.s.Call(t, http.MethodPost, "/api/v1/api-tokens", map[string]any{
		"name": "systest gateway " + d.run, "role": "org_auditor", "expires_at": time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339),
	}, http.StatusCreated)
	var created struct {
		Token struct {
			ID string `json:"id"`
		} `json:"token"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(res.Body, &created); err != nil || created.Secret == "" {
		t.Fatalf("API token for the gateway: %v", err)
	}
	t.Cleanup(func() {
		d.s.cleanupCall(t, http.MethodPost, "/api/v1/api-tokens/"+created.Token.ID+"/revoke", http.StatusOK, http.StatusNoContent,
			http.StatusConflict)
	})
	d.MustRootIn([]byte(created.Secret), "umask 077 && cat >"+gwStateDir+"/token")
	rc, err := gwCurlrc(g.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	d.MustRootIn([]byte(rc), "umask 077 && cat >"+gwStateDir+"/.curlrc")

	private, _ := wgKeyPair(t)
	d.MustRootIn([]byte(private), `k=$(cat) && nmcli connection add type wireguard con-name paddock-handmade ifname wg-handmade `+
		`autoconnect yes ipv4.method manual ipv4.addresses 192.0.2.77/32 ipv6.method disabled wireguard.private-key "$k" >/dev/null && `+
		`nmcli --wait 30 connection up paddock-handmade >/dev/null`)
	g.handmade = g.handmadeFacts()
	return g
}

// handmadeFacts is the hand-made connection's keyfile hash, UUID, autoconnect value and whether it is active.
func (g *netGate) handmadeFacts() string {
	return g.MustRoot("sha256sum " + keyfileDir + "/paddock-handmade.nmconnection | cut -c1-64; " +
		"nmcli -g connection.uuid,connection.autoconnect connection show paddock-handmade; " +
		"nmcli -t -f NAME connection show --active | grep -cx paddock-handmade || true")
}

// requireHandmade fails when the hand-made connection changed or is no longer active.
func (g *netGate) requireHandmade(t *testing.T, when string) {
	t.Helper()
	if got := g.handmadeFacts(); got != g.handmade {
		t.Fatalf("%s: the hand-made connection changed %s:\n%s\nwant\n%s", g.Name, when, got, g.handmade)
	}
}

// deleteCreated deletes the gate's network resources, newest first, after a step-up.
func (g *netGate) deleteCreated(t *testing.T) {
	if len(g.created) == 0 {
		return
	}
	// Deletes of network resources need a step-up (plan M22 §6.4).
	g.s.StepUp(t)
	for i := len(g.created) - 1; i >= 0; i-- {
		g.s.cleanupCall(t, http.MethodDelete, g.created[i], http.StatusNoContent, http.StatusNotFound)
	}
	g.created = nil
}

// create posts a network resource after a step-up, records it for the cleanup and returns its ID.
func (g *netGate) create(t *testing.T, collection string, body map[string]any) string {
	t.Helper()
	g.s.StepUp(t)
	id := g.s.ID(t, g.s.Call(t, http.MethodPost, collection, body, http.StatusCreated))
	g.created = append(g.created, collection+"/"+id)
	return id
}

// remove deletes a resource of the gate at once.
func (g *netGate) remove(t *testing.T, path string) {
	t.Helper()
	g.s.StepUp(t)
	g.s.Call(t, http.MethodDelete, path, nil, http.StatusNoContent)
	for i, p := range g.created {
		if p == path {
			g.created = append(g.created[:i], g.created[i+1:]...)
			break
		}
	}
}

// wgOptions are the settings of a gate profile.
type wgOptions struct {
	keepalive   int
	autoconnect bool
	coverServer bool // the routes include the stack's address 10.0.2.2
}

// wireguard creates a WireGuard profile for the device's group whose gateway is a new interface in the namespace;
// the gateway is not started (startGateway): until then the endpoint is dead.
func (g *netGate) wireguard(t *testing.T, o wgOptions) *wgProfile {
	t.Helper()
	g.seq++
	private, public := wgKeyPair(t)
	p := &wgProfile{
		Name: fmt.Sprintf("gate-%s-wg%d", g.run, g.seq), Pool: fmt.Sprintf("10.%d.%d.0/24", 231+g.idx, g.seq),
		gwAddr: fmt.Sprintf("10.%d.%d.1/24", 231+g.idx, g.seq), gwIface: "gw" + strconv.Itoa(g.seq), port: 51820 + g.seq,
		gwPublic: public,
	}
	p.gwConf = fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n", private, p.port)
	allowed := []string{p.Pool}
	if o.coverServer {
		allowed = append(allowed, "10.0.2.2/32")
	}
	p.ID = g.create(t, "/api/v1/network/wireguard-profiles", map[string]any{
		"name": p.Name, "device_group_id": g.Group, "address_pool": p.Pool, "autoconnect": o.autoconnect,
		"peer": map[string]any{"public_key": public, "endpoint": fmt.Sprintf("%s:%d", gwNSEnd, p.port), "allowed_ips": allowed,
			"persistent_keepalive": o.keepalive},
	})
	return p
}

// startGateway creates the profile's gateway interface in the namespace.
func (g *netGate) startGateway(p *wgProfile) {
	write, add := gwStartCommands(p)
	g.MustRootIn([]byte(p.gwConf), write)
	g.MustRootIn([]byte(gwAddScript), add)
	p.gwRunning = true
}

// gwStartCommands are startGateway's two commands: write stores the [Interface] section from stdin as the gateway's
// base configuration, add runs gwAddScript from stdin. They are two commands because one stdin cannot carry both: a
// here-document for the script replaces the stdin the section was meant to arrive on (PDK-1457).
func gwStartCommands(p *wgProfile) (write, add string) {
	return "umask 077 && cat >" + gwStateDir + "/" + p.gwIface + ".conf", "bash -s -- " + p.gwIface + " " + p.gwAddr
}

// stopGateway deletes the profile's gateway interface: the endpoint is dead again.
func (g *netGate) stopGateway(p *wgProfile) {
	g.MustRoot("ip -n " + gwNS + " link del " + p.gwIface)
	p.gwRunning = false
}

// sync applies the current export to the profile's gateway with the runbook's script and returns the guest's clock
// (Unix seconds) right before it, which the gateway's handshake times are compared with.
func (g *netGate) sync(t *testing.T, p *wgProfile) int64 {
	t.Helper()
	before, err := strconv.ParseInt(g.Must("date +%s"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	g.MustRootIn(g.script, g.syncCommand(p))
	return before
}

// syncCommand runs the sync script on stdin in the gateway namespace for the profile p. CURL_HOME points curl at the
// gateway's .curlrc (gwCurlrc), which the runbook's script leaves curl free to read.
func (g *netGate) syncCommand(p *wgProfile) string {
	return "ip netns exec " + gwNS + " env CURL_HOME=" + gwStateDir + " PADDOCK_URL=" + g.adminURL + " PADDOCK_PROFILE_ID=" + p.ID +
		" PADDOCK_TOKEN_FILE=" + gwStateDir + "/token WG_INTERFACE=" + p.gwIface + " WG_BASE_CONF=" + gwStateDir + "/" + p.gwIface + ".conf" +
		" PADDOCK_STATE_DIR=" + gwStateDir + "/state sh -s"
}

// gwCurlrc is the curl configuration of the gateway's sync: it pins the admin API's name to gwStackAddr, the path the
// guest itself takes. curl resolves every *.localhost name to its own loopback without reading /etc/hosts (RFC 6761),
// which inside gwNS is the namespace's lo with nothing listening (PDK-1455). The name stays in the URL, so TLS is still
// verified against the dev CA for admin.paddock.localhost.
func gwCurlrc(adminURL string) (string, error) {
	u, err := url.Parse(adminURL)
	if err != nil {
		return "", fmt.Errorf("admin URL %q: %w", adminURL, err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return "", fmt.Errorf("admin URL %q: want https with a host name", adminURL)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return "resolve = " + u.Hostname() + ":" + port + ":" + gwStackAddr + "\n", nil
}

// handshake is the gateway's latest handshake (Unix seconds, 0 = none) with the peer public.
func (g *netGate) handshake(p *wgProfile, public string) int64 {
	for line := range strings.Lines(g.MustRoot("ip netns exec " + gwNS + " wg show " + p.gwIface + " latest-handshakes")) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == public {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n
		}
	}
	return 0
}

// pings reports whether one ping from the VM to the gateway's tunnel address answers within 2 s.
func (g *netGate) pings(p *wgProfile) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := g.SSH(ctx, nil, "ping -c1 -W2 "+p.target()+" >/dev/null")
	return err == nil
}

// waitPing waits until a ping sent from the VM through the tunnel answers.
func (g *netGate) waitPing(t *testing.T, p *wgProfile, timeout time.Duration) {
	t.Helper()
	Until(t, g.Name+": ping through "+p.connection(), timeout, 3*time.Second, nil, func() bool { return g.pings(p) })
}

// active reports whether the profile's connection is active.
func (g *netGate) active(p *wgProfile) bool {
	return activeOf(g.MustRoot, p.connection())
}

// activeOf reports whether the connection named conn is active; root runs a command as root on the VM (VM.MustRoot).
func activeOf(root func(string) string, conn string) bool {
	return root("nmcli -t -f NAME connection show --active | grep -cx "+shellQuote(conn)+" || true") != "0"
}

// connFactsOf are the name, interface name, UUID and autoconnect value of the connection with uuid, as NetworkManager
// reports them; "" when no connection has that UUID (plan M22 decision 132, G2 and G5.1).
func connFactsOf(root func(string) string, uuid string) string {
	return root("nmcli -g connection.id,connection.interface-name,connection.uuid,connection.autoconnect connection show uuid " +
		shellQuote(uuid) + " 2>/dev/null || true")
}

// immediateReturnLimit is how long the connection may take to return after an immediate rotation, counted from the
// new key file (plan M22 decision 132, G4: the derivation is in the plan). It is never raised to make the case pass.
const immediateReturnLimit = 8 * time.Minute

// rotationBefore is what the gate reads of a profile's connection before it requests a new key (plan M22 decision
// 132, G2).
type rotationBefore struct {
	iface      string // the interface name, read from NetworkManager
	uuid       string // the connection's UUID
	facts      string // connFactsOf the UUID
	old        string // the key the interface runs
	interfaces string // the number of WireGuard interfaces on the VM
}

// readRotationBefore reads the connection named conn before a rotation; it fails when the interface runs no key.
func readRotationBefore(root func(string) string, conn string) (rotationBefore, error) {
	b := rotationBefore{
		iface: root("nmcli -g connection.interface-name connection show " + shellQuote(conn)),
		uuid:  root("nmcli -g connection.uuid connection show " + shellQuote(conn)),
	}
	b.facts = connFactsOf(root, b.uuid)
	b.old = runningKeyOf(root, b.iface)
	b.interfaces = root("ip -o link show type wireguard | wc -l")
	if b.facts == "" {
		return b, fmt.Errorf("no connection with UUID %q", b.uuid)
	}
	if b.old == "" {
		return b, fmt.Errorf("%s runs no key", b.iface)
	}
	return b, nil
}

// rotationReturnFailures lists what is wrong with the connection named conn once its interface runs a new key (plan
// M22 decision 132, G5): it must be the connection of before with the same facts, run fresh, be the only interface of
// its name, and leave the number of WireGuard interfaces as it was. After an immediate rotation it must also be active
// again; the form without immediate keeps the checks it had.
func rotationReturnFailures(root func(string) string, before rotationBefore, conn, fresh string, immediate bool) []string {
	var failures []string
	if got := connFactsOf(root, before.uuid); got != before.facts {
		failures = append(failures, fmt.Sprintf("name, interface name, UUID or autoconnect changed with the rotation: %q by UUID %s, was %q",
			got, before.uuid, before.facts))
	}
	if immediate && !activeOf(root, conn) {
		failures = append(failures, conn+" is not active after its return")
	}
	if got := runningKeyOf(root, before.iface); got != fresh {
		failures = append(failures, fmt.Sprintf("%s runs %q, not the new key %q", before.iface, got, fresh))
	}
	if n := root("ip -o link show type wireguard | grep -c ': " + before.iface + ":' || true"); n != "1" {
		failures = append(failures, fmt.Sprintf("%s interfaces named %s, want 1", n, before.iface))
	}
	if got := root("ip -o link show type wireguard | wc -l"); got != before.interfaces {
		failures = append(failures, fmt.Sprintf("%s WireGuard interfaces after the rotation, %s before", got, before.interfaces))
	}
	return failures
}

// iface is the connection's interface name, read from NetworkManager and never computed (plan M22 decision 94).
func (g *netGate) iface(p *wgProfile) string {
	return g.MustRoot("nmcli -g connection.interface-name connection show " + shellQuote(p.connection()))
}

// runningKey is the public key the running interface uses.
func (g *netGate) runningKey(iface string) string {
	return runningKeyOf(g.MustRoot, iface)
}

// runningKeyOf is the public key the interface runs, "" when the interface does not exist: an immediate rotation
// removes it until the device's second bundle (plan M22 decision 132, G1). An SSH failure still ends the test.
func runningKeyOf(root func(string) string, iface string) string {
	return root("wg show " + iface + " public-key 2>/dev/null || true")
}

// deviceKey is the public half of the device's private key file of the profile ("" without the file).
func (g *netGate) deviceKey(t *testing.T, p *wgProfile) string {
	t.Helper()
	private := g.MustRoot("cat " + p.keyPath() + " 2>/dev/null || true")
	if private == "" {
		return ""
	}
	public, err := wgPublicOf(private)
	if err != nil {
		t.Fatalf("%s: the key file of %s is no WireGuard key: %v", g.Name, p.Name, err)
	}
	return public
}

// exists reports whether path exists on the VM.
func (g *netGate) exists(path string) bool {
	return g.MustRoot("test -e "+shellQuote(path)+" && echo yes || echo no") == "yes"
}

// waitKeyfile waits, checking in, until the profile's keyfile is on the VM (the second compile after the device
// reported its key carries the address, plan M22 decision 29).
func (g *netGate) waitKeyfile(t *testing.T, p *wgProfile) {
	t.Helper()
	Until(t, g.Name+": keyfile of "+p.Name, 8*time.Minute, 5*time.Second, g.checkinTick(), func() bool { return g.exists(p.keyfile()) })
}

// peer is the device's row of the profile's peer list (zero without a row).
func (g *netGate) peer(t *testing.T, p *wgProfile) wgPeerRow {
	t.Helper()
	var page struct {
		Items []wgPeerRow `json:"items"`
	}
	if err := json.Unmarshal(g.s.Call(t, http.MethodGet, p.path()+"/peers?page_size=100", nil, http.StatusOK).Body, &page); err != nil {
		t.Fatal(err)
	}
	for _, r := range page.Items {
		if r.DeviceID == g.ID {
			return r
		}
	}
	return wgPeerRow{}
}

// waitPeerKey waits, checking in, until the device's peer row is active with public.
func (g *netGate) waitPeerKey(t *testing.T, p *wgProfile, public string) {
	t.Helper()
	Until(t, g.Name+": peer of "+p.Name+" active with the device's key", 6*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		r := g.peer(t, p)
		return r.Status == "active" && r.PublicKey != nil && *r.PublicKey == public
	})
}

// export is the profile's peer list for the gateway, fetched as alice.
func (g *netGate) export(t *testing.T, p *wgProfile) string {
	t.Helper()
	return string(g.s.Call(t, http.MethodGet, p.path()+"/peers/export", nil, http.StatusOK).Body)
}

// gatewayCurrent is the profile detail's gateway_current.
func (g *netGate) gatewayCurrent(t *testing.T, p *wgProfile) bool {
	t.Helper()
	var detail struct {
		GatewayCurrent bool `json:"gateway_current"`
	}
	if err := json.Unmarshal(g.s.Call(t, http.MethodGet, p.path(), nil, http.StatusOK).Body, &detail); err != nil {
		t.Fatal(err)
	}
	return detail.GatewayCurrent
}

// bring makes the profile's tunnel work: the gateway runs and has the current list, and a ping from the VM answers.
func (g *netGate) bring(t *testing.T, p *wgProfile) {
	t.Helper()
	g.waitKeyfile(t, p)
	public := g.deviceKey(t, p)
	g.waitPeerKey(t, p, public)
	if !p.gwRunning {
		g.startGateway(p)
	}
	g.sync(t, p)
	if !g.gatewayCurrent(t, p) {
		t.Errorf("%s: gateway_current is false right after the gateway's fetch", p.Name)
	}
	Until(t, g.Name+": "+p.connection()+" active", 2*time.Minute, 5*time.Second, nil, func() bool { return g.active(p) })
	g.waitPing(t, p, 90*time.Second)
}

// networkDrift returns the IDs of the device's config_drift_corrected events that name the resource network.
func (g *netGate) networkDrift() []string {
	var ids []string
	for _, e := range g.s.Events(g.t, "device.config_drift_corrected", g.ID) {
		list, _ := e.Params["resource_ids"].([]any)
		for _, r := range list {
			if strings.HasPrefix(fmt.Sprint(r), "network") {
				ids = append(ids, e.EventID)
				break
			}
		}
	}
	return ids
}

// guardSeries is the guard's record of one profile in the reconciler's state (plan M22 decisions 61 and 101).
type guardSeries struct {
	Round         int        `json:"round"`
	HoldUntil     *time.Time `json:"hold_until"`
	HoldStartedAt *time.Time `json:"hold_started_at"`
	UserActivated bool       `json:"user_activated"`
}

// guard reads the guard's series of the profile and its probe_failed_at from the reconciler's state.
func (g *netGate) guard(t *testing.T, p *wgProfile) (series *guardSeries, probeFailedAt *time.Time) {
	t.Helper()
	var st struct {
		Guard struct {
			Series        map[string]guardSeries `json:"series"`
			ProbeFailedAt *time.Time             `json:"probe_failed_at"`
		} `json:"guard"`
	}
	raw := g.MustRoot("cat " + netDir + "/state.json 2>/dev/null || echo '{}'")
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("%s: %s/state.json: %v", g.Name, netDir, err)
	}
	if s, ok := st.Guard.Series[p.ID]; ok {
		series = &s
	}
	return series, st.Guard.ProbeFailedAt
}

// nmTimestamp is NetworkManager's time of the connection's last successful activation (Unix seconds, 0 = none).
func (g *netGate) nmTimestamp(p *wgProfile) int64 {
	n, _ := strconv.ParseInt(g.MustRoot("nmcli -g connection.timestamp connection show "+shellQuote(p.connection())+" || true"), 10, 64)
	return n
}

// attentionListed reports whether the device is listed under attention kind network_profile_disabled.
func (g *netGate) attentionListed(t *testing.T) bool {
	t.Helper()
	res := g.s.Call(t, http.MethodGet, "/api/v1/attention?kind=network_profile_disabled&q="+g.Must("hostname"), nil, http.StatusOK)
	return strings.Contains(string(res.Body), g.ID)
}

// fingerprint is the first 8 hex characters of the SHA-256 of a public key's bytes (plan M22 decision 50).
func fingerprint(public string) string {
	raw, _ := base64.StdEncoding.DecodeString(public)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:8]
}

// routeDev is the interface the VM routes target through.
func (g *netGate) routeDev(target string) string {
	return g.MustRoot("ip -o route get " + target + " | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'")
}

// waitContact waits, checking in, until the server recorded a contact of the device after since: a check-in that
// started after since reached the server (the server materializes contacts at most once a minute).
func (g *netGate) waitContact(t *testing.T, since time.Time) {
	t.Helper()
	Until(t, g.Name+": a check-in after "+since.UTC().Format(time.TimeOnly), 5*time.Minute, 5*time.Second, g.checkinTick(), func() bool {
		var dev struct {
			LastContactAt *time.Time `json:"last_contact_at"`
		}
		if err := json.Unmarshal(g.s.Call(t, http.MethodGet, "/api/v1/devices/"+g.ID, nil, http.StatusOK).Body, &dev); err != nil {
			t.Fatal(err)
		}
		return dev.LastContactAt != nil && dev.LastContactAt.After(since)
	})
}

// auditBarrier makes the device emit a later event and waits until the server recorded it: a local edit of the run's
// managed file is corrected by the next drift pass and reported as device.config_drift_corrected. The agent ships its
// spool in order, so every event emitted before the edit reached the server with or before the barrier's batch. The
// server may still record an earlier batch after the barrier's (the worker commits messages independently and
// redelivers a partly failed one); no cheap gap check exists (the event_gap attention needs two further check-ins),
// so the barrier narrows that window rather than closing it, which a fixed wait would not do either.
func (g *netGate) auditBarrier(t *testing.T) {
	t.Helper()
	path := g.managedPath("a")
	seen := g.eventIDs("device.config_drift_corrected")
	g.MustRoot("echo audit barrier >>" + path)
	g.waitNewEvent(t, "device.config_drift_corrected", seen, 5*time.Minute, func(p map[string]any) bool {
		ids, _ := p["resource_ids"].([]any)
		return slices.Contains(ids, any("file:"+path))
	})
}
