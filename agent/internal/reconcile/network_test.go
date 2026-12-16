package reconcile_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files of testdata/network")

const (
	netDevice    = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
	netOther     = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	netCAID      = "10000000-0000-4000-8000-000000000001"
	netWiFiID    = "20000000-0000-4000-8000-000000000002"
	netWiFi2ID   = "20000000-0000-4000-8000-000000000003"
	netWGID      = "30000000-0000-4000-8000-000000000004"
	netPSKID     = "40000000-0000-4000-8000-000000000005"
	netPresharID = "40000000-0000-4000-8000-000000000006"
	netGateway   = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	netPSKValue  = "correct horse battery"
)

// netCA returns a self-signed CA certificate in PEM form.
func netCA(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// netFixture is a network reconciler on a fake system with a device encryption key and fixed WireGuard keys.
type netFixture struct {
	sys     *fakesys.System
	n       *reconcile.Network
	encPriv []byte
	encPub  []byte
	keySeed byte
}

func newNetFixture(t *testing.T) *netFixture {
	t.Helper()
	priv, pub, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &netFixture{sys: fakesys.New(), encPriv: priv, encPub: pub, keySeed: 1}
	f.n = &reconcile.Network{Sys: f.sys, EncryptionKey: func() ([]byte, error) { return f.encPriv, nil },
		NewKey: func() (*ecdh.PrivateKey, error) {
			k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{f.keySeed}, 32))
			f.keySeed++
			return k, err
		}}
	return f
}

// seal seals value as secret id, version 1, to public for device.
func seal(t *testing.T, public []byte, device, id, value string) bundle.Secret {
	t.Helper()
	enc, ct, err := secretbox.Seal(public, device, id, 1, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return bundle.Secret{ID: id, Version: 1, Enc: base64.StdEncoding.EncodeToString(enc), Ciphertext: base64.StdEncoding.EncodeToString(ct)}
}

func (f *netFixture) resource(t *testing.T, b *bundle.Bundle) bundle.Resource {
	t.Helper()
	if b.DeviceID == "" {
		b.DeviceID = netDevice
	}
	r, err := reconcile.NetworkResource(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f *netFixture) apply(t *testing.T, b *bundle.Bundle) reconcile.Result {
	t.Helper()
	return f.n.Apply(context.Background(), f.resource(t, b))
}

func pskWiFi() bundle.NetworkWiFi {
	return bundle.NetworkWiFi{ID: netWiFiID, Name: "office", SSID: "Office WLAN", Autoconnect: true, Security: bundle.WiFiSecurityPSK, PSKSecretID: netPSKID}
}

func eapWiFi(method string) bundle.NetworkWiFi {
	return bundle.NetworkWiFi{ID: netWiFi2ID, Name: "corp", SSID: "Corp", Hidden: true, Security: bundle.WiFiSecurityEAP,
		EAP: &bundle.NetworkEAP{Method: method, CACertificateID: netCAID, DomainSuffixMatch: "radius.example.com", AnonymousIdentity: "anon@example.com"}}
}

func wireGuard(address string, epoch int64) bundle.NetworkWireGuard {
	return bundle.NetworkWireGuard{ID: netWGID, Name: "vpn", Address: address, KeyEpoch: epoch, DNS: []string{"10.20.0.1", "10.20.0.2"},
		Peer: bundle.NetworkWireGuardPeer{PublicKey: netGateway, Endpoint: "vpn.example.com:51820", AllowedIPs: []string{"10.20.0.0/16", "192.168.10.0/24"},
			PersistentKeepalive: 25}}
}

const (
	netWiFiKeyfile = "/etc/NetworkManager/system-connections/paddock-office.nmconnection"
	netCorpKeyfile = "/etc/NetworkManager/system-connections/paddock-corp.nmconnection"
	netVPNKeyfile  = "/etc/NetworkManager/system-connections/paddock-vpn.nmconnection"
	netCAFile      = "/usr/local/share/ca-certificates/paddock/net-corp-ca.crt"
	netKeyFile     = "/var/lib/paddock/network/wg-" + netWGID + ".key"
	netRecord      = "/var/lib/paddock/network/state.json"
)

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "network", name)
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // test data
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the golden file:\n%s\nwant:\n%s", name, got, want)
	}
}

func (f *netFixture) file(t *testing.T, path string) *fakesys.File {
	t.Helper()
	file, ok := f.sys.Files[path]
	if !ok {
		t.Fatalf("%s missing", path)
	}
	return file
}

// TestNetworkKeyfileGolden (plan M22 §6.5): the keyfiles of wpa_psk, wpa_eap with PEAP and TTLS, and WireGuard equal
// the golden files byte for byte; every keyfile has mode 0600 and owner root, the certificate 0644.
func TestNetworkKeyfileGolden(t *testing.T) {
	for _, method := range []string{bundle.EAPMethodPEAP, bundle.EAPMethodTTLS} {
		f := newNetFixture(t)
		ca := netCA(t)
		b := &bundle.Bundle{Network: &bundle.Network{
			CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: ca}},
			WiFi:           []bundle.NetworkWiFi{pskWiFi(), eapWiFi(method)},
			WireGuard:      []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 1)},
		}}
		b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
		if res := f.apply(t, b); res.Status != reconcile.Changed {
			t.Fatalf("%s: %+v", method, res)
		}
		checkGolden(t, "wifi-psk.nmconnection", f.file(t, netWiFiKeyfile).Data)
		checkGolden(t, "wifi-"+method+".nmconnection", f.file(t, netCorpKeyfile).Data)
		checkGolden(t, "wireguard.nmconnection", f.file(t, netVPNKeyfile).Data)
		for _, path := range []string{netWiFiKeyfile, netCorpKeyfile, netVPNKeyfile, netKeyFile, netRecord} {
			if file := f.file(t, path); file.Mode != 0o600 || file.UID != 0 || file.GID != 0 {
				t.Fatalf("%s: mode %v owner %d:%d", path, file.Mode, file.UID, file.GID)
			}
		}
		if file := f.file(t, netCAFile); file.Mode != 0o644 || string(file.Data) != ca {
			t.Fatalf("certificate %v %q", file.Mode, file.Data)
		}
		calls := f.sys.TakeCalls()
		if !slices.Contains(calls, "update-ca-certificates") || !slices.Contains(calls, "nmcli connection reload") {
			t.Fatalf("calls %v", calls)
		}
		if res := f.apply(t, b); res.Status != reconcile.OK {
			t.Fatalf("second pass %+v", res)
		}
		if calls := f.sys.TakeCalls(); len(calls) != 0 {
			t.Fatalf("an unchanged pass called %v", calls)
		}
	}
}

var uuidLine = regexp.MustCompile(`(?m)^uuid=([0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$`)

// TestNetworkConnectionUUID (plan M22 decision 31): the connection UUID is a version 5 UUID, stable across renders
// and different on another device.
func TestNetworkConnectionUUID(t *testing.T) {
	uuidOf := func(device string) string {
		t.Helper()
		f := newNetFixture(t)
		b := &bundle.Bundle{DeviceID: device, Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{pskWiFi()}}}
		b.Secrets = []bundle.Secret{seal(t, f.encPub, device, netPSKID, netPSKValue)}
		if res := f.apply(t, b); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		m := uuidLine.FindSubmatch(f.file(t, netWiFiKeyfile).Data)
		if m == nil {
			t.Fatalf("no version 5 uuid in\n%s", f.file(t, netWiFiKeyfile).Data)
		}
		return string(m[1])
	}
	first, again, other := uuidOf(netDevice), uuidOf(netDevice), uuidOf(netOther)
	if first != again {
		t.Fatalf("uuid not stable: %s, %s", first, again)
	}
	if first == other {
		t.Fatalf("two devices share the uuid %s", first)
	}
}

// keyFileKey returns the private key the key file holds.
func (f *netFixture) keyFileKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(f.file(t, netKeyFile).Data)))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestNetworkWireGuardKey (plan M22 decision 32, ADR 0066 decisions 1 and 2): the first bundle with a WireGuard entry
// without address creates a key file (0600, directory 0700) and no keyfile, and the keys report its public half with
// the entry's epoch; a different epoch replaces the key; an address writes the keyfile with the key file's key.
func TestNetworkWireGuardKey(t *testing.T) {
	f := newNetFixture(t)
	if res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("", 1)}}}); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	if file := f.file(t, netKeyFile); file.Mode != 0o600 || file.UID != 0 {
		t.Fatalf("key file mode %v uid %d", file.Mode, file.UID)
	}
	if f.sys.PrivateDirs["/var/lib/paddock/network"] != 0o700 {
		t.Fatalf("directories %v", f.sys.PrivateDirs)
	}
	if _, ok := f.sys.Files[netVPNKeyfile]; ok {
		t.Fatal("keyfile written without an address")
	}
	first := f.keyFileKey(t)
	keys := f.n.WireGuardKeys()
	if len(keys) != 1 || keys[0].ProfileID != netWGID || keys[0].KeyEpoch != 1 ||
		keys[0].PublicKey != base64.StdEncoding.EncodeToString(first.PublicKey().Bytes()) {
		t.Fatalf("keys %+v", keys)
	}
	if res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("", 1)}}}); res.Status != reconcile.OK {
		t.Fatalf("same epoch: %+v", res)
	}
	if !f.keyFileKey(t).Equal(first) {
		t.Fatal("key replaced at the same epoch")
	}

	if res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 3)}}}); res.Status != reconcile.Changed {
		t.Fatalf("new epoch: %+v", res)
	}
	second := f.keyFileKey(t)
	if second.Equal(first) {
		t.Fatal("key not replaced at a new epoch")
	}
	keys = f.n.WireGuardKeys()
	if len(keys) != 1 || keys[0].KeyEpoch != 3 || keys[0].PublicKey != base64.StdEncoding.EncodeToString(second.PublicKey().Bytes()) {
		t.Fatalf("keys after the rotation %+v", keys)
	}
	keyfile := string(f.file(t, netVPNKeyfile).Data)
	if !strings.Contains(keyfile, "\nprivate-key="+base64.StdEncoding.EncodeToString(second.Bytes())+"\n") ||
		!strings.Contains(keyfile, "\naddress1=10.20.0.7/22\n") || strings.Contains(keyfile, base64.StdEncoding.EncodeToString(first.Bytes())) {
		t.Fatalf("keyfile\n%s", keyfile)
	}
}

// TestNetworkWireGuardKeyTampered: a key file that is not 0600 root, or whose public half is not the recorded one, is
// replaced by a new key.
func TestNetworkWireGuardKeyTampered(t *testing.T) {
	f := newNetFixture(t)
	b := &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("", 1)}}}
	f.apply(t, b)
	first := f.keyFileKey(t)
	f.sys.Files[netKeyFile].Mode = 0o644
	if res := f.apply(t, b); res.Status != reconcile.Changed || f.keyFileKey(t).Equal(first) {
		t.Fatalf("a readable key file was kept: %+v", res)
	}
}

// TestNetworkRemoval (plan M22 decision 31): an entry whose address becomes empty brings its active connection down
// and removes the keyfile but keeps the key; a profile leaving the bundle also deletes the key file and the
// certificate; a foreign keyfile in the directory is never read or removed.
func TestNetworkRemoval(t *testing.T) {
	f := newNetFixture(t)
	foreign := "/etc/NetworkManager/system-connections/home.nmconnection"
	f.sys.Files[foreign] = &fakesys.File{Data: []byte("[connection]\nid=home\n"), Mode: 0o600}
	ca := netCA(t)
	full := &bundle.Bundle{Network: &bundle.Network{
		CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: ca}},
		WireGuard:      []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 1)},
	}}
	f.apply(t, full)
	vpnUUID := uuidLine.FindSubmatch(f.file(t, netVPNKeyfile).Data)[1]
	f.sys.ActiveConnections = []string{"aaaaaaaa-0000-4000-8000-000000000000", string(vpnUUID)}
	f.sys.TakeCalls()

	noAddress := &bundle.Bundle{Network: &bundle.Network{
		CACertificates: full.Network.CACertificates, WireGuard: []bundle.NetworkWireGuard{wireGuard("", 1)}}}
	if res := f.apply(t, noAddress); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	calls := f.sys.TakeCalls()
	down := slices.Index(calls, "nmcli connection down uuid "+string(vpnUUID))
	rm := slices.Index(calls, "remove "+netVPNKeyfile)
	reload := slices.Index(calls, "nmcli connection reload")
	if down < 0 || rm < down || reload < rm {
		t.Fatalf("calls %v: want down, remove, reload", calls)
	}
	if _, ok := f.sys.Files[netKeyFile]; !ok {
		t.Fatal("key file removed while the profile is in the bundle")
	}
	if len(f.sys.ActiveConnections) != 1 {
		t.Fatalf("active %v", f.sys.ActiveConnections)
	}

	f.apply(t, full)
	f.sys.TakeCalls()
	f.sys.Reads = nil
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Changed {
		t.Fatalf("empty section: %+v", res)
	}
	for _, path := range []string{netVPNKeyfile, netKeyFile, netCAFile} {
		if _, ok := f.sys.Files[path]; ok {
			t.Fatalf("%s left behind", path)
		}
	}
	calls = f.sys.TakeCalls()
	if !slices.Contains(calls, "update-ca-certificates") || !slices.Contains(calls, "nmcli connection reload") {
		t.Fatalf("calls %v", calls)
	}
	for _, c := range append(calls, f.sys.Reads...) {
		if strings.Contains(c, "home.nmconnection") {
			t.Fatalf("foreign keyfile touched: %v %v", calls, f.sys.Reads)
		}
	}
	if _, ok := f.sys.Files[foreign]; !ok {
		t.Fatal("foreign keyfile removed")
	}
	if keys := f.n.WireGuardKeys(); len(keys) != 0 || f.n.Residue() {
		t.Fatalf("keys %v residue %v", keys, f.n.Residue())
	}
}

// TestNetworkDownFails: a keyfile whose active connection cannot be brought down stays for the next pass.
func TestNetworkDownFails(t *testing.T) {
	f := newNetFixture(t)
	f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 1)}}})
	u := string(uuidLine.FindSubmatch(f.file(t, netVPNKeyfile).Data)[1])
	f.sys.ActiveConnections = []string{u}
	f.sys.FailCmd = "nmcli connection down uuid " + u
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Error {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files[netVPNKeyfile]; !ok {
		t.Fatal("keyfile of an active connection removed")
	}
	f.sys.FailCmd = ""
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Changed {
		t.Fatalf("retry %+v", res)
	}
	if _, ok := f.sys.Files[netVPNKeyfile]; ok {
		t.Fatal("keyfile not removed on retry")
	}
}

// TestNetworkSecretUnreadable (plan M22 decision 92): a passphrase that does not open fails the resource with
// secret_unreadable and writes no keyfile; once the profile has a keyfile, a secret sealed to another key leaves it
// and the profile's other files untouched, while other profiles still apply.
func TestNetworkSecretUnreadable(t *testing.T) {
	f := newNetFixture(t)
	_, otherPub, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	wrong := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{pskWiFi()}}}
	wrong.Secrets = []bundle.Secret{seal(t, otherPub, netDevice, netPSKID, netPSKValue)}
	res := f.apply(t, wrong)
	if res.Status != reconcile.Error || res.Message != reconcile.MsgSecretUnreadable+": "+netWiFiID {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files[netWiFiKeyfile]; ok {
		t.Fatal("keyfile written without its passphrase")
	}

	good := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{pskWiFi()}}}
	good.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
	f.apply(t, good)
	before := slices.Clone(f.file(t, netWiFiKeyfile).Data)
	f.sys.TakeCalls()
	wrong.Network.WireGuard = []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 1)}
	changed := pskWiFi()
	changed.SSID = "Moved"
	wrong.Network.WiFi = []bundle.NetworkWiFi{changed}
	res = f.apply(t, wrong)
	if res.Status != reconcile.Error || !strings.HasPrefix(res.Message, reconcile.MsgSecretUnreadable) {
		t.Fatalf("%+v", res)
	}
	if !bytes.Equal(f.file(t, netWiFiKeyfile).Data, before) {
		t.Fatal("keyfile of a profile whose secret does not open was rewritten")
	}
	for _, c := range f.sys.TakeCalls() {
		if strings.HasSuffix(c, netWiFiKeyfile) {
			t.Fatalf("call %q on the held keyfile", c)
		}
	}
	if _, ok := f.sys.Files[netVPNKeyfile]; !ok {
		t.Fatal("the other profile was not applied")
	}
	if _, err := f.n.Plan(context.Background(), f.resource(t, wrong)); err == nil || !strings.Contains(err.Error(), reconcile.MsgSecretUnreadable) {
		t.Fatalf("plan of a held profile: %v", err)
	}
}

// TestNetworkCAMissing (plan M22 decisions 89 and 92): a wpa_eap profile whose CA certificate is missing from the
// bundle fails the resource; its keyfile and the certificate it names stay as they are.
func TestNetworkCAMissing(t *testing.T) {
	f := newNetFixture(t)
	ca := netCA(t)
	f.apply(t, &bundle.Bundle{Network: &bundle.Network{CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: ca}},
		WiFi: []bundle.NetworkWiFi{eapWiFi(bundle.EAPMethodPEAP)}}})
	before := slices.Clone(f.file(t, netCorpKeyfile).Data)
	f.sys.TakeCalls()
	res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{eapWiFi(bundle.EAPMethodTTLS)}}})
	if res.Status != reconcile.Error || res.Message != reconcile.MsgCACertificateMissing+": "+netWiFi2ID {
		t.Fatalf("%+v", res)
	}
	if !bytes.Equal(f.file(t, netCorpKeyfile).Data, before) || string(f.file(t, netCAFile).Data) != ca {
		t.Fatal("keyfile or certificate of the held profile changed")
	}
	if calls := f.sys.TakeCalls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "remove ") }) {
		t.Fatalf("calls %v", calls)
	}
}

// TestNetworkDrift (plan M22 decision 34): a hand-edited keyfile is planned as a change and rewritten.
func TestNetworkDrift(t *testing.T) {
	f := newNetFixture(t)
	b := &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 1)}}}
	f.apply(t, b)
	want := slices.Clone(f.file(t, netVPNKeyfile).Data)
	f.sys.Files[netVPNKeyfile].Data = append(slices.Clone(want), "[proxy]\nmethod=auto\n"...)
	changes, err := f.n.Plan(context.Background(), f.resource(t, b))
	if err != nil || !slices.Equal(changes, []string{"network write " + netVPNKeyfile}) {
		t.Fatalf("plan %v %v", changes, err)
	}
	if res := f.apply(t, b); res.Status != reconcile.Changed || !bytes.Equal(f.file(t, netVPNKeyfile).Data, want) {
		t.Fatalf("%+v", res)
	}
}

// TestNetworkKeyfileInjection (PDK-1187 security review): an SSID that NetworkManager would read differently as text
// (a semicolon, a backslash, a space at either end, non-ASCII) is written as its bytes; an SSID with a control
// character is refused with the section and nothing is written; a passphrase with a control character is refused, so
// that no server-supplied string can add a line to a keyfile.
func TestNetworkKeyfileInjection(t *testing.T) {
	for ssid, line := range map[string]string{
		"a;b":         "ssid=97;59;98;",
		`a\b`:         "ssid=97;92;98;",
		" lead":       "ssid=32;108;101;97;100;",
		"trail ":      "ssid=116;114;97;105;108;32;",
		"caf\u00e9":   "ssid=99;97;102;195;169;",
		"Plain SSID!": "ssid=Plain SSID!",
	} {
		f := newNetFixture(t)
		w := pskWiFi()
		w.SSID = ssid
		b := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{w}}}
		b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
		if res := f.apply(t, b); res.Status != reconcile.Changed {
			t.Fatalf("%q: %+v", ssid, res)
		}
		if data := string(f.file(t, netWiFiKeyfile).Data); !strings.Contains(data, "\n"+line+"\n") {
			t.Fatalf("%q: want line %q in\n%s", ssid, line, data)
		}
	}

	f := newNetFixture(t)
	w := pskWiFi()
	w.SSID = "a\n[wifi-security]"
	b := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{w}}}
	b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
	if res := f.apply(t, b); res.Status != reconcile.Error || res.Message != reconcile.ErrInvalidSpec.Error() {
		t.Fatalf("newline in the SSID: %+v", res)
	}
	if calls := f.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("newline in the SSID: calls %v", calls)
	}

	b.Network.WiFi = []bundle.NetworkWiFi{pskWiFi()}
	b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, "pass\nphrase")}
	if res := f.apply(t, b); res.Status != reconcile.Error || !strings.HasPrefix(res.Message, reconcile.MsgSecretInvalid) {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files[netWiFiKeyfile]; ok {
		t.Fatal("keyfile written with a passphrase that has a newline")
	}
}

// TestNetworkHeldWireGuardKeepsKey (plan M22 decision 92): a WireGuard profile held because its preshared key does not
// open keeps its keyfile and gets no new key, even when its key file is missing or was replaced.
func TestNetworkHeldWireGuardKeepsKey(t *testing.T) {
	f := newNetFixture(t)
	_, otherPub, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := wireGuard("10.20.0.7/22", 1)
	g.Peer.PresharedKeySecretID = netPresharID
	good := &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{g}}}
	good.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPresharID, netGateway)}
	if res := f.apply(t, good); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	keyfile := slices.Clone(f.file(t, netVPNKeyfile).Data)
	keys := f.n.WireGuardKeys()
	held := &bundle.Bundle{Network: good.Network, Secrets: []bundle.Secret{seal(t, otherPub, netDevice, netPresharID, netGateway)}}
	for _, step := range []struct {
		name   string
		damage func()
	}{
		{"replaced", func() {
			f.sys.Files[netKeyFile] = &fakesys.File{Data: []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)) + "\n"), Mode: 0o600}
		}},
		{"missing", func() { delete(f.sys.Files, netKeyFile) }},
	} {
		name := step.name
		step.damage()
		f.sys.TakeCalls()
		res := f.apply(t, held)
		if res.Status != reconcile.Error || res.Message != reconcile.MsgSecretUnreadable+": "+netWGID {
			t.Fatalf("%s: %+v", name, res)
		}
		for _, c := range f.sys.TakeCalls() {
			if strings.HasSuffix(c, netKeyFile) || strings.HasSuffix(c, netVPNKeyfile) {
				t.Fatalf("%s: call %q on the held profile", name, c)
			}
		}
		if !bytes.Equal(f.file(t, netVPNKeyfile).Data, keyfile) || !slices.Equal(f.n.WireGuardKeys(), keys) {
			t.Fatalf("%s: keyfile or reported key changed", name)
		}
		if changes, err := f.n.Plan(context.Background(), f.resource(t, held)); len(changes) != 0 || err == nil {
			t.Fatalf("%s: plan %v %v", name, changes, err)
		}
	}
}

// TestNetworkHeldCAName (plan M22 decision 89): the certificate a held wpa_eap profile keeps is not replaced by another
// CA of the same name; that CA and the profiles naming it are held with name_conflict.
func TestNetworkHeldCAName(t *testing.T) {
	f := newNetFixture(t)
	ca := netCA(t)
	f.apply(t, &bundle.Bundle{Network: &bundle.Network{CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: ca}},
		WiFi: []bundle.NetworkWiFi{eapWiFi(bundle.EAPMethodPEAP)}}})
	other := "10000000-0000-4000-8000-0000000000ff"
	otherWiFi := eapWiFi(bundle.EAPMethodTTLS)
	otherWiFi.ID, otherWiFi.Name, otherWiFi.EAP.CACertificateID = "20000000-0000-4000-8000-0000000000ff", "guest", other
	res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{CACertificates: []bundle.NetworkCA{{ID: other, Name: "corp-ca", PEM: netCA(t)}},
		WiFi: []bundle.NetworkWiFi{eapWiFi(bundle.EAPMethodPEAP), otherWiFi}}})
	if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgCACertificateMissing+": "+netWiFi2ID) ||
		!strings.Contains(res.Message, reconcile.MsgNameConflict+": "+other) || !strings.Contains(res.Message, reconcile.MsgNameConflict+": "+otherWiFi.ID) {
		t.Fatalf("%+v", res)
	}
	if string(f.file(t, netCAFile).Data) != ca {
		t.Fatal("the kept certificate was replaced")
	}
	if _, ok := f.sys.Files["/etc/NetworkManager/system-connections/paddock-guest.nmconnection"]; ok {
		t.Fatal("keyfile written for a profile whose CA is held")
	}
}

// TestNetworkNameConflict: a Wi-Fi and a WireGuard profile of the same name are both held.
func TestNetworkNameConflict(t *testing.T) {
	f := newNetFixture(t)
	g := wireGuard("10.20.0.7/22", 1)
	g.Name = "office"
	b := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{pskWiFi()}, WireGuard: []bundle.NetworkWireGuard{g}}}
	b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
	if res := f.apply(t, b); res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgNameConflict) {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files[netWiFiKeyfile]; ok {
		t.Fatal("conflicting keyfile written")
	}
}

// TestNetworkRecordUnreadable: without a readable record nothing is changed.
func TestNetworkRecordUnreadable(t *testing.T) {
	f := newNetFixture(t)
	f.sys.Files[netRecord] = &fakesys.File{Data: []byte("{"), Mode: 0o600}
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Error {
		t.Fatalf("%+v", res)
	}
	if calls := f.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("calls %v", calls)
	}
}

// TestNetworkRecordFormat: the record lists, per written file, the profile and the SHA-256 of the content, and per
// WireGuard profile the key epoch.
func TestNetworkRecordFormat(t *testing.T) {
	f := newNetFixture(t)
	f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 2)}}})
	var rec struct {
		Files     map[string]struct{ ProfileID, Kind, SHA256 string } `json:"files"`
		WireGuard map[string]struct {
			KeyEpoch int64 `json:"key_epoch"`
		} `json:"wireguard"`
	}
	if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
		t.Fatal(err)
	}
	if fr := rec.Files[netVPNKeyfile]; len(fr.SHA256) != 64 || rec.WireGuard[netWGID].KeyEpoch != 2 {
		t.Fatalf("record %s", f.file(t, netRecord).Data)
	}
}

// TestNetworkInterfaceNameConflict (plan M22 decision 94): two WireGuard entries whose interface names collide are both
// held with name_conflict and get no file and no nmcli call; a third entry applies.
func TestNetworkInterfaceNameConflict(t *testing.T) {
	f := newNetFixture(t)
	a, b, c := wireGuard("10.20.0.7/22", 1), wireGuard("10.21.0.7/22", 1), wireGuard("10.22.0.7/22", 1)
	a.ID, a.Name = "0193c1a2-7b3c-7d4e-8f90-000000012156", "vpn-a"
	b.ID, b.Name = "0193c1a2-7b3c-7d4e-8f90-0000000192d3", "vpn-b"
	c.ID, c.Name = "0193c1a2-7b3c-7d4e-8f90-1a2b3c4d5e6f", "vpn-c"
	res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{a, b, c}}})
	if res.Status != reconcile.Error || res.Message != reconcile.MsgNameConflict+": "+a.ID+"; "+reconcile.MsgNameConflict+": "+b.ID {
		t.Fatalf("%+v", res)
	}
	keyfiles := "/etc/NetworkManager/system-connections/paddock-"
	for _, call := range f.sys.TakeCalls() {
		if strings.Contains(call, keyfiles+"vpn-a") || strings.Contains(call, keyfiles+"vpn-b") ||
			strings.Contains(call, a.ID) || strings.Contains(call, b.ID) {
			t.Fatalf("call %q for a held entry", call)
		}
	}
	data := string(f.file(t, keyfiles+"vpn-c.nmconnection").Data)
	if !strings.Contains(data, "\ninterface-name=wg-0bf9e28e\n") {
		t.Fatalf("third entry\n%s", data)
	}
}

// TestNetworkHeldEntryClaims (plan M22 decision 94): a WireGuard profile held for an unreadable preshared key still
// claims its keyfile path, so a Wi-Fi entry of the same name is held too and the existing keyfile stays byte for byte.
func TestNetworkHeldEntryClaims(t *testing.T) {
	f := newNetFixture(t)
	_, otherPub, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := wireGuard("10.20.0.7/22", 1)
	g.Name = "office"
	g.Peer.PresharedKeySecretID = netPresharID
	first := &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{g}}}
	first.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPresharID, netGateway)}
	if res := f.apply(t, first); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	before := slices.Clone(f.file(t, netWiFiKeyfile).Data)
	second := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{pskWiFi()}, WireGuard: []bundle.NetworkWireGuard{g}}}
	second.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue), seal(t, otherPub, netDevice, netPresharID, netGateway)}
	res := f.apply(t, second)
	if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgNameConflict+": "+netWiFiID) ||
		!strings.Contains(res.Message, reconcile.MsgNameConflict+": "+netWGID) {
		t.Fatalf("%+v", res)
	}
	if !bytes.Equal(f.file(t, netWiFiKeyfile).Data, before) {
		t.Fatal("the held keyfile changed")
	}
}

// TestNetworkIPv6Refused (plan M22 decisions 96 and 97): an IPv6 DNS server or allowed IP makes the section
// invalid_spec and nothing is written.
func TestNetworkIPv6Refused(t *testing.T) {
	for name, mutate := range map[string]func(*bundle.NetworkWireGuard){
		"dns":         func(g *bundle.NetworkWireGuard) { g.DNS = []string{"fd00::53"} },
		"allowed ips": func(g *bundle.NetworkWireGuard) { g.Peer.AllowedIPs = []string{"10.0.0.0/8", "fd00::/8"} },
	} {
		f := newNetFixture(t)
		g := wireGuard("10.20.0.7/22", 1)
		mutate(&g)
		res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{g}}})
		if res.Status != reconcile.Error || res.Message != reconcile.ErrInvalidSpec.Error() {
			t.Fatalf("%s: %+v", name, res)
		}
		if calls := f.sys.TakeCalls(); len(calls) != 0 {
			t.Fatalf("%s: calls %v", name, calls)
		}
	}
}
