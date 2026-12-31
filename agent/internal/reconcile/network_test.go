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
	"errors"
	"flag"
	"fmt"
	"log/slog"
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
	if err != nil || !slices.Equal(changes, []string{"network write " + netVPNKeyfile, "reactivate connection paddock-vpn"}) {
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

// vpnUUID is the connection UUID of the WireGuard test profile on the test device.
func vpnUUID(t *testing.T, f *netFixture, keyfile string) string {
	t.Helper()
	m := uuidLine.FindSubmatch(f.file(t, keyfile).Data)
	if m == nil {
		t.Fatalf("no uuid in %s", keyfile)
	}
	return string(m[1])
}

func vpnBundle(epoch int64, mutate ...func(*bundle.NetworkWireGuard)) *bundle.Bundle {
	g := wireGuard("10.20.0.7/22", epoch)
	for _, m := range mutate {
		m(&g)
	}
	return &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{g}}}
}

func hasCall(calls []string, prefix string) bool {
	return slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

// TestNetworkHeldRenameKeepsKeyfile (review 2 note 1, decision 94): a held profile also claims the keyfile it has, so
// a WireGuard profile renamed while held keeps paddock-vpn and a new Wi-Fi entry of that name is held as well.
func TestNetworkHeldRenameKeepsKeyfile(t *testing.T) {
	f := newNetFixture(t)
	_, otherPub, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := wireGuard("10.20.0.7/22", 1)
	g.Peer.PresharedKeySecretID = netPresharID
	first := &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{g}}}
	first.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPresharID, netGateway)}
	f.apply(t, first)
	before := slices.Clone(f.file(t, netVPNKeyfile).Data)
	g.Name = "vpn2"
	wifi := pskWiFi()
	wifi.Name = "vpn"
	second := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{wifi}, WireGuard: []bundle.NetworkWireGuard{g}}}
	second.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue), seal(t, otherPub, netDevice, netPresharID, netGateway)}
	f.sys.TakeCalls()
	res := f.apply(t, second)
	if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgNameConflict+": "+netWiFiID) {
		t.Fatalf("%+v", res)
	}
	if !bytes.Equal(f.file(t, netVPNKeyfile).Data, before) {
		t.Fatal("the held keyfile changed")
	}
	for _, c := range f.sys.TakeCalls() {
		if strings.Contains(c, "paddock-vpn") || strings.HasPrefix(c, "nmcli connection") || strings.HasPrefix(c, "nmcli --wait") {
			t.Fatalf("call %q", c)
		}
	}
}

// TestNetworkCAConflictHoldsEAP (review 2 note 2, decision 89): two CA entries of one name are held, and so is the
// wpa_eap profile naming one of them; nothing of the three is written.
func TestNetworkCAConflictHoldsEAP(t *testing.T) {
	f := newNetFixture(t)
	other := "10000000-0000-4000-8000-0000000000ff"
	res := f.apply(t, &bundle.Bundle{Network: &bundle.Network{CACertificates: []bundle.NetworkCA{
		{ID: netCAID, Name: "corp-ca", PEM: netCA(t)}, {ID: other, Name: "corp-ca", PEM: netCA(t)}},
		WiFi: []bundle.NetworkWiFi{eapWiFi(bundle.EAPMethodPEAP)}}})
	if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgNameConflict+": "+netWiFi2ID) {
		t.Fatalf("%+v", res)
	}
	for _, path := range []string{netCAFile, netCorpKeyfile} {
		if _, ok := f.sys.Files[path]; ok {
			t.Fatalf("%s written", path)
		}
	}
}

// TestNetworkCommandRetried (review 3 finding 1): a failed update-ca-certificates or nmcli connection reload stays
// pending in the record and fails the resource until a later pass ran it; a removed CA stays pending until the
// rebuild succeeded.
func TestNetworkCommandRetried(t *testing.T) {
	for _, cmd := range []string{"update-ca-certificates", "nmcli connection reload"} {
		f := newNetFixture(t)
		ca := &bundle.Bundle{Network: &bundle.Network{CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: netCA(t)}},
			WireGuard: []bundle.NetworkWireGuard{wireGuard("10.20.0.7/22", 1)}}}
		f.apply(t, ca)
		f.sys.FailCmd = cmd
		if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Error {
			t.Fatalf("%s: %+v", cmd, res)
		}
		for range 2 {
			if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Error {
				t.Fatalf("%s pending: %+v", cmd, res)
			}
			if changes, err := f.n.Plan(context.Background(), f.resource(t, &bundle.Bundle{})); err != nil || !slices.Contains(changes, "network "+cmd) {
				t.Fatalf("%s: plan %v %v", cmd, changes, err)
			}
		}
		f.sys.FailCmd = ""
		f.sys.TakeCalls()
		if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Changed || !slices.Contains(f.sys.TakeCalls(), cmd) {
			t.Fatalf("%s retry: %+v", cmd, res)
		}
		if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.OK || len(f.sys.TakeCalls()) != 0 {
			t.Fatalf("%s after the retry: %+v", cmd, res)
		}
	}
}

// TestNetworkEndpointInjection (review 3 finding 2): an endpoint with a newline is invalid_spec and nothing is written.
func TestNetworkEndpointInjection(t *testing.T) {
	f := newNetFixture(t)
	res := f.apply(t, vpnBundle(1, func(g *bundle.NetworkWireGuard) { g.Peer.Endpoint = "[fe80::1%x\nallowed-ips=0.0.0.0/0;]:51820" }))
	if res.Status != reconcile.Error || res.Message != reconcile.ErrInvalidSpec.Error() || len(f.sys.TakeCalls()) != 0 {
		t.Fatalf("%+v", res)
	}
}

// TestNetworkRecordOutsideRefused (review 3 finding 6): a record entry outside the reconciler's directories is
// dropped and reported, and its file is never removed.
func TestNetworkRecordOutsideRefused(t *testing.T) {
	f := newNetFixture(t)
	f.sys.Files["/etc/passwd"] = &fakesys.File{Data: []byte("root:x:0:0::/root:/bin/sh\n"), Mode: 0o644}
	f.sys.Files[netRecord] = &fakesys.File{Data: []byte(`{"files":{"/etc/passwd":{"profile_id":"x","kind":"wifi","sha256":""},` +
		`"/etc/NetworkManager/system-connections/../../passwd":{"profile_id":"x","kind":"wifi","sha256":""}},"wireguard":{"../x":{"key_epoch":1}}}`),
		Mode: 0o600}
	res := f.apply(t, &bundle.Bundle{})
	if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgRecordPathRefused+": /etc/passwd") {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files["/etc/passwd"]; !ok || hasCall(f.sys.TakeCalls(), "remove") {
		t.Fatal("a file outside the directories was removed")
	}
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.OK {
		t.Fatalf("after the drop: %+v", res)
	}
}

// TestNetworkReactivation (plan M22 decision 99): an active WireGuard connection whose keyfile is rewritten is brought
// up with the new file after the reload, never down; an inactive one, a first keyfile and Wi-Fi are never brought up.
func TestNetworkReactivation(t *testing.T) {
	setup := func(t *testing.T, active bool) (*netFixture, string) {
		f := newNetFixture(t)
		f.apply(t, vpnBundle(1))
		u := vpnUUID(t, f, netVPNKeyfile)
		if active {
			f.sys.ActiveConnections = []string{"aaaaaaaa-0000-4000-8000-000000000000", u}
		}
		f.sys.TakeCalls()
		return f, u
	}
	t.Run("new epoch active", func(t *testing.T) {
		f, u := setup(t, true)
		if res := f.apply(t, vpnBundle(2)); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		calls := f.sys.TakeCalls()
		order := []string{"nmcli -t -f UUID connection show --active", "write " + netKeyFile, "write " + netVPNKeyfile,
			"nmcli connection reload", "nmcli --wait 30 connection up uuid " + u}
		last := -1
		for _, c := range order {
			i := slices.Index(calls, c)
			if i <= last {
				t.Fatalf("calls %v: want the order %v", calls, order)
			}
			last = i
		}
		if hasCall(calls, "nmcli connection down") || strings.Contains(strings.Join(calls, " "), "aaaaaaaa") {
			t.Fatalf("calls %v", calls)
		}
		if strings.Contains(string(f.file(t, netRecord).Data), "reactivate") {
			t.Fatalf("pending left: %s", f.file(t, netRecord).Data)
		}
	})
	t.Run("new epoch inactive", func(t *testing.T) {
		f, _ := setup(t, false)
		f.apply(t, vpnBundle(2))
		if hasCall(f.sys.TakeCalls(), "nmcli --wait") {
			t.Fatal("inactive connection brought up")
		}
	})
	t.Run("endpoint changed active", func(t *testing.T) {
		f, u := setup(t, true)
		f.apply(t, vpnBundle(1, func(g *bundle.NetworkWireGuard) { g.Peer.Endpoint = "vpn2.example.com:51820" }))
		if !slices.Contains(f.sys.TakeCalls(), "nmcli --wait 30 connection up uuid "+u) {
			t.Fatal("no up after an endpoint change")
		}
	})
	t.Run("inactive at the second read", func(t *testing.T) {
		f, u := setup(t, true)
		f.sys.NmcliHook = func(cmd string) {
			if cmd == "nmcli connection reload" {
				f.sys.ActiveConnections = nil
			}
		}
		if res := f.apply(t, vpnBundle(2)); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		if slices.Contains(f.sys.TakeCalls(), "nmcli --wait 30 connection up uuid "+u) {
			t.Fatal("a connection the user disconnected was brought up")
		}
	})
	t.Run("first keyfile", func(t *testing.T) {
		f := newNetFixture(t)
		f.sys.ActiveConnections = []string{"aaaaaaaa-0000-4000-8000-000000000000"}
		f.apply(t, vpnBundle(1))
		if hasCall(f.sys.TakeCalls(), "nmcli --wait") {
			t.Fatal("first keyfile brought up")
		}
	})
	t.Run("wifi", func(t *testing.T) {
		f := newNetFixture(t)
		b := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{pskWiFi()}}}
		b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
		f.apply(t, b)
		f.sys.ActiveConnections = []string{vpnUUID(t, f, netWiFiKeyfile)}
		w := pskWiFi()
		w.SSID = "Moved"
		b.Network.WiFi = []bundle.NetworkWiFi{w}
		f.sys.TakeCalls()
		f.apply(t, b)
		if hasCall(f.sys.TakeCalls(), "nmcli --wait") {
			t.Fatal("Wi-Fi brought up")
		}
	})
	t.Run("rename active", func(t *testing.T) {
		f, u := setup(t, true)
		if res := f.apply(t, vpnBundle(1, func(g *bundle.NetworkWireGuard) { g.Name = "vpn2" })); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		calls := f.sys.TakeCalls()
		if hasCall(calls, "nmcli connection down") || !slices.Contains(calls, "nmcli --wait 30 connection up uuid "+u) ||
			slices.Index(calls, "nmcli connection reload") > slices.Index(calls, "nmcli --wait 30 connection up uuid "+u) {
			t.Fatalf("calls %v", calls)
		}
		if _, ok := f.sys.Files[netVPNKeyfile]; ok {
			t.Fatal("old keyfile left")
		}
	})
	t.Run("report-only", func(t *testing.T) {
		f, _ := setup(t, true)
		changes, err := f.n.Plan(context.Background(), f.resource(t, vpnBundle(2)))
		if err != nil || !slices.Contains(changes, "reactivate connection paddock-vpn") || len(f.sys.TakeCalls()) != 0 {
			t.Fatalf("plan %v %v", changes, err)
		}
	})
}

// TestNetworkReactivationRetry (decision 99 point 5): a failed up fails the resource with reactivate_failed and is
// retried after 60, 300 and 900 seconds; the fourth failure ends the attempts. A second profile still applies. When
// the failed up left the connection down, the retries bring it up although it is not active; when it stayed active
// and the user disconnects before the retry, the retry runs no up and reports nothing.
func TestNetworkReactivationRetry(t *testing.T) {
	type fixture struct {
		f     *netFixture
		up    string
		b     *bundle.Bundle
		clock *time.Time
	}
	start := func(t *testing.T, leftDown bool) fixture {
		f := newNetFixture(t)
		clock := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
		f.n.Now = func() time.Time { return clock }
		f.apply(t, vpnBundle(1))
		u := vpnUUID(t, f, netVPNKeyfile)
		f.sys.ActiveConnections = []string{u}
		up := "nmcli --wait 30 connection up uuid " + u
		f.sys.FailCmd = up
		f.sys.NmcliHook = func(cmd string) {
			if cmd == up && f.sys.FailCmd == up && leftDown {
				f.sys.ActiveConnections = nil
			}
		}
		b := vpnBundle(2)
		b.Network.CACertificates = []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: netCA(t)}}
		f.sys.TakeCalls()
		res := f.apply(t, b)
		if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgReactivateFailed+": "+netWGID) {
			t.Fatalf("%+v", res)
		}
		if _, ok := f.sys.Files[netCAFile]; !ok {
			t.Fatal("the other profile was not applied")
		}
		if got := strings.Contains(string(f.file(t, netRecord).Data), `"reactivate_left_down":true`); got != leftDown {
			t.Fatalf("left down %v in %s", got, f.file(t, netRecord).Data)
		}
		return fixture{f, up, b, &clock}
	}
	pass := func(t *testing.T, x fixture, after time.Duration, wantUp bool, want reconcile.Status) {
		t.Helper()
		*x.clock = x.clock.Add(after)
		x.f.sys.TakeCalls()
		res := x.f.apply(t, x.b)
		ran := slices.Contains(x.f.sys.TakeCalls(), x.up)
		if ran != wantUp || res.Status != want {
			t.Fatalf("after %v: up %v, %+v", after, ran, res)
		}
		if want == reconcile.Error && !strings.Contains(res.Message, reconcile.MsgReactivateFailed) {
			t.Fatalf("after %v: %+v", after, res)
		}
	}
	t.Run("left down", func(t *testing.T) {
		x := start(t, true)
		pass(t, x, 30*time.Second, false, reconcile.Error)
		pass(t, x, 30*time.Second, true, reconcile.Error) // inactive, but left down by the agent; next in 300 s
		pass(t, x, 299*time.Second, false, reconcile.Error)
		pass(t, x, time.Second, true, reconcile.Error)     // next in 900 s
		pass(t, x, 900*time.Second, true, reconcile.Error) // fourth failure: given up
		pass(t, x, time.Hour, false, reconcile.OK)
	})
	t.Run("user disconnected", func(t *testing.T) {
		x := start(t, false)
		x.f.sys.ActiveConnections = nil
		pass(t, x, time.Minute, false, reconcile.Changed)
		pass(t, x, time.Hour, false, reconcile.OK)
	})
	t.Run("still active", func(t *testing.T) {
		x := start(t, false)
		x.f.sys.FailCmd = ""
		pass(t, x, time.Minute, true, reconcile.Changed)
	})
	t.Run("reload fails", func(t *testing.T) {
		x := start(t, false)
		x.f.sys.FailCmd = ""
		pass(t, x, time.Minute, true, reconcile.Changed)
		x.f.sys.FailCmd = "nmcli connection reload"
		x.b = vpnBundle(3)
		x.f.sys.TakeCalls()
		x.f.apply(t, x.b)
		if hasCall(x.f.sys.TakeCalls(), "nmcli --wait") {
			t.Fatal("up after a failed reload")
		}
		x.f.sys.FailCmd = ""
		pass(t, x, 0, true, reconcile.Changed)
	})
	t.Run("two due profiles", func(t *testing.T) {
		f := newNetFixture(t)
		a, c := wireGuard("10.20.0.7/22", 1), wireGuard("10.22.0.7/22", 1)
		c.ID, c.Name = "0193c1a2-7b3c-7d4e-8f90-1a2b3c4d5e6f", "vpn-c"
		f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{c, a}}})
		ua, uc := vpnUUID(t, f, netVPNKeyfile), vpnUUID(t, f, "/etc/NetworkManager/system-connections/paddock-vpn-c.nmconnection")
		f.sys.ActiveConnections = []string{ua, uc}
		a.KeyEpoch, c.KeyEpoch = 2, 2
		f.sys.TakeCalls()
		f.apply(t, &bundle.Bundle{Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{c, a}}})
		var ups []string
		for _, call := range f.sys.TakeCalls() {
			if strings.HasPrefix(call, "nmcli --wait 30 connection up uuid ") {
				ups = append(ups, call)
			}
		}
		if len(ups) != 2 {
			t.Fatalf("ups %v", ups)
		}
	})
}

// TestNetworkReactivationPending (decision 99 points 4 and 6): a pending reactivation found at the start of a pass
// (crash case) is completed without a write; one whose profile left the bundle or is held for name_conflict is
// cleared without an up; a held profile with a new epoch gets no key, no write and no up; a WireGuard connection not
// in the record is never brought up or down.
func TestNetworkReactivationPending(t *testing.T) {
	pending := func(t *testing.T) (*netFixture, string) {
		f := newNetFixture(t)
		f.apply(t, vpnBundle(1))
		u := vpnUUID(t, f, netVPNKeyfile)
		var rec map[string]any
		if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
			t.Fatal(err)
		}
		rec["wireguard"].(map[string]any)[netWGID].(map[string]any)["reactivate_not_before"] = "2026-01-01T00:00:00Z"
		data, _ := json.Marshal(rec)
		f.sys.Files[netRecord].Data = data
		f.sys.ActiveConnections = []string{u, "bbbbbbbb-0000-4000-8000-000000000000"}
		f.sys.TakeCalls()
		return f, u
	}
	t.Run("crash", func(t *testing.T) {
		f, u := pending(t)
		if res := f.apply(t, vpnBundle(1)); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		calls := f.sys.TakeCalls()
		if !slices.Contains(calls, "nmcli --wait 30 connection up uuid "+u) || hasCall(calls, "write "+netVPNKeyfile) ||
			strings.Contains(strings.Join(calls, " "), "bbbbbbbb") {
			t.Fatalf("calls %v", calls)
		}
	})
	t.Run("crash inactive", func(t *testing.T) {
		f, _ := pending(t)
		f.sys.ActiveConnections = nil
		f.apply(t, vpnBundle(1))
		if hasCall(f.sys.TakeCalls(), "nmcli --wait") || strings.Contains(string(f.file(t, netRecord).Data), "reactivate") {
			t.Fatal("an inactive connection was brought up or its state kept")
		}
	})
	t.Run("left the bundle", func(t *testing.T) {
		f, u := pending(t)
		f.apply(t, &bundle.Bundle{})
		calls := f.sys.TakeCalls()
		if hasCall(calls, "nmcli --wait") || !slices.Contains(calls, "nmcli connection down uuid "+u) {
			t.Fatalf("calls %v", calls)
		}
	})
	t.Run("name conflict", func(t *testing.T) {
		f, _ := pending(t)
		b := vpnBundle(1)
		wifi := pskWiFi()
		wifi.Name = "vpn"
		b.Network.WiFi = []bundle.NetworkWiFi{wifi}
		b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
		f.apply(t, b)
		if hasCall(f.sys.TakeCalls(), "nmcli --wait") || strings.Contains(string(f.file(t, netRecord).Data), "reactivate") {
			t.Fatal("pending reactivation of a conflicting profile kept or run")
		}
	})
	t.Run("held new epoch", func(t *testing.T) {
		f := newNetFixture(t)
		_, otherPub, err := secretbox.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		withPSK := func(g *bundle.NetworkWireGuard) { g.Peer.PresharedKeySecretID = netPresharID }
		b := vpnBundle(1, withPSK)
		b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPresharID, netGateway)}
		f.apply(t, b)
		f.sys.ActiveConnections = []string{vpnUUID(t, f, netVPNKeyfile)}
		f.sys.TakeCalls()
		b = vpnBundle(2, withPSK)
		b.Secrets = []bundle.Secret{seal(t, otherPub, netDevice, netPresharID, netGateway)}
		f.apply(t, b)
		if calls := f.sys.TakeCalls(); hasCall(calls, "write") || hasCall(calls, "nmcli --wait") {
			t.Fatalf("calls %v", calls)
		}
	})
}

// pendingReactivation sets a pending reactivation of the test profile in the record.
func pendingReactivation(t *testing.T, f *netFixture, leftDown bool, notBefore string) {
	t.Helper()
	var rec map[string]any
	if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
		t.Fatal(err)
	}
	w := rec["wireguard"].(map[string]any)[netWGID].(map[string]any)
	w["reactivate_not_before"], w["reactivate_attempts"], w["reactivate_left_down"] = notBefore, 1, leftDown
	data, _ := json.Marshal(rec)
	f.sys.Files[netRecord].Data = data
}

// TestNetworkLeftBundleNeverUp (review 4 finding 1, review 5 finding 3, decision 99 point 6): a pending reactivation
// of a profile that left the bundle is cleared before anything runs: no up, also when the agent's own failed up left
// the connection down and when the removal of its keyfile fails, and no reactivate_failed.
func TestNetworkLeftBundleNeverUp(t *testing.T) {
	for name, tc := range map[string]struct {
		leftDown   bool
		notBefore  string
		failRemove bool
	}{
		"left down":      {true, "2026-01-01T00:00:00Z", false},
		"removal fails":  {true, "2026-01-01T00:00:00Z", true},
		"retry pending":  {false, "2999-01-01T00:00:00Z", false},
		"retry and busy": {false, "2999-01-01T00:00:00Z", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNetFixture(t)
			f.apply(t, vpnBundle(1))
			pendingReactivation(t, f, tc.leftDown, tc.notBefore)
			if tc.failRemove {
				f.sys.FailRemove = netVPNKeyfile
			}
			f.sys.TakeCalls()
			res := f.apply(t, &bundle.Bundle{})
			if hasCall(f.sys.TakeCalls(), "nmcli --wait") || strings.Contains(res.Message, reconcile.MsgReactivateFailed) {
				t.Fatalf("%+v", res)
			}
			if strings.Contains(string(f.file(t, netRecord).Data), "reactivate") {
				t.Fatalf("pending state kept: %s", f.file(t, netRecord).Data)
			}
		})
	}
}

// TestNetworkWriteFailsNoUp (review 5 finding 2): a keyfile write that fails every pass never brings the connection
// up: the keyfile did not change.
func TestNetworkWriteFailsNoUp(t *testing.T) {
	f := newNetFixture(t)
	f.apply(t, vpnBundle(1))
	f.sys.ActiveConnections = []string{vpnUUID(t, f, netVPNKeyfile)}
	f.sys.FailWrite = netVPNKeyfile
	f.sys.TakeCalls()
	for range 4 {
		if res := f.apply(t, vpnBundle(2)); res.Status != reconcile.Error {
			t.Fatalf("%+v", res)
		}
	}
	if hasCall(f.sys.TakeCalls(), "nmcli --wait") {
		t.Fatal("up although the keyfile never changed")
	}
}

// TestNetworkFirstListFails (review 4 finding 2, review 5 finding 4): when the first active list fails, the second
// one after the reload decides alone; when both fail, nothing is brought up and the failure is reported.
func TestNetworkFirstListFails(t *testing.T) {
	const list = "nmcli -t -f UUID connection show --active"
	t.Run("second read decides", func(t *testing.T) {
		f := newNetFixture(t)
		f.apply(t, vpnBundle(1))
		u := vpnUUID(t, f, netVPNKeyfile)
		f.sys.ActiveConnections = []string{u}
		f.sys.FailCmd = list
		f.sys.NmcliHook = func(cmd string) {
			if cmd == list {
				f.sys.FailCmd = ""
			}
		}
		f.sys.TakeCalls()
		f.apply(t, vpnBundle(2))
		if !slices.Contains(f.sys.TakeCalls(), "nmcli --wait 30 connection up uuid "+u) {
			t.Fatal("rotated active tunnel not reactivated")
		}
	})
	t.Run("not active at the second read", func(t *testing.T) {
		f := newNetFixture(t)
		f.apply(t, vpnBundle(1))
		f.sys.FailCmd = list
		f.sys.NmcliHook = func(cmd string) {
			if cmd == list {
				f.sys.FailCmd = ""
			}
		}
		f.sys.TakeCalls()
		f.apply(t, vpnBundle(2))
		if hasCall(f.sys.TakeCalls(), "nmcli --wait") {
			t.Fatal("inactive connection brought up")
		}
	})
	t.Run("both fail", func(t *testing.T) {
		f := newNetFixture(t)
		f.apply(t, vpnBundle(1))
		f.sys.ActiveConnections = []string{vpnUUID(t, f, netVPNKeyfile)}
		f.sys.FailCmd = list
		f.sys.TakeCalls()
		res := f.apply(t, vpnBundle(2))
		if res.Status != reconcile.Error || !strings.Contains(res.Message, "nmcli active connections") || hasCall(f.sys.TakeCalls(), "nmcli --wait") {
			t.Fatalf("%+v", res)
		}
	})
}

// checkNMRequired is a validator for the properties NetworkManager's libnm requires of a keyfile (plan M22 amendment
// 2026-12-17 e, rules R1 to R5); it reads the text only and does not look at what the renderer intends.
func checkNMRequired(keyfile []byte) error {
	sections := map[string]map[string][]string{}
	var cur map[string][]string
	for _, line := range strings.Split(string(keyfile), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			name := line[1 : len(line)-1]
			if sections[name] == nil {
				sections[name] = map[string][]string{}
			}
			cur = sections[name]
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok || cur == nil {
				return fmt.Errorf("unparsable line %q", line)
			}
			cur[k] = append(cur[k], v)
		}
	}
	val := func(section, key string) string {
		if v := sections[section][key]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	for _, key := range []string{"id", "uuid", "type"} {
		if val("connection", key) == "" {
			return fmt.Errorf("R1: [connection] %s is missing or empty", key)
		}
	}
	if val("connection", "type") == "wifi" && val("wifi", "ssid") == "" {
		return errors.New("R2: [wifi] ssid is missing or empty")
	}
	if val("wifi-security", "key-mgmt") != "wpa-eap" {
		return nil
	}
	var methods []string
	for _, m := range strings.Split(val("802-1x", "eap"), ";") {
		if m != "" {
			methods = append(methods, m)
		}
	}
	if len(methods) == 0 {
		return errors.New("R3: [802-1x] eap is missing or empty")
	}
	if slices.Contains(methods, "peap") || slices.Contains(methods, "ttls") {
		if val("802-1x", "identity") == "" {
			return errors.New("R4: [802-1x] identity is missing or empty")
		}
		if len(sections["802-1x"]["phase2-auth"])+len(sections["802-1x"]["phase2-autheap"]) != 1 {
			return errors.New("R5: [802-1x] needs exactly one of phase2-auth and phase2-autheap")
		}
	}
	return nil
}

// TestNetworkKeyfileNMRequiredProperties (PDK-1442): every keyfile the reconciler writes satisfies the properties
// NetworkManager requires, and the validator itself fails on the shapes NetworkManager refused on the test VMs.
func TestNetworkKeyfileNMRequiredProperties(t *testing.T) {
	type profile struct {
		name string
		wifi bundle.NetworkWiFi
		path string
	}
	var profiles []profile
	profiles = append(profiles, profile{"psk", pskWiFi(), netWiFiKeyfile})
	for _, method := range []string{bundle.EAPMethodPEAP, bundle.EAPMethodTTLS} {
		withAnon := eapWiFi(method)
		noAnon := eapWiFi(method)
		noAnon.EAP.AnonymousIdentity = ""
		profiles = append(profiles, profile{method + " anonymous", withAnon, netCorpKeyfile}, profile{method + " plain", noAnon, netCorpKeyfile})
	}
	for _, p := range profiles {
		t.Run(p.name, func(t *testing.T) {
			f := newNetFixture(t)
			b := &bundle.Bundle{Network: &bundle.Network{
				CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: netCA(t)}},
				WiFi:           []bundle.NetworkWiFi{p.wifi},
			}}
			b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
			if res := f.apply(t, b); res.Status != reconcile.Changed {
				t.Fatalf("%+v", res)
			}
			if err := checkNMRequired(f.file(t, p.path).Data); err != nil {
				t.Fatalf("%v\n%s", err, f.file(t, p.path).Data)
			}
		})
	}

	const head = "[connection]\nid=x\nuuid=u\ntype=wifi\n[wifi]\nssid=Corp\n[wifi-security]\nkey-mgmt=wpa-eap\n"
	for name, c := range map[string]struct{ body, rule string }{
		"peap without identity":             {"[802-1x]\neap=peap;\nphase2-auth=mschapv2\n", "R4"},
		"peap with anonymous identity only": {"[802-1x]\neap=peap;\nphase2-auth=mschapv2\nanonymous-identity=anonymous\n", "R4"},
		"ttls with anonymous identity only": {"[802-1x]\neap=ttls;\nphase2-auth=pap\nanonymous-identity=anonymous\n", "R4"},
		"empty identity":                    {"[802-1x]\neap=peap;\nphase2-auth=mschapv2\nidentity=\n", "R4"},
		"double phase2":                     {"[802-1x]\neap=peap;\nphase2-auth=mschapv2\nphase2-autheap=mschapv2\nidentity=u\n", "R5"},
		"no phase2":                         {"[802-1x]\neap=ttls;\nidentity=u\n", "R5"},
		"no 802-1x section":                 {"", "R3"},
		"method list without identity":      {"[802-1x]\neap=tls;peap;\nphase2-auth=mschapv2\n", "R4"},
	} {
		err := checkNMRequired([]byte(head + c.body))
		if err == nil || !strings.Contains(err.Error(), c.rule) {
			t.Fatalf("%s: want an error naming %s, got %v", name, c.rule, err)
		}
	}
	if err := checkNMRequired([]byte(head + "[802-1x]\neap=peap;\nphase2-auth=mschapv2\nidentity=u\n")); err != nil {
		t.Fatalf("a valid keyfile: %v", err)
	}
}

// TestNetworkEAPIdentityDrift (decision 34, PDK-1442): an identity set by hand in the keyfile is rewritten to the
// placeholder with one reload when NetworkManager reports no identity for the connection (decision 109 point 4).
func TestNetworkEAPIdentityDrift(t *testing.T) {
	f := newNetFixture(t)
	b := &bundle.Bundle{Network: &bundle.Network{
		CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: netCA(t)}},
		WiFi:           []bundle.NetworkWiFi{eapWiFi(bundle.EAPMethodPEAP)},
	}}
	f.apply(t, b)
	want := slices.Clone(f.file(t, netCorpKeyfile).Data)
	if !bytes.Contains(want, []byte("\nidentity=username-not-set\n")) {
		t.Fatalf("%s", want)
	}
	f.sys.TakeCalls()
	f.sys.Files[netCorpKeyfile].Data = bytes.Replace(want, []byte("identity=username-not-set"), []byte("identity=alice"), 1)
	if res := f.apply(t, b); res.Status != reconcile.Changed || !bytes.Equal(f.file(t, netCorpKeyfile).Data, want) {
		t.Fatalf("%+v", res)
	}
	reloads := 0
	for _, c := range f.sys.TakeCalls() {
		if c == "nmcli connection reload" {
			reloads++
		}
	}
	if reloads != 1 {
		t.Fatalf("reloads %d", reloads)
	}
}

// identitySys is the fake system with an answer to the identity query of plan M22 decision 109 point 4: reply gets the
// connection UUID and returns stdout and the exit code. The call is still logged, and FailCmd still fails it.
type identitySys struct {
	*fakesys.System
	reply func(uuid string) (string, int)
}

const identityQuery = "nmcli --escape no -g 802-1x.identity connection show uuid "

func (s *identitySys) Nmcli(ctx context.Context, args ...string) (string, int, error) {
	out, exit, err := s.System.Nmcli(ctx, args...)
	if err != nil || exit != 0 || !strings.HasPrefix("nmcli "+strings.Join(args, " "), identityQuery) || s.reply == nil {
		return out, exit, err
	}
	out, exit = s.reply(args[len(args)-1])
	return out, exit, nil
}

// replies answers the identity query with out and exit.
func replies(out string, exit int) func(string) (string, int) {
	return func(string) (string, int) { return out, exit }
}

// takeBackFixture is a network reconciler on a fake system that answers the identity query, with the wpa_eap test
// profile (PEAP) and the PSK profile applied.
type takeBackFixture struct {
	*netFixture
	id   *identitySys
	b    *bundle.Bundle
	uuid string
}

func newTakeBackFixture(t *testing.T) *takeBackFixture {
	t.Helper()
	f := &takeBackFixture{netFixture: newNetFixture(t)}
	f.id = &identitySys{System: f.sys, reply: replies("Error: no such connection\n", 10)}
	f.n.Sys = f.id
	f.b = &bundle.Bundle{Network: &bundle.Network{
		CACertificates: []bundle.NetworkCA{{ID: netCAID, Name: "corp-ca", PEM: netCA(t)}},
		WiFi:           []bundle.NetworkWiFi{pskWiFi(), eapWiFi(bundle.EAPMethodPEAP)},
	}}
	f.b.Secrets = []bundle.Secret{seal(t, f.encPub, netDevice, netPSKID, netPSKValue)}
	if res := f.apply(t, f.b); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	f.uuid = vpnUUID(t, f.netFixture, netCorpKeyfile)
	f.sys.TakeCalls()
	return f
}

func netplanYAML(uuid string) string { return "/etc/netplan/90-NM-" + uuid + ".yaml" }

// netplanRun is the /run file of a copy: suffixed by the connection's name for Wi-Fi, without a suffix for WireGuard
// (decision 126).
func netplanRun(uuid, name string) string {
	if name == "vpn" {
		return "/run/NetworkManager/system-connections/netplan-NM-" + uuid + ".nmconnection"
	}
	return "/run/NetworkManager/system-connections/netplan-NM-" + uuid + "-paddock-" + name + ".nmconnection"
}

// move makes the netplan copy of the connection uuid, as NetworkManager does on Ubuntu when a user edits it (fact 2
// of plan M22 amendment 2026-12-17 e); with dropKeyfile, Paddock's keyfile is deleted as NetworkManager does.
func move(f *netFixture, uuid, name, keyfile string, dropKeyfile bool) {
	f.sys.Files[netplanYAML(uuid)] = &fakesys.File{Data: []byte("network:\n  version: 2\n"), Mode: 0o600}
	f.sys.Files[netplanRun(uuid, name)] = &fakesys.File{Data: []byte("[connection]\nid=paddock-" + name + "\n"), Mode: 0o600}
	if dropKeyfile {
		delete(f.sys.Files, keyfile)
	}
}

func (f *netFixture) moved(uuid, name string) bool {
	_, yaml := f.sys.Files[netplanYAML(uuid)]
	_, run := f.sys.Files[netplanRun(uuid, name)]
	return yaml || run
}

func (f *netFixture) eapIdentity(t *testing.T) map[string]string {
	t.Helper()
	var rec struct {
		EAPIdentity map[string]string `json:"eap_identity"`
	}
	if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec.EAPIdentity
}

func count(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

// TestNetworkTakeBackNotMoved (decision 108, unit test 1): a device without a netplan copy and with its files as
// wanted calls no command, also no identity query.
func TestNetworkTakeBackNotMoved(t *testing.T) {
	f := newTakeBackFixture(t)
	if res := f.apply(t, f.b); res.Status != reconcile.OK {
		t.Fatalf("%+v", res)
	}
	if calls := f.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("an unchanged pass called %v", calls)
	}
}

// TestNetworkTakeBackEAP (decisions 109 and 110, unit tests 2 and 3): a moved wpa_eap connection is taken back with
// the identity NetworkManager reports, or with the placeholder when it has no such connection; both files of the copy
// are removed and one reload follows. The next pass calls nothing.
func TestNetworkTakeBackEAP(t *testing.T) {
	for name, tc := range map[string]struct {
		out      string
		exit     int
		identity string
	}{
		"identity read": {"alice\n", 0, "alice"},
		"no connection": {"Error: no such connection\n", 10, "username-not-set"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTakeBackFixture(t)
			move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
			f.id.reply = replies(tc.out, tc.exit)
			if res := f.apply(t, f.b); res.Status != reconcile.Changed {
				t.Fatalf("%+v", res)
			}
			data := f.file(t, netCorpKeyfile).Data
			if !bytes.Contains(data, []byte("\nidentity="+tc.identity+"\n")) {
				t.Fatalf("keyfile %s", data)
			}
			if err := checkNMRequired(data); err != nil {
				t.Fatal(err)
			}
			if f.moved(f.uuid, "corp") {
				t.Fatal("netplan copy left")
			}
			calls := f.sys.TakeCalls()
			if count(calls, "nmcli connection reload") != 1 || count(calls, identityQuery+f.uuid) != 1 {
				t.Fatalf("calls %v", calls)
			}
			write, rmYAML, reload := slices.Index(calls, "write "+netCorpKeyfile), slices.Index(calls, "remove "+netplanYAML(f.uuid)),
				slices.Index(calls, "nmcli connection reload")
			if slices.Index(calls, identityQuery+f.uuid) > write || write > rmYAML || rmYAML > reload ||
				!slices.Contains(calls, "remove "+netplanRun(f.uuid, "corp")) {
				t.Fatalf("calls %v: want query, write, remove, reload", calls)
			}
			if got := f.eapIdentity(t)[netWiFi2ID]; tc.exit == 0 && got != "alice" || tc.exit != 0 && got != "" {
				t.Fatalf("recorded %q", got)
			}
			if res := f.apply(t, f.b); res.Status != reconcile.OK {
				t.Fatalf("next pass %+v", res)
			}
			if calls := f.sys.TakeCalls(); len(calls) != 0 {
				t.Fatalf("next pass called %v", calls)
			}
		})
	}
}

// TestNetworkTakeBackIdentityUnread (decision 109 point 4, unit test 4): an identity query that fails skips the
// profile: no keyfile write, the copy stays, the resource fails, and the PSK profile of the section is still written.
func TestNetworkTakeBackIdentityUnread(t *testing.T) {
	f := newTakeBackFixture(t)
	move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
	f.sys.FailCmd = identityQuery + f.uuid
	psk := pskWiFi()
	psk.SSID = "Office 2"
	f.b.Network.WiFi[0] = psk
	res := f.apply(t, f.b)
	if res.Status != reconcile.Error || !strings.Contains(res.Message, "network "+netCorpKeyfile+": "+reconcile.MsgIdentityUnread) {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files[netCorpKeyfile]; ok {
		t.Fatal("keyfile written although the identity was not read")
	}
	if _, ok := f.sys.Files[netplanYAML(f.uuid)]; !ok || !f.moved(f.uuid, "corp") {
		t.Fatal("netplan copy removed")
	}
	if _, ok := f.sys.Files[netplanRun(f.uuid, "corp")]; !ok {
		t.Fatal("netplan copy removed")
	}
	if !bytes.Contains(f.file(t, netWiFiKeyfile).Data, []byte("ssid=Office 2\n")) {
		t.Fatal("the PSK profile was not written")
	}
}

// TestNetworkIdentityInPlace (decision 109 points 2 and 4, unit test 5): a keyfile changed in place is rewritten with
// the identity NetworkManager reports; the placeholder or an empty value keeps the recorded identity.
func TestNetworkIdentityInPlace(t *testing.T) {
	f := newTakeBackFixture(t)
	tamper := func() {
		f.sys.Files[netCorpKeyfile].Data = append(slices.Clone(f.file(t, netCorpKeyfile).Data), "[proxy]\nmethod=none\n"...)
	}
	tamper()
	f.id.reply = replies("bob\n", 0)
	if res := f.apply(t, f.b); res.Status != reconcile.Changed || !bytes.Contains(f.file(t, netCorpKeyfile).Data, []byte("\nidentity=bob\n")) {
		t.Fatalf("%+v %s", res, f.file(t, netCorpKeyfile).Data)
	}
	tamper()
	f.id.reply = replies("alice\n", 0)
	f.apply(t, f.b)
	for _, out := range []string{"username-not-set\n", "\n", ""} {
		tamper()
		f.id.reply = replies(out, 0)
		if res := f.apply(t, f.b); res.Status != reconcile.Changed {
			t.Fatalf("%q: %+v", out, res)
		}
		if !bytes.Contains(f.file(t, netCorpKeyfile).Data, []byte("\nidentity=alice\n")) || f.eapIdentity(t)[netWiFi2ID] != "alice" {
			t.Fatalf("%q: the recorded identity was not kept: %s", out, f.file(t, netCorpKeyfile).Data)
		}
	}
}

// TestNetworkIdentityInvalid (decision 109 point 3, unit test 6): an identity with a control character, U+007F, more
// than 255 bytes or invalid UTF-8 is never recorded or rendered; a leading space and a backslash are escaped.
func TestNetworkIdentityInvalid(t *testing.T) {
	for _, v := range []string{"a\nb", "a\x7fb", "a\tb", strings.Repeat("x", 256), "al\xffice"} {
		f := newTakeBackFixture(t)
		move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
		f.id.reply = replies(v+"\n", 0)
		if res := f.apply(t, f.b); res.Status != reconcile.Changed {
			t.Fatalf("%q: %+v", v, res)
		}
		if data := f.file(t, netCorpKeyfile).Data; !bytes.Contains(data, []byte("\nidentity=username-not-set\n")) {
			t.Fatalf("%q: %s", v, data)
		}
		if len(f.eapIdentity(t)) != 0 {
			t.Fatalf("%q recorded", v)
		}
	}
	for _, c := range []struct{ v, line string }{{" alice", `identity=\salice`}, {`CORP\alice`, `identity=CORP\\alice`},
		{strings.Repeat("x", 255), "identity=" + strings.Repeat("x", 255)}} {
		v, line := c.v, c.line
		f := newTakeBackFixture(t)
		move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
		f.id.reply = replies(v+"\n", 0)
		f.apply(t, f.b)
		data := f.file(t, netCorpKeyfile).Data
		if !bytes.Contains(data, []byte("\n"+line+"\n")) || f.eapIdentity(t)[netWiFi2ID] != v {
			t.Fatalf("%q: %s", v, data)
		}
		if err := checkNMRequired(data); err != nil {
			t.Fatal(err)
		}
	}
}

// TestNetworkTakeBackYAMLOnly (decision 110 point 1, unit test 7): a copy next to a keyfile that is already as wanted
// is removed without a write, with one reload.
func TestNetworkTakeBackYAMLOnly(t *testing.T) {
	f := newTakeBackFixture(t)
	f.sys.Files[netplanYAML(f.uuid)] = &fakesys.File{Data: []byte("network:\n"), Mode: 0o600}
	if res := f.apply(t, f.b); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	calls := f.sys.TakeCalls()
	if hasCall(calls, "write /etc/NetworkManager") || count(calls, "nmcli connection reload") != 1 ||
		!slices.Contains(calls, "remove "+netplanYAML(f.uuid)) {
		t.Fatalf("calls %v", calls)
	}

	// WireGuard: only the suffix-less /run file, no YAML (decision 126).
	g := newNetFixture(t)
	g.apply(t, vpnBundle(1))
	u := vpnUUID(t, g, netVPNKeyfile)
	run := netplanRun(u, "vpn")
	g.sys.Files[run] = &fakesys.File{Data: []byte("[connection]\n"), Mode: 0o600}
	g.sys.TakeCalls()
	if res := g.apply(t, vpnBundle(1)); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	calls = g.sys.TakeCalls()
	if _, ok := g.sys.Files[run]; ok || !slices.Contains(calls, "remove "+run) || count(calls, "nmcli connection reload") != 1 ||
		hasCall(calls, "write /etc/NetworkManager") {
		t.Fatalf("calls %v", calls)
	}
}

// TestNetworkTakeBackHeld (decision 110 point 2, unit test 8): a held profile that is moved keeps its copy, and its
// identity is not read.
func TestNetworkTakeBackHeld(t *testing.T) {
	f := newTakeBackFixture(t)
	pskUUID := vpnUUID(t, f.netFixture, netWiFiKeyfile)
	move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
	move(f.netFixture, pskUUID, "office", netWiFiKeyfile, true)
	_, otherPub, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f.b.Network.CACertificates = nil
	f.b.Secrets = []bundle.Secret{seal(t, otherPub, netDevice, netPSKID, netPSKValue)}
	if res := f.apply(t, f.b); res.Status != reconcile.Error {
		t.Fatalf("%+v", res)
	}
	calls := f.sys.TakeCalls()
	if hasCall(calls, "remove") || hasCall(calls, identityQuery) {
		t.Fatalf("calls %v", calls)
	}
	if !f.moved(f.uuid, "corp") || !f.moved(pskUUID, "office") {
		t.Fatal("copy of a held profile removed")
	}
	if changes, _ := f.n.Plan(context.Background(), f.resource(t, f.b)); hasCall(changes, "network take back") {
		t.Fatalf("plan %v", changes)
	}
}

// TestNetworkTakeBackLeftBundle (decisions 109 point 1 and 110 point 3, unit test 9): a moved profile that left the
// bundle loses its keyfile, its copy and its recorded identity, also when NetworkManager already deleted the keyfile.
func TestNetworkTakeBackLeftBundle(t *testing.T) {
	for _, dropKeyfile := range []bool{false, true} {
		f := newTakeBackFixture(t)
		move(f.netFixture, f.uuid, "corp", netCorpKeyfile, dropKeyfile)
		f.id.reply = replies("alice\n", 0)
		if f.apply(t, f.b); f.eapIdentity(t)[netWiFi2ID] != "alice" {
			t.Fatal("identity not recorded")
		}
		move(f.netFixture, f.uuid, "corp", netCorpKeyfile, dropKeyfile)
		if changes, err := f.n.Plan(context.Background(), f.resource(t, &bundle.Bundle{})); err != nil ||
			!slices.Contains(changes, "network take back paddock-corp") {
			t.Fatalf("plan %v %v", changes, err)
		}
		f.sys.TakeCalls()
		if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		if _, ok := f.sys.Files[netCorpKeyfile]; ok || f.moved(f.uuid, "corp") || len(f.eapIdentity(t)) != 0 {
			t.Fatalf("drop %v: keyfile, copy or identity left: %s", dropKeyfile, f.file(t, netRecord).Data)
		}
		if hasCall(f.sys.TakeCalls(), identityQuery) {
			t.Fatal("identity of a profile that left the bundle was read")
		}
	}
}

// TestNetworkTakeBackWireGuard (decision 110 point 4, unit test 10): taking back a moved WireGuard connection that was
// active brings it up with Paddock's keyfile after the reload; an inactive one is not brought up; while the guard holds
// the profile, the keyfile taken back has autoconnect=false.
func TestNetworkTakeBackWireGuard(t *testing.T) {
	for _, active := range []bool{true, false} {
		f := newNetFixture(t)
		f.apply(t, vpnBundle(1))
		u := vpnUUID(t, f, netVPNKeyfile)
		want := slices.Clone(f.file(t, netVPNKeyfile).Data)
		if active {
			f.sys.ActiveConnections = []string{u}
		}
		move(f, u, "vpn", netVPNKeyfile, true)
		f.sys.TakeCalls()
		if res := f.apply(t, vpnBundle(1)); res.Status != reconcile.Changed || !bytes.Equal(f.file(t, netVPNKeyfile).Data, want) {
			t.Fatalf("active %v: %+v", active, res)
		}
		calls := f.sys.TakeCalls()
		up := "nmcli --wait 30 connection up uuid " + u
		if !active {
			if hasCall(calls, "nmcli --wait") {
				t.Fatalf("inactive connection brought up: %v", calls)
			}
			continue
		}
		order := []string{"nmcli -t -f UUID connection show --active", "write " + netVPNKeyfile, "remove " + netplanYAML(u),
			"nmcli connection reload", up}
		last := -1
		for _, c := range order {
			i := slices.Index(calls, c)
			if i <= last {
				t.Fatalf("calls %v: want the order %v", calls, order)
			}
			last = i
		}
		if hasCall(calls, "nmcli connection down") || f.moved(u, "vpn") {
			t.Fatalf("calls %v", calls)
		}
	}

	f := newGuardFixture(t, autoconnect)
	f.trigger(t)
	f.probe(true)
	move(f.netFixture, f.uuid, "vpn", netVPNKeyfile, true)
	f.sys.TakeCalls()
	if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(f.keyfile(t), "\nautoconnect=false\n") || f.moved(f.uuid, "vpn") || hasCall(f.sys.TakeCalls(), "nmcli --wait") {
		t.Fatalf("keyfile taken back during the hold: %s", f.keyfile(t))
	}
}

// TestNetworkTakeBackRemoveFails (decision 110 point 1, unit test 11): a copy file that cannot be removed fails the
// resource and keeps the reload pending; the next pass completes the take-back.
func TestNetworkTakeBackRemoveFails(t *testing.T) {
	f := newTakeBackFixture(t)
	move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
	f.sys.FailRemove = netplanYAML(f.uuid)
	if res := f.apply(t, f.b); res.Status != reconcile.Error || !strings.Contains(res.Message, netplanYAML(f.uuid)) {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(string(f.file(t, netRecord).Data), `"pending_connection_reload":true`) {
		t.Fatalf("record %s", f.file(t, netRecord).Data)
	}
	f.sys.FailRemove = ""
	f.sys.TakeCalls()
	if res := f.apply(t, f.b); res.Status != reconcile.Changed || f.moved(f.uuid, "corp") {
		t.Fatalf("retry %+v", res)
	}
	if !slices.Contains(f.sys.TakeCalls(), "nmcli connection reload") || strings.Contains(string(f.file(t, netRecord).Data), "pending_connection_reload") {
		t.Fatalf("record %s", f.file(t, netRecord).Data)
	}
	if res := f.apply(t, f.b); res.Status != reconcile.OK || len(f.sys.TakeCalls()) != 0 {
		t.Fatalf("after the retry %+v", res)
	}
}

// TestNetworkTakeBackPlan (decision 110 point 6, unit test 12): Plan names the take-back and calls no command.
func TestNetworkTakeBackPlan(t *testing.T) {
	f := newTakeBackFixture(t)
	move(f.netFixture, f.uuid, "corp", netCorpKeyfile, false)
	changes, err := f.n.Plan(context.Background(), f.resource(t, f.b))
	if err != nil || !slices.Equal(changes, []string{"network take back paddock-corp"}) {
		t.Fatalf("plan %v %v", changes, err)
	}
	if calls := f.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("plan called %v", calls)
	}
}

// TestNetworkIdentitySanitized (decision 109 point 1, unit test 13): a recorded identity under a key that is not a
// profile ID, or with an invalid value, is dropped with record_path_refused; the problem never carries the value.
func TestNetworkIdentitySanitized(t *testing.T) {
	f := newTakeBackFixture(t)
	var rec map[string]any
	if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
		t.Fatal(err)
	}
	rec["eap_identity"] = map[string]string{"../corp": "alice", netWiFi2ID: "ali\nce", netWiFiID: "username-not-set"}
	data, _ := json.Marshal(rec)
	f.sys.Files[netRecord].Data = data
	changes, err := f.n.Plan(context.Background(), f.resource(t, f.b))
	if err != nil || !slices.Contains(changes, "network drop eap_identity ../corp") || !slices.Contains(changes, "network drop eap_identity "+netWiFi2ID) {
		t.Fatalf("plan %v %v", changes, err)
	}
	res := f.apply(t, f.b)
	for _, key := range []string{"../corp", netWiFi2ID, netWiFiID} {
		if !strings.Contains(res.Message, reconcile.MsgRecordPathRefused+": eap_identity "+key) {
			t.Fatalf("%s: %+v", key, res)
		}
	}
	if strings.Contains(res.Message, "ali") || len(f.eapIdentity(t)) != 0 {
		t.Fatalf("%+v %s", res, f.file(t, netRecord).Data)
	}
}

// TestNetworkTakeBackOtherUUID (decision 110 point 5, unit test 14): netplan files of another connection are never
// read or removed.
func TestNetworkTakeBackOtherUUID(t *testing.T) {
	f := newTakeBackFixture(t)
	other := "aaaaaaaa-0000-4000-8000-000000000000"
	foreign := []string{netplanYAML(other), netplanRun(other, "corp"), "/etc/netplan/01-network-manager-all.yaml",
		"/run/NetworkManager/system-connections/netplan-NM-" + f.uuid + ".nmconnection.bak",
		"/run/NetworkManager/system-connections/netplan-NM-" + f.uuid + "x.nmconnection"}
	for _, p := range foreign {
		f.sys.Files[p] = &fakesys.File{Data: []byte("x\n"), Mode: 0o600}
	}
	move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
	f.sys.Reads = nil
	if res := f.apply(t, f.b); res.Status != reconcile.Changed || f.moved(f.uuid, "corp") {
		t.Fatalf("%+v", res)
	}
	for _, p := range foreign {
		if _, ok := f.sys.Files[p]; !ok || slices.Contains(f.sys.Reads, p) {
			t.Fatalf("%s read or removed", p)
		}
	}
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	for _, p := range foreign {
		if _, ok := f.sys.Files[p]; !ok {
			t.Fatalf("%s removed", p)
		}
	}
}

// TestNetworkIdentityNotLogged (decision 109 point 5, unit test 15): the user's identity appears in no log line and no
// Result message of the take-back, the failed read, the in-place rewrite and an invalid value.
func TestNetworkIdentityNotLogged(t *testing.T) {
	const secret = "alice.identity"
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	var messages []string
	for _, step := range []func(f *takeBackFixture){
		func(f *takeBackFixture) {
			move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
			f.id.reply = replies(secret+"\n", 0)
		},
		func(f *takeBackFixture) {
			move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
			f.id.reply = func(string) (string, int) { return "Error: " + secret + "\n", 1 }
		},
		func(f *takeBackFixture) {
			f.sys.Files[netCorpKeyfile].Data = append(f.sys.Files[netCorpKeyfile].Data, '#')
			f.id.reply = replies(secret+"\n", 0)
		},
		func(f *takeBackFixture) {
			move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
			f.id.reply = replies(secret+"\x7f\n", 0)
		},
		func(f *takeBackFixture) {
			move(f.netFixture, f.uuid, "corp", netCorpKeyfile, true)
			f.id.reply = replies(secret+"\n", 0)
			f.sys.FailRemove = netplanYAML(f.uuid)
		},
	} {
		f := newTakeBackFixture(t)
		step(f)
		messages = append(messages, f.apply(t, f.b).Message, f.apply(t, &bundle.Bundle{}).Message)
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(strings.Join(messages, "\n"), secret) {
		t.Fatalf("identity disclosed: %q %q", logs.String(), messages)
	}
}

// TestNetworkIdentityUnreadRename (fix round 1, decision 109 point 4): a renamed wpa_eap profile whose identity cannot
// be read keeps its old keyfile: no removal, no reload, and the resource fails.
func TestNetworkIdentityUnreadRename(t *testing.T) {
	f := newTakeBackFixture(t)
	f.sys.FailCmd = identityQuery + f.uuid
	f.b.Network.WiFi[1].Name = "corp2"
	res := f.apply(t, f.b)
	if res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgIdentityUnread) {
		t.Fatalf("%+v", res)
	}
	if _, ok := f.sys.Files[netCorpKeyfile]; !ok {
		t.Fatal("the old keyfile of a skipped profile was removed")
	}
	calls := f.sys.TakeCalls()
	if hasCall(calls, "remove") || slices.Contains(calls, "nmcli connection reload") || hasCall(calls, "write /etc/NetworkManager") {
		t.Fatalf("calls %v", calls)
	}
	if !strings.Contains(string(f.file(t, netRecord).Data), netCorpKeyfile) {
		t.Fatalf("record %s", f.file(t, netRecord).Data)
	}
}

// TestNetworkTakeBackWireGuardRemoveFails (fix round 1, decision 110 points 1 and 4): an active WireGuard connection
// whose copy cannot be removed is not brought up; the next pass completes the take-back and brings it up.
func TestNetworkTakeBackWireGuardRemoveFails(t *testing.T) {
	f := newNetFixture(t)
	f.apply(t, vpnBundle(1))
	u := vpnUUID(t, f, netVPNKeyfile)
	f.sys.ActiveConnections = []string{u}
	move(f, u, "vpn", netVPNKeyfile, true)
	f.sys.FailRemove = netplanYAML(u)
	f.sys.TakeCalls()
	if res := f.apply(t, vpnBundle(1)); res.Status != reconcile.Error {
		t.Fatalf("%+v", res)
	}
	if calls := f.sys.TakeCalls(); hasCall(calls, "nmcli --wait") {
		t.Fatalf("brought up while NetworkManager still runs the copy: %v", calls)
	}
	f.sys.FailRemove = ""
	if res := f.apply(t, vpnBundle(1)); res.Status != reconcile.Changed || f.moved(u, "vpn") {
		t.Fatalf("retry %+v", res)
	}
	if calls := f.sys.TakeCalls(); !slices.Contains(calls, "nmcli --wait 30 connection up uuid "+u) {
		t.Fatalf("not brought up after the take-back: %v", calls)
	}
}

// TestNetworkLeftBundleCopyRemoveFails (fix round 1, decision 110 point 3): a profile that left the bundle keeps its
// record entry while its copy cannot be removed; the next pass removes the copy and the entry.
func TestNetworkLeftBundleCopyRemoveFails(t *testing.T) {
	f := newTakeBackFixture(t)
	move(f.netFixture, f.uuid, "corp", netCorpKeyfile, false)
	f.sys.FailRemove = netplanRun(f.uuid, "corp")
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Error {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(string(f.file(t, netRecord).Data), netCorpKeyfile) {
		t.Fatalf("record entry dropped: %s", f.file(t, netRecord).Data)
	}
	f.sys.FailRemove = ""
	if res := f.apply(t, &bundle.Bundle{}); res.Status != reconcile.Changed || f.moved(f.uuid, "corp") {
		t.Fatalf("retry %+v", res)
	}
	if f.n.Residue() {
		t.Fatalf("record %s", f.file(t, netRecord).Data)
	}
}
