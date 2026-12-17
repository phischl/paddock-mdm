package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
)

const gatewayPublic = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func certificate(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "corp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		BasicConstraintsValid: true, IsCA: isCA}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestValidateCA(t *testing.T) {
	ca, err := ValidateCA("corp-ca", certificate(t, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(ca.Fingerprint) != 64 || !ca.NotAfter.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("ca %+v", ca)
	}
	if _, err := ValidateCA("corp-ca", certificate(t, false)); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("leaf certificate: %v", err)
	}
	if _, err := ValidateCA("Corp CA", certificate(t, true)); err == nil {
		t.Fatal("invalid name accepted")
	}
}

func TestValidateWiFi(t *testing.T) {
	secret := uuid.New()
	eap := func() *bundle.NetworkEAP {
		return &bundle.NetworkEAP{Method: "ttls", CACertificateID: uuid.NewString(), DomainSuffixMatch: "example.org"}
	}
	cases := map[string]struct {
		w    WiFi
		want string
	}{
		"psk":                {WiFi{Name: "office", SSID: "Office", Security: "wpa_psk", PSKSecretID: &secret}, ""},
		"psk without secret": {WiFi{Name: "office", SSID: "Office", Security: "wpa_psk"}, "psk_secret_id"},
		"eap":                {WiFi{Name: "office", SSID: "Office", Security: "wpa_eap", EAP: eap()}, ""},
		"eap ca not a uuid": {WiFi{Name: "office", SSID: "Office", Security: "wpa_eap",
			EAP: &bundle.NetworkEAP{Method: "peap", CACertificateID: "x", DomainSuffixMatch: "example.org"}}, "UUID"},
		"ssid newline":  {WiFi{Name: "office", SSID: "Office\n", Security: "wpa_psk", PSKSecretID: &secret}, "control characters"},
		"ssid del":      {WiFi{Name: "office", SSID: "Office\x7f", Security: "wpa_psk", PSKSecretID: &secret}, "control characters"},
		"ssid 33 bytes": {WiFi{Name: "office", SSID: strings.Repeat("ä", 16) + "s", Security: "wpa_psk", PSKSecretID: &secret}, "1 to 32 bytes"},
		"name":          {WiFi{Name: "-office", SSID: "Office", Security: "wpa_psk", PSKSecretID: &secret}, "name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := ValidateWiFi(tc.w)
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestValidateWireGuard(t *testing.T) {
	valid := func() WireGuard {
		return WireGuard{Name: "vpn", AddressPool: "10.20.0.0/22", Peer: bundle.NetworkWireGuardPeer{
			PublicKey: gatewayPublic, Endpoint: "vpn.example.org:51820", AllowedIPs: []string{"10.0.0.0/8"}}}
	}
	cases := map[string]struct {
		mutate func(*WireGuard)
		want   string
	}{
		"valid":                {func(*WireGuard) {}, ""},
		"pool /16":             {func(w *WireGuard) { w.AddressPool = "10.20.0.0/16" }, ""},
		"pool /28":             {func(w *WireGuard) { w.AddressPool = "10.20.0.16/28" }, ""},
		"pool /15":             {func(w *WireGuard) { w.AddressPool = "10.20.0.0/15" }, "between /16 and /28"},
		"pool /29":             {func(w *WireGuard) { w.AddressPool = "10.20.0.0/29" }, "between /16 and /28"},
		"pool host bits":       {func(w *WireGuard) { w.AddressPool = "10.20.0.1/22" }, "network form"},
		"pool ipv6":            {func(w *WireGuard) { w.AddressPool = "fd00::/112" }, "IPv4"},
		"default route manual": {func(w *WireGuard) { w.Peer.AllowedIPs = []string{"0.0.0.0/0"} }, ""},
		"default route auto": {func(w *WireGuard) { w.Peer.AllowedIPs, w.Autoconnect = []string{"0.0.0.0/0"}, true },
			"autoconnect must be false when peer.allowed_ips cover every IPv4 address (such as 0.0.0.0/0)"},
		// Plan M22 decision 97: IPv6 CIDRs are refused before the default-route rule, with or without autoconnect.
		"ipv6 default route auto": {func(w *WireGuard) { w.Peer.AllowedIPs, w.Autoconnect = []string{"::/0"}, true },
			`peer.allowed_ips: "::/0" is not an IPv4 CIDR in network form`},
		"ipv6 default route manual": {func(w *WireGuard) { w.Peer.AllowedIPs = []string{"0.0.0.0/0", "::/0"} },
			`peer.allowed_ips: "::/0" is not an IPv4 CIDR in network form`},
		"split ipv4 default route auto": {func(w *WireGuard) {
			w.Peer.AllowedIPs, w.Autoconnect = []string{"0.0.0.0/1", "128.0.0.0/1"}, true
		}, "autoconnect must be false"},
		"split ipv6 default route auto": {func(w *WireGuard) {
			w.Peer.AllowedIPs, w.Autoconnect = []string{"::/1", "8000::/1"}, true
		}, `peer.allowed_ips: "::/1" is not an IPv4 CIDR in network form`},
		"ipv6 dns":                   {func(w *WireGuard) { w.DNS = []string{"fd00::53"} }, `dns: "fd00::53" is not an IPv4 address`},
		"ipv4 dns":                   {func(w *WireGuard) { w.DNS = []string{"10.0.0.1"} }, ""},
		"split default route manual": {func(w *WireGuard) { w.Peer.AllowedIPs = []string{"0.0.0.0/1", "128.0.0.0/1"} }, ""},
		"endpoint zone":              {func(w *WireGuard) { w.Peer.Endpoint = "[fe80::1%eth0]:51820" }, "IPv6 zone"},
		"endpoint newline":           {func(w *WireGuard) { w.Peer.Endpoint = "vpn.example.org:51820\nx=y" }, "control characters"},
		"gateway key":                {func(w *WireGuard) { w.Peer.PublicKey = "short" }, "32 bytes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := valid()
			tc.mutate(&w)
			_, err := ValidateWireGuard(w)
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPoolCapacity(t *testing.T) {
	for prefix, want := range map[int]int64{28: 13, 24: 253, 22: 1021, 16: 65533} {
		if got := PoolCapacity(prefix); got != want {
			t.Errorf("/%d: %d, want %d", prefix, got, want)
		}
	}
	if PoolExhausted(28, 12) || !PoolExhausted(28, 13) {
		t.Fatal("exhaustion of a /28")
	}
}

// TestResolve is decision 25: a group's profile over the organization's, the smallest ID among groups with a
// conflict, nothing of a group the device is not in, the result sorted by ID.
func TestResolve(t *testing.T) {
	g1, g2, g3 := uuid.New(), uuid.New(), uuid.New()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	smaller, larger := ids[2], ids[3]
	if larger.String() < smaller.String() {
		smaller, larger = larger, smaller
	}
	defs := []Scoped[int]{
		{ID: ids[0], Name: "office", Value: 0},
		{ID: ids[1], Name: "guest", Value: 1},
		{ID: larger, GroupID: &g1, Name: "office", Value: 2},
		{ID: smaller, GroupID: &g2, Name: "office", Value: 3},
		{ID: ids[4], GroupID: &g3, Name: "lab", Value: 4},
	}
	got, conflicts := Resolve(defs, []uuid.UUID{g1, g2})
	if len(got) != 2 {
		t.Fatalf("resolved %+v", got)
	}
	names := map[string]uuid.UUID{}
	for i, d := range got {
		names[d.Name] = d.ID
		if i > 0 && got[i-1].ID.String() > d.ID.String() {
			t.Fatal("not sorted by ID")
		}
	}
	if names["office"] != smaller || names["guest"] != ids[1] {
		t.Fatalf("resolved %v", names)
	}
	if len(conflicts) != 1 || conflicts[0].Winner != smaller || conflicts[0].Losers[0] != larger {
		t.Fatalf("conflicts %+v", conflicts)
	}
	if got, _ := Resolve(defs, nil); len(got) != 2 || got[0].GroupID != nil || got[1].GroupID != nil {
		t.Fatalf("without groups: %+v", got)
	}
}
