package bundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/secretbox"
)

const (
	caID   = "00000000-0000-4000-8000-00000000000a"
	wifiID = "00000000-0000-4000-8000-00000000000b"
	wgID   = "00000000-0000-4000-8000-00000000000c"
	// gatewayPublic is the gateway's public WireGuard value in the tests: 32 bytes, standard base64.
	gatewayPublic = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

// testCertificate returns a self-signed certificate in PEM form, a CA when isCA.
func testCertificate(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: isCA}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func validNetwork(t *testing.T) Network {
	return Network{
		CACertificates: []NetworkCA{{ID: caID, Name: "corp-ca", PEM: testCertificate(t, true)}},
		WiFi: []NetworkWiFi{{ID: wifiID, Name: "office", SSID: "Office", Autoconnect: true, Security: WiFiSecurityEAP,
			EAP: &NetworkEAP{Method: EAPMethodPEAP, CACertificateID: caID, DomainSuffixMatch: "radius.example.org"}}},
		WireGuard: []NetworkWireGuard{{ID: wgID, Name: "vpn", KeyEpoch: 1, DNS: []string{"10.20.0.1"},
			Peer: NetworkWireGuardPeer{PublicKey: gatewayPublic, Endpoint: "vpn.example.org:51820", AllowedIPs: []string{"10.20.0.0/16"}}}},
	}
}

func TestValidateNetwork(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Network)
		want   string
	}{
		"valid":                 {func(*Network) {}, ""},
		"empty":                 {func(n *Network) { *n = Network{} }, ""},
		"psk":                   {func(n *Network) { n.WiFi[0].Security, n.WiFi[0].EAP, n.WiFi[0].PSKSecretID = WiFiSecurityPSK, nil, idA }, ""},
		"psk without secret":    {func(n *Network) { n.WiFi[0].Security, n.WiFi[0].EAP = WiFiSecurityPSK, nil }, "requires psk_secret_id"},
		"psk with eap":          {func(n *Network) { n.WiFi[0].Security, n.WiFi[0].PSKSecretID = WiFiSecurityPSK, idA }, "no eap"},
		"eap with psk":          {func(n *Network) { n.WiFi[0].PSKSecretID = idA }, "no psk_secret_id"},
		"eap without settings":  {func(n *Network) { n.WiFi[0].EAP = nil }, "requires eap settings"},
		"eap method":            {func(n *Network) { n.WiFi[0].EAP.Method = "tls" }, "peap or ttls"},
		"eap domain":            {func(n *Network) { n.WiFi[0].EAP.DomainSuffixMatch = "" }, "domain_suffix_match"},
		"eap unknown ca":        {func(n *Network) { n.WiFi[0].EAP.CACertificateID = wgID }, "names no CA"},
		"eap identity control":  {func(n *Network) { n.WiFi[0].EAP.AnonymousIdentity = "a\nb" }, "control"},
		"security":              {func(n *Network) { n.WiFi[0].Security = "wep" }, "wpa_psk or wpa_eap"},
		"ssid 33 bytes":         {func(n *Network) { n.WiFi[0].SSID = strings.Repeat("s", 33) }, "1 to 32 bytes"},
		"ssid empty":            {func(n *Network) { n.WiFi[0].SSID = "" }, "1 to 32 bytes"},
		"ssid 32 bytes":         {func(n *Network) { n.WiFi[0].SSID = strings.Repeat("s", 32) }, ""},
		"name":                  {func(n *Network) { n.WiFi[0].Name = "Office" }, "invalid name"},
		"wifi id":               {func(n *Network) { n.WiFi[0].ID = strings.ToUpper(wifiID) }, "canonical"},
		"ca listed twice":       {func(n *Network) { n.CACertificates = append(n.CACertificates, n.CACertificates[0]) }, "listed twice"},
		"ca not a ca":           {func(n *Network) { n.CACertificates[0].PEM = testCertificate(t, false) }, "not a CA"},
		"key epoch zero":        {func(n *Network) { n.WireGuard[0].KeyEpoch = 0 }, "key_epoch"},
		"address":               {func(n *Network) { n.WireGuard[0].Address = "10.20.0.7/16" }, ""},
		"address without bits":  {func(n *Network) { n.WireGuard[0].Address = "10.20.0.7" }, "prefix length"},
		"address ipv6":          {func(n *Network) { n.WireGuard[0].Address = "fd00::7/64" }, "IPv4"},
		"gateway key":           {func(n *Network) { n.WireGuard[0].Peer.PublicKey = "AAEC" }, "32 bytes"},
		"endpoint without port": {func(n *Network) { n.WireGuard[0].Peer.Endpoint = "vpn.example.org" }, "host:port"},
		"endpoint port":         {func(n *Network) { n.WireGuard[0].Peer.Endpoint = "vpn.example.org:0" }, "port"},
		"endpoint ip":           {func(n *Network) { n.WireGuard[0].Peer.Endpoint = "[2001:db8::1]:51820" }, ""},
		"allowed ips empty":     {func(n *Network) { n.WireGuard[0].Peer.AllowedIPs = nil }, "1 to 32"},
		"allowed ips 33":        {func(n *Network) { n.WireGuard[0].Peer.AllowedIPs = make([]string, 33) }, "1 to 32"},
		"allowed ip host bits":  {func(n *Network) { n.WireGuard[0].Peer.AllowedIPs = []string{"10.20.0.1/16"} }, "network form"},
		"keepalive":             {func(n *Network) { n.WireGuard[0].Peer.PersistentKeepalive = 601 }, "persistent_keepalive"},
		"dns":                   {func(n *Network) { n.WireGuard[0].DNS = []string{"resolver"} }, "not an IP"},
		"default route manual":  {func(n *Network) { n.WireGuard[0].Peer.AllowedIPs = []string{"0.0.0.0/0"} }, ""},
		"default route auto": {func(n *Network) {
			n.WireGuard[0].Peer.AllowedIPs, n.WireGuard[0].Autoconnect = []string{"10.0.0.0/8", "::/0"}, true
		}, "autoconnect must be false"},
		"preshared key id": {func(n *Network) { n.WireGuard[0].Peer.PresharedKeySecretID = "x" }, "canonical"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			n := validNetwork(t)
			tc.mutate(&n)
			err := ValidateNetwork(n)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseCACertificate(t *testing.T) {
	ca := testCertificate(t, true)
	if _, err := ParseCACertificate(ca + "\n"); err != nil {
		t.Fatalf("a CA with trailing space: %v", err)
	}
	for name, text := range map[string]string{
		"leaf":      testCertificate(t, false),
		"two":       ca + ca,
		"garbage":   "not a certificate",
		"trailing":  ca + "x",
		"key block": strings.ReplaceAll(ca, "CERTIFICATE", "PRIVATE KEY"),
		"too large": ca + strings.Repeat(" ", MaxCAPEMBytes),
	} {
		if _, err := ParseCACertificate(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestNetworkSecretReferences is plan M22 decision 22 for the network section: a passphrase or preshared key the
// bundle does not carry fails Verify, one it carries passes, and the references never carry a value.
func TestNetworkSecretReferences(t *testing.T) {
	_, public, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n := validNetwork(t)
	n.WiFi[0].Security, n.WiFi[0].EAP, n.WiFi[0].PSKSecretID = WiFiSecurityPSK, nil, idA
	n.WireGuard[0].Peer.PresharedKeySecretID = idB
	b := sample(t)
	b.Network = &n
	if got := secretReferences(&b); len(got) != 2 || got[0] != idA || got[1] != idB {
		t.Fatalf("references %v", got)
	}
	if _, err := Verify(seal(t, b, signingKey, PayloadType), trust(), device, org, 0); !errors.Is(err, ErrSchema) {
		t.Fatalf("dangling references: %v", err)
	}
	b.Secrets = []Secret{sealedFor(t, public, device, idA, 1, "a"), sealedFor(t, public, device, idB, 1, "b")}
	if _, err := Verify(seal(t, b, signingKey, PayloadType), trust(), device, org, 0); err != nil {
		t.Fatalf("carried references: %v", err)
	}
	if secretReferences(&Bundle{}) != nil {
		t.Fatal("a bundle without a network section names secrets")
	}
}
