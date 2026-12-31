package bundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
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
		"dns":                   {func(n *Network) { n.WireGuard[0].DNS = []string{"resolver"} }, "not an IPv4 address"},
		"dns ipv6":              {func(n *Network) { n.WireGuard[0].DNS = []string{"fd00::53"} }, `dns: "fd00::53" is not an IPv4 address`},
		"allowed ips ipv6":      {func(n *Network) { n.WireGuard[0].Peer.AllowedIPs = []string{"fd00::/8"} }, "not an IPv4 CIDR"},
		"default route manual":  {func(n *Network) { n.WireGuard[0].Peer.AllowedIPs = []string{"0.0.0.0/0"} }, ""},
		"default route auto": {func(n *Network) {
			n.WireGuard[0].Peer.AllowedIPs, n.WireGuard[0].Autoconnect = []string{"10.0.0.0/8", "::/0"}, true
		}, `peer.allowed_ips: "::/0" is not an IPv4 CIDR in network form`},
		"ipv4 default route auto": {func(n *Network) {
			n.WireGuard[0].Peer.AllowedIPs, n.WireGuard[0].Autoconnect = []string{"0.0.0.0/0"}, true
		}, "autoconnect must be false when peer.allowed_ips cover every IPv4 address (such as 0.0.0.0/0)"},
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

// TestDefaultRoute is the default-route rule of plan M22 decision 27 with PDK-1187 review 1: allowed IPs that together
// cover every IPv4 or every IPv6 address count as a default route, however they are split.
func TestDefaultRoute(t *testing.T) {
	for _, tc := range []struct {
		ips  []string
		want bool
	}{
		{[]string{"0.0.0.0/0"}, true},
		{[]string{"::/0"}, true},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{[]string{"::/1", "8000::/1"}, true},
		{[]string{"128.0.0.0/1", "10.0.0.0/8", "0.0.0.0/2", "64.0.0.0/2"}, true},
		{[]string{"0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"}, true},
		{[]string{"0.0.0.0/1", "128.0.0.0/2"}, false},
		{[]string{"0.0.0.0/1", "8000::/1"}, false},
		{[]string{"::/1", "128.0.0.0/1"}, false},
		{[]string{"10.0.0.0/8", "192.168.0.0/16"}, false},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}[:1], false},
		{nil, false},
	} {
		if got := DefaultRoute(tc.ips); got != tc.want {
			t.Errorf("DefaultRoute(%v) = %v, want %v", tc.ips, got, tc.want)
		}
	}
	peer := NetworkWireGuardPeer{PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", Endpoint: "vpn.example.org:51820",
		AllowedIPs: []string{"0.0.0.0/1", "128.0.0.0/1"}}
	if err := ValidateWireGuardPeer(peer, nil, true); err == nil || !strings.Contains(err.Error(), "autoconnect must be false") {
		t.Errorf("split IPv4 default route with autoconnect: %v", err)
	}
	// Decision 97: an IPv6 split is refused as an IPv6 CIDR before the default-route rule, with or without autoconnect.
	peer.AllowedIPs = []string{"::/1", "8000::/1"}
	for _, auto := range []bool{true, false} {
		if err := ValidateWireGuardPeer(peer, nil, auto); err == nil || err.Error() != `peer.allowed_ips: "::/1" is not an IPv4 CIDR in network form` {
			t.Errorf("split IPv6 default route, autoconnect %v: %v", auto, err)
		}
	}
	peer.AllowedIPs = []string{"::/0"}
	if err := ValidateWireGuardPeer(peer, nil, false); err == nil || err.Error() != `peer.allowed_ips: "::/0" is not an IPv4 CIDR in network form` {
		t.Errorf("::/0 without autoconnect: %v", err)
	}
}

// TestWireGuardInterfaceName holds the test vectors of plan M22 decision 94.
func TestWireGuardInterfaceName(t *testing.T) {
	for id, want := range map[string]string{
		"0193c1a2-7b3c-7d4e-8f90-1a2b3c4d5e6f": "wg-0bf9e28e",
		"0193c1a2-7b3c-7d4e-8f90-1a2b3c4d5e70": "wg-b9124b01",
		"0193c1a2-7b3c-7d4e-8f90-000000012156": "wg-81f15e0f",
		"0193c1a2-7b3c-7d4e-8f90-0000000192d3": "wg-81f15e0f",
	} {
		if got := WireGuardInterfaceName(id); got != want {
			t.Errorf("WireGuardInterfaceName(%s) = %s, want %s", id, got, want)
		}
	}
}

// TestWireGuardIPv4Only: DNS servers and allowed IPs of a WireGuard profile are IPv4 only (plan M22 decisions 96 and 97).
func TestWireGuardIPv4Only(t *testing.T) {
	peer := NetworkWireGuardPeer{PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", Endpoint: "vpn.example.org:51820",
		AllowedIPs: []string{"10.0.0.0/8"}}
	for dns, ok := range map[string]bool{"fd00::53": false, "::ffff:10.0.0.1": false, "10.0.0.1": true} {
		err := ValidateWireGuardPeer(peer, []string{dns}, false)
		if want := fmt.Sprintf("dns: %q is not an IPv4 address", dns); (err == nil) != ok || (!ok && err.Error() != want) {
			t.Errorf("dns %s: %v", dns, err)
		}
	}
	for cidr, ok := range map[string]bool{"fd00::/8": false, "::/0": false, "::ffff:10.0.0.0/104": false, "10.0.0.1/8": false, "10.0.0.0/8": true} {
		err := ValidateAllowedIPs([]string{cidr})
		if want := fmt.Sprintf("allowed_ips: %q is not an IPv4 CIDR in network form", cidr); (err == nil) != ok || (!ok && err.Error() != want) {
			t.Errorf("allowed_ips %s: %v", cidr, err)
		}
	}
}

// TestValidateSSIDControlCharacters: an SSID with a byte below 0x20 or 0x7f is refused; other bytes pass.
func TestValidateSSIDControlCharacters(t *testing.T) {
	for _, ssid := range []string{"Office\n", "Off\x00ice", "\tOffice", "Office\x7f", "Office\x1f"} {
		if err := ValidateSSID(ssid); err == nil || !strings.Contains(err.Error(), "control characters") {
			t.Errorf("ValidateSSID(%q) = %v, want a control character refusal", ssid, err)
		}
	}
	for _, ssid := range []string{"Office", "Büro WLAN", "x y~", "\x80\xff"} {
		if err := ValidateSSID(ssid); err != nil {
			t.Errorf("ValidateSSID(%q) = %v", ssid, err)
		}
	}
}

// TestValidateEndpointRefusesInjection (PDK-1188 review 3 finding 2): an endpoint goes into a NetworkManager keyfile,
// so an IPv6 zone and any space or control byte are refused.
func TestValidateEndpointRefusesInjection(t *testing.T) {
	for _, e := range []string{"[fe80::1%x\nallowed-ips=0.0.0.0/0;]:51820", "[fe80::1%eth0]:51820", "vpn.example.org :51820",
		"vpn.example.org:51820\n", "vpn\texample.org:51820", "vpn.example.org:5182\x7f"} {
		if err := ValidateEndpoint(e); err == nil {
			t.Errorf("%q accepted", e)
		}
	}
	for _, e := range []string{"vpn.example.org:51820", "[2001:db8::1]:51820", "192.0.2.1:51820"} {
		if err := ValidateEndpoint(e); err != nil {
			t.Errorf("%q: %v", e, err)
		}
	}
}
