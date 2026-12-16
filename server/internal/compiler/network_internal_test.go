package compiler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
)

func caPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "corp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestCarryWiFiCA is plan M22 decision 89 for the CA certificate a Wi-Fi copy names: the copy of an EAP entry stores the
// CA entry of its bundle under "ca"; a carried entry whose CA the render no longer has brings that CA along, while a CA
// the render has is used fresh; a copy of another profile changes nothing.
func TestCarryWiFiCA(t *testing.T) {
	ca := bundle.NetworkCA{ID: uuid.NewString(), Name: "corp-ca", PEM: caPEM(t)}
	eap := bundle.NetworkWiFi{ID: uuid.NewString(), Name: "corp", SSID: "Corp", Security: bundle.WiFiSecurityEAP,
		EAP: &bundle.NetworkEAP{Method: bundle.EAPMethodPEAP, CACertificateID: ca.ID, DomainSuffixMatch: "radius.example.org"}}
	psk := bundle.NetworkWiFi{ID: uuid.NewString(), Name: "office", SSID: "Office", Security: bundle.WiFiSecurityPSK,
		PSKSecretID: uuid.NewString()}

	stored := mustJSON(wifiCopy{NetworkWiFi: eap, CA: caOf(&bundle.Network{CACertificates: []bundle.NetworkCA{ca}}, eap)})
	var probe struct {
		CA *bundle.NetworkCA `json:"ca"`
	}
	if err := json.Unmarshal(stored, &probe); err != nil || probe.CA == nil || probe.CA.ID != ca.ID {
		t.Fatalf("the copy %s does not store the CA entry: %v", stored, err)
	}
	var none struct {
		CA *bundle.NetworkCA `json:"ca"`
	}
	if plain := mustJSON(wifiCopy{NetworkWiFi: psk, CA: caOf(&bundle.Network{CACertificates: []bundle.NetworkCA{ca}}, psk)}); json.Unmarshal(plain, &none) != nil || none.CA != nil {
		t.Fatalf("a wpa_psk copy stores a CA: %s", plain)
	}

	b := &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{psk}}}
	if err := carryWiFi(b, eap.ID, stored); err != nil {
		t.Fatal(err)
	}
	if len(b.Network.CACertificates) != 1 || b.Network.CACertificates[0] != ca || len(b.Network.WiFi) != 2 {
		t.Fatalf("carried without the CA in the render: %+v", b.Network)
	}

	fresh := bundle.NetworkCA{ID: ca.ID, Name: "corp-ca-renamed", PEM: caPEM(t)}
	b = &bundle.Bundle{Network: &bundle.Network{CACertificates: []bundle.NetworkCA{fresh}}}
	if err := carryWiFi(b, eap.ID, stored); err != nil {
		t.Fatal(err)
	}
	if len(b.Network.CACertificates) != 1 || b.Network.CACertificates[0] != fresh {
		t.Fatalf("the rendered CA was not used: %+v", b.Network.CACertificates)
	}

	before := &bundle.Network{WiFi: []bundle.NetworkWiFi{psk}}
	b = &bundle.Bundle{Network: &bundle.Network{WiFi: []bundle.NetworkWiFi{psk}}}
	if err := carryWiFi(b, uuid.NewString(), stored); err == nil || !reflect.DeepEqual(b.Network, before) {
		t.Fatalf("a copy of another profile: %v, %+v", err, b.Network)
	}
}
