package managedconfig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
)

func TestValidateEncodedContent(t *testing.T) {
	limit := bytes.Repeat([]byte{0xfe}, MaxBase64Bytes)
	data, err := ValidateEncodedContent(base64.StdEncoding.EncodeToString(limit), EncodingBase64)
	if err != nil || len(data) != MaxBase64Bytes {
		t.Errorf("512 KiB refused: %v", err)
	}
	over := append(slices.Clone(limit), 0)
	if _, err := ValidateEncodedContent(base64.StdEncoding.EncodeToString(over), EncodingBase64); !errors.Is(err, ErrBase64TooLarge) {
		t.Errorf("512 KiB + 1 byte: %v", err)
	}
	if _, err := ValidateEncodedContent(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 4<<20)), EncodingBase64); !errors.Is(err, ErrBase64TooLarge) {
		t.Errorf("4 MiB: %v", err)
	}
	for _, bad := range []string{"!!!!", "eA", "eA==\n", "e A=="} {
		if _, err := ValidateEncodedContent(bad, EncodingBase64); !errors.Is(err, ErrInvalidBase64) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := ValidateEncodedContent("a\x00b", EncodingText); !errors.Is(err, ErrInvalidContent) {
		t.Errorf("text with NUL: %v", err)
	}
	if _, err := ValidateEncodedContent("x", "hex"); !errors.Is(err, ErrInvalidEncoding) {
		t.Errorf("unknown encoding: %v", err)
	}
}

func testCertificatePEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestValidateCACertificates(t *testing.T) {
	cert := testCertificatePEM(t)
	for name, data := range map[string][]byte{
		"one":                cert,
		"two with blank":     append(append(append([]byte{}, cert...), '\n'), cert...),
		"trailing newlines":  append(append([]byte{}, cert...), "\n\n"...),
		"leading whitespace": append([]byte("  \n"), cert...),
	} {
		if err := ValidateCACertificates(data); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	for name, data := range map[string][]byte{
		"empty":         nil,
		"text":          []byte("not a certificate\n"),
		"private key":   key,
		"cert and key":  append(append([]byte{}, cert...), key...),
		"garbage DER":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		"trailing text": append(append([]byte{}, cert...), "junk"...),
	} {
		if err := ValidateCACertificates(data); !errors.Is(err, ErrInvalidCACertificates) {
			t.Errorf("%s accepted (%v)", name, err)
		}
	}
}

func TestResourcesBase64AndTriggers(t *testing.T) {
	rs, err := Resources(Effective{Files: []File{{Path: "/opt/a/blob", Mode: "0644", Owner: "root", Group: "root",
		Content: base64.StdEncoding.EncodeToString([]byte{0, 1, 2}), ContentEncoding: EncodingBase64,
		Triggers: []string{"restart_unit:app.service"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var s bundle.FileSpec
	for _, r := range rs {
		if r.ID == "file:/opt/a/blob" {
			if err := json.Unmarshal(r.Spec, &s); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s.Content != "" || s.ContentBase64 != "AAEC" || len(s.Triggers) != 1 {
		t.Errorf("spec %+v", s)
	}
}

func TestGateFiles(t *testing.T) {
	e := Effective{Files: []File{
		{Path: "/etc/a.conf"},
		{Path: "/etc/b.conf", Triggers: []string{"dconf_update"}},
		{Path: "/opt/c.bin", ContentEncoding: EncodingBase64},
		{Path: "/usr/local/share/ca-certificates/paddock/corp.crt"},
	}}
	for version, want := range map[string]int{"0.1.0-alpha.12": 1, "0.1.0-alpha.11": 1, TriggerAgent: 4, "0.1.0-alpha.14": 4, "0.0.0-dev": 4, "": 4} {
		got, omitted := GateFiles(e, version)
		if len(got.Files) != want || len(omitted) != 4-want {
			t.Errorf("%q: kept %d, omitted %d, want %d kept", version, len(got.Files), len(omitted), want)
		}
	}
	if len(e.Files) != 4 {
		t.Error("GateFiles changed its argument")
	}
}

func TestBase64DecodedSize(t *testing.T) {
	for n := range 10 {
		if got := Base64DecodedSize(base64.StdEncoding.EncodeToString(make([]byte, n))); got != int64(n) {
			t.Errorf("%d bytes: %d", n, got)
		}
	}
}
