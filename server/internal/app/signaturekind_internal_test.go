package app

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"aead.dev/minisign"

	"github.com/phischl/paddock-mdm/server/internal/problem"
)

func TestCheckFileRefusesUnsupportedSignatures(t *testing.T) {
	body := []byte("binary")
	_, slhPriv, err := minisign.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	slhSig := minisign.SignWithComments(slhPriv, body, "paddock-agent version=1.0.0 arch=amd64", "")
	if len(slhSig) <= 4<<10 {
		t.Fatalf("SLH-DSA signature is %d bytes; the test needs an oversized one", len(slhSig))
	}
	cases := map[string][]byte{
		"slh-dsa oversized": slhSig,
		"oversized padding": []byte(strings.Repeat("x", 5<<10)),
	}
	for name, sig := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := checkFile(func(_, _ []byte) (string, bool) { return "", true }, "", "amd64", body, base64.StdEncoding.EncodeToString(sig))
			var pe *problem.Error
			if !errors.As(err, &pe) || pe.Code != problem.InvalidRequest.Code {
				t.Fatalf("err = %v, want invalid_request", err)
			}
			if !strings.Contains(pe.Detail, "only Ed25519 minisign keys are supported") || !strings.Contains(pe.Detail, "minisign -G -E") {
				t.Errorf("detail %q does not name the supported key type", pe.Detail)
			}
		})
	}
}

func TestCheckSignatureKindAcceptsEd25519(t *testing.T) {
	_, priv, err := minisign.GenerateEdDSAKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSignatureKind(minisign.Sign(priv, []byte("x"))); err != nil {
		t.Errorf("Ed25519 refused: %v", err)
	}
}

func TestCheckSignatureKindRefusesRewrittenAlgorithm(t *testing.T) {
	_, priv, err := minisign.GenerateEdDSAKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitN(string(minisign.Sign(priv, []byte("x"))), "\n", 3)
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(raw[:2], minisign.SLHDSA)
	lines[1] = base64.StdEncoding.EncodeToString(raw)
	sig := []byte(strings.Join(lines, "\n"))
	if len(sig) > 4<<10 {
		t.Fatalf("test signature is oversized: %d", len(sig))
	}
	err = checkSignatureKind(sig)
	if err == nil || !strings.Contains(err.Error(), "another algorithm than Ed25519") || !strings.Contains(err.Error(), "minisign -G -E") {
		t.Errorf("err = %v", err)
	}
}
