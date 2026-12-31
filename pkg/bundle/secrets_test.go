package bundle

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/phischl/paddock-mdm/pkg/secretbox"
)

const (
	idA = "11111111-2222-4333-8444-555555555555"
	idB = "aaaaaaaa-2222-4333-8444-555555555555"
)

// sealedFor seals value for the sample device under id and version.
func sealedFor(t *testing.T, public []byte, deviceID, id string, version int64, value string) Secret {
	t.Helper()
	enc, ct, err := secretbox.Seal(public, deviceID, id, version, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return Secret{ID: id, Version: version, Enc: base64.StdEncoding.EncodeToString(enc),
		Ciphertext: base64.StdEncoding.EncodeToString(ct)}
}

func TestVerifySecrets(t *testing.T) {
	_, public, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	good := []Secret{sealedFor(t, public, device, idA, 1, "v1"), sealedFor(t, public, device, idB, 3, "v2")}
	cases := map[string]struct {
		secrets []Secret
		device  string
		wantErr bool
	}{
		"none":                 {nil, device, false},
		"sorted":               {good, device, false},
		"unsorted":             {[]Secret{good[1], good[0]}, device, true},
		"listed twice":         {[]Secret{good[0], good[0]}, device, true},
		"upper-case id":        {[]Secret{{ID: "11111111-2222-4333-8444-55555555555A", Version: 1, Enc: good[0].Enc, Ciphertext: good[0].Ciphertext}}, device, true},
		"braced id":            {[]Secret{{ID: "{" + idA + "}", Version: 1, Enc: good[0].Enc, Ciphertext: good[0].Ciphertext}}, device, true},
		"version zero":         {[]Secret{{ID: idA, Version: 0, Enc: good[0].Enc, Ciphertext: good[0].Ciphertext}}, device, true},
		"enc not base64":       {[]Secret{{ID: idA, Version: 1, Enc: "%%%", Ciphertext: good[0].Ciphertext}}, device, true},
		"empty ciphertext":     {[]Secret{{ID: idA, Version: 1, Enc: good[0].Enc}}, device, true},
		"upper-case device id": {good, "0B6D4C8E-6C55-4A5E-9A2F-1F7F0F5B4A11", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b := sample(t)
			b.DeviceID, b.Secrets = tc.device, tc.secrets
			_, err := Verify(seal(t, b, signingKey, PayloadType), trust(), tc.device, org, 0)
			if tc.wantErr != errors.Is(err, ErrSchema) || (!tc.wantErr && err != nil) {
				t.Fatalf("err %v, want ErrSchema %v", err, tc.wantErr)
			}
		})
	}
	many := sample(t)
	many.Secrets = make([]Secret, MaxSecrets+1)
	if _, err := Verify(seal(t, many, signingKey, PayloadType), trust(), device, org, 0); !errors.Is(err, ErrSchema) {
		t.Fatalf("%d secrets: %v", MaxSecrets+1, err)
	}
}

// TestCheckSecretReferences is plan M22 decision 22: a reference to a secret the bundle does not carry is refused.
func TestCheckSecretReferences(t *testing.T) {
	list := []Secret{{ID: idA}}
	if err := checkSecretReferences([]string{idA}, list); err != nil {
		t.Fatalf("carried reference: %v", err)
	}
	if err := checkSecretReferences(nil, list); err != nil {
		t.Fatalf("no reference: %v", err)
	}
	if err := checkSecretReferences([]string{idA, idB}, list); err == nil {
		t.Fatal("a dangling reference passed")
	}
	if err := checkSecretReferences([]string{idA}, nil); err == nil {
		t.Fatal("a reference without any secret passed")
	}
}

func TestOpenSecret(t *testing.T) {
	private, public, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := secretbox.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b := sample(t)
	b.Secrets = []Secret{sealedFor(t, public, device, idA, 2, "marker-value")}
	got, err := OpenSecret(&b, private, idA)
	if err != nil || string(got) != "marker-value" {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := OpenSecret(&b, other, idA); !errors.Is(err, secretbox.ErrOpen) {
		t.Fatalf("another device's key: %v", err)
	}
	if _, err := OpenSecret(&b, private, idB); !errors.Is(err, ErrSecretMissing) {
		t.Fatalf("missing id: %v", err)
	}
	relabelled := b
	relabelled.Secrets = []Secret{b.Secrets[0]}
	relabelled.Secrets[0].Version = 3
	if _, err := OpenSecret(&relabelled, private, idA); !errors.Is(err, secretbox.ErrOpen) {
		t.Fatalf("another version: %v", err)
	}
}

func TestSecretsInContentHash(t *testing.T) {
	plain, with := sample(t), sample(t)
	with.Secrets = []Secret{{ID: idA, Version: 1, Enc: "AA==", Ciphertext: "AA=="}}
	hp, _ := ContentSHA256(plain)
	hw, _ := ContentSHA256(with)
	if hp == hw {
		t.Fatal("secrets are not part of the content hash")
	}
}
