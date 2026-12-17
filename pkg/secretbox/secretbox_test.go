package secretbox

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

const (
	device  = "0193d1a2-7c4e-7f00-8a11-2b3c4d5e6f70"
	boxID   = "0193d1a2-7c4e-7f00-8a11-2b3c4d5e6f71"
	version = int64(3)
)

func keys(t testing.TB) (private, public []byte) {
	t.Helper()
	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(private) != KeySize || len(public) != KeySize {
		t.Fatalf("key sizes %d, %d", len(private), len(public))
	}
	return private, public
}

func TestRoundTrip(t *testing.T) {
	private, public := keys(t)
	for _, plaintext := range [][]byte{[]byte("correct horse battery staple"), {}, bytes.Repeat([]byte{0xff}, 4096)} {
		enc, ct, err := Seal(public, device, boxID, version, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(private, device, boxID, version, enc, ct)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("Open = %q, %v; want %q", got, err, plaintext)
		}
	}
	derived, err := PublicKey(private)
	if err != nil || !bytes.Equal(derived, public) {
		t.Fatalf("PublicKey = %x, %v; want %x", derived, err, public)
	}
}

// TestSealIsRandomized: a fresh encapsulation per call, so equal inputs never give equal outputs.
func TestSealIsRandomized(t *testing.T) {
	_, public := keys(t)
	enc1, ct1, err1 := Seal(public, device, boxID, version, []byte("same"))
	enc2, ct2, err2 := Seal(public, device, boxID, version, []byte("same"))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if bytes.Equal(enc1, enc2) || bytes.Equal(ct1, ct2) {
		t.Fatal("two seals of the same input are equal")
	}
}

// TestOpenFailsUniformly: every way a sealed value can be wrong returns exactly ErrOpen, the same error value, so no
// failure tells which check refused it.
func TestOpenFailsUniformly(t *testing.T) {
	private, public := keys(t)
	other, _ := keys(t)
	enc, ct, err := Seal(public, device, boxID, version, []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 0x01
		return c
	}
	type input struct {
		private          []byte
		device, secretID string
		version          int64
		enc, ct          []byte
	}
	ok := input{private, device, boxID, version, enc, ct}
	cases := map[string]func(in input) input{
		"wrong device":            func(in input) input { in.device = "0193d1a2-7c4e-7f00-8a11-2b3c4d5e6f7f"; return in },
		"wrong secret":            func(in input) input { in.secretID = device; return in },
		"wrong version":           func(in input) input { in.version = version + 1; return in },
		"negative version":        func(in input) input { in.version = -version; return in },
		"wrong private key":       func(in input) input { in.private = other; return in },
		"short private key":       func(in input) input { in.private = private[:KeySize-1]; return in },
		"long private key":        func(in input) input { in.private = append(bytes.Clone(private), 0); return in },
		"no private key":          func(in input) input { in.private = nil; return in },
		"flipped ciphertext bit":  func(in input) input { in.ct = flip(ct, 0); return in },
		"flipped tag bit":         func(in input) input { in.ct = flip(ct, len(ct)-1); return in },
		"flipped enc bit":         func(in input) input { in.enc = flip(enc, 5); return in },
		"truncated ciphertext":    func(in input) input { in.ct = ct[:len(ct)-1]; return in },
		"ciphertext below tag":    func(in input) input { in.ct = ct[:15]; return in },
		"empty ciphertext":        func(in input) input { in.ct = nil; return in },
		"truncated enc":           func(in input) input { in.enc = enc[:KeySize-1]; return in },
		"empty enc":               func(in input) input { in.enc = nil; return in },
		"all-zero enc":            func(in input) input { in.enc = make([]byte, KeySize); return in },
		"NUL in device":           func(in input) input { in.device = device + "\x00"; return in },
		"fields shifted over NUL": func(in input) input { in.device, in.secretID = device+"\x00"+boxID, ""; return in },
	}
	for name, mutate := range cases {
		in := mutate(ok)
		got, err := Open(in.private, in.device, in.secretID, in.version, in.enc, in.ct)
		if err != ErrOpen || got != nil { //nolint:errorlint // the identical value is the contract, not a wrapped one
			t.Errorf("%s: Open = %q, %v; want nil, ErrOpen", name, got, err)
		}
	}
}

// TestSuite pins the parameters of plan M22 decision 15 independently of the package's own helpers: a recipient
// built from the RFC 9180 identifiers (DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001, AES-256-GCM 0x0002),
// the literal info string and the literal additional data opens what Seal produced.
func TestSuite(t *testing.T) {
	private, public := keys(t)
	enc, ct, err := Seal(public, "dev", "sec", 42, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := hpke.NewKEM(0x0020)
	if err != nil {
		t.Fatal(err)
	}
	kdf, err := hpke.NewKDF(0x0001)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := hpke.NewAEAD(0x0002)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := kem.NewPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	r, err := hpke.NewRecipient(enc, sk, kdf, aead, []byte("paddock/bundle-secret/v1"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Open([]byte("dev\x00sec\x0042"), ct)
	if err != nil || string(got) != "value" {
		t.Fatalf("independent open = %q, %v", got, err)
	}
	if len(enc) != KeySize || len(ct) != len("value")+16 {
		t.Fatalf("enc %d bytes, ciphertext %d bytes", len(enc), len(ct))
	}
}

func TestSealRejects(t *testing.T) {
	_, public := keys(t)
	for name, tc := range map[string]struct {
		public           []byte
		device, secretID string
	}{
		"short public key": {public[:KeySize-1], device, boxID},
		"no public key":    {nil, device, boxID},
		"NUL in device":    {public, "a\x00b", boxID},
		"NUL in secret":    {public, device, "\x00"},
	} {
		if enc, ct, err := Seal(tc.public, tc.device, tc.secretID, version, []byte("x")); err == nil || enc != nil || ct != nil {
			t.Errorf("%s: Seal accepted", name)
		}
	}
}

// Golden vectors, produced by the code before the ID length bound (PDK-1441) with the fixed private key below. They
// pin the additional-data encoding bit for bit, so values sealed by earlier releases still open.
const (
	goldenPublic = "132c442be010fbd57e72603328aa76e71fccc1503aae219327d14d9c9993f472"
	goldenEnc    = "6e9a60c57a00716f124dbe104b2eefee98358ab50312115d7876e41e5a13d060"
	goldenCT     = "f1cc61b451d1644f6138cf56ec736400489c87aae08e98ca6389fedb6c45e6e9321857"
	goldenPlain  = "golden secret value"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGoldenSealedValueOpens(t *testing.T) {
	private := bytes.Repeat([]byte{0x42}, KeySize)
	public, err := PublicKey(private)
	if err != nil || !bytes.Equal(public, unhex(t, goldenPublic)) {
		t.Fatalf("PublicKey = %x, %v; want %s", public, err, goldenPublic)
	}
	got, err := Open(private, device, boxID, version, unhex(t, goldenEnc), unhex(t, goldenCT))
	if err != nil || string(got) != goldenPlain {
		t.Fatalf("Open = %q, %v; want %q", got, err, goldenPlain)
	}
}

func TestGoldenAdditionalData(t *testing.T) {
	for _, tc := range []struct {
		version int64
		want    string
	}{
		{version, "30313933643161322d376334652d376630302d386131312d326233633464356536663730" + "00" +
			"30313933643161322d376334652d376630302d386131312d326233633464356536663731" + "00" + "33"},
		{-9223372036854775808, "30313933643161322d376334652d376630302d386131312d326233633464356536663730" + "00" +
			"30313933643161322d376334652d376630302d386131312d326233633464356536663731" + "00" +
			"2d39323233333732303336383534373735383038"},
	} {
		ad, err := additionalData(device, boxID, tc.version)
		if err != nil || hex.EncodeToString(ad) != tc.want {
			t.Errorf("additionalData(version %d) = %x, %v; want %s", tc.version, ad, err, tc.want)
		}
	}
}

// TestIDLengthBound: IDs up to MaxIDLen bytes seal and open; one byte more is refused by Seal with an error and by
// Open with exactly ErrOpen, for either ID; a NUL byte is still refused within the bound.
func TestIDLengthBound(t *testing.T) {
	private, public := keys(t)
	longest := strings.Repeat("d", MaxIDLen)
	enc, ct, err := Seal(public, longest, longest, version, []byte("x"))
	if err != nil {
		t.Fatalf("Seal at MaxIDLen: %v", err)
	}
	if got, err := Open(private, longest, longest, version, enc, ct); err != nil || string(got) != "x" {
		t.Fatalf("Open at MaxIDLen = %q, %v", got, err)
	}
	tooLong := longest + "d"
	nul := strings.Repeat("d", MaxIDLen-1) + "\x00"
	for name, tc := range map[string]struct{ device, secretID string }{
		"device one byte too long": {tooLong, boxID},
		"secret one byte too long": {device, tooLong},
		"NUL in device at bound":   {nul, boxID},
		"NUL in secret at bound":   {device, nul},
	} {
		if enc, ct, err := Seal(public, tc.device, tc.secretID, version, []byte("x")); err == nil || enc != nil || ct != nil {
			t.Errorf("%s: Seal accepted", name)
		}
		if got, err := Open(private, tc.device, tc.secretID, version, enc, ct); !errors.Is(err, ErrOpen) || got != nil {
			t.Errorf("%s: Open = %q, %v; want ErrOpen", name, got, err)
		}
	}
	if _, _, err := Seal(public, tooLong, boxID, version, []byte("x")); !errors.Is(err, errIDTooLong) {
		t.Errorf("Seal too long: %v; want %v", err, errIDTooLong)
	}
	if _, _, err := Seal(public, nul, boxID, version, []byte("x")); !errors.Is(err, errIDNUL) {
		t.Errorf("Seal NUL: %v; want %v", err, errIDNUL)
	}
}

// FuzzOpen: Open never panics, every failure is exactly ErrOpen, and it succeeds only for the unchanged sealed value
// and binding (the seed), returning the sealed plaintext.
func FuzzOpen(f *testing.F) {
	private, public := keys(f)
	plaintext := []byte("fuzz plaintext")
	enc, ct, err := Seal(public, device, boxID, version, plaintext)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(device, boxID, version, enc, ct)
	f.Add(device, boxID, version, enc, ct[:len(ct)-1])
	f.Add(device, boxID, version+1, enc, ct)
	f.Add("", "", int64(0), []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, dev, sec string, v int64, e, c []byte) {
		got, err := Open(private, dev, sec, v, e, c)
		if err != nil {
			if err != ErrOpen || got != nil { //nolint:errorlint // the identical value is the contract
				t.Fatalf("Open = %q, %v; want nil, ErrOpen", got, err)
			}
			return
		}
		if dev != device || sec != boxID || v != version || !bytes.Equal(e, enc) || !bytes.Equal(c, ct) {
			t.Fatalf("Open accepted a changed input (%q, %q, %d)", dev, sec, v)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("Open = %q, want %q", got, plaintext)
		}
	})
}
