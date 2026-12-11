package devicecache

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
)

func newLadderToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func mustKeyring(t *testing.T, content string) *LadderKeyring {
	t.Helper()
	k, err := ParseLadderKeyring(content)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestParseLadderKeyring (plan M4c.2 decision 15): one or two 32-byte base64url tokens; everything else is
// ErrLadderKey, whose text never contains the input.
func TestParseLadderKeyring(t *testing.T) {
	k1, k2 := newLadderToken(t), newLadderToken(t)
	one := mustKeyring(t, k1+"\n")
	if one.Keys() != 1 || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(one.KeyID()) {
		t.Fatalf("one key: Keys %d, KeyID %q", one.Keys(), one.KeyID())
	}
	if again := mustKeyring(t, k1); again.KeyID() != one.KeyID() {
		t.Fatal("KeyID is not stable for the same key")
	}
	two := mustKeyring(t, k2+"\n"+k1+"\n")
	if two.Keys() != 2 || two.KeyID() == one.KeyID() || two.KeyID() != mustKeyring(t, k2).KeyID() {
		t.Fatalf("two keys: Keys %d, KeyID %q", two.Keys(), two.KeyID())
	}
	raw, _ := base64.RawURLEncoding.DecodeString(k1)
	std := base64.RawStdEncoding.EncodeToString(append([]byte{0xfb, 0xff}, raw[2:]...))
	for name, content := range map[string]string{
		"empty":       " \n",
		"three":       k1 + " " + k2 + " " + newLadderToken(t),
		"31 bytes":    base64.RawURLEncoding.EncodeToString(raw[:31]),
		"33 bytes":    base64.RawURLEncoding.EncodeToString(append(raw, 1)),
		"standard":    std,
		"padded":      base64.URLEncoding.EncodeToString(raw),
		"equal keys":  k1 + "\n" + k1,
		"not base64":  "Qx7!Qx7!Qx7!Qx7!Qx7!Qx7!Qx7!Qx7!Qx7!Qx7!Qx7",
		"second junk": k1 + " ???",
	} {
		_, err := ParseLadderKeyring(content)
		if !errors.Is(err, ErrLadderKey) {
			t.Errorf("%s: %v, want ErrLadderKey", name, err)
			continue
		}
		for _, tok := range strings.Fields(content) {
			if strings.Contains(err.Error(), tok) {
				t.Errorf("%s: the error contains the input", name)
			}
		}
	}
}

// TestLadderSealBinding (plan M4c.2 decision 14): a sealed rung opens only for its organization, slot and key
// identifier, and any changed byte fails.
func TestLadderSealBinding(t *testing.T) {
	k := mustKeyring(t, newLadderToken(t))
	other := mustKeyring(t, newLadderToken(t))
	a, b := uuid.New(), uuid.New()
	slot := time.Unix(1_800_000_000/21600*21600, 0)
	env := []byte(`{"payloadType":"x","payload":"e30=","signatures":[]}`)
	sealed, err := k.seal(a, slot, env)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.Open(a, slot, sealed); err != nil || !bytes.Equal(got, env) {
		t.Fatalf("open = %q, %v", got, err)
	}
	if bytes.Contains(sealed, []byte("payloadType")) {
		t.Fatal("the sealed value contains the envelope in clear")
	}
	fail := func(name string, kr *LadderKeyring, org uuid.UUID, s time.Time, v []byte) {
		t.Helper()
		if _, err := kr.Open(org, s, v); !errors.Is(err, errLadderOpen) {
			t.Errorf("%s: %v, want errLadderOpen", name, err)
		}
	}
	fail("other organization", k, b, slot, sealed)
	fail("other slot", k, a, slot.Add(6*time.Hour), sealed)
	fail("keyring without its key", other, a, slot, sealed)
	fail("nil keyring", nil, a, slot, sealed)
	for i := range sealed {
		v := bytes.Clone(sealed)
		v[i] ^= 0x01
		fail("flipped byte", k, a, slot, v)
	}
	relabeled := bytes.Clone(sealed)
	copy(relabeled[1:9], other.ids[0][:])
	fail("other kid header", k, a, slot, relabeled)
	fail("other kid header, other keyring", other, a, slot, relabeled)
	fail("truncated", k, a, slot, sealed[:ladderHeaderLen])
	again, err := k.seal(a, slot, env)
	if err != nil || bytes.Equal(again, sealed) {
		t.Fatalf("two seals of the same input are equal (%v)", err)
	}
}

// TestLadderSealKeyring (plan M4c.2 decision 15): the second key only opens; the first seals.
func TestLadderSealKeyring(t *testing.T) {
	k1, k2 := newLadderToken(t), newLadderToken(t)
	old, both, fresh := mustKeyring(t, k1), mustKeyring(t, k2+"\n"+k1), mustKeyring(t, k2)
	org, slot, env := uuid.New(), time.Unix(1_800_000_000/21600*21600, 0), []byte("rung")
	sealed, err := old.seal(org, slot, env)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := both.Open(org, slot, sealed); err != nil || !bytes.Equal(got, env) {
		t.Fatalf("[k2, k1] cannot open a rung of [k1]: %v", err)
	}
	if _, err := fresh.Open(org, slot, sealed); err == nil {
		t.Fatal("[k2] opened a rung of [k1]")
	}
	byBoth, err := both.seal(org, slot, env)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(byBoth[1:9], fresh.ids[0][:]) {
		t.Fatal("[k2, k1] sealed under another kid than kid(k2)")
	}
}

// TestLadderSealEnvelopeBound: a rung seals an envelope up to ladderMaxEnvelope and refuses a larger one with an error
// before anything is allocated for it; a real signed ticket stays far below the bound.
func TestLadderSealEnvelopeBound(t *testing.T) {
	k := mustKeyring(t, newLadderToken(t))
	org := uuid.New()
	slot := time.Unix(1_800_000_000/21600*21600, 0)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := timeticket.Encode(timeticket.Ticket{OrganizationID: org.String(), IssuedAt: slot})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := dsse.New(timeticket.PayloadType, payload, dsse.SignEd25519(priv, "time-ticket:v1", timeticket.PayloadType, payload)).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if 4*len(signed) > ladderMaxEnvelope {
		t.Fatalf("a signed ticket has %d bytes; the bound %d leaves less than a factor of 4", len(signed), ladderMaxEnvelope)
	}

	for name, env := range map[string][]byte{"signed ticket": signed, "at the bound": bytes.Repeat([]byte{'x'}, ladderMaxEnvelope)} {
		sealed, err := k.seal(org, slot, env)
		if err != nil {
			t.Fatalf("%s: seal: %v", name, err)
		}
		if got, err := k.Open(org, slot, sealed); err != nil || !bytes.Equal(got, env) {
			t.Fatalf("%s: open = %d bytes, %v", name, len(got), err)
		}
	}

	sealed, err := k.seal(org, slot, bytes.Repeat([]byte{'x'}, ladderMaxEnvelope+1))
	if !errors.Is(err, errLadderEnvelope) || sealed != nil {
		t.Fatalf("one byte over the bound: %d bytes, %v; want nil and errLadderEnvelope", len(sealed), err)
	}
}
