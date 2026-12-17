package reconcile_test

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- see testKey.
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/openpgpkey"
)

// keyExpiryBound is two release cycles plus the time devices need to pick up an agent release through staged rollout
// (PDK-1321a); a key that expires sooner fails the check.
const keyExpiryBound = 270 * 24 * time.Hour

// embeddedKeyFiles are the OpenPGP key files the repository ships and whose expiry is checked. Paths are relative to
// the repository root; adding a key file is one line here (docs/operations/supply-chain.md, "Embedded repository keys").
var embeddedKeyFiles = []string{
	"agent/internal/reconcile/himmelblau.gpg",
	"deploy/compose/pgbackrest/pgdg.asc",
}

// exemptKeyFiles are key files that are not shipped to devices or operators. A prefix ending in "/" exempts a
// directory; the reason is mandatory.
var exemptKeyFiles = []struct{ path, reason string }{
	{"pkg/openpgpkey/testdata/", "parser fixtures, never shipped"},
	{"server/internal/domain/software/testdata/", "parser fixtures, never shipped"},
}

// checkKeyExpiry reads every file under root and reports the files that were checked, one log line per file and the
// files whose primary key expires within keyExpiryBound of now.
func checkKeyExpiry(root string, files []string, now time.Time) (checked int, logs []string, failures []string, err error) {
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			return checked, logs, failures, fmt.Errorf("read %s: %w", f, err)
		}
		k, err := openpgpkey.Parse(data)
		if err != nil {
			return checked, logs, failures, fmt.Errorf("parse %s: %w", f, err)
		}
		checked++
		keyID := k.Fingerprint[len(k.Fingerprint)-16:]
		// A signer uses the newest signing subkey, so its expiry decides when signatures stop verifying; an older
		// expired subkey does not matter.
		if s := k.NewestSigningSubkey(); s != nil && s.Expires != nil {
			sub := s.Expires.UTC()
			logs = append(logs, fmt.Sprintf("%s: newest signing subkey of %s expires %s", f, keyID, sub.Format("2006-01-02")))
			if left := sub.Sub(now); left < keyExpiryBound {
				failures = append(failures, fmt.Sprintf("%s: signing subkey of key %s expires %s, %d days left, bound %d days (rotate it: docs/operations/supply-chain.md)",
					f, keyID, sub.Format("2006-01-02"), int(left.Hours()/24), int(keyExpiryBound.Hours()/24)))
			}
		}
		if k.Expires == nil {
			logs = append(logs, fmt.Sprintf("%s: key %s has no expiry", f, keyID))
			continue
		}
		expires := k.Expires.UTC()
		logs = append(logs, fmt.Sprintf("%s: key %s expires %s", f, keyID, expires.Format("2006-01-02")))
		if left := expires.Sub(now); left < keyExpiryBound {
			failures = append(failures, fmt.Sprintf("%s: key %s expires %s, %d days left, bound %d days (rotate it: docs/operations/supply-chain.md)",
				f, keyID, expires.Format("2006-01-02"), int(left.Hours()/24), int(keyExpiryBound.Hours()/24)))
		}
	}
	return checked, logs, failures, nil
}

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("git rev-parse --show-toplevel: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// TestEmbeddedKeysNotNearExpiry fails when a shipped key, or its newest signing subkey, expires in fewer than 270 days.
func TestEmbeddedKeysNotNearExpiry(t *testing.T) {
	root := repoRoot(t)
	checked, logs, failures, err := checkKeyExpiry(root, embeddedKeyFiles, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("checked %d key file(s)", checked)
	for _, l := range logs {
		t.Log(l)
	}
	if checked < 1 || checked != len(embeddedKeyFiles) {
		t.Fatalf("checked %d of %d key files, want all and at least one", checked, len(embeddedKeyFiles))
	}
	for _, f := range failures {
		t.Error(f)
	}
}

func TestEmbeddedKeyExpiryBound(t *testing.T) {
	root := repoRoot(t)
	utc := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	cases := []struct {
		name string
		now  time.Time
		fail bool
	}{
		{"today", time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), false},
		{"270 days and more before expiry", utc(2027, 1, 20), false},
		{"269 days before expiry", utc(2027, 1, 26), true},
		{"after expiry", utc(2027, 11, 1), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checked, _, failures, err := checkKeyExpiry(root, embeddedKeyFiles, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			if checked != len(embeddedKeyFiles) {
				t.Fatalf("checked %d files, want %d", checked, len(embeddedKeyFiles))
			}
			if tc.fail != (len(failures) > 0) {
				t.Fatalf("failures = %v, want failure: %v", failures, tc.fail)
			}
			if !tc.fail {
				return
			}
			for _, want := range []string{"himmelblau.gpg", "0CC0D4002C425E03", "2027-10-22"} {
				if !strings.Contains(failures[0], want) {
					t.Fatalf("message lacks %q: %s", want, failures[0])
				}
			}
		})
	}
}

// TestEveryKeyFileIsChecked fails for a key file in the repository that is neither in embeddedKeyFiles nor exempt.
func TestEveryKeyFileIsChecked(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "*.gpg", "*.asc")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	files := strings.Fields(string(out))
	if len(files) == 0 {
		t.Fatal("git ls-files lists no key file, at least himmelblau.gpg exists")
	}
	for _, e := range exemptKeyFiles {
		if e.reason == "" {
			t.Errorf("exemption %s has no reason", e.path)
		}
	}
	for _, f := range files {
		if isKnownKeyFile(f) {
			continue
		}
		t.Errorf("%s is a key file without an entry in embeddedKeyFiles or exemptKeyFiles (keyring_expiry_test.go)", f)
	}
}

func isKnownKeyFile(f string) bool {
	for _, k := range embeddedKeyFiles {
		if k == f {
			return true
		}
	}
	for _, e := range exemptKeyFiles {
		if strings.HasPrefix(f, e.path) {
			return true
		}
	}
	return false
}

// testKey builds a synthetic transferable public key with one signing subkey that expires subkeyExpiry seconds after
// its creation; no signature in it is valid, which the reader never checks.
func testKey(subkeyExpiry uint32) []byte {
	pkt := func(tag byte, body []byte) []byte {
		out := []byte{0xC0 | tag, 255, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(out[2:], uint32(len(body)))
		return append(out, body...)
	}
	keyBody := func(created time.Time) []byte {
		b := []byte{4, 0, 0, 0, 0, 27}
		binary.BigEndian.PutUint32(b[1:], uint32(created.Unix()))
		return append(b, make([]byte, 32)...)
	}
	sub := func(typ byte, v ...byte) []byte { return append([]byte{byte(len(v) + 1), typ}, v...) }
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	sig := func(sigType byte, hashed []byte) []byte {
		b := []byte{4, sigType, 27, 10, byte(len(hashed) >> 8), byte(len(hashed))}
		b = append(b, hashed...)
		return pkt(2, append(b, 0, 0, 0, 0))
	}
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	primary := pkt(6, keyBody(created))
	fp := sha1.New() // #nosec G401 -- the v4 fingerprint is defined as SHA-1; the test only needs the issuer to match.
	fpInput := keyBody(created)
	fp.Write([]byte{0x99, byte(len(fpInput) >> 8), byte(len(fpInput))})
	fp.Write(fpInput)
	issuer := sub(33, append([]byte{4}, fp.Sum(nil)...)...)
	binding := append(sub(2, u32(uint32(created.Unix()))...), sub(27, 0x02)...)
	binding = append(binding, issuer...)
	if subkeyExpiry != 0 {
		binding = append(binding, sub(9, u32(subkeyExpiry)...)...)
	}
	return bytes.Join([][]byte{primary, pkt(13, []byte("test")), pkt(14, keyBody(created)), sig(0x18, binding)}, nil)
}

// TestSigningSubkeyExpiryIsChecked is the regression for subkeys that the check used to ignore: the primary key never
// expires, the signing subkey does.
func TestSigningSubkeyExpiryIsChecked(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	day := uint32(24 * 3600)
	cases := []struct {
		name   string
		expiry uint32
		fail   bool
	}{
		{"subkey expires inside the bound", 345 * day, true},
		{"subkey expires far away", 1000 * day, false},
		{"subkey without expiry", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "k.gpg"), testKey(tc.expiry), 0o600); err != nil {
				t.Fatal(err)
			}
			checked, _, failures, err := checkKeyExpiry(dir, []string{"k.gpg"}, now)
			if err != nil {
				t.Fatal(err)
			}
			if checked != 1 {
				t.Fatalf("checked %d, want 1", checked)
			}
			if tc.fail != (len(failures) > 0) {
				t.Fatalf("failures = %v, want failure: %v", failures, tc.fail)
			}
			if tc.fail && !strings.Contains(failures[0], "signing subkey") {
				t.Fatalf("message does not name the subkey: %s", failures[0])
			}
		})
	}
}
