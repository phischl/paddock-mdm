package reconcile_test

import (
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

// TestEmbeddedKeysNotNearExpiry fails when a shipped key expires in fewer than 270 days. Only the primary key's expiry
// is read: pkg/openpgpkey does not expose subkey expiry, and himmelblau.gpg carries no subkey.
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
