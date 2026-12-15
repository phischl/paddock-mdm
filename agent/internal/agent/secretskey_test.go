package agent

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/agent/internal/identity"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// TestSecretsPublicKey (plan M22 decision 16): the first start creates enc.key with mode 0600 and the first check-in
// carries its public key; after a check-in that returned HTTP 200 the field is omitted, a replaced key is sent again,
// also after a failed check-in, until a check-in with it succeeded.
func TestSecretsPublicKey(t *testing.T) {
	g := testgw.New(t)
	g.Checkin.NextCheckinS = 3600
	a := newAgent(t, g)
	path := a.d.Layout.EncryptionKey()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("key exists before the start: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitWithin(t, servedAtOnce, func() bool { return checkins(g) == 1 })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v, %v; want mode 0600", fi, err)
	}
	want := func() string {
		t.Helper()
		k, err := identity.LoadEncryptionKey(path)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.Public)
	}
	first := want()
	if got := lastCheckin(t, g).SecretsPublicKey; got != first {
		t.Fatalf("first check-in key %q, want %q", got, first)
	}
	sent := func(step, want string) {
		t.Helper()
		a.Cycle(context.Background())
		if got := lastCheckin(t, g).SecretsPublicKey; got != want {
			t.Fatalf("%s: key %q, want %q", step, got, want)
		}
	}
	// Run may be cancelled before it has seen the 200 of the first check-in, so the agent may legitimately send the
	// key once more; one synchronous cycle settles the acknowledgement before the omission is asserted.
	a.Cycle(context.Background())
	sent("acknowledged", "")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	g.Mu.Lock()
	g.CheckinFail = 503
	g.Mu.Unlock()
	a.Cycle(context.Background())
	second := want()
	if second == first {
		t.Fatal("deleted key not replaced")
	}
	if got := lastCheckin(t, g).SecretsPublicKey; got != second {
		t.Fatalf("replaced key, check-in fails: %q, want %q", got, second)
	}
	g.Mu.Lock()
	g.CheckinFail = 0
	g.Mu.Unlock()
	sent("after the failed check-in", second)
	sent("acknowledged again", "")
}

// TestSecretsPublicKeyUnreadable: a key file that is not a key is left alone and the check-in goes on without the
// field (fail safe).
func TestSecretsPublicKeyUnreadable(t *testing.T) {
	g := testgw.New(t)
	a := newAgent(t, g)
	path := a.d.Layout.EncryptionKey()
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.Cycle(context.Background())
	if got := lastCheckin(t, g).SecretsPublicKey; got != "" {
		t.Fatalf("key %q from an unreadable file", got)
	}
	if data, _ := os.ReadFile(path); string(data) != "short" {
		t.Fatal("the unreadable key file was replaced")
	}
}

func keyFileEvents(t *testing.T, a *Agent) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range eventsOfType(t, a, protocol.EventTamperProtectedFileChanged) {
		if e["reason"] == protocol.TamperReasonKeyFileInsecure {
			out = append(out, e)
		}
	}
	return out
}

// TestKeyFileLooseModeRepaired: a key file readable by others is chmod 0600, still used and reported once per
// finding, for sign.key and enc.key (PDK-1185b).
func TestKeyFileLooseModeRepaired(t *testing.T) {
	g := testgw.New(t)
	a := newAgent(t, g)
	for _, path := range []string{a.d.Layout.IdentityKey(), a.d.Layout.EncryptionKey()} {
		if _, ok := a.encryptionKey(context.Background()); !ok {
			t.Fatal("key unavailable")
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		before := len(keyFileEvents(t, a))
		for range 2 {
			if _, ok := a.encryptionKey(context.Background()); !ok {
				t.Fatalf("%s: repaired key must stay usable", path)
			}
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %o, want 0600", path, fi.Mode().Perm())
		}
		evs := keyFileEvents(t, a)
		if len(evs) != before+1 || evs[len(evs)-1]["file"] != path {
			t.Fatalf("%s: events %v, want exactly one more", path, evs)
		}
	}
}

// TestKeyFileSymlinkRefused: an encryption key that is a symlink degrades like an unavailable key (no public key in
// the check-in), is reported and neither followed nor replaced.
func TestKeyFileSymlinkRefused(t *testing.T) {
	g := testgw.New(t)
	a := newAgent(t, g)
	path := a.d.Layout.EncryptionKey()
	real := path + ".real"
	if _, ok := a.encryptionKey(context.Background()); !ok {
		t.Fatal("key unavailable")
	}
	if err := os.Rename(path, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	a.Cycle(context.Background())
	if got := lastCheckin(t, g).SecretsPublicKey; got != "" {
		t.Fatalf("key %q from a symlink", got)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v, %v", fi, err)
	}
	n := len(keyFileEvents(t, a))
	for _, e := range eventsOf(g, protocol.EventTamperProtectedFileChanged) {
		if strings.Contains(string(e.Data), protocol.TamperReasonKeyFileInsecure) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d key file events, want 1", n)
	}
}

// TestSigningKeySymlinkReportedAndUsed: a symlinked sign.key is reported once but stays in use, so the device keeps
// checking in (design contract 8).
func TestSigningKeySymlinkReportedAndUsed(t *testing.T) {
	g := testgw.New(t)
	a := newAgent(t, g)
	path := a.d.Layout.IdentityKey()
	real := path + ".real"
	if err := os.Rename(path, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	n := checkins(g)
	a.Cycle(context.Background())
	a.Cycle(context.Background())
	if checkins(g) <= n {
		t.Fatal("the device stopped checking in")
	}
	c := len(keyFileEvents(t, a))
	for _, e := range eventsOf(g, protocol.EventTamperProtectedFileChanged) {
		if strings.Contains(string(e.Data), protocol.TamperReasonKeyFileInsecure) && strings.Contains(string(e.Data), "sign.key") {
			c++
		}
	}
	if c != 1 {
		t.Fatalf("%d sign.key events, want 1", c)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v, %v", fi, err)
	}
}
