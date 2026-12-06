package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// revokeOutcomes are the answers of paddock-revoke to a hand-over: only "stored" is a token that erased nothing.
var revokeOutcomes = map[string]func(context.Context, []byte) (string, bool, error){
	"stored":   func(context.Context, []byte) (string, bool, error) { return "", true, nil },
	"executed": func(context.Context, []byte) (string, bool, error) { return "", false, nil },
	"refused":  func(context.Context, []byte) (string, bool, error) { return "rate_limited", false, nil },
	"failed":   func(context.Context, []byte) (string, bool, error) { return "", false, errors.New("exit 1") },
}

// TestStoredSelfLockAllowsUninstall (PDK-1145): a self-lock token paddock-revoke only stored does not refuse an
// uninstall, and the removal starts; an executed, refused or failed hand-over still refuses with revocation_pending.
func TestStoredSelfLockAllowsUninstall(t *testing.T) {
	for outcome, revoke := range revokeOutcomes {
		a, launched := uninstallAgent(t)
		a.d.Revoke = revoke
		a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":1}`)})
		status, result := a.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`))
		if outcome != "stored" {
			if status != protocol.CommandFailed || result["reason"] != "revocation_pending" {
				t.Fatalf("%s: %s %v, want revocation_pending", outcome, status, result)
			}
			continue
		}
		if status != protocol.CommandSucceeded || result["accepted"] != true {
			t.Fatalf("stored: %s %v, want accepted", status, result)
		}
		a.st.PendingUninstall.Reported = true
		a.launchUninstall(context.Background())
		if len(*launched) != 1 || a.st.PendingUninstall.LaunchedAt == nil {
			t.Fatalf("stored: removal not launched: %v", *launched)
		}
	}
}

// TestStoredSelfLockAllowsEncryptDisk (PDK-1145): the same for encrypt_disk.
func TestStoredSelfLockAllowsEncryptDisk(t *testing.T) {
	for outcome, revoke := range revokeOutcomes {
		a, _, _ := convAgent(t)
		a.d.Revoke = revoke
		a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":1}`)})
		status, result := a.encryptDiskCommand(context.Background(), encryptCmd(command.TypeEncryptDisk, "c-1",
			`{"conversion_id":"`+testConversionID+`"}`))
		want, reason := protocol.CommandFailed, any("revocation_pending")
		if outcome == "stored" {
			want, reason = protocol.CommandSucceeded, nil
		}
		if status != want || result["reason"] != reason {
			t.Fatalf("%s: %s %v", outcome, status, result)
		}
	}
}

// TestStoredSelfLockKeepsConversion (PDK-1145): a stored self-lock token does not end a running conversion — no
// RevokedAt, the enrollment is still expected, and the stopped reencryption is relaunched; an executed, refused or
// failed hand-over ends it as before.
func TestStoredSelfLockKeepsConversion(t *testing.T) {
	for outcome, revoke := range revokeOutcomes {
		a, d, launches := convertedAgent(t)
		a.startConversion(context.Background())
		a.tickConversion(context.Background())
		if len(*launches) != 1 {
			t.Fatalf("%s: not launched", outcome)
		}
		expected := a.st.LUKS.EnrollmentExpected
		a.d.Revoke = revoke
		a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":1}`)})
		st, err := state.Load(a.d.Layout.State())
		if err != nil {
			t.Fatal(err)
		}
		if outcome != "stored" {
			if !a.conversionRevoked() || st.Conversion.RevokedAt == nil {
				t.Fatalf("%s: conversion not revoked: %+v", outcome, st.Conversion)
			}
			continue
		}
		if a.conversionRevoked() || st.Conversion.RevokedAt != nil || st.LUKS.EnrollmentExpected != expected {
			t.Fatalf("stored: conversion revoked: %+v, enrollment expected %v", st.Conversion, st.LUKS.EnrollmentExpected)
		}
		d.set(func(d *convDevice) { d.unit = "inactive" })
		a.tickConversion(context.Background())
		if len(*launches) != 2 {
			t.Fatalf("stored: reencryption not relaunched: %v", *launches)
		}
	}
}

// TestStoredSelfLockHandedOnce (PDK-1145): a stored token keeps its hash and is never handed twice; its mark is
// persisted and pruned with the hash.
func TestStoredSelfLockHandedOnce(t *testing.T) {
	a, _ := uninstallAgent(t)
	calls := 0
	a.d.Revoke = func(context.Context, []byte) (string, bool, error) { calls++; return "", true, nil }
	env := revocationEnvelope(t, `{"a":1}`)
	a.handRevocations(context.Background(), []json.RawMessage{env})
	a.handRevocations(context.Background(), []json.RawMessage{env})
	st, _ := state.Load(a.d.Layout.State())
	if calls != 1 || len(st.HandedRevocations) != 1 || len(st.StoredRevocations) != 1 {
		t.Fatalf("calls %d, state %+v %+v", calls, st.HandedRevocations, st.StoredRevocations)
	}
	now := a.d.Now().Add(handoffRetention + time.Hour)
	a.d.Now = func() time.Time { return now }
	a.handRevocations(context.Background(), nil)
	if len(a.st.HandedRevocations) != 0 || len(a.st.StoredRevocations) != 0 {
		t.Fatalf("not pruned: %+v %+v", a.st.HandedRevocations, a.st.StoredRevocations)
	}
}

// TestLegacyHandoverStillBlocks (PDK-1145): a hand-over recorded without the stored mark — also by an agent before
// PDK-1145 — still refuses uninstall and encrypt_disk and ends a conversion.
func TestLegacyHandoverStillBlocks(t *testing.T) {
	a, _ := uninstallAgent(t)
	legacy := `{"handed_revocations":{"h":"` + a.d.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano) + `"}}`
	if err := os.WriteFile(a.d.Layout.State(), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := state.Load(a.d.Layout.State())
	if err != nil {
		t.Fatal(err)
	}
	a.st.HandedRevocations, a.st.StoredRevocations = st.HandedRevocations, st.StoredRevocations
	if status, result := a.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`)); status != protocol.CommandFailed ||
		result["reason"] != "revocation_pending" {
		t.Fatalf("uninstall: %s %v", status, result)
	}

	c, _, _ := convAgent(t)
	c.st.HandedRevocations = st.HandedRevocations
	if status, result := c.encryptDiskCommand(context.Background(), encryptCmd(command.TypeEncryptDisk, "c-1",
		`{"conversion_id":"`+testConversionID+`"}`)); result["reason"] != "revocation_pending" {
		t.Fatalf("encrypt_disk: %s %v", status, result)
	}
	started := c.d.Now().Add(-2 * time.Hour)
	c.st.Conversion = &state.DiskConversion{ID: testConversionID, Phase: state.ConversionEncrypting, StartedAt: &started}
	if !c.conversionRevoked() {
		t.Fatal("conversion not revoked by a legacy hand-over")
	}
}

// TestLockAfterStoredSelfLockBlocks (PDK-1145): a Lock handed over after a stored self-lock in the same window still
// refuses an uninstall.
func TestLockAfterStoredSelfLockBlocks(t *testing.T) {
	a, _ := uninstallAgent(t)
	a.d.Revoke = revokeOutcomes["stored"]
	a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":1}`)})
	a.d.Revoke = revokeOutcomes["executed"]
	a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":2}`)})
	if status, result := a.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`)); status != protocol.CommandFailed ||
		result["reason"] != "revocation_pending" {
		t.Fatalf("uninstall: %s %v, want revocation_pending", status, result)
	}
}

// TestStoredMarkSaveFailed (PDK-1145, review 1): a stored mark whose save failed is withdrawn in memory too, with the
// conversion's RevokedAt and enrollment expectation, so that the running agent fails closed like a restarted one.
func TestStoredMarkSaveFailed(t *testing.T) {
	blockState := func(a *Agent) {
		if err := os.Remove(a.d.Layout.State()); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(a.d.Layout.State(), "blocked"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := uninstallAgent(t)
	a.d.Revoke = func(context.Context, []byte) (string, bool, error) { blockState(a); return "", true, nil }
	a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":1}`)})
	if len(a.st.StoredRevocations) != 0 {
		t.Fatalf("mark kept in memory: %+v", a.st.StoredRevocations)
	}
	if status, result := a.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`)); status != protocol.CommandFailed ||
		result["reason"] != "revocation_pending" {
		t.Fatalf("uninstall: %s %v, want revocation_pending", status, result)
	}

	c, _, _ := convertedAgent(t)
	c.startConversion(context.Background())
	c.tickConversion(context.Background())
	c.d.Revoke = func(context.Context, []byte) (string, bool, error) { blockState(c); return "", true, nil }
	c.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"a":1}`)})
	if !c.conversionRevoked() || c.st.Conversion.RevokedAt == nil || c.st.LUKS.EnrollmentExpected {
		t.Fatalf("conversion not revoked: %+v, enrollment expected %v", c.st.Conversion, c.st.LUKS.EnrollmentExpected)
	}
}

// TestRunRevokeStoredExitCode (PDK-1145): {"stored":true} with a non-zero exit is no stored token.
func TestRunRevokeStoredExitCode(t *testing.T) {
	for _, code := range []string{"1", "2"} {
		bin := filepath.Join(t.TempDir(), "paddock-revoke")
		script := "#!/bin/sh\ncat >/dev/null\nprintf '{\"stored\":true}\\n'\nexit " + code + "\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // a test executable
			t.Fatal(err)
		}
		refused, stored, err := runRevoke(context.Background(), bin, []byte("{}"))
		if err == nil || refused != "" || stored {
			t.Fatalf("exit %s: refused %q, stored %v, %v", code, refused, stored, err)
		}
	}
}

// TestRunRevokeStored (PDK-1145): only exactly {"stored":true} on a successful exit is a stored token.
func TestRunRevokeStored(t *testing.T) {
	for out, want := range map[string]bool{
		`{"stored":true}`:                  true,
		`{"stored":false}`:                 false,
		`{"stored":true,"erased_slots":1}`: false,
		`{"erased_slots":[1]}`:             false,
		``:                                 false,
		`stored`:                           false,
	} {
		bin := filepath.Join(t.TempDir(), "paddock-revoke")
		script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '" + out + "'\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // a test executable
			t.Fatal(err)
		}
		refused, stored, err := runRevoke(context.Background(), bin, []byte("{}"))
		if err != nil || refused != "" || stored != want {
			t.Fatalf("%q: refused %q, stored %v, %v", out, refused, stored, err)
		}
	}
}

// TestHandedLockOrDestroyKeepsStoredSelfLock (PDK-1150, M17 amendment u point 4): a Lock or Destroy handed over within
// 24 hours still refuses the uninstall while a self-lock token is stored; nothing is prepared and the token stays.
func TestHandedLockOrDestroyKeepsStoredSelfLock(t *testing.T) {
	for _, action := range []string{"lock", "destroy"} {
		a, launched := uninstallAgent(t)
		token := a.d.Layout.Join(selfLockFile)
		if err := fsutil.WriteFile(token, []byte("self-lock"), 0o600, 0o700); err != nil {
			t.Fatal(err)
		}
		a.d.Revoke = revokeOutcomes["executed"]
		a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, `{"action":"`+action+`"}`)})
		status, result := a.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`))
		if status != protocol.CommandFailed || result["reason"] != "revocation_pending" {
			t.Fatalf("%s: %s %v, want revocation_pending", action, status, result)
		}
		if _, err := os.Stat(a.d.Layout.UninstallPlan()); !errors.Is(err, os.ErrNotExist) || len(*launched) != 0 {
			t.Fatalf("%s: prepared or launched: %v %v", action, err, *launched)
		}
		if _, err := os.Stat(token); err != nil {
			t.Fatalf("%s: token gone: %v", action, err)
		}
	}
}
