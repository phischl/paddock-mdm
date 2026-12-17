package system

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/test/acceptance/portal"
)

// TestGatewaySyncScriptUnit: the runbook's reference sync script, which TestNetworkGates runs on the gateway, is
// found between its markers, is valid sh, sends the ETag back and applies the list with wg syncconf.
func TestGatewaySyncScriptUnit(t *testing.T) {
	root, err := portal.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	script, err := gatewaySyncScript(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"If-None-Match", "wg syncconf", "/peers/export", "PADDOCK_TOKEN_FILE"} {
		if !strings.Contains(script, want) {
			t.Errorf("the sync script lacks %q", want)
		}
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v: %s", err, out)
	}
}

// TestWireGuardKeysUnit: the public key the gate derives from a device's key file is the key pair's public half.
func TestWireGuardKeysUnit(t *testing.T) {
	private, public := wgKeyPair(t)
	got, err := wgPublicOf(private + "\n")
	if err != nil || got != public {
		t.Fatalf("wgPublicOf = %q, %v; want %q", got, err, public)
	}
	if _, err := wgPublicOf("not base64"); err == nil {
		t.Fatal("wgPublicOf accepted a value that is no key")
	}
	if len(fingerprint(public)) != 8 {
		t.Fatalf("fingerprint %q", fingerprint(public))
	}
}
