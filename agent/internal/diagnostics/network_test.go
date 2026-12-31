package diagnostics

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/agent/internal/paths"
)

// TestEntriesExcludeNetworkSecrets (plan M22 decision 64): no entry of the content list reads a file below
// /var/lib/paddock/network/ (the WireGuard private keys and the network record) or a NetworkManager keyfile (they
// carry passphrases and private keys), by path, by glob or by a command.
func TestEntriesExcludeNetworkSecrets(t *testing.T) {
	samples := []string{paths.NetworkDir + "/state.json", paths.NetworkDir + "/wg-30000000-0000-4000-8000-000000000004.key",
		"/etc/NetworkManager/system-connections/paddock-vpn.nmconnection", "/etc/NetworkManager/system-connections/home.nmconnection",
		"/run/NetworkManager/system-connections/paddock-vpn.nmconnection"}
	for _, e := range Entries() {
		for _, s := range samples {
			matched, err := filepath.Match(e.Source, s)
			if err != nil {
				t.Fatalf("%s: %v", e.Name, err)
			}
			if matched || strings.HasPrefix(s, strings.TrimSuffix(e.Source, "*")) && e.Source != "" && (e.Kind == KindFile || e.Kind == KindGlob) {
				t.Errorf("entry %s (%s) reads %s", e.Name, e.Source, s)
			}
		}
		for _, banned := range []string{paths.NetworkDir, "NetworkManager", "nmcli", "/var/lib/paddock/network"} {
			if strings.Contains(e.Source, banned) {
				t.Errorf("entry %s (%s) names %s", e.Name, e.Source, banned)
			}
		}
	}
}
