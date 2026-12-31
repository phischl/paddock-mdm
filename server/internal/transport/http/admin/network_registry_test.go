package admin

import "testing"

// TestNetworkProfilesOutsideRegistry is plan M22 decisions 30 and 57: the network profile writes record no change set
// and are never registered for a change request.
func TestNetworkProfilesOutsideRegistry(t *testing.T) {
	for _, name := range []string{
		"createNetworkCACertificate", "updateNetworkCACertificate", "deleteNetworkCACertificate",
		"createNetworkWiFiProfile", "updateNetworkWiFiProfile", "deleteNetworkWiFiProfile",
		"createNetworkWireGuardProfile", "updateNetworkWireGuardProfile", "deleteNetworkWireGuardProfile",
		"revokeNetworkWireGuardPeer", "reinstateNetworkWireGuardPeer", "rotateNetworkWireGuardPeerKey",
		"rotateNetworkWireGuardProfileKeys", "reinstateDeviceVPN",
	} {
		if _, ok := operations[name]; ok {
			t.Errorf("%s is in the change-request registry", name)
		}
	}
}
