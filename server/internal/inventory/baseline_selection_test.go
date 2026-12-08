package inventory

import "testing"

func TestBaselineSelectionStores(t *testing.T) {
	on := BaselineSelection{Enabled: true, Exceptions: map[string]string{"bl_secure_boot_enabled": "VMs"}}
	off := BaselineSelection{}
	cases := []struct {
		name string
		sel  BaselineSelection
		key  string
		want bool
	}{
		{"enabled stores a check", on, "bl_firewall_enabled", true},
		{"an exception is not stored", on, "bl_secure_boot_enabled", false},
		{"disabled stores no check", off, "bl_firewall_enabled", false},
		{"disk_encrypted is stored as before", off, PolicyDiskEncrypted, true},
		{"the agent policies are stored as before", off, "paddock_agent_running", true},
		{"an exception does not touch other policies", on, PolicyDiskEncrypted, true},
	}
	for _, c := range cases {
		if got := c.sel.Stores(c.key); got != c.want {
			t.Errorf("%s: Stores(%q) = %v, want %v", c.name, c.key, got, c.want)
		}
	}
}

func TestBaselineSelectionFingerprint(t *testing.T) {
	a := BaselineSelection{Enabled: true, Exceptions: map[string]string{"bl_b": "x", "bl_a": "y"}}
	b := BaselineSelection{Enabled: true, Exceptions: map[string]string{"bl_a": "other reason", "bl_b": "x"}}
	if a.Fingerprint() != b.Fingerprint() {
		t.Error("the fingerprint depends on the reasons, not only on the stored keys")
	}
	if a.Fingerprint() == (BaselineSelection{Exceptions: a.Exceptions}).Fingerprint() {
		t.Error("the fingerprint ignores enabled")
	}
}
