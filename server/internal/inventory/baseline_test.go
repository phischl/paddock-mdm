package inventory

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	baselineTables   = []string{"augeas", "apparmor_profiles", "deb_packages", "disk_encryption", "file", "kernel_modules", "mounts", "secureboot", "shadow", "system_controls", "systemd_units", "fleetd_sshd_config", "nftables"}
	tableRef         = regexp.MustCompile(`(?i)\b(?:from|join)\s+([a-z_]+)`)
	pathLiteral      = regexp.MustCompile(`'(/[^']*)'`)
	forbiddenRoots   = []string{"/home", "/root", "/var/lib/paddock", "/etc/ssh"}
	catalogKeys      = []string{"bl_apparmor_enforcing", "bl_aslr_enabled", "bl_auto_updates_active", "bl_core_dumps_restricted", "bl_dmesg_restricted", "bl_firewall_enabled", "bl_ip_forwarding_disabled", "bl_legacy_services_absent", "bl_no_empty_passwords", "bl_no_reboot_pending", "bl_ptrace_restricted", "bl_root_account_locked", "bl_secure_boot_enabled", "bl_shadow_permissions", "bl_sudoers_permissions", "bl_time_sync_active", "disk_encrypted"}
	catalogISO       = map[string]string{"disk_encrypted": "A.8.24", "bl_firewall_enabled": "A.8.20", "bl_apparmor_enforcing": "A.8.7", "bl_secure_boot_enabled": "A.8.1", "bl_root_account_locked": "A.8.2", "bl_no_empty_passwords": "A.5.17", "bl_auto_updates_active": "A.8.8", "bl_time_sync_active": "A.8.17", "bl_no_reboot_pending": "A.8.8", "bl_core_dumps_restricted": "A.8.12", "bl_aslr_enabled": "A.8.7", "bl_ptrace_restricted": "A.8.7", "bl_dmesg_restricted": "A.8.12", "bl_ip_forwarding_disabled": "A.8.20", "bl_shadow_permissions": "A.8.3", "bl_sudoers_permissions": "A.8.2", "bl_legacy_services_absent": "A.8.9"}
	validHeaderLines = "-- title: T\n-- severity: low\n-- iso: A.8.1\n-- cis: -\n-- bsi: -\n-- sets: -\n"
)

func TestBaselineCatalog(t *testing.T) {
	checks, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, c := range checks {
		keys = append(keys, c.Key)
		if c.Title == "" || c.Query == "" || c.CIS == "" || c.BSI == "" || c.Sets == "" {
			t.Errorf("%s has an empty field: %+v", c.Key, c)
		}
		if !slices.Contains([]string{"high", "medium", "low"}, c.Severity) {
			t.Errorf("%s severity %q", c.Key, c.Severity)
		}
		if c.ISO != catalogISO[c.Key] {
			t.Errorf("%s iso %q, want %q", c.Key, c.ISO, catalogISO[c.Key])
		}
	}
	if !slices.Equal(keys, catalogKeys) {
		t.Fatalf("keys %v, want %v", keys, catalogKeys)
	}
}

// TestBaselineQueryRules (ADR 0060 decision 1): every embedded baseline query reads only the allowed tables, never a
// path below /home, /root or /var/lib/paddock, and constrains file and augeas by a literal path.
func TestBaselineQueryRules(t *testing.T) {
	checks, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if !strings.HasPrefix(c.Query, "SELECT 1") {
			t.Errorf("%s: the query must start with SELECT 1: %s", c.Key, c.Query)
		}
		if err := checkQueryRules(c.Query); err != "" {
			t.Errorf("%s: %s", c.Key, err)
		}
	}
}

func TestCheckQueryRulesRejects(t *testing.T) {
	for query, want := range map[string]string{
		"SELECT 1 FROM processes":                                  "processes",
		"SELECT 1 FROM file JOIN users ON 1 WHERE path = '/etc/x'": "users",
		"SELECT 1 FROM file WHERE path = '/home/a/.ssh/config'":    "/home",
		"SELECT 1 FROM file WHERE path = '/root/x'":                "/root",
		"SELECT 1 FROM file WHERE path = '/var/lib/paddock/k'":     "/var/lib/paddock",
		"SELECT 1 FROM file WHERE path LIKE '/etc/%'":              "literal path",
		"SELECT 1 FROM augeas WHERE label = 'X'":                   "literal path",
		"SELECT 1 FROM sshd_config WHERE option = 'x'":             "sshd_config",
		"SELECT 1 FROM file WHERE path = '/etc/ssh/sshd_config'":   "/etc/ssh",
	} {
		if got := checkQueryRules(query); !strings.Contains(got, want) {
			t.Errorf("%q: got %q, want it to mention %q", query, got, want)
		}
	}
	if got := checkQueryRules("SELECT 1 FROM file WHERE path = '/etc/shadow'"); got != "" {
		t.Errorf("valid query rejected: %s", got)
	}
	if got := checkQueryRules("SELECT 1 FROM nftables WHERE key = 'name'"); got != "" {
		t.Errorf("valid query rejected: %s", got)
	}
}

// TestFirewallCheckReadsLoadedRuleset (plan M21 amendment 2026-12-10 a): the check matches the name row of ufw's
// chain in fleetd's nftables table and reads neither ufw.conf nor the unit state.
func TestFirewallCheckReadsLoadedRuleset(t *testing.T) {
	checks, err := Baseline()
	if err != nil {
		t.Fatalf("Baseline: %v", err)
	}
	for _, c := range checks {
		if c.Key != "bl_firewall_enabled" {
			continue
		}
		const want = "SELECT 1 WHERE EXISTS (SELECT 1 FROM nftables WHERE key = 'name' AND value = 'ufw-user-input' AND parent LIKE '%/chain');"
		if c.Query != want {
			t.Errorf("query = %q, want %q", c.Query, want)
		}
		if c.Sets != "managed file + unit" {
			t.Errorf("sets = %q, want %q", c.Sets, "managed file + unit")
		}
		return
	}
	t.Fatal("check bl_firewall_enabled is missing from the catalog")
}

func checkQueryRules(query string) string {
	for _, m := range tableRef.FindAllStringSubmatch(query, -1) {
		if !slices.Contains(baselineTables, strings.ToLower(m[1])) {
			return "table " + m[1] + " is not allowed"
		}
	}
	for _, m := range pathLiteral.FindAllStringSubmatch(query, -1) {
		for _, root := range forbiddenRoots {
			if m[1] == root || strings.HasPrefix(m[1], root+"/") {
				return "path " + m[1] + " is below " + root
			}
		}
	}
	lower := strings.ToLower(query)
	for _, table := range []string{"file", "augeas"} {
		if !regexp.MustCompile(`(?i)\b(?:from|join)\s+` + table + `\b`).MatchString(query) {
			continue
		}
		if !strings.Contains(lower, "path = '/") || strings.Contains(lower, "like") || strings.Contains(lower, "%") {
			return "table " + table + " needs a literal path constraint"
		}
	}
	return ""
}

func TestParseBaselineFile(t *testing.T) {
	c, err := parseBaselineFile("bl_x.sql", validHeaderLines+"SELECT 1;\n")
	if err != nil || c.Key != "bl_x" || c.Query != "SELECT 1;" || c.Severity != "low" || c.ISO != "A.8.1" {
		t.Fatalf("%+v, %v", c, err)
	}
	for name, text := range map[string]string{
		"missing line":      "-- title: T\n-- severity: low\n-- iso: A.8.1\nSELECT 1;",
		"misordered":        "-- severity: low\n-- title: T\n-- iso: A.8.1\n-- cis: -\n-- bsi: -\n-- sets: -\nSELECT 1;",
		"unknown severity":  strings.Replace(validHeaderLines, "low", "critical", 1) + "SELECT 1;",
		"empty value":       strings.Replace(validHeaderLines, "T\n", "\n", 1) + "SELECT 1;",
		"no query":          validHeaderLines,
		"short header only": "-- title: T",
	} {
		if _, err := parseBaselineFile("bl_x.sql", text); err == nil || !strings.Contains(err.Error(), "bl_x.sql") {
			t.Errorf("%s: error %v does not name the file", name, err)
		}
	}
	if _, err := parseBaselineFile("other.sql", validHeaderLines+"SELECT 1;"); err == nil {
		t.Error("a key without the bl_ prefix is accepted")
	}
}

// TestBaselineIsNotInPolicies: the baseline files are pushed by the worker, not by Policies.
func TestBaselineIsNotInPolicies(t *testing.T) {
	ps, err := Policies()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if strings.HasPrefix(p.Key, BaselinePrefix) {
			t.Errorf("Policies returned %s", p.Key)
		}
	}
}
