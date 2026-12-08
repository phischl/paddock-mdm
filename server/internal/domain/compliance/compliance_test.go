package compliance

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func sample() Metrics {
	return Metrics{
		Devices:         Devices{Active: 12, Pending: 1, Quarantined: 2, ReportOnly: 3},
		Encryption:      Encryption{Compliant: 10, NotEncrypted: 1, Partial: 1},
		Agent:           Agent{Current: 11, Outdated: 1},
		Contact:         Contact{StaleWarning: 2, StaleCritical: 1},
		Updates:         Updates{SecurityOverdue: 4, RebootPending: 5},
		Vulnerabilities: Vulnerabilities{CVEsCritical: 3, CVEsHigh: 7, DevicesPastSLA: 2},
		Baseline: Baseline{Enabled: 1, DevicesEvaluated: 9, DevicesAllPassing: 6, Checks: []Check{
			{Key: "bl_aslr_enabled", Passing: 10, Failing: 1, Unanswered: 1},
			{Key: "bl_secure_boot_enabled", Excepted: 1},
		}},
		Findings:      Findings{TamperOpen: 2, TamperOpenOlder7d: 1},
		Configuration: Configuration{DevicesFailed: 1},
		Access:        Access{OrgAdmins: 2, OrgOperators: 3, OrgAuditors: 1, APITokensActive: 4},
	}
}

// TestSchemaKeys (plan M21 amendment 2026-12-08 a point 2, AUD-13-2): the metrics have exactly the keys of the
// schema, every leaf is an integer except a check's key, and no key names a device or a person.
func TestSchemaKeys(t *testing.T) {
	doc, err := json.Marshal(sample())
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]any
	if err := json.Unmarshal(doc, &tree); err != nil {
		t.Fatal(err)
	}
	var paths []string
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				for _, banned := range []string{"device_id", "hostname", "username", "user", "serial"} {
					if k == banned {
						t.Errorf("key %s.%s names a device or a person", prefix, k)
					}
				}
				walk(strings.TrimPrefix(prefix+"."+k, "."), child)
			}
		case []any:
			if prefix != "baseline.checks" {
				t.Errorf("%s is a list; only baseline.checks may be one", prefix)
			}
			for _, child := range v {
				walk(prefix+"[]", child)
			}
		case string:
			if prefix != "baseline.checks[].key" {
				t.Errorf("%s is a string; only baseline.checks[].key may be one", prefix)
			}
			paths = append(paths, prefix)
		case float64:
			if v != float64(int64(v)) {
				t.Errorf("%s is %v, not an integer", prefix, v)
			}
			paths = append(paths, prefix)
		default:
			t.Errorf("%s has the type %T", prefix, v)
		}
	}
	walk("", tree)
	slices.Sort(paths)
	paths = slices.Compact(paths)
	want := []string{
		"access.api_tokens_active", "access.org_admins", "access.org_auditors", "access.org_operators",
		"agent.current", "agent.outdated",
		"baseline.checks[].excepted", "baseline.checks[].failing", "baseline.checks[].key", "baseline.checks[].passing",
		"baseline.checks[].unanswered", "baseline.devices_all_passing", "baseline.devices_evaluated", "baseline.enabled",
		"configuration.devices_failed",
		"contact.stale_critical", "contact.stale_warning",
		"devices.active", "devices.pending", "devices.quarantined", "devices.report_only",
		"encryption.compliant", "encryption.not_encrypted", "encryption.not_reported", "encryption.partial",
		"findings.tamper_open", "findings.tamper_open_older_7d",
		"updates.reboot_pending", "updates.security_overdue",
		"vulnerabilities.cves_critical", "vulnerabilities.cves_high", "vulnerabilities.devices_past_sla",
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("schema keys\n got %v\nwant %v", paths, want)
	}
}

// TestSHA256 (plan M21 decision 15): the hash is the SHA-256 of the canonical JSON, stable across encodings of the
// same document, and changes with any number.
func TestSHA256(t *testing.T) {
	m := sample()
	sum, err := m.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	if len(sum) != 64 || strings.ToLower(sum) != sum {
		t.Fatalf("hash %q is not lowercase hex SHA-256", sum)
	}
	again, err := sample().SHA256()
	if err != nil || again != sum {
		t.Fatalf("hash not stable: %s, %s (%v)", sum, again, err)
	}
	// A stored document comes back with other spacing and key order (jsonb); its hash is the same.
	indented, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := HashDocument(indented); err != nil || stored != sum {
		t.Fatalf("indented document hashes to %s (%v), want %s", stored, err, sum)
	}
	canonical, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(canonical), `{"access":{"api_tokens_active":4,`) {
		t.Fatalf("canonical form %s does not sort keys", canonical)
	}
	m.Findings.TamperOpen++
	if changed, _ := m.SHA256(); changed == sum {
		t.Fatal("a changed number keeps the hash")
	}
	var empty Metrics
	doc, err := empty.Canonical()
	if err != nil || !strings.Contains(string(doc), `"checks":[]`) {
		t.Fatalf("metrics without checks encode %s (%v), want an empty list", doc, err)
	}
}
