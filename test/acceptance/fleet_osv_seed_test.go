package acceptance

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestFleetOSVArtifactMatchesTheGateFindings checks without a stack that the artifact gate F3 seeds into Fleet decodes
// into Fleet's OSVArtifact (v4.96.0) and lists each gate package version for its CVE, so that Fleet's exact version
// match finds it; Fleet refuses an artifact without vulnerabilities (PDK-1093).
func TestFleetOSVArtifactMatchesTheGateFindings(t *testing.T) {
	findings := f3OSVFindings
	raw, err := fleetOSVArtifact(findings)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var artifact struct {
		SchemaVersion   string    `json:"schema_version"`
		UbuntuVersion   string    `json:"ubuntu_version"`
		Generated       time.Time `json:"generated"`
		TotalCVEs       int       `json:"total_cves"`
		TotalPackages   int       `json:"total_packages"`
		Vulnerabilities map[string][]struct {
			CVE        string    `json:"cve"`
			Published  time.Time `json:"published"`
			Modified   time.Time `json:"modified"`
			Details    string    `json:"details"`
			Introduced string    `json:"introduced"`
			Fixed      string    `json:"fixed"`
			Versions   []string  `json:"versions"`
		} `json:"vulnerabilities"`
	}
	dec := json.NewDecoder(zr)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&artifact); err != nil {
		t.Fatal(err)
	}
	if artifact.SchemaVersion != "1.0" || artifact.UbuntuVersion != "24.04" || artifact.TotalCVEs != 2 ||
		artifact.TotalPackages != 2 || len(artifact.Vulnerabilities) != 2 {
		t.Errorf("artifact header %+v", artifact)
	}
	for _, f := range findings {
		vulns := artifact.Vulnerabilities[f.Package]
		if len(vulns) != 1 || vulns[0].CVE != f.CVE || !slices.Equal(vulns[0].Versions, []string{f.Version}) ||
			vulns[0].Fixed != "" || !vulns[0].Published.Equal(f.Published) {
			t.Errorf("%s: %+v", f.Package, vulns)
		}
	}
	if !isFleetOSVArtifactName(fleetOSVSeedName) {
		t.Errorf("Fleet does not read %s as an Ubuntu 24.04 artifact", fleetOSVSeedName)
	}
}

// isFleetOSVArtifactName is Fleet's selection of a local full Ubuntu 24.04 artifact (isArtifact with the version
// prefix, server/vulnerabilities/osv/artifact.go, v4.96.0).
func isFleetOSVArtifactName(name string) bool {
	const prefix, ext = "osv-ubuntu-2404-", ".json.gz"
	return strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ext) && !strings.Contains(name, "delta")
}

// TestFleetOSVArtifactMissingFindsDrift checks without a stack that the gate recognises an artifact of Fleet's that no
// longer lists a seeded record, the way Fleet's data of 2026-12-09 dropped CVE-2023-7216 for cpio (PDK-1274), and
// accepts one that lists every record.
func TestFleetOSVArtifactMissingFindsDrift(t *testing.T) {
	acme, globex := f3OSVFindings[0], f3OSVFindings[1]
	otherVersion := globex
	otherVersion.Version += ".1"
	otherCVE := globex
	otherCVE.CVE = "CVE-2023-7216"
	for _, tc := range []struct {
		name     string
		artifact []fleetOSVFinding
		missing  []fleetOSVFinding
	}{
		{"seed", f3OSVFindings, nil},
		{"more records", append([]fleetOSVFinding{otherCVE, otherVersion}, f3OSVFindings...), nil},
		{"record withdrawn", []fleetOSVFinding{acme}, []fleetOSVFinding{globex}},
		{"other version", []fleetOSVFinding{acme, otherVersion}, []fleetOSVFinding{globex}},
		{"other CVE", []fleetOSVFinding{otherCVE}, f3OSVFindings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := fleetOSVArtifact(tc.artifact)
			if err != nil {
				t.Fatal(err)
			}
			missing, err := fleetOSVArtifactMissing(raw, f3OSVFindings)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(missing, tc.missing) {
				t.Errorf("missing %+v, want %+v", missing, tc.missing)
			}
		})
	}
	if _, err := fleetOSVArtifactMissing([]byte("not gzip"), f3OSVFindings); err == nil {
		t.Error("an artifact that is not gzip has no error")
	}
}
