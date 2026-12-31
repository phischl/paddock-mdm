package acceptance

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/test/acceptance/devicesim"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// enrollFleetHost enrolls a simulated osquery host whose hardware UUID is uuid (a devicesim device's, so that it maps
// to that device) and reports the deb packages.
func enrollFleetHost(t *testing.T, uuid, hostname string, packages [][2]string) *devicesim.FleetHost {
	t.Helper()
	client, err := env.NewHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := stack.Secret("fleet_enroll_secret")
	if err != nil {
		t.Fatal(err)
	}
	h, err := devicesim.EnrollFleet(testContext(t, time.Minute), client, stack.FleetURL(), strings.TrimSpace(secret), uuid, hostname, packages)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// enrollFleetHostWithHardware enrolls a simulated osquery host like enrollFleetHost that also reports hardware facts.
func enrollFleetHostWithHardware(t *testing.T, uuid, hostname string, hw devicesim.FleetHardware) *devicesim.FleetHost {
	t.Helper()
	h := enrollFleetHost(t, uuid, hostname, nil)
	h.Hardware = &hw
	return h
}

// fleetHostExists asks Fleet's admin API on the development host whether a host with the hardware UUID is enrolled.
func fleetHostExists(t *testing.T, uuid string) bool {
	t.Helper()
	dir, err := stack.SecretsDir()
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(filepath.Join(dir, "fleet_api_token"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(testContext(t, time.Minute), http.MethodGet,
		stack.FleetAdminURL()+"/api/latest/fleet/hosts/identifier/"+url.PathEscape(uuid), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true
	case http.StatusNotFound:
		return false
	}
	t.Fatalf("Fleet host %s: HTTP %d", uuid, resp.StatusCode)
	return false
}

// triggerFleetVulnerabilities runs Fleet's vulnerability job now instead of at its next period, as the development
// administrator through fleetctl in Fleet's network namespace. Fleet refuses a trigger while a run is still pending,
// so callers that trigger repeatedly only log the error.
func triggerFleetVulnerabilities(t *testing.T) error {
	t.Helper()
	ctx := testContext(t, 5*time.Minute)
	image, err := stack.Image("FLEETCTL_IMAGE")
	if err != nil {
		t.Fatal(err)
	}
	password, err := stack.Secret("fleet_admin_password")
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := stack.Compose(ctx, nil, "ps", "-q", "fleet")
	if err != nil || strings.TrimSpace(fleet) == "" {
		t.Fatalf("fleet container: %v %q", err, fleet)
	}
	script := "fleetctl config set --address http://localhost:8080 >/dev/null && " +
		"EMAIL=admin@paddock-mdm.invalid fleetctl login >/dev/null && fleetctl trigger --name vulnerabilities"
	out, err := stack.Docker(ctx, nil, "run", "--rm", "--network", "container:"+strings.TrimSpace(fleet), "-e", "HOME=/tmp",
		"-e", "PASSWORD="+strings.TrimSpace(password), "--entrypoint", "sh", image, "-c", script)
	if err != nil {
		return fmt.Errorf("fleetctl trigger: %w: %s", err, strings.TrimSpace(out))
	}
	t.Logf("fleetctl trigger: %s", strings.TrimSpace(out))
	return nil
}

// fleetRetrigger is how long a gate waits for a triggered run of Fleet's vulnerability job before it triggers again;
// a run takes well under a minute once Fleet has its data.
const fleetRetrigger = 2 * time.Minute

// fleetDataTimeout bounds the wait for Fleet's vulnerability data. Fleet's first runs on a fresh stack (CI) are minutes
// after its start and F3 runs about 40 minutes later, so the data is normally in place; the bound covers a slow
// download, not a rate limit. The files waited for (CPE dictionary, NVD feeds) are not the source of F3's findings,
// the OSV seed is (ADR 0009 amendment 2026-11-24 (c), decision 6).
const fleetDataTimeout = 20 * time.Minute

// waitFleetVulnerabilityData seeds Fleet's Ubuntu 24.04 OSV artifact with the given findings and waits until Fleet
// has downloaded the CPE dictionary and the NVD feeds of the given CVEs' years, triggering its vulnerability job again
// every fleetRetrigger. The findings of F3 come from the OSV seed, not from these files. The wait stays for two
// reasons (ADR 0009 amendment 2026-11-24 (c), decision 6): Fleet's first download of them, the long part of a first
// vulnerability run on a fresh stack, stays out of a device's 10 minutes, and a pruned pin is reported with Fleet's
// download error instead of a bare timeout. It is a precondition of plan M5a AC1. The development
// stack passes Fleet direct URLs for the CPE dictionary, its translations and the NVD feeds (compose.dev.yaml, ADR
// 0009 amendment 2026-10-12), so their download makes no anonymous GitHub API call and does not hit GitHub's hourly
// rate limit on shared CI runners (PDK-053, PDK-054); a failed download is retried by every run.
func waitFleetVulnerabilityData(t *testing.T, findings ...fleetOSVFinding) {
	t.Helper()
	seedFleetOSVArtifact(t, findings)
	cves := make([]string, len(findings))
	for i, f := range findings {
		cves[i] = f.CVE
	}
	begin := time.Now()
	var triggered time.Time
	for {
		missing := fleetVulnerabilityDataMissing(t, cves)
		if len(missing) == 0 {
			if waited := time.Since(begin); waited > time.Second {
				t.Logf("Fleet's vulnerability data loaded after %s", waited.Round(time.Second))
			}
			if drift := fleetOSVArtifactDrift(t, findings); drift != "" {
				t.Fatal(drift)
			}
			return
		}
		if time.Since(begin) > fleetDataTimeout {
			t.Fatalf("Fleet has no %v after %s; errors of its vulnerability job: %s", missing, fleetDataTimeout,
				fleetVulnerabilityErrors(t, begin))
		}
		if time.Since(triggered) >= fleetRetrigger {
			if err := triggerFleetVulnerabilities(t); err != nil {
				t.Log(err)
			}
			triggered = time.Now()
		}
		time.Sleep(15 * time.Second)
	}
}

// fleetOSVFinding is a deb package version of Ubuntu 24.04 that Ubuntu's OSV data lists as affected by a CVE.
type fleetOSVFinding struct {
	Package, Version, CVE string
	Published             time.Time
}

// fleetOSVSeedName is the file name of the seeded artifact. Fleet reads the artifact named for the current day and
// falls back to the newest one on disk (server/vulnerabilities/osv/artifact.go, readArtifact, v4.96.0); the old date
// keeps every artifact Fleet downloads itself ahead of the seed, and Fleet removes the seed after such a download.
const fleetOSVSeedName = "osv-ubuntu-2404-2000-01-01.json.gz"

// seedFleetOSVArtifact writes an Ubuntu 24.04 OSV artifact in Fleet's format with the findings into Fleet's
// vulnerability path. Fleet v4.96.0 matches deb packages only through OSV (or OVAL), never through the CPE dictionary
// (server/vulnerabilities/nvd/cpe.go, TranslateSoftwareToCPE), and finds its OSV artifacts only through GitHub's API
// (server/vulnerabilities/vulnrepo, LatestRelease), which shared CI runners exhaust anonymously; without an artifact
// on disk no host gets an Ubuntu finding (PDK-1093). The records are copied from Fleet's artifacts (f3OSVFindings).
// The seed is never removed: on a stack that never reaches GitHub it stays the only Ubuntu 24.04 artifact, which
// covers just these findings (ADR 0009 amendment 2026-11-24 (c)).
func seedFleetOSVArtifact(t *testing.T, findings []fleetOSVFinding) {
	t.Helper()
	artifact, err := fleetOSVArtifact(findings)
	if err != nil {
		t.Fatal(err)
	}
	script := `cd "$FLEET_VULNERABILITIES_DATABASES_PATH" && cat >` + fleetOSVSeedName + `.tmp && mv ` +
		fleetOSVSeedName + `.tmp ` + fleetOSVSeedName
	if out, err := stack.ComposeInput(testContext(t, time.Minute), bytes.NewReader(artifact), "exec", "-T", "fleet", "sh",
		"-c", script); err != nil {
		t.Fatalf("seed Fleet's OSV artifact: %v: %s", err, out)
	}
}

// fleetOSVArtifact encodes the findings as a gzipped Ubuntu 24.04 OSV artifact in Fleet's format (OSVArtifact in
// server/vulnerabilities/osv/analyzer.go, v4.96.0); Fleet matches a deb package whose version is in a record's
// versions exactly.
func fleetOSVArtifact(findings []fleetOSVFinding) ([]byte, error) {
	type vulnerability struct {
		CVE        string    `json:"cve"`
		Published  time.Time `json:"published"`
		Modified   time.Time `json:"modified"`
		Introduced string    `json:"introduced"`
		Versions   []string  `json:"versions"`
	}
	vulns := map[string][]vulnerability{}
	for _, f := range findings {
		vulns[f.Package] = append(vulns[f.Package], vulnerability{CVE: f.CVE, Published: f.Published,
			Modified: f.Published, Introduced: "0", Versions: []string{f.Version}})
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(map[string]any{"schema_version": "1.0", "ubuntu_version": "24.04",
		"generated": time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), "total_cves": len(findings),
		"total_packages": len(vulns), "vulnerabilities": vulns}); err != nil {
		return nil, fmt.Errorf("encode OSV artifact: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compress OSV artifact: %w", err)
	}
	return buf.Bytes(), nil
}

// fleetOSVArtifactDrift describes how the Ubuntu 24.04 OSV artifact Fleet analyses with differs from the findings,
// empty when it lists all of them or is the seed. An artifact Fleet downloaded wins over the seed (ADR 0009 amendment
// 2026-11-24 (c), point 3), so a record Ubuntu has since withdrawn never becomes a finding and the gate's records need
// copying again from Fleet's current artifact (PDK-1274). Fleet reads the artifact named for the current day and
// otherwise the newest by name; the newest by name is today's whenever that exists.
func fleetOSVArtifactDrift(t *testing.T, findings []fleetOSVFinding) string {
	t.Helper()
	script := `cd "$FLEET_VULNERABILITIES_DATABASES_PATH" && ` +
		`f=$(ls | grep '^osv-ubuntu-2404-.*\.json\.gz$' | grep -v delta | sort | tail -n 1) && echo "$f" && base64 "$f"`
	out, err := stack.Compose(testContext(t, time.Minute), nil, "exec", "-T", "fleet", "sh", "-c", script)
	if err != nil {
		return fmt.Sprintf("read Fleet's OSV artifact: %v", err)
	}
	name, encoded, _ := strings.Cut(out, "\n")
	if name == fleetOSVSeedName {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Sprintf("read Fleet's OSV artifact %s: %v", name, err)
	}
	missing, err := fleetOSVArtifactMissing(raw, findings)
	if err != nil {
		return fmt.Sprintf("read Fleet's OSV artifact %s: %v", name, err)
	}
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf("Fleet analyses with its own artifact %s, which no longer lists %+v: Ubuntu's data changed, "+
		"copy current records into the gate (ADR 0009 amendment 2026-11-24 (c))", name, missing)
}

// fleetOSVArtifactMissing returns the findings a gzipped Ubuntu OSV artifact in Fleet's format has no record for: a
// record of the finding's CVE whose versions contain the finding's package version, which Fleet matches exactly.
func fleetOSVArtifactMissing(artifact []byte, findings []fleetOSVFinding) ([]fleetOSVFinding, error) {
	zr, err := gzip.NewReader(bytes.NewReader(artifact))
	if err != nil {
		return nil, fmt.Errorf("decompress OSV artifact: %w", err)
	}
	type record struct {
		CVE      string   `json:"cve"`
		Versions []string `json:"versions"`
	}
	var decoded struct {
		Vulnerabilities map[string][]record `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(zr).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode OSV artifact: %w", err)
	}
	var missing []fleetOSVFinding
	for _, f := range findings {
		if !slices.ContainsFunc(decoded.Vulnerabilities[f.Package], func(v record) bool {
			return v.CVE == f.CVE && slices.Contains(v.Versions, f.Version)
		}) {
			missing = append(missing, f)
		}
	}
	return missing, nil
}

// fleetVulnerabilityDataMissing lists the CPE dictionary and the NVD feeds of the CVEs' years that Fleet has not
// downloaded yet. They do not provide F3's findings (the OSV seed does); waiting for them keeps Fleet's first download
// out of a device's 10 minutes and surfaces a pruned pin (ADR 0009 amendment 2026-11-24 (c), decision 6).
func fleetVulnerabilityDataMissing(t *testing.T, cves []string) []string {
	t.Helper()
	files := []string{"cpe.sqlite"}
	for _, cve := range cves {
		files = append(files, "nvdcve-1.1-"+strings.Split(cve, "-")[1]+".json.gz")
	}
	script := "for f in " + strings.Join(files, " ") + "; do test -s \"$FLEET_VULNERABILITIES_DATABASES_PATH/$f\" || echo \"$f\"; done"
	out, err := stack.Compose(testContext(t, time.Minute), nil, "exec", "-T", "fleet", "sh", "-c", script)
	if err != nil {
		t.Fatalf("fleet vulnerability data: %v", err)
	}
	return strings.Fields(out)
}

// fleetVulnerabilityErrors returns the last errors of Fleet's vulnerability job since a time, such as GitHub's rate
// limit on the download of its data; `make logs` keeps too few lines of Fleet to show them after the whole suite.
func fleetVulnerabilityErrors(t *testing.T, since time.Time) string {
	t.Helper()
	out, err := stack.Compose(testContext(t, time.Minute), nil, "logs", "--no-color", "--no-log-prefix",
		"--since", since.UTC().Format(time.RFC3339), "fleet")
	if err != nil {
		return fmt.Sprintf("fleet logs: %v", err)
	}
	var errs []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, `"cron":"vulnerabilities"`) && strings.Contains(line, `"level":"error"`) {
			errs = append(errs, line[:min(len(line), 400)])
		}
	}
	if len(errs) == 0 {
		return "none"
	}
	return strings.Join(errs[max(0, len(errs)-3):], "\n")
}

// storeInventory writes packages and findings of a device as paddock-worker's inventory sync stores them, as
// paddock_owner: the isolation and list contract gates need inventory rows without waiting for Fleet's rounds (gate
// F3 runs the real path through Fleet). Findings are cve, package, version and CVSS score, empty for none (as Fleet
// free reports them).
func storeInventory(t *testing.T, device string, packages [][2]string, findings [][4]string) {
	t.Helper()
	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, time.Minute)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, p := range packages {
		if _, err := conn.Exec(ctx, `INSERT INTO installed_software (device_id, organization_id, name, version, source)
			SELECT id, organization_id, $2, $3, 'deb_packages' FROM device WHERE id = $1`, device, p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range findings {
		if _, err := conn.Exec(ctx, `INSERT INTO vulnerability_finding (device_id, organization_id, cve, software_name,
			software_version, cvss_score, severity)
			SELECT id, organization_id, $2, $3, $4, NULLIF($5, '')::numeric, CASE WHEN $5 = '' THEN NULL
			  WHEN $5::numeric >= 9 THEN 'critical' WHEN $5::numeric >= 7 THEN 'high' WHEN $5::numeric >= 4 THEN 'medium'
			  ELSE 'low' END
			FROM device WHERE id = $1`, device, f[0], f[1], f[2], f[3]); err != nil {
			t.Fatal(err)
		}
	}
}

// uniqueCVE is a random CVE ID no feed knows (year 2099).
func uniqueCVE() string { return fmt.Sprintf("CVE-2099-%012d", rand.Int64N(1_000_000_000_000)) }

// fleetSecret returns the HTTP client and the enroll secret for simulated hosts.
func fleetSecret(t *testing.T) (*http.Client, string) {
	t.Helper()
	client, err := env.NewHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := stack.Secret("fleet_enroll_secret")
	if err != nil {
		t.Fatal(err)
	}
	return client, strings.TrimSpace(secret)
}

// enrollFleetHostAs enrolls a simulated osquery host under identifier whose hardware UUID is uuid.
func enrollFleetHostAs(t *testing.T, identifier, uuid, hostname string) *devicesim.FleetHost {
	t.Helper()
	client, secret := fleetSecret(t)
	h, err := devicesim.EnrollFleetAs(testContext(t, time.Minute), client, stack.FleetURL(), secret, identifier, uuid, hostname, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// enrollFleetHostBound enrolls a simulated host the way fleetd does under its instance identifier, with a device token
// the device reports (ADR 0057).
func enrollFleetHostBound(t *testing.T, uuid, hostname string) *devicesim.FleetHost {
	t.Helper()
	client, secret := fleetSecret(t)
	h, err := devicesim.EnrollFleetBound(testContext(t, time.Minute), client, stack.FleetURL(), secret, uuid, hostname, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// fleetAdmin sends a request to Fleet's admin API on the development host as Paddock's API-only user; the caller closes
// the response.
func fleetAdmin(t *testing.T, method, path string) *http.Response {
	t.Helper()
	dir, err := stack.SecretsDir()
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(filepath.Join(dir, "fleet_api_token"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(testContext(t, time.Minute), method, stack.FleetAdminURL()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// fleetHostIDs returns Fleet's host ID of each identifier (0 when Fleet knows none).
func fleetHostIDs(t *testing.T, identifiers ...string) []int {
	t.Helper()
	ids := make([]int, len(identifiers))
	for n, identifier := range identifiers {
		resp := fleetAdmin(t, http.MethodGet, "/api/latest/fleet/hosts/identifier/"+url.PathEscape(identifier))
		var out struct {
			Host struct {
				ID int `json:"id"`
			} `json:"host"`
		}
		if resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(resp.Body).Decode(&out)
		}
		_ = resp.Body.Close()
		ids[n] = out.Host.ID
	}
	return ids
}

// deleteFleetHost removes a host the gate enrolled.
func deleteFleetHost(t *testing.T, id int) {
	t.Helper()
	if id == 0 {
		return
	}
	resp := fleetAdmin(t, http.MethodDelete, "/api/latest/fleet/hosts/"+strconv.Itoa(id))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete Fleet host %d: HTTP %d", id, resp.StatusCode)
	}
}
