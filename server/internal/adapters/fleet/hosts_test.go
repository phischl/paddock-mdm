package fleet_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// TestListHostsChangedSince: the host list is filtered by the newest of the hosts' update times; the zero time lists
// every host, and the refs are Fleet's IDs.
func TestListHostsChangedSince(t *testing.T) {
	ctx := context.Background()
	_, srv := newFake(t)
	c := client(srv.URL)
	page, err := c.ListHostsChangedSince(ctx, time.Time{}, "")
	if err != nil || len(page.Hosts) != 2 || page.Next != "" {
		t.Fatalf("all hosts %+v, %v", page, err)
	}
	if h := page.Hosts[1]; h.Ref != "2" || h.HardwareUUID != "a7ace4c5-76d1-ab48-a28d-55cd12a90b68" ||
		!h.ChangedAt.Equal(time.Date(2026, 10, 7, 13, 18, 30, 0, time.UTC)) {
		t.Fatalf("host %+v", h)
	}
	page, err = c.ListHostsChangedSince(ctx, time.Date(2026, 10, 7, 13, 18, 25, 0, time.UTC), "")
	if err != nil || len(page.Hosts) != 1 || page.Hosts[0].Ref != "2" {
		t.Fatalf("changed hosts %+v, %v", page, err)
	}
	if _, err := c.ListHostsChangedSince(ctx, time.Time{}, "x"); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

// TestHostInventory maps Fleet's host detail: software with its CVEs (no CVSS score or fixed version in Fleet free),
// answered policies only, osquery's version without an orbit version.
func TestHostInventory(t *testing.T) {
	_, srv := newFake(t)
	inv, err := client(srv.URL).HostInventory(context.Background(), "1")
	if err != nil {
		t.Fatal(err)
	}
	if inv.OSVersion != "Ubuntu 24.04.5 LTS" || inv.AgentVersion != "5.23.1" || inv.LastSeenAt == nil || len(inv.Software) != 3 {
		t.Fatalf("inventory %+v", inv)
	}
	if want := time.Date(2026, 10, 7, 13, 18, 21, 0, time.UTC); inv.PolicyUpdatedAt == nil || !inv.PolicyUpdatedAt.Equal(want) {
		t.Fatalf("policy evaluation time %v, want %v", inv.PolicyUpdatedAt, want)
	}
	apport := inv.Software[2]
	if apport.Name != "apport" || apport.Source != "deb_packages" ||
		!slices.Equal(apport.Vulnerabilities, []ports.Vulnerability{{CVE: "CVE-2022-28653"}}) {
		t.Fatalf("apport %+v", apport)
	}
	if !slices.Equal(inv.Policies, []ports.PolicyResult{{Key: "disk_encrypted", Passing: true}, {Key: "paddock_agent_running"}}) {
		t.Fatalf("policies %+v", inv.Policies)
	}
	want := ports.HostHardware{Vendor: "LENOVO", Model: "21HD003LGE", Serial: "PF4XK2QZ",
		CPUBrand: "13th Gen Intel(R) Core(TM) i7-1365U", CPUCores: 10, MemoryBytes: 33328349184, DiskTotalBytes: 510440000000}
	if inv.Hardware != want {
		t.Fatalf("hardware %+v, want %+v", inv.Hardware, want)
	}
	if _, err := client(srv.URL).HostInventory(context.Background(), "../config"); err == nil {
		t.Fatal("invalid host reference accepted")
	}
}

// TestHostInventoryUnansweredPolicies (plan M5a amendment 2026-11-16, review round 1, A7): a policy Fleet lists
// without a pass or fail answer, as after a query change, is reported as unanswered and not as a result.
func TestHostInventoryUnansweredPolicies(t *testing.T) {
	_, srv := newFake(t)
	inv, err := client(srv.URL).HostInventory(context.Background(), "1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(inv.UnansweredPolicies, []string{"paddock_agent_binary_known"}) {
		t.Fatalf("unanswered policies %q", inv.UnansweredPolicies)
	}
	if !slices.Equal(inv.Policies, []ports.PolicyResult{{Key: "disk_encrypted", Passing: true}, {Key: "paddock_agent_running"}}) {
		t.Fatalf("policies %+v", inv.Policies)
	}
}

// TestHostInventoryNULBytes (PDK-1122k): NUL bytes in the strings a host reports never leave the adapter, since
// PostgreSQL refuses them in text; the hardware UUID of the host list is cleaned as well.
func TestHostInventoryNULBytes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/latest/fleet/hosts" {
			_, _ = w.Write([]byte(`{"hosts":[{"id":1,"uuid":"ab\u0000cd"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"host":{"id":1,"os_version":"Ubuntu\u0000 26.04","osquery_version":"5.\u000023",
			"orbit_version":"1.\u00004","hardware_vendor":"LEN\u0000OVO","hardware_serial":"\u0000",
			"software":[{"name":"ba\u0000sh","version":"5.2\u0000","source":"deb\u0000_packages",
				"vulnerabilities":[{"cve":"CVE-1\u0000","resolved_in_version":"5.3\u0000"}]}],
			"policies":[{"name":"disk\u0000_encrypted","response":"pass"},{"name":"x\u0000","response":""}]}}`))
	}))
	t.Cleanup(srv.Close)
	c := client(srv.URL)
	inv, err := c.HostInventory(context.Background(), "1")
	if err != nil {
		t.Fatal(err)
	}
	sw := inv.Software[0]
	got := []string{inv.OSVersion, inv.AgentVersion, inv.Hardware.Vendor, inv.Hardware.Serial, sw.Name, sw.Version, sw.Source,
		sw.Vulnerabilities[0].CVE, sw.Vulnerabilities[0].FixedVersion, inv.Policies[0].Key, inv.UnansweredPolicies[0]}
	want := []string{"Ubuntu 26.04", "1.4", "LENOVO", "", "bash", "5.2", "deb_packages", "CVE-1", "5.3", "disk_encrypted", "x"}
	if !slices.Equal(got, want) {
		t.Fatalf("strings %q, want %q", got, want)
	}
	page, err := c.ListHostsChangedSince(context.Background(), time.Time{}, "")
	if err != nil || page.Hosts[0].HardwareUUID != "abcd" || page.Seen[0].HardwareUUID != "abcd" {
		t.Fatalf("host list %+v, %v", page, err)
	}
}

// TestHostInventoryBoundsKeyStrings (PDK-1122k, review 1): software, vulnerability and policy strings are cut to
// Fleet's column widths, so that they fit PostgreSQL's btree keys; a hardware UUID of NUL bytes only counts as none.
func TestHostInventoryBoundsKeyStrings(t *testing.T) {
	long := strings.Repeat("ü", 300)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/latest/fleet/hosts" {
			_, _ = w.Write([]byte(`{"hosts":[{"id":1,"uuid":"\u0000\u0000"},{"id":2,"uuid":"ab"}]}`))
			return
		}
		_, _ = fmt.Fprintf(w, `{"host":{"id":1,"software":[{"name":%q,"version":%[1]q,"source":%[1]q,
			"vulnerabilities":[{"cve":%[1]q,"resolved_in_version":%[1]q}]}],"policies":[{"name":%[1]q,"response":"pass"}]}}`, long)
	}))
	t.Cleanup(srv.Close)
	c := client(srv.URL)
	inv, err := c.HostInventory(context.Background(), "1")
	if err != nil {
		t.Fatal(err)
	}
	sw, v := inv.Software[0], inv.Software[0].Vulnerabilities[0]
	got := []int{len([]rune(sw.Name)), len([]rune(sw.Version)), len([]rune(sw.Source)), len([]rune(v.CVE)),
		len([]rune(v.FixedVersion)), len([]rune(inv.Policies[0].Key))}
	if !slices.Equal(got, []int{255, 255, 64, 64, 255, 255}) {
		t.Fatalf("rune lengths %v", got)
	}
	page, err := c.ListHostsChangedSince(context.Background(), time.Time{}, "")
	if err != nil || len(page.Hosts) != 1 || len(page.Seen) != 1 || page.Hosts[0].Ref != "2" {
		t.Fatalf("host list %+v, %v", page, err)
	}
}

// TestHostInventoryErrorClass (PDK-1122k): a host Fleet no longer knows is not_found and Fleet's refusal of this one
// host is invalid_state, so the round skips only that host; any other failure is upstream_unavailable.
func TestHostInventoryErrorClass(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
		want error
	}{
		{http.StatusNotFound, fleetError, problem.NotFound},
		{http.StatusUnprocessableEntity, fleetError, problem.InvalidState},
		{http.StatusNotFound, "404 page not found", problem.UpstreamUnavailable},
		{http.StatusUnauthorized, fleetError, problem.UpstreamUnavailable},
		{http.StatusBadGateway, fleetError, problem.UpstreamUnavailable},
	} {
		t.Run(fmt.Sprintf("%d %.12s", c.code, c.body), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.code)
				_, _ = w.Write([]byte(c.body))
			}))
			t.Cleanup(srv.Close)
			if _, err := client(srv.URL).HostInventory(context.Background(), "1"); !errors.Is(err, c.want) {
				t.Fatalf("HTTP %d %q: %v, want %v", c.code, c.body, err, c.want)
			}
		})
	}
}

// TestDeleteHost (plan M10 decision 17): the host is deleted through Fleet's API; a host Fleet no longer knows counts
// as deleted; an unavailable Fleet is upstream_unavailable after the retries; an invalid reference never reaches Fleet
// and is invalid_state.
func TestDeleteHost(t *testing.T) {
	ctx := context.Background()
	f, srv := newFake(t)
	c := client(srv.URL)
	if err := c.DeleteHost(ctx, "1"); err != nil || !f.deletedHosts["1"] {
		t.Fatalf("delete: %v, deleted %v", err, f.deletedHosts)
	}
	if err := c.DeleteHost(ctx, "1"); err != nil {
		t.Fatalf("delete of a deleted host: %v, want nil", err)
	}
	f.failNext = 4
	if err := c.DeleteHost(ctx, "2"); !errors.Is(err, problem.UpstreamUnavailable) || f.deletedHosts["2"] {
		t.Fatalf("delete while Fleet answers 503: %v, deleted %v", err, f.deletedHosts)
	}
	requests := len(f.requests)
	if err := c.DeleteHost(ctx, "../config"); !errors.Is(err, problem.InvalidState) || len(f.requests) != requests {
		t.Fatalf("invalid host reference: %v, %d requests sent", err, len(f.requests)-requests)
	}
	if want := "DELETE /api/v1/fleet/hosts/1"; f.requests[0] != want {
		t.Fatalf("first request %q, want %q", f.requests[0], want)
	}
}

// TestHostRefInvalid (PDK-1375, plan M17 amendment 2026-12-15 ac decision 1): only the canonical decimal of a positive
// integer is a Fleet host ID; DeleteHost and HostSeenAt send no request for any other reference and answer
// invalid_state with ports.ErrHostRefInvalid, while Fleet's own refusal of a valid host is invalid_state without it.
func TestHostRefInvalid(t *testing.T) {
	ctx := context.Background()
	f, srv := newFake(t)
	c := client(srv.URL)
	for _, ref := range []ports.HostRef{"", "0", "007", "+7", "-7", "pc-1"} {
		requests := len(f.requests)
		if err := c.DeleteHost(ctx, ref); !errors.Is(err, problem.InvalidState) || !errors.Is(err, ports.ErrHostRefInvalid) {
			t.Fatalf("DeleteHost(%q): %v, want invalid_state and ErrHostRefInvalid", ref, err)
		}
		if _, err := c.HostSeenAt(ctx, ref); !errors.Is(err, problem.InvalidState) || !errors.Is(err, ports.ErrHostRefInvalid) {
			t.Fatalf("HostSeenAt(%q): %v, want invalid_state and ErrHostRefInvalid", ref, err)
		}
		if len(f.requests) != requests {
			t.Fatalf("reference %q: %d requests sent, want none", ref, len(f.requests)-requests)
		}
	}
	if err := c.DeleteHost(ctx, "7"); err != nil || f.requests[len(f.requests)-1] != "DELETE /api/v1/fleet/hosts/7" {
		t.Fatalf("DeleteHost(7): %v, last request %q", err, f.requests[len(f.requests)-1])
	}
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(fleetError))
	}))
	t.Cleanup(refused.Close)
	err := client(refused.URL).DeleteHost(ctx, "7")
	if !errors.Is(err, problem.InvalidState) || errors.Is(err, ports.ErrHostRefInvalid) {
		t.Fatalf("Fleet's refusal: %v, want invalid_state without ErrHostRefInvalid", err)
	}
}

// TestDeleteHostForeign404 (plan M10 amendment 2026-10-30): only Fleet's own JSON error body makes a 404 "already
// gone"; a 404 from anything else between Paddock and Fleet is an upstream_unavailable failure, so no deletion is
// recorded.
func TestDeleteHostForeign404(t *testing.T) {
	for name, body := range map[string]string{
		"proxy text":          "404 page not found",
		"html":                "<html><body>Not Found</body></html>",
		"json without errors": `{"message":"Resource Not Found"}`,
		"empty":               "",
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(body))
			}))
			t.Cleanup(srv.Close)
			if err := client(srv.URL).DeleteHost(context.Background(), "1"); !errors.Is(err, problem.UpstreamUnavailable) {
				t.Fatalf("foreign 404: %v, want upstream_unavailable", err)
			}
		})
	}
}

// fleetError is Fleet's own JSON error body.
const fleetError = `{"message":"refused","errors":[{"name":"base","reason":"refused"}]}`

// TestDeleteHostErrorClass (plan M10 amendments 2026-10-30, PDK-583): Fleet's refusal of the one host, a 4xx with
// Fleet's own error body, is invalid_state; a failure of Fleet itself or of the way to it, including a 4xx a proxy
// answers for every host alike, is upstream_unavailable, the only class the retention round's Fleet breaker counts.
func TestDeleteHostErrorClass(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
		want error
	}{
		{http.StatusBadRequest, fleetError, problem.InvalidState},
		{http.StatusConflict, fleetError, problem.InvalidState},
		{http.StatusUnprocessableEntity, fleetError, problem.InvalidState},
		{http.StatusMethodNotAllowed, "405 Not Allowed", problem.UpstreamUnavailable},
		{http.StatusBadRequest, "<html><body>400 Request Header Or Cookie Too Large</body></html>", problem.UpstreamUnavailable},
		{http.StatusBadRequest, `{"message":"bad request"}`, problem.UpstreamUnavailable},
		{http.StatusMisdirectedRequest, "", problem.UpstreamUnavailable},
		{http.StatusUnauthorized, fleetError, problem.UpstreamUnavailable},
		{http.StatusForbidden, fleetError, problem.UpstreamUnavailable},
		{http.StatusRequestTimeout, fleetError, problem.UpstreamUnavailable},
		{http.StatusTooManyRequests, fleetError, problem.UpstreamUnavailable},
		{http.StatusInternalServerError, fleetError, problem.UpstreamUnavailable},
		{http.StatusBadGateway, fleetError, problem.UpstreamUnavailable},
	} {
		t.Run(fmt.Sprintf("%d %.12s", c.code, c.body), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.code)
				_, _ = w.Write([]byte(c.body))
			}))
			t.Cleanup(srv.Close)
			if err := client(srv.URL).DeleteHost(context.Background(), "1"); !errors.Is(err, c.want) {
				t.Fatalf("HTTP %d %q: %v, want %v", c.code, c.body, err, c.want)
			}
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	if err := client(srv.URL).DeleteHost(context.Background(), "1"); !errors.Is(err, problem.UpstreamUnavailable) {
		t.Fatalf("connection refused: %v, want upstream_unavailable", err)
	}
}

// TestDeleteHostRedirect (PDK-583): a redirect is not followed, so a DELETE never turns into a GET whose 200 would read
// as a deleted host; it is upstream_unavailable.
func TestDeleteHostRedirect(t *testing.T) {
	var gets int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
			return
		}
		http.Redirect(w, r, "/moved"+r.URL.Path, http.StatusMovedPermanently)
	}))
	t.Cleanup(srv.Close)
	if err := client(srv.URL).DeleteHost(context.Background(), "1"); !errors.Is(err, problem.UpstreamUnavailable) || gets != 0 {
		t.Fatalf("301: %v after %d GETs, want upstream_unavailable and none", err, gets)
	}
}

// TestDeleteHostCanceled (PDK-583): a canceled context is neither upstream_unavailable nor invalid_state, so a shutdown
// does not count toward the retention round's Fleet breaker.
func TestDeleteHostCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := client(srv.URL).DeleteHost(ctx, "1")
	if err == nil || errors.Is(err, problem.UpstreamUnavailable) || errors.Is(err, problem.InvalidState) {
		t.Fatalf("canceled: %v, want an unclassified error", err)
	}
}

// TestHostSeenAt (plan M10 amendment 2026-10-30, PDK-583): the host's last check-in from its detail without software;
// a host Fleet no longer knows or that never checked in reports the zero time; failures are classified like
// DeleteHost's.
func TestHostSeenAt(t *testing.T) {
	seen := time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		code int
		body string
		want time.Time
		err  error
	}{
		{"seen", http.StatusOK, `{"host":{"id":1,"seen_time":"2026-10-29T08:00:00Z"}}`, seen, nil},
		{"never seen", http.StatusOK, `{"host":{"id":1,"seen_time":"0001-01-01T00:00:00Z"}}`, time.Time{}, nil},
		{"null seen_time", http.StatusOK, `{"host":{"id":1,"seen_time":null}}`, time.Time{}, problem.UpstreamUnavailable},
		{"no seen_time", http.StatusOK, `{"host":{"id":1}}`, time.Time{}, problem.UpstreamUnavailable},
		{"no host", http.StatusOK, `{}`, time.Time{}, problem.UpstreamUnavailable},
		{"null host", http.StatusOK, `{"host":null}`, time.Time{}, problem.UpstreamUnavailable},
		{"host without id", http.StatusOK, `{"host":{"seen_time":"2026-10-29T08:00:00Z"}}`, time.Time{}, problem.UpstreamUnavailable},
		{"gone", http.StatusNotFound, fleetError, time.Time{}, nil},
		{"foreign 404", http.StatusNotFound, "404 page not found", time.Time{}, problem.UpstreamUnavailable},
		{"refused", http.StatusBadRequest, fleetError, time.Time{}, problem.InvalidState},
		{"down", http.StatusServiceUnavailable, "", time.Time{}, problem.UpstreamUnavailable},
		{"redirect", http.StatusFound, "", time.Time{}, problem.UpstreamUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked = r.Method + " " + r.URL.RequestURI()
				if c.code == http.StatusFound {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(c.code)
				_, _ = w.Write([]byte(c.body))
			}))
			t.Cleanup(srv.Close)
			got, err := client(srv.URL).HostSeenAt(context.Background(), "1")
			if !got.Equal(c.want) || (c.err == nil) != (err == nil) || c.err != nil && !errors.Is(err, c.err) {
				t.Fatalf("seen %v, %v; want %v, %v", got, err, c.want, c.err)
			}
			if want := "GET /api/v1/fleet/hosts/1?exclude_software=true"; asked != want {
				t.Fatalf("asked %q, want %q", asked, want)
			}
		})
	}
	if _, err := client("http://127.0.0.1:1").HostSeenAt(context.Background(), "../config"); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("invalid host reference: %v", err)
	}
}

// TestApplyPolicies sends Paddock's policies as Fleet's policy spec for Linux hosts.
func TestApplyPolicies(t *testing.T) {
	f, srv := newFake(t)
	err := client(srv.URL).ApplyPolicies(context.Background(), []ports.PolicyDefinition{{Key: "k", Description: "d", Query: "SELECT 1;"}})
	if err != nil || len(f.policySpecs) != 1 {
		t.Fatalf("%v, specs %v", err, f.policySpecs)
	}
	if s := f.policySpecs[0]; s["name"] != "k" || s["query"] != "SELECT 1;" || s["description"] != "d" || s["platform"] != "linux" {
		t.Fatalf("spec %v", s)
	}
}

// TestVulnerabilityState: the digest of Fleet's vulnerable software versions is stable and changes with a new match.
func TestVulnerabilityState(t *testing.T) {
	ctx := context.Background()
	f, srv := newFake(t)
	c := client(srv.URL)
	first, err := c.VulnerabilityState(ctx)
	if err != nil || first == "" {
		t.Fatalf("state %q, %v", first, err)
	}
	if again, _ := c.VulnerabilityState(ctx); again != first {
		t.Fatalf("unstable state %q, %q", first, again)
	}
	f.vulnerableSoftware = []map[string]any{{"id": 82, "vulnerabilities": []map[string]any{{"cve": "CVE-2022-28653"}, {"cve": "CVE-2026-0001"}}}}
	if changed, _ := c.VulnerabilityState(ctx); changed == first {
		t.Fatal("a new match did not change the state")
	}
}
