package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

var (
	_ ports.Inventory       = (*Client)(nil)
	_ ports.InventoryAdmin  = (*Client)(nil)
	_ ports.InventoryBinder = (*Client)(nil)
)

// hostsPerPage is the page size of the host list.
const hostsPerPage = 500

type host struct {
	ID                int        `json:"id"`
	UUID              string     `json:"uuid"`
	OSVersion         string     `json:"os_version"`
	OsqueryVersion    string     `json:"osquery_version"`
	OrbitVersion      *string    `json:"orbit_version"`
	SeenTime          *time.Time `json:"seen_time"`
	LastEnrolledAt    *time.Time `json:"last_enrolled_at"`
	DetailUpdatedAt   time.Time  `json:"detail_updated_at"`
	SoftwareUpdatedAt time.Time  `json:"software_updated_at"`
	PolicyUpdatedAt   time.Time  `json:"policy_updated_at"`
	// Asset facts (ADR 0037 decision 7). Free disk space, uptime and network addresses are deliberately not read:
	// they stay in Fleet (plan M8d decision 6).
	HardwareVendor     string  `json:"hardware_vendor"`
	HardwareModel      string  `json:"hardware_model"`
	HardwareSerial     string  `json:"hardware_serial"`
	CPUBrand           string  `json:"cpu_brand"`
	CPUPhysicalCores   int     `json:"cpu_physical_cores"`
	Memory             int64   `json:"memory"`
	GigsTotalDiskSpace float64 `json:"gigs_total_disk_space"`
	Software           []struct {
		Name            string `json:"name"`
		Version         string `json:"version"`
		Source          string `json:"source"`
		Vulnerabilities []struct {
			CVE string `json:"cve"`
			// Fleet Premium only; Fleet free omits them.
			CVSSScore         *float64 `json:"cvss_score"`
			ResolvedInVersion *string  `json:"resolved_in_version"`
		} `json:"vulnerabilities"`
	} `json:"software"`
	Policies []struct {
		Name     string `json:"name"`
		Response string `json:"response"` // pass, fail, or "" before the host answered
	} `json:"policies"`
}

// policyUpdatedAt returns when the host last stored policy results; nil for none and for Fleet's placeholder
// 2000-01-01 of a host that never stored any (plan M5a amendment 2026-11-24 f, F-L1).
func policyUpdatedAt(at time.Time) *time.Time {
	if at.Before(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)) {
		return nil
	}
	return &at
}

// changedAt is the newest of the host's detail, software and policy updates.
func (h host) changedAt() time.Time {
	t := h.DetailUpdatedAt
	for _, u := range []time.Time{h.SoftwareUpdatedAt, h.PolicyUpdatedAt} {
		if u.After(t) {
			t = u
		}
	}
	return t
}

// ListHostsChangedSince implements ports.Inventory: Fleet's host list in pages ordered by ID (the cursor is the page
// number), filtered by the hosts' update times; Fleet itself cannot filter by them.
func (c *Client) ListHostsChangedSince(ctx context.Context, since time.Time, cursor string) (ports.HostPage, error) {
	page := 0
	if cursor != "" {
		var err error
		if page, err = strconv.Atoi(cursor); err != nil || page < 0 {
			return ports.HostPage{}, fmt.Errorf("fleet: invalid host cursor %q", cursor)
		}
	}
	q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(hostsPerPage)}, "order_key": {"id"},
		"disable_failing_policies": {"true"}}
	var out struct {
		Hosts []host `json:"hosts"`
	}
	if err := c.do(ctx, "GET", "/api/latest/fleet/hosts?"+q.Encode(), nil, &out); err != nil {
		return ports.HostPage{}, fmt.Errorf("list fleet hosts: %w", err)
	}
	var res ports.HostPage
	for _, h := range out.Hosts {
		hw := text(h.UUID)
		if hw == "" {
			continue
		}
		seen := ports.HostSeen{Ref: ports.HostRef(strconv.Itoa(h.ID)), HardwareUUID: hw, EnrolledAt: h.LastEnrolledAt}
		if h.SeenTime != nil {
			seen.SeenAt = *h.SeenTime
		}
		seen.PolicyUpdatedAt = policyUpdatedAt(h.PolicyUpdatedAt)
		res.Seen = append(res.Seen, seen)
		if h.changedAt().Before(since) {
			continue
		}
		res.Hosts = append(res.Hosts, ports.InventoryHost{Ref: ports.HostRef(strconv.Itoa(h.ID)), HardwareUUID: hw, ChangedAt: h.changedAt()})
	}
	if len(out.Hosts) == hostsPerPage {
		res.Next = strconv.Itoa(page + 1)
	}
	return res, nil
}

// HostInventory implements ports.Inventory with one request: Fleet's host detail carries the software with its
// vulnerabilities and the policy results. A host Fleet no longer knows (a 404 with Fleet's own error body) is
// problem.NotFound; other failures are classified like DeleteHost's. Every string is cleaned by text (PDK-1122k).
func (c *Client) HostInventory(ctx context.Context, ref ports.HostRef) (ports.HostInventory, error) {
	id, err := strconv.Atoi(string(ref))
	if err != nil {
		return ports.HostInventory{}, fmt.Errorf("fleet: invalid host reference %q", ref)
	}
	var out struct {
		Host host `json:"host"`
	}
	err = c.do(ctx, "GET", "/api/latest/fleet/hosts/"+strconv.Itoa(id), nil, &out)
	st := (*errStatus)(nil)
	switch {
	case errors.As(err, &st) && st.code == http.StatusNotFound && isFleetErrorBody(st.body):
		return ports.HostInventory{}, fmt.Errorf("%w: get fleet host %d: %w", problem.NotFound, id, err)
	case err != nil:
		return ports.HostInventory{}, hostError(err, fmt.Sprintf("get fleet host %d", id))
	}
	h := out.Host
	inv := ports.HostInventory{OSVersion: text(h.OSVersion), AgentVersion: text(h.OsqueryVersion), LastSeenAt: h.SeenTime}
	inv.PolicyUpdatedAt = policyUpdatedAt(h.PolicyUpdatedAt)
	if h.OrbitVersion != nil && *h.OrbitVersion != "" {
		inv.AgentVersion = text(*h.OrbitVersion)
	}
	inv.Hardware = ports.HostHardware{
		Vendor: hardwareText(h.HardwareVendor), Model: hardwareText(h.HardwareModel), Serial: hardwareText(h.HardwareSerial),
		CPUBrand: hardwareText(h.CPUBrand), CPUCores: max(h.CPUPhysicalCores, 0), MemoryBytes: max(h.Memory, 0),
		DiskTotalBytes: int64(math.Round(max(h.GigsTotalDiskSpace, 0) * 1e9)),
	}
	for _, s := range h.Software {
		p := ports.SoftwarePackage{Name: keyText(s.Name, maxKeyRunes), Version: keyText(s.Version, maxKeyRunes),
			Source: keyText(s.Source, maxSourceRunes)}
		for _, v := range s.Vulnerabilities {
			vuln := ports.Vulnerability{CVE: keyText(v.CVE, maxSourceRunes), CVSSScore: v.CVSSScore}
			if v.ResolvedInVersion != nil {
				vuln.FixedVersion = keyText(*v.ResolvedInVersion, maxKeyRunes)
			}
			p.Vulnerabilities = append(p.Vulnerabilities, vuln)
		}
		inv.Software = append(inv.Software, p)
	}
	for _, p := range h.Policies {
		if p.Response == "pass" || p.Response == "fail" {
			inv.Policies = append(inv.Policies, ports.PolicyResult{Key: keyText(p.Name, maxKeyRunes), Passing: p.Response == "pass"})
		} else {
			inv.UnansweredPolicies = append(inv.UnansweredPolicies, keyText(p.Name, maxKeyRunes))
		}
	}
	return inv, nil
}

// DeleteHost implements ports.InventoryAdmin: the host leaves Fleet with its software, vulnerabilities and policy
// results (retention of retired devices, ADR 0032). A host Fleet no longer knows counts as deleted; only a 404 with
// Fleet's own error body says so (isFleetErrorBody). An invalid reference and every other failure are classified by
// hostError (plan M10 amendments 2026-10-30, PDK-583).
func (c *Client) DeleteHost(ctx context.Context, ref ports.HostRef) error {
	id, err := hostID(ref)
	if err != nil {
		return err
	}
	err = c.do(ctx, http.MethodDelete, "/api/v1/fleet/hosts/"+strconv.Itoa(id), nil, nil)
	st := (*errStatus)(nil)
	if err == nil || errors.As(err, &st) && st.code == http.StatusNotFound && isFleetErrorBody(st.body) {
		return nil
	}
	return hostError(err, fmt.Sprintf("delete fleet host %d", id))
}

// hostID returns Fleet's host ID of ref, or an error wrapping problem.InvalidState and ports.ErrHostRefInvalid
// with the text `fleet: invalid host reference "<ref>"` for a ref that is not valid: only the canonical decimal of a
// positive integer can be a Fleet host ID, so "0", "007", "+7" or "pc-1" name no host (plan M17 amendment 2026-12-15 ac).
func hostID(ref ports.HostRef) (int, error) {
	id, err := strconv.Atoi(string(ref))
	if err != nil || id < 1 || strconv.Itoa(id) != string(ref) {
		return 0, fmt.Errorf("%w: %w: fleet: invalid host reference %q", problem.InvalidState, ports.ErrHostRefInvalid, ref)
	}
	return id, nil
}

// HostSeenAt implements ports.InventoryAdmin with Fleet's host detail without its software. A host Fleet no longer
// knows (a 404 with Fleet's own error body) and a host that never checked in (Fleet's zero seen_time) report the zero
// time; failures are classified like DeleteHost's. A 200 without the host or its seen_time is upstream_unavailable:
// Fleet always sends both, so another answer is not Fleet's, and reading it as never seen would delete a host in use.
func (c *Client) HostSeenAt(ctx context.Context, ref ports.HostRef) (time.Time, error) {
	id, err := hostID(ref)
	if err != nil {
		return time.Time{}, err
	}
	var out struct {
		Host *struct {
			ID       int        `json:"id"`
			SeenTime *time.Time `json:"seen_time"`
		} `json:"host"`
	}
	err = c.do(ctx, http.MethodGet, "/api/v1/fleet/hosts/"+strconv.Itoa(id)+"?exclude_software=true", nil, &out)
	st := (*errStatus)(nil)
	switch {
	case err == nil && out.Host != nil && out.Host.ID != 0 && out.Host.SeenTime != nil:
		return *out.Host.SeenTime, nil
	case err == nil:
		return time.Time{}, fmt.Errorf("%w: get fleet host %d: the answer has no host with its seen_time",
			problem.UpstreamUnavailable, id)
	case errors.As(err, &st) && st.code == http.StatusNotFound && isFleetErrorBody(st.body):
		return time.Time{}, nil
	}
	return time.Time{}, hostError(err, fmt.Sprintf("get fleet host %d", id))
}

// ResolveDeviceToken implements ports.InventoryBinder with GET /api/latest/fleet/device/{token}?exclude_software=true,
// one attempt: the next round retries. It refuses a token that does not match the device token format without a
// request. 401 and 404 are problem.NotFound; a 200 without host.id is problem.UpstreamUnavailable. The token is a
// credential for Fleet's device endpoints, so no error carries the request URL or Fleet's answer (ADR 0057, H12).
func (c *Client) ResolveDeviceToken(ctx context.Context, token string) (ports.HostRef, string, error) {
	if !protocol.ValidFleetDeviceToken(token) {
		return "", "", fmt.Errorf("%w: fleet: the device token has an invalid format", problem.NotFound)
	}
	var out struct {
		Host *struct {
			ID   int    `json:"id"`
			UUID string `json:"uuid"`
		} `json:"host"`
	}
	_, err := c.once(ctx, http.MethodGet, "/api/latest/fleet/device/"+token+"?exclude_software=true", nil, &out)
	st := (*errStatus)(nil)
	ue := (*url.Error)(nil)
	switch {
	case err == nil && out.Host != nil && out.Host.ID > 0:
		return ports.HostRef(strconv.Itoa(out.Host.ID)), strings.ToLower(text(out.Host.UUID)), nil
	case err == nil:
		return "", "", fmt.Errorf("%w: resolve a fleet device token: the answer has no host", problem.UpstreamUnavailable)
	case errors.As(err, &st) && (st.code == http.StatusUnauthorized || st.code == http.StatusNotFound):
		return "", "", fmt.Errorf("%w: resolve a fleet device token: HTTP %d", problem.NotFound, st.code)
	case errors.As(err, &st):
		return "", "", fmt.Errorf("%w: resolve a fleet device token: HTTP %d", problem.UpstreamUnavailable, st.code)
	case errors.Is(err, context.Canceled):
		return "", "", fmt.Errorf("resolve a fleet device token: %w", context.Canceled)
	case errors.As(err, &ue):
		return "", "", fmt.Errorf("%w: resolve a fleet device token: %s", problem.UpstreamUnavailable,
			strings.ReplaceAll(ue.Err.Error(), token, "[token]"))
	}
	return "", "", fmt.Errorf("%w: resolve a fleet device token: %s", problem.UpstreamUnavailable,
		strings.ReplaceAll(err.Error(), token, "[token]"))
}

// hostError classifies a failed request about one host: Fleet's refusal of this one host (hostRefused) is
// problem.InvalidState; a canceled context stays unclassified, so a shutdown does not count as Fleet failing; every
// other failure (5xx, 3xx, a 4xx without Fleet's error body, timeout, connection error) is
// problem.UpstreamUnavailable, the only class the retention round's Fleet breaker counts (plan M10 amendments
// 2026-10-30, PDK-583).
func hostError(err error, what string) error {
	st := (*errStatus)(nil)
	switch {
	case errors.As(err, &st) && hostRefused(st.code, st.body):
		return fmt.Errorf("%w: %s: %w", problem.InvalidState, what, err)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s: %w", what, err)
	default:
		return fmt.Errorf("%w: %s: %w", problem.UpstreamUnavailable, what, err)
	}
}

// hostRefused reports whether an answer is Fleet's about this one host rather than about Fleet or the way to it: a 4xx
// with Fleet's own error body (a proxy or ingress in front of Fleet answers 405, 407, 421 or 400 for every host alike),
// other than 401 and 403 (Paddock's token, every host fails alike), 404 (Fleet's own 404 means gone) and 408 and 429
// (Fleet is slow or throttling).
func hostRefused(code int, body string) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return code >= 400 && code < 500 && isFleetErrorBody(body)
}

// isFleetErrorBody reports whether a body is Fleet's JSON error body, {"message": ..., "errors": [...]}. A 404 from
// anything else on the way (a reverse proxy, a wrong base URL) would otherwise count as a deleted host and the Paddock
// rows would go while the host stays in Fleet (plan M10 amendment 2026-10-30, PDK-138).
func isFleetErrorBody(body string) bool {
	var e struct {
		Message string            `json:"message"`
		Errors  []json.RawMessage `json:"errors"`
	}
	return json.Unmarshal([]byte(body), &e) == nil && e.Message != "" && len(e.Errors) > 0
}

// maxHardwareRunes bounds every hardware string Paddock stores (plan M8d decision 6).
const maxHardwareRunes = 128

func hardwareText(s string) string { return keyText(strings.TrimSpace(text(s)), maxHardwareRunes) }

// maxKeyRunes and maxSourceRunes bound the software, vulnerability and policy strings Paddock stores to the widths of
// Fleet's own columns (255 for names and versions, 64 for sources): they are parts of btree keys, and PostgreSQL
// refuses a key over about 2.7 kB, which would fail the host's store (PDK-1122k). At these widths a key stays below
// that even with 4-byte runes.
const (
	maxKeyRunes    = 255
	maxSourceRunes = 64
)

// keyText is text cut to at most n runes.
func keyText(s string, n int) string {
	s = text(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// text removes the NUL bytes PostgreSQL refuses in text from a string a host reported: Fleet's JSON may carry them,
// and one host's refused value must not fail the inventory round (PDK-1122k). Decoding JSON already replaces invalid
// UTF-8, so NUL is the only byte left that PostgreSQL refuses.
func text(s string) string { return strings.ReplaceAll(s, "\x00", "") }

// VulnerabilityState implements ports.Inventory: a digest of Fleet's vulnerable software versions and their CVEs.
func (c *Client) VulnerabilityState(ctx context.Context) (string, error) {
	h := sha256.New()
	for page := 0; ; page++ {
		q := url.Values{"vulnerable": {"true"}, "page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(hostsPerPage)}, "order_key": {"id"}}
		var out struct {
			Software []struct {
				ID              int `json:"id"`
				Vulnerabilities []struct {
					CVE string `json:"cve"`
				} `json:"vulnerabilities"`
			} `json:"software"`
			Meta struct {
				HasNextResults bool `json:"has_next_results"`
			} `json:"meta"`
		}
		if err := c.do(ctx, "GET", "/api/latest/fleet/software/versions?"+q.Encode(), nil, &out); err != nil {
			return "", fmt.Errorf("list fleet vulnerable software: %w", err)
		}
		for _, s := range out.Software {
			cves := make([]string, len(s.Vulnerabilities))
			for i, v := range s.Vulnerabilities {
				cves[i] = v.CVE
			}
			slices.Sort(cves)
			fmt.Fprintf(h, "%d:%s\n", s.ID, strings.Join(cves, ","))
		}
		if !out.Meta.HasNextResults || len(out.Software) == 0 {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
	}
}

// ApplyPolicies implements ports.Inventory: Fleet's policy spec creates or updates global policies by name.
func (c *Client) ApplyPolicies(ctx context.Context, policies []ports.PolicyDefinition) error {
	type spec struct {
		Name        string `json:"name"`
		Query       string `json:"query"`
		Description string `json:"description"`
		Platform    string `json:"platform"`
	}
	specs := make([]spec, len(policies))
	for i, p := range policies {
		specs[i] = spec{Name: p.Key, Query: p.Query, Description: p.Description, Platform: "linux"}
	}
	if err := c.do(ctx, "POST", "/api/latest/fleet/spec/policies", map[string]any{"specs": specs}, nil); err != nil {
		return fmt.Errorf("apply fleet policies: %w", err)
	}
	return nil
}
