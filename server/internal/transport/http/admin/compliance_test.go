package admin_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/domain/compliance"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

// TestComplianceAPI (plan M21 §3.5): every organization role reads the live numbers, the stored days and the export;
// a day of another organization is 404; the list honours the range and the sort; the export names its file, is
// recorded with its range and format, and a range of more than 400 days is 422.
func TestComplianceAPI(t *testing.T) {
	e := newEnv(t)
	org, other := e.org("cmp"), e.org("cmpother")
	day := func(offset int) time.Time { return time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, offset) }
	seed := func(org uuid.UUID, d time.Time, active int) string {
		m := compliance.Metrics{Devices: compliance.Devices{Active: active}}
		doc, err := m.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		sum, err := m.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.super.Exec(context.Background(), `INSERT INTO compliance_snapshot
			(organization_id, day, schema, metrics, metrics_sha256, sealed_event_id) VALUES ($1, $2, $3, $4, $5, $6)`,
			org, d, compliance.Schema, doc, sum, uuid.Must(uuid.NewV7())); err != nil {
			t.Fatal(err)
		}
		return sum
	}
	hashes := []string{seed(org, day(-2), 1), seed(org, day(-1), 2), seed(org, day(0), 3)}
	seed(other, day(-5), 9)

	for _, role := range []principal.Role{principal.RoleOrgAdmin, principal.RoleOrgOperator, principal.RoleOrgAuditor} {
		cookie := e.session(org, role)
		cur := e.do(call{method: "GET", path: "/api/v1/compliance/current", cookie: cookie})
		var m adminapi.ComplianceMetrics
		if cur.status != http.StatusOK {
			t.Fatalf("%s current: %d %s", role, cur.status, cur.body)
		}
		cur.decode(t, &m)
		if m.Baseline.Checks == nil || m.Devices.Active != 0 {
			t.Fatalf("%s: live metrics %+v", role, m)
		}

		res := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots?sort=day&from=" + day(-2).Format(time.DateOnly) +
			"&to=" + day(-1).Format(time.DateOnly), cookie: cookie})
		var page adminapi.ComplianceSnapshotPage
		if res.status != http.StatusOK {
			t.Fatalf("%s list: %d %s", role, res.status, res.body)
		}
		res.decode(t, &page)
		if page.Total != 2 || len(page.Items) != 2 || page.Sort != "day" || page.Items[0].MetricsSha256 != hashes[0] ||
			page.Items[1].Metrics.Devices.Active != 2 {
			t.Fatalf("%s list %+v", role, page)
		}
	}
	reader := e.session(org, principal.RoleOrgAuditor)
	newest := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots", cookie: reader})
	var page adminapi.ComplianceSnapshotPage
	newest.decode(t, &page)
	if page.Sort != "-day" || len(page.Items) != 3 || page.Items[0].MetricsSha256 != hashes[2] {
		t.Fatalf("default sort: %+v", page)
	}
	if r := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots?sort=taken_at", cookie: reader, skipReqCheck: true}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown sort: %d %s", r.status, r.body)
	}

	one := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots/" + day(-1).Format(time.DateOnly), cookie: reader})
	var snap adminapi.ComplianceSnapshot
	if one.status != http.StatusOK {
		t.Fatalf("day: %d %s", one.status, one.body)
	}
	one.decode(t, &snap)
	if snap.MetricsSha256 != hashes[1] || snap.Schema != compliance.Schema || snap.Metrics.Devices.Active != 2 {
		t.Fatalf("day %+v", snap)
	}
	for _, d := range []time.Time{day(-5), day(1)} {
		if r := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots/" + d.Format(time.DateOnly), cookie: reader, skipReqCheck: true}); r.status != http.StatusNotFound ||
			r.problemCode(t) != "not_found" {
			t.Fatalf("day %s of another organization or without a snapshot: %d %s", d.Format(time.DateOnly), r.status, r.body)
		}
	}

	rng := "&from=" + day(-30).Format(time.DateOnly) + "&to=" + day(0).Format(time.DateOnly)
	exp := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots/export?format=csv" + rng, cookie: e.session(org, principal.RoleOrgOperator)})
	lines := strings.Split(strings.TrimSpace(string(exp.body)), "\n")
	if exp.status != http.StatusOK || !strings.HasPrefix(exp.header.Get("Content-Type"), "text/csv") ||
		!strings.Contains(exp.header.Get("Content-Disposition"), `filename="paddock-compliance-`) || len(lines) != 4 ||
		!strings.Contains(lines[3], hashes[2]) {
		t.Fatalf("csv export: %d %v %s", exp.status, exp.header, exp.body)
	}
	e.expectEvent(exp, "compliance.exported:success:")
	js := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots/export?format=json" + rng, cookie: reader})
	var doc adminapi.ComplianceExport
	js.decode(t, &doc)
	if js.status != http.StatusOK || len(doc.Snapshots) != 3 || doc.Snapshots[0].MetricsSha256 != hashes[0] {
		t.Fatalf("json export: %d %s", js.status, js.body)
	}

	long := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots/export?format=csv&from=" + day(-400).Format(time.DateOnly) +
		"&to=" + day(0).Format(time.DateOnly), cookie: reader, skipReqCheck: true})
	if long.status != http.StatusUnprocessableEntity || long.problemCode(t) != "invalid_request" {
		t.Fatalf("401 days: %d %s", long.status, long.body)
	}
	e.expectEvent(long, "compliance.exported:failure:invalid_request")
	if r := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots/export?format=csv&from=" + day(0).Format(time.DateOnly) +
		"&to=" + day(-1).Format(time.DateOnly), cookie: reader, skipReqCheck: true}); r.status != http.StatusBadRequest {
		t.Fatalf("range that ends before it starts: %d %s", r.status, r.body)
	}
	if r := e.do(call{method: "GET", path: "/api/v1/compliance/snapshots", skipReqCheck: true}); r.status != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d %s", r.status, r.body)
	}
}
