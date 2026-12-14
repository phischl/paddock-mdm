package acceptance

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/canonicaljson"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// complianceSnapshotRow is a snapshot as the list and the day view return it.
type complianceSnapshotRow struct {
	Day           string          `json:"day"`
	Schema        string          `json:"schema"`
	MetricsSHA256 string          `json:"metrics_sha256"`
	SealedEventID string          `json:"sealed_event_id"`
	Metrics       json.RawMessage `json:"metrics"`
}

// TestComplianceSnapshot is the gate of plan M21 §3.4 and §3.5 (PDK-1177, PDK-1178): the worker has taken today's
// snapshot of acme (the round runs at start and every 15 minutes), its hash is the SHA-256 of the canonical JSON of
// its metrics and equals the hash in the compliance.snapshot_recorded event it names, every organization role reads
// the list, the day, the live numbers and the export, the live api_tokens_active equals the token list's active total,
// the CSV has one line per stored day and is recorded as compliance.exported, and a range of more than 400 days is
// 422 (pending stack run).
func TestComplianceSnapshot(t *testing.T) {
	admin := login(t, env.Alice)
	operator := tempPortal(t, "cs-operator", env.RoleGroup("acme", "operators"))
	auditor := tempPortal(t, "cs-auditor", env.RoleGroup("acme", "auditors"))
	today := time.Now().UTC().Format(time.DateOnly)

	var snapshot complianceSnapshotRow
	waitOSV(t, "today's compliance snapshot of acme", 17*time.Minute, 15*time.Second, func() bool {
		res := call(t, auditor, http.MethodGet, "/api/v1/compliance/snapshots?from="+today+"&to="+today, nil)
		expectStatus(t, res, http.StatusOK, "")
		var page struct {
			Items []complianceSnapshotRow `json:"items"`
		}
		if err := res.JSON(&page); err != nil {
			t.Fatal(err)
		}
		if len(page.Items) == 1 {
			snapshot = page.Items[0]
		}
		return len(page.Items) == 1
	})
	canonical, err := canonicaljson.Transform(snapshot.Metrics)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	if snapshot.Schema != "paddock.compliance.v1" || snapshot.MetricsSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("snapshot %s: schema %q, hash %s, metrics hash to %x", snapshot.Day, snapshot.Schema, snapshot.MetricsSHA256, sum)
	}
	// The sealing event travels outbox → relay → audit writer after the snapshot row is committed, so it can be
	// listed a little later than the snapshot.
	var sealing *env.AuditEvent
	waitOSV(t, "the compliance.snapshot_recorded event "+snapshot.SealedEventID, 2*time.Minute, 5*time.Second, func() bool {
		events, err := admin.AuditEvents(testContext(t, time.Minute), "compliance.snapshot_recorded")
		if err != nil {
			t.Fatal(err)
		}
		for i := range events {
			if events[i].EventID == snapshot.SealedEventID {
				sealing = &events[i]
				return true
			}
		}
		return false
	})
	if sealing.Params["metrics_sha256"] != snapshot.MetricsSHA256 || sealing.Params["day"] != today {
		t.Fatalf("the sealing event holds %v, the snapshot %s of %s", sealing.Params, snapshot.MetricsSHA256, snapshot.Day)
	}

	tokens := call(t, admin, http.MethodGet, "/api/v1/api-tokens?status=active&page_size=10", nil)
	expectStatus(t, tokens, http.StatusOK, "")
	var tokenPage struct {
		Total int `json:"total"`
	}
	if err := tokens.JSON(&tokenPage); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]*env.Portal{"org_admin": admin, "org_operator": operator, "org_auditor": auditor} {
		day := call(t, p, http.MethodGet, "/api/v1/compliance/snapshots/"+today, nil)
		expectStatus(t, day, http.StatusOK, "")
		var one complianceSnapshotRow
		if err := day.JSON(&one); err != nil || one.MetricsSHA256 != snapshot.MetricsSHA256 {
			t.Fatalf("%s: day view %v (%v)", name, one, err)
		}
		live := call(t, p, http.MethodGet, "/api/v1/compliance/current", nil)
		expectStatus(t, live, http.StatusOK, "")
		var m struct {
			Access struct {
				APITokensActive int `json:"api_tokens_active"`
			} `json:"access"`
		}
		if err := live.JSON(&m); err != nil {
			t.Fatal(err)
		}
		if m.Access.APITokensActive != tokenPage.Total {
			t.Fatalf("%s: live api_tokens_active %d, the token list's active total %d", name, m.Access.APITokensActive, tokenPage.Total)
		}
	}
	expectStatus(t, call(t, auditor, http.MethodGet, "/api/v1/compliance/snapshots/"+
		time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly), nil), http.StatusNotFound, "not_found")

	from := time.Now().UTC().AddDate(0, 0, -29).Format(time.DateOnly)
	exp := call(t, auditor, http.MethodGet, "/api/v1/compliance/snapshots/export?format=csv&from="+from+"&to="+today, nil)
	expectStatus(t, exp, http.StatusOK, "")
	rows, err := csv.NewReader(strings.NewReader(string(exp.Body))).ReadAll()
	if err != nil || len(rows) < 2 || rows[0][0] != "day" || rows[0][3] != "metrics_sha256" {
		t.Fatalf("csv: %v %v", err, rows)
	}
	if last := rows[len(rows)-1]; last[0] != today || last[3] != snapshot.MetricsSHA256 {
		t.Fatalf("last csv line %v, want today's %s with hash %s", last, today, snapshot.MetricsSHA256)
	}
	ev := expectOneEvent(t, admin, exp.RequestID, "compliance.exported", "success")
	if ev.Params["from"] != from || ev.Params["to"] != today || ev.Params["format"] != "csv" ||
		ev.Params["snapshots"] != float64(len(rows)-1) {
		t.Fatalf("export event params %v", ev.Params)
	}
	js := call(t, operator, http.MethodGet, "/api/v1/compliance/snapshots/export?format=json&from="+from+"&to="+today, nil)
	expectStatus(t, js, http.StatusOK, "")
	var doc struct {
		Snapshots []complianceSnapshotRow `json:"snapshots"`
	}
	if err := js.JSON(&doc); err != nil || len(doc.Snapshots) != len(rows)-1 {
		t.Fatalf("json export: %d snapshots (%v), the csv has %d lines", len(doc.Snapshots), err, len(rows)-1)
	}
}

// complianceAuditCases are the A3 cases of GET /api/v1/compliance/snapshots/export.
var complianceAuditCases = map[string][]auditCase{
	"GET /api/v1/compliance/snapshots/export": {
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodGet, "/api/v1/compliance/snapshots/export?format=json"+complianceRange(30), nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "compliance.exported", "success")
		}},
		{"range above 400 days", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodGet, "/api/v1/compliance/snapshots/export?format=csv"+complianceRange(400), nil)
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "compliance.exported", "failure")
		}},
		{"unknown format", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodGet, "/api/v1/compliance/snapshots/export?format=xml"+complianceRange(30), nil)
			expectStatus(t, res, http.StatusBadRequest, "")
		}},
	},
}

// complianceRange is the from and to query of the last days days including today.
func complianceRange(days int) string {
	now := time.Now().UTC()
	return fmt.Sprintf("&from=%s&to=%s", now.AddDate(0, 0, -days).Format(time.DateOnly), now.Format(time.DateOnly))
}
