package acceptance

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// baselineView is the part of GET /api/v1/baseline the gate reads.
type baselineView struct {
	Enabled bool `json:"enabled"`
	Checks  []struct {
		Key             string `json:"key"`
		Excepted        bool   `json:"excepted"`
		ExceptionReason string `json:"exception_reason"`
		Passing         int    `json:"passing"`
		Failing         int    `json:"failing"`
		Unanswered      int    `json:"unanswered"`
	} `json:"checks"`
}

func readBaseline(t *testing.T, p *env.Portal, key string) (bool, int, int, int, bool, string) {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/baseline", nil)
	expectStatus(t, res, http.StatusOK, "")
	var b baselineView
	if err := res.JSON(&b); err != nil {
		t.Fatal(err)
	}
	for _, c := range b.Checks {
		if c.Key == key {
			return b.Enabled, c.Passing, c.Failing, c.Unanswered, c.Excepted, c.ExceptionReason
		}
	}
	t.Fatalf("check %s is not in the baseline: %s", key, res.Body)
	return false, 0, 0, 0, false, ""
}

// TestBaseline is the baseline gate of plan M21 (decisions 6 to 10, PDK-1175): while the baseline is off the counts are
// zero; once on, the seeded results are counted per check over the active devices; an exception with a reason drops a
// check out of the counts and the worker deletes its stored results in a following round; a result failing for more
// than 24 hours raises the attention condition baseline_failed; an operator cannot change the selection, an auditor
// reads it, an unknown key and a 1-character reason are 422 (pending stack run).
func TestBaseline(t *testing.T) {
	const key = "bl_secure_boot_enabled"
	slug, org := gateOrganization(t)
	admin := tempPortal(t, "bl-admin", env.RoleGroup(slug, "admins"))
	operator := tempPortal(t, "bl-operator", env.RoleGroup(slug, "operators"))
	auditor := tempPortal(t, "bl-auditor", env.RoleGroup(slug, "auditors"))
	suffix := uniqueSuffix()

	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(testContext(t, time.Minute), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(testContext(t, time.Minute), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	devices := make([]uuid.UUID, 3)
	for i := range devices {
		devices[i] = uuid.Must(uuid.NewV7())
		exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, 'active')", devices[i], org,
			fmt.Sprintf("bl-%d-%s", i, suffix))
	}
	failing, passing, silent := devices[0], devices[1], devices[2]
	result := func(dev uuid.UUID, pass bool, failingFor time.Duration) {
		t.Helper()
		var since *time.Time
		if !pass {
			v := time.Now().Add(-failingFor)
			since = &v
		}
		exec(`INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at, failing_since)
			VALUES ($1, $2, $3, $4, now(), $5)`, dev, org, key, pass, since)
	}
	result(failing, false, 2*time.Hour)
	result(passing, true, 0)

	if on, p, f, u, _, _ := readBaseline(t, auditor, key); on || p+f+u != 0 {
		t.Fatalf("baseline off: enabled %v, counts %d/%d/%d", on, p, f, u)
	}
	put := func(p *env.Portal, enabled bool, exceptions ...map[string]string) env.Response {
		t.Helper()
		if exceptions == nil {
			exceptions = []map[string]string{}
		}
		return call(t, p, http.MethodPut, "/api/v1/settings/baseline", map[string]any{"enabled": enabled, "exceptions": exceptions})
	}
	expectStatus(t, put(operator, true), http.StatusForbidden, "forbidden")
	expectStatus(t, put(admin, true, map[string]string{"check_key": "bl_nope", "reason": "VMs"}), http.StatusUnprocessableEntity, "invalid_request")
	expectStatus(t, put(admin, true, map[string]string{"check_key": key, "reason": "V"}), http.StatusUnprocessableEntity, "invalid_request")
	expectStatus(t, put(admin, true), http.StatusOK, "")

	if on, p, f, u, _, _ := readBaseline(t, auditor, key); !on || p != 1 || f != 1 || u != 1 {
		t.Fatalf("baseline on: enabled %v, counts passing %d failing %d unanswered %d", on, p, f, u)
	}
	var page struct {
		Items []struct {
			DeviceID string `json:"device_id"`
		} `json:"items"`
		Total int `json:"total"`
	}
	res := call(t, auditor, http.MethodGet, "/api/v1/baseline/"+key+"/devices", nil)
	expectStatus(t, res, http.StatusOK, "")
	if err := res.JSON(&page); err != nil || page.Total != 1 || page.Items[0].DeviceID != failing.String() {
		t.Fatalf("failing devices: %v %s", err, res.Body)
	}
	res = call(t, auditor, http.MethodGet, "/api/v1/devices/"+failing.String()+"/baseline?q=secure", nil)
	expectStatus(t, res, http.StatusOK, "")
	if err := res.JSON(&page); err != nil || page.Total != 1 {
		t.Fatalf("device baseline: %v %s", err, res.Body)
	}
	expectStatus(t, call(t, auditor, http.MethodGet, "/api/v1/devices/"+uuid.NewString()+"/baseline", nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, auditor, http.MethodGet, "/api/v1/baseline/bl_nope/devices", nil), http.StatusNotFound, "not_found")
	_ = silent

	// The result of the failing device failed for 2 hours: no attention yet; backdated it is raised with the count.
	q := url.Values{"kind": {"baseline_failed"}, "page_size": {"100"}}
	if n := listCount(t, auditor, "/api/v1/attention", q); n != 0 {
		t.Fatalf("%d baseline_failed conditions before 24 hours", n)
	}
	exec("UPDATE inventory_policy_result SET failing_since = now() - interval '25 hours' WHERE device_id = $1", failing)
	if n := listCount(t, auditor, "/api/v1/attention", q); n != 1 {
		t.Fatalf("%d baseline_failed conditions after 25 hours, want 1", n)
	}

	exception := map[string]string{"check_key": key, "reason": "VMs"}
	res = put(admin, true, exception)
	expectStatus(t, res, http.StatusOK, "")
	ev := expectOneEvent(t, admin, res.RequestID, "settings.baseline_changed", "success")
	if added, _ := ev.Params["exceptions_added"].([]any); len(added) != 1 {
		t.Fatalf("event params %v", ev.Params)
	}
	if _, p, f, u, excepted, reason := readBaseline(t, auditor, key); !excepted || reason != "VMs" || p+f+u != 0 {
		t.Fatalf("excepted: %v %q counts %d/%d/%d", excepted, reason, p, f, u)
	}
	// The worker deletes the stored results of the excepted check in its next inventory round (60 s in the development
	// stack).
	for deadline := time.Now().Add(4 * time.Minute); ; time.Sleep(5 * time.Second) {
		var n int
		if err := conn.QueryRow(testContext(t, time.Minute), "SELECT count(*) FROM inventory_policy_result WHERE organization_id = $1 AND policy_key = $2",
			org, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d stored results of the excepted check after 4 minutes", n)
		}
	}
	if n := listCount(t, auditor, "/api/v1/attention", q); n != 0 {
		t.Fatalf("%d baseline_failed conditions after the exception", n)
	}
}

// baselineAuditCases are the A3 cases of PUT /api/v1/settings/baseline.
var baselineAuditCases = map[string][]auditCase{
	"PUT /api/v1/settings/baseline": {
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/v1/settings/baseline", map[string]any{"enabled": false, "exceptions": []any{}})
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "settings.baseline_changed", "success")
		}},
		{"unknown check", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPut, "/api/v1/settings/baseline", map[string]any{"enabled": false,
				"exceptions": []map[string]string{{"check_key": "bl_nope", "reason": "VMs"}}})
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "settings.baseline_changed", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			operator := tempPortal(t, "a3-bl-op", env.RoleGroup("acme", "operators"))
			res := call(t, operator, http.MethodPut, "/api/v1/settings/baseline", map[string]any{"enabled": false, "exceptions": []any{}})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "settings.baseline_changed", "denied")
		}},
	},
}
