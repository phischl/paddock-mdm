package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/compliance"
	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// complianceHarness computes and records snapshots with the worker's role and reads the live views with the api's.
type complianceHarness struct {
	worker, api *db.OrgPool
	platform    *db.PlatformPool
	snapshots   *app.ComplianceSnapshots
	apiRunner   *app.ActionRunner
	super       *pgx.Conn
}

func newComplianceHarness(t *testing.T) complianceHarness {
	t.Helper()
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	platform, err := db.NewPlatformPool(ctx, env.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	worker, err := db.NewOrgPool(ctx, env.Worker, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	api, err := db.NewOrgPool(ctx, env.API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	return complianceHarness{worker: worker, api: api, platform: platform, super: super,
		snapshots: app.NewComplianceSnapshots(app.NewActionRunner(worker, platform, httpx.RequestID)),
		apiRunner: app.NewActionRunner(api, platform, httpx.RequestID)}
}

func (h complianceHarness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := h.super.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (h complianceHarness) org(t *testing.T) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	h.exec(t, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'C', 'active')", id, "c"+id.String()[24:])
	return id
}

// device inserts a device of state with a status row carrying health (JSON, may be empty) and last contact.
func (h complianceHarness) device(t *testing.T, org uuid.UUID, state, health string, contact time.Time) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	h.exec(t, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'cmp', $3)", id, org, state)
	h.exec(t, `INSERT INTO device_status (device_id, organization_id, last_contact_at, health)
		VALUES ($1, $2, $3, COALESCE(NULLIF($4, ''), '{}')::jsonb)`, id, org, contact, health)
	return id
}

// results stores the baseline results of dev: every catalog key except skip, passing unless named in failing.
func (h complianceHarness) results(t *testing.T, org, dev uuid.UUID, failing []string, skip ...string) {
	t.Helper()
	catalog, err := inventory.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range catalog {
		if contains(skip, c.Key) {
			continue
		}
		h.exec(t, `INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at)
			VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (device_id, policy_key) DO UPDATE SET passing = excluded.passing`, dev, org, c.Key, !contains(failing, c.Key))
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (h complianceHarness) baseline(t *testing.T, org uuid.UUID, enabled bool, excepted ...string) {
	t.Helper()
	h.exec(t, "DELETE FROM organization_baseline_exception WHERE organization_id = $1", org)
	h.exec(t, `INSERT INTO organization_baseline (organization_id, enabled) VALUES ($1, $2)
		ON CONFLICT (organization_id) DO UPDATE SET enabled = excluded.enabled`, org, enabled)
	for _, key := range excepted {
		h.exec(t, "INSERT INTO organization_baseline_exception (organization_id, check_key, reason) VALUES ($1, $2, 'VMs')", org, key)
	}
}

func (h complianceHarness) tamper(t *testing.T, org, dev uuid.UUID, status string, opened time.Time) {
	t.Helper()
	h.exec(t, `INSERT INTO finding (id, organization_id, kind, key, device_id, code, status, opened_at, last_seen_at, closed_at)
		VALUES ($1, $2, 'tamper', $3, $4, 'tamper.sudoers', $5, $6, $6, CASE WHEN $5 = 'resolved' THEN now() END)`,
		uuid.Must(uuid.NewV7()), org, uuid.NewString(), dev, status, opened)
}

// metrics computes the metrics of org at now in one worker transaction.
func (h complianceHarness) metrics(t *testing.T, org uuid.UUID, now time.Time) compliance.Metrics {
	t.Helper()
	var m compliance.Metrics
	if err := h.worker.InOrg(systemCtx(org), func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		m, err = app.ComplianceMetricsIn(ctx, q, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

type snapshotRow struct {
	day           time.Time
	schema, sum   string
	metrics       []byte
	sealedEventID uuid.UUID
}

func (h complianceHarness) snapshotRows(t *testing.T, org uuid.UUID) []snapshotRow {
	t.Helper()
	rows, err := h.super.Query(context.Background(),
		"SELECT day, schema, metrics::text, metrics_sha256, sealed_event_id FROM compliance_snapshot WHERE organization_id = $1 ORDER BY day", org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []snapshotRow
	for rows.Next() {
		var r snapshotRow
		var doc string
		if err := rows.Scan(&r.day, &r.schema, &doc, &r.sum, &r.sealedEventID); err != nil {
			t.Fatal(err)
		}
		r.metrics = []byte(doc)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (h complianceHarness) snapshotEvents(t *testing.T, org uuid.UUID) map[uuid.UUID]map[string]any {
	t.Helper()
	rows, err := h.super.Query(context.Background(),
		"SELECT id, params FROM action WHERE organization_id = $1 AND code = 'compliance.snapshot_recorded' AND outcome = 'success'", org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]map[string]any{}
	for rows.Next() {
		var id uuid.UUID
		var params map[string]any
		if err := rows.Scan(&id, &params); err != nil {
			t.Fatal(err)
		}
		out[id] = params
	}
	return out
}

// TestComplianceMetricsMatchLiveSources (plan M21 amendment 2026-12-08 a points 5 and 9): every number equals the live
// view it is defined by, read in the same fixture by the api.
func TestComplianceMetricsMatchLiveSources(t *testing.T) {
	h := newComplianceHarness(t)
	ctx := context.Background()
	org := h.org(t)
	now := time.Now().UTC()
	compliant := h.device(t, org, "active", `{"disk":{"state":"compliant"},"reboot_required":true}`, now)
	plain := h.device(t, org, "active", `{"disk":{"state":"not_encrypted"}}`, now.Add(-30*24*time.Hour))
	h.device(t, org, "active", `{"disk":{"state":"tpm_missing"}}`, now)
	h.device(t, org, "active", "", now)
	h.device(t, org, "pending", "", now)
	quarantined := h.device(t, org, "quarantined", "", now)
	h.exec(t, "UPDATE device SET config_mode = 'report_only' WHERE id = $1", plain)
	for i, dev := range []uuid.UUID{compliant, plain} {
		h.exec(t, "INSERT INTO device_inventory_ref (device_id, organization_id, external_id) VALUES ($1, $2, $3)", dev, org, fmt.Sprint(i))
	}
	for _, f := range []struct {
		dev           uuid.UUID
		cve, severity string
	}{{compliant, "CVE-2026-0001", "critical"}, {plain, "CVE-2026-0002", "high"}, {quarantined, "CVE-2026-0003", "high"},
		{compliant, "CVE-2026-0004", "medium"}} {
		h.exec(t, `INSERT INTO vulnerability_finding (device_id, organization_id, cve, software_name, software_version, severity, fixed_version, first_seen_at)
			VALUES ($1, $2, $3, 'pkg', '1', $4, '2', $5)`, f.dev, org, f.cve, f.severity, now.Add(-60*24*time.Hour))
	}
	h.tamper(t, org, compliant, "open", now.Add(-200*time.Hour))
	h.tamper(t, org, plain, "acknowledged", now.Add(-time.Hour))
	h.tamper(t, org, plain, "resolved", now.Add(-300*time.Hour))
	for i, role := range []string{"org_admin", "org_admin", "org_auditor", "org_operator", "org_operator", "org_operator"} {
		h.exec(t, `INSERT INTO organization_role_member (organization_id, role, authentik_pk, username, first_seen_at)
			VALUES ($1, $2, $3, $4, now())`, org, role, fmt.Sprint(i), fmt.Sprintf("member%d", i))
	}
	creator := uuid.Must(uuid.NewV7())
	h.exec(t, `INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
		VALUES ($1, $2, $3, 'creator', 'Creator', 'org_admin')`, creator, org, creator.String())
	// Two active tokens, one expired, one revoked.
	for i, tok := range []struct {
		expires string
		revoked bool
	}{{"1 day", false}, {"2 days", false}, {"-1 day", false}, {"1 day", true}} {
		h.exec(t, `INSERT INTO api_token (id, organization_id, name, role, secret_sha256, prefix, created_by, expires_at, revoked_at)
			VALUES ($1, $2, $3, 'org_auditor', $4, $5, $6, now() + $7::interval, CASE WHEN $8 THEN now() END)`,
			uuid.Must(uuid.NewV7()), org, fmt.Sprintf("tok%d", i), []byte(uuid.NewString()), fmt.Sprintf("pdk_%08d", i), creator,
			tok.expires, tok.revoked)
	}
	// An active token of another organization is not counted.
	otherOrg := h.org(t)
	otherCreator := uuid.Must(uuid.NewV7())
	h.exec(t, `INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
		VALUES ($1, $2, $3, 'creator', 'Creator', 'org_admin')`, otherCreator, otherOrg, otherCreator.String())
	h.exec(t, `INSERT INTO api_token (id, organization_id, name, role, secret_sha256, prefix, created_by, expires_at)
		VALUES ($1, $2, 'other', 'org_auditor', $3, 'pdk_99999999', $4, now() + interval '1 day')`,
		uuid.Must(uuid.NewV7()), otherOrg, []byte(uuid.NewString()), otherCreator)
	h.baseline(t, org, true, "bl_secure_boot_enabled")
	h.results(t, org, compliant, nil)
	h.results(t, org, plain, []string{"bl_aslr_enabled"})

	m := h.metrics(t, org, now)
	read := adminCtx(org, principal.RoleOrgAdmin, "admin")

	ov, err := app.NewOverview(h.api).Get(read)
	if err != nil {
		t.Fatal(err)
	}
	want := compliance.Metrics{
		Devices: compliance.Devices{Active: int(ov.Devices.Active), Pending: int(ov.Devices.Pending),
			Quarantined: int(ov.Devices.Quarantined), ReportOnly: int(ov.Configuration.ReportOnlyDevices)},
		Encryption: compliance.Encryption{Compliant: int(ov.Encryption.Encrypted), NotEncrypted: int(ov.Encryption.NotEncrypted),
			Partial: int(ov.Encryption.Partial), NotReported: int(ov.Encryption.NotReported)},
		Agent:         compliance.Agent{Current: ov.Updates.OnCurrent, Outdated: ov.Updates.Outdated},
		Contact:       compliance.Contact{StaleWarning: int(ov.Devices.Silent), StaleCritical: int(ov.Devices.SilentCritical)},
		Updates:       compliance.Updates{SecurityOverdue: ov.Updates.SecurityOverdue, RebootPending: ov.Updates.RebootRequired},
		Configuration: compliance.Configuration{DevicesFailed: int(ov.Configuration.FailedDevices)},
	}
	if m.Devices != want.Devices || m.Encryption != want.Encryption || m.Agent != want.Agent || m.Contact != want.Contact ||
		m.Updates != want.Updates || m.Configuration != want.Configuration {
		t.Fatalf("metrics %+v differ from the overview %+v", m, want)
	}
	if m.Devices != (compliance.Devices{Active: 4, Pending: 1, Quarantined: 1, ReportOnly: 1}) ||
		m.Encryption != (compliance.Encryption{Compliant: 1, NotEncrypted: 1, Partial: 1, NotReported: 1}) || m.Updates.RebootPending != 1 {
		t.Fatalf("fixture not reflected: %+v", m)
	}
	if got := m.Vulnerabilities.CVEsCritical + m.Vulnerabilities.CVEsHigh; got != ov.Vulnerabilities.CriticalHighCVEs ||
		m.Vulnerabilities.CVEsCritical != 1 || m.Vulnerabilities.CVEsHigh != 2 {
		t.Fatalf("CVEs %+v, overview critical and high %d", m.Vulnerabilities, ov.Vulnerabilities.CriticalHighCVEs)
	}

	patch := app.NewPatchCompliance(h.apiRunner, h.api)
	patch.SetClock(func() time.Time { return now })
	report, err := patch.Report(read, app.PatchComplianceQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if m.Vulnerabilities.DevicesPastSLA != report.Summary.Breached || m.Vulnerabilities.DevicesPastSLA != 2 {
		t.Fatalf("devices past the SLA %d, report %d", m.Vulnerabilities.DevicesPastSLA, report.Summary.Breached)
	}

	tamper := "tamper"
	findings, err := app.NewFindings(h.apiRunner, h.api).List(read, app.FindingQuery{Page: app.ListPage{Limit: 10},
		Kind: &tamper, Statuses: []string{"open", "acknowledged", "in_progress"}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Findings.TamperOpen != findings.Count || m.Findings != (compliance.Findings{TamperOpen: 2, TamperOpenOlder7d: 1}) {
		t.Fatalf("findings %+v, list total %d", m.Findings, findings.Count)
	}

	tokens, err := app.NewAPITokens(h.apiRunner, h.api).List(read, app.APITokenQuery{Page: app.ListPage{Limit: 10}, Statuses: []string{"active"}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Access.APITokensActive != tokens.Count || tokens.Count != 2 {
		t.Fatalf("active API tokens %d, token list %d", m.Access.APITokensActive, tokens.Count)
	}

	reader, err := db.NewAuditReader(ctx, pgtest.SharedAudit(t).Reader, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	review, err := app.NewAccessReview(h.apiRunner, h.api, reader).Organization(read, app.Period{})
	if err != nil {
		t.Fatal(err)
	}
	totals := map[string]int{}
	for _, r := range review.Roles {
		totals[r.Role] = r.Members.Total
	}
	if m.Access.OrgAdmins != totals["org_admin"] || m.Access.OrgOperators != totals["org_operator"] ||
		m.Access.OrgAuditors != totals["org_auditor"] || m.Access.OrgAdmins != 2 || m.Access.OrgOperators != 3 {
		t.Fatalf("roles %+v, access review %v", m.Access, totals)
	}

	bl, err := app.NewBaseline(h.apiRunner, h.api).Overview(read)
	if err != nil {
		t.Fatal(err)
	}
	if len(bl.Checks) != len(m.Baseline.Checks) || m.Baseline.Enabled != 1 {
		t.Fatalf("baseline %+v, overview %d checks", m.Baseline, len(bl.Checks))
	}
	for i, c := range bl.Checks {
		got := m.Baseline.Checks[i]
		if got.Key != c.Key || got.Passing != c.Passing || got.Failing != c.Failing || got.Unanswered != c.Unanswered ||
			(got.Excepted == 1) != c.Excepted {
			t.Fatalf("check %d: %+v, overview %+v", i, got, c)
		}
	}
}

// TestComplianceBaselineTotals (plan M21 amendment 2026-12-08 a point 6): a device counts as evaluated with a stored
// result for every applicable check and as all passing when each of them passes; excepted checks do not count.
func TestComplianceBaselineTotals(t *testing.T) {
	h := newComplianceHarness(t)
	org := h.org(t)
	now := time.Now().UTC()
	d1 := h.device(t, org, "active", "", now)
	d2 := h.device(t, org, "active", "", now)
	d3 := h.device(t, org, "active", "", now)
	d4 := h.device(t, org, "quarantined", "", now)
	h.baseline(t, org, true)
	h.results(t, org, d1, nil)
	h.results(t, org, d2, []string{"bl_aslr_enabled"})
	h.results(t, org, d3, nil, "bl_time_sync_active")
	h.results(t, org, d4, nil)

	check := func(name string, evaluated, allPassing int) compliance.Metrics {
		t.Helper()
		m := h.metrics(t, org, now)
		if m.Baseline.DevicesEvaluated != evaluated || m.Baseline.DevicesAllPassing != allPassing {
			t.Fatalf("%s: evaluated %d, all passing %d; want %d and %d", name, m.Baseline.DevicesEvaluated,
				m.Baseline.DevicesAllPassing, evaluated, allPassing)
		}
		if m.Baseline.DevicesAllPassing > m.Baseline.DevicesEvaluated || m.Baseline.DevicesEvaluated > m.Devices.Active {
			t.Fatalf("%s: totals break all_passing <= evaluated <= active: %+v", name, m.Baseline)
		}
		for _, c := range m.Baseline.Checks {
			if m.Baseline.Enabled == 0 || c.Excepted == 1 {
				if c.Passing+c.Failing+c.Unanswered != 0 {
					t.Fatalf("%s: check %s counts %+v while off or excepted", name, c.Key, c)
				}
				continue
			}
			if c.Passing+c.Failing+c.Unanswered != m.Devices.Active || m.Baseline.DevicesEvaluated > c.Passing+c.Failing ||
				m.Baseline.DevicesAllPassing > c.Passing {
				t.Fatalf("%s: check %+v breaks the invariants of %+v", name, c, m.Baseline)
			}
		}
		return m
	}
	check("D1 to D4", 2, 1)

	h.baseline(t, org, true, "bl_ptrace_restricted")
	h.results(t, org, d1, []string{"bl_ptrace_restricted"})
	m := check("excepted failing check on D1", 2, 1)
	for _, c := range m.Baseline.Checks {
		if (c.Excepted == 1) != (c.Key == "bl_ptrace_restricted") {
			t.Fatalf("check %+v: excepted must be 1 exactly for bl_ptrace_restricted", c)
		}
	}

	h.results(t, org, d1, []string{"bl_ptrace_restricted", "disk_encrypted"})
	check("failing disk_encrypted on D1", 2, 0)

	h.baseline(t, org, false)
	m = check("baseline off", 0, 0)
	if m.Baseline.Enabled != 0 {
		t.Fatalf("baseline off: enabled %d", m.Baseline.Enabled)
	}

	catalog, err := inventory.Baseline()
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, c := range catalog {
		all = append(all, c.Key)
	}
	h.baseline(t, org, true, all...)
	m = check("every check excepted", 0, 0)
	for _, c := range m.Baseline.Checks {
		if c.Excepted != 1 {
			t.Fatalf("check %+v not excepted", c)
		}
	}
}

// TestComplianceTamperAge (plan M21 amendment 2026-12-08 a point 7): a live tamper finding opened more than 168 hours
// before now counts as older than 7 days, also after a reopening; a closed one counts in neither number.
func TestComplianceTamperAge(t *testing.T) {
	h := newComplianceHarness(t)
	org := h.org(t)
	now := time.Now().UTC()
	dev := h.device(t, org, "active", "", now)
	h.tamper(t, org, dev, "open", now.Add(-169*time.Hour))
	h.tamper(t, org, dev, "in_progress", now.Add(-167*time.Hour))
	h.tamper(t, org, dev, "resolved", now.Add(-200*time.Hour))
	if got := h.metrics(t, org, now).Findings; got != (compliance.Findings{TamperOpen: 2, TamperOpenOlder7d: 1}) {
		t.Fatalf("findings %+v, want 2 open and 1 older than 7 days", got)
	}
	h.exec(t, "UPDATE finding SET status = 'open', closed_at = NULL WHERE organization_id = $1 AND status = 'resolved'", org)
	if got := h.metrics(t, org, now).Findings; got != (compliance.Findings{TamperOpen: 3, TamperOpenOlder7d: 2}) {
		t.Fatalf("after the reopening: findings %+v, want 3 open and 2 older than 7 days", got)
	}
}

// TestComplianceSnapshotRecorded (plan M21 decisions 14 and 15): one snapshot per organization and UTC day, its hash
// over the canonical JSON of its metrics, sealed by the compliance.snapshot_recorded event it names; concurrent
// recorders and a later round of the same day add nothing.
func TestComplianceSnapshotRecorded(t *testing.T) {
	h := newComplianceHarness(t)
	org := h.org(t)
	now := time.Now().UTC()
	h.device(t, org, "active", `{"disk":{"state":"compliant"}}`, now)

	var wg sync.WaitGroup
	recorded := make(chan bool, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := h.snapshots.Record(systemCtx(org), now)
			if err != nil {
				t.Error(err)
			}
			recorded <- ok
		}()
	}
	wg.Wait()
	close(recorded)
	n := 0
	for ok := range recorded {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d of 4 concurrent recorders recorded the day, want 1", n)
	}
	if ok, err := h.snapshots.Record(systemCtx(org), now.Add(time.Minute)); err != nil || ok {
		t.Fatalf("a later round of the same day recorded %v (%v)", ok, err)
	}

	rows := h.snapshotRows(t, org)
	events := h.snapshotEvents(t, org)
	if len(rows) != 1 || len(events) != 1 {
		t.Fatalf("%d snapshots and %d events, want 1 and 1", len(rows), len(events))
	}
	row := rows[0]
	if !row.day.Equal(now.Truncate(24*time.Hour)) || row.schema != compliance.Schema {
		t.Fatalf("snapshot of %v with schema %q", row.day, row.schema)
	}
	sum, err := compliance.HashDocument(row.metrics)
	if err != nil || sum != row.sum {
		t.Fatalf("stored metrics hash to %s (%v), row says %s", sum, err, row.sum)
	}
	var m compliance.Metrics
	if err := json.Unmarshal(row.metrics, &m); err != nil {
		t.Fatal(err)
	}
	if again, err := m.SHA256(); err != nil || again != row.sum {
		t.Fatalf("decoded metrics hash to %s (%v), row says %s", again, err, row.sum)
	}
	params, ok := events[row.sealedEventID]
	if !ok {
		t.Fatalf("no compliance.snapshot_recorded event with the sealed event ID %s", row.sealedEventID)
	}
	if params["metrics_sha256"] != row.sum || params["day"] != now.Format(time.DateOnly) || params["schema"] != compliance.Schema ||
		params["devices_active"] != float64(1) || params["encryption_compliant"] != float64(1) {
		t.Fatalf("event params %v", params)
	}
	for _, key := range []string{"agent_current", "contact_stale_critical", "updates_security_overdue",
		"vulnerabilities_devices_past_sla", "baseline_devices_all_passing", "findings_tamper_open"} {
		if _, ok := params[key]; !ok {
			t.Fatalf("event params %v lack %s", params, key)
		}
	}

	if ok, err := h.snapshots.Record(systemCtx(org), now.Add(24*time.Hour)); err != nil || !ok {
		t.Fatalf("the next day recorded %v (%v), want a new snapshot", ok, err)
	}
	if rows := h.snapshotRows(t, org); len(rows) != 2 {
		t.Fatalf("%d snapshots after the next day, want 2", len(rows))
	}
}

// TestComplianceSnapshotAuditFailure (plan M21 decision 14): when the sealing event cannot be written, the snapshot is
// not stored either, and the next round takes it.
func TestComplianceSnapshotAuditFailure(t *testing.T) {
	h := newComplianceHarness(t)
	org := h.org(t)
	name := "compliance_fail_" + strings.ReplaceAll(org.String(), "-", "")
	h.exec(t, fmt.Sprintf(`
		CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $f$
		BEGIN
		  IF NEW.organization_id = '%[2]s' AND NEW.code = 'compliance.snapshot_recorded' THEN
		    RAISE EXCEPTION 'injected audit failure';
		  END IF;
		  RETURN NEW;
		END $f$;
		CREATE TRIGGER %[1]s BEFORE INSERT ON action FOR EACH ROW EXECUTE FUNCTION %[1]s();`, name, org))
	dropped := false
	drop := func() {
		if !dropped {
			dropped = true
			h.exec(t, fmt.Sprintf("DROP TRIGGER %[1]s ON action; DROP FUNCTION %[1]s();", name))
		}
	}
	t.Cleanup(drop)
	now := time.Now().UTC()
	if ok, err := h.snapshots.Record(systemCtx(org), now); err == nil || ok {
		t.Fatalf("recorded %v (%v) with a failing audit insert, want an error", ok, err)
	}
	if rows := h.snapshotRows(t, org); len(rows) != 0 {
		t.Fatalf("%d snapshots after a failed audit insert, want none", len(rows))
	}
	drop()
	if ok, err := h.snapshots.Record(systemCtx(org), now); err != nil || !ok {
		t.Fatalf("the next round recorded %v (%v)", ok, err)
	}
}

// TestComplianceSnapshotRetention (plan M21 decision 17): a snapshot dated 1096 days ago is deleted by the retention
// round with one retention.purged event; one dated 1095 days ago stays.
func TestComplianceSnapshotRetention(t *testing.T) {
	h := newComplianceHarness(t)
	org := h.org(t)
	now := time.Now().UTC()
	today := now.Truncate(24 * time.Hour)
	for _, days := range []int{1096, 1095} {
		h.exec(t, `INSERT INTO compliance_snapshot (organization_id, day, schema, metrics, metrics_sha256, sealed_event_id)
			VALUES ($1, $2, $3, '{}', $4, $5)`, org, today.AddDate(0, 0, -days), compliance.Schema, strings.Repeat("0", 64), uuid.New())
	}
	retention := app.NewRetention(app.NewActionRunner(h.worker, h.platform, httpx.RequestID), h.worker, h.platform,
		&fakeInventoryAdmin{}, 24*time.Hour, 400)
	n, err := retention.PurgeComplianceSnapshots(systemCtx(org), now)
	if err != nil || n != 1 {
		t.Fatalf("purged %d (%v), want 1", n, err)
	}
	rows := h.snapshotRows(t, org)
	if len(rows) != 1 || !rows[0].day.Equal(today.AddDate(0, 0, -1095)) {
		t.Fatalf("left %+v, want the snapshot of 1095 days ago", rows)
	}
	var events int
	if err := h.super.QueryRow(context.Background(), `SELECT count(*) FROM action WHERE organization_id = $1
		AND code = 'retention.purged' AND outcome = 'success' AND params->>'store' = 'compliance_snapshot'
		AND (params->>'deleted')::int = 1`, org).Scan(&events); err != nil || events != 1 {
		t.Fatalf("%d retention.purged events (%v), want 1", events, err)
	}
	if n, err := retention.PurgeComplianceSnapshots(systemCtx(org), now); err != nil || n != 0 {
		t.Fatalf("second purge %d (%v), want 0", n, err)
	}
}

// TestComplianceSnapshotAPIReadOnly (plan M21 decision 18): the api role reads the snapshots of its organization only
// and can neither insert, update nor delete one.
func TestComplianceSnapshotAPIReadOnly(t *testing.T) {
	h := newComplianceHarness(t)
	org, other := h.org(t), h.org(t)
	h.device(t, org, "active", "", time.Now())
	if ok, err := h.snapshots.Record(systemCtx(org), time.Now()); err != nil || !ok {
		t.Fatalf("recorded %v (%v)", ok, err)
	}
	if ok, err := h.snapshots.Record(systemCtx(other), time.Now()); err != nil || !ok {
		t.Fatalf("recorded %v (%v)", ok, err)
	}
	ctx := context.Background()
	asAPI := func(org uuid.UUID, fn func(tx pgx.Tx) error) error {
		t.Helper()
		tx, err := h.super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE paddock_api"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
			t.Fatal(err)
		}
		return fn(tx)
	}
	for _, stmt := range []string{
		"INSERT INTO compliance_snapshot (organization_id, day, schema, metrics, metrics_sha256, sealed_event_id) VALUES ($1, '2000-01-01', 'x', '{}', repeat('0', 64), gen_random_uuid())",
		"UPDATE compliance_snapshot SET metrics_sha256 = repeat('1', 64) WHERE organization_id = $1",
		"DELETE FROM compliance_snapshot WHERE organization_id = $1",
	} {
		err := asAPI(org, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt, org)
			return err
		})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("%s as the api role: %v, want a permission error", stmt, err)
		}
	}
	var visible int
	if err := asAPI(org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM compliance_snapshot").Scan(&visible)
	}); err != nil || visible != 1 {
		t.Fatalf("the api role sees %d snapshots (%v), want its organization's 1", visible, err)
	}
}

// TestComplianceWorkerTokenRead (plan M21 amendment 2026-12-08 b): the worker counts the active API tokens only
// through the definer function; it can read neither api_token nor api_token_listed, and the function refuses a
// transaction without an organization context.
func TestComplianceWorkerTokenRead(t *testing.T) {
	h := newComplianceHarness(t)
	ctx := context.Background()
	org := h.org(t)
	asWorker := func(setOrg bool, stmt string) error {
		t.Helper()
		tx, err := h.super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE paddock_worker"); err != nil {
			t.Fatal(err)
		}
		if setOrg {
			if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, stmt)
		return err
	}
	for _, stmt := range []string{
		"SELECT count(*) FROM api_token",
		"SELECT count(*) FROM api_token_listed",
		"UPDATE api_token SET revoked_at = now()",
		"DELETE FROM api_token",
	} {
		var pgErr *pgconn.PgError
		if err := asWorker(true, stmt); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("paddock_worker %q: %v, want insufficient_privilege (42501)", stmt, err)
		}
	}
	if err := asWorker(true, "SELECT paddock_compliance_active_api_tokens(10001)"); err != nil {
		t.Fatalf("the worker cannot count with an organization context: %v", err)
	}
	if err := asWorker(false, "SELECT paddock_compliance_active_api_tokens(10001)"); err == nil {
		t.Fatal("the count without paddock.org_id succeeded, want an error")
	}
}

// complianceTokens inserts an active, a revoked and an expired API token into org.
func (h complianceHarness) complianceTokens(t *testing.T, org uuid.UUID, active, revoked, expired int) {
	t.Helper()
	creator := uuid.Must(uuid.NewV7())
	h.exec(t, `INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
		VALUES ($1, $2, $3, 'creator', 'Creator', 'org_admin')`, creator, org, creator.String())
	n := 0
	for range active {
		h.token(t, org, creator, "1 day", false, n)
		n++
	}
	for range revoked {
		h.token(t, org, creator, "1 day", true, n)
		n++
	}
	for range expired {
		h.token(t, org, creator, "-1 day", false, n)
		n++
	}
}

func (h complianceHarness) token(t *testing.T, org, creator uuid.UUID, expires string, revoked bool, n int) {
	t.Helper()
	h.exec(t, `INSERT INTO api_token (id, organization_id, name, role, secret_sha256, prefix, created_by, expires_at, revoked_at)
		VALUES ($1, $2, $3, 'org_auditor', $4, $5, $6, now() + $7::interval, CASE WHEN $8 THEN now() END)`,
		uuid.Must(uuid.NewV7()), org, fmt.Sprintf("tok%d", n), []byte(uuid.NewString()), fmt.Sprintf("pdk_%08d", n), creator, expires, revoked)
}

// TestComplianceAPITokenCount (plan M21 amendment 2026-12-09 a point 5): the api role counts the active API tokens of
// the organization of its context through the definer function, as the token list does; no context fails; the
// grantees are exactly the api and the worker role, and the platform role is refused.
func TestComplianceAPITokenCount(t *testing.T) {
	h := newComplianceHarness(t)
	ctx := context.Background()
	a, b := h.org(t), h.org(t)
	h.complianceTokens(t, a, 1, 1, 1)
	h.complianceTokens(t, b, 1, 0, 0)

	as := func(role string, org *uuid.UUID, stmt string, dest ...any) error {
		t.Helper()
		tx, err := h.super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
			t.Fatal(err)
		}
		if org != nil {
			if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
				t.Fatal(err)
			}
		}
		return tx.QueryRow(ctx, stmt).Scan(dest...)
	}
	for _, org := range []uuid.UUID{a, b} {
		var counted, listed int
		if err := as("paddock_api", &org, "SELECT paddock_compliance_active_api_tokens(10001)", &counted); err != nil {
			t.Fatal(err)
		}
		if err := as("paddock_api", &org, "SELECT count(*) FROM api_token_listed WHERE status = 'active'", &listed); err != nil {
			t.Fatal(err)
		}
		if counted != 1 || listed != 1 {
			t.Fatalf("organization %s: function %d, token list %d, want 1 and 1", org, counted, listed)
		}
	}
	var n int
	if err := as("paddock_api", nil, "SELECT paddock_compliance_active_api_tokens(10001)", &n); err == nil {
		t.Fatal("the api role counted without paddock.org_id, want an error")
	}
	var pgErr *pgconn.PgError
	if err := as("paddock_platform", &a, "SELECT paddock_compliance_active_api_tokens(10001)", &n); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("paddock_platform: %v, want insufficient_privilege (42501)", err)
	}

	rows, err := h.super.Query(ctx, `SELECT r.rolname FROM pg_roles r
		JOIN pg_proc p ON p.oid = 'paddock_compliance_active_api_tokens(integer)'::regprocedure
		WHERE r.rolname LIKE 'paddock\_%' AND NOT r.rolsuper AND r.oid <> p.proowner AND has_function_privilege(r.oid, p.oid, 'EXECUTE')
		ORDER BY r.rolname`)
	if err != nil {
		t.Fatal(err)
	}
	grantees, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || strings.Join(grantees, ",") != "paddock_api,paddock_worker" {
		t.Fatalf("grantees %v (%v), want paddock_api and paddock_worker", grantees, err)
	}
}

func problemStatus(err error) int {
	var p *problem.Error
	if errors.As(err, &p) {
		return p.Status
	}
	return 0
}

// TestComplianceDashboard (plan M21 §3.5): the live numbers are computed in the api role, the stored days are listed,
// read and exported by every organization role of their organization only, and every export is recorded.
func TestComplianceDashboard(t *testing.T) {
	h := newComplianceHarness(t)
	ctx := context.Background()
	org, other := h.org(t), h.org(t)
	now := time.Now().UTC()
	h.device(t, org, "active", `{"disk":{"state":"compliant"}}`, now)
	h.complianceTokens(t, org, 2, 1, 1)
	days := []time.Time{now.AddDate(0, 0, -2), now.AddDate(0, 0, -1), now}
	for i, d := range days {
		if i == 2 {
			// A different number on the last day, so that its hash differs from the earlier days'.
			h.device(t, org, "pending", "", now)
		}
		if ok, err := h.snapshots.Record(systemCtx(org), d); err != nil || !ok {
			t.Fatalf("recorded %v (%v)", ok, err)
		}
	}
	if ok, err := h.snapshots.Record(systemCtx(other), now); err != nil || !ok {
		t.Fatalf("recorded %v (%v)", ok, err)
	}
	dash := app.NewComplianceDashboard(h.apiRunner, h.api)
	dash.SetClock(func() time.Time { return now })

	for _, role := range []principal.Role{principal.RoleOrgAdmin, principal.RoleOrgOperator, principal.RoleOrgAuditor} {
		ctx := adminCtx(org, role, string(role))
		m, err := dash.Current(ctx)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if m.Devices.Active != 1 || m.Encryption.Compliant != 1 || m.Access.APITokensActive != 2 {
			t.Fatalf("%s: live metrics %+v", role, m)
		}
		page := app.ListPage{Sort: "day", Offset: 0, Limit: 10}
		listed, err := dash.List(ctx, app.ComplianceSnapshotQuery{Page: page})
		if err != nil || listed.Count != 3 || len(listed.Items) != 3 || !listed.Items[0].Day.Before(listed.Items[2].Day) {
			t.Fatalf("%s: list %d/%d (%v)", role, listed.Count, len(listed.Items), err)
		}
	}
	if _, err := dash.Current(context.Background()); problemStatus(err) != 401 {
		t.Fatalf("live view without a principal: %v", err)
	}
	if _, err := dash.Current(adminCtx(org, principal.RolePlatform, "pa")); problemStatus(err) != 403 {
		t.Fatalf("live view as the platform role: %v", err)
	}

	admin := adminCtx(org, principal.RoleOrgAuditor, "auditor")
	from, to := days[1].Truncate(24*time.Hour), days[2].Truncate(24*time.Hour)
	ranged, err := dash.List(admin, app.ComplianceSnapshotQuery{From: &from, To: &to, Page: app.ListPage{Sort: "-day", Limit: 10}})
	if err != nil || ranged.Count != 2 || !ranged.Items[0].Day.Equal(to) {
		t.Fatalf("range %d (%v)", ranged.Count, err)
	}
	rows := h.snapshotRows(t, org)
	prefix := "%" + rows[2].sum[:12] + "%"
	hashed, err := dash.List(admin, app.ComplianceSnapshotQuery{Page: app.ListPage{Sort: "-day", Limit: 10, QPattern: &prefix}})
	if err != nil || hashed.Count != 1 || hashed.Items[0].MetricsSha256 != rows[2].sum {
		t.Fatalf("hash search %d (%v)", hashed.Count, err)
	}
	got, err := dash.Get(admin, to)
	if err != nil || got.MetricsSha256 != rows[2].sum || got.SealedEventID != rows[2].sealedEventID {
		t.Fatalf("day %v: %+v (%v)", to, got, err)
	}
	if _, err := dash.Get(admin, to.AddDate(0, 0, 1)); problemStatus(err) != 404 {
		t.Fatalf("a day without a snapshot: %v", err)
	}
	if _, err := dash.Get(adminCtx(other, principal.RoleOrgAuditor, "other"), days[0].Truncate(24*time.Hour)); problemStatus(err) != 404 {
		t.Fatalf("another organization's day: %v", err)
	}

	first := days[0].Truncate(24 * time.Hour)
	exp, err := dash.Export(admin, first, to, app.AccessReviewCSV)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(exp.CSV)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "day,taken_at,schema,metrics_sha256,sealed_event_id,devices_active") ||
		!strings.Contains(lines[3], rows[2].sum) || !strings.HasPrefix(lines[3], to.Format(time.DateOnly)+",") ||
		!strings.Contains(exp.Filename, first.Format(time.DateOnly)+"-"+to.Format(time.DateOnly)+".csv") {
		t.Fatalf("csv export %q for %s", exp.CSV, exp.Filename)
	}
	if js, err := dash.Export(admin, first, to, app.AccessReviewJSON); err != nil || len(js.Snapshots) != 3 {
		t.Fatalf("json export %d (%v)", len(js.Snapshots), err)
	}
	if _, err := dash.Export(admin, first, first.AddDate(0, 0, app.ComplianceExportMaxDays), app.AccessReviewCSV); problemStatus(err) != 422 {
		t.Fatalf("401 days: %v", err)
	}
	if _, err := dash.Export(admin, first.AddDate(0, 0, app.ComplianceExportMaxDays-1), first, app.AccessReviewCSV); problemStatus(err) != 400 {
		t.Fatalf("range that ends before it starts: %v", err)
	}
	if _, err := dash.Export(admin, first, first.AddDate(0, 0, app.ComplianceExportMaxDays-1), app.AccessReviewJSON); err != nil {
		t.Fatalf("400 days: %v", err)
	}
	var success, failure int
	for outcome, dest := range map[string]*int{"success": &success, "failure": &failure} {
		if err := h.super.QueryRow(ctx, "SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'compliance.exported' AND outcome = $2",
			org, outcome).Scan(dest); err != nil {
			t.Fatal(err)
		}
	}
	if success != 3 || failure != 2 {
		t.Fatalf("%d successful and %d failed export events, want 3 and 2", success, failure)
	}
	var params map[string]any
	if err := h.super.QueryRow(ctx, `SELECT params FROM action WHERE organization_id = $1 AND code = 'compliance.exported'
		AND outcome = 'success' ORDER BY started_at LIMIT 1`, org).Scan(&params); err != nil {
		t.Fatal(err)
	}
	if params["from"] != first.Format(time.DateOnly) || params["to"] != to.Format(time.DateOnly) || params["format"] != "csv" ||
		params["snapshots"] != float64(3) {
		t.Fatalf("export event params %v", params)
	}
	if _, err := dash.Export(adminCtx(org, principal.RolePlatform, "pa"), first, to, app.AccessReviewCSV); problemStatus(err) != 403 {
		t.Fatalf("export as the platform role: %v", err)
	}
}
