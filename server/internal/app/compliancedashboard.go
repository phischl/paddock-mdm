package app

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/compliance"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// SpecComplianceExported is the export of stored compliance snapshots (plan M21 §3.5); every export is recorded.
var SpecComplianceExported = ActionSpec{Code: audit.CodeComplianceExported, AllowedRoles: RolesRead}

// ComplianceExportMaxDays is the longest range one export covers (plan M21 decision 19).
const ComplianceExportMaxDays = 400

// ComplianceSnapshotQuery selects the stored snapshots: From and To are inclusive days, QPattern matches the hash.
type ComplianceSnapshotQuery struct {
	From, To *time.Time
	Page     ListPage
}

// ComplianceExport is an export of the stored snapshots of a range; Snapshots are in ascending day order.
type ComplianceExport struct {
	Format    string
	Filename  string
	From, To  time.Time
	Snapshots []pgstore.ComplianceSnapshot
	CSV       []byte
}

// ComplianceDashboard reads the compliance numbers of the caller's organization: live and as stored (plan M21 §3.5).
type ComplianceDashboard struct {
	runner *ActionRunner
	org    *db.OrgPool
	now    func() time.Time
}

// NewComplianceDashboard creates the use cases.
func NewComplianceDashboard(runner *ActionRunner, org *db.OrgPool) *ComplianceDashboard {
	return &ComplianceDashboard{runner: runner, org: org, now: time.Now}
}

// Current computes the metrics now, in the same function and the same kind of transaction as the daily snapshot
// (plan M21 amendment 2026-12-08 a point 3). Nothing is stored and nothing is recorded.
func (c *ComplianceDashboard) Current(ctx context.Context) (compliance.Metrics, error) {
	var m compliance.Metrics
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return m, err
	}
	now := c.now()
	err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		m, err = complianceMetricsIn(ctx, q, now)
		return err
	})
	return m, err
}

// List returns one page of the stored snapshots.
func (c *ComplianceDashboard) List(ctx context.Context, query ComplianceSnapshotQuery) (Listed[pgstore.ComplianceSnapshot], error) {
	var out Listed[pgstore.ComplianceSnapshot]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err := q.CountComplianceSnapshots(ctx, pgstore.CountComplianceSnapshotsParams{FromDay: sqlDate(query.From),
			ToDay: sqlDate(query.To), QPattern: query.Page.QPattern, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count compliance snapshots: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListComplianceSnapshots(ctx, pgstore.ListComplianceSnapshotsParams{FromDay: sqlDate(query.From),
			ToDay: sqlDate(query.To), QPattern: query.Page.QPattern, Sort: query.Page.Sort, SkipRows: query.Page.Offset,
			MaxRows: query.Page.Limit})
		if err != nil {
			return fmt.Errorf("list compliance snapshots: %w", err)
		}
		return nil
	})
	return out, err
}

// Get returns the snapshot of a day; a day without one is not found.
func (c *ComplianceDashboard) Get(ctx context.Context, day time.Time) (pgstore.ComplianceSnapshot, error) {
	var s pgstore.ComplianceSnapshot
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return s, err
	}
	err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		s, err = q.GetComplianceSnapshot(ctx, day)
		return notFound(err)
	})
	return s, err
}

// Export returns the stored snapshots of the days from to to as format (AccessReviewJSON or AccessReviewCSV). Every
// export is recorded as compliance.exported with the range and the format.
func (c *ComplianceDashboard) Export(ctx context.Context, from, to time.Time, format string) (ComplianceExport, error) {
	spec := SpecComplianceExported
	if org, err := orgOf(ctx); err == nil {
		spec.Target = &audit.Target{Type: "organization", ID: org.String()}
	}
	var out ComplianceExport
	err := c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		rec.SetParam("from", from.Format(time.DateOnly))
		rec.SetParam("to", to.Format(time.DateOnly))
		rec.SetParam("format", format)
		if format != AccessReviewJSON && format != AccessReviewCSV {
			return problem.InvalidRequest.WithDetail("format must be json or csv")
		}
		if to.Before(from) {
			return problem.InvalidRequest.WithDetail("to must not be before from")
		}
		if days := int(to.Sub(from).Hours()/24) + 1; days > ComplianceExportMaxDays {
			return problem.InvalidRequestUnprocessed.WithDetail(fmt.Sprintf("the range covers %d days, at most %d", days, ComplianceExportMaxDays))
		}
		rows, err := q.ExportComplianceSnapshots(ctx, pgstore.ExportComplianceSnapshotsParams{FromDay: from, ToDay: to})
		if err != nil {
			return fmt.Errorf("export compliance snapshots: %w", err)
		}
		rec.SetParam("snapshots", len(rows))
		org, err := q.GetOrganization(ctx, mustOrg(ctx))
		if err != nil {
			return fmt.Errorf("organization of the compliance export: %w", err)
		}
		out = ComplianceExport{Format: format, From: from, To: to, Snapshots: rows, Filename: fmt.Sprintf(
			"paddock-compliance-%s-%s-%s.%s", org.Slug, from.Format(time.DateOnly), to.Format(time.DateOnly), format)}
		if format == AccessReviewCSV {
			out.CSV, err = complianceCSV(rows)
		}
		return err
	})
	return out, err
}

// complianceCSVColumns are the columns of the CSV export: the day, its seal and the headline numbers of the snapshot
// (the numbers of compliance.snapshot_recorded).
var complianceCSVColumns = []string{"day", "taken_at", "schema", "metrics_sha256", "sealed_event_id", "devices_active",
	"encryption_compliant", "agent_current", "contact_stale_critical", "updates_security_overdue",
	"vulnerabilities_devices_past_sla", "baseline_devices_all_passing", "findings_tamper_open"}

func complianceCSV(rows []pgstore.ComplianceSnapshot) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(complianceCSVColumns); err != nil {
		return nil, fmt.Errorf("write compliance csv: %w", err)
	}
	for _, r := range rows {
		var m compliance.Metrics
		if err := json.Unmarshal(r.Metrics, &m); err != nil {
			return nil, fmt.Errorf("compliance snapshot of %s: %w", r.Day.Format(time.DateOnly), err)
		}
		cells := []string{r.Day.Format(time.DateOnly), ts(r.TakenAt), r.Schema, r.MetricsSha256, r.SealedEventID.String(),
			strconv.Itoa(m.Devices.Active), strconv.Itoa(m.Encryption.Compliant), strconv.Itoa(m.Agent.Current),
			strconv.Itoa(m.Contact.StaleCritical), strconv.Itoa(m.Updates.SecurityOverdue),
			strconv.Itoa(m.Vulnerabilities.DevicesPastSLA), strconv.Itoa(m.Baseline.DevicesAllPassing),
			strconv.Itoa(m.Findings.TamperOpen)}
		for i := range cells {
			cells[i] = csvSafe(cells[i])
		}
		if err := w.Write(cells); err != nil {
			return nil, fmt.Errorf("write compliance csv: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("write compliance csv: %w", err)
	}
	return buf.Bytes(), nil
}
