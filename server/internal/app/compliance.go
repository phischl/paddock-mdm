package app

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/compliance"
	"github.com/phischl/paddock-mdm/server/internal/domain/finding"
	"github.com/phischl/paddock-mdm/server/internal/domain/patchsla"
	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// ComplianceSnapshotRetentionDays is how long a compliance snapshot is kept (plan M21 decision 17, ADR 0032).
const ComplianceSnapshotRetentionDays = 1095

// StoreComplianceSnapshot is the store name of the compliance snapshots in retention.purged (plan M21 decision 17).
const StoreComplianceSnapshot = "compliance_snapshot"

// tamperOpenAge is the age from which a live tamper finding counts in tamper_open_older_7d: 168 hours, not calendar
// days (plan M21 amendment 2026-12-08 a point 7).
const tamperOpenAge = 168 * time.Hour

// liveFindingStatuses are the statuses of a finding that is not closed, as the findings list filters them.
var liveFindingStatuses = []string{string(finding.StatusOpen), string(finding.StatusAcknowledged), string(finding.StatusInProgress)}

// ComplianceSnapshots records the organization's daily compliance snapshot, sealed by compliance.snapshot_recorded
// (plan M21 decision 14).
type ComplianceSnapshots struct {
	runner *ActionRunner
}

// NewComplianceSnapshots creates the use case.
func NewComplianceSnapshots(runner *ActionRunner) *ComplianceSnapshots {
	return &ComplianceSnapshots{runner: runner}
}

// Record stores the snapshot of the UTC day of now for the organization of ctx (system principal) and records
// compliance.snapshot_recorded in the same transaction; the row names the event as sealed_event_id. A day that has its
// snapshot computes nothing; when a concurrent replica stores the day first, nothing is recorded. It reports whether
// this call recorded the snapshot.
func (c *ComplianceSnapshots) Record(ctx context.Context, now time.Time) (bool, error) {
	day := audit.Timestamp(now).Truncate(24 * time.Hour)
	org, err := orgOf(ctx)
	if err != nil {
		return false, err
	}
	spec := ActionSpec{Code: audit.CodeComplianceSnapshotRecorded, Target: &audit.Target{Type: "organization", ID: org.String()}}
	return c.runner.RecordOnceWith(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		// The round runs every 15 minutes; a day that has its snapshot must not compute the numbers again.
		if taken, err := q.ComplianceSnapshotTaken(ctx, day); err != nil || taken {
			return false, err
		}
		m, err := complianceMetricsIn(ctx, q, now)
		if err != nil {
			return false, err
		}
		doc, err := m.Canonical()
		if err != nil {
			return false, err
		}
		sum, err := m.SHA256()
		if err != nil {
			return false, err
		}
		n, err := q.InsertComplianceSnapshot(ctx, pgstore.InsertComplianceSnapshotParams{OrganizationID: org, Day: day,
			Schema: compliance.Schema, Metrics: doc, MetricsSha256: sum, SealedEventID: rec.ActionID()})
		if err != nil || n != 1 {
			return false, err
		}
		rec.SetParam("day", day.Format(time.DateOnly))
		rec.SetParam("schema", compliance.Schema)
		rec.SetParam("metrics_sha256", sum)
		rec.SetParam("devices_active", m.Devices.Active)
		rec.SetParam("encryption_compliant", m.Encryption.Compliant)
		rec.SetParam("agent_current", m.Agent.Current)
		rec.SetParam("contact_stale_critical", m.Contact.StaleCritical)
		rec.SetParam("updates_security_overdue", m.Updates.SecurityOverdue)
		rec.SetParam("vulnerabilities_devices_past_sla", m.Vulnerabilities.DevicesPastSLA)
		rec.SetParam("baseline_devices_all_passing", m.Baseline.DevicesAllPassing)
		rec.SetParam("findings_tamper_open", m.Findings.TamperOpen)
		return true, nil
	})
}

// complianceMetricsIn computes the metrics of the organization of the transaction at now, each number from the source
// of plan M21 amendment 2026-12-08 a point 5. It is the only implementation: the snapshot and the live compliance view
// both call it. Numbers counted in SQL with now() use the transaction's time; the 168-hour tamper count and the patch
// SLA use now.
func complianceMetricsIn(ctx context.Context, q *pgstore.Queries, now time.Time) (compliance.Metrics, error) {
	var m compliance.Metrics
	devices, err := q.OverviewDevices(ctx)
	if err != nil {
		return m, fmt.Errorf("compliance devices: %w", err)
	}
	m.Devices = compliance.Devices{Active: int(devices.Active), Pending: int(devices.Pending), Quarantined: int(devices.Quarantined)}
	m.Contact = compliance.Contact{StaleWarning: int(devices.Silent), StaleCritical: int(devices.SilentCritical)}
	config, err := q.OverviewConfiguration(ctx)
	if err != nil {
		return m, fmt.Errorf("compliance configuration: %w", err)
	}
	m.Devices.ReportOnly = int(config.ReportOnlyDevices)
	m.Configuration.DevicesFailed = int(config.FailedDevices)
	enc, err := q.OverviewEncryption(ctx)
	if err != nil {
		return m, fmt.Errorf("compliance encryption: %w", err)
	}
	m.Encryption = compliance.Encryption{Compliant: int(enc.Encrypted), NotEncrypted: int(enc.NotEncrypted),
		Partial: int(enc.Partial), NotReported: int(enc.NotReported)}
	updates, err := q.OverviewUpdates(ctx)
	if err != nil {
		return m, fmt.Errorf("compliance updates: %w", err)
	}
	m.Agent = compliance.Agent{Current: int(updates.AgentOnCurrent), Outdated: int(updates.AgentOutdated)}
	m.Updates.RebootPending = int(updates.RebootRequired)
	overdue, err := q.CountDevices(ctx, pgstore.CountDevicesParams{
		States: []string{"active"}, SecurityOverdueWindow: securityOverdueInterval(), CountLimit: countLimit,
	})
	if err != nil {
		return m, fmt.Errorf("compliance security updates overdue: %w", err)
	}
	m.Updates.SecurityOverdue = int(overdue)
	if m.Vulnerabilities, err = complianceVulnerabilities(ctx, q, now); err != nil {
		return m, err
	}
	if m.Baseline, err = complianceBaseline(ctx, q); err != nil {
		return m, err
	}
	if m.Findings, err = complianceFindings(ctx, q, now); err != nil {
		return m, err
	}
	if m.Access, err = complianceAccess(ctx, q); err != nil {
		return m, err
	}
	return m, nil
}

func complianceVulnerabilities(ctx context.Context, q *pgstore.Queries, now time.Time) (compliance.Vulnerabilities, error) {
	var out compliance.Vulnerabilities
	critical, err := q.CountVulnerabilities(ctx, pgstore.CountVulnerabilitiesParams{Severities: []string{patchsla.SeverityCritical}, CountLimit: countLimit})
	if err != nil {
		return out, fmt.Errorf("compliance critical CVEs: %w", err)
	}
	high, err := q.CountVulnerabilities(ctx, pgstore.CountVulnerabilitiesParams{Severities: []string{patchsla.SeverityHigh}, CountLimit: countLimit})
	if err != nil {
		return out, fmt.Errorf("compliance high CVEs: %w", err)
	}
	// The devices past the SLA depend on the devices and their findings only, which patchFindingsInput reads; the
	// groups and pins of the full report do not change the number.
	in, err := patchFindingsInput(ctx, q, uuid.NullUUID{}, now)
	if err != nil {
		return out, err
	}
	out = compliance.Vulnerabilities{CVEsCritical: int(critical), CVEsHigh: int(high), DevicesPastSLA: patchsla.Compute(in).Summary.Breached}
	return out, nil
}

// complianceBaseline counts the checks as the baseline page does and the devices over the applicable checks (plan M21
// amendment 2026-12-08 a point 6).
func complianceBaseline(ctx context.Context, q *pgstore.Queries) (compliance.Baseline, error) {
	out := compliance.Baseline{Checks: []compliance.Check{}}
	catalog, err := inventory.Baseline()
	if err != nil {
		return out, err
	}
	overview, err := baselineOverviewIn(ctx, q, catalog)
	if err != nil {
		return out, fmt.Errorf("compliance baseline: %w", err)
	}
	var applicable []string
	for _, c := range overview.Checks {
		check := compliance.Check{Key: c.Key, Passing: c.Passing, Failing: c.Failing, Unanswered: c.Unanswered}
		if c.Excepted {
			check.Excepted = 1
		} else {
			applicable = append(applicable, c.Key)
		}
		out.Checks = append(out.Checks, check)
	}
	if !overview.Enabled {
		return out, nil
	}
	out.Enabled = 1
	if len(applicable) == 0 {
		return out, nil
	}
	totals, err := q.BaselineDeviceTotals(ctx, applicable)
	if err != nil {
		return out, fmt.Errorf("compliance baseline device totals: %w", err)
	}
	out.DevicesEvaluated, out.DevicesAllPassing = int(totals.Evaluated), int(totals.AllPassing)
	return out, nil
}

func complianceFindings(ctx context.Context, q *pgstore.Queries, now time.Time) (compliance.Findings, error) {
	var out compliance.Findings
	kind := string(finding.KindTamper)
	open, err := q.CountFindings(ctx, pgstore.CountFindingsParams{Kind: &kind, Statuses: liveFindingStatuses, CountLimit: countLimit})
	if err != nil {
		return out, fmt.Errorf("compliance tamper findings: %w", err)
	}
	older, err := q.CountLiveTamperFindingsOpenedBefore(ctx, pgstore.CountLiveTamperFindingsOpenedBeforeParams{
		OpenedBefore: now.Add(-tamperOpenAge), CountLimit: countLimit})
	if err != nil {
		return out, fmt.Errorf("compliance old tamper findings: %w", err)
	}
	return compliance.Findings{TamperOpen: int(open), TamperOpenOlder7d: int(older)}, nil
}

func complianceAccess(ctx context.Context, q *pgstore.Queries) (compliance.Access, error) {
	var out compliance.Access
	members, err := q.ListOrganizationRoleMembers(ctx)
	if err != nil {
		return out, fmt.Errorf("compliance role members: %w", err)
	}
	for _, r := range members {
		switch principal.Role(r.Role) {
		case principal.RoleOrgAdmin:
			out.OrgAdmins++
		case principal.RoleOrgOperator:
			out.OrgOperators++
		case principal.RoleOrgAuditor:
			out.OrgAuditors++
		}
	}
	tokens, err := q.CountApiTokens(ctx, pgstore.CountApiTokensParams{Statuses: []string{"active"}, CountLimit: countLimit})
	if err != nil {
		return out, fmt.Errorf("compliance API tokens: %w", err)
	}
	out.APITokensActive = int(tokens)
	return out, nil
}
