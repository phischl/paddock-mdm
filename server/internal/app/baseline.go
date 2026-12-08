package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// SpecBaselineSettings is the privileged action settings.baseline_changed (plan M21 decision 7).
var SpecBaselineSettings = ActionSpec{Code: audit.CodeSettingsBaselineChanged, AllowedRoles: RolesAdmin}

// Bounds of an exception's reason (plan M21 decision 7).
const (
	baselineReasonMin = 2
	baselineReasonMax = 500
)

// BaselineException is a check that does not apply to the organization, with the reason an auditor reads.
type BaselineException struct {
	CheckKey  string
	Reason    string
	CreatedAt time.Time
}

// BaselineSettings are the organization's choice of the baseline; UpdatedAt is nil until it was chosen once.
type BaselineSettings struct {
	Enabled    bool
	Exceptions []BaselineException
	UpdatedAt  *time.Time
}

// BaselineExceptionInput is one exception of a PUT.
type BaselineExceptionInput struct{ CheckKey, Reason string }

// BaselineCheckStatus is a check of the catalog with the organization's exception and the counts over its active
// devices; the counts are zero while the baseline is off and for an excepted check.
type BaselineCheckStatus struct {
	inventory.BaselineCheck
	Excepted        bool
	ExceptionReason string
	Passing         int
	Failing         int
	Unanswered      int
}

// BaselineOverview is the baseline of the organization at this moment.
type BaselineOverview struct {
	Enabled bool
	Checks  []BaselineCheckStatus
}

// BaselineResults are the values of the result filter of the devices of a check.
const (
	BaselineResultFailing    = "failing"
	BaselineResultPassing    = "passing"
	BaselineResultUnanswered = "unanswered"
)

// DeviceBaselineItem is the result of one check on one device; Result is failing, passing or unanswered.
type DeviceBaselineItem struct {
	Key, Title, Severity, Result string
	FailingSince                 *time.Time
}

// Baseline are the use cases of the organization's baseline (plan M21 decisions 6 to 9).
type Baseline struct {
	runner *ActionRunner
	org    *db.OrgPool
}

// NewBaseline creates the use cases.
func NewBaseline(runner *ActionRunner, org *db.OrgPool) *Baseline {
	return &Baseline{runner: runner, org: org}
}

// Get returns the organization's choice of the baseline (org_admin, org_operator, org_auditor).
func (b *Baseline) Get(ctx context.Context) (BaselineSettings, error) {
	var out BaselineSettings
	err := b.inOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = loadBaselineSettings(ctx, q)
		return err
	})
	return out, err
}

func loadBaselineSettings(ctx context.Context, q *pgstore.Queries) (BaselineSettings, error) {
	out := BaselineSettings{Exceptions: []BaselineException{}}
	row, err := q.GetOrganizationBaseline(ctx)
	switch {
	case db.IsNoRows(err):
	case err != nil:
		return out, err
	default:
		out.Enabled, out.UpdatedAt = row.Enabled, &row.UpdatedAt
	}
	exceptions, err := q.ListBaselineExceptions(ctx)
	if err != nil {
		return out, err
	}
	for _, e := range exceptions {
		out.Exceptions = append(out.Exceptions, BaselineException{CheckKey: e.CheckKey, Reason: e.Reason, CreatedAt: e.CreatedAt})
	}
	return out, nil
}

// Update replaces the organization's choice of the baseline (audited: settings.baseline_changed with enabled and the
// added and the removed exceptions). The worker deletes the stored results that no longer qualify.
func (b *Baseline) Update(ctx context.Context, enabled bool, in []BaselineExceptionInput) (BaselineSettings, error) {
	spec := SpecBaselineSettings
	if org, err := orgOf(ctx); err == nil {
		spec.Target = &audit.Target{Type: "organization", ID: org.String()}
	}
	spec.Params = map[string]any{"enabled": enabled}
	var out BaselineSettings
	err := b.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		wanted, err := validateBaselineExceptions(in)
		if err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		pr, _ := principal.From(ctx)
		by := uuid.NullUUID{UUID: pr.ID, Valid: pr.ID != uuid.Nil}
		current, err := q.ListBaselineExceptions(ctx)
		if err != nil {
			return err
		}
		have := make(map[string]string, len(current))
		for _, e := range current {
			have[e.CheckKey] = e.Reason
		}
		added, removed := []map[string]string{}, []map[string]string{}
		var drop []string
		for _, e := range current {
			if _, ok := wanted[e.CheckKey]; !ok {
				drop = append(drop, e.CheckKey)
				removed = append(removed, map[string]string{"check_key": e.CheckKey, "reason": e.Reason})
			}
		}
		for _, key := range slices.Sorted(maps.Keys(wanted)) {
			if reason, ok := have[key]; ok && reason == wanted[key] {
				continue
			}
			added = append(added, map[string]string{"check_key": key, "reason": wanted[key]})
			if err := q.UpsertBaselineException(ctx, pgstore.UpsertBaselineExceptionParams{
				OrganizationID: pr.OrganizationID, CheckKey: key, Reason: wanted[key], CreatedBy: by}); err != nil {
				return err
			}
		}
		if len(drop) > 0 {
			if err := q.DeleteBaselineExceptions(ctx, drop); err != nil {
				return err
			}
		}
		if _, err := q.UpsertOrganizationBaseline(ctx, pgstore.UpsertOrganizationBaselineParams{
			OrganizationID: pr.OrganizationID, Enabled: enabled, UpdatedBy: by}); err != nil {
			return err
		}
		rec.SetParam("exceptions_added", added)
		rec.SetParam("exceptions_removed", removed)
		out, err = loadBaselineSettings(ctx, q)
		return err
	})
	return out, err
}

// validateBaselineExceptions checks the keys against the catalog and the reasons against their bounds; it returns the
// reason per key.
func validateBaselineExceptions(in []BaselineExceptionInput) (map[string]string, error) {
	catalog, err := inventory.Baseline()
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(catalog))
	for _, c := range catalog {
		known[c.Key] = true
	}
	out := make(map[string]string, len(in))
	for _, e := range in {
		if !known[e.CheckKey] {
			return nil, fmt.Errorf("check_key %q is not a baseline check", e.CheckKey)
		}
		if _, dup := out[e.CheckKey]; dup {
			return nil, fmt.Errorf("check_key %q is listed twice", e.CheckKey)
		}
		reason := strings.TrimSpace(e.Reason)
		if n := utf8.RuneCountInString(reason); n < baselineReasonMin || n > baselineReasonMax {
			return nil, fmt.Errorf("the reason of %s must have %d to %d characters", e.CheckKey, baselineReasonMin, baselineReasonMax)
		}
		out[e.CheckKey] = reason
	}
	return out, nil
}

// Overview returns the catalog with the organization's exceptions and, while the baseline is on, the counts of
// passing, failing and unanswered devices per check over its active devices (org_admin, org_operator, org_auditor).
func (b *Baseline) Overview(ctx context.Context) (BaselineOverview, error) {
	catalog, err := inventory.Baseline()
	if err != nil {
		return BaselineOverview{}, err
	}
	var out BaselineOverview
	err = b.inOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		out, err = baselineOverviewIn(ctx, q, catalog)
		return err
	})
	return out, err
}

// baselineOverviewIn computes Overview inside an organization transaction; the compliance snapshot counts the checks
// with it too (plan M21 amendment 2026-12-08 a point 3).
func baselineOverviewIn(ctx context.Context, q *pgstore.Queries, catalog []inventory.BaselineCheck) (BaselineOverview, error) {
	var out BaselineOverview
	settings, err := loadBaselineSettings(ctx, q)
	if err != nil {
		return out, err
	}
	out.Enabled = settings.Enabled
	reasons := make(map[string]string, len(settings.Exceptions))
	for _, e := range settings.Exceptions {
		reasons[e.CheckKey] = e.Reason
	}
	counts := map[string]pgstore.BaselineResultCountsRow{}
	total := 0
	if settings.Enabled {
		n, err := q.CountBaselineActiveDevices(ctx)
		if err != nil {
			return out, err
		}
		total = int(n)
		keys := make([]string, len(catalog))
		for i, c := range catalog {
			keys[i] = c.Key
		}
		rows, err := q.BaselineResultCounts(ctx, keys)
		if err != nil {
			return out, err
		}
		for _, r := range rows {
			counts[r.PolicyKey] = r
		}
	}
	for _, c := range catalog {
		s := BaselineCheckStatus{BaselineCheck: c}
		s.ExceptionReason, s.Excepted = reasons[c.Key]
		if settings.Enabled && !s.Excepted {
			r := counts[c.Key]
			s.Passing, s.Failing = int(r.Passing), int(r.Failing)
			s.Unanswered = max(0, total-s.Passing-s.Failing)
		}
		out.Checks = append(out.Checks, s)
	}
	return out, nil
}

// CheckDevices returns a page of the organization's active devices by result of one check (failing, passing or
// unanswered). An unknown key is not_found; a check that is off or excepted has no results, so its list is empty.
func (b *Baseline) CheckDevices(ctx context.Context, key, result string, page ListPage) (Listed[pgstore.ListBaselineCheckDevicesRow], error) {
	var out Listed[pgstore.ListBaselineCheckDevicesRow]
	catalog, err := inventory.Baseline()
	if err != nil {
		return out, err
	}
	if !slices.ContainsFunc(catalog, func(c inventory.BaselineCheck) bool { return c.Key == key }) {
		if _, rerr := RequireOrg(ctx, RolesRead); rerr != nil {
			return out, rerr
		}
		return out, problem.NotFound
	}
	err = b.inOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		sel, err := loadBaselineSelection(ctx, q)
		if err != nil {
			return err
		}
		if _, excepted := sel.Exceptions[key]; !sel.Enabled || excepted {
			return nil
		}
		n, err := q.CountBaselineCheckDevices(ctx, pgstore.CountBaselineCheckDevicesParams{
			PolicyKey: key, QPattern: page.QPattern, Result: result, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count baseline check devices: %w", err)
		}
		out.Count = int(n)
		out.Items, err = q.ListBaselineCheckDevices(ctx, pgstore.ListBaselineCheckDevicesParams{
			PolicyKey: key, QPattern: page.QPattern, Result: result, Sort: page.Sort, SkipRows: page.Offset, MaxRows: page.Limit})
		return err
	})
	return out, err
}

// DeviceResults returns a page of the baseline checks that apply to the organization with the device's result; a
// missing or foreign device is not_found, and the list is empty while the baseline is off.
func (b *Baseline) DeviceResults(ctx context.Context, device uuid.UUID, page ListPage) (Listed[DeviceBaselineItem], error) {
	var out Listed[DeviceBaselineItem]
	catalog, err := inventory.Baseline()
	if err != nil {
		return out, err
	}
	err = b.inOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		ok, err := q.DeviceExists(ctx, device)
		if err != nil {
			return err
		}
		if !ok {
			return problem.NotFound
		}
		sel, err := loadBaselineSelection(ctx, q)
		if err != nil {
			return err
		}
		if !sel.Enabled {
			return nil
		}
		var keys, titles, severities []string
		for _, c := range catalog {
			if _, excepted := sel.Exceptions[c.Key]; !excepted {
				keys, titles, severities = append(keys, c.Key), append(titles, c.Title), append(severities, c.Severity)
			}
		}
		n, err := q.CountDeviceBaseline(ctx, pgstore.CountDeviceBaselineParams{Keys: keys, Titles: titles, QPattern: page.QPattern})
		if err != nil {
			return fmt.Errorf("count device baseline: %w", err)
		}
		out.Count = int(n)
		rows, err := q.ListDeviceBaseline(ctx, pgstore.ListDeviceBaselineParams{Keys: keys, Titles: titles,
			Severities: severities, DeviceID: device, QPattern: page.QPattern, Sort: page.Sort, SkipRows: page.Offset,
			MaxRows: page.Limit})
		for _, r := range rows {
			item := DeviceBaselineItem{Key: r.Key, Title: r.Title, Severity: r.Severity, Result: BaselineResultUnanswered,
				FailingSince: r.FailingSince}
			switch {
			case r.Passing == nil:
			case *r.Passing:
				item.Result = BaselineResultPassing
			default:
				item.Result = BaselineResultFailing
			}
			out.Items = append(out.Items, item)
		}
		return err
	})
	return out, err
}

// loadBaselineSelection reads the selection of the organization of the transaction; Exceptions holds the excepted keys
// without their reasons.
func loadBaselineSelection(ctx context.Context, q *pgstore.Queries) (inventory.BaselineSelection, error) {
	row, err := q.GetBaselineSelection(ctx)
	if err != nil {
		return inventory.BaselineSelection{}, err
	}
	sel := inventory.BaselineSelection{Enabled: row.Enabled, Exceptions: make(map[string]string, len(row.ExceptionKeys))}
	for _, k := range row.ExceptionKeys {
		sel.Exceptions[k] = ""
	}
	return sel, nil
}

func (b *Baseline) inOrg(ctx context.Context, fn func(ctx context.Context, q *pgstore.Queries) error) error {
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return err
	}
	return b.org.InOrg(ctx, fn)
}
