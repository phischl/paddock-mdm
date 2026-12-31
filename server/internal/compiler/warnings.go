package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
)

// Compile warning codes (architect decisions A10-9 and A10-10): stable English identifiers the portal localizes. They
// name what the compiler shortened or dropped from a device's bundle against what an administrator assigned.
const (
	// WarningAudienceTruncated: the audience of an available package named more users than a bundle carries; the
	// first bundle.MaxSoftwareAudience by user name keep it (plan M13b Q13).
	WarningAudienceTruncated = "audience_truncated"
	// WarningFlatpakForbidden: an APT entry forbids or uninstalls flatpak on the device, so its required or available
	// Flatpak application is left out (A10-9).
	WarningFlatpakForbidden = "flatpak_forbidden"
	// WarningFlatpakUsersTruncated: a user-scope Flatpak application with intent required, forbid or uninstall
	// targeted more users on the device than a bundle carries; the first bundle.MaxSoftwareAudience by user name keep
	// it (architect decision A10-11).
	WarningFlatpakUsersTruncated = "flatpak_users_truncated"
	// WarningAgentTooOld: the device's agent is older than a configuration item needs, so the item is left out
	// (plan M22 decision 7); params resource (the bundle resource ID) and required_version.
	WarningAgentTooOld = "agent_too_old"
	// WarningBundleTooLarge: the device's next bundle exceeded MaxEnvelopeBytes and was not published, so the device
	// keeps its previous bundle (plan M22 decisions 66 and 67); params bytes (the envelope bound) and limit. It is kept
	// next to the warnings of the current bundle, outside maxDeviceWarnings, with the created_at of the first refusal.
	WarningBundleTooLarge = "bundle_too_large"
	// WarningUnitRefused: a stored managed unit fails policy.ValidateManagedUnit, so it is left out (plan M22 decision
	// 72); params unit.
	WarningUnitRefused = "unit_refused"
	// WarningTriggerRefused: a stored file trigger fails policy.ValidateTrigger, so the file reaches the device without
	// it (plan M22 decision 123); params resource (the bundle resource ID) and trigger.
	WarningTriggerRefused = "trigger_refused"
	// WarningWatchedUnitRefused: a stored watched unit is not a service unit name the agent accepts, so it is left out
	// of the watch section (plan M22 decision 124); params unit.
	WarningWatchedUnitRefused = "watched_unit_refused"
)

// maxDeviceWarnings bounds the warnings one compile stores for a device, so a catalog with many assignments cannot
// grow the table without limit; the rest are logged only.
const maxDeviceWarnings = 100

// compileWarning is one warning of a device's compile, for the assignment and catalog entry it concerns (both invalid
// when it concerns the device only). params hold its values; never user names.
type compileWarning struct {
	code       string
	assignment uuid.NullUUID
	entry      uuid.NullUUID
	params     map[string]any
}

// assignmentWarnings returns one warning with code and params for each assignment in assignments.
func assignmentWarnings(assignments []pgstore.SoftwareAssignment, code string, params map[string]any) []compileWarning {
	out := make([]compileWarning, 0, len(assignments))
	for _, a := range assignments {
		out = append(out, compileWarning{code: code, assignment: uuid.NullUUID{UUID: a.ID, Valid: true},
			entry: uuid.NullUUID{UUID: a.CatalogEntryID, Valid: true}, params: params})
	}
	return out
}

// deviceWarnings are the compile warnings of a device with the bundle seq they belong to: the seq the compile saw
// when the device was unchanged, the seq it committed when it published a bundle.
type deviceWarnings struct {
	seq      int64
	warnings []compileWarning
	// tooLarge: the compile refused the device's bundle; warnings is only its bundle_too_large, which joins the rows
	// of the current bundle instead of replacing them.
	tooLarge bool
	// readAt is the stamp of the compile's snapshot read (CompileReadAt), which orders writes at the same seq.
	readAt time.Time
	// keepRows: the render was blocked; the compile stamps its judgement but leaves the warning rows of the bundle the
	// device keeps (PDK-923a).
	keepRows bool
	// published: the compile committed the bundle at seq. Only a judgement (a kept bundle) that finds the seq moved
	// on reports the device as moved (PDK-923a).
	published bool
}

// recordWarnings replaces the stored warnings of every device in warnings with those of its latest compile, so the
// table holds the current state only. A device missing from warnings keeps its rows: its bundle was not published, and
// the device keeps its previous bundle with its warnings; so does a blocked one (keepRows), which is only stamped. A
// device whose bundle_seq moved on since the compile keeps its rows too: a concurrent compile published a newer bundle
// and owns its warnings, which an outdated compile must neither overwrite nor delete. So does a device whose rows a
// compile with a newer snapshot wrote at the same bundle_seq (PDK-923).
//
// It returns the devices whose bundle_seq moved on under a judgement of this compile: a compile with an older snapshot
// published in between, possibly from outdated inputs, so the caller recompiles them (PDK-923a).
func (c *Compiler) recordWarnings(ctx context.Context, org uuid.UUID, warnings map[uuid.UUID]deviceWarnings) ([]uuid.UUID, error) {
	// Row locks in id order, the order of ListCompileTargets that recordPlatform and recordDenialLocks follow, so two
	// compiles cannot deadlock.
	devices := slices.SortedFunc(maps.Keys(warnings), func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	var moved []uuid.UUID
	// Short transactions of writeBatch devices (plan M17 amendment r point 7); each device's write stands alone.
	for batch := range slices.Chunk(devices, c.writeBatch) {
		var batchMoved []uuid.UUID
		if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			batchMoved = nil
			for _, device := range batch {
				m, err := recordDeviceWarnings(ctx, q, org, device, warnings[device])
				if err != nil {
					return err
				}
				if m {
					batchMoved = append(batchMoved, device)
				}
			}
			return nil
		}); err != nil {
			return moved, err
		}
		moved = append(moved, batchMoved...)
	}
	return moved, nil
}

// recordDeviceWarnings replaces the stored warnings of device with dw unless its bundle_seq moved on or a compile with
// a newer snapshot already wrote them at this bundle_seq. A refused bundle (dw.tooLarge) keeps the rows of the current
// bundle and only updates or inserts its bundle_too_large row; a blocked render (dw.keepRows) only stamps. moved
// reports a bundle_seq that moved on under a judgement (dw not published).
func recordDeviceWarnings(ctx context.Context, q *pgstore.Queries, org, device uuid.UUID, dw deviceWarnings) (moved bool, err error) {
	locked, err := q.LockDeviceBundleSeq(ctx, device)
	if db.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock device bundle seq: %w", err)
	}
	if locked.BundleSeq != dw.seq {
		// No clock decides here: the publisher may have been the newer compile, and then the recompile finds the
		// bundle unchanged; when it was the older one, its bundle carries outdated inputs (PDK-923a, order 2).
		return !dw.published, nil
	}
	// An unchanged bundle keeps its seq while its warnings change (an audience shrinks, a configuration outgrows
	// MaxEnvelopeBytes), so the seq alone cannot tell an outdated compile from a current one; the snapshot stamp can.
	// Skipping here covers the bundle_too_large row and the created_at carry of secrets_carried alike (plan M22
	// decision 91).
	if locked.CompileWarningsReadAt != nil && locked.CompileWarningsReadAt.After(dw.readAt) {
		return false, nil
	}
	if err := q.SetCompileWarningsReadAt(ctx, pgstore.SetCompileWarningsReadAtParams{ID: device, ReadAt: &dw.readAt}); err != nil {
		return false, fmt.Errorf("set compile warnings read at: %w", err)
	}
	if dw.keepRows {
		return false, nil
	}
	if dw.tooLarge {
		return false, recordTooLarge(ctx, q, org, device, dw.warnings)
	}
	carriedSince, err := q.ListCarriedWarningsSince(ctx, device)
	if err != nil {
		return false, fmt.Errorf("list carried warnings: %w", err)
	}
	since := make(map[string]time.Time, len(carriedSince))
	for _, r := range carriedSince {
		since[r.ResourceID] = r.CreatedAt
	}
	if err := q.DeleteCompileWarnings(ctx, device); err != nil {
		return false, fmt.Errorf("delete compile warnings: %w", err)
	}
	// secrets_carried rows are outside the cap: each names a resource the device runs in an older version, which the
	// attention list must never lose (plan M22 decision 91).
	var ws, carried []compileWarning
	for _, w := range dw.warnings {
		if w.code == WarningSecretsCarried {
			carried = append(carried, w)
		} else {
			ws = append(ws, w)
		}
	}
	if len(ws) > maxDeviceWarnings {
		slog.WarnContext(ctx, "compile warnings of a device beyond the stored limit are logged only", "device_id", device,
			"warnings", len(ws), "stored", maxDeviceWarnings)
		ws = ws[:maxDeviceWarnings]
	}
	for _, w := range append(ws, carried...) {
		params, err := json.Marshal(w.params)
		if err != nil {
			return false, fmt.Errorf("encode compile warning params: %w", err)
		}
		row := pgstore.InsertCompileWarningParams{OrganizationID: org, DeviceID: device,
			AssignmentID: w.assignment, CatalogEntryID: w.entry, Code: w.code, Params: params}
		if w.code == WarningSecretsCarried {
			if at, ok := since[fmt.Sprint(w.params["resource_id"])]; ok {
				row.CreatedAt = &at
			}
		}
		if err := q.InsertCompileWarning(ctx, row); err != nil {
			return false, fmt.Errorf("insert compile warning: %w", err)
		}
	}
	return false, nil
}

// recordTooLarge stores the bundle_too_large warning of a refused bundle. An existing row keeps its created_at, so the
// attention since is the first refusal of the current series (plan M22 decision 67); the device's row lock from
// LockDeviceBundleSeq serializes the update-or-insert.
func recordTooLarge(ctx context.Context, q *pgstore.Queries, org, device uuid.UUID, ws []compileWarning) error {
	for _, w := range ws {
		params, err := json.Marshal(w.params)
		if err != nil {
			return fmt.Errorf("encode compile warning params: %w", err)
		}
		n, err := q.UpdateCompileWarningParams(ctx, pgstore.UpdateCompileWarningParamsParams{DeviceID: device, Code: w.code, Params: params})
		if err != nil {
			return fmt.Errorf("update compile warning: %w", err)
		}
		if n > 0 {
			continue
		}
		if err := q.InsertCompileWarning(ctx, pgstore.InsertCompileWarningParams{OrganizationID: org, DeviceID: device,
			Code: w.code, Params: params}); err != nil {
			return fmt.Errorf("insert compile warning: %w", err)
		}
	}
	return nil
}
