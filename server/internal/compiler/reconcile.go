package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/software"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// ReconcileInterval is how often the bundle pointers are rewritten from PostgreSQL (plan M2a decision 13, risk R2).
const ReconcileInterval = 60 * time.Second

// RunReconcile rewrites bp: for the newest bundle of every device every ReconcileInterval, so a Valkey failure
// after a commit or an emptied Valkey heals itself, and recompiles devices whose agent reports another bundle schema
// than their latest bundle has (an agent update to schema 2, plan M3a decision 14a). When the keys object of v2
// bundles changed (a key rotation, or the first round after start), it recompiles every organization once, so
// devices receive the new keys (plan M4a decision 5), and likewise when the inventory section changed (a new fleetd
// package, plan M5a decision 3); unchanged devices keep their bundle version. It also recompiles a device whose bundle
// still names a denial whose re-request lock ended, so the user may ask again (architect decision A10-27).
func (c *Compiler) RunReconcile(ctx context.Context) {
	for {
		if err := c.Reconcile(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "bundle pointer reconcile failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(ReconcileInterval):
		}
	}
}

// Reconcile rewrites the bundle pointers of every organization.
func (c *Compiler) Reconcile(ctx context.Context) error {
	orgs, err := c.pool.OrganizationIDs(principal.With(ctx, principal.Principal{Kind: principal.KindSystem}))
	if err != nil {
		return err
	}
	keys, err := c.keys(ctx)
	if err != nil {
		return err
	}
	// The fleetd package is platform data; any organization's transaction reads it.
	if len(orgs) > 0 {
		err = c.pool.InOrg(systemContext(ctx, orgs[0]), func(ctx context.Context, q *pgstore.Queries) error {
			if keys.Inventory, err = c.inventory(ctx, q); err != nil {
				return err
			}
			if keys.Supervisor, err = supervisorPackages(ctx, q); err != nil {
				return err
			}
			return c.himmelblauTarget(ctx, q)
		})
		if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	keysChanged := digest != c.keysDigest
	if keysChanged {
		c.recompileDue = map[uuid.UUID]bool{}
		for _, org := range orgs {
			c.recompileDue[org] = true
		}
	}
	c.keysDigest = digest
	for org := range c.takeHandedOver() {
		if c.recompileDue == nil {
			c.recompileDue = map[uuid.UUID]bool{}
		}
		c.recompileDue[org] = true
	}
	// One organization's failure (OpenBao refusing to decrypt its secrets, for example) neither holds back the others
	// nor loses its own recompile: it stays due until it succeeds. The first round after a start recompiles every
	// organization, which is what makes the consumers' in-process dirty set crash safe (decisions-alpha13 §M24).
	var errs []error
	for _, org := range orgs {
		if err := c.reconcileOrg(systemContext(ctx, org), c.recompileDue[org]); err != nil {
			errs = append(errs, fmt.Errorf("organization %s: %w", org, err))
			continue
		}
		delete(c.recompileDue, org)
	}
	return errors.Join(errs...)
}

func (c *Compiler) reconcileOrg(ctx context.Context, keysChanged bool) error {
	var latest []pgstore.Bundle
	var outdated, platform, denials []uuid.UUID
	if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if latest, err = q.ListLatestBundles(ctx); err != nil {
			return err
		}
		if outdated, err = q.ListDevicesWithOutdatedSchema(ctx); err != nil {
			return err
		}
		if platform, err = q.ListDevicesWithOutdatedPlatform(ctx); err != nil {
			return err
		}
		now := c.now()
		denials, err = q.ListDevicesWithEndedDenialLock(ctx, pgstore.ListDevicesWithEndedDenialLockParams{
			LockStart: now.Add(-software.RerequestAfterDenial), Now: now,
		})
		return err
	}); err != nil {
		return err
	}
	for _, b := range latest {
		if err := c.cache.PutBundlePointer(ctx, b.DeviceID, pointer(ctx, b)); err != nil {
			return err
		}
	}
	org, _ := principal.From(ctx)
	if keysChanged {
		return c.compileOrg(ctx, org.OrganizationID, []statechange.Event{
			{OrganizationID: org.OrganizationID, Scope: statechange.ScopeOrg, ID: org.OrganizationID},
		})
	}
	outdated = mergeIDs(mergeIDs(outdated, platform), denials)
	if len(outdated) == 0 {
		return nil
	}
	events := make([]statechange.Event, len(outdated))
	for i, d := range outdated {
		events[i] = statechange.Event{OrganizationID: org.OrganizationID, Scope: statechange.ScopeDevice, ID: d}
	}
	slog.InfoContext(ctx, "recompiling devices whose agent schema, agent version, architecture or os-release changed or whose "+
		"bundle names a denial past its re-request lock", "devices", len(outdated))
	return c.compileOrg(ctx, org.OrganizationID, events)
}

// mergeIDs is a followed by the IDs of b that a does not hold.
func mergeIDs(a, b []uuid.UUID) []uuid.UUID {
	for _, id := range b {
		if !slices.Contains(a, id) {
			a = append(a, id)
		}
	}
	return a
}

// pointer is the bundle pointer of b, with the icons the bundle row recorded (architect decision A10-14).
func pointer(ctx context.Context, b pgstore.Bundle) devicecache.BundlePointer {
	var digests map[string]string
	if err := json.Unmarshal(b.Icons, &digests); err != nil {
		// The column is a JSON object of strings; anything else only costs the icons, never the bundle.
		slog.WarnContext(ctx, "bundle icons unreadable; the device shows category glyphs", "device_id", b.DeviceID, "error", err)
		digests = nil
	}
	return devicecache.BundlePointer{Version: b.Version, SHA256: hex.EncodeToString(b.EnvelopeSha256), ObjectKey: b.ObjectKey,
		Icons: iconKeys(b.OrganizationID, digests)}
}
