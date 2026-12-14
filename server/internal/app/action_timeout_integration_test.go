package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestRunTxTransactionTimeout: an action whose transaction PostgreSQL ends for exceeding transaction_timeout returns
// ErrTransactionTimeout, records its one event as failure with error code transaction_timeout in a new transaction,
// and leaves none of its changes (plan M17 amendment r point 5).
func TestRunTxTransactionTimeout(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	// Only the insert of the group may time out: a cap on the pool would also bound the failure record (PDK-1284).
	pgtest.TimeOutOn(t, h.super, "device_group", "NEW.name = 'timed-out'")
	err := h.runner.RunTx(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec,
		createGroup("timed-out"))
	if !errors.Is(err, db.ErrTransactionTimeout) {
		t.Fatalf("RunTx = %v, want ErrTransactionTimeout", err)
	}
	expectOne(t, h, audit.OutcomeFailure, "transaction_timeout")
	var n int
	if err := h.super.QueryRow(ctx, "SELECT count(*) FROM device_group WHERE name = 'timed-out' AND organization_id = $1",
		h.org).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the timed-out action's change was committed (%d rows, %v)", n, err)
	}
}
