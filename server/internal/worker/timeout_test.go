package worker

import (
	"context"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// TestConsumerRequeuesOnTransactionTimeout: a message whose transaction PostgreSQL ends for exceeding
// transaction_timeout is not acknowledged but requeued, nothing of it is written, and its redelivery is processed
// (plan M17 amendment r point 5: at-least-once, idempotent consumers).
func TestConsumerRequeuesOnTransactionTimeout(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	secret, _ := f.token(t, true)
	req, body := f.message(t, secret)
	// Only the insert of the device may time out: a cap on the pool would also bound the lookup before it and the
	// failure record after it (PDK-1284).
	lift := pgtest.TimeOutOn(t, f.super, "device", "NEW.id = '"+req.EnrollmentID.String()+"'")

	timedOut := NewEnrollment(app.NewEnrollments(app.NewActionRunner(f.pool, nil, httpx.RequestID), f.pool), f.cache)
	if o := timedOut.process(ctx, req.EnrollmentID.String(), body); o != retry {
		t.Fatalf("outcome of the timed-out delivery %v, want retry", o)
	}
	if n := f.count(t, "SELECT count(*) FROM device WHERE id = $1", req.EnrollmentID); n != 0 {
		t.Fatalf("the timed-out delivery created %d devices", n)
	}

	lift()
	redelivered := NewEnrollment(app.NewEnrollments(app.NewActionRunner(f.pool, nil, httpx.RequestID), f.pool), f.cache)
	if o := redelivered.process(ctx, req.EnrollmentID.String(), body); o != ack {
		t.Fatalf("outcome of the redelivery %v, want ack", o)
	}
	if n := f.count(t, "SELECT count(*) FROM device WHERE id = $1", req.EnrollmentID); n != 1 {
		t.Fatalf("the redelivery created %d devices, want 1", n)
	}
}
