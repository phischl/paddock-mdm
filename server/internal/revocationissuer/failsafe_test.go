package revocationissuer_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/revocation"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
)

// timeOutIssue makes the next transaction that records request id as issued exceed transaction_timeout, and
// returns the function that lifts this again. A trigger on that update lowers the transaction's own
// transaction_timeout (set_config with is_local, as SET LOCAL) and then sleeps until PostgreSQL ends the session.
// The cap is set inside the one transaction instead of on the pool (PDK-1273): a pool cap also bounds the
// issuer's reads, the failure record and the retry, which on a loaded host outlasted it, so the failure event was
// lost. The session ends during the update, so the issuer reads SQLSTATE 25P04 as the answer to that statement.
func (w *world) timeOutIssue(id uuid.UUID) (lift func()) {
	w.t.Helper()
	name := "issue_timeout_" + strings.ReplaceAll(id.String(), "-", "")
	w.exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM set_config('transaction_timeout', '1', true);
			PERFORM pg_sleep(60);
			RETURN NEW;
		END $$`)
	w.exec(`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON revocation_request FOR EACH ROW
		WHEN (NEW.id = '` + id.String() + `' AND NEW.status = 'issued') EXECUTE FUNCTION ` + name + `()`)
	lifted := false
	lift = func() {
		if lifted {
			return
		}
		lifted = true
		w.exec(`DROP TRIGGER ` + name + ` ON revocation_request`)
		w.exec(`DROP FUNCTION ` + name + `()`)
	}
	w.t.Cleanup(lift)
	return lift
}

// TestIssueFailSafeOnTransactionTimeout (plan M17 amendment r, main §65 condition 2): when PostgreSQL ends the
// issuer's transaction for exceeding transaction_timeout, nothing of the revocation exists: the request stays
// approved, no token is recorded or put into cmd:<device_id>, the attempt is recorded as failure with
// transaction_timeout, and the next attempt issues it exactly once with a token the device accepts.
func TestIssueFailSafeOnTransactionTimeout(t *testing.T) {
	w := newWorld(t, true)
	dev := w.device()
	id := w.lock(dev, w.alice)
	lift := w.timeOutIssue(id)

	err := w.issuer.Issue(context.Background(), w.org, id)
	lift()
	if !errors.Is(err, db.ErrTransactionTimeout) {
		t.Fatalf("Issue = %v, want ErrTransactionTimeout", err)
	}
	if s, _ := w.status(id); s != "approved" {
		t.Fatalf("status after the timeout %s, want approved", s)
	}
	if _, ok := w.commands.put[id]; ok {
		t.Fatal("a token reached cmd:<device_id> although its transaction was rolled back")
	}
	var tokens int
	if err := w.super.QueryRow(context.Background(), "SELECT count(*) FROM revocation_request WHERE id = $1 AND (envelope IS NOT NULL OR issued_at IS NOT NULL)",
		id).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 {
		t.Fatal("the rolled-back transaction left a token on the request")
	}
	if got := w.events(id); !slices.Equal(got, []string{"revocation.issued:failure"}) {
		t.Fatalf("events after the timeout %v", got)
	}

	w.issue(id)
	if s, _ := w.status(id); s != "issued" {
		t.Fatalf("status after the retry %s", s)
	}
	cmd, ok := w.commands.put[id]
	if !ok {
		t.Fatal("the retry did not put the token into cmd:<device_id>")
	}
	if tok, err := revocation.Verify(cmd.Envelope, w.trust, dev.String(), time.Now()); err != nil || tok.Action != "lock" || tok.RequestID != id.String() {
		t.Fatalf("token of the retry %+v, %v", tok, err)
	}
	if got := w.events(id); !slices.Equal(got, []string{"revocation.issued:failure", "revocation.issued:success"}) {
		t.Fatalf("events after the retry %v", got)
	}
}

// TestIssueDestroyFailSafeOnTransactionTimeout: a Destroy whose finalizing transaction (escrow rows, signature,
// issue) is ended by transaction_timeout keeps the request approved and the LUKS escrow rows, puts no token into
// cmd:<device_id>, and the retry deletes the rows and issues once. The object store deletion before the
// transaction is idempotent and is repeated.
func TestIssueDestroyFailSafeOnTransactionTimeout(t *testing.T) {
	w := newWorld(t, true)
	dev := w.device()
	w.exec(`INSERT INTO escrow_secret (id, organization_id, device_id, kind, generation, status, ciphertext, key_version)
		VALUES (gen_random_uuid(), $1, $2, 'luks_recovery_key', 1, 'stored', '\x01', 1)`, w.org, dev)
	id := w.request("destroy", dev, w.alice, w.approval("requester", w.alice), w.approval("approver", w.bob))
	escrow := func() int {
		var n int
		if err := w.super.QueryRow(context.Background(), "SELECT count(*) FROM escrow_secret WHERE device_id = $1", dev).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	lift := w.timeOutIssue(id)
	err := w.issuer.Issue(context.Background(), w.org, id)
	lift()
	if !errors.Is(err, db.ErrTransactionTimeout) {
		t.Fatalf("Issue = %v, want ErrTransactionTimeout", err)
	}
	if s, _ := w.status(id); s != "approved" {
		t.Fatalf("status after the timeout %s, want approved", s)
	}
	if _, ok := w.commands.put[id]; ok {
		t.Fatal("a token reached cmd:<device_id> although its transaction was rolled back")
	}
	if n := escrow(); n != 1 {
		t.Fatalf("%d escrow rows after the rolled-back Destroy, want 1", n)
	}

	w.issue(id)
	if s, _ := w.status(id); s != "issued" {
		t.Fatalf("status after the retry %s", s)
	}
	if n := escrow(); n != 0 {
		t.Fatalf("%d escrow rows after the retry, want 0", n)
	}
	if _, ok := w.commands.put[id]; !ok {
		t.Fatal("the retry did not put the token into cmd:<device_id>")
	}
	want := "org/" + w.org.String() + "/devices/" + dev.String() + "/luks-header/"
	if len(w.shredder.prefixes) != 2 || strings.Join(slices.Compact(w.shredder.prefixes), ",") != want {
		t.Fatalf("object store deletions %v, want the same prefix twice", w.shredder.prefixes)
	}
}
