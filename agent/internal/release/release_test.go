package release_test

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/agent/internal/release"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
	// gate, when set, makes every Sleep wait for one receive (or the close) before it advances time, so the test
	// decides how much virtual time passes between its own steps however slowly the host schedules it.
	gate chan struct{}
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Sleep(_ context.Context, d time.Duration) error {
	if c.gate != nil {
		<-c.gate
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	time.Sleep(time.Millisecond)
	return nil
}

type handResult struct {
	resp release.Response
	err  error
}

func hand(l paths.Layout, c *clock) <-chan handResult {
	out := make(chan handResult, 1)
	go func() {
		resp, err := release.Hand(context.Background(), l, []byte("envelope"), c.Now, c.Sleep)
		out <- handResult{resp, err}
	}()
	return out
}

// TestHandAnswered: the agent claims the request with the envelope, answers running and then done; the subcommand
// returns the outcome and removes the response.
func TestHandAnswered(t *testing.T) {
	l := paths.Layout{Root: t.TempDir()}
	c := &clock{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), gate: make(chan struct{})}
	out := hand(l, c)
	var req *release.Request
	// The bound only ends a test that would hang; the loop leaves at the first claim.
	for deadline := time.Now().Add(time.Minute); req == nil && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r, err := release.Claim(l, c.Now())
		if err != nil {
			t.Fatal(err)
		}
		req = r
	}
	if req == nil || string(req.Envelope) != "envelope" {
		t.Fatalf("request %+v", req)
	}
	if err := release.Answer(l, release.Response{Nonce: req.Nonce, State: release.StateRunning}); err != nil {
		t.Fatal(err)
	}
	// Hand is parked in its first Sleep; the first send lets it read the running answer, and the second is only
	// accepted once Hand is parked in the next Sleep, i.e. after it has read it. No virtual time passes without a send.
	for range 2 {
		select {
		case c.gate <- struct{}{}:
		case <-time.After(time.Minute):
			t.Fatal("Hand did not reach its next Sleep")
		}
	}
	if err := release.Answer(l, release.Response{Nonce: req.Nonce, State: release.StateDone, Started: true, CommandID: "c"}); err != nil {
		t.Fatal(err)
	}
	close(c.gate)
	got := <-out
	if got.err != nil || !got.resp.Started || got.resp.CommandID != "c" {
		t.Fatalf("hand: %+v %v", got.resp, got.err)
	}
	if info, err := os.Stat(l.ReleaseResponse()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("response kept: %v %v", info, err)
	}
}

// TestHandNoAgent: without an agent the request is withdrawn after Pickup, so a later agent never acts on it.
func TestHandNoAgent(t *testing.T) {
	l := paths.Layout{Root: t.TempDir()}
	c := &clock{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	got := <-hand(l, c)
	if !errors.Is(got.err, release.ErrNoAgent) {
		t.Fatalf("hand: %v", got.err)
	}
	if req, err := release.Claim(l, c.Now()); req != nil || err != nil {
		t.Fatalf("withdrawn request claimed: %+v %v", req, err)
	}
}

// TestClaimStale: a request older than Stale is removed and not executed.
func TestClaimStale(t *testing.T) {
	l := paths.Layout{Root: t.TempDir()}
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	c := &clock{now: now}
	out := hand(l, c)
	for range 5000 {
		if _, err := os.Stat(l.ReleaseRequest()); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if req, err := release.Claim(l, now.Add(release.Stale+time.Hour)); req != nil || err == nil {
		t.Fatalf("stale request: %+v %v", req, err)
	}
	if got := <-out; got.err == nil {
		t.Fatal("the subcommand got an answer to a stale request")
	}
}

// TestHandSerialised (review 1 finding 5): a second run while the first waits is refused with ErrBusy and leaves the
// first run's request in place; once the first ends, a new run can hand over again.
func TestHandSerialised(t *testing.T) {
	l := paths.Layout{Root: t.TempDir()}
	c := &clock{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	first := make(chan handResult, 1)
	started := make(chan struct{})
	go func() {
		resp, err := release.Hand(context.Background(), l, []byte("first"), c.Now, func(ctx context.Context, d time.Duration) error {
			select {
			case <-started:
			default:
				close(started)
			}
			time.Sleep(5 * time.Millisecond)
			return nil
		})
		first <- handResult{resp, err}
	}()
	<-started
	if _, err := release.Hand(context.Background(), l, []byte("second"), c.Now, c.Sleep); !errors.Is(err, release.ErrBusy) {
		t.Fatalf("second run: %v", err)
	}
	req, err := release.Claim(l, c.Now())
	if err != nil || req == nil || string(req.Envelope) != "first" {
		t.Fatalf("first request %+v %v", req, err)
	}
	if err := release.Answer(l, release.Response{Nonce: req.Nonce, State: release.StateDone, Deferred: true,
		Hold: release.ReasonSupervisorUpgrade}); err != nil {
		t.Fatal(err)
	}
	if got := <-first; got.err != nil || !got.resp.Deferred {
		t.Fatalf("first: %+v %v", got.resp, got.err)
	}
	if got := <-hand(l, c); !errors.Is(got.err, release.ErrNoAgent) {
		t.Fatalf("after the first run ended: %v", got.err)
	}
}

// TestHandWriteFault (review 6 finding 1): a failure after the request was placed (the directory sync) leaves it where
// the agent may take it. A confirmed withdrawal reports it as not handed over; when the agent took it meanwhile or the
// withdrawal cannot be confirmed, the outcome is unknown. A failed rename never placed it.
func TestHandWriteFault(t *testing.T) {
	syncErr := errors.New("sync: input/output error")
	c := &clock{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	var cur paths.Layout
	for name, tc := range map[string]struct {
		rename  func(from, to string) error
		syncDir func(l paths.Layout) func(string) error
		unknown bool
	}{
		"sync fails, withdrawn": {syncDir: func(paths.Layout) func(string) error {
			calls := 0
			return func(string) error {
				calls++
				if calls == 1 {
					return syncErr
				}
				return nil
			}
		}},
		"sync fails, agent took it": {syncDir: func(l paths.Layout) func(string) error {
			return func(string) error {
				if req, err := release.Claim(l, c.Now()); err != nil || req == nil {
					t.Errorf("agent claim: %+v %v", req, err)
				}
				return syncErr
			}
		}, unknown: true},
		"sync fails, withdrawal unconfirmed": {syncDir: func(paths.Layout) func(string) error {
			return func(string) error { return syncErr }
		}, unknown: true},
		"rename fails but the request is in place, withdrawn": {rename: func(from, to string) error {
			if err := os.Rename(from, to); err != nil {
				return err
			}
			return syncErr
		}, syncDir: func(paths.Layout) func(string) error {
			return func(string) error { return nil }
		}},
		"rename fails but the request is in place, withdrawal unconfirmed": {rename: func(from, to string) error {
			if err := os.Rename(from, to); err != nil {
				return err
			}
			return syncErr
		}, syncDir: func(paths.Layout) func(string) error {
			return func(string) error { return syncErr }
		}, unknown: true},
		"rename fails but the agent claimed the request meanwhile": {rename: func(from, to string) error {
			if err := os.Rename(from, to); err != nil {
				return err
			}
			if req, err := release.Claim(cur, c.Now()); err != nil || req == nil {
				t.Errorf("agent claim: %+v %v", req, err)
			}
			return syncErr
		}, syncDir: func(paths.Layout) func(string) error {
			return func(string) error { return nil }
		}, unknown: true},
		"rename fails": {rename: func(string, string) error { return syncErr }, syncDir: func(paths.Layout) func(string) error {
			return func(string) error { return nil }
		}},
	} {
		l := paths.Layout{Root: t.TempDir()}
		cur = l
		rename := os.Rename
		if tc.rename != nil {
			rename = tc.rename
		}
		_, err := release.HandWith(context.Background(), l, []byte("env"), c.Now, c.Sleep, rename, tc.syncDir(l))
		if err == nil || errors.Is(err, release.ErrOutcomeUnknown) != tc.unknown {
			t.Errorf("%s: %v", name, err)
		}
		if _, statErr := os.Lstat(l.ReleaseRequest()); !tc.unknown && !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("%s: request left in place: %v", name, statErr)
		}
		if _, statErr := os.Lstat(l.ReleaseRequest() + ".staged"); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("%s: staged request left: %v", name, statErr)
		}
	}
}
