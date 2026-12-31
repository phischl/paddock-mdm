package worker

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type countingAbandoner struct {
	calls atomic.Int32
	err   error
}

func (c *countingAbandoner) AbandonStaleProvisioning(context.Context) (int, error) {
	c.calls.Add(1)
	return 0, c.err
}

// TestProvisioningSweepRuns (PDK-1340): the sweep runs at start and every interval, keeps running after a failed
// round, and ends without an error when its context ends.
func TestProvisioningSweepRuns(t *testing.T) {
	orgs := &countingAbandoner{err: errors.New("database down")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewProvisioningSweep(orgs, 5*time.Millisecond).Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for orgs.calls.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("%d rounds within 10 s, want 3", orgs.calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end with its context")
	}
}
