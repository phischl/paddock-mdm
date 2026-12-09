package app

import (
	"testing"
	"time"
)

// TestDevicesTallyRemainder (plan M17 amendment z-2 point 3): the remainder of the step devices is its duration minus
// the reissue and the timed parts of all pages.
func TestDevicesTallyRemainder(t *testing.T) {
	tally := &devicesTally{reissue: 1500 * time.Millisecond}
	for _, page := range []time.Duration{2 * time.Second, 3 * time.Second, 500 * time.Millisecond} {
		tally.pages += page
	}
	if got := tally.remainder(41 * time.Second); got != 34*time.Second {
		t.Fatalf("remainder = %s, want 41 s - 1.5 s - 5.5 s = 34 s", got)
	}
	if got := (&devicesTally{}).remainder(2 * time.Second); got != 2*time.Second {
		t.Fatalf("remainder without reissue and pages = %s, want the whole duration", got)
	}
}
