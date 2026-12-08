package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
)

const laterLine = "systemd-run --machine=1000@.host --user --quiet --collect --pipe --property=RuntimeMaxSec=600 notify-send " +
	"--app-name=Paddock --urgency=critical --wait --action=defer=Later -- Summary Body"

func laterSys(reply fakesys.OutputReply) *fakesys.System {
	sys := fakesys.New()
	sys.Sessions = []fakesys.Session{{ID: "2", UID: 1000, User: "paddock", Class: "user", Type: "wayland", State: "active"}}
	sys.FlatpakScript = map[string]fakesys.OutputReply{laterLine: reply}
	return sys
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

// TestNotifyLaterAnswers: only the answer "defer" calls the deferral; any other output changes nothing.
func TestNotifyLaterAnswers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply fakesys.OutputReply
		want  int32
		shown bool
	}{
		{"defer", fakesys.OutputReply{Data: []byte("defer\n")}, 1, true},
		{"foreign answer", fakesys.OutputReply{Data: []byte("other\n")}, 0, true},
		{"dismissed", fakesys.OutputReply{}, 0, true},
		{"notify-send fails", fakesys.OutputReply{Exit: 1}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			shown := notifyLater(context.Background(), laterSys(tc.reply), time.Second, 1000, "Summary", "Body", "Later", func() { calls.Add(1) })
			if shown != tc.shown {
				t.Fatalf("shown = %v", shown)
			}
			if tc.want == 1 {
				eventually(t, func() bool { return calls.Load() == 1 })
			} else {
				time.Sleep(50 * time.Millisecond)
			}
			if calls.Load() != tc.want {
				t.Fatalf("calls = %d", calls.Load())
			}
		})
	}
}

// blockingSys never answers a systemd-run, like a notification nobody touches.
type blockingSys struct{ *fakesys.System }

func (b blockingSys) SystemdRun(ctx context.Context, _ []byte, _ ...string) (string, int, error) {
	<-ctx.Done()
	return "", -1, ctx.Err()
}

// TestNotifyLaterSettles: a notification still waiting after the settle time counts as shown; a cancelled context
// does not.
func TestNotifyLaterSettles(t *testing.T) {
	sys := laterSys(fakesys.OutputReply{})
	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	if !notifyLater(ctx, blockingSys{sys}, 50*time.Millisecond, 1000, "Summary", "Body", "Later", func() { calls.Add(1) }) {
		t.Fatal("a waiting notification must count as shown")
	}
	if time.Since(start) > 2*time.Second || calls.Load() != 0 {
		t.Fatalf("took %v, calls %d", time.Since(start), calls.Load())
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if notifyLater(cancelled, blockingSys{sys}, time.Hour, 1000, "Summary", "Body", "Later", func() {}) {
		t.Fatal("a cancelled context counts as shown")
	}
}
