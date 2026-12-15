package compiler

import (
	"context"
	"errors"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

func TestCollectDebounces(t *testing.T) {
	ch := make(chan amqp.Delivery, 10)
	ctx := context.Background()
	go func() {
		for i := range 3 {
			ch <- amqp.Delivery{MessageId: string(rune('a' + i))}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	start := time.Now()
	batch, open := collect(ctx, ch, 100*time.Millisecond, time.Second, 500, nil)
	if !open || len(batch) != 3 {
		t.Fatalf("batch of %d (open %v)", len(batch), open)
	}
	if took := time.Since(start); took < 140*time.Millisecond || took > 600*time.Millisecond {
		t.Fatalf("waited %s, want quiet period after the last message", took)
	}

	// A steady stream is cut at maxWait.
	stream := make(chan amqp.Delivery)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case stream <- amqp.Delivery{}:
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()
	start = time.Now()
	batch, _ = collect(ctx, stream, 100*time.Millisecond, 300*time.Millisecond, 500, nil)
	close(stop)
	<-stopped
	if took := time.Since(start); took > 500*time.Millisecond || len(batch) < 5 {
		t.Fatalf("steady stream: %d messages after %s", len(batch), took)
	}

	closed := make(chan amqp.Delivery)
	close(closed)
	if _, open := collect(ctx, closed, time.Millisecond, time.Millisecond, 1, nil); open {
		t.Fatal("closed channel reported open")
	}
}

// TestRetryStreak: the pause before a failed batch is requeued doubles from RetryPause to MaxRetryPause, a failure is
// a warning only when it starts a streak or its error changes, and success ends the streak (decisions-alpha13 §M22:
// a long OpenBao seal must not flood the log).
func TestRetryStreak(t *testing.T) {
	var r retryState
	sealed := errors.New("bao: sealed")
	var pauses []time.Duration
	var warns []bool
	for range 7 {
		p, w := r.failed(sealed)
		pauses, warns = append(pauses, p), append(warns, w)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second,
		80 * time.Second, 80 * time.Second}
	for i := range want {
		if pauses[i] != want[i] {
			t.Fatalf("pauses %v, want %v", pauses, want)
		}
	}
	if !warns[0] || warns[1] || warns[6] {
		t.Fatalf("warnings %v, want only the first", warns)
	}
	if _, w := r.failed(errors.New("bao: 503")); !w {
		t.Fatal("a new error was not logged")
	}
	if n := r.succeeded(); n != 8 {
		t.Fatalf("streak of %d, want 8", n)
	}
	if p, w := r.failed(sealed); p != RetryPause || !w {
		t.Fatalf("after recovery: pause %v warn %t", p, w)
	}
}
