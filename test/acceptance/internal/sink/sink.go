// Package sink is the acceptance gates' webhook receiver (plan M9 decision 26): an HTTP server in the test process
// that the stack's notifier reaches under a network alias of the compose network, through a relay container (package
// tunnel, PDK-1065), so no host firewall is involved. It records every request and answers with a status the test sets.
package sink

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/tunnel"
)

// Host is the alias under which the SMTP sink is reachable; compose.dev.yaml points the notifier's PADDOCK_SMTP_HOST
// at it. Webhook sinks get an alias of their own, so that several of them can run side by side.
const Host = "acceptance-host"

// webhookPort is the port inside the relay container; every sink has its own alias, so it never clashes.
const webhookPort = 8080

// Request is one received request.
type Request struct {
	Header   http.Header
	Body     []byte
	Received time.Time
}

// Sink is a running receiver.
type Sink struct {
	srv  *httptest.Server
	host string
	port int

	mu       sync.Mutex
	requests []Request
	status   int
	location string
	hold     time.Duration
}

// Start makes the sink reachable on the compose network under an alias of its own (two development stacks may share
// the host, PDK-519) and stops when the test ends. It answers 204 until Respond changes it.
func Start(t testing.TB) *Sink {
	t.Helper()
	host := tunnel.Alias()
	ln, err := tunnel.Listen(context.Background(), host, webhookPort)
	if err != nil {
		t.Fatalf("sink: listen: %v", err)
	}
	s := &Sink{status: http.StatusNoContent, host: host, port: webhookPort}
	s.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}}
	s.srv.Start()
	t.Cleanup(func() {
		// A held answer would keep Close waiting; the notifier sees a broken connection, which is fine at the end.
		s.srv.CloseClientConnections()
		s.srv.Close()
	})
	return s
}

// URL is the webhook URL of the sink as the stack reaches it.
func (s *Sink) URL() string { return fmt.Sprintf("http://%s:%d/hook", s.host, s.port) }

// Respond makes the sink answer every following request with status; a 3xx carries a Location.
func (s *Sink) Respond(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
	s.location = fmt.Sprintf("http://%s:%d/elsewhere", s.host, s.port)
}

// Hold delays every following answer by d (after the request was recorded).
func (s *Sink) Hold(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = d
}

// ServeHTTP records the request and answers.
func (s *Sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	s.mu.Lock()
	s.requests = append(s.requests, Request{Header: r.Header.Clone(), Body: body, Received: time.Now()})
	status, location, hold := s.status, s.location, s.hold
	s.mu.Unlock()
	if hold > 0 {
		select {
		case <-time.After(hold):
		case <-r.Context().Done():
			return
		}
	}
	if status >= 300 && status < 400 {
		w.Header().Set("Location", location)
	}
	w.WriteHeader(status)
}

// Requests returns a copy of the requests received so far.
func (s *Sink) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Wait polls until cond holds for the requests received so far and returns them; it fails the test after timeout.
func (s *Sink) Wait(t testing.TB, timeout time.Duration, what string, cond func([]Request) bool) []Request {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := s.Requests()
		if cond(got) {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("sink: %s not received within %s (%d requests)", what, timeout, len(got))
		}
		time.Sleep(250 * time.Millisecond)
	}
}
