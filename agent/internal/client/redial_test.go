package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/identity"
)

// stallListener counts accepted connections; after stall, every connection accepted so far swallows what it reads and
// never answers: a route that blackholes an established connection while new ones get through.
type stallListener struct {
	net.Listener
	release  chan struct{}
	mu       sync.Mutex
	conns    []*stallConn
	accepted atomic.Int32
}

func (l *stallListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted.Add(1)
	sc := &stallConn{Conn: c, release: l.release}
	l.mu.Lock()
	l.conns = append(l.conns, sc)
	l.mu.Unlock()
	return sc, nil
}

func (l *stallListener) stall() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		c.stalled.Store(true)
	}
}

type stallConn struct {
	net.Conn
	release chan struct{}
	stalled atomic.Bool
}

func (c *stallConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.stalled.Load() {
		<-c.release
		return 0, net.ErrClosed
	}
	return n, err
}

// stallServer starts a TLS test server (HTTP/2 if h2) and a redialing client for it. block, if not nil, holds every
// request until it is closed.
func stallServer(t *testing.T, h2 bool, block chan struct{}) (*Client, *stallListener) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if block != nil {
			<-block
		}
		w.Header().Set("Paddock-Proto", r.Proto)
	}))
	l := &stallListener{Listener: srv.Listener, release: make(chan struct{})}
	srv.Listener = l
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(l.release) })
	key, err := identity.LoadOrCreate(filepath.Join(t.TempDir(), "device.key"))
	if err != nil {
		t.Fatal(err)
	}
	c := NewWithHTTP(srv.URL, srv.Client(), key, time.Now)
	c.redialing()
	if _, ok := c.http.Transport.(*redialTransport); !ok {
		t.Fatalf("transport %T", c.http.Transport)
	}
	return c, l
}

// get sends a request that gives up after timeout and returns the protocol of the answer.
func get(c *Client, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v1/checkin", nil)
	if err != nil {
		return "", err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	return res.Header.Get("Paddock-Proto"), nil
}

// TestDropConnections (PDK-1460): a pooled connection that went dead keeps swallowing requests until DropConnections;
// after it the next request dials a new connection and gets an answer, over HTTP/1.1 and HTTP/2 alike. After an HTTP/2
// request without a response, closing the idle connections alone does not pass the third case (measured).
func TestDropConnections(t *testing.T) {
	for _, tc := range []struct {
		name  string
		h2    bool
		proto string
	}{{"HTTP/1.1", false, "HTTP/1.1"}, {"HTTP/2", true, "HTTP/2.0"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("without a drop the dead connection is reused", func(t *testing.T) {
				c, l := stallServer(t, tc.h2, nil)
				if proto, err := get(c, 5*time.Second); err != nil || proto != tc.proto {
					t.Fatalf("first request: %q %v", proto, err)
				}
				l.stall()
				if _, err := get(c, 300*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("request on the dead connection: %v", err)
				}
				if n := l.accepted.Load(); n != 1 {
					t.Fatalf("%d connections, want the pooled one only", n)
				}
			})
			t.Run("after a drop a new connection answers", func(t *testing.T) {
				c, l := stallServer(t, tc.h2, nil)
				if proto, err := get(c, 5*time.Second); err != nil || proto != tc.proto {
					t.Fatalf("first request: %q %v", proto, err)
				}
				l.stall()
				c.DropConnections()
				if proto, err := get(c, 5*time.Second); err != nil || proto != tc.proto {
					t.Fatalf("request after the drop: %q %v", proto, err)
				}
				if n := l.accepted.Load(); n != 2 {
					t.Fatalf("%d connections, want a second one", n)
				}
			})
			t.Run("a request without a response, then a drop", func(t *testing.T) {
				c, l := stallServer(t, tc.h2, nil)
				if _, err := get(c, 5*time.Second); err != nil {
					t.Fatal(err)
				}
				l.stall()
				if _, err := get(c, 300*time.Millisecond); err == nil {
					t.Fatal("the dead connection answered")
				}
				c.DropConnections()
				if proto, err := get(c, 5*time.Second); err != nil || proto != tc.proto {
					t.Fatalf("request after the drop: %q %v", proto, err)
				}
			})
		})
	}
}

// TestDropConnectionsInFlight: a request in flight finishes on its connection when DropConnections runs meanwhile.
func TestDropConnectionsInFlight(t *testing.T) {
	block := make(chan struct{})
	c, _ := stallServer(t, true, block)
	done := make(chan error, 1)
	go func() {
		_, err := get(c, 5*time.Second)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	c.DropConnections()
	close(block)
	if err := <-done; err != nil {
		t.Fatalf("request in flight: %v", err)
	}
	if _, err := get(c, 5*time.Second); err != nil {
		t.Fatalf("request after the drop: %v", err)
	}
}

// TestDropConnectionsPlainClient: a client from NewWithHTTP closes its idle connections.
func TestDropConnectionsPlainClient(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	var closed atomic.Int32
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	c := NewWithHTTP(srv.URL, srv.Client(), identity.Key{}, time.Now)
	if err := c.Reachable(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.DropConnections()
	deadline := time.Now().Add(5 * time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closed.Load() != 1 {
		t.Fatal("the idle connection is still open")
	}
}
