package client

import (
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/phischl/paddock-mdm/agent/internal/identity"
)

// NewRedialing is New for the agent's check-in cycle: DropConnections replaces its connection pool, so the request after
// a check-in without a response dials a new connection (PDK-1460).
func NewRedialing(serverURL, proxy string, key identity.Key) (*Client, error) {
	c, err := New(serverURL, proxy, key)
	if err != nil {
		return nil, err
	}
	c.redialing()
	return c, nil
}

// redialing puts the transport of c behind a redialTransport. It runs before c is shared.
func (c *Client) redialing() {
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		return
	}
	hc := *c.http
	hc.Transport = newRedialTransport(tr)
	c.http = &hc
}

// DropConnections makes the next request dial a new connection instead of reusing a pooled one. Requests in flight
// finish on their connection. A client not made by NewRedialing only closes its idle connections.
func (c *Client) DropConnections() {
	if r, ok := c.http.Transport.(*redialTransport); ok {
		r.drop()
		return
	}
	c.http.CloseIdleConnections()
}

// redialTransport sends every request through the current transport, which drop replaces by a fresh clone of the
// configured one.
type redialTransport struct {
	// base is never used for a request, so each clone starts from the configuration only.
	base *http.Transport
	mu   sync.Mutex
	cur  atomic.Pointer[http.Transport]
}

func newRedialTransport(base *http.Transport) *redialTransport {
	r := &redialTransport{base: base}
	r.cur.Store(base.Clone())
	return r
}

// RoundTrip implements http.RoundTripper.
func (r *redialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.cur.Load().RoundTrip(req)
}

// CloseIdleConnections closes the idle connections of the current transport (http.Client.CloseIdleConnections).
func (r *redialTransport) CloseIdleConnections() { r.cur.Load().CloseIdleConnections() }

// drop swaps in a fresh transport and closes the idle connections of the old one. A timed-out HTTP/2 request leaves
// its connection in the pool, which net/http may still count as busy and so not close as idle; only an empty pool is
// sure to dial anew (window 15c group 4b: the guard's probe reused the stuck connection and failed).
func (r *redialTransport) drop() {
	r.mu.Lock()
	old := r.cur.Swap(r.base.Clone())
	r.mu.Unlock()
	old.CloseIdleConnections()
}
