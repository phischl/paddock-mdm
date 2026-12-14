package tunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// keepOpen stops http.Server from closing the listener when Accept returns after a Pause, which would remove the relay.
type keepOpen struct{ net.Listener }

func (keepOpen) Close() error { return nil }

// TestListenReachesTheTestProcessFromTheNetwork runs on a network of its own, so it needs Docker and the pinned Caddy
// image but no stack.
func TestListenReachesTheTestProcessFromTheNetwork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := stack.Docker(ctx, nil, "version"); err != nil {
		t.Skipf("no Docker: %v", err)
	}
	image, err := stack.Image("CADDY_IMAGE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stack.Docker(ctx, nil, "image", "inspect", image); err != nil {
		t.Skipf("image %s not present: %v", image, err)
	}
	t.Setenv("PADDOCK_PROJECT", "pdk-tunnel-"+strings.TrimPrefix(Alias(), "acceptance-sink-"))
	network := stack.Network("data")
	if out, err := stack.Docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatalf("create network: %v: %s", err, out)
	}
	t.Cleanup(func() { _, _ = stack.Docker(context.Background(), nil, "network", "rm", network) })

	alias := Alias()
	ln, err := Listen(ctx, alias, 8080)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello "+r.URL.Path)
	}), ReadHeaderTimeout: 10 * time.Second}
	serve := func() { _ = srv.Serve(keepOpen{ln}) }
	go serve()
	t.Cleanup(func() { _ = srv.Close() })

	// More requests than idle connections: the pool must be refilled between them.
	for i := 0; i < 2*idleConns; i++ {
		out, err := stack.Docker(ctx, nil, "run", "--rm", "--network", network, image, "wget", "-q", "-O", "-", "http://"+alias+":8080/x")
		if err != nil || out != "hello /x" {
			t.Fatalf("request %d: %q: %v", i, out, err)
		}
	}

	// A paused relay keeps its alias, so the name resolves and the connection is refused rather than failing in DNS.
	if err := ln.(*listener).Pause(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := stack.Docker(ctx, nil, "run", "--rm", "--network", network, image, "sh", "-c",
		"getent hosts "+alias+" >/dev/null && ! wget -q -T 3 -O - http://"+alias+":8080/x"); err != nil {
		t.Fatalf("paused relay must resolve and refuse: %v: %s", err, out)
	}
	if err := ln.(*listener).Resume(ctx); err != nil {
		t.Fatal(err)
	}
	go serve()
	if out, err := stack.Docker(ctx, nil, "run", "--rm", "--network", network, image, "wget", "-q", "-O", "-", "http://"+alias+":8080/x"); err != nil || out != "hello /x" {
		t.Fatalf("after Resume: %q: %v", out, err)
	}

	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ln.Accept(); err != net.ErrClosed {
		t.Fatalf("Accept after Close: %v", err)
	}
	if out, err := stack.Docker(ctx, nil, "run", "--rm", "--network", network, image, "wget", "-q", "-T", "3", "-O", "-", "http://"+alias+":8080/x"); err == nil {
		t.Fatalf("closed tunnel still answers: %q", out)
	}
}
