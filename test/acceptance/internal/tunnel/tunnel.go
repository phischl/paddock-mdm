// Package tunnel gives an acceptance receiver an address inside the compose network without the stack having to reach
// the test host (PDK-1065). A host firewall may reject container-to-host traffic, while a published container port
// always works from the host. A small relay container joins the network under an alias and listens on the receiver's
// port; the test keeps idle connections open to the relay's published port and each incoming connection is handed to
// one of them. Listen returns a net.Listener, so a receiver runs unchanged and its state stays in the test process.
package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

const (
	relayPackage = "github.com/phischl/paddock-mdm/test/acceptance/internal/tunnel/relay"
	poolPort     = "9000"
	ctlPort      = "9001"
	// idleConns is how many unused connections the test keeps open; a burst larger than this waits until they are
	// replaced, which takes milliseconds.
	idleConns = 4
)

var (
	buildOnce sync.Once
	buildPath string
	buildErr  error
)

// Alias returns a fresh network alias for one receiver. The stack's containers resolve it through Docker's DNS on the
// network the relay joins.
func Alias() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "acceptance-sink-" + hex.EncodeToString(b)
}

// Listen starts a relay container on the stack's network data under alias and returns a listener that yields the
// connections the stack opens to alias:port. Close removes the container.
func Listen(ctx context.Context, alias string, port int) (net.Listener, error) {
	bin, err := relayBinary()
	if err != nil {
		return nil, err
	}
	image, err := stack.Image("CADDY_IMAGE")
	if err != nil {
		return nil, err
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "paddock-sink-relay-" + hex.EncodeToString(b)
	if out, err := stack.Docker(ctx, nil, "run", "-d", "--rm", "--name", name, "--label", "paddock.sink-relay="+stack.Project(),
		"--network", stack.Network("data"), "--network-alias", alias, "-p", "127.0.0.1::"+poolPort,
		"-p", "127.0.0.1::"+ctlPort, "-v", bin+":/relay:ro", image, "/relay", "-listen", ":"+strconv.Itoa(port),
		"-pool", ":"+poolPort, "-ctl", ":"+ctlPort); err != nil {
		return nil, fmt.Errorf("tunnel: start relay: %w: %s", err, out)
	}
	l := &listener{
		name: name, port: port, ch: make(chan net.Conn), done: make(chan struct{}), idle: map[net.Conn]struct{}{},
		paused: make(chan struct{}),
	}
	for _, p := range []struct {
		container string
		dst       *string
	}{{poolPort, &l.addr}, {ctlPort, &l.ctlAddr}} {
		out, err := stack.Docker(ctx, nil, "port", name, p.container+"/tcp")
		if err != nil {
			l.remove()
			return nil, fmt.Errorf("tunnel: published port: %w", err)
		}
		*p.dst = strings.TrimSpace(strings.Fields(out)[0])
	}
	ready := make(chan struct{}, idleConns)
	for i := 0; i < idleConns; i++ {
		l.wg.Add(1)
		go l.slot(ready)
	}
	select {
	case <-ready:
		return l, nil
	case <-time.After(30 * time.Second):
		_ = l.Close()
		return nil, errors.New("tunnel: relay did not accept connections within 30s")
	case <-ctx.Done():
		_ = l.Close()
		return nil, ctx.Err()
	}
}

// relayBinary builds the relay once per process into the user cache directory, for the architecture of the Docker host.
func relayBinary() (string, error) {
	buildOnce.Do(func() {
		root, err := stack.RepoRoot()
		if err != nil {
			buildErr = err
			return
		}
		dir, err := os.UserCacheDir()
		if err != nil {
			dir = os.TempDir()
		}
		dir = filepath.Join(dir, "paddock-acceptance")
		if buildErr = os.MkdirAll(dir, 0o755); buildErr != nil { //nolint:gosec // the container reads it as another user
			return
		}
		tmp, err := os.CreateTemp(dir, "relay-*")
		if err != nil {
			buildErr = err
			return
		}
		_ = tmp.Close()
		cmd := exec.Command("go", "build", "-trimpath", "-o", tmp.Name(), relayPackage) //nolint:gosec // fixed package
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmp.Name())
			buildErr = fmt.Errorf("tunnel: build relay: %w: %s", err, out)
			return
		}
		// A rename keeps a container that mounted the previous file working while concurrent runs replace it.
		buildPath = filepath.Join(dir, "relay-"+runtime.GOARCH)
		if err := os.Chmod(tmp.Name(), 0o755); err != nil { //nolint:gosec // executable by the container user
			buildErr = err
			return
		}
		buildErr = os.Rename(tmp.Name(), buildPath)
	})
	return buildPath, buildErr
}

type listener struct {
	name    string
	port    int
	addr    string
	ctlAddr string

	ch   chan net.Conn
	done chan struct{}
	wg   sync.WaitGroup

	mu     sync.Mutex
	idle   map[net.Conn]struct{}
	closed bool
	// paused is closed while the relay does not listen; Resume replaces it with an open channel.
	paused chan struct{}
	rmOnce sync.Once
}

// slot keeps one idle connection to the relay and hands it over once the relay marks it as in use.
func (l *listener) slot(ready chan<- struct{}) {
	defer l.wg.Done()
	for {
		c, err := net.DialTimeout("tcp", l.addr, 2*time.Second)
		if err != nil {
			select {
			case <-l.done:
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		if !l.track(c) {
			_ = c.Close()
			return
		}
		select {
		case ready <- struct{}{}:
		default:
		}
		var mark [1]byte
		if _, err := c.Read(mark[:]); err != nil {
			l.untrack(c)
			_ = c.Close()
			continue
		}
		l.untrack(c)
		select {
		case l.ch <- c:
		case <-l.pausedCh():
			// Accepted just before the pause; the sender has given up on it by the time a Resume could deliver it.
			_ = c.Close()
		case <-l.done:
			_ = c.Close()
			return
		}
	}
}

func (l *listener) pausedCh() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.paused
}

func (l *listener) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.idle[c] = struct{}{}
	return true
}

func (l *listener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.idle, c)
	l.mu.Unlock()
}

// Accept returns the next connection the stack opened to the relay.
func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.pausedCh():
		return nil, net.ErrClosed
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Pause makes the relay stop listening while the container and its alias stay, so the stack's connections are
// refused, as they are on a resolvable host whose receiver is stopped. Pending Accept calls return net.ErrClosed.
func (l *listener) Pause(ctx context.Context) error {
	// Accept must return even when the relay cannot be told, or the caller waits for it forever.
	l.mu.Lock()
	select {
	case <-l.paused:
	default:
		close(l.paused)
	}
	l.mu.Unlock()
	return l.control(ctx, "pause")
}

// Resume makes the relay listen on the same port again.
func (l *listener) Resume(ctx context.Context) error {
	// The channel is replaced first: the relay accepts as soon as it listens, and that connection must not be dropped.
	l.mu.Lock()
	select {
	case <-l.paused:
		l.paused = make(chan struct{})
	default:
	}
	l.mu.Unlock()
	if err := l.control(ctx, "resume"); err != nil {
		l.mu.Lock()
		select {
		case <-l.paused:
		default:
			close(l.paused)
		}
		l.mu.Unlock()
		return err
	}
	return nil
}

func (l *listener) control(ctx context.Context, cmd string) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", l.ctlAddr)
	if err != nil {
		return fmt.Errorf("tunnel: %s: %w", cmd, err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(cmd + "\n")); err != nil {
		return fmt.Errorf("tunnel: %s: %w", cmd, err)
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || strings.TrimSpace(reply) != "ok" {
		return fmt.Errorf("tunnel: %s: reply %q: %v", cmd, reply, err)
	}
	return nil
}

// Close removes the relay container, so the alias stops resolving, and ends the idle connections.
func (l *listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	for c := range l.idle {
		_ = c.Close()
	}
	l.mu.Unlock()
	l.remove()
	l.wg.Wait()
	return nil
}

func (l *listener) remove() {
	l.rmOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = stack.Docker(ctx, nil, "rm", "-f", l.name)
	})
}

// Addr is the port the stack connects to on the alias.
func (l *listener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero, Port: l.port} }
