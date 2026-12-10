package syslogsink

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// listenLocal keeps the package's own tests independent of Docker.
func listenLocal(_ string, port int) (net.Listener, error) {
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

func frame(content string) string { return fmt.Sprintf("%d %s", len(content), content) }

func dial(t *testing.T, s *Sink) (*tls.Conn, error) {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(s.CAPEM())) {
		t.Fatal("the CA PEM holds no certificate")
	}
	return tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port()), &tls.Config{RootCAs: pool, ServerName: s.ServerName(), MinVersion: tls.VersionTLS12})
}

func TestParse(t *testing.T) {
	m, err := Parse([]byte("<132>1 2026-11-06T10:00:00Z host paddock acme device.tamper_sudoers_d_file - \xef\xbb\xbf{\"a\":1}"))
	if err != nil {
		t.Fatal(err)
	}
	if m.PRI != 132 || m.Hostname != "host" || m.AppName != "paddock" || m.ProcID != "acme" ||
		m.MsgID != "device.tamper_sudoers_d_file" || string(m.Body) != `{"a":1}` {
		t.Fatalf("parsed %+v", m)
	}
	for name, in := range map[string]string{
		"no PRI":         "1 x",
		"no BOM":         "<132>1 t h paddock p m - {}",
		"structured":     "<132>1 t h paddock p m [x] \xef\xbb\xbf{}",
		"PRI too large":  "<999>1 t h paddock p m - \xef\xbb\xbf{}",
		"short header":   "<132>1 t h",
		"unterminated":   "<132",
		"another format": "<132>2 t h paddock p m - \xef\xbb\xbf{}",
		"MSGID too long": "<132>1 t h paddock p " + strings.Repeat("m", 33) + " - \xef\xbb\xbf{}",
		"APP too long":   "<132>1 t h " + strings.Repeat("a", 49) + " p m - \xef\xbb\xbf{}",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSinkReceivesFramesAndSurvivesRestart(t *testing.T) {
	s := newSink(t, listenLocal)
	msg := func(id string) string {
		return "<133>1 2026-11-06T10:00:00Z h paddock o " + id + " - \xef\xbb\xbf{\"id\":\"" + id + "\"}"
	}
	c, err := dial(t, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(frame(msg("a")) + frame(msg("b")))); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	got := s.Wait(t, 5*time.Second, "two messages", func(m []Message) bool { return len(m) == 2 })
	if got[0].MsgID != "a" || got[1].MsgID != "b" || !strings.Contains(string(got[1].Body), `"b"`) || len(s.Malformed()) != 0 {
		t.Fatalf("messages %+v malformed %v", got, s.Malformed())
	}

	port := s.Port()
	s.Stop()
	if c, err := dial(t, s); err == nil {
		_ = c.Close()
		t.Fatal("a stopped sink accepted a connection")
	}
	s.Restart(t)
	if s.Port() != port {
		t.Fatalf("port %d after the restart, want %d", s.Port(), port)
	}
	c, err = dial(t, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(frame(msg("c")))); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	s.Wait(t, 5*time.Second, "the message after the restart", func(m []Message) bool { return len(m) == 3 })
}

func TestSinkRecordsMalformedFraming(t *testing.T) {
	s := newSink(t, listenLocal)
	c, err := dial(t, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("not-a-number rest")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	for deadline := time.Now().Add(5 * time.Second); len(s.Malformed()) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("malformed framing not recorded")
		}
	}
}

// pausingListener stands in for the relay: Pause makes Accept return without closing anything, and the address stays
// served by the same object.
type pausingListener struct {
	net.Listener
	pauseErr error

	mu                      sync.Mutex
	pauses, resumes, closes int
	paused                  chan struct{}
}

func (p *pausingListener) state() (chan struct{}, net.Listener) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.paused, p.Listener
}

func (p *pausingListener) Accept() (net.Conn, error) {
	for {
		paused, ln := p.state()
		if paused != nil {
			select {
			case <-paused:
				return nil, net.ErrClosed
			default:
			}
		}
		c, err := ln.Accept()
		if err != nil {
			if paused != nil {
				select {
				case <-paused:
					return nil, net.ErrClosed
				default:
				}
			}
			return nil, err
		}
		return c, nil
	}
}

func (p *pausingListener) Pause(context.Context) error {
	p.mu.Lock()
	p.pauses++
	err := p.pauseErr
	if err == nil {
		p.paused = make(chan struct{})
		close(p.paused)
	}
	p.mu.Unlock()
	if err == nil {
		// Wake a blocked Accept the way the relay's closed socket does.
		if tl, ok := p.Listener.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now())
		}
	}
	return err
}

func (p *pausingListener) Resume(context.Context) error {
	p.mu.Lock()
	p.resumes++
	p.paused = nil
	p.mu.Unlock()
	if tl, ok := p.Listener.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Time{})
	}
	return nil
}

func (p *pausingListener) Close() error {
	p.mu.Lock()
	p.closes++
	p.mu.Unlock()
	return p.Listener.Close()
}

func (p *pausingListener) counts() (pauses, resumes, closes int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pauses, p.resumes, p.closes
}

func TestStopKeepsAPausableListenerAndRestartResumesIt(t *testing.T) {
	var pl *pausingListener
	s := newSink(t, func(_ string, port int) (net.Listener, error) {
		ln, err := listenLocal("", port)
		pl = &pausingListener{Listener: ln}
		return pl, err
	})
	s.Stop()
	if p, _, c := pl.counts(); p != 1 || c != 0 {
		t.Fatalf("Stop paused %d times and closed %d times, want 1 and 0", p, c)
	}
	s.Restart(t)
	if _, r, c := pl.counts(); r != 1 || c != 0 {
		t.Fatalf("Restart resumed %d times and closed %d times, want 1 and 0", r, c)
	}
	c, err := dial(t, s)
	if err != nil {
		t.Fatalf("a restarted sink refuses connections: %v", err)
	}
	_ = c.Close()
	s.shutdown()
	if _, _, c := pl.counts(); c != 1 {
		t.Fatalf("shutdown closed the listener %d times, want 1", c)
	}
}

func TestStopClosesARelayThatCannotBePaused(t *testing.T) {
	var pl *pausingListener
	s := newSink(t, func(_ string, port int) (net.Listener, error) {
		ln, err := listenLocal("", port)
		pl = &pausingListener{Listener: ln, pauseErr: errors.New("control port unreachable")}
		return pl, err
	})
	done := make(chan struct{})
	go func() { s.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop hangs when the relay cannot be paused")
	}
	if _, _, c := pl.counts(); c != 1 {
		t.Fatalf("the relay was closed %d times, want 1", c)
	}
}
