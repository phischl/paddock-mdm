// Command relay runs inside a compose network and forwards every connection that arrives on -listen to a receiver on
// the test host. A container cannot dial the test host on a firewalled development machine, but the test can dial a
// published port of this container; so the test keeps idle connections open to -pool and the relay hands one of them
// to each incoming connection (see package tunnel).
package main

import (
	"bufio"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// poolWait bounds how long an incoming connection waits for an idle test-side connection.
const poolWait = 10 * time.Second

func main() {
	listen := flag.String("listen", ":8080", "address the stack connects to")
	pool := flag.String("pool", ":9000", "address the test connects to")
	ctl := flag.String("ctl", ":9001", "address the test sends pause and resume to")
	ttl := flag.Duration("ttl", 30*time.Minute, "exit after this long, in case the test died without removing the container")
	flag.Parse()

	idle := make(chan net.Conn, 64)
	front := &frontend{addr: *listen, idle: idle}
	if err := front.resume(); err != nil {
		log.Fatalf("relay: listen %s: %v", *listen, err)
	}
	control, err := net.Listen("tcp", *ctl)
	if err != nil {
		log.Fatalf("relay: listen %s: %v", *ctl, err)
	}
	go serveControl(control, front)
	back, err := net.Listen("tcp", *pool)
	if err != nil {
		log.Fatalf("relay: listen %s: %v", *pool, err)
	}
	go func() {
		time.Sleep(*ttl)
		os.Exit(0)
	}()
	go func() {
		for {
			c, err := back.Accept()
			if err != nil {
				log.Fatalf("relay: accept pool: %v", err)
			}
			select {
			case idle <- c:
			default:
				_ = c.Close()
			}
		}
	}()
	select {}
}

// forward pairs c with an idle test-side connection. The byte "G" tells the test that the connection is in use, because
// a receiver that speaks first (SMTP) would otherwise look the same as an idle connection.
func forward(c net.Conn, idle <-chan net.Conn) {
	defer func() { _ = c.Close() }()
	timeout := time.After(poolWait)
	for {
		select {
		case t := <-idle:
			if _, err := t.Write([]byte("G")); err != nil {
				_ = t.Close()
				continue
			}
			splice(c, t)
			return
		case <-timeout:
			return
		}
	}
}

func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
	_ = b.Close()
}

// frontend is the listening socket the stack connects to. While it is paused the socket is closed but the container
// and its network alias stay, so a connection is refused the way a stopped receiver on a resolvable host refuses it.
type frontend struct {
	addr string
	idle chan net.Conn

	mu sync.Mutex
	ln net.Listener
}

func (f *frontend) resume() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", f.addr)
	if err != nil {
		return err
	}
	f.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				log.Fatalf("relay: accept: %v", err)
			}
			go forward(c, f.idle)
		}
	}()
	return nil
}

func (f *frontend) pause() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ln != nil {
		_ = f.ln.Close()
		f.ln = nil
	}
}

// serveControl answers each line "pause" or "resume" with "ok" once the socket is closed or listening again, so the
// test knows the state has changed when the call returns.
func serveControl(l net.Listener, f *frontend) {
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatalf("relay: accept control: %v", err)
		}
		go func() {
			defer func() { _ = c.Close() }()
			line, err := bufio.NewReader(c).ReadString('\n')
			if err != nil {
				return
			}
			switch strings.TrimSpace(line) {
			case "pause":
				f.pause()
			case "resume":
				if err := f.resume(); err != nil {
					_, _ = c.Write([]byte("error " + err.Error() + "\n"))
					return
				}
			default:
				_, _ = c.Write([]byte("error unknown command\n"))
				return
			}
			_, _ = c.Write([]byte("ok\n"))
		}()
	}
}
