// Command relay runs inside a compose network and forwards every connection that arrives on -listen to a receiver on
// the test host. A container cannot dial the test host on a firewalled development machine, but the test can dial a
// published port of this container; so the test keeps idle connections open to -pool and the relay hands one of them
// to each incoming connection (see package tunnel).
package main

import (
	"flag"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

// poolWait bounds how long an incoming connection waits for an idle test-side connection.
const poolWait = 10 * time.Second

func main() {
	listen := flag.String("listen", ":8080", "address the stack connects to")
	pool := flag.String("pool", ":9000", "address the test connects to")
	ttl := flag.Duration("ttl", 30*time.Minute, "exit after this long, in case the test died without removing the container")
	flag.Parse()

	idle := make(chan net.Conn, 64)
	front, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("relay: listen %s: %v", *listen, err)
	}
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
	for {
		c, err := front.Accept()
		if err != nil {
			log.Fatalf("relay: accept: %v", err)
		}
		go forward(c, idle)
	}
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
