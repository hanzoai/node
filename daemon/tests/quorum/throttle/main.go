// Command throttle is a forwarding proxy that keeps all downloads together below
// a given rate. It prints its address and serves until it is ended.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

type meter struct {
	mu   sync.Mutex
	rate float64
	free time.Time
}

// take waits until n more bytes fit into the rate.
func (m *meter) take(n int) {
	m.mu.Lock()
	now := time.Now()
	if m.free.Before(now) {
		m.free = now
	}
	m.free = m.free.Add(time.Duration(float64(n) / m.rate * float64(time.Second)))
	wait := m.free.Sub(now)
	m.mu.Unlock()
	time.Sleep(wait)
}

type slow struct {
	io.Reader
	*meter
}

func (s slow) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p[:min(len(p), 64<<10)])
	s.take(n)
	return n, err
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address")
	rate := flag.Float64("mb", 20, "megabytes per second, all connections together")
	flag.Parse()
	m := &meter{rate: *rate * 1e6}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ln.Addr())
	log.Fatal(http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
			return
		}
		far, err := net.DialTimeout("tcp", r.Host, 20*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer far.Close()
		near, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer near.Close()
		if _, err := near.Write([]byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
			return
		}
		go func() {
			io.Copy(far, buffered)
			far.(*net.TCPConn).CloseWrite()
		}()
		io.Copy(near, slow{far, m})
	})))
}
