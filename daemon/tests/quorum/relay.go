package quorum

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Frame is one message between two members, as it passed the relay.
type Frame struct {
	At       time.Time
	Conn     int
	Type     byte
	ID       uint32
	Payload  []byte
	Answer   bool
	HeldBack bool
}

// The message types the tests name; the rest is shown by number.
var frameName = map[byte]string{
	0x10: "heartbeat", 0x12: "append", 0x14: "sync", 0x16: "forwarded write", 0x18: "read index", 0x03: "snapshot",
}

// Relay stands on the way from one member to another. It passes every frame on
// and keeps it, and it can hold the answers back.
type Relay struct {
	From, To string

	ln     net.Listener
	target string

	mu      sync.Mutex
	holding bool
	open    map[net.Conn]bool
	conns   int
	frames  []Frame
}

func relay(t *testing.T, listen, from, to, target string) *Relay {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	r := &Relay{From: from, To: to, ln: ln, target: target, open: map[net.Conn]bool{}}
	t.Cleanup(r.close)
	go func() {
		for {
			near, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(near)
		}
	}()
	return r
}

// between is the address at which member i finds member j when a relay stands
// between them.
func between(number, i, j int) string {
	if runtime.GOOS == "linux" {
		return fmt.Sprintf("127.%d.%d.%d:2380", 20+number, 2+i, j+1)
	}
	return fmt.Sprintf("127.0.0.1:%d", 21000+number*100+50+i*3+j)
}

func (r *Relay) serve(near net.Conn) {
	defer near.Close()
	far, err := net.DialTimeout("tcp", r.target, 5*time.Second)
	if err != nil {
		return
	}
	defer far.Close()
	r.mu.Lock()
	r.conns++
	conn := r.conns
	r.open[near], r.open[far] = true, true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.open, near)
		delete(r.open, far)
		r.mu.Unlock()
	}()
	go func() {
		r.pass(far, near, conn, false)
		far.(*net.TCPConn).CloseWrite()
	}()
	r.pass(near, far, conn, true)
}

// pass copies frame by frame: 20 bytes of header with the type at 5, the length
// of the payload at 8 and the number of the request at 12.
func (r *Relay) pass(to io.Writer, from io.Reader, conn int, answer bool) {
	head := make([]byte, 20)
	for {
		if _, err := io.ReadFull(from, head); err != nil {
			return
		}
		body := make([]byte, binary.LittleEndian.Uint32(head[8:]))
		if _, err := io.ReadFull(from, body); err != nil {
			return
		}
		f := Frame{At: time.Now(), Conn: conn, Type: head[5], ID: binary.LittleEndian.Uint32(head[12:]), Payload: body, Answer: answer}
		r.mu.Lock()
		f.HeldBack = answer && r.holding
		r.frames = append(r.frames, f)
		r.mu.Unlock()
		if f.HeldBack {
			continue
		}
		if _, err := to.Write(append(bytes.Clone(head), body...)); err != nil {
			return
		}
	}
}

// Hold keeps every answer from now on.
func (r *Relay) Hold() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.holding = true
}

// Release ends the connections whose answers were kept and passes everything on
// again. The answers kept are lost.
func (r *Relay) Release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.holding = false
	for c := range r.open {
		c.Close()
	}
}

func (r *Relay) close() {
	r.ln.Close()
	r.Release()
}

// Exchange is a request that carries a value, and its answer.
type Exchange struct {
	Request, Answer *Frame
}

// About is every request with this value in it, with the answer to it.
func (r *Relay) About(value string) []Exchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Exchange
	for i := range r.frames {
		q := &r.frames[i]
		if q.Answer || !bytes.Contains(q.Payload, []byte(value)) {
			continue
		}
		x := Exchange{Request: q}
		for j := i + 1; j < len(r.frames); j++ {
			if a := &r.frames[j]; a.Answer && a.Conn == q.Conn && a.ID == q.ID {
				x.Answer = a
				break
			}
		}
		out = append(out, x)
	}
	return out
}

// Applied says that the peer took the records of an append.
func (x Exchange) Applied() bool {
	return x.Request.Type == 0x12 && x.Answer != nil && len(x.Answer.Payload) > 19 && x.Answer.Payload[0] == 1
}

// Overtaken says that the peer refused an append because it follows a higher term.
func (x Exchange) Overtaken() bool {
	return x.Request.Type == 0x12 && x.Answer != nil && len(x.Answer.Payload) > 19 && x.Answer.Payload[2] == 1
}

func (x Exchange) String() string {
	kind := frameName[x.Request.Type]
	if kind == "" {
		kind = fmt.Sprintf("message 0x%02x", x.Request.Type)
	}
	a := x.Answer
	switch {
	case a == nil:
		return kind + ": no answer"
	case x.Request.Type != 0x12 || len(a.Payload) < 19:
		return kind + ": answered"
	}
	said := "refused"
	switch {
	case a.Payload[0] == 1:
		said = "applied"
	case a.Payload[1] == 1:
		said = "wants a sync"
	case a.Payload[2] == 1:
		said = "refused, it follows a higher term"
	}
	if a.HeldBack {
		said += ", the answer is held back"
	}
	return fmt.Sprintf("append: %s (term %d, revision %d)", said,
		binary.LittleEndian.Uint64(a.Payload[3:]), binary.LittleEndian.Uint64(a.Payload[11:]))
}

// trace is the way of one value through all relays, in the order of time.
func (c *Cluster) trace(value string, since time.Time) string {
	type line struct {
		at   time.Time
		text string
	}
	var lines []line
	for _, r := range c.Relays {
		for _, x := range r.About(value) {
			lines = append(lines, line{x.Request.At, fmt.Sprintf("%s to %s, %s", r.From, r.To, x)})
		}
	}
	var b strings.Builder
	for len(lines) > 0 {
		first := 0
		for i := range lines {
			if lines[i].at.Before(lines[first].at) {
				first = i
			}
		}
		fmt.Fprintf(&b, "\n    %9s  %s", lines[first].at.Sub(since).Round(time.Millisecond), lines[first].text)
		lines = append(lines[:first], lines[first+1:]...)
	}
	return b.String()
}
