package quorum

import (
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Every client uses the store of its own node and nothing else, as it is when
// port 2379 can no longer be reached from another server. Writes and watches of
// all three nodes go on through the loss of the writer and a restart of each
// kind of node, and nobody turns to port 2379 of another server.
func TestOwnStoreOnly(t *testing.T) {
	t.Parallel()
	strangers := trap(t, 3)
	c := Start(t, 3)
	l := Run(t, c)
	for _, n := range c.Nodes {
		cli := Dial(t, false, n)
		t.Cleanup(func() { cli.Close() })
		l.Watch(t, cli, "through "+n.ID, n.ID)
	}
	time.Sleep(5 * time.Second)

	for _, step := range []struct {
		name   string
		writer bool
		sig    syscall.Signal
		away   time.Duration
	}{
		{"writer killed, back after 25 s", true, syscall.SIGKILL, 25 * time.Second},
		{"follower restarted", false, syscall.SIGTERM, 0},
		{"writer restarted", true, syscall.SIGTERM, 0},
		{"follower killed, back after 25 s", false, syscall.SIGKILL, 25 * time.Second},
	} {
		n := c.Settled()
		if !step.writer {
			n = c.Others(n)[1]
		}
		began := time.Now()
		n.Halt(t, step.sig)
		time.Sleep(step.away)
		n.start(t)
		c.Settled()
		time.Sleep(5 * time.Second)
		c.Keep(l)
		t.Logf("%s (%s): longest time without a confirmed write through the other two nodes: %s, through itself: %s",
			step.name, n.ID, l.gap(c.Others(n), began).Round(time.Millisecond), l.gap([]*Node{n}, began).Round(time.Millisecond))
	}
	c.Inspect(l)
	if n := strangers.Load(); n > 0 {
		t.Errorf("%d connections to port 2379 of another server", n)
	}
}

// trap listens where another server would look for a node's store, and counts
// who comes. It needs an address for every node, so it is there on Linux only.
func trap(t *testing.T, number int) *atomic.Int64 {
	var count atomic.Int64
	if runtime.GOOS != "linux" {
		return &count
	}
	for i := range 3 {
		_, peer, _ := place(number, i)
		host, _, _ := net.SplitHostPort(peer)
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "2379"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				count.Add(1)
				conn.Close()
			}
		}()
	}
	return &count
}
