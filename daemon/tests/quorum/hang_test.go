package quorum

import (
	"context"
	"testing"
	"time"
)

// After this long without a renewal Kubernetes 1.32 and later give a node up
// (node-monitor-grace-period; 40 s before 1.32), and a controller its lock.
const (
	grace    = 50 * time.Second
	deadline = 10 * time.Second
)

// The hanzod of one node accepts connections and answers nothing for a minute.
// It is measured, not judged, how long the clients of that node are without a
// store when they may use only their own, and when they may use all three. The
// test fails if they do not come back by themselves, if a watch loses an event,
// or if the stores contradict what the clients were told.
func TestHangingStore(t *testing.T) {
	for i, k := range []struct {
		name        string
		writer, all bool
	}{
		{"follower, own store only", false, false},
		{"writer, own store only", true, false},
		{"follower, all three stores", false, true},
		{"writer, all three stores", true, true},
	} {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			c := Start(t, 4+i)
			l := Run(t, c)
			node := c.Settled()
			if !k.writer {
				node = c.Others(node)[1]
			}
			stores := []*Node{node}
			if k.all {
				stores = c.Nodes
			}
			cli := Dial(t, false, stores...)
			t.Cleanup(func() { cli.Close() })
			ctx, end := context.WithCancel(context.Background())
			t.Cleanup(end)
			var kept []*Renewal
			for _, p := range []Pace{Probe, Lease, Leader} {
				kept = append(kept, l.Renew(ctx, cli, node.ID, p))
			}
			watch := l.Watch(t, cli, "of the clients of "+node.ID, node.ID)
			time.Sleep(15 * time.Second)

			node.Sleep(t)
			began := time.Now()
			time.Sleep(time.Minute)
			node.Wake(t)
			c.Settled()
			time.Sleep(30 * time.Second)

			once, until, failed := kept[0].Without(began)
			lease, leader := kept[1].Longest(began), kept[2].Longest(began)
			silent := watch.Silence(began)
			for _, r := range kept {
				if last := r.Last(); last.Fate != Confirmed {
					t.Errorf("the %s has not come back 30 s after the store: %+v", r.Name, last)
				}
			}
			end()
			t.Logf("RESULT %s: first failed call to first good one %s, to the last trouble %s (%d calls failed); longest time between two renewals of the node lease %s (given up after %s: %t), of the leader lock %s (given up after %s: %t); watch silent for %s",
				t.Name(), once.Round(100*time.Millisecond), until.Round(100*time.Millisecond), failed,
				lease.Round(100*time.Millisecond), grace, lease > grace,
				leader.Round(100*time.Millisecond), deadline, leader > deadline,
				silent.Round(100*time.Millisecond))
			c.Keep(l)
			c.Inspect(l)
		})
	}
}
