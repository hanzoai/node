package quorum

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// The writer stands still for a minute while clients wait for it, another node
// becomes the writer, and the old one wakes up in the belief that no time has
// passed. It must pass the waiting writes on or refuse them; it must not confirm
// one by itself.
func TestWriterSleepsAMinute(t *testing.T) {
	t.Parallel()
	sleeper(t, 1, time.Minute)
}

// The same with stops around the 15 s after which the others give the writer
// up: the moment at which two nodes can both believe that they are the writer.
func TestWriterSleepsAroundTheLease(t *testing.T) {
	t.Parallel()
	sleeper(t, 2, 3*time.Second, 14*time.Second, 15*time.Second, 15500*time.Millisecond, 17*time.Second, 21*time.Second)
}

func sleeper(t *testing.T, net int, stops ...time.Duration) {
	c := Start(t, net)
	l := Run(t, c)
	time.Sleep(5 * time.Second)
	for _, stop := range stops {
		l.sleep(t, c, stop)
		time.Sleep(5 * time.Second)
		c.Keep(l)
	}
	c.Inspect(l)
}

// sleep stops the writer for a while and keeps sending it writes.
func (l *Load) sleep(t *testing.T, c *Cluster, stop time.Duration) {
	old := c.Settled()
	before, err := old.Status()
	if err != nil {
		t.Fatal(err)
	}

	// Two connections: one is given up after 40 s without an answer, as the
	// kube-apiserver does it, the other waits as long as it takes.
	quick, patient := Dial(t, false, old), Dial(t, true, old)
	defer quick.Close()
	defer patient.Close()
	for _, cli := range []*clientv3.Client{quick, patient} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if _, err := cli.Get(ctx, counter); err != nil {
			t.Fatalf("the writer does not answer before it is stopped: %v", err)
		}
		cancel()
	}
	// Objects that exist, so that waiting changes to them can be sent too.
	type object struct {
		key string
		rev int64
	}
	var objects []object
	for i := range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		value := l.value(old.ID)
		w := l.put(ctx, patient, old.ID, fmt.Sprintf("%swaiting/%s", prefix, value), value, 0)
		cancel()
		if w.Fate != Confirmed {
			t.Fatalf("object %d is not confirmed before the stop: %+v", i, w)
		}
		objects = append(objects, object{w.Key, w.Rev})
	}

	var waiting sync.WaitGroup
	var mu sync.Mutex
	var held []Write
	send := func(cli *clientv3.Client, key string, prev int64) {
		waiting.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), stop+2*time.Minute)
			defer cancel()
			value := l.value(old.ID)
			if key == "" {
				key = prefix + "waiting/" + value
			}
			w := l.put(ctx, cli, old.ID, key, value, prev)
			mu.Lock()
			held = append(held, w)
			mu.Unlock()
		})
	}

	// Writes that are on their way when it stops, ...
	for range 20 {
		send(patient, "", 0)
	}
	time.Sleep(3 * time.Millisecond)
	old.Sleep(t)
	stopped := time.Now()
	// ... writes that arrive while it stands still, spread over the time, ...
	for i := range 40 {
		time.Sleep(time.Until(stopped.Add(stop * time.Duration(i) / 40)))
		send(quick, "", 0)
		send(patient, "", 0)
		if i%2 == 0 {
			send(patient, objects[i/2].key, objects[i/2].rev)
		}
	}
	time.Sleep(time.Until(stopped.Add(stop)))

	// ... while the others go on without it.
	next := "not asked for"
	if stop > 30*time.Second {
		for _, n := range c.Others(old) {
			st, err := n.Status()
			if err != nil || !st.Quorum || st.Writer == old.ID {
				t.Errorf("%s has no other writer after %s: %+v %v", n.ID, stop, st, err)
			}
			next = fmt.Sprintf("%s in term %d", st.Writer, st.Term)
		}
	}
	old.Wake(t)
	woken := time.Now()
	// ... and writes that arrive with the first instruction it executes.
	for range 20 {
		send(patient, "", 0)
	}
	waiting.Wait()
	c.Settled()

	outcome := map[Fate]int{}
	var first time.Duration
	for _, w := range held {
		outcome[w.Fate]++
		if w.Fate == Confirmed && w.Ended.After(woken) && (first == 0 || w.Ended.Sub(woken) < first) {
			first = w.Ended.Sub(woken)
		}
	}
	gap := l.gap(c.Others(old), stopped)
	t.Logf("%s, writer in term %d, stood still for %s; meanwhile the writer was %s; its %d waiting writes: %d confirmed (first %s after it woke), %d refused, %d unknown; "+
		"longest time without a confirmed write through the other nodes: %s",
		old.ID, before.Term, stop, next, len(held), outcome[Confirmed], first.Round(time.Millisecond), outcome[Refused], outcome[Unknown], gap.Round(time.Millisecond))
}

// gap is the longest time since the given moment in which no write through any
// of the nodes was confirmed.
func (l *Load) gap(nodes []*Node, since time.Time) time.Duration {
	var ends []time.Time
	for _, w := range l.Writes() {
		for _, n := range nodes {
			if w.Node == n.ID && w.Fate == Confirmed && w.Ended.After(since) {
				ends = append(ends, w.Ended)
			}
		}
	}
	longest, last := time.Duration(0), since
	for _, e := range sorted(ends) {
		longest, last = max(longest, e.Sub(last)), e
	}
	return max(longest, time.Since(last))
}
