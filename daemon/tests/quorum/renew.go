package quorum

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// Pace is how a client keeps one object fresh.
type Pace struct {
	Name string
	// Every is the time from one renewal to the next, Call the limit of one try,
	// Tries how many follow each other before it waits again.
	Every, Call time.Duration
	Tries       int
}

var (
	// Lease is a kubelet with its node's lease: a quarter of the 40 s the lease
	// is valid, five tries, and the 10 s limit of its heartbeat client.
	Lease = Pace{"node lease", 10 * time.Second, 10 * time.Second, 5}
	// Leader is a controller with the lock of its leader: a try every 2 s, each
	// limited to half of the 10 s after which it gives the lock up.
	Leader = Pace{"leader lock", 2 * time.Second, 5 * time.Second, 1}
	// Probe asks all the time, to see when the store is there.
	Probe = Pace{"probe", 250 * time.Millisecond, 2 * time.Second, 1}
)

// Renewal is the record of one object that is kept fresh.
type Renewal struct {
	Pace
	mu    sync.Mutex
	calls []Write
}

// Renew keeps one object fresh through cli until the load ends.
func (l *Load) Renew(ctx context.Context, cli *clientv3.Client, node string, p Pace) *Renewal {
	r := &Renewal{Pace: p}
	key := prefix + "renew/" + l.value(node)
	l.wg.Go(func() {
		rev, known := int64(0), true
		for ctx.Err() == nil {
			began := time.Now()
			for range p.Tries {
				call, done := context.WithTimeout(context.Background(), p.Call)
				w := Write{Began: time.Now(), Fate: Unknown}
				if !known {
					if got, err := cli.Get(call, key); err == nil {
						rev, known = 0, true
						if len(got.Kvs) > 0 {
							rev = got.Kvs[0].ModRevision
						}
					}
				}
				if known {
					w = l.put(call, cli, node, key, l.value(node), rev)
					rev, known = w.Rev, w.Fate == Confirmed
				}
				done()
				w.Ended = time.Now()
				r.mu.Lock()
				r.calls = append(r.calls, w)
				r.mu.Unlock()
				if w.Fate == Confirmed || ctx.Err() != nil {
					break
				}
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Until(began.Add(p.Every))):
			}
		}
	})
	return r
}

// Last is the latest call that has ended.
func (r *Renewal) Last() Write {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) == 0 {
		return Write{Fate: Unknown}
	}
	return r.calls[len(r.calls)-1]
}

// Longest is the longest time from one confirmed renewal to the next since the
// given moment, counting the last one before it.
func (r *Renewal) Longest(since time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	longest, last := time.Duration(0), time.Time{}
	for _, w := range r.calls {
		if w.Fate != Confirmed {
			continue
		}
		if !last.IsZero() && w.Ended.After(since) {
			longest = max(longest, w.Ended.Sub(last))
		}
		last = w.Ended
	}
	return max(longest, time.Since(last)-r.Every)
}

// Without looks at the calls since the given moment: the time from the start of
// the first that failed to the end of the next good one, the time to the end of
// the last trouble, and how many failed.
func (r *Renewal) Without(since time.Time) (once, until time.Duration, failed int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var first time.Time
	trouble := false
	for _, w := range r.calls {
		switch {
		case w.Ended.Before(since):
		case w.Fate != Confirmed:
			if first.IsZero() {
				first = w.Began
			}
			trouble = true
			failed++
		case trouble:
			trouble, until = false, w.Ended.Sub(first)
			if once == 0 {
				once = until
			}
		}
	}
	return once, until, failed
}

// Watch follows everything under the test's prefix the way the kube-apiserver
// does. When the stream ends it is opened again after the last revision seen.
type Watch struct {
	Name string
	node string
	stop context.CancelFunc
	done chan struct{}

	mu     sync.Mutex
	events []Event
	at     []time.Time
	opened int
}

// Watch starts one through cli; its log is compared with that of node.
func (l *Load) Watch(t *testing.T, cli *clientv3.Client, name, node string) *Watch {
	ctx, stop := context.WithCancel(context.Background())
	w := &Watch{Name: name, node: node, stop: stop, done: make(chan struct{})}
	l.watches = append(l.watches, w)
	t.Cleanup(stop)
	go func() {
		defer close(w.done)
		from := int64(1)
		for ctx.Err() == nil {
			w.mu.Lock()
			w.opened++
			w.mu.Unlock()
			stream, end := context.WithCancel(clientv3.WithRequireLeader(ctx))
			for resp := range cli.Watch(stream, prefix, clientv3.WithPrefix(), clientv3.WithRev(from), clientv3.WithPrevKV(), clientv3.WithProgressNotify()) {
				w.mu.Lock()
				for _, ev := range resp.Events {
					w.events, w.at = append(w.events, event(ev)), append(w.at, time.Now())
					from = ev.Kv.ModRevision + 1
				}
				w.mu.Unlock()
			}
			end()
			time.Sleep(100 * time.Millisecond)
		}
	}()
	return w
}

// Silence is the longest time without an event since the given moment.
func (w *Watch) Silence(since time.Time) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	longest, last := time.Duration(0), since
	for _, at := range w.at {
		if at.After(since) {
			longest, last = max(longest, at.Sub(last)), at
		}
	}
	return max(longest, time.Since(last))
}

// check ends the watch once it has caught up and compares it with the node's
// log: every entry once, in order.
func (w *Watch) check(c *Cluster) {
	c.t.Helper()
	held := c.Logs[w.node]
	last := held[len(held)-1].Rev
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		w.mu.Lock()
		there := len(w.events) > 0 && w.events[len(w.events)-1].Rev >= last
		w.mu.Unlock()
		if there {
			break
		}
	}
	w.stop()
	<-w.done
	seen := map[int64]int{}
	for _, e := range w.events {
		seen[e.Rev]++
	}
	lost, twice := 0, 0
	for _, e := range held {
		switch n := seen[e.Rev]; {
		case n == 0:
			lost++
		case n > 1:
			twice++
		}
	}
	if lost > 0 || twice > 0 || !slices.Equal(w.events[:min(len(held), len(w.events))], held) {
		c.t.Errorf("WATCH %s: %d of %d events lost, %d delivered twice, or not in the order of the log", w.Name, lost, len(held), twice)
	}
	c.t.Logf("watch %s: %d events, %d lost, %d twice, opened %d times", w.Name, len(w.events), lost, twice, w.opened)
}
