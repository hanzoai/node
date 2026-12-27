package quorum

import (
	"context"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// The case that stops around the lease meet by chance, made exact. Both peers
// apply a write, their answers do not reach the writer, and the writer stands
// still until another one has taken over. When it wakes up, its second attempt
// is refused by both. The write is there all the same: its client may be told
// that it is confirmed or that the outcome is unknown, never that it was refused.
func TestLostAnswer(t *testing.T) {
	t.Parallel()
	c := StartRelayed(t, 8)
	l := &Load{History: &History{}, cancel: func() {}}
	for _, k := range []string{"create", "update"} {
		old := c.Settled()
		cli := Dial(t, true, old)
		defer cli.Close()
		key, prev := prefix+"lost/"+k, int64(0)
		if k == "update" {
			w := l.one(cli, old.ID, key, l.value(old.ID), 0)
			if w.Fate != Confirmed {
				t.Fatalf("the object to change is not confirmed: %+v", w)
			}
			prev = w.Rev
		}

		var ways []*Relay
		for _, r := range c.Relays {
			if r.From == old.ID {
				ways = append(ways, r)
				r.Hold()
			}
		}
		value, began := l.value(old.ID), time.Now()
		told := make(chan Write, 1)
		go func() { told <- l.one(cli, old.ID, key, value, prev) }()
		both := func(is func(Exchange) bool) bool {
			for _, r := range ways {
				hit := false
				for _, x := range r.About(value) {
					hit = hit || is(x)
				}
				if !hit {
					return false
				}
			}
			return true
		}
		for !both(Exchange.Applied) {
			if time.Since(began) > 10*time.Second {
				t.Fatalf("%s: the write did not reach both peers:%s", k, c.trace(value, began))
			}
			time.Sleep(time.Millisecond)
		}
		old.Sleep(t)

		// The others go on without it once a write through them is confirmed.
		other := Dial(t, false, c.Others(old)...)
		defer other.Close()
		for next := l.value("other"); ; next = l.value("other") {
			if w := l.one(other, "other", prefix+"lost/others/"+next, next, 0); w.Fate == Confirmed {
				break
			}
			if time.Since(began) > 2*time.Minute {
				t.Fatalf("%s: the others did not take over\n%s", k, c.tail(40))
			}
		}
		for _, r := range ways {
			r.Release()
		}
		old.Wake(t)
		w := <-told
		t.Logf("%s: the client was told %s %s after %s; the way of the write:%s",
			k, w.Fate, w.Err, w.Ended.Sub(began).Round(time.Millisecond), c.trace(value, began))
		if !both(Exchange.Overtaken) {
			t.Errorf("%s: the case was not met: no second attempt was refused for its term by both peers", k)
		}
	}
	c.Inspect(l)
}

// one is a single write with time enough to outlast a sleeping writer.
func (l *Load) one(cli *clientv3.Client, node, key, value string, prev int64) Write {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	return l.put(ctx, cli, node, key, value, prev)
}
