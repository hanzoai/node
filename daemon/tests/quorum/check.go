package quorum

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// Event is one entry of a node's log under the test's prefix.
type Event struct {
	Rev        int64
	Key, Value string
	Gone       bool
}

// log reads the node's own log from one revision to another. When the store no
// longer keeps the first of them it starts at the oldest one it has; the second
// result is the revision it started at.
func (n *Node) log(t testing.TB, from, last int64) ([]Event, int64, error) {
	cli := Dial(t, false, n)
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for {
		var out []Event
		floor := int64(0)
		for resp := range cli.Watch(ctx, prefix, clientv3.WithPrefix(), clientv3.WithRev(from)) {
			if floor = resp.CompactRevision; floor > 0 {
				break
			}
			if err := resp.Err(); err != nil {
				return out, from, err
			}
			for _, ev := range resp.Events {
				out = append(out, event(ev))
			}
			if len(out) > 0 && out[len(out)-1].Rev >= last {
				return out, from, nil
			}
		}
		if floor < from {
			return out, from, fmt.Errorf("the log ends before revision %d: %w", last, ctx.Err())
		}
		from = floor + 1
	}
}

func event(ev *clientv3.Event) Event {
	return Event{ev.Kv.ModRevision, string(ev.Kv.Key), string(ev.Kv.Value), ev.Type == clientv3.EventTypeDelete}
}

// Verify compares what the clients were told with the logs of all nodes. It
// returns every contradiction; an empty list means there is none.
//
//   - every node holds the same entry at every revision;
//   - a confirmed write is in every log, at the revision it was confirmed for;
//   - no write is in a log twice, and one that was refused is not there at all;
//   - every write followed the revision it named, so no write went under;
//   - a read shows every write that was confirmed before the read began.
//
// A node that confirmed a write without a quorum shows up in the first two: its
// entry is missing from the other logs, or stands beside another at the same
// revision.
func Verify(writes []Write, reads []Read, logs map[string][]Event) []string {
	var bad []string
	report := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }

	at := map[int64]Event{}
	from := map[int64]string{}
	names := make([]string, 0, len(logs))
	for name := range logs {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, e := range logs[name] {
			if other, ok := at[e.Rev]; ok && other != e {
				report("TWO VALUES AT REVISION %d: %s has %+v, %s has %+v", e.Rev, from[e.Rev], other, name, e)
			} else if !ok {
				at[e.Rev], from[e.Rev] = e, name
			}
		}
	}

	type place struct {
		rev, prev int64
		times     int
	}
	attempts := map[string]Write{}
	for _, w := range writes {
		attempts[w.Value] = w
	}
	for _, name := range names {
		found := map[string]place{}
		latest := map[string]int64{}
		before := int64(0)
		held := map[int64]bool{}
		for _, e := range logs[name] {
			if e.Rev <= before {
				report("%s: revision %d follows revision %d", name, e.Rev, before)
			}
			before = e.Rev
			held[e.Rev] = true
			p := found[e.Value]
			p.rev, p.prev, p.times = e.Rev, latest[e.Key], p.times+1
			found[e.Value] = p
			latest[e.Key] = e.Rev
			if _, ours := attempts[e.Value]; !ours {
				report("%s: revision %d holds %+v, which no client wrote", name, e.Rev, e)
			}
		}
		for rev, e := range at {
			if !held[rev] {
				report("%s: revision %d is missing; another node has %+v", name, rev, e)
			}
		}
		for _, w := range writes {
			p, there := found[w.Value]
			switch {
			case p.times > 1:
				report("APPLIED %d TIMES on %s: %+v", p.times, name, w)
			case there && p.prev != w.Prev:
				report("%s: %+v is at revision %d after revision %d, not after the one it named", name, w, p.rev, p.prev)
			}
			switch {
			case w.Fate == Confirmed && !there:
				report("CONFIRMED WRITE MISSING on %s: %+v", name, w)
			case w.Fate == Confirmed && p.rev != w.Rev:
				report("%s: %+v is at revision %d, not where it was confirmed", name, w, p.rev)
			case w.Fate == Refused && there:
				report("REFUSED WRITE APPLIED on %s at revision %d: %+v", name, p.rev, w)
			}
		}
	}

	for _, r := range reads {
		var head, rev int64
		for _, w := range writes {
			if w.Fate == Confirmed && w.Ended.Before(r.Began) {
				head = max(head, w.Rev)
				if w.Key == counter {
					rev = max(rev, w.Rev)
				}
			}
		}
		if r.Head < head || r.Rev < rev {
			report("OLD READ through %s at %s: store %d, counter %d; confirmed before it: %d and %d",
				r.Node, r.Began.Format(time.TimeOnly), r.Head, r.Rev, head, rev)
		}
	}
	return bad
}

// Keep waits until all three nodes hold a write that is confirmed now, and adds
// what their logs gained since the last call to c.Logs. The store drops old
// revisions once 8192 newer ones are there, so it is called after every
// disturbance.
func (c *Cluster) Keep(l *Load) {
	c.t.Helper()
	cli := Dial(c.t, false, c.Nodes...)
	defer cli.Close()
	var end Write
	for deadline := time.Now().Add(2 * time.Minute); ; {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		value := l.value("end")
		end = l.put(ctx, cli, "any", prefix+"end/"+value, value, 0)
		cancel()
		if end.Fate == Confirmed {
			break
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("no write is confirmed after the disturbance: %s\n%s", end.Err, c.tail(40))
		}
	}
	for _, n := range c.Nodes {
		from := int64(1)
		if held := c.Logs[n.ID]; len(held) > 0 {
			from = held[len(held)-1].Rev + 1
		}
		log, start, err := n.log(c.t, from, end.Rev)
		if err != nil {
			c.t.Errorf("%s: %v", n.ID, err)
		}
		if start != from {
			c.t.Errorf("%s: revisions %d to %d were dropped before they were read", n.ID, from, start-1)
		}
		c.Logs[n.ID] = append(c.Logs[n.ID], log...)
	}
}

// Inspect ends the load and fails the test for every contradiction between what
// the clients were told and what the three stores hold. What was read from a
// store before must still be there.
func (c *Cluster) Inspect(l *Load) {
	c.t.Helper()
	l.Stop()
	c.Settled()
	// A write whose client has gone may still be on its way through a server.
	time.Sleep(5 * time.Second)
	c.Keep(l)
	for _, n := range c.Nodes {
		held := c.Logs[n.ID]
		again, start, err := n.log(c.t, 1, held[len(held)-1].Rev)
		if err != nil {
			c.t.Errorf("%s: %v", n.ID, err)
		}
		i := slices.IndexFunc(held, func(e Event) bool { return e.Rev >= start })
		if !slices.Equal(held[i:], again) {
			c.t.Errorf("CHANGED LATER on %s: the entries from revision %d on are not those read before", n.ID, start)
		}
	}
	for _, w := range l.watches {
		w.check(c)
	}
	writes, reads := l.Writes(), l.Reads()
	fates := map[Fate]int{}
	for _, w := range writes {
		fates[w.Fate]++
	}
	bad := Verify(writes, reads, c.Logs)
	c.t.Logf("RESULT %s: %d writes (%d confirmed, %d refused, %d unknown), %d reads, %d log entries on each node, %d contradictions",
		c.t.Name(), len(writes), fates[Confirmed], fates[Refused], fates[Unknown], len(reads), len(c.Logs[c.Nodes[0].ID]), len(bad))
	for i, b := range bad {
		if i == 30 {
			c.t.Errorf("and %d more", len(bad)-i)
			break
		}
		c.t.Error(b)
	}
}

func sorted(at []time.Time) []time.Time {
	slices.SortFunc(at, time.Time.Compare)
	return at
}
