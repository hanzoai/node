package quorum

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
)

const (
	prefix  = "/registry/quorum/"
	counter = prefix + "counter"
)

// Fate is what the client knows about a write when the call returns.
type Fate int

const (
	// Confirmed: the store said yes and named the revision.
	Confirmed Fate = iota
	// Refused: the store said that it did not take the write.
	Refused
	// Unknown: anything else. The write may be there or not.
	Unknown
)

func (f Fate) String() string { return [...]string{"confirmed", "refused", "unknown"}[f] }

// Write is one attempt. Its value is unlike that of any other attempt.
type Write struct {
	Node, Key, Value string
	// Prev is the revision the key had to have; 0 for a key that must not exist.
	Prev  int64
	Began time.Time
	Ended time.Time
	Fate  Fate
	Rev   int64
	Err   string
}

// Read is one read of the counter.
type Read struct {
	Node         string
	Began, Ended time.Time
	// Head is the revision of the store that answered, Rev that of the counter.
	Head, Rev int64
}

// History is everything the clients saw.
type History struct {
	mu     sync.Mutex
	writes []Write
	reads  []Read
	seq    int
}

func (h *History) value(node string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	return fmt.Sprintf("%s-%06d", node, h.seq)
}

func (h *History) wrote(w Write) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.writes = append(h.writes, w)
}

func (h *History) read(r Read) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reads = append(h.reads, r)
}

// Writes is a copy of the attempts so far.
func (h *History) Writes() []Write {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Write(nil), h.writes...)
}

// Reads is a copy of the reads so far.
func (h *History) Reads() []Read {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Read(nil), h.reads...)
}

// Dial opens a client the way the kube-apiserver inside K3s does (apiserver
// storage factory: 20 s to connect, a ping after 30 s without traffic, 10 s for
// its answer). A patient client sends no pings, so nothing ends its calls while
// the server stands still.
func Dial(t testing.TB, patient bool, nodes ...*Node) *clientv3.Client {
	t.Helper()
	cfg := clientv3.Config{DialTimeout: 20 * time.Second, Logger: zap.NewNop()}
	if !patient {
		cfg.DialKeepAliveTime, cfg.DialKeepAliveTimeout = 30*time.Second, 10*time.Second
	}
	for _, n := range nodes {
		cfg.Endpoints = append(cfg.Endpoints, "http://"+n.Etcd)
	}
	cli, err := clientv3.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// put writes key once, if its revision is still prev, as the kube-apiserver
// writes an object: one transaction that compares the revision.
func (h *History) put(ctx context.Context, cli *clientv3.Client, node, key, value string, prev int64) Write {
	w := Write{Node: node, Key: key, Value: value, Prev: prev, Began: time.Now()}
	txn := cli.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(key), "=", prev)).Then(clientv3.OpPut(key, value))
	if prev != 0 {
		txn = txn.Else(clientv3.OpGet(key))
	}
	resp, err := txn.Commit()
	w.Ended = time.Now()
	switch {
	case err == nil && resp.Succeeded:
		w.Fate, w.Rev = Confirmed, resp.Header.Revision
	case err == nil:
		w.Fate, w.Err = Refused, "the key has another revision"
	case errors.Is(err, rpctypes.ErrNoLeader):
		// hanzod answers this only for a write it applied nowhere.
		w.Fate, w.Err = Refused, err.Error()
	default:
		w.Fate, w.Err = Unknown, err.Error()
	}
	h.wrote(w)
	return w
}

// Load is a steady stream of writes and reads through every node.
type Load struct {
	*History
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	watches []*Watch
}

// pause between two calls of one client: about 25 writes a second in all.
const pause = 800 * time.Millisecond

// Run starts the clients. Each of them talks to its own node only.
func Run(t *testing.T, c *Cluster) *Load {
	ctx, cancel := context.WithCancel(context.Background())
	l := &Load{History: &History{}, cancel: cancel}
	for _, n := range c.Nodes {
		cli := Dial(t, false, n)
		t.Cleanup(func() { cli.Close() })
		for i := range 3 {
			l.wg.Go(func() { l.objects(ctx, cli, n.ID, fmt.Sprintf("%s%s-%d", prefix, n.ID, i)) })
		}
		l.wg.Go(func() { l.count(ctx, cli, n.ID) })
		l.wg.Go(func() { l.look(ctx, cli, n.ID) })
	}
	t.Cleanup(l.Stop)
	return l
}

// Stop ends the clients and waits for them.
func (l *Load) Stop() {
	l.cancel()
	l.wg.Wait()
}

func rest(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(pause/2 + rand.N(pause)):
	}
}

// objects alternates between a new object and a change to the client's own one.
func (l *Load) objects(ctx context.Context, cli *clientv3.Client, node, own string) {
	rev, known := int64(0), true
	for n := 0; ctx.Err() == nil; n++ {
		call, done := context.WithTimeout(context.Background(), 20*time.Second)
		l.put(call, cli, node, fmt.Sprintf("%s/%d", own, n), l.value(node), 0)
		if !known {
			if got, err := cli.Get(call, own); err == nil {
				rev, known = 0, true
				if len(got.Kvs) > 0 {
					rev = got.Kvs[0].ModRevision
				}
			}
		}
		if known {
			w := l.put(call, cli, node, own, l.value(node), rev)
			rev, known = w.Rev, w.Fate == Confirmed
		}
		done()
		rest(ctx)
	}
}

// count raises one number that all clients share.
func (l *Load) count(ctx context.Context, cli *clientv3.Client, node string) {
	for ctx.Err() == nil {
		call, done := context.WithTimeout(context.Background(), 20*time.Second)
		if got, err := cli.Get(call, counter); err == nil {
			rev, n := int64(0), 0
			if len(got.Kvs) > 0 {
				rev, n = got.Kvs[0].ModRevision, number(string(got.Kvs[0].Value))
			}
			l.put(call, cli, node, counter, fmt.Sprintf("%d|%s", n+1, l.value(node)), rev)
		}
		done()
		rest(ctx)
	}
}

func number(value string) int {
	head, _, _ := strings.Cut(value, "|")
	n, _ := strconv.Atoi(head)
	return n
}

// look reads the shared number.
func (l *Load) look(ctx context.Context, cli *clientv3.Client, node string) {
	for ctx.Err() == nil {
		call, done := context.WithTimeout(context.Background(), 20*time.Second)
		r := Read{Node: node, Began: time.Now()}
		if got, err := cli.Get(call, counter); err == nil {
			r.Ended, r.Head = time.Now(), got.Header.Revision
			if len(got.Kvs) > 0 {
				r.Rev = got.Kvs[0].ModRevision
			}
			l.read(r)
		}
		done()
		rest(ctx)
	}
}
