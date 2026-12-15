package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeDatastore records what is sent and serves canned reads.
type fakeDatastore struct {
	mu    sync.Mutex
	qs    []string
	rows  map[string][]string // table -> inserted JSON rows
	heads []http.Header
	down  bool
}

func newFakeDatastore(t *testing.T) (*Datastore, *fakeDatastore) {
	f := &fakeDatastore{rows: map[string][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down {
			http.Error(w, "down", 503)
			return
		}
		q := r.URL.Query().Get("query")
		f.qs = append(f.qs, q)
		f.heads = append(f.heads, r.Header.Clone())
		if r.URL.Query().Get("password") != "" || strings.Contains(r.URL.RawQuery, "hunter2") {
			t.Error("the password rode in the URL")
		}
		if strings.HasPrefix(q, "INSERT INTO hanzo.") {
			table := strings.Fields(q)[2][len("hanzo."):]
			b, _ := io.ReadAll(r.Body)
			f.rows[table] = append(f.rows[table], strings.TrimSpace(string(b)))
		}
	}))
	t.Cleanup(srv.Close)
	return &Datastore{URL: srv.URL, Database: "hanzo", User: "svc", Password: "hunter2", Network: testNetwork}, f
}

func TestDatastoreSinkWritesIdempotentKeyedRowsWithoutLeakingTheSecret(t *testing.T) {
	d, f := newFakeDatastore(t)
	if err := d.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, s := range f.qs {
		if strings.Contains(s, "poai_receipt") && !strings.Contains(s, "ReplacingMergeTree ORDER BY (network, epoch, claim)") {
			t.Fatalf("receipts are not keyed by claim: %s", s)
		}
	}
	w := newWorld()
	ev := w.evidence("r1", genesis0+500, nil)
	for range 2 { // the same row twice: the table, not the writer, makes it one
		if err := d.PutWork(t.Context(), Entry{Epoch: 0, Evidence: ev}); err != nil {
			t.Fatal(err)
		}
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(f.rows["poai_receipt"][0]), &row); err != nil {
		t.Fatal(err)
	}
	if row["claim"] != idHex(claimOf(t, ev)) || row["input_tokens"] != float64(100) || row["epoch"] != float64(0) {
		t.Fatalf("%v", row)
	}
	if len(f.rows["poai_receipt"]) != 2 {
		t.Fatal("both writes should reach the table, which keeps one")
	}
	if f.heads[len(f.heads)-1].Get("X-ClickHouse-Key") != "hunter2" {
		t.Fatal("password is not sent in the header")
	}
	f.down = true
	if err := d.PutWork(t.Context(), Entry{Evidence: ev}); err == nil {
		t.Fatal("a failed write reported success")
	}
}

// The service refuses evidence while the datastore is down and recovers when it is back.
func TestServiceFailsClosedWhenTheDatastoreIsDown(t *testing.T) {
	d, f := newFakeDatastore(t)
	w := newWorld()
	s := service(t, w, newFakeChain(t, genesis0), t.TempDir()+"/j")
	s.Store = Stores{d}
	f.down = true
	ev := w.evidence("r1", genesis0+500, nil)
	if _, err := s.Accept(t.Context(), ev, genesis0+600); Reason(err) != ReasonStore {
		t.Fatalf("%v", err)
	}
	f.down = false
	if _, err := s.Accept(t.Context(), ev, genesis0+600); err != nil {
		t.Fatal(err)
	}
}
