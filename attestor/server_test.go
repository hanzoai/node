package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hanzo.ai/attestor/receipt"
)

const epoch0End = genesis0 + dayLen // the chain's clock past this closes epoch 0

func TestEpochClosesSettlesOnceAndSurvivesRestart(t *testing.T) {
	w := newWorld()
	chain := newFakeChain(t, epoch0End+1)
	j := filepath.Join(t.TempDir(), "j.jsonl")
	s := service(t, w, chain, j)
	ev := w.evidence("r1", genesis0+500, nil)
	if _, err := s.Accept(t.Context(), ev, genesis0+600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if chain.sent.Load() != 1 || len(s.minted) != 1 || !chain.spent(claimOf(t, ev)) {
		t.Fatalf("sent %d minted %d", chain.sent.Load(), len(s.minted))
	}
	if err := s.Close(t.Context()); err != nil || chain.sent.Load() != 1 {
		t.Fatal("an issued epoch settled again")
	}
	// restart: same journal, fresh process, same chain
	s2 := service(t, w, chain, j)
	s2.Set = s.Set
	if err := s2.replay(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s2.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if chain.sent.Load() != 1 || len(s2.minted) != 1 {
		t.Fatalf("restart settled again: %d sends", chain.sent.Load())
	}
	// and the closed epoch takes no late work after the restart
	if _, err := s2.Accept(t.Context(), w.evidence("late", genesis0+700, nil), genesis0+800); Reason(err) != ReasonClosed {
		t.Fatalf("late work into a closed epoch: %v", err)
	}
}

func TestEpochStaysOpenUntilTheChainClockPassesIt(t *testing.T) {
	w := newWorld()
	chain := newFakeChain(t, genesis0+100)
	s := service(t, w, chain, filepath.Join(t.TempDir(), "j"))
	if _, err := s.Accept(t.Context(), w.evidence("r1", genesis0+500, nil), genesis0+600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil || chain.sent.Load() != 0 {
		t.Fatalf("settled before the epoch closed: %v %d", err, chain.sent.Load())
	}
}

// Replay: the same signed evidence, again, is refused. A node changing its
// nonce, or a second node claiming the same workload, is refused too.
func TestReplayAndDuplicatesAreRefused(t *testing.T) {
	w := newWorld()
	s := service(t, w, newFakeChain(t, genesis0), filepath.Join(t.TempDir(), "j"))
	at := uint64(genesis0 + 500)
	ev := w.evidence("r1", at, nil)
	if _, err := s.Accept(t.Context(), ev, at+1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(t.Context(), ev, at+1); Reason(err) != ReasonDuplicate {
		t.Fatalf("same evidence twice: %v", err)
	}
	if _, err := s.Accept(t.Context(), w.evidence("r1", at, nil), at+1); Reason(err) != ReasonDuplicate {
		t.Fatalf("same workload, fresh nonce: %v", err)
	}
	// a second registered operator claiming the same request
	n2 := key("node2")
	w2 := *w
	w2.node = n2
	s.Policy.Operators[receipt.NodeID(n2.Public().(ed25519.PublicKey))] = w.provider
	if _, err := s.Accept(t.Context(), w2.evidence("r1", at, nil), at+1); Reason(err) != ReasonWorkload {
		t.Fatalf("same workload, another node: %v", err)
	}
	if got := s.counts["rejected_duplicate"]; got != 2 {
		t.Fatalf("rejected_duplicate = %d", got)
	}
	if n := len(s.Ledger.Open()); n != 1 {
		t.Fatalf("open epochs %d", n)
	}
}

// Double settlement: the chain has already spent the claim (a restart that lost
// its journal, a second attestor, a replayed transaction). Nothing is sent and
// the claim is recorded as settled.
func TestDoubleSettlementSendsNothing(t *testing.T) {
	w := newWorld()
	chain := newFakeChain(t, epoch0End+1)
	ev := w.evidence("r1", genesis0+500, nil)
	chain.claimed[claimOf(t, ev)] = true
	s := service(t, w, chain, filepath.Join(t.TempDir(), "j"))
	if _, err := s.Accept(t.Context(), ev, genesis0+600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if chain.sent.Load() != 0 {
		t.Fatalf("settled a spent claim: %d sends", chain.sent.Load())
	}
	if len(s.minted) != 1 || s.minted[0].Tx != "" {
		t.Fatalf("not recorded as already spent: %+v", s.minted)
	}
}

// A settlement that landed but whose receipt never came back is recorded, not
// repeated; and a journal lost entirely cannot re-mint what the chain holds.
func TestLostReceiptAndLostJournalDoNotRemint(t *testing.T) {
	w := newWorld()
	chain := newFakeChain(t, epoch0End+1)
	chain.failTx = true
	s := service(t, w, chain, filepath.Join(t.TempDir(), "j"))
	s.Sub.Polls, s.Sub.Every = 2, time.Millisecond // the send lands, its receipt never comes back
	ctx := t.Context()
	ev := w.evidence("r1", genesis0+500, nil)
	if _, err := s.Accept(ctx, ev, genesis0+600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatalf("a landed settlement was not recognised: %v", err)
	}
	if chain.sent.Load() != 1 || len(s.minted) != 1 {
		t.Fatalf("sent %d minted %d", chain.sent.Load(), len(s.minted))
	}
	chain.failTx = false
	// a fresh process with no journal at all: same evidence is re-accepted, and the chain refuses the rest
	s2 := service(t, w, chain, filepath.Join(t.TempDir(), "empty"))
	s2.Set = s.Set
	if _, err := s2.Accept(t.Context(), ev, genesis0+600); err != nil {
		t.Fatal(err)
	}
	if err := s2.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if chain.sent.Load() != 1 {
		t.Fatalf("a lost journal re-minted: %d sends", chain.sent.Load())
	}
}

type failingStore struct{}

func (failingStore) PutWork(_ context.Context, _ Entry) error { return errors.New("datastore down") }
func (failingStore) PutEpoch(_ context.Context, _ Commitment) error {
	return errors.New("datastore down")
}
func (failingStore) PutMint(_ context.Context, _ Minted) error { return errors.New("datastore down") }

// Nothing is accepted that is not kept.
func TestEvidenceThatCannotBeStoredIsNotAccepted(t *testing.T) {
	w := newWorld()
	s := service(t, w, newFakeChain(t, genesis0), filepath.Join(t.TempDir(), "j"))
	s.Store = Stores{failingStore{}}
	ev := w.evidence("r1", genesis0+500, nil)
	if _, err := s.Accept(t.Context(), ev, genesis0+600); Reason(err) != ReasonStore {
		t.Fatalf("%v", err)
	}
	if len(s.Ledger.Open()) != 0 {
		t.Fatal("an unrecorded claim stands")
	}
	s.Store = Stores{&Journal{Path: filepath.Join(t.TempDir(), "j2")}}
	if _, err := s.Accept(t.Context(), ev, genesis0+600); err != nil {
		t.Fatalf("the same evidence, once the store is back: %v", err)
	}
}

func TestHTTP(t *testing.T) {
	w := newWorld()
	s := service(t, w, newFakeChain(t, genesis0), filepath.Join(t.TempDir(), "j"))
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	post := func(ev Evidence) int {
		b, _ := json.Marshal(ev)
		r, err := http.Post(srv.URL+"/v1/poai/work", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	// the clock the handler uses is the wall clock, so this evidence is stale or from before genesis: refused, counted
	if got := post(w.evidence("r1", genesis0+5, nil)); got != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", got)
	}
	r, _ := http.Get(srv.URL + "/metrics")
	var b bytes.Buffer
	b.ReadFrom(r.Body)
	if !strings.Contains(b.String(), `hanzo_poai_rejected_total{reason="stale"} 1`) {
		t.Fatalf("metrics: %s", b.String())
	}
}
