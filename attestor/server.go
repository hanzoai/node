// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"

	"hanzo.ai/attestor/receipt"
)

// maxEvidence bounds one submission: a node key and two signature sets, hex
// encoded. 256 KiB holds the pair under the largest pinned set (31 issuers).
const maxEvidence = 256 << 10

// Service is the testnet and devnet attestor: it verifies evidence, keeps it,
// and once the chain's clock has closed an epoch it commits the epoch, issues
// its records, signs them as the pinned attester set, and settles the mints.
//
// It is NOT the A-chain. Off mainnet it stands in for it, and says so: quality
// is "both parties signed", not a scored output. Mainnet settlement is the
// A-chain's and is not enabled here.
type Service struct {
	Network string
	ChainID uint64
	Policy  *Policy
	Set     *Set
	Signers []int
	Ledger  *Ledger
	Chain   *Chain
	Sub     *Submitter
	Rate    *uint256.Int // AI wei per micro-USD of paid usage; DAO parameter (placeholder off mainnet)
	Store   Store        // evidence, commitments and settlements; a failed write fails the operation
	Archive Archive      // replayed on boot

	// gate keeps a claim's registration and its storage one step from the point
	// of view of an epoch closing: Accept holds it shared, Close exclusive, so a
	// commitment never covers a claim whose evidence is not yet kept.
	gate    sync.RWMutex
	mu      sync.Mutex
	minted  []Minted
	done    map[string]bool // claim ids settled, from the archive or the chain
	pending []poai.Record   // issued, not yet settled: retried until the chain takes them
	commits []Commitment    // closed, not yet stored: stored before any mint of their epoch
	unsaved []Minted        // settled on chain, not yet stored
	counts  map[string]uint64
}

// Minted is one receipt of emission: the record and the transaction that
// credited it. Tx is empty when the chain had already spent the claim.
type Minted struct {
	Epoch    uint32 `json:"epoch"`
	Seq      uint64 `json:"seq"`
	ClaimID  string `json:"claim_id"`
	User     string `json:"user"`
	Provider string `json:"provider"`
	Gross    string `json:"gross_wei"`
	Fee      string `json:"fee_wei"`
	Tx       string `json:"tx"`
	Block    uint64 `json:"block"`
}

func (s *Service) count(k string) {
	s.mu.Lock()
	s.counts[k]++
	s.mu.Unlock()
}

// Accept verifies one piece of evidence and, if it stands, registers and keeps
// it. It returns the epoch the work belongs to.
func (s *Service) Accept(ctx context.Context, ev Evidence, now uint64) (uint32, error) {
	e, err := s.accept(ctx, ev, now)
	if err != nil {
		s.count("rejected_" + Reason(err))
		return 0, err
	}
	s.count("accepted")
	return e, nil
}

func (s *Service) accept(ctx context.Context, ev Evidence, now uint64) (uint32, error) {
	s.gate.RLock()
	defer s.gate.RUnlock()
	w, err := s.register(ev, now)
	if err != nil {
		return 0, err
	}
	if err := s.Store.PutWork(ctx, Entry{Epoch: w.Epoch, Evidence: ev}); err != nil {
		s.Ledger.Forget(w)
		return 0, &Reject{Reason: ReasonStore, Err: err}
	}
	return w.Epoch, nil
}

// register verifies evidence and enters it in the ledger, writing nothing.
func (s *Service) register(ev Evidence, now uint64) (Work, error) {
	sc, su := ev.Signed()
	v, err := s.Policy.Verify(sc, su, now)
	if err != nil {
		return Work{}, err
	}
	w := Work{Verified: v, Requests: 1, Quality: 100, PaidAI: Convert(v.PaidMicroUSD, s.Rate)}
	return w, s.Ledger.Register(w)
}

func (s *Service) epochEnd(e uint32) uint64 {
	p := s.Policy.Params
	return poai.EpochEnd(p.GenesisStart, p.EraSeconds, e, p.EraEpochs)
}

// Close commits, issues and settles every epoch that has ended on the chain's
// clock, oldest first.
func (s *Service) Close(ctx context.Context) error {
	now, err := s.Chain.Timestamp(ctx)
	if err != nil {
		return err
	}
	var due []uint32
	for e := range s.Ledger.Open() {
		if now >= s.epochEnd(e) {
			due = append(due, e)
		}
	}
	slices.Sort(due)
	if err := s.issue(due, now); err != nil {
		return err
	}
	return s.drain(ctx)
}

func (s *Service) issue(due []uint32, now uint64) error {
	s.gate.Lock()
	defer s.gate.Unlock()
	for _, e := range due {
		recs, c, err := s.Ledger.Issue(e, s.ChainID, now)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.pending = append(s.pending, recs...)
		s.commits = append(s.commits, c)
		s.mu.Unlock()
	}
	return nil
}

// drain stores each closed epoch's commitment, then settles pending records in
// sequence order. A commitment is durable before any of its records is minted.
// A record the chain refuses stays pending and the loop stops, so seq stays
// gapless. The chain's own spent set is consulted before every send and after
// every failed one, so a settlement that landed but was not seen, or a replayed
// one, is recorded rather than repeated.
func (s *Service) drain(ctx context.Context) error {
	for {
		s.mu.Lock()
		if len(s.commits) == 0 {
			s.mu.Unlock()
			break
		}
		c := s.commits[0]
		s.mu.Unlock()
		if err := s.Store.PutEpoch(ctx, c); err != nil {
			return fmt.Errorf("commitment %d: %w", c.Epoch, err)
		}
		s.mu.Lock()
		s.commits = s.commits[1:]
		s.mu.Unlock()
	}
	for {
		s.mu.Lock()
		if len(s.unsaved) == 0 {
			s.mu.Unlock()
			break
		}
		m := s.unsaved[0]
		s.mu.Unlock()
		if err := s.Store.PutMint(ctx, m); err != nil {
			return fmt.Errorf("settlement %d: %w", m.Seq, err)
		}
		s.mu.Lock()
		s.unsaved = s.unsaved[1:]
		s.mu.Unlock()
	}
	for {
		s.mu.Lock()
		if len(s.pending) == 0 {
			s.mu.Unlock()
			return nil
		}
		r := s.pending[0]
		id := hex.EncodeToString(r.ClaimID[:])
		skip := s.done[id]
		s.mu.Unlock()
		if skip {
			s.pop()
			continue
		}
		m, err := s.settle(ctx, r)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.minted = append(s.minted, m)
		s.done[id] = true
		s.unsaved = append(s.unsaved, m)
		s.pending = s.pending[1:]
		s.counts["settled"]++
		s.mu.Unlock()
		if err := s.Store.PutMint(ctx, m); err != nil {
			return fmt.Errorf("settlement %d: %w", m.Seq, err)
		}
		s.mu.Lock()
		s.unsaved = s.unsaved[:len(s.unsaved)-1]
		s.mu.Unlock()
	}
}

func (s *Service) pop() {
	s.mu.Lock()
	s.pending = s.pending[1:]
	s.mu.Unlock()
}

// settle credits one record, once. If the chain has already spent the claim it
// returns that fact and sends nothing.
func (s *Service) settle(ctx context.Context, r poai.Record) (Minted, error) {
	m := Minted{Epoch: r.Epoch, Seq: r.Seq, ClaimID: hex.EncodeToString(r.ClaimID[:]), User: hex.EncodeToString(r.User[:]),
		Provider: hex.EncodeToString(r.Provider[:]), Gross: r.Gross.Dec(), Fee: r.Fee.Dec()}
	spent, err := s.Chain.Claimed(ctx, r.ClaimID)
	if err != nil {
		return m, fmt.Errorf("claimed seq %d: %w", r.Seq, err)
	}
	if spent {
		return m, nil
	}
	env, err := s.Set.Envelope(r.Marshal(), s.Signers)
	if err != nil {
		return m, err
	}
	rc, err := s.Sub.Send(ctx, calldata(selMint, env))
	if err != nil {
		// The send may have landed even though no receipt was seen.
		if spent, cerr := s.Chain.Claimed(ctx, r.ClaimID); cerr == nil && spent {
			return m, nil
		}
		return m, fmt.Errorf("mint seq %d: %w", r.Seq, err)
	}
	m.Tx, m.Block = rc.TxHash.Hex(), rc.BlockNumber.Uint64()
	return m, nil
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/poai/work", func(w http.ResponseWriter, r *http.Request) {
		var ev Evidence
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEvidence)).Decode(&ev); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		e, err := s.Accept(r.Context(), ev, uint64(time.Now().Unix()))
		if err != nil {
			code := http.StatusUnprocessableEntity
			var rj *Reject
			if errors.As(err, &rj) && rj.Reason == ReasonStore {
				code = http.StatusServiceUnavailable
			}
			http.Error(w, err.Error(), code)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"accepted": true, "epoch": e, "closes": s.epochEnd(e)})
	})
	mux.HandleFunc("GET /v1/poai/status", func(w http.ResponseWriter, r *http.Request) {
		open := s.Ledger.Open()
		s.mu.Lock()
		defer s.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"network": s.Network, "stand_in": "attestor, not the A-chain", "open_epochs": open, "pending": len(s.pending), "minted": s.minted})
	})
	mux.HandleFunc("GET /v1/poai/proof", func(w http.ResponseWriter, r *http.Request) {
		ep, err := strconv.ParseUint(r.URL.Query().Get("epoch"), 10, 32)
		cl, cerr := unhexID(strings.TrimPrefix(r.URL.Query().Get("claim"), "0x"))
		if err != nil || cerr != nil {
			http.Error(w, "epoch and claim are required", http.StatusBadRequest)
			return
		}
		path, leaf, ok := s.Ledger.Proof(uint32(ep), cl)
		if !ok {
			http.NotFound(w, r)
			return
		}
		hexes := make([]string, len(path))
		for i, p := range path {
			hexes[i] = hex.EncodeToString(p[:])
		}
		json.NewEncoder(w).Encode(map[string]any{"leaf": hex.EncodeToString(leaf[:]), "path": hexes})
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		keys := make([]string, 0, len(s.counts))
		for k := range s.counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			if reason, ok := strings.CutPrefix(k, "rejected_"); ok {
				fmt.Fprintf(&b, "hanzo_poai_rejected_total{reason=%q} %d\n", reason, s.counts[k])
			} else {
				fmt.Fprintf(&b, "hanzo_poai_%s_total %d\n", k, s.counts[k])
			}
		}
		fmt.Fprintf(&b, "hanzo_poai_pending_records %d\nhanzo_poai_unstored_commitments %d\n", len(s.pending), len(s.commits)+len(s.unsaved))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.Write([]byte(b.String()))
	})
	return mux
}

// replay rebuilds the ledger from the archive, so a restart neither loses
// registered work, nor mints a claim twice, nor accepts a closed epoch's work
// again. Each stored commitment is re-derived and must match byte for byte:
// the archive is trusted for nothing it cannot prove.
func (s *Service) replay(ctx context.Context) error {
	if s.Archive == nil {
		return nil
	}
	es, cs, ms, err := s.Archive.Load(ctx)
	if err != nil {
		return err
	}
	var at uint64
	for _, e := range es {
		sc, su := e.Evidence.Signed()
		c, cerr := receipt.UnmarshalCompute(sc.Body)
		u, uerr := receipt.UnmarshalUsage(su.Body)
		if cerr != nil || uerr != nil {
			return errors.New("archive: unreadable evidence")
		}
		at = max(at, c.IssuedAt, u.IssuedAt)
	}
	for _, e := range es {
		// A repeat is a write that reached one store and was retried, not new work.
		if _, err := s.register(e.Evidence, at); err != nil && !errors.Is(err, ErrDuplicate) {
			return fmt.Errorf("archive: %w", err)
		}
	}
	now := uint64(time.Now().Unix())
	for _, c := range cs {
		recs, got, err := s.Ledger.Issue(c.Epoch, s.ChainID, now)
		if err != nil {
			return fmt.Errorf("archive: epoch %d: %w", c.Epoch, err)
		}
		if got.Digest() != c.Digest() {
			return fmt.Errorf("archive: epoch %d commitment does not match its evidence", c.Epoch)
		}
		s.pending = append(s.pending, recs...)
	}
	for _, m := range ms {
		s.minted = append(s.minted, m)
		s.done[m.ClaimID] = true
	}
	return nil
}
