// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"
)

// Service is the testnet attestor: it registers verified work while an epoch is
// open and, once the chain's clock has closed it, issues the epoch's records,
// signs them as the pinned attester set, and submits the mints.
//
// It is NOT the A-chain. On testnet it stands in for it, and says so: quality is
// "receipt verified" (signature, freshness, one-shot), not a scored output.
type Service struct {
	Network string
	ChainID uint64
	Set     *Set
	Signers []int
	Ledger  *Ledger
	Chain   *Chain
	Sub     *Submitter
	Rate    *uint256.Int // AI wei per micro-USD of paid usage; DAO parameter (placeholder on testnet)
	Journal string       // append-only jsonl of work and mints; replayed on boot

	mu      sync.Mutex
	minted  []Minted
	done    map[string]bool // claim ids already minted, from the journal
	pending []poai.Record   // issued, not yet minted: retried until the chain takes them
}

// Minted is one receipt of emission: the record and the transaction that
// credited it.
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

// WorkIn is what a miner submits: its signed receipt, who the work was for, who
// is paid as provider, and what the customer paid for it.
type WorkIn struct {
	Receipt      Receipt `json:"receipt"`
	User         string  `json:"user"`
	Provider     string  `json:"provider"`
	Requests     uint32  `json:"requests"`
	PaidMicroUSD uint64  `json:"paid_usd_micros"`
}

func addr20(s string) (a [20]byte, err error) {
	b, err := hex.DecodeString(trim0x(s))
	if err != nil || len(b) != 20 {
		return a, fmt.Errorf("want a 20-byte hex address")
	}
	copy(a[:], b)
	return a, nil
}

func trim0x(s string) string {
	if len(s) > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:]
	}
	return s
}

// epochOf is the epoch of era 0 that contains t. Era 0 is the only era a
// testnet reaches; the era length and epoch count are the params' own.
func (s *Service) epochOf(t int64) (uint32, bool) {
	p := s.Ledger.P
	if t < int64(p.GenesisStart) {
		return 0, false
	}
	secs := p.EraSeconds / uint64(p.EraEpochs)
	return uint32((uint64(t) - p.GenesisStart) / secs), true
}

func (s *Service) epochEnd(e uint32) uint64 {
	p := s.Ledger.P
	return poai.EpochEnd(p.GenesisStart, p.EraSeconds, e, p.EraEpochs)
}

// Accept verifies and registers one piece of work.
func (s *Service) Accept(in WorkIn, now int64) (uint32, error) {
	if err := in.Receipt.Verify(s.Network, now, 7*24*3600); err != nil {
		return 0, err
	}
	user, err := addr20(in.User)
	if err != nil {
		return 0, fmt.Errorf("user: %w", err)
	}
	prov, err := addr20(in.Provider)
	if err != nil {
		return 0, fmt.Errorf("provider: %w", err)
	}
	epoch, ok := s.epochOf(in.Receipt.IssuedAtUnix)
	if !ok {
		return 0, fmt.Errorf("work predates genesisStart")
	}
	if in.Requests == 0 {
		in.Requests = 1
	}
	dev, nonce := in.Receipt.deviceAndNonce()
	paid := Convert(in.PaidMicroUSD, s.Rate)
	w := Work{ClaimID: poai.ClaimID(dev, nonce), User: user, Provider: prov, Requests: in.Requests, Quality: 100, PaidAI: paid}
	if err := s.Ledger.Register(epoch, w); err != nil {
		return 0, err
	}
	s.journal(map[string]any{"work": in, "epoch": epoch})
	return epoch, nil
}

func (s *Service) journal(v any) {
	if s.Journal == "" {
		return
	}
	f, err := os.OpenFile(s.Journal, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("journal: %v", err)
		return
	}
	defer f.Close()
	b, _ := json.Marshal(v)
	f.Write(append(b, '\n'))
}

// Close issues and mints every epoch that has ended on the chain's clock.
func (s *Service) Close(ctx context.Context) error {
	now, err := s.Chain.Timestamp(ctx)
	if err != nil {
		return err
	}
	s.Ledger.mu.Lock()
	var due []uint32
	for e := range s.Ledger.epochs {
		if !s.Ledger.issued[e] && now >= s.epochEnd(e) {
			due = append(due, e)
		}
	}
	s.Ledger.mu.Unlock()
	for _, e := range due {
		recs, err := s.Ledger.Issue(e, s.ChainID, now)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.pending = append(s.pending, recs...)
		s.mu.Unlock()
	}
	return s.drain(ctx)
}

// drain mints pending records in sequence order. A record the chain refuses
// stays pending and the loop stops, so seq stays gapless.
func (s *Service) drain(ctx context.Context) error {
	for {
		s.mu.Lock()
		if len(s.pending) == 0 {
			s.mu.Unlock()
			return nil
		}
		r := s.pending[0]
		if s.done[hex.EncodeToString(r.ClaimID[:])] {
			s.pending = s.pending[1:]
			s.mu.Unlock()
			continue
		}
		s.mu.Unlock()
		env, err := s.Set.Envelope(r.Marshal(), s.Signers)
		if err != nil {
			return err
		}
		rc, err := s.Sub.Send(ctx, calldata(selMint, env))
		if err != nil {
			return fmt.Errorf("mint seq %d: %w", r.Seq, err)
		}
		m := Minted{Epoch: r.Epoch, Seq: r.Seq, ClaimID: hex.EncodeToString(r.ClaimID[:]), User: hex.EncodeToString(r.User[:]),
			Provider: hex.EncodeToString(r.Provider[:]), Gross: r.Gross.Dec(), Fee: r.Fee.Dec(), Tx: rc.TxHash.Hex(), Block: rc.BlockNumber.Uint64()}
		s.mu.Lock()
		s.minted = append(s.minted, m)
		s.pending = s.pending[1:]
		s.mu.Unlock()
		s.journal(map[string]any{"minted": m})
	}
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/poai/work", func(w http.ResponseWriter, r *http.Request) {
		var in WorkIn
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		e, err := s.Accept(in, time.Now().Unix())
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"accepted": true, "epoch": e, "closes": s.epochEnd(e)})
	})
	mux.HandleFunc("GET /v1/poai/status", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.Ledger.mu.Lock()
		open := map[uint32]int{}
		for e, c := range s.Ledger.epochs {
			if !s.Ledger.issued[e] {
				open[e] = len(c)
			}
		}
		s.Ledger.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"network": s.Network, "stand_in": "testnet attestor, not the A-chain", "open_epochs": open, "minted": s.minted})
	})
	return mux
}

// replay rebuilds the ledger from the journal, so a restart neither loses
// registered work nor mints an epoch twice.
func (s *Service) replay() error {
	if s.Journal == "" {
		return nil
	}
	f, err := os.Open(s.Journal)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	j := s.Journal
	s.Journal = "" // replaying must not write the journal again
	defer func() { s.Journal = j }()
	dec := json.NewDecoder(f)
	for dec.More() {
		var line struct {
			Work   *WorkIn `json:"work"`
			Minted *Minted `json:"minted"`
			Epoch  uint32  `json:"epoch"`
		}
		if err := dec.Decode(&line); err != nil {
			return err
		}
		switch {
		case line.Work != nil:
			if _, err := s.Accept(*line.Work, line.Work.Receipt.IssuedAtUnix); err != nil && err != ErrDuplicate && err != ErrClosed {
				return fmt.Errorf("journal: %w", err)
			}
		case line.Minted != nil:
			// Epochs re-issue identically (claims sort, seq counts from the floor), so
			// a restart re-derives the records and skips the ones already minted.
			s.minted = append(s.minted, *line.Minted)
			s.done[line.Minted.ClaimID] = true
		}
	}
	return nil
}
