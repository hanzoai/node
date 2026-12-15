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
	"strconv"
	"sync"
	"time"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"
)

// Service is the attestor pipeline: it ingests signed compute receipts into
// Hanzo O11y / Datastore, independently verifies node identity, model hash,
// schema, signature, freshness, and replay protection, aggregates verified
// claims into auditable epoch Merkle commitments, signs closed-epoch records
// with the pinned ML-DSA-65 attester quorum, and submits idempotent settlement
// transactions to the chain's PoAI precompile.
type Service struct {
	Network  string
	ChainID  uint64
	Set      *Set
	Signers  []int
	Ledger   *Ledger
	Chain    *Chain
	Sub      *Submitter
	Rate     *uint256.Int // AI wei per micro-USD of paid usage; DAO parameter (placeholder on testnet)
	Journal  string       // append-only jsonl of work and mints; replayed on boot
	Nodes    *NodeRegistry
	Models   *ModelRegistry
	O11y     O11yStore
	StrictV2 bool // when true, reject legacy v1 Ed25519 receipts and require v2 ML-DSA-65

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

func (s *Service) recordO11yReceipt(ctx context.Context, in WorkIn, epoch uint32, claimID, leaf string, verified bool, err error) {
	if s.O11y == nil {
		return
	}
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	_ = s.O11y.IngestReceipt(ctx, IngestedReceipt{
		IngestedAtUnix:  time.Now().Unix(),
		Network:         s.Network,
		Epoch:           epoch,
		ClaimID:         claimID,
		ReceiptLeaf:     leaf,
		Verified:        verified,
		RejectionReason: reason,
		User:            in.User,
		Provider:        in.Provider,
		Requests:        in.Requests,
		PaidMicroUSD:    in.PaidMicroUSD,
		Receipt:         in.Receipt,
	})
}

// Accept ingests, independently verifies, and registers one piece of compute work.
func (s *Service) Accept(in WorkIn, now int64) (uint32, error) {
	ctx := context.Background()
	epoch, epochOK := s.epochOf(in.Receipt.IssuedAtUnix)

	var expectedEpoch *uint32
	if epochOK {
		e := epoch
		expectedEpoch = &e
	}
	opts := VerifyOptions{
		Nodes:         s.Nodes,
		Models:        s.Models,
		ExpectedEpoch: expectedEpoch,
		AllowLegacyV1: !s.StrictV2,
	}
	if err := in.Receipt.VerifyStrict(s.Network, now, 7*24*3600, opts); err != nil {
		s.recordO11yReceipt(ctx, in, epoch, "", "", false, err)
		return 0, err
	}
	user, err := addr20(in.User)
	if err != nil {
		err = fmt.Errorf("user: %w", err)
		s.recordO11yReceipt(ctx, in, epoch, "", "", false, err)
		return 0, err
	}
	prov, err := addr20(in.Provider)
	if err != nil {
		err = fmt.Errorf("provider: %w", err)
		s.recordO11yReceipt(ctx, in, epoch, "", "", false, err)
		return 0, err
	}
	if !epochOK {
		err := fmt.Errorf("work predates genesisStart")
		s.recordO11yReceipt(ctx, in, 0, "", "", false, err)
		return 0, err
	}
	if in.Requests == 0 {
		in.Requests = 1
	}
	dev, nonce := in.Receipt.deviceAndNonce()
	claimID := poai.ClaimID(dev, nonce)
	paid := Convert(in.PaidMicroUSD, s.Rate)
	claimHex := "0x" + hex.EncodeToString(claimID[:])
	leaf := ReceiptLeaf(claimID, in.Receipt.PayloadSHA256, in.Receipt.ModelHash, in.Receipt.InputTokens, in.Receipt.OutputTokens, in.Receipt.ComputeMs, &paid)
	leafHex := "0x" + hex.EncodeToString(leaf[:])

	w := Work{
		ClaimID:       claimID,
		User:          user,
		Provider:      prov,
		Requests:      in.Requests,
		Quality:       100,
		PaidAI:        paid,
		ReceiptID:     in.Receipt.ReceiptID,
		NodeID:        in.Receipt.NodeID,
		WorkloadID:    in.Receipt.WorkloadID,
		Model:         in.Receipt.Model,
		ModelHash:     in.Receipt.ModelHash,
		InputTokens:   in.Receipt.InputTokens,
		OutputTokens:  in.Receipt.OutputTokens,
		ComputeMs:     in.Receipt.ComputeMs,
		PayloadSHA256: in.Receipt.PayloadSHA256,
		WorkloadKey:   in.Receipt.workloadReplayKey(),
	}
	if err := s.Ledger.Register(epoch, w); err != nil {
		s.recordO11yReceipt(ctx, in, epoch, claimHex, leafHex, false, err)
		return 0, err
	}
	s.recordO11yReceipt(ctx, in, epoch, claimHex, leafHex, true, nil)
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
	_, _ = f.Write(append(b, '\n'))
}

// Close issues and mints every epoch that has ended on the chain's clock,
// persisting the auditable EpochCommitment and settlement receipts in O11y.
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
		if s.O11y != nil {
			if c, ok := s.Ledger.Commitment(e); ok {
				_ = s.O11y.IngestCommitment(ctx, c)
			}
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
		claimHex := hex.EncodeToString(r.ClaimID[:])
		if s.done[claimHex] {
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
		m := Minted{
			Epoch: r.Epoch, Seq: r.Seq, ClaimID: claimHex,
			User: hex.EncodeToString(r.User[:]), Provider: hex.EncodeToString(r.Provider[:]),
			Gross: r.Gross.Dec(), Fee: r.Fee.Dec(),
			Tx: rc.TxHash.Hex(), Block: rc.BlockNumber.Uint64(),
		}
		s.mu.Lock()
		if s.done == nil {
			s.done = map[string]bool{}
		}
		s.done[claimHex] = true
		s.minted = append(s.minted, m)
		s.pending = s.pending[1:]
		s.mu.Unlock()
		if s.O11y != nil {
			_ = s.O11y.IngestSettlement(ctx, m)
		}
		s.journal(map[string]any{"minted": m})
	}
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/poai/work", func(w http.ResponseWriter, r *http.Request) {
		var in WorkIn
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		e, err := s.Accept(in, time.Now().Unix())
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "epoch": e, "closes": s.epochEnd(e)})
	})
	mux.HandleFunc("GET /v1/poai/status", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		minted := append([]Minted(nil), s.minted...)
		s.mu.Unlock()
		s.Ledger.mu.Lock()
		open := map[uint32]int{}
		for e, c := range s.Ledger.epochs {
			if !s.Ledger.issued[e] {
				open[e] = len(c)
			}
		}
		committed := len(s.Ledger.commitments)
		s.Ledger.mu.Unlock()
		resp := map[string]any{
			"network":           s.Network,
			"stand_in":          "testnet attestor, not the A-chain",
			"strict_v2":         s.StrictV2,
			"open_epochs":       open,
			"committed_epochs":  committed,
			"minted":            minted,
		}
		if s.O11y != nil {
			resp["o11y"] = s.O11y.Stats()
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET /v1/poai/epochs/{epoch}/commitment", func(w http.ResponseWriter, r *http.Request) {
		ep, err := strconv.ParseUint(r.PathValue("epoch"), 10, 32)
		if err != nil {
			http.Error(w, "invalid epoch", http.StatusBadRequest)
			return
		}
		c, ok := s.Ledger.Commitment(uint32(ep))
		if !ok {
			http.Error(w, "epoch commitment not found", http.StatusNotFound)
			return
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(c)
	})
	mux.HandleFunc("GET /v1/poai/epochs/{epoch}/proof/{claim_id}", func(w http.ResponseWriter, r *http.Request) {
		ep, err := strconv.ParseUint(r.PathValue("epoch"), 10, 32)
		if err != nil {
			http.Error(w, "invalid epoch", http.StatusBadRequest)
			return
		}
		cid, err := parseHash32(r.PathValue("claim_id"))
		if err != nil {
			http.Error(w, "invalid claim_id", http.StatusBadRequest)
			return
		}
		proof, err := s.Ledger.Proof(uint32(ep), cid)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(proof)
	})
	mux.HandleFunc("GET /v1/poai/receipts/{receipt_id}", func(w http.ResponseWriter, r *http.Request) {
		if s.O11y == nil {
			http.Error(w, "o11y store not configured", http.StatusNotFound)
			return
		}
		rec, ok := s.O11y.GetReceipt(r.PathValue("receipt_id"))
		if !ok {
			http.Error(w, "receipt not found", http.StatusNotFound)
			return
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(rec)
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
			if s.done == nil {
				s.done = map[string]bool{}
			}
			s.minted = append(s.minted, *line.Minted)
			s.done[line.Minted.ClaimID] = true
		}
	}
	return nil
}
