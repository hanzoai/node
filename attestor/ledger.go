// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"errors"
	"sort"
	"sync"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"
)

// Work is one verified claim in an epoch: who asked, who served, how many
// requests, at what quality, and the value paid for them.
type Work struct {
	ClaimID  [32]byte
	User     [20]byte
	Provider [20]byte
	Requests uint32
	Quality  uint8
	// PaidAI is what the customer's paid cloud usage is worth in AI wei at the
	// DAO-set conversion (Convert). It is the record's Fee, in a non-AI asset
	// attested by value: AI need not exist before the first mint.
	PaidAI uint256.Int
}

// Convert turns a paid amount of a non-AI asset into AI wei at a rate the DAO
// sets. There is no live oracle: the rate is a parameter, not a price feed.
// weiPerMicroUSD is a placeholder on testnet and is marked as one in config.
func Convert(microUSD uint64, weiPerMicroUSD *uint256.Int) uint256.Int {
	var v uint256.Int
	v.Mul(uint256.NewInt(microUSD), weiPerMicroUSD)
	return v
}

// Ledger is the epoch accounting an issuer keeps: claims register while their
// epoch is open, and Records are issued once it has closed, when its total work
// is final. Budget not paid out is not minted and not carried (HIP-0001).
type Ledger struct {
	mu     sync.Mutex
	P      poai.Params
	Era    uint32
	seq    uint64
	epochs map[uint32][]Work
	seen   map[[32]byte]bool
	issued map[uint32]bool
}

func NewLedger(p poai.Params, seqFloor uint64) *Ledger {
	return &Ledger{P: p, seq: seqFloor - 1, epochs: map[uint32][]Work{}, seen: map[[32]byte]bool{}, issued: map[uint32]bool{}}
}

var (
	ErrDuplicate = errors.New("claim already registered")
	ErrClosed    = errors.New("epoch already issued")
	ErrQuality   = errors.New("quality below the minimum")
)

// Register adds a claim to an open epoch.
func (l *Ledger) Register(epoch uint32, w Work) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.issued[epoch]:
		return ErrClosed
	case l.seen[w.ClaimID]:
		return ErrDuplicate
	case w.Quality < l.P.QualityMin || w.Quality == 0:
		return ErrQuality
	case w.Requests == 0:
		return errors.New("a claim covers at least one request")
	}
	l.seen[w.ClaimID] = true
	l.epochs[epoch] = append(l.epochs[epoch], w)
	return nil
}

// Issue makes the Records of a closed epoch, in a stable order, each carrying
// the epoch's final work and the running cumulative. Called once per epoch.
func (l *Ledger) Issue(epoch uint32, dest uint64, now uint64) ([]poai.Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.issued[epoch] {
		return nil, ErrClosed
	}
	claims := append([]Work(nil), l.epochs[epoch]...)
	sort.Slice(claims, func(i, j int) bool { return string(claims[i].ClaimID[:]) < string(claims[j].ClaimID[:]) })
	var epochWork uint64
	for _, w := range claims {
		epochWork += uint64(w.Requests) * uint64(w.Quality)
	}
	budget := poai.EpochBudget(l.Era, l.P.EraEpochs)
	var out []poai.Record
	var cum uint256.Int
	for _, w := range claims {
		work := uint64(w.Requests) * uint64(w.Quality)
		gross := poai.Payout(&budget, &l.P.Ceiling, w.Requests, work, epochWork)
		if gross.IsZero() {
			continue
		}
		cum.Add(&cum, &gross)
		fee := w.PaidAI
		l.seq++
		out = append(out, poai.Record{
			ClaimID: w.ClaimID, DestChain: dest, User: w.User, Provider: w.Provider,
			Quality: w.Quality, Requests: w.Requests, Era: l.Era, Epoch: epoch, EraEpochs: l.P.EraEpochs,
			Work: work, EpochWork: epochWork, EpochBudget: budget, Gross: gross, Fee: fee,
			CumulativeAfter: cum, ParamsEpoch: l.P.Epoch, Seq: l.seq, Issued: now, Expiry: now + l.P.ClaimTTL,
		})
	}
	l.issued[epoch] = true
	return out, nil
}
