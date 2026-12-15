// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"sync"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"

	"hanzo.ai/attestor/receipt"
)

// Work is one verified claim in an epoch.
type Work struct {
	Verified
	Requests uint32
	Quality  uint8
	// PaidAI is what the customer's paid cloud usage is worth in AI wei at the
	// DAO-set conversion (Convert). It is the record's Fee, in a non-AI asset
	// attested by value: AI need not exist before the first mint.
	PaidAI uint256.Int
}

// Convert turns a paid amount of a non-AI asset into AI wei at a rate the DAO
// sets. There is no live oracle: the rate is a parameter, not a price feed.
func Convert(microUSD uint64, weiPerMicroUSD *uint256.Int) uint256.Int {
	var v uint256.Int
	v.Mul(uint256.NewInt(microUSD), weiPerMicroUSD)
	return v
}

// Ledger is the epoch accounting an issuer keeps: claims register while their
// epoch is open, and Records are issued once it has closed, when its total work
// is final. Budget not paid out is not minted and not carried (HIP-0001).
//
// Epochs close in order and once. A claim for an epoch at or before the last
// closed one is refused, so the chain of commitments never gains a link behind
// its head.
type Ledger struct {
	mu        sync.Mutex
	Network   uint32
	P         poai.Params
	Era       uint32
	seq       uint64
	epochs    map[uint32][]Work
	claims    map[[32]byte]bool
	workloads map[receipt.ID]bool
	closed    bool // any epoch has been issued
	last      uint32
	head      receipt.ID // digest of the last commitment
}

func NewLedger(network uint32, p poai.Params, seqFloor uint64) *Ledger {
	return &Ledger{Network: network, P: p, seq: seqFloor - 1, epochs: map[uint32][]Work{},
		claims: map[[32]byte]bool{}, workloads: map[receipt.ID]bool{}}
}

var (
	ErrDuplicate = errors.New("claim already registered")
	ErrWorkload  = errors.New("workload already claimed")
	ErrClosed    = errors.New("epoch already issued")
	ErrQuality   = errors.New("quality below the minimum")
)

// Reason is the stable name of a ledger refusal.
func Reason(err error) string {
	var r *Reject
	switch {
	case errors.As(err, &r):
		return r.Reason
	case errors.Is(err, ErrDuplicate):
		return ReasonDuplicate
	case errors.Is(err, ErrWorkload):
		return ReasonWorkload
	case errors.Is(err, ErrClosed):
		return ReasonClosed
	default:
		return "refused"
	}
}

// Register adds a claim to an open epoch. A workload is claimed once, by one
// node, whatever nonce the claim came with.
func (l *Ledger) Register(w Work) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.closed && w.Epoch <= l.last:
		return ErrClosed
	case l.claims[w.Claim]:
		return ErrDuplicate
	case l.workloads[w.Workload]:
		return ErrWorkload
	case w.Quality < l.P.QualityMin || w.Quality == 0:
		return ErrQuality
	case w.Requests == 0:
		return errors.New("a claim covers at least one request")
	}
	l.claims[w.Claim], l.workloads[w.Workload] = true, true
	l.epochs[w.Epoch] = append(l.epochs[w.Epoch], w)
	return nil
}

// Forget undoes a Register whose evidence could not be stored: an unrecorded
// claim must not stand.
func (l *Ledger) Forget(w Work) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.claims, w.Claim)
	delete(l.workloads, w.Workload)
	l.epochs[w.Epoch] = slices.DeleteFunc(l.epochs[w.Epoch], func(x Work) bool { return x.Claim == w.Claim })
	if len(l.epochs[w.Epoch]) == 0 {
		delete(l.epochs, w.Epoch)
	}
}

// Commitment is the auditable summary of one closed epoch: what was verified,
// what it sums to, a Merkle root over every verified pair, and the digest of
// the previous commitment. Anyone holding the signed statements can recompute
// it; nobody can change an epoch without changing every digest after it.
type Commitment struct {
	Network      uint32
	Epoch        uint32
	Count        uint32 // verified claims
	Requests     uint64
	Work         uint64 // sum of requests x quality
	InputTokens  uint64
	OutputTokens uint64
	ComputeMs    uint64
	PaidMicroUSD uint64
	Root         receipt.ID // Merkle root over the claims' leaves
	Prev         receipt.ID // digest of the previous commitment; zero for the first
}

// Digest is the domain-separated hash of the commitment.
func (c *Commitment) Digest() receipt.ID {
	h := sha256.New()
	h.Write([]byte("hanzo/poai/commitment/v2\x00"))
	b := binary.BigEndian.AppendUint32(nil, c.Network)
	b = binary.BigEndian.AppendUint32(b, c.Epoch)
	b = binary.BigEndian.AppendUint32(b, c.Count)
	for _, x := range []uint64{c.Requests, c.Work, c.InputTokens, c.OutputTokens, c.ComputeMs, c.PaidMicroUSD} {
		b = binary.BigEndian.AppendUint64(b, x)
	}
	h.Write(b)
	h.Write(c.Root[:])
	h.Write(c.Prev[:])
	var id receipt.ID
	h.Sum(id[:0])
	return id
}

// Summarize is the one definition of a commitment over an epoch's claims:
// the ledger issues with it and the auditor recomputes with it.
func Summarize(network, epoch uint32, prev receipt.ID, claims []Work) Commitment {
	c := Commitment{Network: network, Epoch: epoch, Prev: prev, Count: uint32(len(claims))}
	leaves := make([]receipt.ID, 0, len(claims))
	for _, w := range claims {
		c.Requests += uint64(w.Requests)
		c.Work += uint64(w.Requests) * uint64(w.Quality)
		c.InputTokens += w.InputTokens
		c.OutputTokens += w.OutputTokens
		c.ComputeMs += w.ComputeMs
		c.PaidMicroUSD += w.PaidMicroUSD
		leaves = append(leaves, w.Leaf)
	}
	c.Root = receipt.Root(leaves)
	return c
}

// Issue closes an epoch: its commitment, and the Records it earns, in a stable
// order, each carrying the epoch's final work and the running cumulative. A
// claim whose fee does not cover its gross emission earns nothing: emission is
// a rebate on paid compute (HIP-0001), never a subsidy.
func (l *Ledger) Issue(epoch uint32, dest uint64, now uint64) ([]poai.Record, Commitment, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed && epoch <= l.last {
		return nil, Commitment{}, ErrClosed
	}
	claims := slices.Clone(l.epochs[epoch])
	slices.SortFunc(claims, func(a, b Work) int { return bytes.Compare(a.Claim[:], b.Claim[:]) })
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
		if gross.IsZero() || w.PaidAI.Lt(&gross) {
			continue
		}
		cum.Add(&cum, &gross)
		l.seq++
		out = append(out, poai.Record{
			ClaimID: w.Claim, DestChain: dest, User: w.User, Provider: w.Provider,
			Quality: w.Quality, Requests: w.Requests, Era: l.Era, Epoch: epoch, EraEpochs: l.P.EraEpochs,
			Work: work, EpochWork: epochWork, EpochBudget: budget, Gross: gross, Fee: w.PaidAI,
			CumulativeAfter: cum, ParamsEpoch: l.P.Epoch, Seq: l.seq, Issued: now, Expiry: now + l.P.ClaimTTL,
		})
	}
	c := Summarize(l.Network, epoch, l.head, claims)
	l.closed, l.last, l.head = true, epoch, c.Digest()
	return out, c, nil
}

// Open is the number of claims registered in each epoch not yet closed.
func (l *Ledger) Open() map[uint32]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[uint32]int{}
	for e, c := range l.epochs {
		if !l.closed || e > l.last {
			out[e] = len(c)
		}
	}
	return out
}

// Proof is the Merkle path of a claim's leaf under its epoch's root.
func (l *Ledger) Proof(epoch uint32, claim [32]byte) ([]receipt.ID, receipt.ID, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var leaves []receipt.ID
	var leaf receipt.ID
	var found bool
	for _, w := range l.epochs[epoch] {
		leaves = append(leaves, w.Leaf)
		if w.Claim == claim {
			leaf, found = w.Leaf, true
		}
	}
	if !found {
		return nil, receipt.ID{}, false
	}
	p, ok := receipt.Proof(leaves, leaf)
	return p, leaf, ok
}
