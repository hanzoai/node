// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"

	"hanzo.ai/attestor/receipt"
)

// Report is what an audit found. Problems is empty if and only if the stored
// evidence, the commitments and the settlements agree with each other and with
// policy.
type Report struct {
	Evidence   int
	Epochs     int
	Settled    int
	OnChain    int // settled claims the chain confirmed spent, when asked
	Problems   []string
	LastDigest receipt.ID
}

// Audit re-derives everything from the signed bytes alone, without the
// service's memory: every statement is re-verified under policy, duplicates and
// replays are looked for, each epoch's commitment is recomputed and chained,
// and each settlement is matched to a verified claim in a committed epoch and
// to the payout the rules give it. It trusts nothing a store says about itself.
func Audit(ctx context.Context, p *Policy, rate *uint256.Int, a Archive, chain *Chain) (Report, error) {
	var rep Report
	es, cs, ms, err := a.Load(ctx)
	if err != nil {
		return rep, err
	}
	bad := func(f string, x ...any) { rep.Problems = append(rep.Problems, fmt.Sprintf(f, x...)) }

	var at uint64
	for _, e := range es {
		sc, su := e.Evidence.Signed()
		if c, err := receipt.UnmarshalCompute(sc.Body); err == nil {
			at = max(at, c.IssuedAt)
		}
		if u, err := receipt.UnmarshalUsage(su.Body); err == nil {
			at = max(at, u.IssuedAt)
		}
	}
	claims, workloads := map[[32]byte]bool{}, map[receipt.ID]bool{}
	byEpoch := map[uint32][]Work{}
	byClaim := map[[32]byte]Work{}
	for i, e := range es {
		sc, su := e.Evidence.Signed()
		v, err := p.Verify(sc, su, at)
		switch {
		case err != nil:
			bad("evidence %d: %v", i, err)
			continue
		case v.Epoch != e.Epoch:
			bad("evidence %d: stored under epoch %d, its time is epoch %d", i, e.Epoch, v.Epoch)
			continue
		case claims[v.Claim]:
			bad("evidence %d: claim %x repeated", i, v.Claim[:4])
			continue
		case workloads[v.Workload]:
			bad("evidence %d: workload %x claimed twice", i, v.Workload[:4])
			continue
		}
		claims[v.Claim], workloads[v.Workload] = true, true
		w := Work{Verified: v, Requests: 1, Quality: 100, PaidAI: Convert(v.PaidMicroUSD, rate)}
		byEpoch[v.Epoch] = append(byEpoch[v.Epoch], w)
		byClaim[v.Claim] = w
		rep.Evidence++
	}

	var prev receipt.ID
	last, closed := uint32(0), false
	committed := map[uint32]bool{}
	for _, c := range cs {
		if closed && c.Epoch <= last {
			bad("commitment for epoch %d is out of order after %d", c.Epoch, last)
			continue
		}
		want := Summarize(p.Network, c.Epoch, prev, byEpoch[c.Epoch])
		if want.Digest() != c.Digest() {
			bad("commitment for epoch %d differs from its evidence: stored %d claims root %x, evidence gives %d claims root %x", c.Epoch, c.Count, c.Root[:4], want.Count, want.Root[:4])
		}
		prev, last, closed = c.Digest(), c.Epoch, true
		committed[c.Epoch] = true
		rep.Epochs++
	}
	rep.LastDigest = prev
	for e := range byEpoch {
		if closed && e <= last && !committed[e] {
			bad("epoch %d has evidence but no commitment, and a later epoch is committed", e)
		}
	}

	// What each settlement should have paid, from a fresh ledger over the same evidence.
	paid := map[[32]byte]poai.Record{}
	l := NewLedger(p.Network, p.Params, 1)
	for _, c := range cs {
		for _, w := range byEpoch[c.Epoch] {
			if err := l.Register(w); err != nil {
				bad("epoch %d: claim %x: %v", c.Epoch, w.Claim[:4], err)
			}
		}
		recs, _, err := l.Issue(c.Epoch, 0, 0)
		if err != nil {
			bad("epoch %d: %v", c.Epoch, err)
			continue
		}
		for _, r := range recs {
			paid[r.ClaimID] = r
		}
	}
	seen := map[string]bool{}
	for _, m := range ms {
		id, err := unhexID(m.ClaimID)
		switch {
		case err != nil:
			bad("settlement seq %d: claim id is not 32 bytes", m.Seq)
			continue
		case seen[m.ClaimID]:
			bad("settlement seq %d: claim %s settled twice", m.Seq, m.ClaimID[:8])
			continue
		}
		seen[m.ClaimID] = true
		w, ok := byClaim[id]
		r, earned := paid[id]
		switch {
		case !ok:
			bad("settlement seq %d: claim %s has no verified evidence", m.Seq, m.ClaimID[:8])
			continue
		case !committed[w.Epoch]:
			bad("settlement seq %d: epoch %d is not committed", m.Seq, w.Epoch)
			continue
		case !earned:
			bad("settlement seq %d: claim %s earns nothing under the rules", m.Seq, m.ClaimID[:8])
			continue
		case m.Gross != r.Gross.Dec() || m.Fee != r.Fee.Dec() || m.User != hex.EncodeToString(r.User[:]) || m.Provider != hex.EncodeToString(r.Provider[:]):
			bad("settlement seq %d: paid %s to %s/%s, the rules give %s to %s/%s", m.Seq, m.Gross, m.User[:8], m.Provider[:8], r.Gross.Dec(), hex.EncodeToString(r.User[:4]), hex.EncodeToString(r.Provider[:4]))
			continue
		}
		rep.Settled++
		if chain != nil {
			spent, err := chain.Claimed(ctx, id)
			switch {
			case err != nil:
				bad("settlement seq %d: chain: %v", m.Seq, err)
			case !spent:
				bad("settlement seq %d: recorded as settled, the chain has not spent claim %s", m.Seq, m.ClaimID[:8])
			default:
				rep.OnChain++
			}
		}
	}
	slices.Sort(rep.Problems)
	return rep, nil
}
