// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/hex"
	"errors"
	"sort"
	"sync"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"
)

// Work is one verified claim in an epoch: who asked, who served, how many
// requests, at what quality, the value paid for them, and the receipt metadata
// committed into the epoch's auditable Merkle root.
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

	// Receipt provenance fields committed into the epoch Merkle leaf.
	ReceiptID     string
	NodeID        string
	WorkloadID    string
	Model         string
	ModelHash     string
	InputTokens   uint64
	OutputTokens  uint64
	ComputeMs     uint64
	PayloadSHA256 string
	WorkloadKey   [32]byte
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
// epoch is open, and Records + an auditable Merkle EpochCommitment are issued
// once it has closed, when its total work is final. Budget not paid out is not
// minted and not carried (HIP-0001).
type Ledger struct {
	mu            sync.Mutex
	P             poai.Params
	Era           uint32
	seq           uint64
	epochs        map[uint32][]Work
	seen          map[[32]byte]bool
	seenReceipts  map[string]bool
	seenWorkloads map[[32]byte]bool
	issued        map[uint32]bool
	commitments   map[uint32]EpochCommitment
	trees         map[uint32]*MerkleTree
	claimIndex    map[uint32]map[[32]byte]int
}

func NewLedger(p poai.Params, seqFloor uint64) *Ledger {
	return &Ledger{
		P:             p,
		seq:           seqFloor - 1,
		epochs:        map[uint32][]Work{},
		seen:          map[[32]byte]bool{},
		seenReceipts:  map[string]bool{},
		seenWorkloads: map[[32]byte]bool{},
		issued:        map[uint32]bool{},
		commitments:   map[uint32]EpochCommitment{},
		trees:         map[uint32]*MerkleTree{},
		claimIndex:    map[uint32]map[[32]byte]int{},
	}
}

var (
	ErrDuplicate = errors.New("claim already registered")
	ErrClosed    = errors.New("epoch already issued")
	ErrQuality   = errors.New("quality below the minimum")
	ErrNotFound  = errors.New("epoch commitment or claim not found")
)

// Register adds a verified claim to an open epoch, enforcing replay and
// duplicate protection across ClaimID, ReceiptID, and WorkloadKey.
func (l *Ledger) Register(epoch uint32, w Work) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.issued[epoch]:
		return ErrClosed
	case l.seen[w.ClaimID]:
		return ErrDuplicate
	case w.ReceiptID != "" && l.seenReceipts[w.ReceiptID]:
		return ErrDuplicate
	case w.WorkloadKey != ([32]byte{}) && l.seenWorkloads[w.WorkloadKey]:
		return ErrDuplicate
	case w.Quality < l.P.QualityMin || w.Quality == 0:
		return ErrQuality
	case w.Requests == 0:
		return errors.New("a claim covers at least one request")
	}
	l.seen[w.ClaimID] = true
	if w.ReceiptID != "" {
		l.seenReceipts[w.ReceiptID] = true
	}
	if w.WorkloadKey != ([32]byte{}) {
		l.seenWorkloads[w.WorkloadKey] = true
	}
	l.epochs[epoch] = append(l.epochs[epoch], w)
	return nil
}

// Issue makes the Records of a closed epoch, in a stable order, each carrying
// the epoch's final work and the running cumulative, and builds the auditable
// Merkle EpochCommitment over all settled receipts. Called once per epoch.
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

	var (
		out         []poai.Record
		cum         uint256.Int
		totalFee    uint256.Int
		leaves      [][32]byte
		recLeaves   [][32]byte
		committed   []CommittedClaim
		idxMap      = make(map[[32]byte]int, len(claims))
		totalReqs   uint64
		totalInTok  uint64
		totalOutTok uint64
		totalMs     uint64
	)

	for _, w := range claims {
		work := uint64(w.Requests) * uint64(w.Quality)
		gross := poai.Payout(&budget, &l.P.Ceiling, w.Requests, work, epochWork)
		if gross.IsZero() {
			continue
		}
		cum.Add(&cum, &gross)
		fee := w.PaidAI
		totalFee.Add(&totalFee, &fee)
		l.seq++

		rec := poai.Record{
			ClaimID: w.ClaimID, DestChain: dest, User: w.User, Provider: w.Provider,
			Quality: w.Quality, Requests: w.Requests, Era: l.Era, Epoch: epoch, EraEpochs: l.P.EraEpochs,
			Work: work, EpochWork: epochWork, EpochBudget: budget, Gross: gross, Fee: fee,
			CumulativeAfter: cum, ParamsEpoch: l.P.Epoch, Seq: l.seq, Issued: now, Expiry: now + l.P.ClaimTTL,
		}
		out = append(out, rec)

		leaf := ReceiptLeaf(w.ClaimID, w.PayloadSHA256, w.ModelHash, w.InputTokens, w.OutputTokens, w.ComputeMs, &w.PaidAI)
		idx := len(leaves)
		leaves = append(leaves, leaf)
		recLeaves = append(recLeaves, RecordLeaf(rec.Marshal()))
		idxMap[w.ClaimID] = idx

		totalReqs += uint64(w.Requests)
		totalInTok += w.InputTokens
		totalOutTok += w.OutputTokens
		totalMs += w.ComputeMs
		committed = append(committed, CommittedClaim{
			Index:        idx,
			ClaimID:      "0x" + hex.EncodeToString(w.ClaimID[:]),
			ReceiptID:    w.ReceiptID,
			NodeID:       w.NodeID,
			WorkloadID:   w.WorkloadID,
			Model:        w.Model,
			ModelHash:    w.ModelHash,
			Leaf:         "0x" + hex.EncodeToString(leaf[:]),
			Requests:     w.Requests,
			InputTokens:  w.InputTokens,
			OutputTokens: w.OutputTokens,
			ComputeMs:    w.ComputeMs,
			Work:         work,
			GrossWei:     gross.Dec(),
			FeeWei:       fee.Dec(),
			Seq:          l.seq,
		})
	}

	tree := BuildMerkleTree(leaves)
	recTree := BuildMerkleTree(recLeaves)
	root := tree.Root()
	recRoot := recTree.Root()

	l.trees[epoch] = tree
	l.claimIndex[epoch] = idxMap
	l.commitments[epoch] = EpochCommitment{
		Era:               l.Era,
		Epoch:             epoch,
		DestChain:         dest,
		MerkleRoot:        "0x" + hex.EncodeToString(root[:]),
		RecordsRoot:       "0x" + hex.EncodeToString(recRoot[:]),
		ReceiptCount:      len(committed),
		TotalRequests:     totalReqs,
		TotalWork:         epochWork,
		TotalInputTokens:  totalInTok,
		TotalOutputTokens: totalOutTok,
		TotalComputeMs:    totalMs,
		TotalGrossWei:     cum.Dec(),
		TotalFeeWei:       totalFee.Dec(),
		EpochBudgetWei:    budget.Dec(),
		ClosedAtUnix:      now,
		Claims:            committed,
	}
	l.issued[epoch] = true
	return out, nil
}

// Commitment returns the auditable EpochCommitment for a closed epoch.
func (l *Ledger) Commitment(epoch uint32) (EpochCommitment, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.commitments[epoch]
	return c, ok
}

// Proof builds a Merkle inclusion proof for claimID within a closed epoch.
func (l *Ledger) Proof(epoch uint32, claimID [32]byte) (MerkleProof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	tree := l.trees[epoch]
	idxMap := l.claimIndex[epoch]
	if tree == nil || idxMap == nil {
		return MerkleProof{}, ErrNotFound
	}
	idx, ok := idxMap[claimID]
	if !ok {
		return MerkleProof{}, ErrNotFound
	}
	return tree.Proof(epoch, claimID, idx)
}
