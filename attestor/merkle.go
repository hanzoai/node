// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/holiman/uint256"
	xsha3 "golang.org/x/crypto/sha3"
)

const (
	domainReceiptLeaf = "hanzo/poai/receipt-leaf/v1"
	domainRecordLeaf  = "hanzo/poai/record-leaf/v1"
)

var (
	merkleLeafPrefix = []byte{0x00}
	merkleNodePrefix = []byte{0x01}
)

// ReceiptLeaf computes the canonical domain-separated Keccak-256 leaf digest
// for one verified compute receipt in an epoch commitment tree.
func ReceiptLeaf(
	claimID [32]byte,
	payloadSHA256 string,
	modelHash string,
	inputTokens uint64,
	outputTokens uint64,
	computeMs uint64,
	paidAI *uint256.Int,
) [32]byte {
	h := xsha3.NewLegacyKeccak256()
	h.Write(merkleLeafPrefix)
	h.Write([]byte(domainReceiptLeaf))
	h.Write(claimID[:])
	writeLenPrefixed(h, []byte(payloadSHA256))
	writeLenPrefixed(h, []byte(modelHash))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], inputTokens)
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], outputTokens)
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], computeMs)
	h.Write(buf[:])
	var paid [32]byte
	if paidAI != nil {
		paid = paidAI.Bytes32()
	}
	h.Write(paid[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// RecordLeaf computes the domain-separated leaf digest over a canonical
// poai.Record byte encoding so epoch settlement records are auditable as a root.
func RecordLeaf(recordBytes []byte) [32]byte {
	h := xsha3.NewLegacyKeccak256()
	h.Write(merkleLeafPrefix)
	h.Write([]byte(domainRecordLeaf))
	h.Write(recordBytes)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(b)
}

func merkleParent(left, right [32]byte) [32]byte {
	h := xsha3.NewLegacyKeccak256()
	h.Write(merkleNodePrefix)
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// MerkleTree is a binary Keccak-256 Merkle tree using RFC-6962 lone-node
// promotion (matching HIP-0901: no Bitcoin duplicate-last malleability) and
// explicit 0x00/0x01 leaf/internal domain separation.
type MerkleTree struct {
	levels [][][32]byte
}

// BuildMerkleTree constructs a MerkleTree over leaves. Empty input yields a
// zero root.
func BuildMerkleTree(leaves [][32]byte) *MerkleTree {
	if len(leaves) == 0 {
		return &MerkleTree{}
	}
	cur := make([][32]byte, len(leaves))
	copy(cur, leaves)
	levels := [][][32]byte{cur}
	for len(cur) > 1 {
		next := make([][32]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next = append(next, merkleParent(cur[i], cur[i+1]))
			} else {
				// RFC-6962 lone-node promotion: never duplicate the last node.
				next = append(next, cur[i])
			}
		}
		levels = append(levels, next)
		cur = next
	}
	return &MerkleTree{levels: levels}
}

// Root returns the tree's root digest, or the zero hash for an empty tree.
func (t *MerkleTree) Root() [32]byte {
	if t == nil || len(t.levels) == 0 {
		return [32]byte{}
	}
	top := t.levels[len(t.levels)-1]
	if len(top) == 0 {
		return [32]byte{}
	}
	return top[0]
}

// LeafCount returns the number of leaves committed in the tree.
func (t *MerkleTree) LeafCount() int {
	if t == nil || len(t.levels) == 0 {
		return 0
	}
	return len(t.levels[0])
}

// MerkleProofStep is one sibling step in an inclusion proof.
type MerkleProofStep struct {
	Hash      string `json:"hash"`
	IsLeftSib bool   `json:"is_left_sibling"`
}

// MerkleProof proves inclusion of Leaf at Index within a LeafCount-leaf tree
// whose root is Root (usable for HIP-0095 / compute-settlement disputes).
type MerkleProof struct {
	Epoch     uint32            `json:"epoch"`
	ClaimID   string            `json:"claim_id"`
	Leaf      string            `json:"leaf"`
	Index     int               `json:"index"`
	LeafCount int               `json:"leaf_count"`
	Root      string            `json:"root"`
	Steps     []MerkleProofStep `json:"steps"`
}

// Proof builds an inclusion proof for the leaf at index.
func (t *MerkleTree) Proof(epoch uint32, claimID [32]byte, index int) (MerkleProof, error) {
	if t == nil || len(t.levels) == 0 || index < 0 || index >= len(t.levels[0]) {
		return MerkleProof{}, errors.New("merkle proof: index out of range")
	}
	var steps []MerkleProofStep
	idx := index
	for lvl := 0; lvl < len(t.levels)-1; lvl++ {
		nodes := t.levels[lvl]
		if idx%2 == 0 {
			if idx+1 < len(nodes) {
				steps = append(steps, MerkleProofStep{
					Hash:      "0x" + hex.EncodeToString(nodes[idx+1][:]),
					IsLeftSib: false,
				})
			}
			// Lone node promoted without a sibling: no step added.
		} else {
			steps = append(steps, MerkleProofStep{
				Hash:      "0x" + hex.EncodeToString(nodes[idx-1][:]),
				IsLeftSib: true,
			})
		}
		idx /= 2
	}
	leaf := t.levels[0][index]
	root := t.Root()
	return MerkleProof{
		Epoch:     epoch,
		ClaimID:   "0x" + hex.EncodeToString(claimID[:]),
		Leaf:      "0x" + hex.EncodeToString(leaf[:]),
		Index:     index,
		LeafCount: len(t.levels[0]),
		Root:      "0x" + hex.EncodeToString(root[:]),
		Steps:     steps,
	}, nil
}

// VerifyMerkleProof independently verifies that p's Leaf hashes to p's Root
// using the exact RFC-6962 promotion structure implied by (Index, LeafCount).
func VerifyMerkleProof(p MerkleProof) bool {
	if p.LeafCount <= 0 || p.Index < 0 || p.Index >= p.LeafCount {
		return false
	}
	cur, err := parseHash32(p.Leaf)
	if err != nil {
		return false
	}
	wantRoot, err := parseHash32(p.Root)
	if err != nil {
		return false
	}
	idx := p.Index
	width := p.LeafCount
	stepIdx := 0
	for width > 1 {
		if idx%2 == 0 {
			if idx+1 < width {
				if stepIdx >= len(p.Steps) || p.Steps[stepIdx].IsLeftSib {
					return false
				}
				sib, err := parseHash32(p.Steps[stepIdx].Hash)
				if err != nil {
					return false
				}
				cur = merkleParent(cur, sib)
				stepIdx++
			}
		} else {
			if stepIdx >= len(p.Steps) || !p.Steps[stepIdx].IsLeftSib {
				return false
			}
			sib, err := parseHash32(p.Steps[stepIdx].Hash)
			if err != nil {
				return false
			}
			cur = merkleParent(sib, cur)
			stepIdx++
		}
		idx /= 2
		width = (width + 1) / 2
	}
	if stepIdx != len(p.Steps) {
		return false
	}
	return cur == wantRoot
}

func parseHash32(s string) ([32]byte, error) {
	var out [32]byte
	norm, err := normalizeHash32Hex(s)
	if err != nil {
		return out, err
	}
	b, err := hex.DecodeString(norm)
	if err != nil || len(b) != 32 {
		return out, errors.New("bad hash32")
	}
	copy(out[:], b)
	return out, nil
}

// CommittedClaim is one receipt leaf entry inside an auditable EpochCommitment.
type CommittedClaim struct {
	Index         int    `json:"index"`
	ClaimID       string `json:"claim_id"`
	ReceiptID     string `json:"receipt_id,omitempty"`
	NodeID        string `json:"node_id,omitempty"`
	WorkloadID    string `json:"workload_id,omitempty"`
	Model         string `json:"model,omitempty"`
	ModelHash     string `json:"model_hash,omitempty"`
	Leaf          string `json:"leaf"`
	Requests      uint32 `json:"requests"`
	InputTokens   uint64 `json:"input_tokens"`
	OutputTokens  uint64 `json:"output_tokens"`
	ComputeMs     uint64 `json:"compute_ms"`
	Work          uint64 `json:"work"`
	GrossWei      string `json:"gross_wei"`
	FeeWei        string `json:"fee_wei"`
	Seq           uint64 `json:"seq"`
}

// EpochCommitment is the auditable per-epoch Merkle summary produced when an
// epoch closes (hip-compute-settlement.tex §5.1 / HIP-0095 / HIP-0901).
type EpochCommitment struct {
	Era               uint32           `json:"era"`
	Epoch             uint32           `json:"epoch"`
	DestChain         uint64           `json:"dest_chain"`
	MerkleRoot        string           `json:"merkle_root"`
	RecordsRoot       string           `json:"records_root"`
	ReceiptCount      int              `json:"receipt_count"`
	TotalRequests     uint64           `json:"total_requests"`
	TotalWork         uint64           `json:"total_work"`
	TotalInputTokens  uint64           `json:"total_input_tokens"`
	TotalOutputTokens uint64           `json:"total_output_tokens"`
	TotalComputeMs    uint64           `json:"total_compute_ms"`
	TotalGrossWei     string           `json:"total_gross_wei"`
	TotalFeeWei       string           `json:"total_fee_wei"`
	EpochBudgetWei    string           `json:"epoch_budget_wei"`
	ClosedAtUnix      uint64           `json:"closed_at_unix"`
	Claims            []CommittedClaim `json:"claims"`
}
