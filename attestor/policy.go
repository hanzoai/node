// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"errors"
	"fmt"

	"github.com/luxfi/precompile/poai"

	"hanzo.ai/attestor/receipt"
)

// Reject is a refusal with a stable name, so a count of refusals by reason
// means the same thing in every deployment and in the metrics.
type Reject struct {
	Reason string
	Err    error
}

func (r *Reject) Error() string { return r.Reason + ": " + r.Err.Error() }
func (r *Reject) Unwrap() error { return r.Err }

func reject(reason string, format string, a ...any) error {
	return &Reject{Reason: reason, Err: fmt.Errorf(format, a...)}
}

// Reasons a statement or pair is refused. Replay and duplicate refusals belong
// to the ledger and carry their own reasons.
const (
	ReasonMalformed = "malformed"
	ReasonSignature = "signature"
	ReasonNetwork   = "network"
	ReasonOperator  = "unknown_operator"
	ReasonMismatch  = "mismatch"
	ReasonStale     = "stale"
	ReasonFuture    = "future"
	ReasonEpoch     = "epoch"
	ReasonNoWork    = "no_work"
	ReasonModel     = "model"
	ReasonDuplicate = "duplicate"
	ReasonWorkload  = "workload_claimed"
	ReasonClosed    = "epoch_closed"
	ReasonStore     = "store"
)

// Policy is everything a verifier trusts, and nothing it is told by a
// submitter: the network it serves, the pinned ML-DSA-65 issuer keys and how
// many of them must sign a usage statement for it to count, the operators
// allowed to be paid and where, and the emission clock.
type Policy struct {
	Network   uint32
	Issuers   [][]byte                // pinned ML-DSA-65 public keys, in cert-set index order
	Quorum    int                     // distinct issuers that must sign a usage statement
	Operators map[receipt.ID][20]byte // node -> the address its provider share is paid to
	Models    map[receipt.ID]bool     // approved model hashes; nil approves any non-zero hash
	Params    poai.Params
	MaxAge    uint64 // seconds a statement stays acceptable
	MaxSkew   uint64 // seconds a statement may be ahead of the verifier's clock
}

// Verified is one workload both parties vouch for: the whole of what the
// ledger needs, derived from signed bytes and from policy alone.
type Verified struct {
	Claim        [32]byte
	Epoch        uint32
	Workload     receipt.ID
	Node         receipt.ID
	Model        receipt.ID
	User         [20]byte
	Provider     [20]byte
	InputTokens  uint64
	OutputTokens uint64
	ComputeMs    uint64
	PaidMicroUSD uint64
	Leaf         receipt.ID
	Evidence     Evidence // exactly as signed
}

// EpochAt is the epoch of era 0 containing t. A testnet or devnet reaches no
// other era.
func (p *Policy) EpochAt(t uint64) (uint32, bool) {
	secs := p.Params.EraSeconds / uint64(p.Params.EraEpochs)
	if t < p.Params.GenesisStart || secs == 0 {
		return 0, false
	}
	e := (t - p.Params.GenesisStart) / secs
	return uint32(e), e < uint64(p.Params.EraEpochs)
}

// ClaimOf is the chain-independent identity of the work: the node and the
// workload. A node cannot claim one workload twice by changing its nonce.
func ClaimOf(node, workload receipt.ID) [32]byte { return poai.ClaimID(node, workload) }

// Verify joins a node's compute receipt and the cloud's usage statement for one
// workload. now is the verifier's clock.
func (p *Policy) Verify(sc receipt.SignedCompute, su receipt.SignedUsage, now uint64) (Verified, error) {
	var v Verified
	c, err := sc.Open()
	if err != nil {
		return v, rejectOf(ReasonSignature, ReasonMalformed, err)
	}
	u, err := su.Open(p.Issuers, p.Quorum)
	if err != nil {
		return v, rejectOf(ReasonSignature, ReasonMalformed, err)
	}
	switch {
	case c.Network != p.Network || u.Network != p.Network:
		return v, reject(ReasonNetwork, "statements are for networks %d and %d, this verifier serves %d", c.Network, u.Network, p.Network)
	case c.Workload != u.Workload || c.Node != u.Node || c.Model != u.Model:
		return v, reject(ReasonMismatch, "the node and the cloud describe different workloads, nodes or models")
	case c.InputTokens != u.InputTokens || c.OutputTokens != u.OutputTokens:
		return v, reject(ReasonMismatch, "tokens: node measured %d+%d, cloud metered %d+%d", c.InputTokens, c.OutputTokens, u.InputTokens, u.OutputTokens)
	case c.Epoch != u.Epoch:
		return v, reject(ReasonMismatch, "epoch: node %d, cloud %d", c.Epoch, u.Epoch)
	}
	pay, ok := p.Operators[c.Node]
	switch {
	case !ok:
		return v, reject(ReasonOperator, "node is not a registered operator")
	case pay != u.Provider:
		return v, reject(ReasonOperator, "the cloud names a provider other than the operator's registered address")
	}
	if c.Model == (receipt.ID{}) || (p.Models != nil && !p.Models[c.Model]) {
		return v, reject(ReasonModel, "model hash is not approved")
	}
	if c.ComputeMs == 0 || c.InputTokens+c.OutputTokens == 0 || u.PaidMicroUSD == 0 {
		return v, reject(ReasonNoWork, "no measured compute, no tokens, or nothing paid")
	}
	for _, at := range []uint64{c.IssuedAt, u.IssuedAt} {
		if at > now+p.MaxSkew {
			return v, reject(ReasonFuture, "statement is from the future")
		}
		if p.MaxAge > 0 && now > at && now-at > p.MaxAge {
			return v, reject(ReasonStale, "statement is older than %d seconds", p.MaxAge)
		}
	}
	e, ok := p.EpochAt(c.IssuedAt)
	if !ok || e != c.Epoch {
		return v, reject(ReasonEpoch, "the statements name epoch %d, the work's time is epoch %d", c.Epoch, e)
	}
	claim := ClaimOf(c.Node, c.Workload)
	return Verified{
		Claim: claim, Epoch: e, Workload: c.Workload, Node: c.Node, Model: c.Model, User: u.User, Provider: u.Provider,
		InputTokens: c.InputTokens, OutputTokens: c.OutputTokens, ComputeMs: c.ComputeMs, PaidMicroUSD: u.PaidMicroUSD,
		Leaf: receipt.Leaf(claim, sc.Body, su.Body), Evidence: Evidence{Compute: sc.Body, Pub: Hex(sc.Pub), ComputeSig: sc.Sig, Usage: su.Body, UsageSig: su.Sig},
	}, nil
}

// rejectOf names a refusal by its cause: a bad signature or key is a signature
// refusal, anything else a malformed one.
func rejectOf(sig, other string, err error) error {
	if errors.Is(err, receipt.ErrSignature) || errors.Is(err, receipt.ErrKey) {
		return &Reject{Reason: sig, Err: err}
	}
	return &Reject{Reason: other, Err: err}
}
