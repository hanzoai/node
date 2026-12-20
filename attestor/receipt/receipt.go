// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// Package receipt is the wire of Proof-of-AI compute evidence, version 2.
//
// Two statements describe one workload, and neither alone earns emission:
//
//   - Compute is signed by the serving node: which model ran, how many tokens
//     it measured, how long it computed.
//   - Usage is signed by the cloud that metered and billed the workload: who
//     paid, who was paid, what was paid, and the tokens it metered.
//
// A verifier joins them on the workload id. The node cannot invent payment and
// the cloud cannot invent compute, so a claim exists only where both agree.
//
// Encodings are fixed-width and big-endian. A field never shifts another, so a
// signature covers exactly one reading of its bytes.
//
// Signatures are ML-DSA-65 (FIPS 204) in the cert-set lane the A-chain's AIVM
// and the attestor's own warp envelopes use: a set is entries of
// [2]index | signature(3309), indices strictly increasing into a pinned key
// list, and a set verifies when at least a quorum of distinct pinned keys signed
// warp.MLDSASigningBytes(id). Here id is the statement's domain-separated
// SHA-256 digest; the domain carries the version, so a v3 body can never verify
// as a v2 one. A Compute is a set over the one key it carries; a Usage is a set
// over the pinned issuer keys. No classical signature is accepted anywhere.
package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/luxfi/ids"
	"github.com/luxfi/warp"
)

// Version is the wire version of both statements.
const Version = 3

const (
	domainCompute = "hanzo/receipt/compute/v3"
	domainUsage   = "hanzo/receipt/usage/v3"
	domainWork    = "hanzo/workload/v3"
	domainLeaf    = "hanzo/receipt/leaf/v3"
	domainNode    = "hanzo/receipt/node/v3"
)

// PublicKeySize and EntrySize are the exact lengths of an ML-DSA-65 public key
// and of one cert-set entry.
const (
	PublicKeySize = mldsa65.PublicKeySize
	EntrySize     = 2 + mldsa65.SignatureSize
)

// ComputeSize and UsageSize are the exact encoded lengths.
const (
	ComputeSize = 1 + 4 + 32 + 32 + 32 + 8 + 8 + 8 + 4 + 8 + 16
	UsageSize   = 1 + 4 + 32 + 32 + 32 + 8 + 8 + 4 + 20 + 20 + 8 + 8
)

var (
	ErrSize      = errors.New("receipt: wrong length")
	ErrVersion   = errors.New("receipt: unsupported version")
	ErrSignature = errors.New("receipt: invalid signature")
	ErrKey       = errors.New("receipt: bad public key")
)

// ID is a 32-byte identifier.
type ID [32]byte

// Compute is what a node measured. Network is the network id the work is for
// (36962 testnet, 36964 devnet, 36963 mainnet), so a receipt is never valid on
// another network.
type Compute struct {
	Network      uint32
	Workload     ID
	Node         ID // NodeID(pub)
	Model        ID // hash of the model's weights manifest
	InputTokens  uint64
	OutputTokens uint64
	ComputeMs    uint64
	Epoch        uint32
	IssuedAt     uint64 // unix seconds
	Nonce        [16]byte
}

// Usage is what the cloud metered and billed for the same workload.
type Usage struct {
	Network      uint32
	Workload     ID
	Node         ID
	Model        ID
	InputTokens  uint64
	OutputTokens uint64
	Epoch        uint32
	User         [20]byte // pays; receives the user share of emission
	Provider     [20]byte // paid; receives the provider share
	PaidMicroUSD uint64
	IssuedAt     uint64
}

// NodeID names a node by its ML-DSA-65 public key.
func NodeID(pub []byte) ID {
	h := sha256.New()
	h.Write([]byte(domainNode))
	h.Write(pub)
	var id ID
	h.Sum(id[:0])
	return id
}

// WorkloadID is the canonical id of one request: the org that sent it and the
// id the gateway gave it. Length-prefixed, so ("ab","c") and ("a","bc") differ.
func WorkloadID(org, request string) ID {
	h := sha256.New()
	h.Write([]byte(domainWork))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(org))))
	h.Write([]byte(org))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(request))))
	h.Write([]byte(request))
	var id ID
	h.Sum(id[:0])
	return id
}

// Marshal is the canonical encoding.
func (c *Compute) Marshal() []byte {
	b := make([]byte, 0, ComputeSize)
	b = append(b, Version)
	b = binary.BigEndian.AppendUint32(b, c.Network)
	b = append(b, c.Workload[:]...)
	b = append(b, c.Node[:]...)
	b = append(b, c.Model[:]...)
	b = binary.BigEndian.AppendUint64(b, c.InputTokens)
	b = binary.BigEndian.AppendUint64(b, c.OutputTokens)
	b = binary.BigEndian.AppendUint64(b, c.ComputeMs)
	b = binary.BigEndian.AppendUint32(b, c.Epoch)
	b = binary.BigEndian.AppendUint64(b, c.IssuedAt)
	return append(b, c.Nonce[:]...)
}

// UnmarshalCompute is strict: exact length, known version.
func UnmarshalCompute(b []byte) (c Compute, err error) {
	if len(b) != ComputeSize {
		return c, ErrSize
	}
	if b[0] != Version {
		return c, ErrVersion
	}
	r := reader{b: b[1:]}
	c.Network = r.u32()
	r.id(&c.Workload)
	r.id(&c.Node)
	r.id(&c.Model)
	c.InputTokens = r.u64()
	c.OutputTokens = r.u64()
	c.ComputeMs = r.u64()
	c.Epoch = r.u32()
	c.IssuedAt = r.u64()
	copy(c.Nonce[:], r.next(16))
	return c, nil
}

// Marshal is the canonical encoding.
func (u *Usage) Marshal() []byte {
	b := make([]byte, 0, UsageSize)
	b = append(b, Version)
	b = binary.BigEndian.AppendUint32(b, u.Network)
	b = append(b, u.Workload[:]...)
	b = append(b, u.Node[:]...)
	b = append(b, u.Model[:]...)
	b = binary.BigEndian.AppendUint64(b, u.InputTokens)
	b = binary.BigEndian.AppendUint64(b, u.OutputTokens)
	b = binary.BigEndian.AppendUint32(b, u.Epoch)
	b = append(b, u.User[:]...)
	b = append(b, u.Provider[:]...)
	b = binary.BigEndian.AppendUint64(b, u.PaidMicroUSD)
	return binary.BigEndian.AppendUint64(b, u.IssuedAt)
}

// UnmarshalUsage is strict: exact length, known version.
func UnmarshalUsage(b []byte) (u Usage, err error) {
	if len(b) != UsageSize {
		return u, ErrSize
	}
	if b[0] != Version {
		return u, ErrVersion
	}
	r := reader{b: b[1:]}
	u.Network = r.u32()
	r.id(&u.Workload)
	r.id(&u.Node)
	r.id(&u.Model)
	u.InputTokens = r.u64()
	u.OutputTokens = r.u64()
	u.Epoch = r.u32()
	copy(u.User[:], r.next(20))
	copy(u.Provider[:], r.next(20))
	u.PaidMicroUSD = r.u64()
	u.IssuedAt = r.u64()
	return u, nil
}

type reader struct{ b []byte }

func (r *reader) next(n int) []byte { x := r.b[:n]; r.b = r.b[n:]; return x }
func (r *reader) u32() uint32       { return binary.BigEndian.Uint32(r.next(4)) }
func (r *reader) u64() uint64       { return binary.BigEndian.Uint64(r.next(8)) }
func (r *reader) id(i *ID)          { copy(i[:], r.next(32)) }

func digest(domain string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}

// SignedCompute is a Compute with the node's key and its signature set. Sig is
// a cert set over the single key Pub: one entry at index 0.
type SignedCompute struct {
	Body []byte
	Pub  []byte
	Sig  []byte
}

// SignedUsage is a Usage with the issuer's signature set. The issuer keys are
// not carried: the verifier holds the keys it trusts.
type SignedUsage struct {
	Body []byte
	Sig  []byte
}

// Signer is a pinned key's private half and its index in the pinned list.
type Signer struct {
	Index int
	Key   *mldsa65.PrivateKey
}

// signingBytes is what every signer of a statement signs.
func signingBytes(domain string, body []byte) []byte {
	var id ids.ID
	copy(id[:], digest(domain, body))
	return warp.MLDSASigningBytes(id)
}

// signSet signs body under domain with each signer, indices strictly increasing,
// and returns the cert set. Signing is deterministic (FIPS 204 with an empty
// context), so a statement has one set per signer and the vectors are stable.
func signSet(domain string, body []byte, by []Signer) ([]byte, error) {
	if len(by) == 0 {
		return nil, errors.New("receipt: no signer")
	}
	msg := signingBytes(domain, body)
	var set []byte
	for k, s := range by {
		if s.Index < 0 || s.Index > 0xffff || (k > 0 && s.Index <= by[k-1].Index) {
			return nil, errors.New("receipt: signer indices must be strictly increasing")
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(s.Key, msg, nil, false, sig); err != nil {
			return nil, fmt.Errorf("receipt: signer %d: %w", s.Index, err)
		}
		set = binary.BigEndian.AppendUint16(set, uint16(s.Index))
		set = append(set, sig...)
	}
	return set, nil
}

// openSet checks that at least quorum distinct keys of pinned signed body under
// domain. The set is entries of [2]index | signature; an index at or below the
// one before, an index outside pinned, a byte that is not part of a whole entry,
// or a signature that does not verify refuses the set. A pinned list that
// repeats a key is refused too, so one key cannot count twice.
func openSet(domain string, body, set []byte, pinned [][]byte, quorum int) error {
	if quorum < 1 || quorum > len(pinned) {
		return fmt.Errorf("%w: quorum %d of %d keys", ErrKey, quorum, len(pinned))
	}
	seen := make(map[string]bool, len(pinned))
	for _, k := range pinned {
		if len(k) != PublicKeySize || seen[string(k)] {
			return fmt.Errorf("%w: pinned key is not a distinct %d-byte ML-DSA-65 key", ErrKey, PublicKeySize)
		}
		seen[string(k)] = true
	}
	if len(set) == 0 || len(set)%EntrySize != 0 {
		return fmt.Errorf("%w: signature set is not whole entries", ErrSignature)
	}
	msg := signingBytes(domain, body)
	next, n := 0, 0
	for off := 0; off < len(set); off += EntrySize {
		i := int(binary.BigEndian.Uint16(set[off:]))
		if i < next || i >= len(pinned) {
			return fmt.Errorf("%w: bad signer index", ErrSignature)
		}
		next = i + 1
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pinned[i]); err != nil {
			return fmt.Errorf("%w: %v", ErrKey, err)
		}
		if !mldsa65.Verify(&pk, msg, nil, set[off+2:off+EntrySize]) {
			return ErrSignature
		}
		n++
	}
	if n < quorum {
		return fmt.Errorf("%w: %d of %d required signers", ErrSignature, n, quorum)
	}
	return nil
}

// SignCompute signs c as the node holding sk.
func SignCompute(sk *mldsa65.PrivateKey, c *Compute) (SignedCompute, error) {
	pub, err := sk.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		return SignedCompute{}, err
	}
	body := c.Marshal()
	sig, err := signSet(domainCompute, body, []Signer{{0, sk}})
	return SignedCompute{Body: body, Pub: pub, Sig: sig}, err
}

// SignUsage signs u as the cloud issuer keys in by.
func SignUsage(u *Usage, by ...Signer) (SignedUsage, error) {
	body := u.Marshal()
	sig, err := signSet(domainUsage, body, by)
	return SignedUsage{Body: body, Sig: sig}, err
}

// Open checks the node's signature and that the body names the signing key,
// and returns the statement.
func (s SignedCompute) Open() (Compute, error) {
	var c Compute
	if len(s.Pub) != PublicKeySize {
		return c, ErrKey
	}
	c, err := UnmarshalCompute(s.Body)
	if err != nil {
		return c, err
	}
	if err := openSet(domainCompute, s.Body, s.Sig, [][]byte{s.Pub}, 1); err != nil {
		return c, err
	}
	if c.Node != NodeID(s.Pub) {
		return c, fmt.Errorf("%w: node id is not the signing key", ErrSignature)
	}
	return c, nil
}

// Open checks that quorum of the pinned issuer keys signed the statement.
func (s SignedUsage) Open(issuers [][]byte, quorum int) (Usage, error) {
	var u Usage
	u, err := UnmarshalUsage(s.Body)
	if err != nil {
		return u, err
	}
	if err := openSet(domainUsage, s.Body, s.Sig, issuers, quorum); err != nil {
		return u, err
	}
	return u, nil
}

// Leaf is the commitment to one verified pair: the claim, and the exact bytes
// both parties signed.
func Leaf(claim [32]byte, compute, usage []byte) ID {
	h := sha256.New()
	h.Write([]byte(domainLeaf))
	h.Write(claim[:])
	h.Write(compute)
	h.Write(usage)
	var id ID
	h.Sum(id[:0])
	return id
}

// Root is the Merkle root of leaves under sorted-pair sha256: a parent hashes
// its two children in byte order, so a proof needs no left/right flags. An odd
// node is promoted unchanged. The empty set has the zero root.
func Root(leaves []ID) ID {
	if len(leaves) == 0 {
		return ID{}
	}
	level := slices.Clone(leaves)
	slices.SortFunc(level, func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	for len(level) > 1 {
		var next []ID
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			next = append(next, pair(level[i], level[i+1]))
		}
		level = next
	}
	return level[0]
}

func pair(a, b ID) ID {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	h := sha256.New()
	h.Write(a[:])
	h.Write(b[:])
	var id ID
	h.Sum(id[:0])
	return id
}

// Proof is the sibling path from leaf to the root of leaves.
func Proof(leaves []ID, leaf ID) ([]ID, bool) {
	level := slices.Clone(leaves)
	slices.SortFunc(level, func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	idx := slices.IndexFunc(level, func(x ID) bool { return x == leaf })
	if idx < 0 {
		return nil, false
	}
	var path []ID
	for len(level) > 1 {
		var next []ID
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			if i == idx || i+1 == idx {
				sib := level[i]
				if i == idx {
					sib = level[i+1]
				}
				path = append(path, sib)
			}
			next = append(next, pair(level[i], level[i+1]))
		}
		idx /= 2
		level = next
	}
	return path, true
}

// VerifyProof folds path over leaf and compares to root.
func VerifyProof(root, leaf ID, path []ID) bool {
	n := leaf
	for _, s := range path {
		n = pair(n, s)
	}
	return n == root
}
