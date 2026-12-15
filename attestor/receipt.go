// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// ReceiptVersionV1 is legacy Ed25519 receipt format (cli participation.rs).
	ReceiptVersionV1 uint32 = 1
	// ReceiptVersionV2 is the canonical post-quantum ML-DSA-65 compute receipt
	// binding workload_id, node_id, model_hash, compute_ms, tokens, epoch, and
	// nonce under FIPS 204 ML-DSA-65 (HIP-0005 / HIP-0901).
	ReceiptVersionV2 uint32 = 2

	SigAlgEd25519 = "ed25519"
	SigAlgMLDSA65 = "ml-dsa-65"

	domainReceiptV2Prefix = "hanzo-receipt-v2:"
	maxFutureSkew         = 60
)

var (
	ErrUnsupportedVersion = errors.New("unsupported receipt version")
	ErrWrongNetwork       = errors.New("receipt network mismatch")
	ErrBadSchema          = errors.New("invalid compute receipt schema")
	ErrBadPublicKey       = errors.New("invalid public key")
	ErrTampered           = errors.New("payload digest mismatch: receipt tampered")
	ErrInvalidSignature   = errors.New("invalid cryptographic signature")
	ErrFutureReceipt      = errors.New("receipt is from the future")
	ErrStaleReceipt       = errors.New("receipt is stale")
	ErrEpochMismatch      = errors.New("receipt epoch does not match issued_at_unix")
)

// Receipt is the signed compute receipt issued by a Hanzo Engine / Cloud / Node
// worker proving who served what workload, with which measured model hash,
// compute duration, token counts, epoch, and nonce.
//
// Version 2 (canonical): signed with FIPS 204 ML-DSA-65 (`sig_alg: "ml-dsa-65"`).
// Version 1 (legacy): Ed25519 (`hanzo-receipt-v1`), accepted only when
// VerifyOptions.AllowLegacyV1 is explicitly enabled.
type Receipt struct {
	Version       uint32 `json:"version"`
	SigAlg        string `json:"sig_alg,omitempty"`
	ReceiptID     string `json:"receipt_id"`
	NodeID        string `json:"node_id"`
	PublicKeyB64  string `json:"public_key_b64"`
	Network       string `json:"network"`
	WorkloadID    string `json:"workload_id"`
	Model         string `json:"model"`
	ModelHash     string `json:"model_hash,omitempty"`
	InputTokens   uint64 `json:"input_tokens"`
	OutputTokens  uint64 `json:"output_tokens"`
	ComputeMs     uint64 `json:"compute_ms"`
	Epoch         uint32 `json:"epoch,omitempty"`
	IssuedAtUnix  int64  `json:"issued_at_unix"`
	Nonce         string `json:"nonce"`
	PayloadSHA256 string `json:"payload_sha256"`
	SignatureB64  string `json:"signature_b64"`
}

// VerifyOptions configures independent receipt verification policies.
type VerifyOptions struct {
	// Nodes enforces that the signing node is registered, active, and bound to
	// the exact public key + algorithm. Nil skips registry lookup (dev/test only).
	Nodes *NodeRegistry
	// Models enforces that the model is approved and ModelHash matches the
	// canonical registry commitment. Nil skips model lookup.
	Models *ModelRegistry
	// ExpectedEpoch, when non-nil, requires v2 receipts to declare this exact epoch.
	ExpectedEpoch *uint32
	// AllowLegacyV1 permits legacy v1 Ed25519 receipts alongside canonical v2 ML-DSA-65.
	AllowLegacyV1 bool
}

func (r *Receipt) preimage() string {
	return "hanzo-receipt-v" + strconv.FormatUint(uint64(r.Version), 10) + "\n" + r.NodeID + "\n" + r.Network + "\n" +
		r.WorkloadID + "\n" + r.Model + "\n" + strconv.FormatUint(r.InputTokens, 10) + "\n" +
		strconv.FormatUint(r.OutputTokens, 10) + "\n" + strconv.FormatUint(r.ComputeMs, 10) + "\n" +
		strconv.FormatInt(r.IssuedAtUnix, 10) + "\n" + r.Nonce
}

func (r *Receipt) preimageV2() string {
	return strings.Join([]string{
		"hanzo-receipt-v2",
		r.SigAlg,
		r.NodeID,
		r.Network,
		r.WorkloadID,
		r.Model,
		strings.ToLower(strings.TrimPrefix(r.ModelHash, "0x")),
		strconv.FormatUint(r.InputTokens, 10),
		strconv.FormatUint(r.OutputTokens, 10),
		strconv.FormatUint(r.ComputeMs, 10),
		strconv.FormatUint(uint64(r.Epoch), 10),
		strconv.FormatInt(r.IssuedAtUnix, 10),
		r.Nonce,
	}, "\n")
}

func nodeID(pub []byte) string {
	d := sha256.Sum256(pub)
	return "node-" + hex.EncodeToString(d[:8])
}

// SignReceiptV2 populates Version, SigAlg, PublicKeyB64, NodeID, PayloadSHA256,
// ReceiptID, and SignatureB64 using FIPS 204 ML-DSA-65.
func SignReceiptV2(sk *mldsa65.PrivateKey, pk *mldsa65.PublicKey, r *Receipt) error {
	if sk == nil || pk == nil || r == nil {
		return errors.New("nil key or receipt")
	}
	pubBytes, err := pk.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal ml-dsa-65 public key: %w", err)
	}
	normModelHash, err := normalizeHash32Hex(r.ModelHash)
	if err != nil {
		return fmt.Errorf("%w: model_hash: %v", ErrBadSchema, err)
	}
	r.Version = ReceiptVersionV2
	r.SigAlg = SigAlgMLDSA65
	r.ModelHash = normModelHash
	r.PublicKeyB64 = base64.StdEncoding.EncodeToString(pubBytes)
	r.NodeID = nodeID(pubBytes)

	if err := r.validateSchemaV2(); err != nil {
		return err
	}

	sum := sha256.Sum256([]byte(r.preimageV2()))
	r.PayloadSHA256 = hex.EncodeToString(sum[:])
	r.ReceiptID = "rcpt-" + r.PayloadSHA256[:16]

	sig := make([]byte, mldsa65.SignatureSize)
	msg := []byte(domainReceiptV2Prefix + r.PayloadSHA256)
	if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
		return fmt.Errorf("ml-dsa-65 sign receipt: %w", err)
	}
	r.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	return nil
}

func (r *Receipt) validateSchemaV2() error {
	if !isCanonicalID(r.WorkloadID, 128) {
		return fmt.Errorf("%w: workload_id must be 1-128 chars of [A-Za-z0-9._:/-]", ErrBadSchema)
	}
	if strings.TrimSpace(r.Model) == "" || len(r.Model) > 256 {
		return fmt.Errorf("%w: model must be 1-256 chars", ErrBadSchema)
	}
	if _, err := normalizeHash32Hex(r.ModelHash); err != nil {
		return fmt.Errorf("%w: model_hash must be 32-byte hex", ErrBadSchema)
	}
	if !isCanonicalID(r.Nonce, 128) {
		return fmt.Errorf("%w: nonce must be 1-128 chars of [A-Za-z0-9._:/-]", ErrBadSchema)
	}
	if r.ComputeMs == 0 {
		return fmt.Errorf("%w: compute_ms must be > 0", ErrBadSchema)
	}
	if r.InputTokens == 0 && r.OutputTokens == 0 {
		return fmt.Errorf("%w: token counts must be > 0", ErrBadSchema)
	}
	return nil
}

func isCanonicalID(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

// Verify checks receipt integrity, signature, network, and freshness for both
// v1 (Ed25519) and v2 (ML-DSA-65) receipts without external registry checks.
// For production / strict verification use VerifyStrict.
func (r *Receipt) Verify(network string, now int64, maxAge int64) error {
	return r.VerifyStrict(network, now, maxAge, VerifyOptions{AllowLegacyV1: true})
}

// VerifyStrict performs full independent receipt verification:
// schema, protocol version & algorithm binding, node identity derivation &
// registry authorization, payload digest integrity, ML-DSA-65 (or opt-in v1
// Ed25519) cryptographic signature, model hash commitment, epoch consistency,
// and timestamp freshness.
func (r *Receipt) VerifyStrict(network string, now int64, maxAge int64, opts VerifyOptions) error {
	if r.Network != network {
		return fmt.Errorf("%w: receipt is for network %q, this attestor serves %q", ErrWrongNetwork, r.Network, network)
	}

	var effectiveAlg string
	switch r.Version {
	case ReceiptVersionV2:
		if r.SigAlg != SigAlgMLDSA65 {
			return fmt.Errorf("%w: v2 receipts require sig_alg=%q, got %q", ErrBadSchema, SigAlgMLDSA65, r.SigAlg)
		}
		if err := r.validateSchemaV2(); err != nil {
			return err
		}
		effectiveAlg = SigAlgMLDSA65
	case ReceiptVersionV1:
		if !opts.AllowLegacyV1 {
			return fmt.Errorf("%w: legacy v1 Ed25519 receipts disabled; require v2 ML-DSA-65", ErrUnsupportedVersion)
		}
		if r.SigAlg != "" && r.SigAlg != SigAlgEd25519 {
			return fmt.Errorf("%w: v1 receipts require sig_alg=%q, got %q", ErrBadSchema, SigAlgEd25519, r.SigAlg)
		}
		effectiveAlg = SigAlgEd25519
	default:
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, r.Version)
	}

	pub, err := base64.StdEncoding.DecodeString(r.PublicKeyB64)
	if err != nil {
		return ErrBadPublicKey
	}

	if r.Version == ReceiptVersionV2 {
		if len(pub) != mldsa65.PublicKeySize {
			return fmt.Errorf("%w: want %d-byte ML-DSA-65 public key, got %d", ErrBadPublicKey, mldsa65.PublicKeySize, len(pub))
		}
	} else {
		if len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: want %d-byte Ed25519 public key", ErrBadPublicKey, ed25519.PublicKeySize)
		}
	}

	if nodeID(pub) != r.NodeID {
		return fmt.Errorf("%w: node id does not match the public key", ErrTampered)
	}

	// Independent node identity authorization (fail-closed when registry is wired).
	if opts.Nodes != nil {
		if _, err := opts.Nodes.Verify(r.NodeID, r.PublicKeyB64, effectiveAlg); err != nil {
			return err
		}
	}

	// Independent model hash commitment check (fail-closed when registry is wired).
	if opts.Models != nil {
		if err := opts.Models.Verify(r.Model, r.ModelHash); err != nil {
			return err
		}
	}

	// Digest & receipt ID integrity check.
	var pre string
	if r.Version == ReceiptVersionV2 {
		pre = r.preimageV2()
	} else {
		pre = r.preimage()
	}
	sum := sha256.Sum256([]byte(pre))
	if hex.EncodeToString(sum[:]) != r.PayloadSHA256 {
		return ErrTampered
	}
	if "rcpt-"+r.PayloadSHA256[:16] != r.ReceiptID {
		return fmt.Errorf("%w: receipt id does not match payload digest", ErrTampered)
	}

	// Cryptographic signature verification.
	sig, err := base64.StdEncoding.DecodeString(r.SignatureB64)
	if err != nil {
		return ErrInvalidSignature
	}
	if r.Version == ReceiptVersionV2 {
		if len(sig) != mldsa65.SignatureSize {
			return fmt.Errorf("%w: want %d-byte ML-DSA-65 signature", ErrInvalidSignature, mldsa65.SignatureSize)
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pub); err != nil {
			return ErrBadPublicKey
		}
		if !mldsa65.Verify(&pk, []byte(domainReceiptV2Prefix+r.PayloadSHA256), nil, sig) {
			return ErrInvalidSignature
		}
	} else {
		if !ed25519.Verify(pub, []byte(r.PayloadSHA256), sig) {
			return ErrInvalidSignature
		}
	}

	// Freshness checks.
	if r.IssuedAtUnix > now+maxFutureSkew {
		return ErrFutureReceipt
	}
	if maxAge > 0 && now-r.IssuedAtUnix > maxAge {
		return ErrStaleReceipt
	}

	// Epoch binding consistency check for v2.
	if r.Version == ReceiptVersionV2 && opts.ExpectedEpoch != nil && r.Epoch != *opts.ExpectedEpoch {
		return fmt.Errorf("%w: claimed %d, derived %d", ErrEpochMismatch, r.Epoch, *opts.ExpectedEpoch)
	}

	return nil
}

// deviceAndNonce produces the 32-byte device and nonce inputs for poai.ClaimID.
// For v2 receipts, the nonce input binds both workload_id and nonce so the same
// (node_id, workload_id, nonce) always collapses to one chain-independent ClaimID.
func (r *Receipt) deviceAndNonce() (device, nonce [32]byte) {
	if r.Version == ReceiptVersionV2 {
		return sha256.Sum256([]byte(r.NodeID)), sha256.Sum256([]byte(r.WorkloadID + "\n" + r.Nonce))
	}
	return sha256.Sum256([]byte(r.NodeID)), sha256.Sum256([]byte(r.Nonce))
}

// workloadReplayKey returns a deterministic replay key covering (node, workload, nonce)
// so duplicate receipts cannot bypass ClaimID deduplication by mutating signatures.
func (r *Receipt) workloadReplayKey() [32]byte {
	return sha256.Sum256([]byte(r.NodeID + "\n" + r.WorkloadID + "\n" + r.Nonce))
}
