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
)

// Receipt is the signed compute receipt a Hanzo node issues (hanzo-receipt-v1,
// cli participation.rs): who served what, signed with the node's Ed25519 key.
type Receipt struct {
	Version       uint32 `json:"version"`
	ReceiptID     string `json:"receipt_id"`
	NodeID        string `json:"node_id"`
	PublicKeyB64  string `json:"public_key_b64"`
	Network       string `json:"network"`
	WorkloadID    string `json:"workload_id"`
	Model         string `json:"model"`
	InputTokens   uint64 `json:"input_tokens"`
	OutputTokens  uint64 `json:"output_tokens"`
	ComputeMs     uint64 `json:"compute_ms"`
	IssuedAtUnix  int64  `json:"issued_at_unix"`
	Nonce         string `json:"nonce"`
	PayloadSHA256 string `json:"payload_sha256"`
	SignatureB64  string `json:"signature_b64"`
}

const maxFutureSkew = 60

func (r *Receipt) preimage() string {
	return "hanzo-receipt-v" + strconv.FormatUint(uint64(r.Version), 10) + "\n" + r.NodeID + "\n" + r.Network + "\n" +
		r.WorkloadID + "\n" + r.Model + "\n" + strconv.FormatUint(r.InputTokens, 10) + "\n" +
		strconv.FormatUint(r.OutputTokens, 10) + "\n" + strconv.FormatUint(r.ComputeMs, 10) + "\n" +
		strconv.FormatInt(r.IssuedAtUnix, 10) + "\n" + r.Nonce
}

func nodeID(pub []byte) string {
	d := sha256.Sum256(pub)
	return "node-" + hex.EncodeToString(d[:8])
}

// Verify checks the receipt is the node's own, untampered, fresh and for this
// network. Replay is the ledger's: a claim id registers once.
func (r *Receipt) Verify(network string, now int64, maxAge int64) error {
	if r.Version != 1 {
		return fmt.Errorf("unsupported receipt version %d", r.Version)
	}
	if r.Network != network {
		return fmt.Errorf("receipt is for network %q, this attestor serves %q", r.Network, network)
	}
	pub, err := base64.StdEncoding.DecodeString(r.PublicKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad public key")
	}
	if nodeID(pub) != r.NodeID {
		return errors.New("node id does not match the public key")
	}
	sum := sha256.Sum256([]byte(r.preimage()))
	if hex.EncodeToString(sum[:]) != r.PayloadSHA256 {
		return errors.New("payload digest mismatch: receipt tampered")
	}
	if "rcpt-"+r.PayloadSHA256[:16] != r.ReceiptID {
		return errors.New("receipt id does not match the payload digest")
	}
	sig, err := base64.StdEncoding.DecodeString(r.SignatureB64)
	if err != nil || !ed25519.Verify(pub, []byte(r.PayloadSHA256), sig) {
		return errors.New("invalid Ed25519 signature")
	}
	if r.IssuedAtUnix > now+maxFutureSkew {
		return errors.New("receipt is from the future")
	}
	if maxAge > 0 && now-r.IssuedAtUnix > maxAge {
		return errors.New("receipt is stale")
	}
	return nil
}

// ClaimID is the chain-independent identity of the work: the node's device
// digest and the receipt's nonce, hashed as poai.ClaimID does.
func (r *Receipt) deviceAndNonce() (device, nonce [32]byte) {
	return sha256.Sum256([]byte(r.NodeID)), sha256.Sum256([]byte(r.Nonce))
}
