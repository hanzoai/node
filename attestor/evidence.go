// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"crypto/ed25519"
	"encoding/hex"

	"hanzo.ai/attestor/receipt"
)

// Hex is bytes that travel as a hex string.
type Hex []byte

func (h Hex) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h)), nil }
func (h *Hex) UnmarshalText(t []byte) (err error) {
	*h, err = hex.DecodeString(string(t))
	return err
}

// Evidence is the pair of signed statements for one workload, byte for byte as
// signed. It is what a submitter sends, what is stored, and what an auditor
// re-verifies: nothing else is trusted.
type Evidence struct {
	Compute    Hex `json:"compute"`
	Pub        Hex `json:"pub"`
	ComputeSig Hex `json:"compute_sig"`
	Usage      Hex `json:"usage"`
	UsageSig   Hex `json:"usage_sig"`
}

// Signed is the evidence as the two signed statements.
func (e Evidence) Signed() (receipt.SignedCompute, receipt.SignedUsage) {
	return receipt.SignedCompute{Body: e.Compute, Pub: ed25519.PublicKey(e.Pub), Sig: e.ComputeSig}, receipt.SignedUsage{Body: e.Usage, Sig: e.UsageSig}
}
