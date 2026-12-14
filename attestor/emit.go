// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/luxfi/ids"
	"github.com/luxfi/warp"
)

// Set is the attester set one chain pins: which A-chain it trusts, under which
// network and generation, and the keys that sign. Signing is a threshold of the
// pinned ML-DSA-65 keys over warp.MLDSASigningBytes(message id).
type Set struct {
	NetworkID  uint32
	AChain     [32]byte
	Generation uint64
	Keys       []*mldsa65.PrivateKey
}

// Envelope wraps payload in a warp message from the pinned A-chain and signs it
// with the keys at the given indices, strictly increasing, which is the lane the
// precompile verifies.
func (s *Set) Envelope(payload []byte, signers []int) ([]byte, error) {
	for k, i := range signers {
		if i < 0 || i >= len(s.Keys) || (k > 0 && i <= signers[k-1]) {
			return nil, errors.New("signers must be distinct, increasing indices of the pinned set")
		}
	}
	m := &warp.Message{
		NetworkID: s.NetworkID, SourceChainID: ids.ID(s.AChain), SourceGeneration: s.Generation,
		HashSuiteID: warp.MessageHashProfileTag, Payload: payload,
	}
	msg := warp.MLDSASigningBytes(m.ID())
	var set []byte
	for _, i := range signers {
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(s.Keys[i], msg, nil, false, sig); err != nil {
			return nil, fmt.Errorf("signer %d: %w", i, err)
		}
		set = binary.BigEndian.AppendUint16(set, uint16(i))
		set = append(set, sig...)
	}
	e, err := warp.NewEnvelope(m, warp.BitSetSignature{}, nil, set)
	if err != nil {
		return nil, err
	}
	return e.Bytes()
}
