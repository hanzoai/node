// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// loadSeeds reads one ML-DSA-65 seed per file (base64, 32 bytes). Seeds come
// from KMS /poai attester-N (env testnet) mounted as files; never from argv.
func loadSeeds(paths []string) ([]*mldsa65.PrivateKey, [][]byte, error) {
	var sks []*mldsa65.PrivateKey
	var pubs [][]byte
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != mldsa65.SeedSize {
			return nil, nil, fmt.Errorf("%s: want a base64 %d-byte seed", p, mldsa65.SeedSize)
		}
		var s [mldsa65.SeedSize]byte
		copy(s[:], seed)
		pk, sk := mldsa65.NewKeyFromSeed(&s)
		b, _ := pk.MarshalBinary()
		sks, pubs = append(sks, sk), append(pubs, b)
	}
	return sks, pubs, nil
}

// pinned checks the derived public keys are exactly the attesters the chain
// pins, in order: a signer whose key the chain does not hold is refused here
// and not at the precompile.
func pinned(pubs [][]byte, genesis []string) error {
	if len(pubs) != len(genesis) {
		return fmt.Errorf("have %d seeds, genesis pins %d attesters", len(pubs), len(genesis))
	}
	for i, p := range pubs {
		if !strings.EqualFold("0x"+hex.EncodeToString(p), genesis[i]) {
			return errors.New(fmt.Sprintf("attester %d: seed does not derive the pinned key", i))
		}
	}
	return nil
}
