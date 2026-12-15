// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func seeded(tag string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(tag))
	return ed25519.NewKeyFromSeed(s[:])
}

func sample(node ed25519.PrivateKey) (Compute, Usage) {
	nid := NodeID(node.Public().(ed25519.PublicKey))
	w := WorkloadID("hanzo", "req-1")
	m := ID(sha256.Sum256([]byte("zen7")))
	c := Compute{Network: 36964, Workload: w, Node: nid, Model: m, InputTokens: 120, OutputTokens: 480, ComputeMs: 2300,
		Epoch: 3, IssuedAt: 1_800_000_000, Nonce: [16]byte{1, 2, 3}}
	u := Usage{Network: 36964, Workload: w, Node: nid, Model: m, InputTokens: 120, OutputTokens: 480, Epoch: 3,
		User: [20]byte{0x11}, Provider: [20]byte{0x22}, PaidMicroUSD: 1_000, IssuedAt: 1_800_000_001}
	return c, u
}

func TestRoundTripAndSizes(t *testing.T) {
	c, u := sample(seeded("node"))
	if len(c.Marshal()) != ComputeSize || len(u.Marshal()) != UsageSize {
		t.Fatal("encoded length is not the declared size")
	}
	c2, err := UnmarshalCompute(c.Marshal())
	if err != nil || c2 != c {
		t.Fatalf("compute round trip: %v", err)
	}
	u2, err := UnmarshalUsage(u.Marshal())
	if err != nil || u2 != u {
		t.Fatalf("usage round trip: %v", err)
	}
	if _, err := UnmarshalCompute(append(c.Marshal(), 0)); !errors.Is(err, ErrSize) {
		t.Fatal("trailing byte accepted")
	}
	b := c.Marshal()
	b[0] = 3
	if _, err := UnmarshalCompute(b); !errors.Is(err, ErrVersion) {
		t.Fatal("unknown version accepted")
	}
}

func TestSignatures(t *testing.T) {
	nk, ik := seeded("node"), seeded("issuer")
	c, u := sample(nk)
	sc, su := SignCompute(nk, &c), SignUsage(ik, &u)
	if _, err := sc.Open(); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Open(ik.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	// a flipped body bit, a swapped key, and a usage opened under the wrong issuer all fail
	bad := sc
	bad.Body = bytes.Clone(sc.Body)
	bad.Body[50] ^= 1
	if _, err := bad.Open(); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered compute: %v", err)
	}
	other := seeded("other")
	if _, err := su.Open(other.Public().(ed25519.PublicKey)); !errors.Is(err, ErrSignature) {
		t.Fatalf("usage under the wrong issuer: %v", err)
	}
	// a node cannot sign a body that names another node
	c.Node = NodeID(other.Public().(ed25519.PublicKey))
	if _, err := SignCompute(nk, &c).Open(); !errors.Is(err, ErrSignature) {
		t.Fatalf("body naming another node: %v", err)
	}
	// the two statements do not verify as each other: domains differ
	if ed25519.Verify(nk.Public().(ed25519.PublicKey), digest(domainUsage, sc.Body), sc.Sig) {
		t.Fatal("compute signature verifies under the usage domain")
	}
}

func TestWorkloadIDIsLengthPrefixed(t *testing.T) {
	if WorkloadID("ab", "c") == WorkloadID("a", "bc") {
		t.Fatal("field boundary is ambiguous")
	}
}

func TestMerkleProofs(t *testing.T) {
	for n := 1; n <= 9; n++ {
		var leaves []ID
		for i := 0; i < n; i++ {
			leaves = append(leaves, ID(sha256.Sum256([]byte{byte(i)})))
		}
		root := Root(leaves)
		for _, l := range leaves {
			p, ok := Proof(leaves, l)
			if !ok || !VerifyProof(root, l, p) {
				t.Fatalf("n=%d: proof fails", n)
			}
			if VerifyProof(root, ID(sha256.Sum256([]byte("x"))), p) {
				t.Fatalf("n=%d: proof verifies a foreign leaf", n)
			}
		}
	}
	if Root(nil) != (ID{}) {
		t.Fatal("empty root")
	}
}

// The vectors pin the bytes, so a signer in any language agrees with this one.
func TestVectors(t *testing.T) {
	nk, ik := seeded("hanzo/vector/node"), seeded("hanzo/vector/issuer")
	c, u := sample(nk)
	sc, su := SignCompute(nk, &c), SignUsage(ik, &u)
	got := map[string]string{
		"node_pub":    hex.EncodeToString(nk.Public().(ed25519.PublicKey)),
		"issuer_pub":  hex.EncodeToString(ik.Public().(ed25519.PublicKey)),
		"compute":     hex.EncodeToString(sc.Body),
		"compute_sig": hex.EncodeToString(sc.Sig),
		"usage":       hex.EncodeToString(su.Body),
		"usage_sig":   hex.EncodeToString(su.Sig),
		"workload":    hex.EncodeToString(c.Workload[:]),
		"node_id":     hex.EncodeToString(c.Node[:]),
		"leaf":        hex.EncodeToString(func() []byte { l := Leaf([32]byte{9}, sc.Body, su.Body); return l[:] }()),
	}
	raw, err := os.ReadFile("testdata/vectors.json")
	if os.Getenv("UPDATE_VECTORS") != "" {
		out, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile("testdata/vectors.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	for k, v := range got {
		if want[k] != v {
			t.Fatalf("vector %s drifted:\n got %s\nwant %s", k, v, want[k])
		}
	}
}
