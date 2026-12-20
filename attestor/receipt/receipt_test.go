// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/luxfi/ids"
	"github.com/luxfi/warp"
)

func seeded(tag string) *mldsa65.PrivateKey {
	seed := sha256.Sum256([]byte(tag))
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	return sk
}

func pub(sk *mldsa65.PrivateKey) []byte {
	b, err := sk.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func sample(node *mldsa65.PrivateKey) (Compute, Usage) {
	nid := NodeID(pub(node))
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
	for _, v := range []byte{2, 4} {
		b := c.Marshal()
		b[0] = v
		if _, err := UnmarshalCompute(b); !errors.Is(err, ErrVersion) {
			t.Fatalf("version %d accepted", v)
		}
	}
}

func TestSignatures(t *testing.T) {
	nk, ik := seeded("node"), seeded("issuer")
	c, u := sample(nk)
	sc := must(SignCompute(nk, &c))
	su := must(SignUsage(&u, Signer{0, ik}))
	if len(sc.Pub) != PublicKeySize || len(sc.Sig) != EntrySize || len(su.Sig) != EntrySize {
		t.Fatalf("sizes: pub %d, compute set %d, usage set %d", len(sc.Pub), len(sc.Sig), len(su.Sig))
	}
	if _, err := sc.Open(); err != nil {
		t.Fatal(err)
	}
	issuers := [][]byte{pub(ik)}
	if _, err := su.Open(issuers, 1); err != nil {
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
	if _, err := su.Open([][]byte{pub(other)}, 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("usage under the wrong issuer: %v", err)
	}
	// a node cannot sign a body that names another node
	c.Node = NodeID(pub(other))
	if _, err := must(SignCompute(nk, &c)).Open(); !errors.Is(err, ErrSignature) {
		t.Fatalf("body naming another node: %v", err)
	}
	// the two statements do not verify as each other: domains differ
	if err := openSet(domainUsage, sc.Body, sc.Sig, [][]byte{sc.Pub}, 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("compute signature verifies under the usage domain: %v", err)
	}
	// a key that is not an ML-DSA-65 key is refused, not parsed
	short := sc
	short.Pub = sc.Pub[:32]
	if _, err := short.Open(); !errors.Is(err, ErrKey) {
		t.Fatalf("short key: %v", err)
	}
}

// The cert-set rules the A-chain's destinations apply: a quorum of distinct
// pinned signers, indices strictly increasing, nothing else in the set.
func TestCertSetRules(t *testing.T) {
	keys := []*mldsa65.PrivateKey{seeded("i0"), seeded("i1"), seeded("i2"), seeded("i3")}
	var pinned [][]byte
	for _, k := range keys {
		pinned = append(pinned, pub(k))
	}
	_, u := sample(seeded("node"))
	sign := func(idx ...int) SignedUsage {
		var by []Signer
		for _, i := range idx {
			by = append(by, Signer{i, keys[i]})
		}
		return must(SignUsage(&u, by...))
	}
	if _, err := sign(0, 2, 3).Open(pinned, 3); err != nil {
		t.Fatalf("three of four: %v", err)
	}
	if _, err := sign(0, 2).Open(pinned, 3); !errors.Is(err, ErrSignature) {
		t.Fatalf("two of three required: %v", err)
	}
	// the signer index names the key: the right signature under another index fails
	one := sign(1)
	binary.BigEndian.PutUint16(one.Sig, 2)
	if _, err := one.Open(pinned, 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("signature under another signer's index: %v", err)
	}
	// indices must strictly increase, in signing and in verifying
	if _, err := SignUsage(&u, Signer{2, keys[2]}, Signer{1, keys[1]}); err == nil {
		t.Fatal("decreasing indices signed")
	}
	if _, err := SignUsage(&u, Signer{1, keys[1]}, Signer{1, keys[1]}); err == nil {
		t.Fatal("repeated index signed")
	}
	dup := sign(1)
	dup.Sig = append(bytes.Clone(dup.Sig), dup.Sig...)
	if _, err := dup.Open(pinned, 2); !errors.Is(err, ErrSignature) {
		t.Fatalf("one signer counted twice: %v", err)
	}
	// an index outside the pinned list, a trailing byte, and an empty set
	out := sign(0)
	binary.BigEndian.PutUint16(out.Sig, 9)
	if _, err := out.Open(pinned, 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("index outside the pinned list: %v", err)
	}
	tail := sign(0)
	tail.Sig = append(tail.Sig, 0)
	if _, err := tail.Open(pinned, 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("trailing byte: %v", err)
	}
	empty := sign(0)
	empty.Sig = nil
	if _, err := empty.Open(pinned, 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("empty set: %v", err)
	}
	// a quorum of zero, a quorum above the list, and a repeated pinned key are bad policy
	for _, q := range []int{0, 5} {
		if _, err := sign(0).Open(pinned, q); !errors.Is(err, ErrKey) {
			t.Fatalf("quorum %d: %v", q, err)
		}
	}
	if _, err := sign(0, 1).Open([][]byte{pinned[0], pinned[0]}, 2); !errors.Is(err, ErrKey) {
		t.Fatalf("repeated pinned key: %v", err)
	}
	if _, err := sign(0).Open([][]byte{pinned[0][:10]}, 1); !errors.Is(err, ErrKey) {
		t.Fatalf("short pinned key: %v", err)
	}
}

// The signed bytes are the cert-set lane's: warp.MLDSASigningBytes over the
// statement's domain-separated digest.
func TestSignsTheWarpLaneBytes(t *testing.T) {
	nk := seeded("node")
	c, _ := sample(nk)
	sc := must(SignCompute(nk, &c))
	var id ids.ID
	copy(id[:], digest(domainCompute, sc.Body))
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(sc.Pub); err != nil {
		t.Fatal(err)
	}
	if !mldsa65.Verify(&pk, warp.MLDSASigningBytes(id), nil, sc.Sig[2:]) {
		t.Fatal("the signature is not over warp.MLDSASigningBytes(digest)")
	}
}

// FIPS 204 ML-DSA-65, deterministic, empty context: the same seed, message and
// answer as Go's crypto/mldsa (go 1.27), checked there, so a signer in either
// stack agrees with this one.
func TestFIPS204KnownAnswer(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	pkb, _ := pk.MarshalBinary()
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte("hanzo-pq-kat/1\nthe message\n"), nil, false, sig); err != nil {
		t.Fatal(err)
	}
	h := func(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
	if got := h(pkb); got != "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9" {
		t.Fatalf("public key digest %s", got)
	}
	if got := h(sig); got != "a7d0af37f4cb69548ce89d4d9fc49372cf144befa3c2b4fefaed2c93521108e8" {
		t.Fatalf("signature digest %s", got)
	}
}

// No classical signature scheme is linked into the attestor. The import paths
// are spelled in pieces so this file does not match its own scan.
func TestNoClassicalSignatures(t *testing.T) {
	banned := []string{"crypto/" + "ed25519", "crypto/" + "rsa", "crypto/" + "elliptic", "golang.org/x/crypto/" + "ed25519"}
	// the chain submission key is the one allowed classical key (submit.go)
	allowedECDSA := map[string]bool{"submit.go": true}
	var bad []string
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, p := range banned {
			if bytes.Contains(src, []byte(`"`+p+`"`)) {
				bad = append(bad, path+" imports "+p)
			}
		}
		if !allowedECDSA[d.Name()] && bytes.Contains(src, []byte(`"crypto/`+`ecdsa"`)) {
			bad = append(bad, path+" imports crypto/ecdsa")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("classical signatures: %v", bad)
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
	sc, su := must(SignCompute(nk, &c)), must(SignUsage(&u, Signer{0, ik}))
	got := map[string]string{
		"node_pub":    hex.EncodeToString(sc.Pub),
		"issuer_pub":  hex.EncodeToString(pub(ik)),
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
	// what a verifier in another language checks: the vectors open under their own keys
	nodePub, _ := hex.DecodeString(want["node_pub"])
	issuerPub, _ := hex.DecodeString(want["issuer_pub"])
	cb, _ := hex.DecodeString(want["compute"])
	cs, _ := hex.DecodeString(want["compute_sig"])
	ub, _ := hex.DecodeString(want["usage"])
	us, _ := hex.DecodeString(want["usage_sig"])
	if _, err := (SignedCompute{Body: cb, Pub: nodePub, Sig: cs}).Open(); err != nil {
		t.Fatalf("compute vector does not open: %v", err)
	}
	if _, err := (SignedUsage{Body: ub, Sig: us}).Open([][]byte{issuerPub}, 1); err != nil {
		t.Fatalf("usage vector does not open: %v", err)
	}
}
