package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func signed(t *testing.T, mut func(*Receipt)) (*Receipt, ed25519.PublicKey) {
	pub, sk, _ := ed25519.GenerateKey(nil)
	r := &Receipt{Version: 1, NodeID: nodeID(pub), PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		Network: "testnet", WorkloadID: "w1", Model: "zen7", InputTokens: 10, OutputTokens: 20, ComputeMs: 300, IssuedAtUnix: 1000, Nonce: "n1"}
	if mut != nil {
		mut(r)
	}
	sum := sha256.Sum256([]byte(r.preimage()))
	r.PayloadSHA256 = hex.EncodeToString(sum[:])
	r.ReceiptID = "rcpt-" + r.PayloadSHA256[:16]
	r.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, []byte(r.PayloadSHA256)))
	return r, pub
}

func TestReceiptVerify(t *testing.T) {
	r, _ := signed(t, nil)
	if err := r.Verify("testnet", 1010, 3600); err != nil {
		t.Fatal(err)
	}
	// validly signed, but not acceptable
	for name, m := range map[string]func(*Receipt){
		"stale":         func(x *Receipt) { x.IssuedAtUnix = 1 },
		"future":        func(x *Receipt) { x.IssuedAtUnix = 9999 },
		"other network": func(x *Receipt) { x.Network = "mainnet" },
	} {
		x, _ := signed(t, m)
		if x.Verify("testnet", 5000, 3600) == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// signed, then altered
	for name, m := range map[string]func(*Receipt){
		"tampered tokens": func(x *Receipt) { x.OutputTokens++ },
		"other node":      func(x *Receipt) { x.NodeID = "node-0000000000000000" },
		"bad signature":   func(x *Receipt) { x.SignatureB64 = base64.StdEncoding.EncodeToString(make([]byte, 64)) },
	} {
		x, _ := signed(t, nil)
		m(x)
		if x.Verify("testnet", 1010, 3600) == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
