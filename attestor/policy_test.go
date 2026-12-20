package main

import (
	"bytes"
	"errors"
	"testing"

	"hanzo.ai/attestor/receipt"
)

func TestVerifyAcceptsAMatchedPair(t *testing.T) {
	w := newWorld()
	ev := w.evidence("r1", genesis0+500, nil)
	sc, su := ev.Signed()
	v, err := w.policy.Verify(sc, su, genesis0+600)
	if err != nil {
		t.Fatal(err)
	}
	if v.Epoch != 0 || v.Provider != w.provider || v.User != [20]byte{0x11} || v.InputTokens != 100 || v.PaidMicroUSD != 1_000_000 {
		t.Fatalf("%+v", v)
	}
	if v.Claim != ClaimOf(v.Node, v.Workload) {
		t.Fatal("claim id")
	}
}

func TestVerifyRefusals(t *testing.T) {
	at := uint64(genesis0 + 500)
	cases := []struct {
		name   string
		reason string
		mut    func(*receipt.Compute, *receipt.Usage)
		tamper func(*Evidence)
		now    uint64
	}{
		{name: "tokens the node did not measure", reason: ReasonMismatch, mut: func(c *receipt.Compute, u *receipt.Usage) { u.OutputTokens++ }},
		{name: "another workload", reason: ReasonMismatch, mut: func(c *receipt.Compute, u *receipt.Usage) { u.Workload[0] ^= 1 }},
		{name: "another model", reason: ReasonMismatch, mut: func(c *receipt.Compute, u *receipt.Usage) { u.Model[0] ^= 1 }},
		{name: "another network", reason: ReasonNetwork, mut: func(c *receipt.Compute, u *receipt.Usage) { c.Network, u.Network = 36962, 36962 }},
		{name: "a provider the operator did not register", reason: ReasonOperator, mut: func(c *receipt.Compute, u *receipt.Usage) { u.Provider = [20]byte{0x99} }},
		{name: "no compute", reason: ReasonNoWork, mut: func(c *receipt.Compute, u *receipt.Usage) { c.ComputeMs = 0 }},
		{name: "nothing paid", reason: ReasonNoWork, mut: func(c *receipt.Compute, u *receipt.Usage) { u.PaidMicroUSD = 0 }},
		{name: "no model", reason: ReasonModel, mut: func(c *receipt.Compute, u *receipt.Usage) { c.Model, u.Model = receipt.ID{}, receipt.ID{} }},
		{name: "an epoch that is not the work's", reason: ReasonMismatch, mut: func(c *receipt.Compute, u *receipt.Usage) { c.Epoch = 7 }},
		{name: "an epoch both name wrongly", reason: ReasonEpoch, mut: func(c *receipt.Compute, u *receipt.Usage) { c.Epoch, u.Epoch = 7, 7 }},
		{name: "time before genesis", reason: ReasonEpoch, mut: func(c *receipt.Compute, u *receipt.Usage) { c.IssuedAt, u.IssuedAt = 5, 5 }},
		{name: "stale", reason: ReasonStale, now: at + 8*dayLen},
		{name: "future", reason: ReasonFuture, now: at - 1000},
		{name: "a flipped body bit", reason: ReasonSignature, tamper: func(e *Evidence) { e.Compute = bytes.Clone(e.Compute); e.Compute[60] ^= 1 }},
		{name: "a forged usage", reason: ReasonSignature, tamper: func(e *Evidence) { e.UsageSig = make(Hex, receipt.EntrySize) }},
		{name: "a signature set that is not whole entries", reason: ReasonSignature, tamper: func(e *Evidence) { e.UsageSig = make(Hex, 64) }},
		{name: "a node key that is not ML-DSA-65", reason: ReasonSignature, tamper: func(e *Evidence) { e.Pub = make(Hex, 32) }},
		{name: "a node key swapped for another", reason: ReasonSignature, tamper: func(e *Evidence) { e.Pub = Hex(pubOf(key("someone else"))) }},
		{name: "a truncated body", reason: ReasonMalformed, tamper: func(e *Evidence) { e.Usage = e.Usage[:10] }},
	}
	for _, c := range cases {
		w := newWorld()
		ev := w.evidence("r", at, c.mut)
		if c.tamper != nil {
			c.tamper(&ev)
		}
		now := c.now
		if now == 0 {
			now = at + 10
		}
		sc, su := ev.Signed()
		_, err := w.policy.Verify(sc, su, now)
		var rj *Reject
		if !errors.As(err, &rj) || rj.Reason != c.reason {
			t.Errorf("%s: want %s, got %v", c.name, c.reason, err)
		}
	}
}

func TestOnlyTheRegisteredNodeAndTheTrustedIssuerCount(t *testing.T) {
	w := newWorld()
	// a node nobody registered, signing a perfectly consistent pair
	stranger := newWorld()
	stranger.node = key("stranger")
	stranger.policy = w.policy
	ev := stranger.evidence("r", genesis0+5, nil)
	sc, su := ev.Signed()
	if _, err := w.policy.Verify(sc, su, genesis0+10); Reason(err) != ReasonOperator {
		t.Fatalf("unregistered node: %v", err)
	}
	// a usage statement signed by someone other than the pinned issuer
	rogue := newWorld()
	rogue.issuer = key("rogue")
	ev = rogue.evidence("r", genesis0+5, nil)
	sc, su = ev.Signed()
	if _, err := w.policy.Verify(sc, su, genesis0+10); Reason(err) != ReasonSignature {
		t.Fatalf("rogue issuer: %v", err)
	}
}

// With two pinned issuers and a quorum of two, one issuer's signature is not a
// usage statement, and both together are.
func TestUsageNeedsTheIssuerQuorum(t *testing.T) {
	w := newWorld()
	second := key("issuer2")
	w.policy.Issuers = [][]byte{pubOf(w.issuer), pubOf(second)}
	w.policy.Quorum = 2
	sc, su := w.evidence("r", genesis0+5, nil).Signed()
	if _, err := w.policy.Verify(sc, su, genesis0+10); Reason(err) != ReasonSignature {
		t.Fatalf("one issuer of two: %v", err)
	}
	u, err := receipt.UnmarshalUsage(su.Body)
	if err != nil {
		t.Fatal(err)
	}
	both, err := receipt.SignUsage(&u, receipt.Signer{Index: 0, Key: w.issuer}, receipt.Signer{Index: 1, Key: second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.policy.Verify(sc, both, genesis0+10); err != nil {
		t.Fatalf("both issuers: %v", err)
	}
}
