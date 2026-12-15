// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// Conformance vectors for the peer post-quantum handshake, produced BY the
// Go node's own handshake code.
//
// The file is `package peer` because the encodings it has to pin —
// transcriptPrefix, canonicalBytes, bindAEADTranscript — are unexported. It
// is not kept in the Go tree: it is injected into `mesh/peer` at build time
// through a go build overlay, so the Go working copy is read and never
// written, and every byte below comes out of handshake.go as it stands.
//
//	cd <the Go node checkout>
//	cat > /tmp/pqvec/overlay.json <<'EOF'
//	{"Replace":{"<checkout>/mesh/peer/handshake_vectors_test.go":"<this file>"}}
//	EOF
//	PQ_VECTORS_OUT=<rust>/tests/vectors/pq_handshake.json \
//	  go test -overlay /tmp/pqvec/overlay.json -run TestWritePQHandshakeVectors ./mesh/peer/
//
// Determinism comes from seeds, not from a fixed RNG: ML-DSA-65 keys are
// derived with NewKeyFromSeed (FIPS 204 ξ), ML-KEM-768/1024 keys with
// NewKeyFromSeed (FIPS 203 d‖z), the encapsulation with EncapsulateTo under an
// explicit m, and every signature in deterministic mode. The same seeds fed to
// any conforming implementation have to produce the same bytes, which is the
// whole point: a reader in another language reproduces these without ever
// touching Go.
package peer

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/mesh/kem"
)

// vectorSide is one peer's half of a handshake: the seeds it was built from,
// the public values those seeds produce, and the two byte strings it signs
// over and puts on the wire.
type vectorSide struct {
	MLDSASeed string `json:"mldsaSeed"`
	MLDSAPub  string `json:"mldsaPub"`
	NodeID    string `json:"nodeId"`
	KEMSeed   string `json:"kemSeed,omitempty"`   // initiator: FIPS 203 d‖z
	KEMPub    string `json:"kemPub,omitempty"`    // initiator
	EncapSeed string `json:"encapSeed,omitempty"` // responder: FIPS 203 m
	KEMCt     string `json:"kemCiphertext,omitempty"`
	Prefix    string `json:"transcriptPrefix"`
	Sig       string `json:"sig"`
	Canonical string `json:"canonical"`
}

// vector is one complete handshake, from seeds to session key.
type vector struct {
	Name            string     `json:"name"`
	ProtocolVersion uint8      `json:"protocolVersion"`
	Profile         uint8      `json:"profile"`
	ChainID         string     `json:"chainId"`
	KEMScheme       uint8      `json:"kemScheme"`
	Channel         string     `json:"channel"`
	Init            vectorSide `json:"init"`
	Resp            vectorSide `json:"resp"`
	FinishSig       string     `json:"finishSig"`
	SharedSecret    string     `json:"sharedSecret"`
	TranscriptHash  string     `json:"transcriptHash"`
	AEADKey         string     `json:"aeadKey"`

	// LegacyContextSig is the initiator's signature over the very same
	// channel-bound transcript prefix under the context string the Rust node
	// used before it spoke this protocol. A conforming verifier refuses it:
	// the context is part of the signed message, so the two are different
	// signatures over what looks like the same bytes.
	LegacyContextSig string `json:"legacyContextSig"`

	// V1ContextSig is the initiator's signature under the retired V1 context
	// ("NODE_PQ_HANDSHAKE_V1/initiator"). A V2 verifier refuses it.
	V1ContextSig string `json:"v1ContextSig"`
}

type vectorFile struct {
	Note             string   `json:"note"`
	Producer         string   `json:"producer"`
	SigContextInit   string   `json:"sigContextInitiator"`
	SigContextResp   string   `json:"sigContextResponder"`
	SigContextFinish string   `json:"sigContextFinish"`
	TLSExporterLabel string   `json:"tlsExporterLabel"`
	LegacyContext    string   `json:"legacyContext"`
	V1ContextInit    string   `json:"v1ContextInitiator"`
	Vectors          []vector `json:"vectors"`
}

// legacySigContext is the context the pre-conformance Rust handshake signed
// its transcript under. Carried here so the Rust test can prove the refusal
// rather than assert it.
const (
	legacySigContext = "lux-validator-link-v1"
	v1SigContextInit = "NODE_PQ_HANDSHAKE_V1/initiator"
)

// fill returns n bytes derived from tag, so a vector's seeds are reproducible
// from the vector's own name and nothing else has to be stored to regenerate
// them.
func fill(tag string, n int) []byte {
	out := make([]byte, n)
	h := kem.HashTranscript([]byte(tag))
	for i := 0; i < n; i++ {
		if i%48 == 0 && i > 0 {
			h = kem.HashTranscript(h[:])
		}
		out[i] = h[i%48]
	}
	return out
}

// kemKeypair derives a scheme-appropriate ML-KEM keypair from seed (d‖z).
func kemKeypair(t *testing.T, scheme kem.KeyExchangeID, seed []byte) (pub, sec []byte) {
	t.Helper()
	switch scheme {
	case kem.KeyExchangeMLKEM768:
		if len(seed) != mlkem768.KeySeedSize {
			t.Fatalf("ML-KEM-768 seed is %d bytes, want %d", len(seed), mlkem768.KeySeedSize)
		}
		pk, sk := mlkem768.NewKeyFromSeed(seed)
		pub = make([]byte, mlkem768.PublicKeySize)
		sec = make([]byte, mlkem768.PrivateKeySize)
		pk.Pack(pub)
		sk.Pack(sec)
	case kem.KeyExchangeMLKEM1024:
		if len(seed) != mlkem1024.KeySeedSize {
			t.Fatalf("ML-KEM-1024 seed is %d bytes, want %d", len(seed), mlkem1024.KeySeedSize)
		}
		pk, sk := mlkem1024.NewKeyFromSeed(seed)
		pub = make([]byte, mlkem1024.PublicKeySize)
		sec = make([]byte, mlkem1024.PrivateKeySize)
		pk.Pack(pub)
		sk.Pack(sec)
	default:
		t.Fatalf("no ML-KEM variant for scheme 0x%02x", uint8(scheme))
	}
	return pub, sec
}

// kemEncapsulate encapsulates to pub under an explicit FIPS 203 m, so the
// ciphertext and shared secret are a function of the vector's seeds.
func kemEncapsulate(t *testing.T, scheme kem.KeyExchangeID, pub, m []byte) (ct, ss []byte) {
	t.Helper()
	switch scheme {
	case kem.KeyExchangeMLKEM768:
		var pk mlkem768.PublicKey
		if err := pk.Unpack(pub); err != nil {
			t.Fatalf("unpack ML-KEM-768 public key: %v", err)
		}
		ct = make([]byte, mlkem768.CiphertextSize)
		ss = make([]byte, mlkem768.SharedKeySize)
		pk.EncapsulateTo(ct, ss, m)
	case kem.KeyExchangeMLKEM1024:
		var pk mlkem1024.PublicKey
		if err := pk.Unpack(pub); err != nil {
			t.Fatalf("unpack ML-KEM-1024 public key: %v", err)
		}
		ct = make([]byte, mlkem1024.CiphertextSize)
		ss = make([]byte, mlkem1024.SharedKeySize)
		pk.EncapsulateTo(ct, ss, m)
	default:
		t.Fatalf("no ML-KEM variant for scheme 0x%02x", uint8(scheme))
	}
	return ct, ss
}

// identityFromSeed derives an ML-DSA-65 identity and the NodeID that key
// answers to, under the node-identity domain (ids.Empty) the running node
// binds — verifyPQIdentityBinding, unchanged.
func identityFromSeed(t *testing.T, seed []byte) *LocalIdentity {
	t.Helper()
	var xi [mldsa65.SeedSize]byte
	copy(xi[:], seed)
	pub, sec := mldsa65.NewKeyFromSeed(&xi)
	nodeID, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, packMLDSAPub(pub))
	if err != nil {
		t.Fatalf("derive NodeID: %v", err)
	}
	return &LocalIdentity{NodeID: nodeID, Public: pub, Secret: sec}
}

// spec is what a vector is generated from.
type spec struct {
	name         string
	profile      ProfileID
	chain        [chainIDSize]byte
	scheme       kem.KeyExchangeID
	emptyChannel bool
}

type cppVectorFile struct {
	Note            string `json:"note"`
	ProtocolVersion uint8  `json:"protocol_version"`
	Channel         string `json:"channel"`
	Chain           string `json:"chain"`
	InitiatorPub    string `json:"initiator_pub"`
	InitiatorID     string `json:"initiator_id"`
	InitiatorSecret string `json:"initiator_secret"`
	ResponderPub    string `json:"responder_pub"`
	ResponderID     string `json:"responder_id"`
	ResponderSecret string `json:"responder_secret"`
	InitFrame       string `json:"init_frame"`
	RespFrame       string `json:"resp_frame"`
	FinishSig       string `json:"finish_sig"`
	SharedSecret    string `json:"shared_secret"`
	AEADKey         string `json:"aead_key"`
}

func TestWritePQHandshakeVectors(t *testing.T) {
	out := os.Getenv("PQ_VECTORS_OUT")
	cppOut := os.Getenv("PQ_CPP_VECTOR_OUT")
	if out == "" && cppOut == "" {
		t.Skip("PQ_VECTORS_OUT and PQ_CPP_VECTOR_OUT are not set; nothing to write")
	}

	var chainZero, chainPrimary, chainOdd [chainIDSize]byte
	copy(chainPrimary[:], fill("chain/primary", chainIDSize))
	for i := range chainOdd {
		chainOdd[i] = byte(i)
	}

	specs := []spec{
		{"mlkem768/strict-pq/chain-zero/a", ProfileStrictPQ, chainZero, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/strict-pq/chain-zero/b", ProfileStrictPQ, chainZero, kem.KeyExchangeMLKEM768, true},
		{"mlkem768/strict-pq/chain-zero/c", ProfileStrictPQ, chainZero, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/strict-pq/chain-zero/d", ProfileStrictPQ, chainZero, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/strict-pq/chain-primary/a", ProfileStrictPQ, chainPrimary, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/strict-pq/chain-primary/b", ProfileStrictPQ, chainPrimary, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/strict-pq/chain-counting/a", ProfileStrictPQ, chainOdd, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/fips/chain-zero/a", ProfileFIPS, chainZero, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/fips/chain-primary/a", ProfileFIPS, chainPrimary, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/permissive/chain-zero/a", ProfilePermissive, chainZero, kem.KeyExchangeMLKEM768, false},
		{"mlkem768/permissive/chain-counting/a", ProfilePermissive, chainOdd, kem.KeyExchangeMLKEM768, false},
		{"mlkem1024/strict-pq/chain-zero/a", ProfileStrictPQ, chainZero, kem.KeyExchangeMLKEM1024, false},
		{"mlkem1024/strict-pq/chain-primary/a", ProfileStrictPQ, chainPrimary, kem.KeyExchangeMLKEM1024, false},
		{"mlkem1024/strict-pq/chain-counting/a", ProfileStrictPQ, chainOdd, kem.KeyExchangeMLKEM1024, false},
		{"mlkem1024/fips/chain-primary/a", ProfileFIPS, chainPrimary, kem.KeyExchangeMLKEM1024, false},
		{"mlkem1024/permissive/chain-zero/a", ProfilePermissive, chainZero, kem.KeyExchangeMLKEM1024, false},
	}

	file := vectorFile{
		Note: "Peer post-quantum handshake V2 (0x02) conformance vectors, emitted by mesh/peer/handshake.go " +
			"through a build overlay. Every hex string is produced by the Go node's own V2 code.",
		Producer:         "github.com/luxfi/node mesh/peer (V2)",
		SigContextInit:   "NODE_PQ_HANDSHAKE_V2/initiator",
		SigContextResp:   "NODE_PQ_HANDSHAKE_V2/responder",
		SigContextFinish: "NODE_PQ_HANDSHAKE_V2/finish",
		TLSExporterLabel: "EXPERIMENTAL lux pq handshake v2",
		LegacyContext:    legacySigContext,
		V1ContextInit:    v1SigContextInit,
	}

	var firstCpp *cppVectorFile
	for i, s := range specs {
		v, cppV := buildVector(t, s)
		file.Vectors = append(file.Vectors, v)
		if i == 0 {
			firstCpp = &cppV
		}
	}

	if out != "" {
		blob, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			t.Fatalf("marshal vectors: %v", err)
		}
		if err := os.WriteFile(out, append(blob, '\n'), 0o644); err != nil {
			t.Fatalf("write %s: %v", out, err)
		}
		t.Logf("wrote %d V2 vectors to %s (%d bytes)", len(file.Vectors), out, len(blob)+1)
	}
	if cppOut != "" && firstCpp != nil {
		blob, err := json.MarshalIndent(firstCpp, "", "  ")
		if err != nil {
			t.Fatalf("marshal cpp vector: %v", err)
		}
		if err := os.WriteFile(cppOut, append(blob, '\n'), 0o644); err != nil {
			t.Fatalf("write %s: %v", cppOut, err)
		}
		t.Logf("wrote C++ V2 vector to %s (%d bytes)", cppOut, len(blob)+1)
	}
}

func buildVector(t *testing.T, s spec) (vector, cppVectorFile) {
	t.Helper()

	var channel []byte
	if !s.emptyChannel {
		channel = fill(s.name+"/tls/channel", 32)
	}

	cfg := &HandshakeConfig{
		Profile:            s.profile,
		ChainID:            s.chain,
		KEMScheme:          s.scheme,
		ForbidClassicalKEM: s.profile.IsStrict(),
		Channel:            channel,
	}

	initLocal := identityFromSeed(t, fill(s.name+"/init/identity", mldsa65.SeedSize))
	respLocal := identityFromSeed(t, fill(s.name+"/resp/identity", mldsa65.SeedSize))

	kemSeedSize := mlkem768.KeySeedSize
	if s.scheme == kem.KeyExchangeMLKEM1024 {
		kemSeedSize = mlkem1024.KeySeedSize
	}
	kemSeed := fill(s.name+"/init/kem", kemSeedSize)
	kemPub, kemSec := kemKeypair(t, s.scheme, kemSeed)

	init := &HandshakeInit{
		ProtocolVersion: pqProtocolVersionV2,
		Profile:         s.profile,
		ChainID:         s.chain,
		KEMScheme:       s.scheme,
		NodeID:          initLocal.NodeID,
		MLDSAPub:        packMLDSAPub(initLocal.Public),
		KEMPub:          kemPub,
	}
	initPrefix := init.transcriptPrefix(roleInitiator)
	initBound := cfg.channelBound(initPrefix)
	initSig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(initLocal.Secret, initBound,
		[]byte("NODE_PQ_HANDSHAKE_V2/initiator"), false, initSig); err != nil {
		t.Fatalf("sign INIT: %v", err)
	}
	init.Sig = initSig

	legacySig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(initLocal.Secret, initBound,
		[]byte(legacySigContext), false, legacySig); err != nil {
		t.Fatalf("sign INIT under the legacy context: %v", err)
	}

	v1Sig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(initLocal.Secret, initBound,
		[]byte(v1SigContextInit), false, v1Sig); err != nil {
		t.Fatalf("sign INIT under the V1 context: %v", err)
	}

	// The real responder has to accept this INIT. Its own reply carries a
	// random ciphertext and is discarded — what is being established is that
	// the initiator half above is what production Go admits.
	if _, _, err := RespondHandshake(cfg, respLocal, init); err != nil {
		t.Fatalf("%s: the production responder refused this INIT: %v", s.name, err)
	}

	encapSeed := fill(s.name+"/resp/encapsulate", 32)
	ct, _ := kemEncapsulate(t, s.scheme, kemPub, encapSeed)

	resp := &HandshakeResp{
		ProtocolVersion: pqProtocolVersionV2,
		Profile:         s.profile,
		ChainID:         s.chain,
		KEMScheme:       s.scheme,
		NodeID:          respLocal.NodeID,
		MLDSAPub:        packMLDSAPub(respLocal.Public),
		KEMCiphertext:   ct,
	}
	respPrefix := resp.transcriptPrefix(init, roleResponder)
	respBound := cfg.channelBound(respPrefix)
	respSig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(respLocal.Secret, respBound,
		[]byte("NODE_PQ_HANDSHAKE_V2/responder"), false, respSig); err != nil {
		t.Fatalf("sign RESP: %v", err)
	}
	resp.Sig = respSig

	// The session key comes out of the production initiator path, not out of
	// a re-derivation written for this file.
	result, err := FinishInitiatorHandshake(cfg, initLocal, init, resp, kemSec)
	if err != nil {
		t.Fatalf("%s: the production initiator refused this RESP: %v", s.name, err)
	}
	if derived, err := verifyPQIdentityBinding(result, nil, ids.EmptyNodeID); err != nil {
		t.Fatalf("%s: identity binding: %v", s.name, err)
	} else if derived != respLocal.NodeID {
		t.Fatalf("%s: identity binding produced %s, want %s", s.name, derived, respLocal.NodeID)
	}

	// Sign and verify the V2 FINISH frame via production Go code.
	finishSig, err := SignFinish(cfg, initLocal, init, resp)
	if err != nil {
		t.Fatalf("%s: SignFinish: %v", s.name, err)
	}
	respResult := &HandshakeResult{
		Local:      respLocal,
		PeerNodeID: initLocal.NodeID,
		PeerMLDSA:  initLocal.Public,
		KEMSession: result.KEMSession,
		AEADKey:    result.AEADKey,
	}
	if err := VerifyFinish(cfg, respResult, init, resp, finishSig); err != nil {
		t.Fatalf("%s: VerifyFinish refused Go's own FINISH: %v", s.name, err)
	}

	// The wire form has to parse back to what was written.
	if _, err := parsePQHandshakeInit(init.canonicalBytes(), s.scheme); err != nil {
		t.Fatalf("%s: INIT does not parse: %v", s.name, err)
	}
	if _, err := parsePQHandshakeResp(resp.canonicalBytes(), s.scheme); err != nil {
		t.Fatalf("%s: RESP does not parse: %v", s.name, err)
	}

	initPrivBytes, err := initLocal.Secret.MarshalBinary()
	if err != nil {
		t.Fatalf("%s: marshal init secret: %v", s.name, err)
	}
	respPrivBytes, err := respLocal.Secret.MarshalBinary()
	if err != nil {
		t.Fatalf("%s: marshal resp secret: %v", s.name, err)
	}

	v := vector{
		Name:            s.name,
		ProtocolVersion: pqProtocolVersionV2,
		Profile:         uint8(s.profile),
		ChainID:         hex.EncodeToString(s.chain[:]),
		KEMScheme:       uint8(s.scheme),
		Channel:         hex.EncodeToString(channel),
		Init: vectorSide{
			MLDSASeed: hex.EncodeToString(fill(s.name+"/init/identity", mldsa65.SeedSize)),
			MLDSAPub:  hex.EncodeToString(init.MLDSAPub),
			NodeID:    hex.EncodeToString(initLocal.NodeID[:]),
			KEMSeed:   hex.EncodeToString(kemSeed),
			KEMPub:    hex.EncodeToString(kemPub),
			Prefix:    hex.EncodeToString(initPrefix),
			Sig:       hex.EncodeToString(initSig),
			Canonical: hex.EncodeToString(init.canonicalBytes()),
		},
		Resp: vectorSide{
			MLDSASeed: hex.EncodeToString(fill(s.name+"/resp/identity", mldsa65.SeedSize)),
			MLDSAPub:  hex.EncodeToString(resp.MLDSAPub),
			NodeID:    hex.EncodeToString(respLocal.NodeID[:]),
			EncapSeed: hex.EncodeToString(encapSeed),
			KEMCt:     hex.EncodeToString(ct),
			Prefix:    hex.EncodeToString(respPrefix),
			Sig:       hex.EncodeToString(respSig),
			Canonical: hex.EncodeToString(resp.canonicalBytes()),
		},
		FinishSig:        hex.EncodeToString(finishSig),
		SharedSecret:     hex.EncodeToString(result.KEMSession.SharedSecret[:]),
		TranscriptHash:   hex.EncodeToString(result.KEMSession.TranscriptHash[:]),
		AEADKey:          hex.EncodeToString(result.AEADKey[:]),
		LegacyContextSig: hex.EncodeToString(legacySig),
		V1ContextSig:     hex.EncodeToString(v1Sig),
	}

	cppV := cppVectorFile{
		Note: "One PQHandshake V2 (0x02) transcript emitted directly by github.com/luxfi/node/mesh/peer " +
			"(RespondHandshake, FinishInitiatorHandshake, SignFinish, VerifyFinish) with 32-byte TLS channel binding. " +
			"Shared byte-for-byte across Go, Rust (lux-rs/node), and C++ (lux-cpp/node).",
		ProtocolVersion: pqProtocolVersionV2,
		Channel:         hex.EncodeToString(channel),
		Chain:           hex.EncodeToString(s.chain[:]),
		InitiatorPub:    hex.EncodeToString(init.MLDSAPub),
		InitiatorID:     hex.EncodeToString(initLocal.NodeID[:]),
		InitiatorSecret: hex.EncodeToString(initPrivBytes),
		ResponderPub:    hex.EncodeToString(resp.MLDSAPub),
		ResponderID:     hex.EncodeToString(respLocal.NodeID[:]),
		ResponderSecret: hex.EncodeToString(respPrivBytes),
		InitFrame:       hex.EncodeToString(init.canonicalBytes()),
		RespFrame:       hex.EncodeToString(resp.canonicalBytes()),
		FinishSig:       hex.EncodeToString(finishSig),
		SharedSecret:    hex.EncodeToString(result.KEMSession.SharedSecret[:]),
		AEADKey:         hex.EncodeToString(result.AEADKey[:]),
	}

	return v, cppV
}
