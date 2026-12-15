// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/common/hexutil"
	"github.com/luxfi/geth/core/tracing"
	ethtypes "github.com/luxfi/geth/core/types"
	"github.com/luxfi/precompile/ai"
	"github.com/luxfi/precompile/contract"
	"github.com/luxfi/precompile/poai"
	"github.com/luxfi/precompile/precompileconfig"
)

const testModelHash = "a3f5c8d9e1b204765890abcdef1234567890abcdef1234567890abcdef123456"

func newTestMLDSANode(t *testing.T, reg *NodeRegistry, active bool) (*mldsa65.PublicKey, *mldsa65.PrivateKey, string) {
	t.Helper()
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ml-dsa-65 key: %v", err)
	}
	pubBytes, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	nid := nodeID(pubBytes)
	if reg != nil {
		if err := reg.Register(NodeIdentity{
			NodeID:       nid,
			PublicKeyB64: base64.StdEncoding.EncodeToString(pubBytes),
			SigAlg:       SigAlgMLDSA65,
			Active:       active,
		}); err != nil {
			t.Fatalf("register node: %v", err)
		}
	}
	return pk, sk, nid
}

func makeSignedV2Receipt(t *testing.T, pk *mldsa65.PublicKey, sk *mldsa65.PrivateKey, workloadID, nonce string, epoch uint32, issuedAt int64) Receipt {
	t.Helper()
	r := Receipt{
		Network:      "devnet",
		WorkloadID:   workloadID,
		Model:        "zen-7b",
		ModelHash:    testModelHash,
		InputTokens:  512,
		OutputTokens: 256,
		ComputeMs:    1420,
		Epoch:        epoch,
		IssuedAtUnix: issuedAt,
		Nonce:        nonce,
	}
	if err := SignReceiptV2(sk, pk, &r); err != nil {
		t.Fatalf("SignReceiptV2: %v", err)
	}
	return r
}

func TestReceiptV2MLDSA65RoundTrip(t *testing.T) {
	nodes := NewNodeRegistry()
	models := NewModelRegistry()
	if err := models.Approve("zen-7b", testModelHash); err != nil {
		t.Fatal(err)
	}
	pk, sk, nid := newTestMLDSANode(t, nodes, true)
	r := makeSignedV2Receipt(t, pk, sk, "wk-001", "nonce-001", 0, 1500)

	if r.Version != ReceiptVersionV2 || r.SigAlg != SigAlgMLDSA65 {
		t.Fatalf("unexpected header: v=%d alg=%q", r.Version, r.SigAlg)
	}
	if r.NodeID != nid {
		t.Fatalf("node_id mismatch: got %s want %s", r.NodeID, nid)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(r.SignatureB64)
	if err != nil || len(sigBytes) != mldsa65.SignatureSize {
		t.Fatalf("expected %d-byte ML-DSA-65 signature, got %d (%v)", mldsa65.SignatureSize, len(sigBytes), err)
	}

	ep := uint32(0)
	opts := VerifyOptions{Nodes: nodes, Models: models, ExpectedEpoch: &ep, AllowLegacyV1: false}
	if err := r.VerifyStrict("devnet", 1600, 3600, opts); err != nil {
		t.Fatalf("valid v2 receipt rejected: %v", err)
	}
}

func TestReceiptV2TamperedRejections(t *testing.T) {
	nodes := NewNodeRegistry()
	models := NewModelRegistry()
	_ = models.Approve("zen-7b", testModelHash)
	pk, sk, _ := newTestMLDSANode(t, nodes, true)
	ep := uint32(0)
	opts := VerifyOptions{Nodes: nodes, Models: models, ExpectedEpoch: &ep, AllowLegacyV1: false}

	cases := map[string]struct {
		mut  func(*Receipt)
		want error
	}{
		"tampered output tokens": {
			mut:  func(r *Receipt) { r.OutputTokens++ },
			want: ErrTampered,
		},
		"tampered input tokens": {
			mut:  func(r *Receipt) { r.InputTokens += 10 },
			want: ErrTampered,
		},
		"tampered compute_ms": {
			mut:  func(r *Receipt) { r.ComputeMs += 500 },
			want: ErrTampered,
		},
		"tampered workload_id": {
			mut:  func(r *Receipt) { r.WorkloadID = "wk-evil" },
			want: ErrTampered,
		},
		"tampered epoch": {
			mut:  func(r *Receipt) { r.Epoch = 9 },
			want: ErrTampered,
		},
		"tampered model_hash": {
			mut:  func(r *Receipt) { r.ModelHash = strings.Repeat("ff", 32) },
			want: ErrModelHashMismatch,
		},
		"tampered receipt_id": {
			mut:  func(r *Receipt) { r.ReceiptID = "rcpt-0000000000000000" },
			want: ErrTampered,
		},
		"bit-flipped ml-dsa-65 signature": {
			mut: func(r *Receipt) {
				b, _ := base64.StdEncoding.DecodeString(r.SignatureB64)
				b[42] ^= 0x01
				r.SignatureB64 = base64.StdEncoding.EncodeToString(b)
			},
			want: ErrInvalidSignature,
		},
		"truncated signature": {
			mut:  func(r *Receipt) { r.SignatureB64 = base64.StdEncoding.EncodeToString(make([]byte, 64)) },
			want: ErrInvalidSignature,
		},
		"algorithm downgrade on v2": {
			mut:  func(r *Receipt) { r.SigAlg = SigAlgEd25519 },
			want: ErrBadSchema,
		},
		"wrong network": {
			mut:  func(r *Receipt) { r.Network = "mainnet" },
			want: ErrWrongNetwork,
		},
		"zero compute_ms": {
			mut:  func(r *Receipt) { r.ComputeMs = 0 },
			want: ErrBadSchema,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := makeSignedV2Receipt(t, pk, sk, "wk-tamper", "nonce-tamper", 0, 1500)
			tc.mut(&r)
			err := r.VerifyStrict("devnet", 1600, 3600, opts)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: got err=%v, want %v", name, err, tc.want)
			}
		})
	}

	// Validly signed v2 receipt with wrong epoch vs ExpectedEpoch.
	rWrongEpoch := makeSignedV2Receipt(t, pk, sk, "wk-ep", "nonce-ep", 2, 1500)
	if err := rWrongEpoch.VerifyStrict("devnet", 1600, 3600, opts); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch, got %v", err)
	}

	// Legacy v1 receipt rejected when AllowLegacyV1 is false.
	v1, _ := signed(t, func(r *Receipt) { r.Network = "devnet" })
	if err := v1.VerifyStrict("devnet", 1010, 3600, opts); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion for legacy v1, got %v", err)
	}
}

func TestUnauthorizedNodeIdentityAndModelRejections(t *testing.T) {
	nodes := NewNodeRegistry()
	models := NewModelRegistry()
	_ = models.Approve("zen-7b", testModelHash)
	ep := uint32(0)
	opts := VerifyOptions{Nodes: nodes, Models: models, ExpectedEpoch: &ep, AllowLegacyV1: false}

	// 1. Unknown node (valid ML-DSA-65 signature, never registered).
	unkPK, unkSK, _ := newTestMLDSANode(t, nil, false)
	rUnk := makeSignedV2Receipt(t, unkPK, unkSK, "wk-unk", "n-unk", 0, 1500)
	if err := rUnk.VerifyStrict("devnet", 1600, 3600, opts); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown node: got %v, want ErrUnknownNode", err)
	}

	// 2. Revoked node.
	revPK, revSK, revID := newTestMLDSANode(t, nodes, true)
	nodes.Revoke(revID)
	rRev := makeSignedV2Receipt(t, revPK, revSK, "wk-rev", "n-rev", 0, 1500)
	if err := rRev.VerifyStrict("devnet", 1600, 3600, opts); !errors.Is(err, ErrRevokedNode) {
		t.Fatalf("revoked node: got %v, want ErrRevokedNode", err)
	}

	// 3. Registered node ID with different key in registry (key rotation/impersonation).
	goodPK, goodSK, goodID := newTestMLDSANode(t, nodes, true)
	otherPK, _, _ := newTestMLDSANode(t, nil, false)
	otherBytes, _ := otherPK.MarshalBinary()
	_ = nodes.Register(NodeIdentity{
		NodeID:       goodID,
		PublicKeyB64: base64.StdEncoding.EncodeToString(otherBytes),
		SigAlg:       SigAlgMLDSA65,
		Active:       true,
	})
	rMismatch := makeSignedV2Receipt(t, goodPK, goodSK, "wk-mm", "n-mm", 0, 1500)
	if err := rMismatch.VerifyStrict("devnet", 1600, 3600, opts); !errors.Is(err, ErrNodeKeyMismatch) {
		t.Fatalf("key mismatch: got %v, want ErrNodeKeyMismatch", err)
	}

	// 4. Unapproved model name.
	authPK, authSK, _ := newTestMLDSANode(t, nodes, true)
	rBadModel := Receipt{
		Network:      "devnet",
		WorkloadID:   "wk-badmodel",
		Model:        "unapproved-model",
		ModelHash:    testModelHash,
		InputTokens:  100,
		OutputTokens: 50,
		ComputeMs:    200,
		Epoch:        0,
		IssuedAtUnix: 1500,
		Nonce:        "n-badmodel",
	}
	if err := SignReceiptV2(authSK, authPK, &rBadModel); err != nil {
		t.Fatal(err)
	}
	if err := rBadModel.VerifyStrict("devnet", 1600, 3600, opts); !errors.Is(err, ErrUnapprovedModel) {
		t.Fatalf("unapproved model: got %v, want ErrUnapprovedModel", err)
	}
}

func TestDuplicateReceiptAndWorkloadReplayRejected(t *testing.T) {
	nodes := NewNodeRegistry()
	models := NewModelRegistry()
	_ = models.Approve("zen-7b", testModelHash)
	pk, sk, _ := newTestMLDSANode(t, nodes, true)

	p := poai.Default(1_000)
	o11y := NewLocalO11yStore("", nil)
	svc := &Service{
		Network:  "devnet",
		ChainID:  36964,
		Ledger:   NewLedger(p, 1),
		Rate:     uint256.NewInt(100_000_000_000_000),
		done:     map[string]bool{},
		Nodes:    nodes,
		Models:   models,
		O11y:     o11y,
		StrictV2: true,
	}

	user := "0x" + strings.Repeat("11", 20)
	prov := "0x" + strings.Repeat("22", 20)

	r1 := makeSignedV2Receipt(t, pk, sk, "wk-dup", "nonce-dup", 0, 1500)
	if _, err := svc.Accept(WorkIn{Receipt: r1, User: user, Provider: prov, Requests: 1, PaidMicroUSD: 20_000}, 1600); err != nil {
		t.Fatalf("first valid receipt failed: %v", err)
	}

	// Exact duplicate receipt must be rejected.
	if _, err := svc.Accept(WorkIn{Receipt: r1, User: user, Provider: prov, Requests: 1, PaidMicroUSD: 20_000}, 1605); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("exact duplicate: got %v, want ErrDuplicate", err)
	}

	// Re-signed receipt reusing the same (node_id, workload_id, nonce) with altered tokens must ALSO be rejected!
	r1Mut := Receipt{
		Network:      "devnet",
		WorkloadID:   "wk-dup",
		Model:        "zen-7b",
		ModelHash:    testModelHash,
		InputTokens:  999,
		OutputTokens: 999,
		ComputeMs:    9999,
		Epoch:        0,
		IssuedAtUnix: 1505,
		Nonce:        "nonce-dup",
	}
	if err := SignReceiptV2(sk, pk, &r1Mut); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Accept(WorkIn{Receipt: r1Mut, User: user, Provider: prov, Requests: 1, PaidMicroUSD: 20_000}, 1610); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("workload+nonce replay with fresh signature: got %v, want ErrDuplicate", err)
	}

	stats := o11y.Stats()
	if stats.ReceiptsIngested != 3 || stats.ReceiptsVerified != 1 || stats.ReceiptsRejected != 2 {
		t.Fatalf("unexpected o11y stats: %+v", stats)
	}
}

func TestMerkleTreeRFC6962AndTamperRejection(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4, 5, 7} {
		leaves := make([][32]byte, n)
		for i := range leaves {
			var cid [32]byte
			cid[0] = byte(i + 1)
			leaves[i] = ReceiptLeaf(cid, strings.Repeat("aa", 32), testModelHash, uint64(100+i), uint64(50+i), uint64(300+i), uint256.NewInt(1000))
		}
		tree := BuildMerkleTree(leaves)
		for i := 0; i < n; i++ {
			var cid [32]byte
			cid[0] = byte(i + 1)
			proof, err := tree.Proof(0, cid, i)
			if err != nil {
				t.Fatalf("n=%d i=%d proof err: %v", n, i, err)
			}
			if !VerifyMerkleProof(proof) {
				t.Fatalf("n=%d i=%d valid proof failed verification", n, i)
			}

			// Tampered leaf must fail.
			badLeaf := proof
			badLeaf.Leaf = "0x" + strings.Repeat("00", 32)
			if VerifyMerkleProof(badLeaf) {
				t.Fatalf("n=%d i=%d accepted tampered leaf", n, i)
			}

			// Tampered root must fail.
			badRoot := proof
			badRoot.Root = "0x" + strings.Repeat("ff", 32)
			if VerifyMerkleProof(badRoot) {
				t.Fatalf("n=%d i=%d accepted tampered root", n, i)
			}

			// Tampered sibling must fail when steps exist.
			if len(proof.Steps) > 0 {
				badSib := proof
				badSib.Steps = append([]MerkleProofStep(nil), proof.Steps...)
				badSib.Steps[0].Hash = "0x" + strings.Repeat("ee", 32)
				if VerifyMerkleProof(badSib) {
					t.Fatalf("n=%d i=%d accepted tampered sibling", n, i)
				}
			}
		}
	}
}

// ---- Deterministic local EVM harness running the REAL luxfi/precompile/ai ----

type memEVMDB struct {
	mu   sync.Mutex
	acct map[common.Address]bool
	st   map[common.Address]map[common.Hash]common.Hash
	bal  map[common.Address]*uint256.Int
	logs []*ethtypes.Log
	snap []memEVMSnap
}

type memEVMSnap struct {
	acct map[common.Address]bool
	st   map[common.Address]map[common.Hash]common.Hash
	bal  map[common.Address]*uint256.Int
	logs int
}

func newMemEVMDB() *memEVMDB {
	return &memEVMDB{
		acct: map[common.Address]bool{},
		st:   map[common.Address]map[common.Hash]common.Hash{},
		bal:  map[common.Address]*uint256.Int{},
	}
}

func (d *memEVMDB) GetState(a common.Address, k common.Hash) common.Hash { return d.st[a][k] }
func (d *memEVMDB) SetState(a common.Address, k, v common.Hash) common.Hash {
	if d.st[a] == nil {
		d.st[a] = map[common.Hash]common.Hash{}
	}
	old := d.st[a][k]
	d.st[a][k] = v
	return old
}
func (d *memEVMDB) SetNonce(common.Address, uint64, tracing.NonceChangeReason) {}
func (d *memEVMDB) GetNonce(common.Address) uint64                             { return 0 }
func (d *memEVMDB) GetBalance(a common.Address) *uint256.Int {
	if b := d.bal[a]; b != nil {
		return new(uint256.Int).Set(b)
	}
	return new(uint256.Int)
}
func (d *memEVMDB) AddBalance(a common.Address, v *uint256.Int, _ tracing.BalanceChangeReason) uint256.Int {
	b := d.GetBalance(a)
	d.bal[a] = new(uint256.Int).Add(b, v)
	return *b
}
func (d *memEVMDB) SubBalance(a common.Address, v *uint256.Int, _ tracing.BalanceChangeReason) uint256.Int {
	b := d.GetBalance(a)
	d.bal[a] = new(uint256.Int).Sub(b, v)
	return *b
}
func (d *memEVMDB) GetBalanceMultiCoin(common.Address, common.Hash) *big.Int  { return new(big.Int) }
func (d *memEVMDB) AddBalanceMultiCoin(common.Address, common.Hash, *big.Int) {}
func (d *memEVMDB) SubBalanceMultiCoin(common.Address, common.Hash, *big.Int) {}
func (d *memEVMDB) CreateAccount(a common.Address) {
	d.acct[a] = true
	delete(d.st, a)
}
func (d *memEVMDB) Exist(a common.Address) bool { return d.acct[a] }
func (d *memEVMDB) AddLog(l *ethtypes.Log)      { d.logs = append(d.logs, l) }
func (d *memEVMDB) Logs() []*ethtypes.Log       { return d.logs }
func (d *memEVMDB) GetPredicateStorageSlots(common.Address, int) ([]byte, bool) {
	return nil, false
}
func (d *memEVMDB) TxHash() common.Hash { return common.Hash{} }
func (d *memEVMDB) Snapshot() int {
	s := memEVMSnap{
		acct: map[common.Address]bool{},
		st:   map[common.Address]map[common.Hash]common.Hash{},
		bal:  map[common.Address]*uint256.Int{},
		logs: len(d.logs),
	}
	for a, m := range d.st {
		s.st[a] = map[common.Hash]common.Hash{}
		for k, v := range m {
			s.st[a][k] = v
		}
	}
	for a, b := range d.bal {
		s.bal[a] = new(uint256.Int).Set(b)
	}
	for a := range d.acct {
		s.acct[a] = true
	}
	d.snap = append(d.snap, s)
	return len(d.snap) - 1
}
func (d *memEVMDB) RevertToSnapshot(i int) {
	s := d.snap[i]
	d.st, d.bal, d.acct, d.logs = s.st, s.bal, s.acct, d.logs[:s.logs]
	d.snap = d.snap[:i]
}

type harnessBlockCtx struct {
	num uint64
	ts  uint64
}

func (b harnessBlockCtx) Number() *big.Int                                       { return new(big.Int).SetUint64(b.num) }
func (b harnessBlockCtx) Timestamp() uint64                                      { return b.ts }
func (b harnessBlockCtx) GetPredicateResults(common.Hash, common.Address) []byte { return nil }

type harnessChainCfg struct{}

func (*harnessChainCfg) GetFeeConfig() any                                           { return nil }
func (*harnessChainCfg) AllowedFeeRecipients() bool                                  { return false }
func (*harnessChainCfg) IsDUpgrade(uint64) bool                                      { return true }
func (*harnessChainCfg) IsDurango(uint64) bool                                       { return true }
func (*harnessChainCfg) IsEtna(uint64) bool                                          { return true }
func (*harnessChainCfg) GetActivePrecompileConfig(common.Address) precompileconfig.Config {
	return nil
}

type harnessPrecompileEnv struct{}

func (*harnessPrecompileEnv) ReadOnly() bool { return false }

type harnessAccessibleState struct {
	db  *memEVMDB
	num uint64
	ts  uint64
}

func (s *harnessAccessibleState) GetStateDB() contract.StateDB                 { return s.db }
func (s *harnessAccessibleState) GetBlockContext() contract.BlockContext       { return harnessBlockCtx{s.num, s.ts} }
func (s *harnessAccessibleState) GetConsensusContext() context.Context         { return context.Background() }
func (s *harnessAccessibleState) GetChainConfig() precompileconfig.ChainConfig { return &harnessChainCfg{} }
func (s *harnessAccessibleState) GetPrecompileEnv() contract.PrecompileEnvironment {
	return &harnessPrecompileEnv{}
}

// localDevnetHarness runs the REAL github.com/luxfi/precompile/ai precompile
// behind a hanzod-compatible JSON-RPC endpoint (/v1/chain/hanzo/rpc).
type localDevnetHarness struct {
	mu       sync.Mutex
	chainID  uint64
	db       *memEVMDB
	now      uint64
	blockNum uint64
	nonces   map[common.Address]uint64
	receipts map[common.Hash]map[string]any
	txCount  atomic.Int32
	reverts  atomic.Int32
	srv      *httptest.Server
}

func newLocalDevnetHarness(t *testing.T, chainID uint64, networkID uint32, aChain [32]byte, genesisStart uint64) (*localDevnetHarness, *Set) {
	t.Helper()
	var (
		pubs []string
		keys []*mldsa65.PrivateKey
	)
	for range 4 {
		pk, sk, err := mldsa65.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("mldsa65 gen: %v", err)
		}
		b, _ := pk.MarshalBinary()
		pubs = append(pubs, "0x"+hex.EncodeToString(b))
		keys = append(keys, sk)
	}

	ts := uint64(0)
	cfg := &ai.Config{
		Upgrade:      precompileconfig.Upgrade{BlockTimestamp: &ts},
		ChainID:      chainID,
		NetworkID:    networkID,
		AChainID:     "0x" + hex.EncodeToString(aChain[:]),
		Generation:   1,
		Attesters:    pubs,
		Threshold:    3,
		Asset:        ai.AssetNative,
		GenesisStart: genesisStart,
	}
	if err := cfg.Verify(&harnessChainCfg{}); err != nil {
		t.Fatalf("ai.Config.Verify: %v", err)
	}

	db := newMemEVMDB()
	if err := ai.Module.Configurator.Configure(&harnessChainCfg{}, cfg, db, harnessBlockCtx{0, 0}); err != nil {
		t.Fatalf("ai.Module.Configurator.Configure: %v", err)
	}

	set := &Set{NetworkID: networkID, AChain: aChain, Generation: 1, Keys: keys}
	h := &localDevnetHarness{
		chainID:  chainID,
		db:       db,
		now:      genesisStart + 100,
		blockNum: 1,
		nonces:   map[common.Address]uint64{},
		receipts: map[common.Hash]map[string]any{},
	}

	// Apply GenesisEmissionAnchor (generation 1, seqFloor 1, zero replay epochs)
	// with a real 3-of-4 ML-DSA-65 Warp envelope — exact devnet activation flow.
	anchor := poai.AnchorAttestation{
		ChainID:      chainID,
		Generation:   1,
		AnchorDigest: [32]byte{0x42},
		SeqFloor:     1,
		Era:          0,
		ReplayEpochs: 0,
	}
	anchorEnv, err := set.Envelope(anchor.Marshal(), []int{0, 1, 2})
	if err != nil {
		t.Fatalf("sign anchor envelope: %v", err)
	}
	if _, err := h.execPrecompile(common.Address{0xaa}, calldata(selApplyAnchor, anchorEnv)); err != nil {
		t.Fatalf("applyAnchor failed: %v", err)
	}

	h.srv = httptest.NewServer(http.HandlerFunc(h.handleRPC))
	return h, set
}

func (h *localDevnetHarness) Close() { h.srv.Close() }

func (h *localDevnetHarness) SetTimestamp(ts uint64) {
	h.mu.Lock()
	h.now = ts
	h.mu.Unlock()
}

func (h *localDevnetHarness) execPrecompile(caller common.Address, input []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := &harnessAccessibleState{db: h.db, num: h.blockNum, ts: h.now}
	snap := h.db.Snapshot()
	out, _, err := ai.Module.Contract.Run(st, caller, ai.ContractAddress, input, 10_000_000, false)
	if err != nil {
		h.db.RevertToSnapshot(snap)
		return nil, err
	}
	return out, nil
}

func (h *localDevnetHarness) isClaimedOnChain(claimID [32]byte) bool {
	in := binary.BigEndian.AppendUint32(nil, ai.SelectorClaimed)
	in = append(in, claimID[:]...)
	h.mu.Lock()
	defer h.mu.Unlock()
	st := &harnessAccessibleState{db: h.db, num: h.blockNum, ts: h.now}
	out, _, err := ai.Module.Contract.Run(st, common.Address{}, ai.ContractAddress, in, 1_000_000, true)
	if err != nil || len(out) != 32 {
		return false
	}
	return out[31] == 1
}

func (h *localDevnetHarness) handleRPC(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID     any               `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&q)
	var res any
	switch q.Method {
	case "eth_getBlockByNumber":
		h.mu.Lock()
		ts := h.now
		h.mu.Unlock()
		res = map[string]any{
			"timestamp":     "0x" + big.NewInt(int64(ts)).Text(16),
			"baseFeePerGas": "0x3b9aca00",
		}
	case "eth_getTransactionCount":
		var addrHex string
		_ = json.Unmarshal(q.Params[0], &addrHex)
		h.mu.Lock()
		n := h.nonces[common.HexToAddress(addrHex)]
		h.mu.Unlock()
		res = "0x" + big.NewInt(int64(n)).Text(16)
	case "eth_sendRawTransaction":
		var rawHex string
		_ = json.Unmarshal(q.Params[0], &rawHex)
		rawBytes, err := hexutil.Decode(rawHex)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32000, "message": err.Error()}})
			return
		}
		var tx ethtypes.Transaction
		if err := tx.UnmarshalBinary(rawBytes); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32000, "message": err.Error()}})
			return
		}
		signer := ethtypes.LatestSignerForChainID(new(big.Int).SetUint64(h.chainID))
		from, err := ethtypes.Sender(signer, &tx)
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32000, "message": err.Error()}})
			return
		}
		h.txCount.Add(1)
		status := "0x1"
		if _, err := h.execPrecompile(from, tx.Data()); err != nil {
			status = "0x0"
			h.reverts.Add(1)
		}
		h.mu.Lock()
		h.nonces[from]++
		h.blockNum++
		bn := h.blockNum
		h.receipts[tx.Hash()] = map[string]any{
			"status":            status,
			"transactionHash":   tx.Hash().Hex(),
			"blockNumber":       "0x" + big.NewInt(int64(bn)).Text(16),
			"blockHash":         "0x" + strings.Repeat("cd", 32),
			"transactionIndex":  "0x0",
			"gasUsed":           "0x5208",
			"cumulativeGasUsed": "0x5208",
			"logs":              []any{},
			"logsBloom":         "0x" + strings.Repeat("00", 256),
			"type":              "0x2",
		}
		h.mu.Unlock()
		res = tx.Hash().Hex()
	case "eth_getTransactionReceipt":
		var hashHex string
		_ = json.Unmarshal(q.Params[0], &hashHex)
		h.mu.Lock()
		rc := h.receipts[common.HexToHash(hashHex)]
		h.mu.Unlock()
		res = rc
	}
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": res})
}

func TestEndToEndO11yToOnChainPrecompileSettlement(t *testing.T) {
	const (
		devnetChainID = uint64(36964)
		devnetNetID   = uint32(36964)
		genesisStart  = uint64(1_000)
	)
	var aChain [32]byte
	aChain[0] = 0xAA

	// 1. Boot deterministic local devnet harness executing the REAL PoAI precompile.
	harness, set := newLocalDevnetHarness(t, devnetChainID, devnetNetID, aChain, genesisStart)
	defer harness.Close()

	// 2. Boot mock remote O11y / Datastore HTTP ingest receiver to verify row export.
	var (
		o11yMu     sync.Mutex
		o11yTables = map[string]int{}
	)
	o11yRemote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Table string          `json:"table"`
			Row   json.RawMessage `json:"row"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		o11yMu.Lock()
		o11yTables[body.Table]++
		o11yMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer o11yRemote.Close()

	// 3. Configure NodeRegistry, ModelRegistry, O11yStore, and Attestor Service.
	nodes := NewNodeRegistry()
	models := NewModelRegistry()
	if err := models.Approve("zen-7b", testModelHash); err != nil {
		t.Fatal(err)
	}
	pk1, sk1, _ := newTestMLDSANode(t, nodes, true)
	pk2, sk2, _ := newTestMLDSANode(t, nodes, true)
	unkPK, unkSK, _ := newTestMLDSANode(t, nil, false)

	tmpDir := t.TempDir()
	o11yStore := NewLocalO11yStore(
		filepath.Join(tmpDir, "o11y.jsonl"),
		&DatastoreSink{Endpoint: o11yRemote.URL},
	)

	submitKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	chain := &Chain{URLs: []string{harness.srv.URL}}
	p := poai.Default(genesisStart)
	svc := &Service{
		Network:  "devnet",
		ChainID:  devnetChainID,
		Set:      set,
		Signers:  []int{0, 1, 2},
		Ledger:   NewLedger(p, 1),
		Chain:    chain,
		Sub:      &Submitter{Chain: chain, Key: submitKey, ChainID: new(big.Int).SetUint64(devnetChainID)},
		Rate:     uint256.NewInt(100_000_000_000_000), // 10_000 micro-USD = 1 AI
		Journal:  filepath.Join(tmpDir, "journal.jsonl"),
		Nodes:    nodes,
		Models:   models,
		O11y:     o11yStore,
		StrictV2: true,
	}

	userAddr := common.HexToAddress("0x1111111111111111111111111111111111111111")
	prov1Addr := common.HexToAddress("0x2222222222222222222222222222222222222222")
	prov2Addr := common.HexToAddress("0x3333333333333333333333333333333333333333")

	// 4. Submit 3 valid ML-DSA-65 receipts in epoch 0 (with Fee >= Gross: 20_000 micro-USD = 2 AI per 1-request receipt).
	r1 := makeSignedV2Receipt(t, pk1, sk1, "wk-101", "n-101", 0, 1500)
	r2 := makeSignedV2Receipt(t, pk1, sk1, "wk-102", "n-102", 0, 1600)
	r3 := makeSignedV2Receipt(t, pk2, sk2, "wk-103", "n-103", 0, 1700)

	for _, w := range []WorkIn{
		{Receipt: r1, User: userAddr.Hex(), Provider: prov1Addr.Hex(), Requests: 1, PaidMicroUSD: 20_000},
		{Receipt: r2, User: userAddr.Hex(), Provider: prov1Addr.Hex(), Requests: 1, PaidMicroUSD: 20_000},
		{Receipt: r3, User: userAddr.Hex(), Provider: prov2Addr.Hex(), Requests: 1, PaidMicroUSD: 20_000},
	} {
		ep, err := svc.Accept(w, 1800)
		if err != nil || ep != 0 {
			t.Fatalf("Accept valid work failed: ep=%d err=%v", ep, err)
		}
	}

	// Submit unauthorized node receipt + duplicate receipt -> rejected and audited in O11y.
	rUnk := makeSignedV2Receipt(t, unkPK, unkSK, "wk-bad", "n-bad", 0, 1750)
	if _, err := svc.Accept(WorkIn{Receipt: rUnk, User: userAddr.Hex(), Provider: prov1Addr.Hex(), Requests: 1, PaidMicroUSD: 20_000}, 1800); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("expected ErrUnknownNode, got %v", err)
	}
	if _, err := svc.Accept(WorkIn{Receipt: r1, User: userAddr.Hex(), Provider: prov1Addr.Hex(), Requests: 1, PaidMicroUSD: 20_000}, 1800); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}

	// 5. Before epoch 0 closes, Close() must mint 0 transactions.
	if err := svc.Close(t.Context()); err != nil {
		t.Fatalf("early Close failed: %v", err)
	}
	if harness.txCount.Load() != 0 {
		t.Fatalf("minted before epoch close: %d", harness.txCount.Load())
	}

	// 6. Advance chain clock past epoch 0 end and run Close() -> settles on-chain!
	epoch0End := poai.EpochEnd(genesisStart, p.EraSeconds, 0, p.EraEpochs)
	harness.SetTimestamp(epoch0End + 10)
	if err := svc.Close(t.Context()); err != nil {
		t.Fatalf("Close after epoch end failed: %v", err)
	}
	if harness.txCount.Load() != 3 || harness.reverts.Load() != 0 {
		t.Fatalf("expected 3 successful on-chain mints, got tx=%d reverts=%d", harness.txCount.Load(), harness.reverts.Load())
	}

	// 7. Verify exact 70/30 native $AI balances credited by the REAL PoAI precompile!
	// Each 1-request claim earns the 1 $AI ceiling -> 0.7 AI to user, 0.3 AI to provider.
	oneAI := uint256.NewInt(1_000_000_000_000_000_000)
	userShare, provShare := poai.Split(oneAI, &p)
	wantUser := new(uint256.Int).Mul(&userShare, uint256.NewInt(3))
	wantProv1 := new(uint256.Int).Mul(&provShare, uint256.NewInt(2))
	wantProv2 := &provShare

	if got := harness.db.GetBalance(userAddr); !got.Eq(wantUser) {
		t.Fatalf("user balance: got %s want %s", got.Dec(), wantUser.Dec())
	}
	if got := harness.db.GetBalance(prov1Addr); !got.Eq(wantProv1) {
		t.Fatalf("provider1 balance: got %s want %s", got.Dec(), wantProv1.Dec())
	}
	if got := harness.db.GetBalance(prov2Addr); !got.Eq(wantProv2) {
		t.Fatalf("provider2 balance: got %s want %s", got.Dec(), wantProv2.Dec())
	}

	// 8. Verify HTTP audit endpoints: commitment, Merkle inclusion proofs, receipt lookup.
	api := httptest.NewServer(svc.Handler())
	defer api.Close()

	resp, err := http.Get(api.URL + "/v1/poai/epochs/0/commitment")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET commitment failed: err=%v status=%v", err, resp)
	}
	var commitment EpochCommitment
	if err := json.NewDecoder(resp.Body).Decode(&commitment); err != nil {
		t.Fatalf("decode commitment: %v", err)
	}
	resp.Body.Close()
	if commitment.ReceiptCount != 3 || commitment.TotalInputTokens != 3*512 || commitment.TotalOutputTokens != 3*256 || commitment.TotalComputeMs != 3*1420 {
		t.Fatalf("unexpected commitment totals: %+v", commitment)
	}
	for _, cl := range commitment.Claims {
		cid, err := parseHash32(cl.ClaimID)
		if err != nil || !harness.isClaimedOnChain(cid) {
			t.Fatalf("claim %s not marked claimed on-chain", cl.ClaimID)
		}
		pResp, err := http.Get(api.URL + "/v1/poai/epochs/0/proof/" + cl.ClaimID)
		if err != nil || pResp.StatusCode != http.StatusOK {
			t.Fatalf("GET proof failed for %s: %v", cl.ClaimID, err)
		}
		var mp MerkleProof
		if err := json.NewDecoder(pResp.Body).Decode(&mp); err != nil {
			t.Fatalf("decode proof: %v", err)
		}
		pResp.Body.Close()
		if mp.Root != commitment.MerkleRoot || !VerifyMerkleProof(mp) {
			t.Fatalf("invalid Merkle inclusion proof for %s: %+v", cl.ClaimID, mp)
		}
	}

	// Verify O11y remote sink received receipts, commitment, and settlements.
	o11yMu.Lock()
	gotReceipts := o11yTables["event.compute_receipt"]
	gotCommitments := o11yTables["event.poai_epoch_commitment"]
	gotSettlements := o11yTables["event.poai_settlement"]
	o11yMu.Unlock()
	if gotReceipts != 5 || gotCommitments != 1 || gotSettlements != 3 {
		t.Fatalf("unexpected remote O11y counts: receipts=%d commitments=%d settlements=%d", gotReceipts, gotCommitments, gotSettlements)
	}

	// 9. NEGATIVE ON-CHAIN SETTLEMENT TESTS (idempotency + governance invariants).
	// 9a. Re-calling Close() or replaying journal after restart must send 0 extra txs.
	if err := svc.Close(t.Context()); err != nil || harness.txCount.Load() != 3 {
		t.Fatalf("second Close sent extra tx: count=%d err=%v", harness.txCount.Load(), err)
	}
	svcRestart := &Service{
		Network:  "devnet",
		ChainID:  devnetChainID,
		Set:      set,
		Signers:  []int{0, 1, 2},
		Ledger:   NewLedger(p, 1),
		Chain:    chain,
		Sub:      &Submitter{Chain: chain, Key: submitKey, ChainID: new(big.Int).SetUint64(devnetChainID)},
		Rate:     uint256.NewInt(100_000_000_000_000),
		Journal:  svc.Journal,
		Nodes:    nodes,
		Models:   models,
		StrictV2: true,
		done:     map[string]bool{},
	}
	if err := svcRestart.replay(); err != nil {
		t.Fatalf("restart replay failed: %v", err)
	}
	if err := svcRestart.Close(t.Context()); err != nil || harness.txCount.Load() != 3 {
		t.Fatalf("restart re-minted settled epoch: count=%d err=%v", harness.txCount.Load(), err)
	}

	// 9b. Direct on-chain replay of an already-settled poai.Record MUST revert ErrAlreadyClaimed
	// and MUST NOT alter balances!
	dev1, nonce1 := r1.deviceAndNonce()
	cid1 := poai.ClaimID(dev1, nonce1)
	budget := poai.EpochBudget(0, p.EraEpochs)
	gross1 := poai.Payout(&budget, &p.Ceiling, 1, 100, 300)
	replayRec := poai.Record{
		ClaimID: cid1, DestChain: devnetChainID, User: userAddr, Provider: prov1Addr,
		Quality: 100, Requests: 1, Era: 0, Epoch: 0, EraEpochs: p.EraEpochs,
		Work: 100, EpochWork: 300, EpochBudget: budget, Gross: gross1,
		Fee: *uint256.NewInt(0).Mul(uint256.NewInt(20_000), svc.Rate),
		CumulativeAfter: gross1, ParamsEpoch: p.Epoch, Seq: 99,
		Issued: epoch0End + 10, Expiry: epoch0End + 10 + p.ClaimTTL,
	}
	replayEnv, err := set.Envelope(replayRec.Marshal(), []int{0, 1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.execPrecompile(common.Address{0x99}, calldata(selMint, replayEnv)); !errors.Is(err, ai.ErrAlreadyClaimed) {
		t.Fatalf("replayed settlement tx: got err=%v, want ai.ErrAlreadyClaimed", err)
	}
	if !harness.db.GetBalance(userAddr).Eq(wantUser) {
		t.Fatal("replayed settlement mutated user balance")
	}

	// 9c. Anti-wash-trading: Fee < Gross MUST revert poai.ErrFee on-chain!
	freshClaim := poai.ClaimID([32]byte{0xde}, [32]byte{0xad})
	lowFeeRec := poai.Record{
		ClaimID: freshClaim, DestChain: devnetChainID, User: userAddr, Provider: prov1Addr,
		Quality: 100, Requests: 1, Era: 0, Epoch: 1, EraEpochs: p.EraEpochs,
		Work: 100, EpochWork: 100, EpochBudget: budget, Gross: *oneAI,
		Fee:             *uint256.NewInt(1), // below Gross!
		CumulativeAfter: *oneAI, ParamsEpoch: p.Epoch, Seq: 100,
		Issued: epoch0End + 10, Expiry: epoch0End + 10 + p.ClaimTTL,
	}
	epoch1End := poai.EpochEnd(genesisStart, p.EraSeconds, 1, p.EraEpochs)
	harness.SetTimestamp(epoch1End + 10)
	lowFeeEnv, err := set.Envelope(lowFeeRec.Marshal(), []int{0, 1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.execPrecompile(common.Address{0x99}, calldata(selMint, lowFeeEnv)); !errors.Is(err, poai.ErrFee) {
		t.Fatalf("fee < gross settlement: got err=%v, want poai.ErrFee", err)
	}

	// 9d. Insufficient ML-DSA-65 quorum (2 of 4 < threshold 3) MUST revert on-chain!
	lowFeeRec.Fee = *oneAI
	underQuorumEnv, err := set.Envelope(lowFeeRec.Marshal(), []int{0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.execPrecompile(common.Address{0x99}, calldata(selMint, underQuorumEnv)); err == nil {
		t.Fatal("under-quorum ML-DSA-65 envelope accepted on-chain")
	}

	// 9e. Tampered Warp envelope byte MUST revert on-chain!
	validEnv, err := set.Envelope(lowFeeRec.Marshal(), []int{0, 1, 2})
	if err != nil {
		t.Fatal(err)
	}
	tamperedEnv := bytes.Clone(validEnv)
	tamperedEnv[len(tamperedEnv)-10] ^= 0xFF
	if _, err := harness.execPrecompile(common.Address{0x99}, calldata(selMint, tamperedEnv)); err == nil {
		t.Fatal("tampered ML-DSA-65 warp envelope accepted on-chain")
	}

	// 9f. Early mint before epoch 2 ends MUST revert ai.ErrScheduleViolation!
	earlyRec := lowFeeRec
	earlyRec.ClaimID = poai.ClaimID([32]byte{0xbe}, [32]byte{0xef})
	earlyRec.Epoch = 2
	earlyEnv, err := set.Envelope(earlyRec.Marshal(), []int{0, 1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.execPrecompile(common.Address{0x99}, calldata(selMint, earlyEnv)); !errors.Is(err, ai.ErrScheduleViolation) {
		t.Fatalf("early unclosed-epoch settlement: got err=%v, want ai.ErrScheduleViolation", err)
	}
}
