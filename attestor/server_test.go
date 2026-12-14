package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/precompile/poai"
)

// fakeChain answers the few JSON-RPC calls the submitter makes and counts mints.
func fakeChain(t *testing.T, now uint64, sent *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Method string `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		var res any
		switch q.Method {
		case "eth_getBlockByNumber":
			res = map[string]any{"timestamp": "0x" + big.NewInt(int64(now)).Text(16), "baseFeePerGas": "0x1"}
		case "eth_getTransactionCount":
			res = "0x0"
		case "eth_sendRawTransaction":
			sent.Add(1)
			res = "0x" + strings.Repeat("ab", 32)
		case "eth_getTransactionReceipt":
			res = map[string]any{"status": "0x1", "transactionHash": "0x" + strings.Repeat("ab", 32), "blockNumber": "0x5", "blockHash": "0x" + strings.Repeat("cd", 32),
				"transactionIndex": "0x0", "gasUsed": "0x1", "cumulativeGasUsed": "0x1", "logs": []any{}, "logsBloom": "0x" + strings.Repeat("00", 256), "type": "0x2"}
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": res})
	}))
}

func service(t *testing.T, url, journal string) *Service {
	var keys []*mldsa65.PrivateKey
	for range 4 {
		_, sk, _ := mldsa65.GenerateKey(rand.Reader)
		keys = append(keys, sk)
	}
	k, _ := crypto.GenerateKey()
	chain := &Chain{URLs: []string{url}}
	p := poai.Default(1_000)
	return &Service{Network: "testnet", ChainID: 36962, Set: &Set{NetworkID: 36962, Generation: 1, Keys: keys}, Signers: []int{0, 1, 2},
		Ledger: NewLedger(p, 1), Chain: chain, Sub: &Submitter{Chain: chain, Key: k, ChainID: big.NewInt(36962)},
		Rate: uint256.NewInt(100_000_000_000_000), done: map[string]bool{}, Journal: journal}
}

func receipt(t *testing.T, at int64) WorkIn {
	pub, sk, _ := ed25519.GenerateKey(nil)
	var nonce [8]byte
	rand.Read(nonce[:])
	r := Receipt{Version: 1, NodeID: nodeID(pub), PublicKeyB64: base64.StdEncoding.EncodeToString(pub), Network: "testnet",
		WorkloadID: "w", Model: "zen7", InputTokens: 1, OutputTokens: 1, ComputeMs: 1, IssuedAtUnix: at, Nonce: hex.EncodeToString(nonce[:])}
	sum := sha256.Sum256([]byte(r.preimage()))
	r.PayloadSHA256 = hex.EncodeToString(sum[:])
	r.ReceiptID = "rcpt-" + r.PayloadSHA256[:16]
	r.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, []byte(r.PayloadSHA256)))
	return WorkIn{Receipt: r, User: "0x" + strings.Repeat("11", 20), Provider: "0x" + strings.Repeat("22", 20), Requests: 1, PaidMicroUSD: 1_000_000}
}

func TestEpochClosesMintsOnceAndSurvivesRestart(t *testing.T) {
	var sent atomic.Int32
	// epoch 0 ends at genesisStart + one day; the chain's clock is past it
	srv := fakeChain(t, 1_000+86_400+1, &sent)
	defer srv.Close()
	j := filepath.Join(t.TempDir(), "j.jsonl")
	s := service(t, srv.URL, j)
	in := receipt(t, 1_500)
	if _, err := s.Accept(in, 1_600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accept(in, 1_600); err == nil {
		t.Fatal("the same receipt was accepted twice")
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 1 || len(s.minted) != 1 {
		t.Fatalf("sent %d minted %d", sent.Load(), len(s.minted))
	}
	if err := s.Close(t.Context()); err != nil || sent.Load() != 1 {
		t.Fatal("an issued epoch minted again")
	}
	// restart: same journal, fresh process
	s2 := service(t, srv.URL, j)
	s2.Set = s.Set
	if err := s2.replay(); err != nil {
		t.Fatal(err)
	}
	if err := s2.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 1 {
		t.Fatalf("restart re-minted: %d sends", sent.Load())
	}
}

func TestEpochStaysOpenUntilTheChainClockPassesIt(t *testing.T) {
	var sent atomic.Int32
	srv := fakeChain(t, 1_000+100, &sent)
	defer srv.Close()
	s := service(t, srv.URL, "")
	if _, err := s.Accept(receipt(t, 1_500), 1_600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil || sent.Load() != 0 {
		t.Fatalf("minted before the epoch closed: %v %d", err, sent.Load())
	}
}
