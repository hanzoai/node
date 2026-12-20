package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/geth/common/hexutil"
	"github.com/luxfi/geth/core/types"
	"github.com/luxfi/precompile/poai"
	"github.com/luxfi/warp"

	"hanzo.ai/attestor/receipt"
)

const (
	testNetwork = 36964
	genesis0    = 1_000
	dayLen      = 86_400
)

func key(tag string) *mldsa65.PrivateKey {
	seed := sha256.Sum256([]byte(tag))
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	return sk
}

func pubOf(sk *mldsa65.PrivateKey) []byte {
	b, err := sk.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

func nodeOf(sk *mldsa65.PrivateKey) receipt.ID { return receipt.NodeID(pubOf(sk)) }

// world is one node, one cloud issuer, and the policy that trusts them.
type world struct {
	node, issuer *mldsa65.PrivateKey
	provider     [20]byte
	policy       *Policy
	model        receipt.ID
}

func newWorld() *world {
	w := &world{node: key("node"), issuer: key("issuer"), provider: [20]byte{0x22}, model: receipt.ID(sha256.Sum256([]byte("zen7")))}
	nid := nodeOf(w.node)
	w.policy = &Policy{Network: testNetwork, Issuers: [][]byte{pubOf(w.issuer)}, Quorum: 1,
		Operators: map[receipt.ID][20]byte{nid: w.provider}, Params: poai.Default(genesis0), MaxAge: 7 * dayLen, MaxSkew: 60}
	return w
}

// evidence is a valid pair for request req, issued at time at. mut may break it.
func (w *world) evidence(req string, at uint64, mut func(*receipt.Compute, *receipt.Usage)) Evidence {
	nid := nodeOf(w.node)
	wl := receipt.WorkloadID("hanzo", req)
	var nonce [16]byte
	rand.Read(nonce[:])
	epoch, _ := w.policy.EpochAt(at)
	c := receipt.Compute{Network: testNetwork, Workload: wl, Node: nid, Model: w.model, InputTokens: 100, OutputTokens: 400, ComputeMs: 2000, Epoch: epoch, IssuedAt: at, Nonce: nonce}
	u := receipt.Usage{Network: testNetwork, Workload: wl, Node: nid, Model: w.model, InputTokens: 100, OutputTokens: 400, Epoch: epoch,
		User: [20]byte{0x11}, Provider: w.provider, PaidMicroUSD: 1_000_000, IssuedAt: at}
	if mut != nil {
		mut(&c, &u)
	}
	sc, err := receipt.SignCompute(w.node, &c)
	if err != nil {
		panic(err)
	}
	su, err := receipt.SignUsage(&u, receipt.Signer{Index: 0, Key: w.issuer})
	if err != nil {
		panic(err)
	}
	return Evidence{Compute: sc.Body, Pub: Hex(sc.Pub), ComputeSig: sc.Sig, Usage: su.Body, UsageSig: su.Sig}
}

// fakeChain answers the JSON-RPC calls the settlement makes. It decodes each
// submitted transaction and spends the claim it carries, as the precompile does.
type fakeChain struct {
	*httptest.Server
	mu      sync.Mutex
	now     uint64
	claimed map[[32]byte]bool
	sent    atomic.Int32
	failTx  bool // accept the transaction but report no receipt, as a lost response would
}

func newFakeChain(t *testing.T, now uint64) *fakeChain {
	f := &fakeChain{now: now, claimed: map[[32]byte]bool{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var q struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		f.mu.Lock()
		defer f.mu.Unlock()
		var res any
		switch q.Method {
		case "eth_getBlockByNumber":
			res = map[string]any{"timestamp": "0x" + big.NewInt(int64(f.now)).Text(16), "baseFeePerGas": "0x1"}
		case "eth_getTransactionCount":
			res = "0x0"
		case "eth_call":
			var call struct{ Data string }
			json.Unmarshal(q.Params[0], &call)
			d, _ := hexutil.Decode(call.Data)
			var id [32]byte
			copy(id[:], d[4:])
			out := make([]byte, 32)
			if f.claimed[id] {
				out[31] = 1
			}
			res = hexutil.Encode(out)
		case "eth_sendRawTransaction":
			var raw string
			json.Unmarshal(q.Params[0], &raw)
			b, _ := hexutil.Decode(raw)
			var tx types.Transaction
			if err := tx.UnmarshalBinary(b); err != nil {
				t.Error(err)
			}
			e, err := warp.ParseEnvelope(tx.Data()[4:])
			if err != nil {
				t.Error(err)
			}
			rec, err := poai.Unmarshal(e.Message.Payload)
			if err != nil {
				t.Error(err)
			}
			f.sent.Add(1)
			if f.claimed[rec.ClaimID] {
				// the precompile refuses a spent claim; the transaction reverts
				json.NewEncoder(rw).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -32000, "message": "execution reverted: ErrAlreadyClaimed"}})
				return
			}
			f.claimed[rec.ClaimID] = true
			res = "0x" + strings.Repeat("ab", 32)
		case "eth_getTransactionReceipt":
			if f.failTx {
				res = nil
				break
			}
			res = map[string]any{"status": "0x1", "transactionHash": "0x" + strings.Repeat("ab", 32), "blockNumber": "0x5", "blockHash": "0x" + strings.Repeat("cd", 32),
				"transactionIndex": "0x0", "gasUsed": "0x1", "cumulativeGasUsed": "0x1", "logs": []any{}, "logsBloom": "0x" + strings.Repeat("00", 256), "type": "0x2"}
		}
		json.NewEncoder(rw).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": res})
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeChain) at(now uint64) { f.mu.Lock(); f.now = now; f.mu.Unlock() }

func (f *fakeChain) spent(claim [32]byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.claimed[claim]
}

// service builds a Service over w's policy and the fake chain, journaled at journal.
func service(t *testing.T, w *world, chain *fakeChain, journal string) *Service {
	var keys []*mldsa65.PrivateKey
	for range 4 {
		_, sk, _ := mldsa65.GenerateKey(rand.Reader)
		keys = append(keys, sk)
	}
	k, _ := crypto.GenerateKey()
	c := &Chain{URLs: []string{chain.URL}}
	j := &Journal{Path: journal}
	return &Service{Network: "devnet", ChainID: testNetwork, Policy: w.policy, Set: &Set{NetworkID: testNetwork, Generation: 1, Keys: keys}, Signers: []int{0, 1, 2},
		Ledger: NewLedger(testNetwork, w.policy.Params, 1), Chain: c, Sub: &Submitter{Chain: c, Key: k, ChainID: big.NewInt(testNetwork), Polls: 50, Every: time.Millisecond},
		Rate: uint256.NewInt(100_000_000_000_000), done: map[string]bool{}, counts: map[string]uint64{}, Store: Stores{j}, Archive: j}
}

func claimOf(t *testing.T, ev Evidence) [32]byte {
	c, err := receipt.UnmarshalCompute(ev.Compute)
	if err != nil {
		t.Fatal(err)
	}
	return ClaimOf(c.Node, c.Workload)
}

func idHex(c [32]byte) string { return hex.EncodeToString(c[:]) }
