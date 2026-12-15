package main

import (
	"errors"
	"testing"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"

	"hanzo.ai/attestor/receipt"
)

var fee = *uint256.NewInt(0).SetAllOne()

func w(id byte, epoch uint32, requests uint32, quality uint8, paid uint256.Int) Work {
	var x Work
	x.Claim[0], x.Workload[0], x.Node[0] = id, id, id
	x.User[0], x.Provider[0] = id, 0xaa
	x.Epoch, x.Requests, x.Quality, x.PaidAI = epoch, requests, quality, paid
	x.InputTokens, x.OutputTokens, x.ComputeMs, x.PaidMicroUSD = 10, 20, 30, 40
	x.Leaf = receipt.ID{id, 1}
	return x
}

func TestEpochIsSplitProRataAndEveryRecordChecks(t *testing.T) {
	p := poai.Default(1_000)
	l := NewLedger(36964, p, 1)
	// three claims: work 100, 300, 600
	for _, x := range []Work{w(1, 90, 1, 100, fee), w(2, 90, 3, 100, fee), w(3, 90, 6, 100, fee)} {
		if err := l.Register(x); err != nil {
			t.Fatal(err)
		}
	}
	recs, c, err := l.Issue(90, 36964, 5_000)
	if err != nil || len(recs) != 3 {
		t.Fatalf("%v %d", err, len(recs))
	}
	var sum uint256.Int
	for i, r := range recs {
		if err := r.Check(&p); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		sum.Add(&sum, &r.Gross)
		if r.Seq != uint64(i+1) {
			t.Fatalf("seq %d at %d", r.Seq, i)
		}
	}
	budget := poai.EpochBudget(0, p.EraEpochs)
	if sum.Gt(&budget) {
		t.Fatal("an epoch emitted more than its budget")
	}
	if !recs[2].CumulativeAfter.Eq(&sum) {
		t.Fatal("cumulative_after is not the running total")
	}
	// the ceiling (1 AI a request) binds long before the daily budget does here
	want := new(uint256.Int).Mul(uint256.NewInt(1_000_000_000_000_000_000), uint256.NewInt(10))
	if !sum.Eq(want) {
		t.Fatalf("sum %s want %s", sum.Dec(), want.Dec())
	}
	if c.Count != 3 || c.Requests != 10 || c.Work != 1000 || c.InputTokens != 30 || c.PaidMicroUSD != 120 {
		t.Fatalf("commitment totals: %+v", c)
	}
}

func TestRefusals(t *testing.T) {
	l := NewLedger(36964, poai.Default(0), 1)
	if err := l.Register(w(1, 1, 1, 100, fee)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(l.Register(w(1, 1, 1, 100, fee)), ErrDuplicate) {
		t.Fatal("a claim registers once")
	}
	// another node, another claim id, the same workload
	other := w(2, 1, 1, 100, fee)
	other.Workload = w(1, 0, 0, 0, fee).Workload
	if !errors.Is(l.Register(other), ErrWorkload) {
		t.Fatal("a workload is claimed once, whoever claims it")
	}
	if l.Register(w(3, 1, 0, 100, fee)) == nil || l.Register(w(4, 1, 1, 0, fee)) == nil {
		t.Fatal("empty or zero-quality work earns nothing")
	}
	if _, _, err := l.Issue(1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(l.Register(w(5, 1, 1, 100, fee)), ErrClosed) {
		t.Fatal("an issued epoch takes no more claims")
	}
	if !errors.Is(l.Register(w(6, 0, 1, 100, fee)), ErrClosed) {
		t.Fatal("an epoch behind the last closed one takes no claims")
	}
	if _, _, err := l.Issue(1, 1, 1); !errors.Is(err, ErrClosed) {
		t.Fatal("an epoch is issued once")
	}
}

func TestUnderpaidWorkEarnsNothingAndDoesNotBlockTheRest(t *testing.T) {
	p := poai.Default(0)
	l := NewLedger(36964, p, 1)
	l.Register(w(1, 5, 1, 100, *uint256.NewInt(1))) // paid far less than it would emit
	l.Register(w(2, 5, 1, 100, fee))
	recs, c, err := l.Issue(5, 1, 1)
	if err != nil || len(recs) != 1 || recs[0].ClaimID[0] != 2 || recs[0].Seq != 1 {
		t.Fatalf("%v %+v", err, recs)
	}
	if c.Count != 2 {
		t.Fatal("underpaid work is still verified evidence and stays in the commitment")
	}
}

func TestCommitmentsChainAndRecompute(t *testing.T) {
	l := NewLedger(36964, poai.Default(0), 1)
	l.Register(w(1, 1, 1, 100, fee))
	l.Register(w(2, 2, 1, 100, fee))
	_, c1, _ := l.Issue(1, 1, 1)
	_, c2, _ := l.Issue(2, 1, 1)
	if c1.Prev != (receipt.ID{}) || c2.Prev != c1.Digest() {
		t.Fatal("commitments are not chained")
	}
	if again := Summarize(36964, 1, receipt.ID{}, []Work{w(1, 1, 1, 100, fee)}); again.Digest() != c1.Digest() {
		t.Fatal("a commitment does not recompute from its claims")
	}
	if path, leaf, ok := l.Proof(2, w(2, 0, 0, 0, fee).Claim); !ok || !receipt.VerifyProof(c2.Root, leaf, path) {
		t.Fatal("a claim's proof does not verify under its epoch's root")
	}
	// changing one claim changes the digest of its epoch and of every later one
	alt := Summarize(36964, 1, receipt.ID{}, []Work{w(9, 1, 1, 100, fee)})
	if alt.Digest() == c1.Digest() {
		t.Fatal("a different claim, the same digest")
	}
}

func TestFeeIsValueAtADAOSetRate(t *testing.T) {
	rate := uint256.NewInt(100_000_000_000_000) // 1e14 wei per micro-USD: 10_000 micro-USD = 1 AI
	got := Convert(10_000, rate)
	if !got.Eq(uint256.NewInt(1_000_000_000_000_000_000)) {
		t.Fatalf("%s", got.Dec())
	}
}
