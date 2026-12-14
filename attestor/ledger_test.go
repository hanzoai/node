package main

import (
	"testing"

	"github.com/holiman/uint256"
	"github.com/luxfi/precompile/poai"
)

func w(id byte, requests uint32, quality uint8, fee uint64) Work {
	var x Work
	x.ClaimID[0], x.User[0], x.Provider[0] = id, id, 0xaa
	x.Requests, x.Quality = requests, quality
	x.PaidAI = *uint256.NewInt(fee)
	return x
}

func TestEpochIsSplitProRataAndEveryRecordChecks(t *testing.T) {
	p := poai.Default(1_000)
	l := NewLedger(p, 1)
	// three claims: work 100, 300, 600 -> shares 10%, 30%, 60% of what the budget allows
	for _, x := range []Work{w(1, 1, 100, 0), w(2, 3, 100, 0), w(3, 6, 100, 0)} {
		if err := l.Register(90, x); err != nil {
			t.Fatal(err)
		}
	}
	// make fee cover gross: fee is value paid, set generously
	l.epochs[90][0].PaidAI = *uint256.NewInt(0).SetAllOne()
	for i := range l.epochs[90] {
		l.epochs[90][i].PaidAI.SetAllOne()
	}
	recs, err := l.Issue(90, 36962, 5_000)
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
	one := uint256.NewInt(1_000_000_000_000_000_000)
	var want uint256.Int
	want.Mul(one, uint256.NewInt(10)) // 1+3+6 requests
	if !sum.Eq(&want) {
		t.Fatalf("sum %s want %s", sum.Dec(), want.Dec())
	}
}

func TestRefusals(t *testing.T) {
	l := NewLedger(poai.Default(0), 1)
	if err := l.Register(1, w(1, 1, 100, 0)); err != nil {
		t.Fatal(err)
	}
	if l.Register(1, w(1, 1, 100, 0)) != ErrDuplicate {
		t.Fatal("a claim registers once")
	}
	if l.Register(1, w(2, 0, 100, 0)) == nil || l.Register(1, w(3, 1, 0, 0)) == nil {
		t.Fatal("empty or zero-quality work earns nothing")
	}
	if _, err := l.Issue(1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if l.Register(1, w(4, 1, 100, 0)) != ErrClosed {
		t.Fatal("an issued epoch takes no more claims")
	}
	if _, err := l.Issue(1, 1, 1); err != ErrClosed {
		t.Fatal("an epoch is issued once")
	}
}

func TestFeeIsValueAtADAOSetRate(t *testing.T) {
	rate := uint256.NewInt(100_000_000_000_000) // 1e14 wei per micro-USD: 10_000 micro-USD = 1 AI
	got := Convert(10_000, rate)
	if !got.Eq(uint256.NewInt(1_000_000_000_000_000_000)) {
		t.Fatalf("%s", got.Dec())
	}
}
