package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// history runs two epochs of three and two workloads through a service and
// returns the journal path and the chain.
func history(t *testing.T) (*world, *Service, *fakeChain, string) {
	w := newWorld()
	chain := newFakeChain(t, genesis0+2*dayLen+1)
	j := filepath.Join(t.TempDir(), "j.jsonl")
	s := service(t, w, chain, j)
	for i, at := range []uint64{500, 600, 700, dayLen + 500, dayLen + 600} {
		if _, err := s.Accept(t.Context(), w.evidence("r"+string(rune('a'+i)), genesis0+at, nil), genesis0+at+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w, s, chain, j
}

func audit(t *testing.T, w *world, s *Service, j string, chain *fakeChain) Report {
	var c *Chain
	if chain != nil {
		c = &Chain{URLs: []string{chain.URL}}
	}
	rep, err := Audit(t.Context(), w.policy, s.Rate, &Journal{Path: j}, c)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestAuditOfACleanHistory(t *testing.T) {
	w, s, chain, j := history(t)
	rep := audit(t, w, s, j, chain)
	if len(rep.Problems) != 0 || rep.Evidence != 5 || rep.Epochs != 2 || rep.Settled != 5 || rep.OnChain != 5 {
		t.Fatalf("%+v", rep)
	}
}

func rewrite(t *testing.T, path string, f func(lines []map[string]any) []map[string]any) {
	raw, _ := os.ReadFile(path)
	var ls []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		ls = append(ls, m)
	}
	var out []byte
	for _, m := range f(ls) {
		b, _ := json.Marshal(m)
		out = append(out, append(b, '\n')...)
	}
	os.WriteFile(path, out, 0o600)
}

func kind(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func TestAuditFindsWhatWasChanged(t *testing.T) {
	cases := []struct {
		name string
		want string
		edit func(ls []map[string]any) []map[string]any
	}{
		{"evidence removed after its epoch was committed", "differs from its evidence", func(ls []map[string]any) []map[string]any {
			for i, m := range ls {
				if kind(m, "work") {
					return append(ls[:i], ls[i+1:]...)
				}
			}
			return ls
		}},
		{"evidence repeated", "repeated", func(ls []map[string]any) []map[string]any {
			for _, m := range ls {
				if kind(m, "work") {
					return append(ls, m)
				}
			}
			return ls
		}},
		{"a commitment edited", "differs from its evidence", func(ls []map[string]any) []map[string]any {
			for _, m := range ls {
				if c, ok := m["epoch"].(map[string]any); ok {
					c["PaidMicroUSD"] = float64(1)
					break
				}
			}
			return ls
		}},
		{"a settlement paid more than the rules give", "the rules give", func(ls []map[string]any) []map[string]any {
			for _, m := range ls {
				if x, ok := m["minted"].(map[string]any); ok {
					x["gross_wei"] = "999"
					break
				}
			}
			return ls
		}},
		{"a settlement with no evidence behind it", "no verified evidence", func(ls []map[string]any) []map[string]any {
			for _, m := range ls {
				if x, ok := m["minted"].(map[string]any); ok {
					cp := map[string]any{}
					for k, v := range x {
						cp[k] = v
					}
					cp["claim_id"] = strings.Repeat("00", 32)
					return append(ls, map[string]any{"minted": cp})
				}
			}
			return ls
		}},
		{"a claim settled twice", "settled twice", func(ls []map[string]any) []map[string]any {
			for _, m := range ls {
				if kind(m, "minted") {
					return append(ls, m)
				}
			}
			return ls
		}},
	}
	for _, c := range cases {
		w, s, chain, j := history(t)
		rewrite(t, j, c.edit)
		rep := audit(t, w, s, j, chain)
		if !strings.Contains(strings.Join(rep.Problems, "\n"), c.want) {
			t.Errorf("%s: wanted %q in %v", c.name, c.want, rep.Problems)
		}
	}
}

func TestAuditNoticesASettlementTheChainDoesNotHold(t *testing.T) {
	w, s, _, j := history(t)
	empty := newFakeChain(t, 0) // a chain that has spent nothing
	rep := audit(t, w, s, j, empty)
	if len(rep.Problems) != 5 || rep.OnChain != 0 {
		t.Fatalf("%+v", rep)
	}
}

// Accepts racing a close: whatever was accepted is in the commitment, whatever
// was refused as closed is not, and the audit agrees.
func TestAcceptsRacingAClose(t *testing.T) {
	w := newWorld()
	chain := newFakeChain(t, genesis0+dayLen+1)
	j := filepath.Join(t.TempDir(), "j.jsonl")
	s := service(t, w, chain, j)
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev := w.evidence("race"+string(rune('A'+i%26))+string(rune('a'+i/26)), genesis0+500, nil)
			if _, err := s.Accept(t.Context(), ev, genesis0+600); err == nil {
				accepted.Add(1)
			} else if Reason(err) != ReasonClosed {
				t.Errorf("%v", err)
			}
		}()
		if i == 20 {
			if err := s.Close(t.Context()); err != nil {
				t.Error(err)
			}
		}
	}
	wg.Wait()
	rep := audit(t, w, s, j, chain)
	if len(rep.Problems) != 0 || rep.Evidence != int(accepted.Load()) {
		t.Fatalf("accepted %d, %+v", accepted.Load(), rep)
	}
}
