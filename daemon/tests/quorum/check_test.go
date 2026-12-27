package quorum

import (
	"strings"
	"testing"
	"time"
)

// The check itself: it is silent about a sound history and names every kind of
// damage.
func TestVerify(t *testing.T) {
	now := time.Now()
	w := func(value string, prev, rev int64, fate Fate) Write {
		return Write{Node: "a", Key: prefix + "k", Value: value, Prev: prev, Rev: rev, Fate: fate, Began: now, Ended: now}
	}
	e := func(rev int64, value string) Event { return Event{Rev: rev, Key: prefix + "k", Value: value} }
	writes := []Write{w("1", 0, 5, Confirmed), w("2", 5, 7, Confirmed), w("3", 5, 0, Refused), w("4", 7, 0, Unknown)}
	good := []Event{e(5, "1"), e(7, "2")}
	all := func(a, b, c []Event) map[string][]Event { return map[string][]Event{"a": a, "b": b, "c": c} }
	late := []Read{{Node: "b", Began: now.Add(time.Second), Head: 6}}

	cases := []struct {
		name  string
		reads []Read
		logs  map[string][]Event
		want  string
	}{
		{"sound", nil, all(good, good, good), ""},
		{"unknown and there", nil, all(append(good[:2:2], e(8, "4")), append(good[:2:2], e(8, "4")), append(good[:2:2], e(8, "4"))), ""},
		{"lost", nil, all(good, good, good[:1]), "CONFIRMED WRITE MISSING on c"},
		{"twice", nil, all(good, good, append(good[:2:2], e(9, "2"))), "APPLIED 2 TIMES on c"},
		{"two values", nil, all(good, []Event{e(5, "1"), e(7, "4")}, good), "TWO VALUES AT REVISION 7"},
		{"refused", nil, all(good, good, append(good[:2:2], e(9, "3"))), "REFUSED WRITE APPLIED on c"},
		{"went under", nil, all([]Event{e(5, "1"), e(6, "4"), e(7, "2")}, good, good), "not after the one it named"},
		{"foreign", nil, all(good, append(good[:2:2], e(9, "x")), good), "which no client wrote"},
		{"old read", late, all(good, good, good), "OLD READ through b"},
	}
	for _, c := range cases {
		got := strings.Join(Verify(writes, c.reads, c.logs), "\n")
		if (c.want == "" && got != "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q, got %q", c.name, c.want, got)
		}
	}
}
