package cluster

import (
	"fmt"
	"strings"
	"testing"
)

func members(n int) []Member {
	out := make([]Member, n)
	for i := range out {
		out[i] = Member{ID: fmt.Sprintf("relayd-%d", i), Addr: fmt.Sprintf("relayd-%d.relayd:9000", i)}
	}
	return out
}

// Every relay computes the same home for an owner, whichever member it
// is; homes spread evenly; and a member joining or leaving moves only
// about 1/N of the owners: the ones it gains or had.
func TestHomes(t *testing.T) {
	const owners = 20000
	ms := members(10)
	views := make([]*Membership, len(ms))
	for i := range ms {
		m, err := New(ms[i].ID, ms)
		if err != nil {
			t.Fatal(err)
		}
		views[i] = m
	}
	count := map[string]int{}
	for i := range owners {
		owner := fmt.Sprintf("user:%d", i)
		home := views[0].Home(owner)
		for _, v := range views[1:] {
			if v.Home(owner) != home {
				t.Fatalf("%s: relays disagree on the home", owner)
			}
		}
		if _, local := views[0].Local(owner); local != (home.ID == "relayd-0") {
			t.Fatalf("%s: Local disagrees with Home", owner)
		}
		count[home.ID]++
	}
	for id, n := range count {
		if n < owners/10*8/10 || n > owners/10*12/10 {
			t.Errorf("%s is home to %d of %d owners, want about %d", id, n, owners, owners/10)
		}
	}

	grown, _ := New("relayd-0", members(11))
	shrunk, _ := New("relayd-0", members(9))
	movedIn, movedOut := 0, 0
	for i := range owners {
		owner := fmt.Sprintf("user:%d", i)
		before := views[0].Home(owner)
		if after := grown.Home(owner); after != before {
			if after.ID != "relayd-10" {
				t.Fatalf("%s moved from %s to %s, not to the new member", owner, before.ID, after.ID)
			}
			movedIn++
		}
		if after := shrunk.Home(owner); after != before {
			if before.ID != "relayd-9" {
				t.Fatalf("%s moved from %s, which stayed", owner, before.ID)
			}
			movedOut++
		}
	}
	if movedIn < owners/11*8/10 || movedIn > owners/11*12/10 {
		t.Errorf("a new member took %d owners, want about %d", movedIn, owners/11)
	}
	if movedOut != count["relayd-9"] {
		t.Errorf("a member leaving moved %d owners, want its own %d", movedOut, count["relayd-9"])
	}
}

func TestNew(t *testing.T) {
	ok := members(2)
	if _, err := New("relayd-1", ok); err != nil {
		t.Fatal(err)
	}
	var single *Membership
	if _, local := single.Local("user:a"); !local || single.Len() != 0 {
		t.Fatal("without a cluster every owner is local")
	}
	for name, tc := range map[string]struct {
		self    string
		members []Member
		want    string
	}{
		"no members":    {"a", nil, "members is required"},
		"self missing":  {"relayd-9", ok, "not a member"},
		"listed twice":  {"relayd-0", append(members(2), members(1)...), "listed twice"},
		"bad id":        {"x", []Member{{ID: "a b", Addr: "h:1"}}, "id must be"},
		"no port":       {"a", []Member{{ID: "a", Addr: "host"}}, "not host:port"},
		"port too high": {"a", []Member{{ID: "a", Addr: "host:70000"}}, "not host:port"},
		"no host":       {"a", []Member{{ID: "a", Addr: ":9000"}}, "not host:port"},
	} {
		if _, err := New(tc.self, tc.members); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

func BenchmarkHome(b *testing.B) {
	m, _ := New("relayd-0", members(100))
	for i := 0; b.Loop(); i++ {
		_ = m.Home("user:alice")
	}
}
