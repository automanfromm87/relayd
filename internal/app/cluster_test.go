package app

// Several relays (docs/operations.md#several-relays): each user's devices
// register with the user's home relay, chosen by hashing; the other
// relays send devices and the platform there with wrong_relay, and the
// SDK follows on its own.

import (
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"relayd/internal/cluster"
	"relayd/internal/config"
	"relayd/sdk"
)

// freeAddr reserves a localhost address for a relay not started yet, so
// that every member's address is known before any starts.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type relayNode struct {
	r    *running
	logs *logBuf
	path string
	cfg  *config.Config
}

func TestClusterSendsUsersHome(t *testing.T) {
	k := newPlatformKey(t)
	dir := t.TempDir()
	addrs := []string{freeAddr(t), freeAddr(t), freeAddr(t), freeAddr(t)}
	members := func(n int) []config.ClusterMember {
		out := make([]config.ClusterMember, n)
		for i := range out {
			out[i] = config.ClusterMember{ID: fmt.Sprintf("r%d", i), Addr: addrs[i]}
		}
		return out
	}
	view := func(n int) *cluster.Membership {
		var ms []cluster.Member
		for _, m := range members(n) {
			ms = append(ms, cluster.Member{ID: m.ID, Addr: m.Addr})
		}
		m, err := cluster.New("r0", ms)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// a's home is r1 among three relays and moves to r3 when r3 joins;
	// b's is r2 and stays.
	var a, b string
	three, four := view(3), view(4)
	for i := 0; a == "" || b == ""; i++ {
		owner := fmt.Sprintf("user:u%d", i)
		h3, h4 := three.Home(owner).ID, four.Home(owner).ID
		switch {
		case a == "" && h3 == "r1" && h4 == "r3":
			a = owner
		case b == "" && h3 == "r2" && h4 == "r2":
			b = owner
		}
	}
	nodes := make([]*relayNode, 4)
	start := func(i, n int) {
		cfg := ownedConfig(t, k)
		cfg.ListenAddr = addrs[i]
		cfg.Cluster = &config.ClusterConfig{Self: fmt.Sprintf("r%d", i), Members: members(n)}
		path := filepath.Join(dir, fmt.Sprintf("r%d.json", i))
		writeConfig(t, path, cfg)
		cfg = loadConfig(t, path)
		r, logs := startAppLogged(t, cfg)
		nodes[i] = &relayNode{r: r, logs: logs, path: path, cfg: cfg}
	}
	for i := range 3 {
		start(i, 3)
	}
	start(3, 4) // not a member for the others yet
	exp := time.Now().Add(30 * time.Minute)
	userOf := func(owner string) string { return owner[len("user:"):] }

	// Both devices know only r0, as behind a load balancer: r0 sends each
	// to its home.
	runDevice(t, addrs[0], deviceConfig(k.token(userOf(a), "laptop", exp), "files"), "a-laptop", nil)
	runDevice(t, addrs[0], deviceConfig(k.token(userOf(b), "pc", exp), "files"), "b-pc", nil)
	waitOwned(t, nodes[1].r, a, "laptop", "files", 1)
	waitOwned(t, nodes[2].r, b, "pc", "files", 1)
	if nodes[0].r.pool.OwnedInstances(a, "laptop", "files") != 0 {
		t.Fatal("a device registered away from its home")
	}

	// The platform knows only r0 too. Its listing and calls reach each
	// user's home; after the first redirect it goes there directly.
	platform := clientAs(t, addrs[0], platformToken)
	ctx := ctxT(t, 5*time.Second)
	for owner, device := range map[string]string{a: "laptop", b: "pc"} {
		list, err := platform.Devices(ctx, sdk.Route{ActAs: owner})
		if err != nil || len(list.Devices) != 1 || list.Devices[0].ID != device {
			t.Fatalf("%s's devices: %+v %v", owner, list, err)
		}
		route := sdk.Route{ActAs: owner, Device: device}
		for range 3 {
			if _, err := callRoute(t, platform, route, "files", "x"); err != nil {
				t.Fatalf("%s's %s: %v", owner, device, err)
			}
		}
	}
	redirected := 0
	for _, l := range nodes[0].logs.lines("stream rejected") {
		if l["result"] == "wrong_relay" {
			redirected++
		}
	}
	if redirected != 2 {
		t.Fatalf("r0 redirected %d streams, want one per owner: the client remembers homes", redirected)
	}

	// r3 joins. a's home moves to r3: r1 sends a's device there with
	// GOAWAY, and the platform's next call, sent to r1 from memory, is
	// redirected too. b stays where it was.
	for i := range 3 {
		nodes[i].cfg.Cluster.Members = members(4)
		reloadWith(t, nodes[i].r, nodes[i].logs, nodes[i].path, nodes[i].cfg)
	}
	waitOwned(t, nodes[3].r, a, "laptop", "files", 1)
	waitOwned(t, nodes[1].r, a, "laptop", "files", 0)
	if got, err := callRoute(t, platform, sdk.Route{ActAs: a, Device: "laptop"}, "files", "y"); err != nil || got != "a-laptop:y" {
		t.Fatalf("a's laptop on its new home: %q %v", got, err)
	}
	if nodes[2].r.pool.OwnedInstances(b, "pc", "files") != 1 {
		t.Fatal("b's device moved, but its home did not")
	}
	if n := nodes[1].r.Metrics.SessionsEvicted.With("wrong_relay").Value(); n != 1 {
		t.Fatalf("r1 moved %d sessions, want a's device", n)
	}
	if moved := waitLines(t, nodes[1].logs, "owner moved to another relay; sending the session there", 1); moved[0]["relay"] != addrs[3] {
		t.Fatalf("moved to %v, want %s", moved[0]["relay"], addrs[3])
	}
}
