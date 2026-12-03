package main

import (
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestPeerNodeIndexFollowsPublishedConfiguration(t *testing.T) {
	store, err := openGroupStore(filepath.Join(t.TempDir(), "groups.db"), "test-admin")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := newGroupManager(store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	const a = "http://one.example:80"
	const b = "socks5://two.example:1080"
	g := proxyGroup{Name: "测试", Port: port, Upstreams: []string{a, b, a}}
	if g.ID, err = m.saveGroup(g); err != nil {
		t.Fatal(err)
	}
	old := *m.listeners[port].group.Load()
	if old.peerNodePositions == nil {
		t.Fatal("listener did not publish an indexed configuration")
	}
	ids := groupCatalogNodes(old)
	check := func(p proxyGroup, id string, want string) {
		t.Helper()
		selected, _, ok := selectedGroupRoute(p, nil, []string{strconv.FormatInt(g.ID, 10) + " fixed " + id})
		if want == "" && ok || want != "" && (!ok || len(selected.Upstreams) != 1 || selected.Upstreams[0] != want) {
			t.Errorf("wrong fixed selection for %q, expected %q", id, want)
		}
	}
	// Several authenticated clients can be the first to use the same snapshot.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			check(old, ids[1].ID, b)
		}()
	}
	wg.Wait()
	fixed := old.forPort(groupPort{Port: port, Mode: chainFixed, FixedNodeID: old.NodeIDs[0]})
	check(fixed, ids[0].ID, a)
	check(fixed, ids[2].ID, "") // A fixed binding permits the first occurrence only.

	g.Upstreams = []string{b, a}
	if _, err := m.saveGroup(g); err != nil {
		t.Fatal(err)
	}
	current := *m.listeners[port].group.Load()
	check(current, ids[0].ID, a)
	check(current, ids[1].ID, b)
	check(current, ids[2].ID, "")
	check(old, ids[2].ID, a) // Clients already using the old snapshot are isolated.

	m.Close()
	restarted, err := newGroupManager(store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	current = *restarted.listeners[port].group.Load()
	if current.peerNodePositions == nil {
		t.Fatal("restarted listener did not publish an indexed configuration")
	}
	check(current, ids[0].ID, a)
	check(current, ids[2].ID, "")
}
