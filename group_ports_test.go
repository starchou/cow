package main

import (
	"context"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

func TestPortPoliciesAndNodeMembership(t *testing.T) {
	newManager := func() *groupManager {
		t.Helper()
		s, err := openGroupStore(filepath.Join(t.TempDir(), "groups.sqlite3"), "admin-test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		s.countryProbe = func(context.Context, string) (string, error) { return "HK", nil }
		m, err := newGroupManager(s, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		if err := m.setProxyCredentials("local", "test-pass"); err != nil {
			t.Fatal(err)
		}
		return m
	}
	ports := func(n int) []int {
		t.Helper()
		var result []int
		for i := 0; i < n; i++ {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			result = append(result, ln.Addr().(*net.TCPAddr).Port)
		}
		return result
	}
	b := newManager()
	var ids []int64
	for _, label := range []string{"hk-one", "hk-two"} {
		label := label
		exit := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) { io.WriteString(w, label) }))
		t.Cleanup(exit.Close)
		n, err := b.store.addNode(context.Background(), exit.URL)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, n.ID)
	}
	bp := ports(4)
	region := proxyGroup{Name: "香港", Tags: []string{"测试", "亚洲"}, NodeIDs: ids, Bindings: []groupPort{
		{Port: bp[0], Mode: chainFixed, FixedNodeID: ids[0]},
		{Port: bp[1], Mode: chainFixed, FixedNodeID: ids[1]},
		{Port: bp[2], Mode: chainRoundRobin}, {Port: bp[3], Mode: chainRandom},
	}}
	var err error
	if region.ID, err = b.saveGroup(region); err != nil {
		t.Fatal(err)
	}
	get := func(port int) (int, string) {
		t.Helper()
		return getViaGroupProxy(t, "http", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "test-pass")
	}
	expect := func(port int, want string) {
		t.Helper()
		if status, body := get(port); status != 200 || body != want {
			t.Fatalf("port %d: got %d %q, want %q", port, status, body, want)
		}
	}
	expect(bp[2], "hk-one")
	expect(bp[0], "hk-one")
	expect(bp[1], "hk-two")
	if code, body := get(bp[3]); code != 200 || (body != "hk-two" && body != "hk-one") {
		t.Fatal("random port did not use its pool")
	}
	expect(bp[2], "hk-two")
	ui, err := newGroupAdmin(b)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(ui)
	defer server.Close()
	choices, err := discoverGroupCatalog(context.Background(), server.URL, "admin-test")
	if err != nil || len(choices) != 4 || len(choices[0].Nodes) != 1 || len(choices[1].Nodes) != 1 || len(choices[2].Nodes) != 2 || !reflect.DeepEqual(choices[0].Tags, region.Tags) {
		t.Fatalf("unexpected remote port choices: %v", err)
	}
	a := newManager()
	ap := ports(2)
	chain := proxyGroup{Name: "远端香港", Chain: &groupChain{
		APIURL: server.URL, GroupID: region.ID, GroupName: region.Name, Port: bp[2],
		ProxyHost: "127.0.0.1", ProxyUser: "local", ProxyPassword: "test-pass",
	}, Bindings: []groupPort{
		{Port: ap[0], Mode: chainFixed, RemoteNodeID: choices[0].Nodes[0].ID},
		{Port: ap[1], Mode: chainFixed, RemoteNodeID: choices[1].Nodes[0].ID},
	}}
	if chain.ID, err = a.saveGroup(chain); err != nil {
		t.Fatal(err)
	}
	expect(ap[0], "hk-one")
	expect(ap[1], "hk-two")
	chain.Chain.Port = bp[0]
	if _, err := a.saveGroup(chain); err != nil {
		t.Fatal(err)
	}
	expect(ap[0], "hk-one")
	if code, _ := get(ap[1]); code != 502 {
		t.Fatalf("a peer overrode a fixed port's node: %d", code)
	}
	chain.Bindings[1].RemotePort = bp[1]
	if _, err := a.saveGroup(chain); err != nil {
		t.Fatal(err)
	}
	expect(ap[0], "hk-one")
	expect(ap[1], "hk-two")
	// Trying to add another group's busy port must preserve every previous binding.
	changed := region
	changed.Tags = []string{"未保存"}
	changed.Bindings = []groupPort{{Port: bp[0], Mode: chainRandom}, {Port: ap[0], Mode: chainRoundRobin}}
	if _, err := b.saveGroup(changed); err == nil {
		t.Fatal("accepted an occupied port")
	}
	saved, err := b.listGroups()
	if err != nil || len(saved) != 1 || !reflect.DeepEqual(saved[0].Bindings, region.Bindings) || !reflect.DeepEqual(saved[0].Tags, region.Tags) {
		t.Fatal("failed edit changed existing port policies or tags")
	}
	if err := b.store.deleteNode(ids[0]); err == nil {
		t.Fatal("deleted an in-use node")
	}
	b.Close()
	b, err = newGroupManager(b.store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	expect(bp[0], "hk-one")
	expect(bp[1], "hk-two")
	if err := b.deleteGroup(region.ID); err != nil {
		t.Fatal(err)
	}
	if err := b.store.deleteNode(ids[0]); err != nil {
		t.Fatal(err)
	}
}
