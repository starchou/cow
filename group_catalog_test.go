package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverGroupCatalog(t *testing.T) {
	const adminPassword = "catalog-admin-secret"
	s, err := openGroupStore(filepath.Join(t.TempDir(), "b.sqlite3"), adminPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := newGroupManager(s, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	h, err := newGroupAdmin(m)
	if err != nil {
		t.Fatal(err)
	}
	b := httptest.NewServer(h)
	defer b.Close()
	freePort := func() int {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}
	g := proxyGroup{Name: "香港", Port: freePort(), Upstreams: []string{
		"http://up-user:secret-one@exit.example:8123", "http://up-user:secret-two@exit.example:8123", "socks5://elsewhere.example:1080",
	}}
	if g.ID, err = m.saveGroup(g); err != nil {
		t.Fatal(err)
	}
	chain := groupChain{
		APIURL: b.URL, GroupID: g.ID, GroupName: g.Name, Mode: chainRoundRobin, ProxyHost: "127.0.0.1",
		Port: g.Port, ProxyUser: "peer-user", ProxyPassword: "peer-secret",
	}
	if _, err := m.saveGroup(proxyGroup{Name: "链式入口", Port: freePort(), Chain: &chain}); err != nil {
		t.Fatal(err)
	}
	discover := func(address string) []catalogNode {
		t.Helper()
		groups, err := discoverGroupCatalog(context.Background(), address, adminPassword)
		if err != nil || len(groups) != 1 {
			t.Fatalf("catalog group count %d: %v", len(groups), err)
		}
		if groups[0].ID != g.ID || groups[0].Name != g.Name || groups[0].Port != g.Port || len(groups[0].Nodes) != 3 {
			t.Fatal("catalog did not describe the local exit group")
		}
		return groups[0].Nodes
	}
	for _, password := range []string{"", "wrong-password"} {
		req := httptest.NewRequest("GET", groupCatalogPath, nil)
		if password != "" {
			req.SetBasicAuth("admin", password)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 401 || strings.Contains(w.Body.String(), g.Name) {
			t.Fatal("catalog authentication did not protect the node list")
		}
	}
	req := httptest.NewRequest("GET", groupCatalogPath, nil)
	req.SetBasicAuth("admin", adminPassword)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	for _, secret := range []string{adminPassword, "up-user", "secret-one", "secret-two", "peer-secret", "peer-user"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("catalog exposed credentials")
		}
	}
	nodes := discover(b.URL)
	if nodes[0].Label != "http://exit.example:8123" || nodes[0].ID == nodes[1].ID {
		t.Fatal("nodes with distinct upstream credentials must be identifiable without their credentials")
	}
	g.Upstreams[0], g.Upstreams[1] = g.Upstreams[1], g.Upstreams[0]
	if _, err := m.saveGroup(g); err != nil {
		t.Fatal(err)
	}
	updated := discover(b.URL + groupCatalogPath)
	if nodes[0].ID != updated[1].ID || nodes[1].ID != updated[0].ID {
		t.Fatal("reordering the group changed the selected exits")
	}
}

func TestDiscoveryRejectsRedirectsAndInvalidCatalogs(t *testing.T) {
	other := httptest.NewServer(stdhttp.HandlerFunc(func(stdhttp.ResponseWriter, *stdhttp.Request) {
		t.Error("catalog client followed a redirect")
	}))
	defer other.Close()
	for _, mode := range []string{"redirect", "html", "version", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				switch mode {
				case "redirect":
					stdhttp.Redirect(w, r, other.URL, stdhttp.StatusFound)
				case "html":
					io.WriteString(w, "<html>sign in</html>")
				case "version":
					json.NewEncoder(w).Encode(groupCatalog{Version: 99, Groups: []catalogGroup{}})
				case "oversize":
					io.WriteString(w, strings.Repeat(" ", 1<<20+1))
				}
			}))
			defer server.Close()
			if _, err := discoverGroupCatalog(context.Background(), server.URL, "private-password"); err == nil || strings.Contains(err.Error(), "private-password") {
				t.Fatal("invalid discovery response accepted or password exposed")
			}
		})
	}
}
