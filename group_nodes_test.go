package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestManagedNodeLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodes.db")
	s, err := openGroupStore(path, "admin")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	raw := "socks5://account:hidden@127.0.0.1:1080"
	failure := func(context.Context, string) (string, error) { return "", errors.New(raw) }
	s.countryProbe = failure
	n, err := s.addNode(ctx, "  "+raw+" ")
	if !errors.Is(err, errNodeCountry) || n.ID == 0 || n.Country != "" || strings.Contains(err.Error(), "hidden") {
		t.Fatalf("failed probe should save a pending node with a safe error")
	}
	if n.Address() != "socks5://127.0.0.1:1080" || n.CountryName() != "待识别" {
		t.Errorf("unrecognized node display should contain only its public address and pending status")
	}
	if duplicate, err := s.addNode(ctx, raw); err == nil || duplicate.ID != 0 {
		t.Fatal("duplicate node accepted")
	}
	if invalid, err := s.addNode(ctx, "https://account:hidden@proxy.invalid:80"); err == nil || invalid.ID != 0 || strings.Contains(err.Error(), "hidden") {
		t.Fatal("invalid node was accepted or leaked credentials")
	}
	s.countryProbe = func(_ context.Context, address string) (string, error) {
		if address != raw {
			t.Fatal("refresh did not use saved node")
		}
		return "HK", nil
	}
	if n, err = s.refreshNode(ctx, n.ID); err != nil || n.CountryName() != "香港" {
		t.Fatalf("node refresh did not save HK: %v", err)
	}
	s.countryProbe = failure
	if n, err = s.refreshNode(ctx, n.ID); !errors.Is(err, errNodeCountry) || n.Country != "HK" {
		t.Fatal("failed refresh replaced last known country")
	}
	s.Close()
	s, err = openGroupStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	nodes, err := s.listNodes()
	if err != nil || len(nodes) != 1 || nodes[0] != n {
		t.Fatal("node, country, or credential did not survive restart")
	}
	gid, err := s.saveGroup(proxyGroup{Name: "测试", Port: 9900, NodeIDs: []int64{n.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.deleteNode(n.ID); err == nil {
		t.Fatal("deleted a node in active use")
	}
	if err := s.deleteGroup(gid); err != nil {
		t.Fatal(err)
	}
	started, finish := make(chan struct{}), make(chan struct{})
	s.countryProbe = func(context.Context, string) (string, error) {
		close(started)
		<-finish
		return "US", nil
	}
	rechecked := make(chan error, 1)
	go func() { _, err := s.refreshNode(ctx, n.ID); rechecked <- err }()
	<-started
	err = s.deleteNode(n.ID)
	close(finish)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-rechecked; !errors.Is(err, errNodeNotFound) {
		t.Fatal("a simultaneous refresh reported success for a deleted node")
	}
	if err := s.deleteNode(n.ID); !errors.Is(err, errNodeNotFound) {
		t.Fatal("missing node deletion was not distinguished")
	}
}

func TestManagedNodeProtocolIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protocols.sqlite3")
	s, err := openGroupStore(path, "admin")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.countryProbe = func(context.Context, string) (string, error) { return "SG", nil }
	var nodes []managedNode
	g := proxyGroup{Name: "新加坡"}
	for i, scheme := range []string{"socks5", "socks5h", "http"} {
		raw := scheme + "://user:secret@127.0.0.1:1080"
		n, err := s.addNode(context.Background(), raw)
		if err != nil || n.URL != raw || n.Address() != scheme+"://127.0.0.1:1080" || slices.Contains(g.NodeIDs, n.ID) {
			t.Fatalf("%s did not retain its own node identity and display address: %v", scheme, err)
		}
		if _, err := s.addNode(context.Background(), raw); err == nil {
			t.Fatalf("%s accepted an exact duplicate", scheme)
		}
		nodes = append(nodes, n)
		g.NodeIDs = append(g.NodeIDs, n.ID)
		g.Bindings = append(g.Bindings, groupPort{Port: 9100 + i, Mode: chainFixed, FixedNodeID: n.ID})
	}
	id, err := s.saveGroup(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openGroupStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	stored, err := s.listNodes()
	if err != nil || !slices.Equal(stored, nodes) {
		t.Fatalf("node identities changed on restart: %v", err)
	}
	saved, err := s.groupByID(id)
	if err != nil || !slices.Equal(saved.Bindings, g.Bindings) {
		t.Fatalf("fixed policies changed on restart: %v", err)
	}
	for i, b := range saved.Bindings {
		route, _, ok := selectedGroupRoute(saved.forPort(b), nil, nil)
		if !ok || len(route.Upstreams) != 1 || route.Upstreams[0] != nodes[i].URL {
			t.Fatalf("port %d selected the wrong protocol", b.Port)
		}
	}
}

func TestNodeCountryThroughProxy(t *testing.T) {
	ctx := context.Background()
	t.Setenv("HTTP_PROXY", "http://bad.invalid:9876")
	t.Setenv("HTTPS_PROXY", "http://bad.invalid:9876")
	t.Setenv("ALL_PROXY", "http://bad.invalid:9876")
	origin := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials reached TLS endpoint")
		}
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			io.WriteString(w, "ip=192.0.2.1\r\ncolo=SJC\r\nloc=SG\r\n")
		case "/repeat":
			io.WriteString(w, "loc=SG\nloc=US\n")
		case "/unknown":
			io.WriteString(w, "colo=LHR\nloc=XX\n")
		case "/large":
			io.WriteString(w, "loc=GB\n"+strings.Repeat("x", 16<<10))
		case "/redirect":
			stdhttp.Redirect(w, r, "/cdn-cgi/trace", stdhttp.StatusFound)
		case "/slow":
			<-r.Context().Done()
		default:
			stdhttp.NotFound(w, r)
		}
	}))
	t.Cleanup(origin.Close)
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	used := make(chan struct{}, 20)
	gateway := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		token := base64.StdEncoding.EncodeToString([]byte("gateway:secret"))
		if r.Method != "CONNECT" || r.Host != origin.Listener.Addr().String() || r.Header.Get("Proxy-Authorization") != "Basic "+token {
			w.WriteHeader(stdhttp.StatusProxyAuthRequired)
			return
		}
		used <- struct{}{}
		out, err := net.DialTimeout("tcp", origin.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		defer out.Close()
		c, rw, err := stdhttp.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		done := make(chan struct{})
		go func() { io.Copy(out, rw.Reader); out.Close(); close(done) }()
		io.Copy(c, out)
		c.Close()
		<-done
	}))
	gateway.Config.ReadHeaderTimeout = time.Second
	gateway.Start()
	t.Cleanup(gateway.Close)
	hp, _ := url.Parse(gateway.URL)
	hp.User = url.UserPassword("gateway", "secret")
	socks := startGroupProxyTest(t, "socks-user", "socks:password", hp.String())
	sp := &url.URL{Scheme: "socks5", Host: socks, User: url.UserPassword("socks-user", "socks:password")}
	sph := *sp
	sph.Scheme = "socks5h"
	target := origin.URL + "/cdn-cgi/trace"
	for _, proxy := range []string{hp.String(), sp.String(), sph.String()} {
		if c, err := probeNodeCountryAt(ctx, proxy, target, roots); err != nil || c != "SG" {
			t.Fatalf("verified TLS trace through node: %q, %v", c, err)
		}
		select {
		case <-used:
		default:
			t.Fatal("probe bypassed the configured proxy")
		}
	}
	for _, unauthorized := range []string{gateway.URL, "socks5://socks-user:wrong@" + socks, "socks5h://socks-user:wrong@" + socks} {
		if c, err := probeNodeCountryAt(ctx, unauthorized, target, roots); c != "" || !errors.Is(err, errNodeCountry) {
			t.Fatal("node detection bypassed upstream authentication")
		}
	}
	// The SOCKS fixture also speaks HTTP. The same working HTTP-only endpoint
	// must fail when labeled socks5h, even with the right HTTP credentials.
	httpOnly := *hp
	httpOnly.Scheme = "socks5h"
	if country, err := probeNodeCountryAt(ctx, httpOnly.String(), target, roots); country != "" || !errors.Is(err, errNodeCountry) {
		t.Fatal("socks5h country detection fell back to HTTP CONNECT")
	}
	for _, item := range []struct {
		path  string
		roots *x509.CertPool
	}{
		{"/cdn-cgi/trace", x509.NewCertPool()},
		{"/repeat", roots}, {"/unknown", roots}, {"/large", roots}, {"/redirect", roots}, {"/error", roots},
	} {
		if country, err := probeNodeCountryAt(ctx, hp.String(), origin.URL+item.path, item.roots); !errors.Is(err, errNodeCountry) || country != "" {
			t.Errorf("accepted invalid TLS or trace at %s", item.path)
		}
	}
	canceled, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if _, err := probeNodeCountryAt(canceled, hp.String(), origin.URL+"/slow", roots); !errors.Is(err, errNodeCountry) || canceled.Err() == nil {
		t.Fatal("cancellation did not abort probe")
	}
	for _, col := range []struct{ code, want string }{{"US", "美国"}, {"CH", "瑞士"}, {"SG", "新加坡"}, {"HK", "香港"}, {"", "待识别"}} {
		if name := (managedNode{Country: col.code}).CountryName(); name != col.want {
			t.Errorf("%s name %q, want %q", col.code, name, col.want)
		}
	}
}
