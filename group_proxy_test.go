package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startGroupProxyTest(t *testing.T, user, password string, parents ...string) string {
	t.Helper()
	return startGroupProxyConfig(t, user, password, proxyGroup{Upstreams: parents})
}

func startGroupProxyConfig(t *testing.T, user, password string, g proxyGroup) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var clients sync.WaitGroup
	var count atomic.Uint64
	next := func() uint64 { return count.Add(1) - 1 }
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			clients.Add(1)
			go func() {
				defer clients.Done()
				serveGroupConn(ctx, conn, g, next, func(u, p string) bool {
					return u == user && p == password
				})
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		ln.Close()
		<-done
		clients.Wait()
	})
	return ln.Addr().String()
}

func getViaGroupProxy(t *testing.T, scheme, addr, password string) (int, string) {
	t.Helper()
	proxy := &url.URL{Scheme: scheme, Host: addr, User: url.UserPassword("local", password)}
	tr := &stdhttp.Transport{Proxy: stdhttp.ProxyURL(proxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &stdhttp.Client{Transport: tr, Timeout: 3 * time.Second}
	resp, err := client.Get("http://group-target.invalid/hello")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func TestGroupProxyProtocols(t *testing.T) {
	parent := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("parent:p@ss")); r.Header.Get("Proxy-Authorization") != want {
			w.WriteHeader(stdhttp.StatusProxyAuthRequired)
			return
		}
		if r.Method != stdhttp.MethodConnect {
			if r.URL.String() != "http://group-target.invalid/hello" {
				t.Errorf("HTTP parent received %q", r.RequestURI)
			}
			fmt.Fprint(w, "absolute")
			return
		}
		if r.Host != "group-target.invalid:80" && r.Host != "early.invalid:80" {
			t.Errorf("HTTP CONNECT authority = %q", r.Host)
		}
		conn, rw, err := stdhttp.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		// An upstream server can send application data alongside its CONNECT response.
		headers := "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n"
		connectReply := "HTTP/1.1 200 OK\r\n\r\n"
		if r.Host == "early.invalid:80" {
			connectReply += headers
			headers = ""
		}
		if _, err := io.WriteString(conn, connectReply); err != nil {
			return
		}
		next, err := stdhttp.ReadRequest(rw.Reader)
		if err != nil {
			t.Error(err)
			return
		}
		defer next.Body.Close()
		if next.RequestURI != "/hello" || next.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("unexpected origin request %v", next.RequestURI)
		}
		io.WriteString(conn, headers+"tunneled")
	}))
	t.Cleanup(parent.Close)
	up, _ := url.Parse(parent.URL)
	up.User = url.UserPassword("parent", "p@ss")
	nested := startGroupProxyTest(t, "nested", "secret", up.String())
	upstreams := map[string]string{"http": up.String()}
	for _, scheme := range []string{"socks5", "socks5h"} {
		upstreams[scheme] = (&url.URL{Scheme: scheme, Host: nested, User: url.UserPassword("nested", "secret")}).String()
	}
	for scheme, upstream := range upstreams {
		t.Run("upstream_"+scheme, func(t *testing.T) {
			addr := startGroupProxyTest(t, "local", "pw:123", upstream)
			for _, client := range []string{"http", "socks5"} {
				want := "tunneled"
				if client == "http" && scheme == "http" {
					want = "absolute"
				}
				if status, body := getViaGroupProxy(t, client, addr, "pw:123"); status != 200 || body != want {
					t.Fatalf("%s returned %d %q, want %q", client, status, body, want)
				}
			}
			// Pipeline tunnel bytes behind CONNECT before the proxy replies.
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			basic := base64.StdEncoding.EncodeToString([]byte("local:pw:123"))
			fmt.Fprintf(conn, "CONNECT early.invalid:80 HTTP/1.1\r\nHost: early.invalid:80\r\nProxy-Authorization: Basic %s\r\n\r\nGET /hello HTTP/1.1\r\nHost: group-target.invalid\r\n\r\n", basic)
			reader := bufio.NewReader(conn)
			resp, err := stdhttp.ReadResponse(reader, &stdhttp.Request{Method: "CONNECT"})
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("CONNECT failed: %v %v", resp, err)
			}
			resp, err = stdhttp.ReadResponse(reader, &stdhttp.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != "tunneled" {
				t.Fatalf("pipelined data: %q, %v", body, err)
			}
		})
	}

	addr := startGroupProxyTest(t, "local", "pw", parent.URL)
	if status, _ := getViaGroupProxy(t, "http", addr, "pw"); status != 502 {
		t.Fatalf("upstream authentication error returned %d", status)
	}
	if status, _ := getViaGroupProxy(t, "http", addr, "wrong"); status != 407 {
		t.Fatalf("client authentication error returned %d", status)
	}
	for _, tt := range []struct{ request, reply string }{
		{"\x05\x01\x00", "\x05\xff"},
		{"\x05\x01\x02\x01\x05local\x05wrong", "\x05\x02\x01\x01"},
	} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(conn, tt.request)
		reply := make([]byte, len(tt.reply))
		_, err = io.ReadFull(conn, reply)
		conn.Close()
		if err != nil || string(reply) != tt.reply {
			t.Errorf("SOCKS5 denial: %x, %v", reply, err)
		}
	}
}

func TestGroupRoundRobinAndFailover(t *testing.T) {
	var parents []string
	for _, name := range []string{"A", "B"} {
		id := name
		s := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) { io.WriteString(w, id) }))
		t.Cleanup(s.Close)
		parents = append(parents, s.URL)
	}
	// The third connection starts at the unavailable third parent and wraps to A.
	failed := httptest.NewServer(stdhttp.NotFoundHandler())
	failed.Close()
	addr := startGroupProxyTest(t, "local", "pw", append(parents, failed.URL)...)
	for _, want := range []string{"A", "B", "A"} {
		if status, body := getViaGroupProxy(t, "http", addr, "pw"); status != 200 || strings.TrimSpace(body) != want {
			t.Fatalf("round robin: %d %q, want %q", status, body, want)
		}
	}
	// A reachable destination must still fail if all parents are unavailable.
	dest := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) { t.Error("group connected directly to destination") }))
	t.Cleanup(dest.Close)
	addr = startGroupProxyTest(t, "local", "pw", failed.URL)
	u := &url.URL{Scheme: "http", Host: addr, User: url.UserPassword("local", "pw")}
	tr := &stdhttp.Transport{Proxy: stdhttp.ProxyURL(u), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&stdhttp.Client{Transport: tr, Timeout: 2 * time.Second}).Get(dest.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("all parents down: %d", resp.StatusCode)
	}
}

func TestGroupShutdownClosesTunnel(t *testing.T) {
	upstreamClosed := make(chan struct{})
	parent := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		conn, _, err := stdhttp.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer close(upstreamClosed)
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(io.Discard, conn)
	}))
	defer parent.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		serveGroupConn(ctx, server, proxyGroup{Upstreams: []string{parent.URL}}, func() uint64 { return 0 }, func(u, p string) bool { return u == "a" && p == "b" })
	}()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(client, "CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid:443\r\nProxy-Authorization: Basic YTpi\r\n\r\n")
	resp, err := stdhttp.ReadResponse(bufio.NewReader(client), &stdhttp.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	cancel()
	for _, done := range []<-chan struct{}{stopped, upstreamClosed} {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("group tunnel still open after cancellation")
		}
	}
}

func TestChainedGroupRoutes(t *testing.T) {
	var exits []string
	for _, label := range []string{"exit-one", "exit-two"} {
		label := label
		s := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Header.Get(groupRouteHeader) != "" || r.Header.Get("Proxy-Authorization") != "" {
				t.Error("peer selector or local proxy credentials reached an exit")
			}
			if r.Method != stdhttp.MethodConnect {
				w.Header().Set(groupRouteHeader, "private response")
				w.WriteHeader(stdhttp.StatusEarlyHints)
				w.Header().Set("Trailer", groupRouteHeader)
				io.WriteString(w, label)
				w.Header().Set(groupRouteHeader, "private trailer")
				return
			}
			conn, rw, err := stdhttp.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			// A tunneled HTTP request originates from the client.
			inner, err := stdhttp.ReadRequest(rw.Reader)
			if err != nil {
				t.Error(err)
				return
			}
			inner.Body.Close()
			if inner.Header.Get(groupRouteHeader) != "" || inner.Header.Get("Proxy-Authorization") != "" {
				t.Error("selector or credentials reached the origin")
			}
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(label), label)
		}))
		t.Cleanup(s.Close)
		exits = append(exits, s.URL)
	}
	// The peer's fixed second exit accepts authenticated SOCKS5h.
	socksExit := startGroupProxyTest(t, "exit", "se:cret", exits[1])
	exits[1] = (&url.URL{Scheme: "socks5h", Host: socksExit, User: url.UserPassword("exit", "se:cret")}).String()
	closed := httptest.NewServer(stdhttp.NotFoundHandler())
	closed.Close()
	g := proxyGroup{ID: 17, Upstreams: append(exits, closed.URL), nodeKey: new([32]byte)}
	nodes := groupCatalogNodes(g)
	peerAddr := startGroupProxyConfig(t, "peer", "peer-password", g)
	host, port, err := net.SplitHostPort(peerAddr)
	if err != nil {
		t.Fatal(err)
	}
	bind, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	newEntry := func(mode, node string, groupID int64) string {
		return startGroupProxyConfig(t, "local", "entry-password", proxyGroup{ID: 18, Chain: &groupChain{
			GroupID: groupID, Mode: mode, NodeID: node, Port: bind,
			ProxyHost: host, ProxyUser: "peer", ProxyPassword: "peer-password",
		}})
	}
	fixed := newEntry("fixed", nodes[1].ID, g.ID)
	for _, scheme := range []string{"http", "socks5"} {
		if status, body := getViaGroupProxy(t, scheme, fixed, "entry-password"); status != 200 || body != "exit-two" {
			t.Fatalf("%s through fixed entry: %d %q", scheme, status, body)
		}
	}
	// The same fixed selection also applies when the client issues CONNECT.
	conn, err := net.Dial("tcp", fixed)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	token := base64.StdEncoding.EncodeToString([]byte("local:entry-password"))
	fmt.Fprintf(conn, "CONNECT target.invalid:443 HTTP/1.1\r\nHost: target.invalid:443\r\nProxy-Authorization: Basic %s\r\n\r\nGET / HTTP/1.1\r\nHost: target.invalid\r\n\r\n", token)
	rd := bufio.NewReader(conn)
	resp, err := stdhttp.ReadResponse(rd, &stdhttp.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT to entry: %v %v", resp, err)
	}
	resp, err = stdhttp.ReadResponse(rd, &stdhttp.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "exit-two" {
		t.Fatalf("CONNECT selected %q, %v", body, err)
	}

	// Unavailable, removed and cross-group fixed selectors never use a substitute.
	for _, entry := range []string{newEntry("fixed", nodes[2].ID, g.ID), newEntry("fixed", "unknown", g.ID), newEntry("fixed", nodes[0].ID, 99)} {
		if status, _ := getViaGroupProxy(t, "http", entry, "entry-password"); status != 502 {
			t.Fatalf("invalid or unavailable route returned %d", status)
		}
	}
	roundRobin := newEntry("round_robin", "", g.ID)
	random := newEntry("random", "", g.ID)
	if status, body := getViaGroupProxy(t, "http", roundRobin, "entry-password"); status != 200 || body != "exit-one" {
		t.Fatalf("first round robin request: %d %q", status, body)
	}
	if status, body := getViaGroupProxy(t, "http", random, "entry-password"); status != 200 || (body != "exit-one" && body != "exit-two") {
		t.Fatalf("random request: %d %q", status, body)
	}
	if status, body := getViaGroupProxy(t, "http", fixed, "entry-password"); status != 200 || body != "exit-two" {
		t.Fatalf("interleaved fixed request: %d %q", status, body)
	}
	if status, _ := getViaGroupProxy(t, "http", peerAddr, "wrong"); status != 407 {
		t.Fatalf("interleaved invalid authentication: %d", status)
	}
	if status, body := getViaGroupProxy(t, "http", roundRobin, "entry-password"); status != 200 || body != "exit-two" {
		t.Fatalf("interleaving changed round robin position: %d %q", status, body)
	}

	// Send the header directly and verify authentication precedes selection.
	get := func(addr, user, pass string, routes ...string) int {
		t.Helper()
		u := &url.URL{Scheme: "http", Host: addr}
		tr := &stdhttp.Transport{Proxy: stdhttp.ProxyURL(u), DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		req, err := stdhttp.NewRequest("GET", "http://group-target.invalid/hello", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", groupPeerAuthScheme+" "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		for _, route := range routes {
			req.Header.Add(groupRouteHeader, route)
		}
		ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
				if h.Get(groupRouteHeader) != "" {
					t.Error("private response header reached client in early hints")
				}
				return nil
			},
		})
		resp, err := (&stdhttp.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.Header.Get(groupRouteHeader) != "" || resp.Trailer.Get(groupRouteHeader) != "" {
			t.Error("private peer response header reached the client")
		}
		return resp.StatusCode
	}
	route := "17 fixed " + nodes[0].ID
	if status := get(peerAddr, "peer", "wrong", route); status != 407 {
		t.Errorf("unauthenticated selection: %d", status)
	}
	if status := get(peerAddr, "peer", "peer-password", route); status != 200 {
		t.Errorf("authenticated local selection: %d", status)
	}
	if status := get(peerAddr, "peer", "peer-password", route, route); status != 502 {
		t.Errorf("ambiguous selection: %d", status)
	}
	if status := get(fixed, "local", "entry-password", route); status != 502 {
		t.Errorf("nested or spoofed selection: %d", status)
	}
}

func TestChainedGroupRejectsIncompatiblePeer(t *testing.T) {
	for _, status := range []int{stdhttp.StatusOK, stdhttp.StatusProxyAuthRequired} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			requests := make(chan string, 4)
			peer := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				if r.RequestURI != "*" || r.Method != stdhttp.MethodOptions || r.Header.Get(groupRouteHeader) != "" || r.Header.Get("Proxy-Authorization") != groupPeerAuthScheme {
					t.Error("incompatible peer received credentials, selector, or an application request")
				}
				requests <- r.Method
				w.Header().Set("Proxy-Authenticate", `Basic realm="old proxy"`)
				w.WriteHeader(status)
			}))
			peer.Config.DisableGeneralOptionsHandler = true
			peer.Start()
			t.Cleanup(peer.Close)
			addr := peer.Listener.Addr().(*net.TCPAddr)
			entry := startGroupProxyConfig(t, "local", "pw", proxyGroup{Chain: &groupChain{
				GroupID: 2, Mode: "fixed", NodeID: "chosen",
				ProxyHost: addr.IP.String(), Port: addr.Port, ProxyUser: "not-sent", ProxyPassword: "not-sent",
			}})
			if got, _ := getViaGroupProxy(t, "http", entry, "pw"); got != 502 {
				t.Fatalf("incompatible peer returned %d", got)
			}
			if len(requests) != 1 {
				t.Fatalf("incompatible peer got %d requests; want only probe", len(requests))
			}
		})
	}
}
