package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"math/rand"
	"net"
	stdhttp "net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const groupHandshakeTimeout = 15 * time.Second
const groupRouteHeader = "X-Cow-Group-Route"
const groupPeerAuthScheme = "Cow-Chain"
const groupPeerChallenge = `Cow-Chain realm="COW group", version="1"`

// The selector is sent only to the configured COW peer. Connection names it
// explicitly so an HTTP intermediary will also treat it as hop-by-hop.
func (c *groupChain) setRouteHeader(h stdhttp.Header) {
	if c == nil {
		return
	}
	route := strconv.FormatInt(c.GroupID, 10) + " " + c.Mode
	if c.Mode == "fixed" {
		route += " " + c.NodeID
	}
	h.Set("Proxy-Authorization", c.authorization())
	h.Set(groupRouteHeader, route)
	h.Add("Connection", groupRouteHeader)
}

func (c *groupChain) authorization() string {
	return groupPeerAuthScheme + " " + base64.StdEncoding.EncodeToString([]byte(c.ProxyUser+":"+c.ProxyPassword))
}

// Check on this connection before revealing a destination or sending its request.
// A generic forward proxy can accept any authentication scheme and ignore hints.
func checkGroupPeer(conn net.Conn, host string) error {
	req := &stdhttp.Request{Method: stdhttp.MethodOptions, URL: &url.URL{Path: "*"}, Host: host, Header: make(stdhttp.Header)}
	req.Header.Set("Proxy-Authorization", groupPeerAuthScheme)
	if err := req.Write(conn); err != nil {
		return err
	}
	resp, err := stdhttp.ReadResponse(bufio.NewReader(io.LimitReader(conn, 64<<10)), req)
	if err != nil {
		return err
	}
	if resp.StatusCode != stdhttp.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != groupPeerChallenge || resp.ContentLength != 0 || resp.Close {
		return errors.New("upstream does not support COW group selection")
	}
	return nil
}

func (g proxyGroup) peerNodePosition(id string) (int, bool) {
	if g.peerNodePositions != nil {
		i, ok := g.peerNodePositions()[id]
		return i, ok
	}
	for i, node := range groupCatalogNodes(g) {
		if node.ID == id {
			return i, true
		}
	}
	return 0, false
}

func (g proxyGroup) singleUpstream(i int) proxyGroup {
	g.Upstreams = g.Upstreams[i : i+1]
	g.peerNodePositions = nil // The index describes the complete immutable pool.
	return g
}

// A selector may address only the receiving listener's own local nodes.
func selectedGroupRoute(g proxyGroup, next func() uint64, selector []string) (proxyGroup, uint64, bool) {
	if len(selector) == 0 {
		if g.Chain != nil {
			return g, 0, true
		}
		if len(g.Upstreams) == 0 {
			return g, 0, false
		}
		switch g.policy.Mode {
		case chainFixed:
			i := slices.Index(g.NodeIDs, g.policy.FixedNodeID)
			if i < 0 || i >= len(g.Upstreams) {
				return g, 0, false
			}
			return g.singleUpstream(i), 0, true
		case chainRandom:
			return g, uint64(rand.Intn(len(g.Upstreams))), true
		}
		return g, next(), true
	}
	if len(selector) != 1 || g.Chain != nil || g.ID <= 0 || len(g.Upstreams) == 0 {
		return g, 0, false
	}
	fields := strings.Fields(selector[0])
	if len(fields) < 2 || fields[0] != strconv.FormatInt(g.ID, 10) {
		return g, 0, false
	}
	// A peer can narrow a pool to one node, but cannot broaden a fixed port.
	if g.policy.Mode == chainFixed {
		i := slices.Index(g.NodeIDs, g.policy.FixedNodeID)
		if i < 0 || i >= len(g.Upstreams) {
			return g, 0, false
		}
		valid := (fields[1] == chainRoundRobin || fields[1] == chainRandom) && len(fields) == 2
		if fields[1] == chainFixed && len(fields) == 3 {
			peerPosition, found := g.peerNodePosition(fields[2])
			valid = found && peerPosition == i
		}
		if valid {
			return g.singleUpstream(i), 0, true
		}
		return g, 0, false
	}
	switch fields[1] {
	case "round_robin":
		if len(fields) == 2 {
			return g, next(), true
		}
	case "random":
		if len(fields) == 2 {
			return g, uint64(rand.Intn(len(g.Upstreams))), true
		}
	case "fixed":
		if len(fields) == 3 {
			if i, ok := g.peerNodePosition(fields[2]); ok {
				return g.singleUpstream(i), 0, true
			}
		}
	}
	return g, 0, false
}

func serveGroupConn(ctx context.Context, conn net.Conn, g proxyGroup, next func() uint64, authenticate func(string, string) bool) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(groupHandshakeTimeout))
	var prefix [1]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return
	}
	stream := &bufferedNetConn{conn, io.MultiReader(bytes.NewReader(prefix[:]), conn)}
	if prefix[0] == socks5Version {
		c := newClientConn(stream, nil)
		defer c.Close()
		check := func(user, password string) error {
			if !authenticate(user, password) {
				return errAuthRequired
			}
			return nil
		}
		if _, err := c.selectSocks5Method(nil, check); err != nil {
			return
		}
		req, err := c.parseSocks5Request()
		if err != nil {
			c.writeSocks5Reply(socksReplyFromError(err), nil)
			return
		}
		if req.cmd != socks5CmdConnect {
			c.writeSocks5Reply(socks5StatusCmdUnsupported, nil)
			return
		}
		conn.SetDeadline(time.Time{})
		up, _, err := openGroupStream(ctx, g, next, nil, req.hostPort, true)
		if err != nil {
			c.writeSocks5Reply(socksReplyFromError(err), nil)
			return
		}
		defer up.Close()
		if err := c.writeSocks5Reply(socks5StatusSucceeded, nil); err == nil {
			relayGroupTunnel(ctx, conn, c.bufRd, up)
		}
		return
	}

	conn.SetDeadline(time.Time{})
	listener := &groupHTTPConn{Conn: stream, done: make(chan struct{})}
	server := stdhttp.Server{
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            groupHandshakeTimeout,
		IdleTimeout:                  time.Minute,
		BaseContext:                  func(net.Listener) context.Context { return ctx },
		Handler: stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			serveGroupHTTP(w, r, g, next, authenticate)
		}),
	}
	server.Serve(listener)
}

// net/http owns HTTP framing, keep-alive, and header size limits after multiplexing.
type groupHTTPConn struct {
	net.Conn
	accepted  bool
	done      chan struct{}
	closeOnce sync.Once
}

func (c *groupHTTPConn) Addr() net.Addr { return c.LocalAddr() }

func (c *groupHTTPConn) Accept() (net.Conn, error) {
	if !c.accepted {
		c.accepted = true
		return c, nil
	}
	<-c.done
	return nil, net.ErrClosed
}

func (c *groupHTTPConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.done) })
	return err
}

func serveGroupHTTP(w stdhttp.ResponseWriter, r *stdhttp.Request, g proxyGroup, next func() uint64, authenticate func(string, string) bool) {
	authorization := r.Header.Get("Proxy-Authorization")
	if r.Method == stdhttp.MethodOptions && r.RequestURI == "*" && authorization == groupPeerAuthScheme {
		// Advertise only a challenge, never an address, node ID, or credential.
		w.Header().Set("Proxy-Authenticate", groupPeerChallenge)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(stdhttp.StatusProxyAuthRequired)
		return
	}
	scheme, encoded, _ := strings.Cut(authorization, " ")
	plain, err := base64.StdEncoding.DecodeString(encoded)
	user, password, ok := strings.Cut(string(plain), ":")
	authScheme := "Basic"
	selectors := r.Header.Values(groupRouteHeader)
	if len(selectors) != 0 {
		authScheme = groupPeerAuthScheme
	}
	if !strings.EqualFold(scheme, authScheme) || err != nil || !ok || !authenticate(user, password) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="COW group", charset="UTF-8"`)
		stdhttp.Error(w, "Proxy authentication required", stdhttp.StatusProxyAuthRequired)
		return
	}
	r.Header.Del(groupRouteHeader)
	r.Trailer.Del(groupRouteHeader)
	tunnel := r.Method == stdhttp.MethodConnect
	target := r.Host
	if !tunnel {
		if r.URL.Scheme != "http" || r.URL.Hostname() == "" {
			stdhttp.Error(w, "Expected an absolute HTTP URL", stdhttp.StatusBadRequest)
			return
		}
		port := r.URL.Port()
		if port == "" {
			port = "80"
		}
		target = net.JoinHostPort(r.URL.Hostname(), port)
	}
	up, parent, err := openGroupStream(r.Context(), g, next, selectors, target, tunnel)
	if err != nil {
		stdhttp.Error(w, "Group upstream unavailable", stdhttp.StatusBadGateway)
		return
	}
	defer up.Close()
	if tunnel {
		client, rw, err := stdhttp.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
			relayGroupTunnel(r.Context(), client, rw.Reader, up)
		}
		return
	}

	// Fail over only while establishing the route. Replaying a request after
	// forwarding its body could apply a non-idempotent operation twice.
	transport := &stdhttp.Transport{
		DialContext:           func(context.Context, string, string) (net.Conn, error) { return up, nil },
		DisableCompression:    true,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	if parent.Scheme == "http" {
		transport.Proxy = stdhttp.ProxyURL(parent)
	}
	forward := httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Host = r.URL.Host
			pr.Out.URL.RawQuery = r.URL.RawQuery
			g.Chain.setRouteHeader(pr.Out.Header)
		},
		ModifyResponse: func(resp *stdhttp.Response) error {
			resp.Header.Del(groupRouteHeader)
			resp.Trailer.Del(groupRouteHeader)
			if parent.Scheme == "http" && resp.StatusCode == stdhttp.StatusProxyAuthRequired {
				return errors.New("upstream authentication failed")
			}
			return nil
		},
		ErrorHandler: func(w stdhttp.ResponseWriter, _ *stdhttp.Request, _ error) {
			stdhttp.Error(w, "Group upstream unavailable", stdhttp.StatusBadGateway)
		},
	}
	forward.ServeHTTP(groupForwardResponse{w}, r)
	// Unannounced HTTP trailers arrive only after the upstream body is read.
	w.Header().Del(groupRouteHeader)
	w.Header().Del(stdhttp.TrailerPrefix + groupRouteHeader)
}

// ReverseProxy sends informational responses before it calls ModifyResponse.
type groupForwardResponse struct{ stdhttp.ResponseWriter }

func (w groupForwardResponse) Unwrap() stdhttp.ResponseWriter { return w.ResponseWriter }
func (w groupForwardResponse) WriteHeader(code int) {
	w.Header().Del(groupRouteHeader)
	w.ResponseWriter.WriteHeader(code)
}

func openGroupStream(ctx context.Context, g proxyGroup, next func() uint64, selectors []string, target string, tunnel bool) (net.Conn, *url.URL, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, nil, errors.New("invalid target address")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, nil, errors.New("invalid target port")
	}
	// SOCKS domain fields may contain arbitrary bytes. Only an authority may
	// enter an upstream HTTP CONNECT request.
	u, err := url.Parse("http://" + target)
	if err != nil || u.Host != target || u.User != nil {
		return nil, nil, errors.New("invalid target host")
	}
	g, first, ok := selectedGroupRoute(g, next, selectors)
	if !ok {
		return nil, nil, errors.New("group route unavailable")
	}
	upstreams := g.Upstreams
	if peer := g.Chain; peer != nil {
		// Chain authentication is protocol-specific. Leaving User unset keeps
		// net/http from replacing Cow-Chain with an ordinary Basic header.
		parent := &url.URL{Scheme: "http", Host: net.JoinHostPort(peer.ProxyHost, strconv.Itoa(peer.Port))}
		upstreams = []string{parent.String()}
	}
	for i := range upstreams {
		idx := (first%uint64(len(upstreams)) + uint64(i)) % uint64(len(upstreams))
		parent, err := url.Parse(upstreams[idx])
		if err != nil || parent.Host == "" || (parent.Scheme != "http" && parent.Scheme != "socks5") {
			continue
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		dialer := net.Dialer{Timeout: groupHandshakeTimeout}
		conn, err := dialer.DialContext(ctx, "tcp", parent.Host)
		if err != nil {
			continue
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(groupHandshakeTimeout))
		var upstream net.Conn = conn
		if parent.Scheme == "socks5" {
			pass, _ := parent.User.Password()
			sp := newSocksParentAuth(parent.Host, parent.User.Username(), pass)
			err = sp.handshake(conn, &URL{Host: host, Port: port, HostPort: target})
		} else {
			if g.Chain != nil {
				err = checkGroupPeer(conn, parent.Host)
			}
			if err == nil && tunnel {
				upstream, err = groupHTTPConnect(conn, parent, target, g.Chain)
			}
		}
		stop()
		if err == nil && ctx.Err() == nil {
			conn.SetDeadline(time.Time{})
			return upstream, parent, nil
		}
		conn.Close()
	}
	return nil, nil, errors.New("no group upstream available")
}

func groupHTTPConnect(conn net.Conn, parent *url.URL, target string, chain *groupChain) (net.Conn, error) {
	req := &stdhttp.Request{Method: stdhttp.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(stdhttp.Header)}
	chain.setRouteHeader(req.Header)
	if parent.User != nil {
		password, _ := parent.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(parent.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{R: conn, N: 64 << 10}
	br := bufio.NewReader(limited)
	resp, err := stdhttp.ReadResponse(br, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 || limited.N == 0 {
		return nil, errors.New("upstream rejected CONNECT")
	}
	limited.N = math.MaxInt64
	return &bufferedNetConn{conn, br}, nil
}

func closeGroupWrite(conn net.Conn) {
	switch c := conn.(type) {
	case *bufferedNetConn:
		closeGroupWrite(c.Conn)
	case *groupHTTPConn:
		closeGroupWrite(c.Conn)
	case interface{ CloseWrite() error }:
		c.CloseWrite()
	default:
		conn.Close()
	}
}

func relayGroupTunnel(ctx context.Context, client net.Conn, clientReader io.Reader, up net.Conn) {
	stop := context.AfterFunc(ctx, func() {
		up.Close()
		client.Close()
	})
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(up, clientReader)
		closeGroupWrite(up)
	}()
	io.Copy(client, up)
	closeGroupWrite(client)
	<-done
}
