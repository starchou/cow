package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	stdhttp "net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type groupListener struct {
	net.Listener
	cancel context.CancelFunc
	group  atomic.Pointer[proxyGroup]
	next   atomic.Uint64
}

func (l *groupListener) stop() {
	l.cancel()
	l.Close()
}

type groupManager struct {
	store       *groupStore
	host        string
	credentials atomic.Pointer[groupCredentials]
	mu          sync.Mutex
	listeners   map[int]*groupListener // keyed by listening port
	closed      bool
	wg          sync.WaitGroup
}

func newGroupManager(store *groupStore, host string) (*groupManager, error) {
	if net.ParseIP(host) == nil {
		return nil, errors.New("groupBindIP 需要填写本机 IPv4 或 IPv6 地址")
	}
	credentials, err := store.proxyCredentials()
	if err != nil {
		return nil, err
	}
	m := &groupManager{store: store, host: host, listeners: make(map[int]*groupListener)}
	groups, err := m.listGroups()
	if err != nil {
		return nil, err
	}
	m.credentials.Store(&credentials)
	for _, g := range groups {
		g.peerNodePositions = lazyPeerNodeIndex(g)
		for _, b := range g.Bindings {
			ln, err := m.bind(b.Port)
			if err != nil {
				m.Close()
				return nil, err
			}
			m.start(g.forPort(b), ln)
		}
	}
	return m, nil
}

func lazyPeerNodeIndex(g proxyGroup) func() map[string]int {
	if g.Chain != nil {
		return nil
	}
	return sync.OnceValue(func() map[string]int { return indexPeerNodes(g) })
}

func (g proxyGroup) forPort(b groupPort) proxyGroup {
	g.Port, g.policy = b.Port, b
	if g.Chain != nil {
		g.Chain = g.chainForPort(b)
	}
	return g
}

func (m *groupManager) bind(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(m.host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("无法监听分组端口 %d：%w", port, err)
	}
	return ln, nil
}

func (m *groupManager) start(g proxyGroup, ln net.Listener) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &groupListener{Listener: ln, cancel: cancel}
	l.group.Store(&g)
	next := func() uint64 { return l.next.Add(1) - 1 }
	m.listeners[g.Port] = l
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				errl.Printf("group %d accept: %v", l.group.Load().ID, err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
					continue
				}
			}
			group := *l.group.Load()
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				serveGroupConn(ctx, conn, group, next, m.authenticate)
			}()
		}
	}()
}

func (m *groupManager) authenticate(user, password string) bool {
	return m.credentials.Load().valid(user, password)
}

func (m *groupManager) checkAdminPassword(password string) bool {
	return m.store.checkAdminPassword(password)
}

func (m *groupManager) listGroups() ([]proxyGroup, error) {
	groups, err := m.store.listGroups()
	for i := range groups {
		groups[i].nodeKey = &m.store.nodeKey
	}
	return groups, err
}

func (m *groupManager) setProxyCredentials(user, password string) error {
	return m.changeProxyAccount("", user, password)
}

func (m *groupManager) changeProxyAccount(action, user, password string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	c, err := m.store.changeProxyAccount(action, user, password)
	if err == nil {
		old := *m.credentials.Load()
		for name, p := range c {
			if previous := old[name]; previous != nil && bytes.Equal(previous.hash, p.hash) {
				c[name] = previous
			}
		}
		m.credentials.Store(&c)
	}
	return err
}

func (m *groupManager) saveGroup(g proxyGroup) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, net.ErrClosed
	}
	g = g.normalized()
	if err := validateProxyGroup(g); err != nil {
		return 0, err
	}
	// Reserve every new port before committing anything. One busy port must
	// leave all previous listeners and their policies usable.
	pending := make(map[int]net.Listener)
	defer func() {
		for _, ln := range pending {
			ln.Close()
		}
	}()
	wanted := make(map[int]bool)
	for _, binding := range g.Bindings {
		port := binding.Port
		wanted[port] = true
		if l := m.listeners[port]; l != nil {
			if l.group.Load().ID != g.ID {
				return 0, fmt.Errorf("端口 %d 已分配给其他分组", port)
			}
			continue
		}
		ln, err := m.bind(port)
		if err != nil {
			return 0, err
		}
		pending[port] = ln
	}
	saved, err := m.store.persistGroup(g)
	if err != nil {
		return 0, err
	}
	saved.nodeKey = &m.store.nodeKey
	saved.NodeIDs = append([]int64(nil), saved.NodeIDs...)
	saved.Upstreams = append([]string(nil), saved.Upstreams...)
	saved.Bindings = append([]groupPort(nil), saved.Bindings...)
	saved.Tags = append([]string(nil), saved.Tags...)
	saved.peerNodePositions = lazyPeerNodeIndex(saved)
	for _, b := range saved.Bindings {
		group := saved.forPort(b)
		if ln := pending[b.Port]; ln != nil {
			m.start(group, ln)
			delete(pending, b.Port)
		} else {
			m.listeners[b.Port].group.Store(&group)
		}
	}
	m.stopGroupPorts(saved.ID, wanted)
	return saved.ID, nil
}

func (m *groupManager) deleteGroup(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	if err := m.store.deleteGroup(id); err != nil {
		return err
	}
	m.stopGroupPorts(id, nil)
	return nil
}

func (m *groupManager) stopGroupPorts(groupID int64, keep map[int]bool) {
	for port, l := range m.listeners {
		if l.group.Load().ID == groupID && !keep[port] {
			l.stop()
			delete(m.listeners, port)
		}
	}
}

func (m *groupManager) Close() {
	m.mu.Lock()
	m.closed = true
	for id, l := range m.listeners {
		l.stop()
		delete(m.listeners, id)
	}
	m.mu.Unlock()
	m.wg.Wait()
}

func runGroupMode(ctx context.Context, c Config) error {
	admin, err := net.Listen("tcp", c.GroupAdminAddr)
	if err != nil {
		return fmt.Errorf("后台监听失败：%w", err)
	}
	defer admin.Close()
	store, err := openGroupStore(c.GroupDBFile, c.GroupAdminPassword)
	if err != nil {
		return err
	}
	defer store.Close()
	m, err := newGroupManager(store, c.GroupBindIP)
	if err != nil {
		return err
	}
	defer m.Close()
	handler, err := newGroupAdmin(m)
	if err != nil {
		return err
	}
	server := &stdhttp.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	info.Printf("分组管理后台 http://%s/，分组监听 IP %s", admin.Addr(), c.GroupBindIP)
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(admin) }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			server.Close()
			return err
		}
		return nil
	}
}
