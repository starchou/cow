package main

import (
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
	listeners   map[int64]*groupListener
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
	m := &groupManager{store: store, host: host, listeners: make(map[int64]*groupListener)}
	groups, err := m.listGroups()
	if err != nil {
		return nil, err
	}
	m.credentials.Store(&credentials)
	for _, g := range groups {
		ln, err := m.bind(g)
		if err != nil {
			m.Close()
			return nil, err
		}
		m.start(g, ln)
	}
	return m, nil
}

func (m *groupManager) bind(g proxyGroup) (net.Listener, error) {
	if err := validateProxyGroup(g); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(m.host, strconv.Itoa(g.Port)))
	if err != nil {
		return nil, fmt.Errorf("无法监听分组端口 %d：%w", g.Port, err)
	}
	return ln, nil
}

func (m *groupManager) start(g proxyGroup, ln net.Listener) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &groupListener{Listener: ln, cancel: cancel}
	l.group.Store(&g)
	next := func() uint64 { return l.next.Add(1) - 1 }
	m.listeners[g.ID] = l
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

func (m *groupManager) proxyUsername() string { return m.credentials.Load().Username }

func (m *groupManager) setProxyCredentials(user, password string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	c, err := m.store.setProxyCredentials(user, password)
	if err == nil {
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
	current := m.listeners[g.ID]
	if g.ID != 0 && current == nil {
		return 0, errors.New("分组不存在")
	}
	// Reserve a new port before committing so a failed edit keeps the old group online.
	var ln net.Listener
	if current == nil || current.group.Load().Port != g.Port {
		var err error
		ln, err = m.bind(g)
		if err != nil {
			return 0, err
		}
	}
	id, err := m.store.saveGroup(g)
	if err != nil {
		if ln != nil {
			ln.Close()
		}
		return 0, err
	}
	g.ID = id
	g.nodeKey = &m.store.nodeKey
	g.Upstreams = append([]string(nil), g.Upstreams...)
	if g.Chain != nil {
		chain := *g.Chain
		g.Chain = &chain
	}
	if ln == nil {
		current.group.Store(&g)
	} else {
		if current != nil {
			current.stop()
		}
		m.start(g, ln)
	}
	return id, nil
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
	if l := m.listeners[id]; l != nil {
		l.stop()
		delete(m.listeners, id)
	}
	return nil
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
