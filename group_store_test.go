package main

import (
	"bytes"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestGroupStoreLegacyAndChainRoutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.sqlite3")
	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacyDB.Exec(`
		CREATE TABLE group_settings (id INTEGER PRIMARY KEY CHECK(id = 1), admin_hash BLOB NOT NULL,
			proxy_username TEXT NOT NULL DEFAULT '', proxy_hash BLOB);
		CREATE TABLE proxy_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
			port INTEGER NOT NULL UNIQUE CHECK(port BETWEEN 1 AND 65535), upstreams TEXT NOT NULL);
		INSERT INTO proxy_groups (id, name, port, upstreams) VALUES
			(9, '香港', 9001, '["http://one:8000","socks5://two:1080"]')`)
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := hashGroupPassword("old-admin")
	if err != nil {
		t.Fatal(err)
	}
	proxyHash, err := hashGroupPassword("old-proxy-pass")
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacyDB.Exec("INSERT INTO group_settings VALUES(1, ?, 'old-client', ?)", oldHash, proxyHash)
	legacyDB.Close()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openGroupStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	creds, err := s.proxyCredentials()
	if err != nil || !creds.valid("old-client", "old-proxy-pass") || !s.checkAdminPassword("old-admin") {
		t.Fatal("migration lost an existing account")
	}
	legacy := proxyGroup{ID: 9, Name: "香港", Port: 9001, Upstreams: []string{"http://one:8000", "socks5://two:1080"}}
	check := func(s *groupStore, expected proxyGroup) {
		t.Helper()
		groups, err := s.listGroups()
		if err != nil || !reflect.DeepEqual(groups, []proxyGroup{expected}) {
			t.Fatalf("unexpected persisted route: %v", err)
		}
	}
	check(s, legacy)
	key := s.nodeKey
	if key == [32]byte{} {
		t.Fatal("missing server node key")
	}
	chained := legacy
	chained.Upstreams = nil
	chained.Chain = &groupChain{APIURL: "https://api.example/api/groups", GroupName: "美国", GroupID: 5, Mode: chainFixed,
		NodeID: strings.Repeat("ad", 16), NodeLabel: "http://b:8000", ProxyHost: "2001:db8::1", Port: 9005, ProxyUser: "remote", ProxyPassword: "proxy-pass"}
	if id, err := s.saveGroup(chained); err != nil || id != legacy.ID {
		t.Fatalf("convert existing group: %v", err)
	}
	check(s, chained)
	mixed := legacy
	mixed.Chain = chained.Chain
	if _, err := s.saveGroup(mixed); err == nil {
		t.Fatal("accepted ambiguous route")
	}
	check(s, chained)
	s.Close()
	s, err = openGroupStore(path, "new-admin")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check(s, chained)
	if s.nodeKey != key {
		t.Fatal("admin password change invalidated node identities")
	}
	if _, err := s.saveGroup(legacy); err != nil {
		t.Fatal(err)
	}
	check(s, legacy)
}

func TestGroupChainValidation(t *testing.T) {
	for _, api := range []string{"https://localhost", "http://[::1]:8080/api/groups", "https://api.host.local./prefix/api/groups"} {
		if err := validateChainAPIURL(api); err != nil {
			t.Errorf("reject valid API URL: %v", err)
		}
	}
	for _, api := range []string{"socks5://host:1080", "https://admin:secret@host/api", "https://host/path?secret", "https://host/path#", "http://host:0", "http://host:65536", "http://host:", "http://::1:8180", "http://[localhost]", "https:///api"} {
		if err := validateChainAPIURL(api); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("expected safe API URL validation error, got %v", err)
		}
	}
	c := groupChain{APIURL: "http://api.example", GroupName: "香港", GroupID: 1, ProxyHost: "localhost", Port: 8888, ProxyUser: "client", ProxyPassword: "secret"}
	for _, mode := range []string{chainRoundRobin, chainRandom} {
		c.Mode = mode
		if err := c.validate(); err != nil {
			t.Fatalf("rejected %s: %v", mode, err)
		}
	}
	for _, change := range []func(*groupChain){
		func(c *groupChain) { c.Port = 0 },
		func(c *groupChain) { c.GroupID = -1 },
		func(c *groupChain) { c.ProxyHost = "host:6543" },
		func(c *groupChain) { c.ProxyHost = "" },
		func(c *groupChain) { c.ProxyUser = "" },
		func(c *groupChain) { c.Mode = "other" },
		func(c *groupChain) { c.Mode = chainFixed },
		func(c *groupChain) { c.Mode, c.NodeID = chainFixed, strings.Repeat("AB", 16) },
		func(c *groupChain) {
			c.Mode, c.NodeID, c.NodeLabel = chainFixed, strings.Repeat("ab", 16), "http://user:secret@host"
		},
		func(c *groupChain) { c.NodeID = strings.Repeat("ab", 16) },
	} {
		invalid := c
		change(&invalid)
		if err := invalid.validate(); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("expected safe route validation error, got %v", err)
		}
	}
}

func TestGroupStoreDatabaseURL(t *testing.T) {
	for path, want := range map[string]string{
		"C:/Cow 代理/a#b.db":    "/C:/Cow 代理/a#b.db",
		"//server/share/a.db": "//server/share/a.db",
		"/tmp/output?1.db":    "/tmp/output?1.db",
	} {
		u, err := url.Parse(groupDatabaseURL(path))
		if err != nil || u.Scheme != "file" || u.Host != "" || u.Path != want || u.Fragment != "" {
			t.Errorf("invalid SQLite URI for %q: %v, %v", path, u, err)
		}
	}
}

func TestGroupStorePersistence(t *testing.T) {
	t.Setenv("COW_GROUP_ADMIN_PASSWORD", "")
	path := filepath.Join(t.TempDir(), "子目录", "group #1.sqlite3")
	const admin = "private-admin-password"
	if s, err := openGroupStore(path, ""); err == nil {
		s.Close()
		t.Fatal("empty bootstrap password accepted")
	}
	s, err := openGroupStore(path, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	empty, err := s.proxyCredentials()
	if err != nil || empty.valid("", "") {
		t.Fatalf("unexpected initial credentials: %v", err)
	}
	if !s.checkAdminPassword(admin) || s.checkAdminPassword(admin+"!") {
		t.Fatal("incorrect admin verification")
	}
	// Distinguish two SOCKS5 passwords that share bcrypt's first 72 bytes.
	pass := strings.Repeat("p", 80) + "1"
	creds, err := s.setProxyCredentials("shared", pass)
	if err != nil || !creds.valid("shared", pass) || creds.valid("shared", pass[:80]+"2") {
		t.Fatalf("incorrect freshly saved credentials: %v", err)
	}
	if _, err := s.setProxyCredentials("bad:user", "pw"); err == nil {
		t.Fatal("accepted username that HTTP Basic cannot encode")
	}
	group := proxyGroup{Name: "香港", Port: 9001, Upstreams: []string{"socks5://[::1]:1080", "http://user:p%40ss@localhost:8080"}}
	if group.ID, err = s.saveGroup(group); err != nil {
		t.Fatal(err)
	}
	for _, duplicate := range []proxyGroup{
		{Name: "香港", Port: 9002, Upstreams: group.Upstreams},
		{Name: "美国", Port: 9001, Upstreams: group.Upstreams},
	} {
		if _, err := s.saveGroup(duplicate); err == nil {
			t.Fatal("accepted duplicate name or port")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openGroupStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	groups, err := s.listGroups()
	if err != nil || !reflect.DeepEqual(groups, []proxyGroup{group}) {
		t.Fatalf("incorrect restored groups: %v", err)
	}
	creds, err = s.proxyCredentials()
	if err != nil || creds.valid("guest", pass) || creds.valid("shared", pass[:80]+"2") || !creds.valid("shared", pass) || !s.checkAdminPassword(admin) {
		t.Fatalf("incorrect restored credentials: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("database permissions %v", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(raw, []byte("SQLite format 3\x00")) || bytes.Contains(raw, []byte(admin)) || bytes.Contains(raw, []byte(pass)) {
		t.Fatalf("unexpected database format or password exposure: %v", err)
	}
	group.Name = "新加坡"
	group.Port++
	group.Upstreams = group.Upstreams[1:]
	if id, err := s.saveGroup(group); err != nil || id != group.ID {
		t.Fatalf("update: id=%d, err=%v", id, err)
	}
	groups, err = s.listGroups()
	if err != nil || !reflect.DeepEqual(groups, []proxyGroup{group}) {
		t.Fatalf("incorrect updated groups: %v", err)
	}
	if err := s.deleteGroup(group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.saveGroup(group); err == nil {
		t.Fatal("updated missing group")
	}
	if err := s.deleteGroup(group.ID); err == nil {
		t.Fatal("deleted missing group")
	}
}

func TestGroupAdminPasswordOnRestart(t *testing.T) {
	t.Setenv("COW_GROUP_ADMIN_PASSWORD", "legacy")
	path := filepath.Join(t.TempDir(), "groups.sqlite3")
	open := func(password string) *groupStore {
		t.Helper()
		s, err := openGroupStore(path, password)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open("")
	if !s.checkAdminPassword("legacy") {
		t.Fatal("legacy environment could not initialize a new database")
	}
	if _, err := s.setProxyCredentials("client", "proxy-password"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open("from-rc")
	if !s.checkAdminPassword("from-rc") || s.checkAdminPassword("legacy") {
		t.Fatal("configured password did not replace the previous password")
	}
	creds, err := s.proxyCredentials()
	if err != nil || !creds.valid("client", "proxy-password") {
		t.Fatal("changing the admin password affected the proxy account")
	}
	s.Close()
	s = open("")
	defer s.Close()
	if !s.checkAdminPassword("from-rc") || s.checkAdminPassword("legacy") {
		t.Fatal("restart without a configured password lost the stored password")
	}
}

func TestGroupStoreUpstreamValidation(t *testing.T) {
	for _, raw := range []string{"socks5://u%3Av:password@localhost:1080", "http://name:@localhost:8000", "http://name:" + strings.Repeat("s", 256) + "@localhost:8000"} {
		if err := validateProxyGroup(proxyGroup{Name: "美国", Port: 10000, Upstreams: []string{raw}}); err != nil {
			t.Fatalf("rejected valid upstream credentials: %v", err)
		}
	}
	for _, raw := range []string{
		"", "https://localhost:8080", "socks5://localhost", "http://:8080", "http://localhost:65536", "http://localhost:bad",
		"socks5://localhost:1?q", "http://localhost:1/#", "http://localhost:80/path", "http://localhost:80/%2f",
		"socks5://privatepass@localhost:1080", "http://a%3Ab:privatepass@localhost:8080", "http://u:privatepass%0d@localhost:1",
	} {
		err := validateProxyGroup(proxyGroup{Name: "美国", Port: 10000, Upstreams: []string{raw}})
		if err == nil || strings.Contains(err.Error(), "privatepass") {
			t.Fatalf("expected safe error, got %v", err)
		}
	}
}
