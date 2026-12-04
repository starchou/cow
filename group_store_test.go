package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Check the runtime route, including the managed node IDs allocated when an
// older URL-based group was imported.
func checkStoredGroup(t *testing.T, s *groupStore, want proxyGroup) {
	t.Helper()
	want = want.normalized()
	nodes, err := s.listNodes()
	if err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]int64)
	for _, n := range nodes {
		ids[n.URL] = n.ID
	}
	for _, raw := range want.Upstreams {
		if ids[raw] == 0 {
			t.Fatal("missing managed node for group upstream")
		}
		want.NodeIDs = append(want.NodeIDs, ids[raw])
	}
	groups, err := s.listGroups()
	if err != nil || !reflect.DeepEqual(groups, []proxyGroup{want}) {
		t.Fatalf("unexpected persisted route: %v", err)
	}
}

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
	checkStoredGroup(t, s, legacy)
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
	checkStoredGroup(t, s, chained)
	mixed := legacy
	mixed.Chain = chained.Chain
	if _, err := s.saveGroup(mixed); err == nil {
		t.Fatal("accepted ambiguous route")
	}
	checkStoredGroup(t, s, chained)
	s.Close()
	s, err = openGroupStore(path, "new-admin")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	checkStoredGroup(t, s, chained)
	if s.nodeKey != key {
		t.Fatal("admin password change invalidated node identities")
	}
	if _, err := s.saveGroup(legacy); err != nil {
		t.Fatal(err)
	}
	checkStoredGroup(t, s, legacy)
}

func TestInventoryImportsExistingChainAndSharedNodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.sqlite3")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(groupSchema); err != nil {
		t.Fatal(err)
	}
	chain := groupChain{APIURL: "http://b.example:7780", GroupName: "远端", GroupID: 10,
		Mode: chainFixed, NodeID: strings.Repeat("ab", 16), NodeLabel: "http://exit:81", Port: 9001,
		ProxyHost: "b.example", ProxyUser: "client", ProxyPassword: "peer-secret"}
	raw, err := json.Marshal(chain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO proxy_groups(id,name,port,upstreams) VALUES
		(1,'本地一',9101,'["http://one:80","http://one:80"]'),
		(2,'本地二',9102,'["http://one:80"]'),(3,'链式',9103,?)`, string(raw)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := openGroupStore(path, "admin-test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	nodes, err := s.listNodes()
	if err != nil || len(nodes) != 1 || nodes[0].Country != "" {
		t.Fatal("existing URLs were not merged into one unclassified node")
	}
	groups, err := s.listGroups()
	if err != nil || len(groups) != 3 || !reflect.DeepEqual(groups[0].NodeIDs, []int64{nodes[0].ID, nodes[0].ID}) || !reflect.DeepEqual(groups[1].NodeIDs, []int64{nodes[0].ID}) {
		t.Fatal("legacy membership was lost")
	}
	want := groupPort{Port: 9103, Mode: chainFixed, RemoteNodeID: chain.NodeID, RemoteNodeLabel: chain.NodeLabel}
	if !reflect.DeepEqual(groups[2].Chain, &chain) || !reflect.DeepEqual(groups[2].Bindings, []groupPort{want}) {
		t.Fatal("legacy chain lost its remote settings or fixed port")
	}
	summaries, err := s.groupSummaries()
	if err != nil || len(summaries) != len(groups) {
		t.Fatalf("group overview: %v", err)
	}
	for i, g := range groups {
		item := summaries[i]
		remote := ""
		if g.Chain != nil {
			remote = g.Chain.GroupName
		}
		if item.ID != g.ID || item.Name != g.Name || item.NodeCount != len(g.Upstreams) || item.RemoteGroup != remote || !reflect.DeepEqual(item.Bindings, g.Bindings) {
			t.Fatalf("overview does not match group %d", g.ID)
		}
		detail, err := s.groupByID(g.ID)
		if err != nil || !reflect.DeepEqual(detail, g) {
			t.Fatalf("incomplete settings for group %d: %v", g.ID, err)
		}
	}
	changed := groups[0]
	changed.Bindings = []groupPort{groups[0].Bindings[0], {Port: 9103, Mode: chainRandom}}
	if _, err := s.saveGroup(changed); err == nil {
		t.Fatal("saved an overlapping second port")
	}
	after, err := s.listGroups()
	if err != nil || !reflect.DeepEqual(groups, after) {
		t.Fatal("a rejected port edit modified the database")
	}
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
	checkStoredGroup(t, s, group)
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
	checkStoredGroup(t, s, group)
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
	for _, scheme := range []string{"socks5", "socks5h"} {
		for _, tc := range []struct {
			credentials string
			valid       bool
		}{
			{"u%3Av:p%40ss%2Fword", true},
			{strings.Repeat("u", 255) + ":" + strings.Repeat("p", 255), true},
			{"user:", false}, {":privatepass", false},
			{strings.Repeat("u", 256) + ":privatepass", false},
			{"user:" + strings.Repeat("p", 256), false},
		} {
			err := validateUpstream(scheme + "://" + tc.credentials + "@localhost:1080")
			if (err == nil) != tc.valid || (err != nil && strings.Contains(err.Error(), "privatepass")) {
				t.Fatalf("%s credential validation, want accepted=%t, got %v", scheme, tc.valid, err)
			}
		}
	}
	for _, raw := range []string{"http://name:@localhost:8000", "http://name:" + strings.Repeat("s", 256) + "@localhost:8000"} {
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
