package main

import (
	"flag"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestGroupListenerLifecycle(t *testing.T) {
	// The mock upstream answers the absolute-form HTTP request itself.
	upstream := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if !r.URL.IsAbs() || r.URL.Host != "group-test.invalid" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected upstream request or leaked client credentials")
		}
		w.WriteHeader(stdhttp.StatusNoContent)
	}))
	defer upstream.Close()
	store, err := openGroupStore(filepath.Join(t.TempDir(), "groups.sqlite3"), "local-admin")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := newGroupManager(store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	reserve := func() (net.Listener, int) {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln, ln.Addr().(*net.TCPAddr).Port
	}
	ln, port := reserve()
	ln.Close()
	g := proxyGroup{Name: "香港", Port: port, Upstreams: []string{upstream.URL}}
	if g.ID, err = m.saveGroup(g); err != nil {
		t.Fatal(err)
	}
	check := func(port int, password string, status int) {
		t.Helper()
		proxy := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), User: url.UserPassword("client", password)}
		tr := &stdhttp.Transport{Proxy: stdhttp.ProxyURL(proxy), DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		client := &stdhttp.Client{Transport: tr, Timeout: 3 * time.Second}
		res, err := client.Get("http://group-test.invalid/")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("port %d returned %d, want %d", port, res.StatusCode, status)
		}
	}
	check(port, "old", 407)
	if err := m.setProxyCredentials("client", "old"); err != nil {
		t.Fatal(err)
	}
	check(port, "old", 204)
	busy, newPort := reserve()
	defer busy.Close()
	g.Port = newPort
	if _, err := m.saveGroup(g); err == nil {
		t.Fatal("edited a group to use an occupied port")
	}
	groups, err := m.listGroups()
	if err != nil || len(groups) != 1 || groups[0].Port != port {
		t.Fatalf("failed edit changed saved configuration: %v", err)
	}
	check(port, "old", 204)
	busy.Close()
	if _, err := m.saveGroup(g); err != nil {
		t.Fatal(err)
	}
	assertClosed := func(port int) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err == nil {
			conn.Close()
			t.Fatalf("port %d still listening", port)
		}
	}
	assertClosed(port)
	check(newPort, "old", 204)
	if err := m.setProxyCredentials("client", "new"); err != nil {
		t.Fatal(err)
	}
	check(newPort, "old", 407)
	m.Close()
	m, err = newGroupManager(store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	check(newPort, "new", 204)
	if err := m.deleteGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	assertClosed(newPort)
}

func TestGroupStartupOptions(t *testing.T) {
	previousConfig, previousArgs, previousFlags := config, os.Args, flag.CommandLine
	defer func() { config, os.Args, flag.CommandLine = previousConfig, previousArgs, previousFlags }()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cmd := filepath.Join(dir, "cow")
	os.Args = []string{cmd, "-group", "-group-admin", "127.0.0.1:9990"}
	flag.CommandLine = flag.NewFlagSet("cow", flag.ContinueOnError)
	c := parseCmdLineConfig()
	if c.RcFile != "" || !config.GroupMode || config.GroupBindIP != "127.0.0.1" || config.GroupAdminAddr != "127.0.0.1:9990" {
		t.Fatalf("unexpected standalone group configuration: %+v", c)
	}
	rc := filepath.Join(dir, "test.rc")
	if err := os.WriteFile(rc, []byte("groupMode = true\ngroupBindIP = 0.0.0.0\ngroupAdminAddr = 127.0.0.1:8081\ngroupAdminPassword = test#p=a:ss\n"), 0600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{cmd, "-rc", rc, "-group-db", filepath.Join(dir, "custom.db")}
	flag.CommandLine = flag.NewFlagSet("cow", flag.ContinueOnError)
	c = parseCmdLineConfig()
	parseConfig(c.RcFile, c)
	if config.GroupAdminPassword != "test#p=a:ss" {
		t.Fatal("group admin password was not read from rc")
	}
	if !config.GroupMode || config.GroupBindIP != "0.0.0.0" || config.GroupAdminAddr != "127.0.0.1:8081" || config.GroupDBFile != filepath.Join(dir, "custom.db") {
		t.Fatal("group rc options or CLI override ignored")
	}
}

func TestUpgradePreservesPrivateGroupConfig(t *testing.T) {
	rc := filepath.Join(t.TempDir(), "rc")
	line := "groupAdminPassword = test#p=a:ss"
	if err := os.WriteFile(rc, []byte(line+newLine), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(rc)
	if err != nil {
		t.Fatal(err)
	}
	upgradeConfig(rc, []string{line})
	for _, path := range []string{rc, rc + "0.8"} {
		after, err := os.Stat(path)
		if err != nil || after.Mode().Perm() != before.Mode().Perm() {
			t.Fatalf("config upgrade changed file permissions: %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != line+newLine {
			t.Fatal("config upgrade lost the group admin password")
		}
	}
}
