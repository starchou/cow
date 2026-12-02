package main

import (
	"encoding/base64"
	"net"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestGroupAdminForms(t *testing.T) {
	const adminPassword = "local-admin-fixture"
	const upstream = "http://worker:upstream-secret@127.0.0.1:8001"
	const socks = "socks5://127.0.0.1:1080"
	store, err := openGroupStore(filepath.Join(t.TempDir(), "groups.db"), adminPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := newGroupManager(store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	h, err := newGroupAdmin(m)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, form url.Values, password string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if password != "" {
			req.SetBasicAuth("admin", password)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: got %d, want %d", method, path, rec.Code, status)
		}
		for _, secret := range []string{adminPassword, "worker:", "upstream-secret", "shared-secret"} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatal("credential exposed in response")
			}
		}
		return rec
	}
	tokenPattern := regexp.MustCompile(`name="token" value="([0-9a-f]+)"`)
	getToken := func(path string) string {
		t.Helper()
		body := request("GET", path, nil, adminPassword, 200).Body.String()
		match := tokenPattern.FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatalf("missing form token on %s", path)
		}
		return match[1]
	}
	unauthorized := request("GET", "/", nil, "", 401)
	if unauthorized.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing browser login challenge")
	}
	request("POST", "/save", nil, "wrong", 401)
	request("POST", "/account", url.Values{"username": {"guest"}, "password": {"shared-secret"}}, adminPassword, 403)
	request("POST", "/account", url.Values{"token": {getToken("/account")}, "username": {"guest"}, "password": {"shared-secret"}}, adminPassword, 303)
	if !m.authenticate("guest", "shared-secret") {
		t.Fatal("shared credentials not updated")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	group := url.Values{"id": {"0"}, "token": {getToken("/new")}, "name": {"香港"}, "port": {port}, "upstreams": {upstream + "\n" + socks}}
	request("POST", "/save", group, adminPassword, 303)
	groups, err := m.listGroups()
	if err != nil || len(groups) != 1 {
		t.Fatalf("missing new group: %v", err)
	}
	id := strconv.FormatInt(groups[0].ID, 10)
	path := "/edit?id=" + id
	body := request("GET", path, nil, adminPassword, 200).Body.String()
	if !strings.Contains(body, "http://127.0.0.1:8001") || !strings.Contains(body, socks) {
		t.Fatal("missing redacted upstream address")
	}
	edit := url.Values{"id": {id}, "token": {getToken(path)}, "name": {"新加坡"}, "port": {port}, "remove": {"1"}, "upstreams": {"http://127.0.0.1:8002"}}
	request("POST", "/save", edit, adminPassword, 303)
	request("POST", "/delete", edit, adminPassword, 403)
	groups, err = m.listGroups()
	if err != nil || len(groups) != 1 || groups[0].Name != "新加坡" || !reflect.DeepEqual(groups[0].Upstreams, []string{upstream, "http://127.0.0.1:8002"}) {
		t.Fatal("edit lost saved upstream credentials or used stale state")
	}
	edit.Set("token", getToken(path))
	edit.Set("upstreams", "ftp://worker:upstream-secret@localhost")
	request("POST", "/save", edit, adminPassword, 400)
	{ // Discover a B node and keep its proxy password only for the original destination.
		b := httptest.NewServer(h)
		defer b.Close()
		request("GET", groupCatalogPath, nil, "", 401)
		token := getToken("/chain")
		discovery := url.Values{"id": {"0"}, "token": {token}, "api": {b.URL}, "admin-password": {"wrong"}}
		request("POST", "/discover", discovery, adminPassword, 400)
		discovery.Set("admin-password", adminPassword)
		catalog := request("POST", "/discover", discovery, adminPassword, 200).Body.String()
		option := regexp.MustCompile(`<option value="([^"]+)"[^>]*>[^<]*固定 ·`)
		fixed := option.FindStringSubmatch(catalog)
		if len(fixed) < 2 || !strings.Contains(catalog, "轮询节点") || !strings.Contains(catalog, "随机节点") || !strings.Contains(catalog, "新加坡") {
			t.Fatal("missing remote region or routing policies")
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		chainPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
		ln.Close()
		form := url.Values{"id": {"0"}, "token": {token}, "name": {"远端新加坡"}, "port": {chainPort}, "proxy-user": {"remote-login"}, "proxy-password": {"shared-secret"}, "route": {fixed[1] + "x"}}
		request("POST", "/save-chain", form, adminPassword, 400)
		form.Set("route", fixed[1])
		request("POST", "/save-chain", form, adminPassword, 303)
		groups, err := m.listGroups()
		if err != nil || len(groups) != 2 || groups[1].Chain == nil {
			t.Fatal("chain was not saved")
		}
		chain := groups[1].Chain
		if chain.GroupID != groups[0].ID || chain.Port != groups[0].Port || chain.NodeID == "" || chain.Mode != chainFixed || chain.NodeLabel != "http://127.0.0.1:8001" || chain.ProxyHost != "127.0.0.1" || chain.ProxyPassword != "shared-secret" {
			t.Fatal("saved chain does not match the discovered choice")
		}
		form.Set("id", strconv.FormatInt(groups[1].ID, 10))
		path := "/edit?id=" + form.Get("id")
		form.Set("token", getToken(path))
		body := request("GET", path, nil, adminPassword, 200).Body.String()
		if !strings.Contains(body, chain.NodeID[:8]+" · "+chain.NodeLabel) {
			t.Fatal("edit does not identify the saved fixed node")
		}
		current := option.FindStringSubmatch(body)
		if len(current) != 2 {
			t.Fatal("missing saved node")
		}
		payload, _, _ := strings.Cut(current[1], ".")
		public, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil || strings.Contains(string(public), "shared-secret") || strings.Contains(string(public), "remote-login") || strings.Contains(string(public), adminPassword) {
			t.Fatal("credentials exposed inside a signed choice")
		}
		form.Set("route", current[1])
		form.Set("proxy-password", "")
		form.Set("proxy-host", "other.example")
		request("POST", "/save-chain", form, adminPassword, 400)
		form.Set("proxy-host", "")
		request("POST", "/save-chain", form, adminPassword, 303)

		legacy := proxyGroup{ID: groups[1].ID, Name: "原有分组", Port: groups[1].Port, Upstreams: []string{"http://127.0.0.1:" + port}}
		if _, err := m.saveGroup(legacy); err != nil {
			t.Fatal(err)
		}
		start := "/chain?id=" + form.Get("id")
		if body := request("GET", path, nil, adminPassword, 200).Body.String(); !strings.Contains(body, start) {
			t.Fatal("existing group has no conversion link")
		}
		discovery.Set("id", form.Get("id"))
		discovery.Set("token", getToken(start))
		body = request("POST", "/discover", discovery, adminPassword, 200).Body.String()
		if !strings.Contains(body, "替换当前的 1 个本地上游") || !strings.Contains(body, `value="`+chainPort+`"`) {
			t.Fatal("conversion did not preserve the local port and explain replacement")
		}
		target := option.FindStringSubmatch(body)
		if len(target) < 2 {
			t.Fatal("missing conversion target")
		}
		form.Set("route", target[1])
		form.Set("token", discovery.Get("token"))
		form.Set("name", legacy.Name)
		form.Set("proxy-password", "shared-secret")
		request("POST", "/save-chain", form, adminPassword, 303)
		groups, err = m.listGroups()
		if err != nil || len(groups) != 2 || groups[1].ID != legacy.ID || groups[1].Port != legacy.Port || groups[1].Chain == nil || len(groups[1].Upstreams) != 0 {
			t.Fatal("conversion did not replace existing upstreams in place")
		}
	}
	request("GET", "/delete", nil, adminPassword, 405)
	request("POST", "/delete", edit, adminPassword, 303)
	request("GET", path, nil, adminPassword, 404)
}
