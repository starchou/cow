package main

import (
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGroupProxyAccountManagement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.sqlite")
	store, err := openGroupStore(path, "admin-pass")
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := hashGroupPassword("original-pass")
	if err != nil {
		t.Fatal(err)
	}
	// Leave only the shared credential layout used by the previous release.
	if _, err := store.db.Exec("DROP TABLE group_accounts"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec("UPDATE group_settings SET proxy_username = 'first', proxy_hash = ? WHERE id = 1", oldHash); err != nil {
		t.Fatal(err)
	}
	store.Close()
	store, err = openGroupStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := newGroupManager(store, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ui, err := newGroupAdmin(m)
	if err != nil {
		t.Fatal(err)
	}
	if !m.authenticate("first", "original-pass") {
		t.Fatal("old shared credential was lost")
	}
	request := func(method string, fields url.Values, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/account", strings.NewReader(fields.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("admin", "admin-pass")
		w := httptest.NewRecorder()
		ui.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s /account: got %d, want %d", method, w.Code, want)
		}
		body := w.Body.String()
		for _, secret := range []string{"original-pass", "second-pass", "new-first-pass", "admin-pass"} {
			if strings.Contains(body, secret) {
				t.Fatal("account page returned a password")
			}
		}
		return body
	}
	token := regexp.MustCompile(`name="token" value="([a-f0-9]+)"`)
	fields := func(action, user, pass string) url.Values {
		t.Helper()
		match := token.FindStringSubmatch(request("GET", nil, 200))
		if len(match) != 2 {
			t.Fatal("missing form token")
		}
		return url.Values{"action": {action}, "username": {user}, "password": {pass}, "token": {match[1]}}
	}
	request("POST", fields("add", "second", "second-pass"), stdhttp.StatusSeeOther)
	request("POST", fields("add", "first", "second-pass"), 400)
	if !m.authenticate("second", "second-pass") || !m.authenticate("first", "original-pass") || m.authenticate("first", "second-pass") {
		t.Fatal("adding an account replaced another credential")
	}
	body := request("GET", nil, 200)
	if !strings.Contains(body, ">first</td>") || !strings.Contains(body, ">second</td>") || strings.Count(body, "••••••") != 2 {
		t.Fatal("account list is incomplete")
	}
	stale := fields("delete", "first", "")
	request("POST", fields("update", "first", "new-first-pass"), stdhttp.StatusSeeOther)
	request("POST", stale, stdhttp.StatusForbidden)
	request("POST", fields("update", "missing", "second-pass"), 400)
	if m.authenticate("first", "original-pass") || !m.authenticate("first", "new-first-pass") || !m.authenticate("second", "second-pass") {
		t.Fatal("password rotation changed the wrong credentials")
	}
	request("POST", fields("delete", "first", ""), stdhttp.StatusSeeOther)
	if m.authenticate("first", "new-first-pass") || !m.authenticate("second", "second-pass") {
		t.Fatal("account revocation did not take effect")
	}
	m.Close()
	store.Close()
	store, err = openGroupStore(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	accounts, err := store.proxyCredentials()
	if err != nil || len(accounts) != 1 || accounts.valid("first", "original-pass") || !accounts.valid("second", "second-pass") || !store.checkAdminPassword("admin-pass") {
		t.Fatal("legacy credential resurrected or unrelated account changed after restart")
	}
}
