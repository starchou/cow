package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

type proxyGroup struct {
	ID        int64
	Name      string
	Port      int
	Upstreams []string
	Chain     *groupChain
	Tags      []string
	NodeIDs   []int64
	Bindings  []groupPort
	policy    groupPort
	nodeKey   *[32]byte // supplied by the listener, never part of a saved group

	// Built on first use and shared by the listeners of this configuration.
	peerNodePositions func() map[string]int
}

type groupChain struct {
	APIURL        string `json:"api_url"`
	GroupID       int64  `json:"group_id"`
	GroupName     string `json:"group_name"`
	Mode          string `json:"mode"`
	NodeID        string `json:"node_id,omitempty"`
	NodeLabel     string `json:"node_label,omitempty"`
	ProxyHost     string `json:"proxy_host"`
	Port          int    `json:"port"`
	ProxyUser     string `json:"proxy_user"`
	ProxyPassword string `json:"proxy_password"`
}

type groupStore struct {
	countryProbe func(context.Context, string) (string, error)
	db           *sql.DB
	admin        groupPassword
	nodeKey      [32]byte
}

const groupSchema = `
CREATE TABLE IF NOT EXISTS group_metadata (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	node_key BLOB NOT NULL CHECK (length(node_key) = 32)
);
INSERT INTO group_metadata(id, node_key) VALUES (1, randomblob(32)) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS group_settings (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	admin_hash BLOB NOT NULL,
	proxy_username TEXT NOT NULL DEFAULT '',
	proxy_hash BLOB
);
CREATE TABLE IF NOT EXISTS group_accounts (
	username TEXT PRIMARY KEY NOT NULL,
	password_hash BLOB NOT NULL
);
INSERT INTO group_accounts (username, password_hash)
	SELECT proxy_username, proxy_hash FROM group_settings WHERE proxy_username != '' AND proxy_hash IS NOT NULL
	ON CONFLICT(username) DO NOTHING;
UPDATE group_settings SET proxy_username = '', proxy_hash = NULL WHERE proxy_username != '' OR proxy_hash IS NOT NULL;
CREATE TABLE IF NOT EXISTS proxy_groups (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	port INTEGER NOT NULL UNIQUE CHECK (port BETWEEN 1 AND 65535),
	upstreams TEXT NOT NULL
);`

func openGroupStore(path, configuredPassword string) (*groupStore, error) {
	if path == "" {
		return nil, errors.New("请指定分组数据库文件")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	// Upstream login details must be recoverable to authenticate to the upstream.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", groupDatabaseURL(filepath.ToSlash(path)))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &groupStore{db: db}
	if err := s.initialize(configuredPassword); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func groupDatabaseURL(absolutePath string) string {
	// A Windows drive belongs in the path (file:///C:/...), not the authority.
	if !strings.HasPrefix(absolutePath, "/") {
		absolutePath = "/" + absolutePath
	}
	dsn := url.URL{Scheme: "file", Path: absolutePath, RawQuery: "_pragma=busy_timeout(3000)&_pragma=foreign_keys(1)&_txlock=immediate"}
	return dsn.String()
}

func (s *groupStore) initialize(configuredPassword string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(groupSchema); err != nil {
		return err
	}
	if err := migrateGroupInventory(tx); err != nil {
		return err
	}
	var nodeKey []byte
	if err := tx.QueryRow("SELECT node_key FROM group_metadata WHERE id = 1").Scan(&nodeKey); err != nil {
		return err
	}
	if len(nodeKey) != len(s.nodeKey) {
		return errors.New("分组节点标识密钥无效")
	}
	copy(s.nodeKey[:], nodeKey)
	err = tx.QueryRow("SELECT admin_hash FROM group_settings WHERE id = 1").Scan(&s.admin.hash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if configuredPassword == "" {
			configuredPassword = os.Getenv("COW_GROUP_ADMIN_PASSWORD")
		}
		if configuredPassword == "" {
			return errors.New("首次启动分组模式时，请在 rc 配置文件中设置 groupAdminPassword")
		}
	case err != nil:
		return err
	case configuredPassword == "" || s.admin.matches(configuredPassword):
		return tx.Commit()
	}
	s.admin.hash, err = hashGroupPassword(configuredPassword)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO group_settings (id, admin_hash) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET admin_hash = excluded.admin_hash`, s.admin.hash)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *groupStore) Close() error { return s.db.Close() }

type groupPassword struct {
	hash []byte
	// Only a successful verification populates the process-local fast path.
	verified atomic.Pointer[[sha256.Size]byte]
}

func hashGroupPassword(password string) ([]byte, error) {
	// SOCKS5 passwords may exceed bcrypt's 72-byte input limit.
	digest := sha256.Sum256([]byte(password))
	return bcrypt.GenerateFromPassword(digest[:], bcrypt.DefaultCost)
}

func (p *groupPassword) matches(password string) bool {
	if p == nil || password == "" {
		return false
	}
	digest := sha256.Sum256([]byte(password))
	if known := p.verified.Load(); known != nil {
		return subtle.ConstantTimeCompare(known[:], digest[:]) == 1
	}
	if bcrypt.CompareHashAndPassword(p.hash, digest[:]) != nil {
		return false
	}
	p.verified.Store(&digest)
	return true
}

func (s *groupStore) checkAdminPassword(password string) bool {
	return s.admin.matches(password)
}

type groupCredentials map[string]*groupPassword

func (c groupCredentials) valid(username, password string) bool {
	return c[username].matches(password)
}

func (s *groupStore) proxyCredentials() (groupCredentials, error) {
	return readGroupAccounts(s.db)
}

func readGroupAccounts(q interface {
	Query(string, ...any) (*sql.Rows, error)
}) (groupCredentials, error) {
	rows, err := q.Query("SELECT username, password_hash FROM group_accounts")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	accounts := make(groupCredentials)
	for rows.Next() {
		var name string
		p := new(groupPassword)
		if err := rows.Scan(&name, &p.hash); err != nil {
			return nil, err
		}
		accounts[name] = p
	}
	return accounts, rows.Err()
}

func validateGroupLogin(user, pass string) error {
	if user == "" || pass == "" || len(user) > 255 || len(pass) > 255 {
		return errors.New("代理账号和密码均须为 1 至 255 个字节")
	}
	if !validBasicLogin(user, pass) {
		return errors.New("代理账号不能含冒号，账号和密码不能含控制字符")
	}
	return nil
}

func validBasicLogin(user, pass string) bool {
	return !strings.Contains(user, ":") && strings.IndexFunc(user, unicode.IsControl) < 0 && strings.IndexFunc(pass, unicode.IsControl) < 0
}

func (s *groupStore) setProxyCredentials(user, pass string) (groupCredentials, error) {
	return s.changeProxyAccount("", user, pass)
}

var errAccountExists = errors.New("该代理用户名已存在")
var errAccountMissing = errors.New("该代理账号不存在")
var errAccountAction = errors.New("未知的账号操作")

func (s *groupStore) changeProxyAccount(action, user, pass string) (groupCredentials, error) {
	var query string
	switch action {
	case "add":
		query = "INSERT INTO group_accounts (username, password_hash) VALUES (?1, ?2) ON CONFLICT(username) DO NOTHING"
	case "update":
		query = "UPDATE group_accounts SET password_hash = ?2 WHERE username = ?1"
	case "delete":
		query = "DELETE FROM group_accounts WHERE username = ?1"
	case "": // legacy account form
		query = "INSERT INTO group_accounts (username, password_hash) VALUES (?1, ?2) ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash"
	default:
		return nil, errAccountAction
	}
	args := []any{user}
	if action != "delete" {
		if err := validateGroupLogin(user, pass); err != nil {
			return nil, err
		}
		hash, err := hashGroupPassword(pass)
		if err != nil {
			return nil, err
		}
		args = append(args, hash)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var changed string
	err = tx.QueryRow(query+" RETURNING username", args...).Scan(&changed)
	if errors.Is(err, sql.ErrNoRows) {
		if action == "add" {
			return nil, errAccountExists
		}
		return nil, errAccountMissing
	}
	if err != nil {
		return nil, err
	}
	accounts, err := readGroupAccounts(tx)
	if err != nil {
		return nil, err
	}
	if action != "delete" {
		digest := sha256.Sum256([]byte(pass))
		accounts[user].verified.Store(&digest)
	}
	return accounts, tx.Commit()
}

const (
	chainRoundRobin = "round_robin"
	chainRandom     = "random"
	chainFixed      = "fixed"
)

var chainNodeIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var chainHostLabel = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validChainHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !chainHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validateChainAPIURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || strings.ContainsAny(raw, "?#") {
		return errors.New("请输入 HTTP 或 HTTPS API 地址，地址中不能包含账号、查询参数或片段")
	}
	host := u.Hostname()
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return errors.New("API 地址端口须为 1 至 65535")
		}
		authority = net.JoinHostPort(host, port)
	}
	if !validChainHost(host) || u.Host != authority {
		return errors.New("API 地址的主机或端口格式有误，IPv6 地址需使用方括号")
	}
	return nil
}

func validGroupName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && strings.IndexFunc(name, unicode.IsControl) < 0
}

func isSOCKS5Scheme(scheme string) bool {
	return scheme == "socks5" || scheme == "socks5h"
}

func isNodeProxyScheme(scheme string) bool {
	return scheme == "http" || isSOCKS5Scheme(scheme)
}

func (c *groupChain) validate() error {
	if err := validateChainAPIURL(c.APIURL); err != nil {
		return err
	}
	if c.GroupID <= 0 || !validGroupName(c.GroupName) {
		return errors.New("请选择远端分组")
	}
	if !validChainHost(c.ProxyHost) || c.Port < 1 || c.Port > 65535 {
		return errors.New("远端代理需要有效的主机和端口，IPv6 主机无需方括号")
	}
	switch c.Mode {
	case chainRoundRobin, chainRandom:
		if c.NodeID != "" || c.NodeLabel != "" {
			return errors.New("仅固定节点模式可以指定节点")
		}
	case chainFixed:
		if !chainNodeIDPattern.MatchString(c.NodeID) {
			return errors.New("请选择有效的远端固定节点")
		}
		if c.NodeLabel != "" {
			u, err := url.Parse(c.NodeLabel)
			if err != nil || !isNodeProxyScheme(u.Scheme) || u.Host == "" || c.NodeLabel != u.Scheme+"://"+u.Host {
				return errors.New("节点标签只能包含代理协议和地址")
			}
		}
	default:
		return errors.New("请选择有效的节点选择方式")
	}
	return validateGroupLogin(c.ProxyUser, c.ProxyPassword)
}

func validateUpstream(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !isNodeProxyScheme(u.Scheme) || (u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(raw, "?#") {
		return errors.New("请输入有效的 http://、socks5:// 或 socks5h:// 代理地址")
	}
	host, port, err := net.SplitHostPort(u.Host)
	n, numErr := strconv.Atoi(port)
	if err != nil || host == "" || numErr != nil || n < 1 || n > 65535 {
		return errors.New("需要有效的主机和端口")
	}
	if u.User == nil {
		return nil
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	if isSOCKS5Scheme(u.Scheme) && (len(user) < 1 || len(user) > 255 || len(pass) < 1 || len(pass) > 255) {
		return errors.New("SOCKS5 上游的账号和密码须为 1 至 255 个字节")
	}
	if u.Scheme == "http" && !validBasicLogin(user, pass) {
		return errors.New("HTTP 上游账号不能含冒号，账号和密码不能含控制字符")
	}
	return nil
}

func (s *groupStore) deleteGroup(id int64) error {
	err := s.db.QueryRow("DELETE FROM proxy_groups WHERE id = ? RETURNING id", id).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("分组不存在")
	}
	return err
}
