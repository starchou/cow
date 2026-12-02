package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"net"
	stdhttp "net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

const managedNodeSchema = `CREATE TABLE IF NOT EXISTS group_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	url TEXT NOT NULL UNIQUE,
	country TEXT NOT NULL DEFAULT ''
);`

type managedNode struct {
	ID      int64
	URL     string
	Country string
}

func (n managedNode) Address() string {
	u, err := url.Parse(n.URL)
	if err != nil || u.Host == "" {
		return "地址无效"
	}
	return u.Scheme + "://" + u.Host
}

func (n managedNode) CountryName() string {
	switch n.Country {
	case "":
		return "待识别"
	case "HK":
		return "香港"
	case "MO":
		return "澳门"
	}
	region, err := language.ParseRegion(n.Country)
	if err == nil && region.IsCountry() {
		if label := display.SimplifiedChinese.Regions().Name(region); label != "" {
			return label
		}
	}
	return "待识别"
}

func (s *groupStore) listNodes() ([]managedNode, error) {
	rows, err := s.db.Query("SELECT id, url, country FROM group_nodes ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []managedNode
	for rows.Next() {
		var node managedNode
		if err := rows.Scan(&node.ID, &node.URL, &node.Country); err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

func (s *groupStore) addNode(ctx context.Context, raw string) (managedNode, error) {
	raw = strings.TrimSpace(raw)
	if err := validateUpstream(raw); err != nil {
		return managedNode{}, err
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `INSERT INTO group_nodes(url) VALUES(?)
		ON CONFLICT(url) DO NOTHING RETURNING id`, raw).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return managedNode{}, errors.New("该节点已存在")
	}
	if err != nil {
		return managedNode{}, err
	}
	// Keep an unreachable node in the library so it can be checked again.
	return s.refreshNode(ctx, id)
}

var errNodeNotFound = errors.New("节点不存在")
var errNodeCountry = errors.New("未能通过该节点识别出口国家或地区，可稍后重试")

func (s *groupStore) refreshNode(ctx context.Context, id int64) (managedNode, error) {
	var node managedNode
	err := s.db.QueryRow("SELECT id, url, country FROM group_nodes WHERE id = ?", id).Scan(&node.ID, &node.URL, &node.Country)
	if errors.Is(err, sql.ErrNoRows) {
		return managedNode{}, errNodeNotFound
	}
	if err != nil {
		return managedNode{}, err
	}
	probe := s.countryProbe
	if probe == nil {
		probe = probeNodeCountry
	}
	country, err := probe(ctx, node.URL)
	if err != nil || !validNodeCountry(country) {
		// A transient outage should not erase the last successful observation.
		return node, errNodeCountry
	}
	err = s.db.QueryRowContext(ctx, "UPDATE group_nodes SET country = ? WHERE id = ? RETURNING country", country, id).Scan(&node.Country)
	if errors.Is(err, sql.ErrNoRows) {
		return managedNode{}, errNodeNotFound
	}
	if err != nil {
		return node, err
	}
	return node, nil
}

func (s *groupStore) deleteNode(id int64) error {
	err := s.db.QueryRow(`DELETE FROM group_nodes WHERE id = ? AND NOT EXISTS
		(SELECT 1 FROM group_node_members WHERE node_id = group_nodes.id) RETURNING id`, id).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		var exists bool
		if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM group_nodes WHERE id = ?)", id).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("此节点仍被分组使用，请先从分组中移除")
		}
		return errNodeNotFound
	}
	return err
}

func validNodeCountry(code string) bool {
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return false
	}
	region, err := language.ParseRegion(code)
	return err == nil && region.IsCountry()
}

func probeNodeCountry(ctx context.Context, raw string) (string, error) {
	return probeNodeCountryAt(ctx, raw, "https://www.cloudflare.com/cdn-cgi/trace", nil)
}

func probeNodeCountryAt(ctx context.Context, raw, endpoint string, roots *x509.CertPool) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	transport := &stdhttp.Transport{
		// Use the same authenticated CONNECT/SOCKS5 tunnel as real traffic.
		DialContext: func(_ context.Context, _, target string) (net.Conn, error) {
			conn, _, err := openGroupStream(ctx, proxyGroup{Upstreams: []string{raw}}, func() uint64 { return 0 }, nil, target, true)
			return conn, err
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    8 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
		DisableCompression:     true,
	}
	defer transport.CloseIdleConnections()
	client := &stdhttp.Client{
		Transport:     transport,
		CheckRedirect: func(*stdhttp.Request, []*stdhttp.Request) error { return stdhttp.ErrUseLastResponse },
	}
	req, err := stdhttp.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil || req.URL.Scheme != "https" {
		return "", errNodeCountry
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errNodeCountry
	}
	defer resp.Body.Close()
	if resp.StatusCode != stdhttp.StatusOK {
		return "", errNodeCountry
	}
	const maxTrace = 16 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTrace+1))
	if err != nil || len(body) > maxTrace {
		return "", errNodeCountry
	}
	var code string
	for _, line := range strings.Split(string(body), "\n") {
		if value, found := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "loc="); found {
			if code != "" || !validNodeCountry(value) {
				return "", errNodeCountry
			}
			code = value
		}
	}
	if code == "" {
		return "", errNodeCountry
	}
	return code, nil
}
