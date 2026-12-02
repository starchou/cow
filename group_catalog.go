package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const groupCatalogPath = "/api/v1/groups"

type catalogNode struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type catalogGroup struct {
	ID    int64         `json:"id"`
	Name  string        `json:"name"`
	Port  int           `json:"port"`
	Nodes []catalogNode `json:"nodes"`
}

type groupCatalog struct {
	Version int            `json:"version"`
	Groups  []catalogGroup `json:"groups"`
}

func groupCatalogNodes(g proxyGroup) []catalogNode {
	if g.Chain != nil || g.nodeKey == nil {
		return nil
	}
	nodes := make([]catalogNode, 0, len(g.Upstreams))
	occurrences := make(map[string]int)
	for _, raw := range g.Upstreams {
		u, err := url.Parse(raw)
		if err != nil {
			return nil
		}
		// Keep a fixed exit stable across list reordering. A database-specific
		// key prevents the published ID being used to guess upstream passwords.
		mac := hmac.New(sha256.New, g.nodeKey[:])
		fmt.Fprintf(mac, "%d\x00%s\x00%d", g.ID, raw, occurrences[raw])
		occurrences[raw]++
		nodes = append(nodes, catalogNode{
			ID:    hex.EncodeToString(mac.Sum(nil)[:16]),
			Label: u.Scheme + "://" + u.Host,
		})
	}
	return nodes
}

// The admin handler authenticates the request before dispatching here.
func serveGroupCatalog(w stdhttp.ResponseWriter, m *groupManager) {
	groups, err := m.listGroups()
	if err != nil {
		stdhttp.Error(w, "无法读取分组目录", stdhttp.StatusInternalServerError)
		return
	}
	catalog := groupCatalog{Version: 1, Groups: make([]catalogGroup, 0, len(groups))}
	for _, g := range groups {
		if nodes := groupCatalogNodes(g); len(nodes) != 0 {
			catalog.Groups = append(catalog.Groups, catalogGroup{ID: g.ID, Name: g.Name, Port: g.Port, Nodes: nodes})
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(catalog)
}

var catalogClient = &stdhttp.Client{
	Timeout:   8 * time.Second,
	Transport: &stdhttp.Transport{DisableKeepAlives: true},
	// An admin password belongs only to the URL entered in the form.
	CheckRedirect: func(*stdhttp.Request, []*stdhttp.Request) error { return stdhttp.ErrUseLastResponse },
}

func discoverGroupCatalog(ctx context.Context, apiURL, password string) ([]catalogGroup, error) {
	if err := validateChainAPIURL(apiURL); err != nil {
		return nil, err
	}
	if password == "" {
		return nil, errors.New("请输入远端后台密码")
	}
	u, err := url.Parse(apiURL)
	if err != nil {
		return nil, errors.New("管理 API 地址无效")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = groupCatalogPath
	}
	req, err := stdhttp.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, errors.New("管理 API 地址无效")
	}
	req.SetBasicAuth("admin", password)
	req.Header.Set("Accept", "application/json")
	resp, err := catalogClient.Do(req)
	if err != nil {
		return nil, errors.New("无法连接远端管理 API，请检查地址和网络")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case stdhttp.StatusOK:
	case stdhttp.StatusUnauthorized, stdhttp.StatusForbidden:
		return nil, errors.New("远端管理 API 拒绝登录，请检查后台密码")
	default:
		return nil, fmt.Errorf("远端管理 API 返回 HTTP %d，请检查接口地址", resp.StatusCode)
	}
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return nil, errors.New("远端分组目录读取失败或超过 1 MiB")
	}
	var catalog groupCatalog
	if err := json.Unmarshal(data, &catalog); err != nil || !catalog.valid() {
		return nil, errors.New("远端返回的分组目录无效，请确认 B 支持此 API")
	}
	return catalog.Groups, nil
}

func (c groupCatalog) valid() bool {
	if c.Version != 1 || c.Groups == nil {
		return false
	}
	ids := make(map[int64]bool)
	ports := make(map[int]bool)
	names := make(map[string]bool)
	for _, g := range c.Groups {
		if !validGroupName(g.Name) || names[g.Name] || g.ID <= 0 || ids[g.ID] || g.Port < 1 || g.Port > 65535 || ports[g.Port] || len(g.Nodes) == 0 {
			return false
		}
		ids[g.ID], ports[g.Port], names[g.Name] = true, true, true
		nodes := make(map[string]bool)
		for _, n := range g.Nodes {
			if !chainNodeIDPattern.MatchString(n.ID) || nodes[n.ID] || n.Label == "" || strings.IndexFunc(n.Label, unicode.IsControl) >= 0 {
				return false
			}
			nodes[n.ID] = true
		}
	}
	return true
}
