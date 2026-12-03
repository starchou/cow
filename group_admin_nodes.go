package main

import (
	"crypto/hmac"
	"errors"
	"fmt"
	nethttp "net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

func remotePolicyKey(groupID int64, port int, mode, nodeID string) string {
	return fmt.Sprintf("%d/%d/%s/%s", groupID, port, mode, nodeID)
}

func adminBindings(g proxyGroup) []groupAdminBinding {
	bindings := g.normalized().Bindings
	out := make([]groupAdminBinding, 0, len(bindings))
	for _, b := range bindings {
		key := b.Mode
		if key == "" {
			key = chainRoundRobin
		}
		if g.Chain != nil {
			remotePort := b.RemotePort
			if remotePort == 0 {
				remotePort = g.Chain.Port
			}
			key = remotePolicyKey(g.Chain.GroupID, remotePort, key, b.RemoteNodeID)
		} else if key == chainFixed {
			key = "fixed:" + strconv.FormatInt(b.FixedNodeID, 10)
		}
		out = append(out, groupAdminBinding{b.Port, key})
	}
	return out
}

func adminTags(value string) []string {
	var tags []string
	seen := make(map[string]bool)
	for _, raw := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '，' }) {
		if tag := strings.TrimSpace(raw); tag != "" && !seen[tag] {
			tags = append(tags, tag)
			seen[tag] = true
		}
	}
	return tags
}

func (a *groupAdmin) loadNodeChoices(v *groupAdminView) error {
	nodes, err := a.manager.store.listNodes()
	if err != nil {
		return err
	}
	selected := make(map[int64]bool)
	for _, id := range v.Group.NodeIDs {
		selected[id] = true
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Country == nodes[j].Country {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].Country < nodes[j].Country
	})
	var countries []groupAdminCountry
	for _, n := range nodes {
		country := n.CountryName()
		if len(countries) == 0 || countries[len(countries)-1].Name != country {
			countries = append(countries, groupAdminCountry{Name: country})
		}
		last := &countries[len(countries)-1]
		last.Nodes = append(last.Nodes, groupAdminNode{n.ID, n.Address(), selected[n.ID]})
	}
	v.Countries = countries
	if v.View == "nodes" {
		return nil
	}
	v.Routes = []groupAdminRegion{{Name: "已选节点", Options: []groupAdminOption{
		{Key: chainRoundRobin, Value: chainRoundRobin, Label: "轮询"},
		{Key: chainRandom, Value: chainRandom, Label: "随机"},
	}}}
	for _, country := range countries {
		region := groupAdminRegion{Name: country.Name, Options: make([]groupAdminOption, 0, len(country.Nodes))}
		for _, n := range country.Nodes {
			value := "fixed:" + strconv.FormatInt(n.ID, 10)
			region.Options = append(region.Options, groupAdminOption{Key: value, Value: value, Label: fmt.Sprintf("固定 · #%d · %s", n.ID, n.Address)})
		}
		v.Routes = append(v.Routes, region)
	}
	return nil
}

func (a *groupAdmin) showNodes(w nethttp.ResponseWriter, r *nethttp.Request, problem error) {
	v := groupAdminView{View: "nodes", Title: "代理节点", Token: a.formToken("nodes", nil)}
	if err := a.loadNodeChoices(&v); err != nil {
		groupAdminError(w, 500, "无法读取节点库，请重试。")
		return
	}
	if problem != nil {
		v.Message = problem.Error()
		renderGroupAdmin(w, 400, v)
		return
	}
	switch r.URL.Query().Get("done") {
	case "add":
		v.Message = "节点已添加。"
	case "refresh":
		v.Message = "节点归属地已更新。"
	case "delete":
		v.Message = "节点已删除。"
	}
	renderGroupAdmin(w, 200, v)
}

func (a *groupAdmin) submitNode(w nethttp.ResponseWriter, r *nethttp.Request) {
	f := r.PostForm
	if !hmac.Equal([]byte(a.formToken("nodes", nil)), []byte(f.Get("token"))) {
		groupAdminError(w, 403, "表单已失效，请重新打开节点页后提交。")
		return
	}
	var err error
	var node managedNode
	action := strings.TrimPrefix(r.URL.Path, "/nodes/")
	if action == "add" {
		node, err = a.manager.store.addNode(r.Context(), strings.TrimSpace(f.Get("raw")))
		if node.ID != 0 && errors.Is(err, errNodeCountry) {
			err = fmt.Errorf("节点 #%d 已保存，国家或地区待识别，可稍后重新检测。", node.ID)
		}
	} else {
		id, parseErr := strconv.ParseInt(f.Get("id"), 10, 64)
		if parseErr != nil || id < 1 {
			groupAdminError(w, 400, "请选择有效的节点。")
			return
		}
		if action == "refresh" {
			_, err = a.manager.store.refreshNode(r.Context(), id)
		} else {
			err = a.manager.store.deleteNode(id)
		}
	}
	if err != nil {
		a.showNodes(w, r, err)
		return
	}
	nethttp.Redirect(w, r, "/nodes?done="+action, nethttp.StatusSeeOther)
}

func formPorts(f url.Values, policyField string) ([]groupPort, error) {
	if len(f["port"]) == 0 || len(f["port"]) != len(f[policyField]) {
		return nil, errors.New("每个监听端口都需要选择出口策略")
	}
	var bindings []groupPort
	seen := make(map[int]bool)
	for _, raw := range f["port"] {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 || seen[port] {
			return nil, errors.New("监听端口须为互不重复的 1 至 65535 整数")
		}
		seen[port] = true
		bindings = append(bindings, groupPort{Port: port})
	}
	return bindings, nil
}

func (a *groupAdmin) saveLocalGroup(w nethttp.ResponseWriter, r *nethttp.Request, v groupAdminView) {
	f := r.PostForm
	g := v.Group
	g.Name, g.Tags = strings.TrimSpace(f.Get("name")), adminTags(f.Get("tags"))
	g.Upstreams, g.NodeIDs = nil, nil
	selected := make(map[int64]bool)
	for _, raw := range f["node"] {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 || selected[n] {
			groupAdminError(w, 400, "请选择节点库中互不重复的节点。")
			return
		}
		selected[n] = true
	}
	// Keep the existing round-robin order when editing tags or ports.
	retained := make(map[int64]bool)
	for _, id := range v.Group.NodeIDs {
		if selected[id] {
			g.NodeIDs = append(g.NodeIDs, id)
			retained[id] = true
		}
	}
	for _, raw := range f["node"] {
		id, _ := strconv.ParseInt(raw, 10, 64)
		if !retained[id] {
			g.NodeIDs = append(g.NodeIDs, id)
		}
	}
	var problem error
	g.Bindings, problem = formPorts(f, "policy")
	if problem == nil {
		g.Port = g.Bindings[0].Port
		for i, policy := range f["policy"] {
			b := &g.Bindings[i]
			b.Mode = policy
			if fixed, ok := strings.CutPrefix(policy, "fixed:"); ok {
				b.Mode = chainFixed
				b.FixedNodeID, _ = strconv.ParseInt(fixed, 10, 64)
			}
		}
	}
	if len(g.NodeIDs) == 0 {
		problem = errors.New("请先从节点库勾选至少一个节点")
	}
	if problem == nil {
		_, problem = a.manager.saveGroup(g)
	}
	if problem != nil {
		v.Group, v.Tags = g, f.Get("tags")
		if len(g.Bindings) > 0 {
			v.Bindings = adminBindings(g)
		}
		v.Message = problem.Error()
		if err := a.loadNodeChoices(&v); err != nil {
			groupAdminError(w, 500, "无法读取节点库，请重试。")
			return
		}
		renderGroupAdmin(w, 400, v)
		return
	}
	nethttp.Redirect(w, r, "/?done=save", nethttp.StatusSeeOther)
}
