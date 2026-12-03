package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	nethttp "net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed group_admin.html
var groupAdminHTML string

//go:embed group_admin.js
var groupAdminJS string

var groupAdminPage = template.Must(template.New("group").Parse(groupAdminHTML))

type groupAdmin struct {
	manager *groupManager
	formKey [32]byte
	// Compare the previous configuration and apply the form as one operation.
	writes sync.Mutex
}

type groupAdminNode struct {
	ID       int64
	Address  string
	Selected bool
}

type groupAdminCountry struct {
	Name  string
	Nodes []groupAdminNode
}

type groupAdminBinding struct {
	Port     int
	Selected string
}

type groupAdminView struct {
	View, Title, Message, Token  string
	Usernames                    []string
	HasAccounts                  bool
	Groups                       []groupSummary
	Group                        proxyGroup
	Countries                    []groupAdminCountry
	Bindings                     []groupAdminBinding
	Tags                         string
	APIURL, ProxyHost, ProxyUser string
	Routes                       []groupAdminRegion
	HasPassword                  bool
}

type groupAdminRegion struct {
	GroupID int64
	Name    string
	Options []groupAdminOption
}

type groupAdminOption struct {
	Key, Label, Value string
}

func newGroupAdmin(m *groupManager) (nethttp.Handler, error) {
	a := &groupAdmin{manager: m}
	if _, err := rand.Read(a.formKey[:]); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *groupAdmin) formToken(form string, previous interface{}) string {
	mac := hmac.New(sha256.New, a.formKey[:])
	mac.Write([]byte(form))
	_ = json.NewEncoder(mac).Encode(previous)
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *groupAdmin) ServeHTTP(w nethttp.ResponseWriter, r *nethttp.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	user, password, ok := r.BasicAuth()
	if !ok || user != "admin" || !a.manager.checkAdminPassword(password) {
		h.Set("WWW-Authenticate", `Basic realm="COW Group Admin", charset="UTF-8"`)
		nethttp.Error(w, "请输入后台账号和密码。", nethttp.StatusUnauthorized)
		return
	}

	var allow string
	switch r.URL.Path {
	case groupCatalogPath:
		if r.Method == "GET" {
			serveGroupCatalog(w, a.manager)
			return
		}
		allow = "GET"
	case "/group-admin.js":
		if r.Method == "GET" {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write([]byte(groupAdminJS))
			return
		}
		allow = "GET"
	case "/", "/new", "/edit", "/chain", "/nodes":
		allow = "GET"
	case "/account":
		allow = "GET, POST"
	case "/save", "/delete", "/discover", "/save-chain", "/nodes/add", "/nodes/refresh", "/nodes/delete":
		allow = "POST"
	default:
		nethttp.NotFound(w, r)
		return
	}
	if r.Method == "GET" && allow != "POST" {
		a.show(w, r)
		return
	}
	if r.Method == "POST" && allow != "GET" {
		a.submit(w, r)
		return
	}
	h.Set("Allow", allow)
	nethttp.Error(w, "此页面不支持该请求方式。", nethttp.StatusMethodNotAllowed)
}

func renderGroupAdmin(w nethttp.ResponseWriter, status int, v groupAdminView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := groupAdminPage.Execute(w, v); err != nil {
		errl.Println("render group admin page:", err)
	}
}

func groupAdminError(w nethttp.ResponseWriter, status int, message string) {
	renderGroupAdmin(w, status, groupAdminView{View: "error", Title: "无法完成操作", Message: message})
}

func (a *groupAdmin) editView(g proxyGroup) groupAdminView {
	v := groupAdminView{View: "edit", Title: "新增分组", Group: g, Token: a.formToken("group", g), Tags: strings.Join(g.Tags, ", "), Bindings: adminBindings(g)}
	if g.ID != 0 {
		v.Title = "编辑分组"
	}
	if c := g.Chain; c != nil {
		v.View, v.Title = "chain", "编辑链式分组"
		v.APIURL, v.ProxyHost, v.ProxyUser = c.APIURL, c.ProxyHost, c.ProxyUser
		v.HasPassword = true
		v.Routes = a.currentChainOptions(v.Token, c, g.Bindings)
		return v
	}

	return v
}

func (a *groupAdmin) currentChainOptions(token string, c *groupChain, bindings []groupPort) []groupAdminRegion {
	var catalog []catalogGroup
	positions := make(map[int]int)
	seenFixed := make(map[string]bool)
	ports := (proxyGroup{Chain: c, Bindings: bindings}).normalized().Bindings
	for _, binding := range ports {
		port := binding.RemotePort
		if port == 0 {
			port = c.Port
		}
		slot, ok := positions[port]
		if !ok {
			slot = len(catalog)
			positions[port] = slot
			catalog = append(catalog, catalogGroup{ID: c.GroupID, Name: c.GroupName, Port: port})
		}
		key := remotePolicyKey(c.GroupID, port, chainFixed, binding.RemoteNodeID)
		if binding.RemoteNodeID != "" && !seenFixed[key] {
			seenFixed[key] = true
			catalog[slot].Nodes = append(catalog[slot].Nodes, catalogNode{ID: binding.RemoteNodeID, Label: binding.RemoteNodeLabel})
		}
	}
	return a.chainOptions(token, c.APIURL, catalog)
}

// Each option signs only public catalog fields. The B admin password is needed
// for discovery only and never travels to the browser in a response.
func (a *groupAdmin) chainOptions(token, api string, catalog []catalogGroup) []groupAdminRegion {
	var choices []groupAdminRegion
	for _, group := range catalog {
		region := groupAdminRegion{GroupID: group.ID, Name: group.Name + " · 端口 " + strconv.Itoa(group.Port)}
		add := func(mode string, node catalogNode, label string) {
			c := groupChain{APIURL: api, GroupID: group.ID, GroupName: group.Name, Port: group.Port, Mode: mode, NodeID: node.ID}
			if mode == chainFixed {
				label += node.ID[:8]
				// Our catalog labels are proxy URLs. Retain only the scheme and
				// authority even when a remote implementation includes userinfo.
				if u, err := url.Parse(node.Label); err == nil && (u.Scheme == "socks5" || u.Scheme == "http") && u.Host != "" {
					c.NodeLabel = u.Scheme + "://" + u.Host
					label += " · " + c.NodeLabel
				}
			}
			raw, _ := json.Marshal(c)
			payload := base64.RawURLEncoding.EncodeToString(raw)
			signature := a.formToken("route/"+token, payload)
			region.Options = append(region.Options, groupAdminOption{Key: remotePolicyKey(group.ID, group.Port, mode, node.ID), Label: group.Name + ":" + strconv.Itoa(group.Port) + " / " + label, Value: payload + "." + signature})
		}
		add(chainRoundRobin, catalogNode{}, "轮询节点")
		add(chainRandom, catalogNode{}, "随机节点")
		for _, node := range group.Nodes {
			add(chainFixed, node, "固定 · ")
		}
		choices = append(choices, region)
	}
	return choices
}

func (a *groupAdmin) readChainOption(token, value string) (*groupChain, bool) {
	payload, signature, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(signature), []byte(a.formToken("route/"+token, payload))) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	var c groupChain
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return nil, false
	}
	return &c, true
}

func (a *groupAdmin) accountView() groupAdminView {
	accounts := *a.manager.credentials.Load()
	names := make([]string, 0, len(accounts))
	versions := make(map[string][]byte, len(accounts))
	for name, p := range accounts {
		names = append(names, name)
		versions[name] = p.hash
	}
	sort.Strings(names)
	return groupAdminView{View: "account", Title: "代理访问账号", Usernames: names, Token: a.formToken("account", versions)}
}

func (a *groupAdmin) findGroup(w nethttp.ResponseWriter, id string) (proxyGroup, bool) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err == nil && n > 0 {
		g, err := a.manager.store.groupByID(n)
		switch {
		case err == nil:
			return g, true
		case !errors.Is(err, sql.ErrNoRows):
			groupAdminError(w, 500, "无法读取分组配置，请重试。")
			return proxyGroup{}, false
		}
	}
	groupAdminError(w, 404, "找不到该分组，请重新选择。")
	return proxyGroup{}, false
}

func (a *groupAdmin) show(w nethttp.ResponseWriter, r *nethttp.Request) {
	var v groupAdminView
	switch r.URL.Path {
	case "/":
		groups, err := a.manager.store.groupSummaries()
		if err != nil {
			groupAdminError(w, 500, "无法读取分组配置，请重试。")
			return
		}
		v = groupAdminView{View: "groups", Title: "地区分组", Groups: groups, HasAccounts: len(*a.manager.credentials.Load()) > 0}
		switch r.URL.Query().Get("done") {
		case "save":
			v.Message = "分组已保存。"
		case "delete":
			v.Message = "分组已删除。"
		}
	case "/account":
		v = a.accountView()
		switch r.URL.Query().Get("done") {
		case "save":
			v.Message = "代理账号已保存。"
		case "delete":
			v.Message = "代理账号已删除。"
		}
	case "/nodes":
		a.showNodes(w, r, nil)
		return
	case "/new":
		v = a.editView(proxyGroup{})
	case "/edit":
		g, ok := a.findGroup(w, r.URL.Query().Get("id"))
		if !ok {
			return
		}
		v = a.editView(g)
	case "/chain":
		var g proxyGroup
		if id := r.URL.Query().Get("id"); id != "" {
			var ok bool
			if g, ok = a.findGroup(w, id); !ok {
				return
			}
		}
		v = a.editView(g)
		v.View, v.Title = "discover", "连接远端分组"
	}
	if v.View == "edit" {
		if err := a.loadNodeChoices(&v); err != nil {
			groupAdminError(w, 500, "无法读取节点库，请重试。")
			return
		}
	}
	renderGroupAdmin(w, 200, v)
}

func (a *groupAdmin) submit(w nethttp.ResponseWriter, r *nethttp.Request) {
	r.Body = nethttp.MaxBytesReader(w, r.Body, 128<<10)
	if err := r.ParseForm(); err != nil {
		groupAdminError(w, 400, "表单无效或太大，请缩短上游列表后重试。")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/nodes/") {
		a.submitNode(w, r)
		return
	}
	if r.URL.Path != "/discover" {
		a.writes.Lock()
		defer a.writes.Unlock()
	}

	f := r.PostForm
	valid := func(expected string) bool {
		if subtle.ConstantTimeCompare([]byte(expected), []byte(f.Get("token"))) == 1 {
			return true
		}
		groupAdminError(w, 403, "表单已失效，请重新打开页面后提交。")
		return false
	}
	if r.URL.Path == "/account" {
		v := a.accountView()
		if !valid(v.Token) {
			return
		}
		action, user, password := f.Get("action"), f.Get("username"), f.Get("password")
		if err := a.manager.changeProxyAccount(action, user, password); err != nil {
			v.Message = "无法保存代理账号，请重试。"
			if errors.Is(err, errAccountExists) || errors.Is(err, errAccountMissing) || errors.Is(err, errAccountAction) {
				v.Message = err.Error()
			} else if problem := validateGroupLogin(user, password); action != "delete" && problem != nil {
				v.Message = problem.Error()
			}
			renderGroupAdmin(w, 400, v)
			return
		}
		done := "save"
		if action == "delete" {
			done = "delete"
		}
		nethttp.Redirect(w, r, "/account?done="+done, nethttp.StatusSeeOther)
		return
	}

	var g proxyGroup
	if f.Get("id") != "0" || r.URL.Path == "/delete" {
		var ok bool
		if g, ok = a.findGroup(w, f.Get("id")); !ok {
			return
		}
	}
	v := a.editView(g)
	if !valid(v.Token) {
		return
	}

	if r.URL.Path == "/delete" {
		if err := a.manager.deleteGroup(g.ID); err != nil {
			groupAdminError(w, 500, "删除失败，请重试。")
			return
		}
		nethttp.Redirect(w, r, "/?done=delete", nethttp.StatusSeeOther)
		return
	}
	if r.URL.Path == "/discover" {
		a.discover(w, r, v)
		return
	}
	if r.URL.Path == "/save-chain" {
		a.saveChain(w, r, v)
		return
	}
	if g.Chain != nil {
		groupAdminError(w, 400, "请使用链式分组表单。")
		return
	}

	a.saveLocalGroup(w, r, v)
}

func (a *groupAdmin) discover(w nethttp.ResponseWriter, r *nethttp.Request, v groupAdminView) {
	api := strings.TrimSpace(r.PostForm.Get("api"))
	catalog, err := discoverGroupCatalog(r.Context(), api, r.PostForm.Get("admin-password"))
	if err == nil {
		if len(catalog) == 0 {
			err = errors.New("远端没有可选的地区分组")
		}
		// Each signed option repeats the API URL and region name.
		var optionBytes int64
		for _, group := range catalog {
			optionBytes += int64(len(group.Nodes)+2) * int64(320+len(api)+len(group.Name))
		}
		if optionBytes > 4<<20 {
			err = errors.New("远端目录过大，请缩短地址或地区名称，或减少节点后重试")
		}
	}
	if err != nil {
		v.View, v.Title, v.Message = "discover", "连接远端分组", err.Error()
		if validateChainAPIURL(api) == nil {
			v.APIURL = api
		}
		renderGroupAdmin(w, 400, v)
		return
	}
	v.View, v.Title, v.APIURL = "chain", "配置链式分组", api
	v.Routes = a.chainOptions(v.Token, api, catalog)
	if c := v.Group.Chain; c == nil || c.APIURL != api {
		v.ProxyUser, v.ProxyHost, v.HasPassword = "", "", false
		for i := range v.Bindings {
			v.Bindings[i].Selected = ""
		}
	}
	renderGroupAdmin(w, 200, v)
}

func (a *groupAdmin) saveChain(w nethttp.ResponseWriter, r *nethttp.Request, v groupAdminView) {
	f := r.PostForm
	bindings, err := formPorts(f, "route")
	if err != nil {
		groupAdminError(w, 400, err.Error())
		return
	}
	var c *groupChain
	for i, value := range f["route"] {
		choice, ok := a.readChainOption(v.Token, value)
		if !ok {
			groupAdminError(w, 400, "请选择从远端目录读取的地区和节点。")
			return
		}
		if c == nil {
			c = choice
		} else if choice.APIURL != c.APIURL || choice.GroupID != c.GroupID {
			groupAdminError(w, 400, "同一分组的所有监听端口须选择同一个远端地区。")
			return
		}
		bindings[i].Mode, bindings[i].RemotePort = choice.Mode, choice.Port
		bindings[i].RemoteNodeID, bindings[i].RemoteNodeLabel = choice.NodeID, choice.NodeLabel
	}
	c.ProxyHost = strings.TrimSpace(f.Get("proxy-host"))
	if c.ProxyHost == "" {
		u, _ := url.Parse(c.APIURL) // validated by discovery before signing
		c.ProxyHost = u.Hostname()
	}
	c.ProxyUser, c.ProxyPassword = f.Get("proxy-user"), f.Get("proxy-password")
	old := v.Group.Chain
	keepPassword := old != nil && old.APIURL == c.APIURL && strings.EqualFold(old.ProxyHost, c.ProxyHost) && old.ProxyUser == c.ProxyUser
	if keepPassword {
		allowed := map[int]bool{old.Port: true}
		for _, binding := range v.Group.Bindings {
			allowed[binding.RemotePort] = true
		}
		for _, binding := range bindings {
			if !allowed[binding.RemotePort] {
				keepPassword = false
				break
			}
		}
	}
	if c.ProxyPassword == "" && keepPassword {
		c.ProxyPassword = old.ProxyPassword
	}
	g := v.Group
	g.Upstreams, g.NodeIDs, g.Chain = nil, nil, c
	g.Bindings, g.Tags = bindings, adminTags(f.Get("tags"))
	g.Name = strings.TrimSpace(f.Get("name"))
	if g.Name == "" {
		g.Name = c.GroupName
	}
	g.Port = bindings[0].Port
	if _, err := a.manager.saveGroup(g); err != nil {
		v.Message = "保存失败，请确认本地分组名称和端口未被占用。"
		if problem := validateProxyGroup(g); problem != nil {
			v.Message = problem.Error()
		}
		if c.ProxyPassword == "" {
			v.Message = "请填写远端代理密码。更换远端地址、端口或账号后须重新输入密码。"
		}
		v.View, v.Title = "chain", "配置链式分组"
		v.Group.Name, v.Group.Port = g.Name, g.Port
		v.APIURL, v.ProxyUser, v.HasPassword = c.APIURL, c.ProxyUser, keepPassword
		v.ProxyHost = ""
		if validChainHost(c.ProxyHost) {
			v.ProxyHost = c.ProxyHost
		}
		v.Bindings, v.Tags = adminBindings(g), f.Get("tags")
		v.Routes = a.currentChainOptions(v.Token, c, bindings)
		renderGroupAdmin(w, 400, v)
		return
	}
	nethttp.Redirect(w, r, "/?done=save", nethttp.StatusSeeOther)
}
