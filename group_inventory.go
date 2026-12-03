package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

type groupPort struct {
	Port            int    `json:"port"`
	Mode            string `json:"mode"`
	FixedNodeID     int64  `json:"fixed_node_id,omitempty"`
	RemotePort      int    `json:"remote_port,omitempty"`
	RemoteNodeID    string `json:"remote_node_id,omitempty"`
	RemoteNodeLabel string `json:"remote_node_label,omitempty"`
}

type groupDefinition struct {
	Tags  []string    `json:"tags,omitempty"`
	Chain *groupChain `json:"chain,omitempty"`
}

const groupInventorySchema = `
CREATE TABLE IF NOT EXISTS group_node_members (
	group_id INTEGER NOT NULL REFERENCES proxy_groups(id) ON DELETE CASCADE,
	node_id INTEGER NOT NULL REFERENCES group_nodes(id) ON DELETE RESTRICT,
	position INTEGER NOT NULL,
	PRIMARY KEY(group_id, position)
);
CREATE INDEX IF NOT EXISTS group_node_usage ON group_node_members(node_id);
CREATE TABLE IF NOT EXISTS group_ports (
	group_id INTEGER NOT NULL REFERENCES proxy_groups(id) ON DELETE CASCADE,
	position INTEGER NOT NULL,
	config TEXT NOT NULL,
	port INTEGER GENERATED ALWAYS AS (json_extract(config, '$.port')) STORED NOT NULL UNIQUE CHECK(port BETWEEN 1 AND 65535),
	PRIMARY KEY(group_id, position)
);`

func migrateGroupInventory(tx *sql.Tx) error {
	if _, err := tx.Exec(managedNodeSchema + ";" + groupInventorySchema); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT id, name, port, upstreams FROM proxy_groups g
		WHERE NOT EXISTS (SELECT 1 FROM group_ports p WHERE p.group_id = g.id)`)
	if err != nil {
		return err
	}
	var legacy []proxyGroup
	for rows.Next() {
		var g proxyGroup
		var raw string
		if err := rows.Scan(&g.ID, &g.Name, &g.Port, &raw); err != nil {
			rows.Close()
			return err
		}
		var route any = &g.Upstreams
		if strings.HasPrefix(strings.TrimSpace(raw), "{") {
			route = &g.Chain
		}
		if err := json.Unmarshal([]byte(raw), route); err != nil {
			rows.Close()
			return fmt.Errorf("无法迁移分组 %d 的上游", g.ID)
		}
		legacy = append(legacy, g)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range legacy {
		if _, err := writeGroup(tx, g); err != nil {
			return fmt.Errorf("迁移分组 %d：%w", g.ID, err)
		}
	}
	return nil
}

// All callers, including databases from before per-port strategies, use
// the first binding as the group's primary discovery port.
func (g proxyGroup) normalized() proxyGroup {
	if len(g.Bindings) == 0 {
		b := groupPort{Port: g.Port, Mode: chainRoundRobin}
		if c := g.Chain; c != nil {
			b.Mode, b.RemoteNodeID, b.RemoteNodeLabel = c.Mode, c.NodeID, c.NodeLabel
		}
		g.Bindings = []groupPort{b}
	}
	g.Port = g.Bindings[0].Port
	if g.Chain != nil {
		g.Chain = g.chainForPort(g.Bindings[0])
	}
	return g
}

func (g proxyGroup) chainForPort(b groupPort) *groupChain {
	c := *g.Chain
	if b.RemotePort != 0 {
		c.Port = b.RemotePort
	}
	c.Mode, c.NodeID, c.NodeLabel = b.Mode, b.RemoteNodeID, b.RemoteNodeLabel
	return &c
}

func validateProxyGroup(g proxyGroup) error {
	g = g.normalized()
	if g.ID < 0 || !validGroupName(g.Name) {
		return errors.New("请输入有效的分组名称")
	}
	for _, tag := range g.Tags {
		if tag == "" || strings.TrimSpace(tag) != tag || strings.IndexFunc(tag, unicode.IsControl) >= 0 {
			return errors.New("请输入有效的标签")
		}
	}
	if g.Chain != nil && (len(g.NodeIDs) != 0 || len(g.Upstreams) != 0) {
		return errors.New("同一分组只能使用本地节点或远端分组中的一种")
	}
	if g.Chain == nil && len(g.NodeIDs) == 0 && len(g.Upstreams) == 0 {
		return errors.New("请先添加节点，再勾选至少一个节点")
	}
	for i, raw := range g.Upstreams {
		if err := validateUpstream(raw); err != nil {
			return fmt.Errorf("第 %d 个上游：%w", i+1, err)
		}
	}
	ports := make(map[int]bool)
	for _, b := range g.Bindings {
		if b.Port < 1 || b.Port > 65535 || ports[b.Port] {
			return errors.New("监听端口须为 1 至 65535，各端口不能重复")
		}
		ports[b.Port] = true
		if g.Chain != nil {
			if b.FixedNodeID != 0 {
				return errors.New("链式端口只能选择远端节点")
			}
			if err := g.chainForPort(b).validate(); err != nil {
				return err
			}
			continue
		}
		if b.RemotePort != 0 || b.RemoteNodeID != "" || b.RemoteNodeLabel != "" {
			return errors.New("本地端口只能选择本组节点")
		}
		switch b.Mode {
		case chainRoundRobin, chainRandom:
			if b.FixedNodeID != 0 {
				return errors.New("仅固定策略可以指定节点")
			}
		case chainFixed:
			if b.FixedNodeID <= 0 || !slices.Contains(g.NodeIDs, b.FixedNodeID) {
				return errors.New("固定端口的出口必须是本组勾选的节点")
			}
		default:
			return errors.New("请为每个监听端口选择出口策略")
		}
	}
	return nil
}

const storedGroupBindings = `(SELECT json_group_array(json(config)) FROM (
	SELECT config FROM group_ports WHERE group_id=g.id ORDER BY position))`

const selectGroupDetails = `SELECT g.id, g.name, g.port, g.upstreams,
	(SELECT json_group_array(json_object('id',node_id,'url',url)) FROM (
		SELECT m.node_id, n.url FROM group_node_members m JOIN group_nodes n ON n.id=m.node_id
		WHERE m.group_id=g.id ORDER BY m.position)), ` + storedGroupBindings + ` FROM proxy_groups g`

// Both *sql.Row and *sql.Rows expose Scan, so single-group reads run the
// same decoding and validation as startup and catalog reads.
func scanGroup(row interface{ Scan(...any) error }) (proxyGroup, error) {
	var g proxyGroup
	var definition, members, bindings []byte
	if err := row.Scan(&g.ID, &g.Name, &g.Port, &definition, &members, &bindings); err != nil {
		return g, err
	}
	var d groupDefinition
	var nodes []struct {
		ID  int64
		URL string
	}
	if json.Unmarshal(definition, &d) != nil || json.Unmarshal(members, &nodes) != nil || json.Unmarshal(bindings, &g.Bindings) != nil || len(g.Bindings) == 0 || g.Port != g.Bindings[0].Port {
		return g, fmt.Errorf("分组 %d 的节点或端口配置无法读取", g.ID)
	}
	g.Tags, g.Chain = d.Tags, d.Chain
	if len(nodes) != 0 {
		g.NodeIDs = make([]int64, len(nodes))
		g.Upstreams = make([]string, len(nodes))
		for i, n := range nodes {
			g.NodeIDs[i], g.Upstreams[i] = n.ID, n.URL
		}
	}
	if err := validateProxyGroup(g); err != nil {
		return g, fmt.Errorf("分组 %d：%w", g.ID, err)
	}
	return g, nil
}

func (s *groupStore) groupByID(id int64) (proxyGroup, error) {
	return scanGroup(s.db.QueryRow(selectGroupDetails+" WHERE g.id=?", id))
}

func (s *groupStore) listGroups() ([]proxyGroup, error) {
	rows, err := s.db.Query(selectGroupDetails + " ORDER BY g.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []proxyGroup
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

type groupSummary struct {
	ID                int64
	Name, RemoteGroup string
	Port, NodeCount   int
	Tags              []string
	Bindings          []groupPort
}

func (s *groupStore) groupSummaries() ([]groupSummary, error) {
	rows, err := s.db.Query(`SELECT g.id, g.name, g.port,
		COALESCE(json_extract(g.upstreams, '$.tags'), '[]'),
		COALESCE(json_extract(g.upstreams, '$.chain.group_name'), ''),
		(SELECT count(*) FROM group_node_members WHERE group_id=g.id),
		` + storedGroupBindings + ` FROM proxy_groups g ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []groupSummary
	for rows.Next() {
		var g groupSummary
		var tags, bindings []byte
		if err := rows.Scan(&g.ID, &g.Name, &g.Port, &tags, &g.RemoteGroup, &g.NodeCount, &bindings); err != nil {
			return nil, err
		}
		if json.Unmarshal(tags, &g.Tags) != nil || json.Unmarshal(bindings, &g.Bindings) != nil || len(g.Bindings) == 0 || g.Bindings[0].Port != g.Port {
			return nil, fmt.Errorf("分组 %d 的标签或端口配置无法读取", g.ID)
		}
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

func writeGroup(tx *sql.Tx, g proxyGroup) (proxyGroup, error) {
	g = g.normalized()
	if err := validateProxyGroup(g); err != nil {
		return g, err
	}
	if len(g.NodeIDs) == 0 {
		// Import old URL lists without a network dependency. Keep order and
		// repeated entries so existing fixed remote node identifiers stay valid.
		for _, raw := range g.Upstreams {
			if _, err := tx.Exec("INSERT INTO group_nodes(url) VALUES (?) ON CONFLICT(url) DO NOTHING", raw); err != nil {
				return g, err
			}
			var id int64
			if err := tx.QueryRow("SELECT id FROM group_nodes WHERE url=?", raw).Scan(&id); err != nil {
				return g, err
			}
			g.NodeIDs = append(g.NodeIDs, id)
		}
	} else {
		g.Upstreams = nil
		for _, id := range g.NodeIDs {
			var raw string
			err := tx.QueryRow("SELECT url FROM group_nodes WHERE id=?", id).Scan(&raw)
			if errors.Is(err, sql.ErrNoRows) {
				return g, errors.New("所选节点已删除，请刷新后重新选择")
			}
			if err != nil {
				return g, err
			}
			g.Upstreams = append(g.Upstreams, raw)
		}
	}
	data, err := json.Marshal(groupDefinition{Tags: g.Tags, Chain: g.Chain})
	if err != nil {
		return g, err
	}
	if g.ID == 0 {
		err = tx.QueryRow("INSERT INTO proxy_groups(name,port,upstreams) VALUES(?,?,?) RETURNING id", g.Name, g.Port, string(data)).Scan(&g.ID)
	} else {
		err = tx.QueryRow("UPDATE proxy_groups SET name=?, port=?, upstreams=? WHERE id=? RETURNING id", g.Name, g.Port, string(data), g.ID).Scan(&g.ID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return g, errors.New("分组不存在")
	}
	if err != nil {
		return g, err
	}
	if _, err := tx.Exec("DELETE FROM group_node_members WHERE group_id=?", g.ID); err != nil {
		return g, err
	}
	for i, id := range g.NodeIDs {
		if _, err := tx.Exec("INSERT INTO group_node_members(group_id,node_id,position) VALUES(?,?,?)", g.ID, id, i); err != nil {
			return g, err
		}
	}
	if _, err := tx.Exec("DELETE FROM group_ports WHERE group_id=?", g.ID); err != nil {
		return g, err
	}
	for i, b := range g.Bindings {
		raw, err := json.Marshal(b)
		if err != nil {
			return g, err
		}
		if _, err := tx.Exec("INSERT INTO group_ports(group_id,position,config) VALUES(?,?,?)", g.ID, i, string(raw)); err != nil {
			return g, err
		}
	}
	return g, nil
}

func (s *groupStore) persistGroup(g proxyGroup) (proxyGroup, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return g, err
	}
	defer tx.Rollback()
	g, err = writeGroup(tx, g)
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
		return g, errors.New("分组名称或监听端口已被使用")
	}
	if err != nil {
		return g, err
	}
	return g, tx.Commit()
}

func (s *groupStore) saveGroup(g proxyGroup) (int64, error) {
	g, err := s.persistGroup(g)
	if err != nil {
		return 0, err
	}
	return g.ID, nil
}
