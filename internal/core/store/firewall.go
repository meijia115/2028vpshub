package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// FirewallRule 表示持久化在 SQLite 中的自定义防火墙端口规则。
// SSH 端口与当前面板端口的硬锁定保护由 firewall 模块在 API 层与规则生成层双重注入，不依赖此表。
type FirewallRule struct {
	ID        int64  `json:"id"`
	Protocol  string `json:"protocol"`
	PortSpec  string `json:"port_spec"`
	Action    string `json:"action"`
	Comment   string `json:"comment"`
	CreatedAt string `json:"created_at"`
}

// ListFirewallRules 列出全部自定义防火墙规则（按创建顺序）。
func (s *Store) ListFirewallRules(ctx context.Context) ([]FirewallRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, protocol, port_spec, action, comment, created_at
		FROM firewall_rules
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []FirewallRule
	for rows.Next() {
		var r FirewallRule
		if err := rows.Scan(&r.ID, &r.Protocol, &r.PortSpec, &r.Action, &r.Comment, &r.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if items == nil {
		items = []FirewallRule{}
	}
	return items, nil
}

// GetFirewallRule 按 ID 读取单条规则。
func (s *Store) GetFirewallRule(ctx context.Context, id int64) (FirewallRule, error) {
	var r FirewallRule
	err := s.db.QueryRowContext(ctx, `
		SELECT id, protocol, port_spec, action, comment, created_at
		FROM firewall_rules WHERE id = ?
	`, id).Scan(&r.ID, &r.Protocol, &r.PortSpec, &r.Action, &r.Comment, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return FirewallRule{}, ErrNotFound
	}
	return r, err
}

// AddFirewallRule 新增一条自定义防火墙规则（若相同协议+端口+动作已存在则返回 ErrDuplicateRule 或 sqlite 约束错误）。
func (s *Store) AddFirewallRule(ctx context.Context, protocol, portSpec, action, comment string) (FirewallRule, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO firewall_rules (protocol, port_spec, action, comment, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, protocol, portSpec, action, comment, now)
	if err != nil {
		return FirewallRule{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return FirewallRule{}, err
	}
	return FirewallRule{
		ID:        id,
		Protocol:  protocol,
		PortSpec:  portSpec,
		Action:    action,
		Comment:   comment,
		CreatedAt: now,
	}, nil
}

// DeleteFirewallRule 删除指定 ID 的防火墙规则。
func (s *Store) DeleteFirewallRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM firewall_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}
