package audit

import (
	"context"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

// Entry 表示一条操作审计日志记录。
type Entry struct {
	ID        int64  `json:"id"`
	CreatedAt string `json:"created_at"`
	Actor     string `json:"actor"`
	ClientIP  string `json:"client_ip"`
	Module    string `json:"module"`
	Action    string `json:"action"`
	Detail    string `json:"detail"`
}

// Query 定义审计日志按时间/模块/操作人/关键词检索条件。
type Query struct {
	From    string
	To      string
	Module  string
	Actor   string
	Keyword string
	Limit   int
	Offset  int
}

// QueryResult 分页检索结果。
type QueryResult struct {
	Total int     `json:"total"`
	Items []Entry `json:"items"`
}

// Logger 提供审计日志写入与检索能力。
type Logger struct {
	store *store.Store
}

// New 创建审计日志器。
func New(s *store.Store) *Logger {
	return &Logger{store: s}
}

// Log 记录一条关键操作日志。
func (l *Logger) Log(ctx context.Context, actor, clientIP, module, action, detail string) error {
	if l == nil || l.store == nil {
		return nil
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if strings.TrimSpace(clientIP) == "" {
		clientIP = "local"
	}
	_, err := l.store.DB().ExecContext(ctx, `
		INSERT INTO audit_logs (created_at, actor, client_ip, module, action, detail)
		VALUES (?, ?, ?, ?, ?, ?)
	`, time.Now().UTC().Format(time.RFC3339Nano), actor, clientIP, module, action, detail)
	return err
}

// Search 按时间范围、模块、操作人、关键词检索审计日志（最新在前）。
func (l *Logger) Search(ctx context.Context, q Query) (QueryResult, error) {
	if q.Limit <= 0 || q.Limit > 200 {
		q.Limit = 50
	}
	if q.Offset < 0 {
		q.Offset = 0
	}

	var (
		clauses []string
		args    []any
	)
	if from := normalizeTimeBound(q.From, false); from != "" {
		clauses = append(clauses, "created_at >= ?")
		args = append(args, from)
	}
	if to := normalizeTimeBound(q.To, true); to != "" {
		clauses = append(clauses, "created_at <= ?")
		args = append(args, to)
	}
	if mod := strings.TrimSpace(q.Module); mod != "" {
		clauses = append(clauses, "module = ?")
		args = append(args, mod)
	}
	if act := strings.TrimSpace(q.Actor); act != "" {
		clauses = append(clauses, "actor = ?")
		args = append(args, act)
	}
	if kw := strings.TrimSpace(q.Keyword); kw != "" {
		like := "%" + kw + "%"
		clauses = append(clauses, "(action LIKE ? OR detail LIKE ? OR client_ip LIKE ?)")
		args = append(args, like, like, like)
	}

	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}

	var total int
	countSQL := "SELECT COUNT(*) FROM audit_logs " + where
	if err := l.store.DB().QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return QueryResult{}, err
	}

	querySQL := `SELECT id, created_at, actor, client_ip, module, action, detail FROM audit_logs ` +
		where + ` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	queryArgs := append(append([]any{}, args...), q.Limit, q.Offset)
	rows, err := l.store.DB().QueryContext(ctx, querySQL, queryArgs...)
	if err != nil {
		return QueryResult{}, err
	}
	defer rows.Close()

	items := make([]Entry, 0, q.Limit)
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.CreatedAt, &e.Actor, &e.ClientIP, &e.Module, &e.Action, &e.Detail); err != nil {
			return QueryResult{}, err
		}
		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, err
	}
	return QueryResult{Total: total, Items: items}, nil
}

func normalizeTimeBound(raw string, endOfDay bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		if endOfDay {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	return s
}
