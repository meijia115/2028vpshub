package store

import (
	"context"
	"encoding/json"
	"strings"
)

// BackupRunRecord 保存单次加密备份或搬家还原的历史记录。
type BackupRunRecord struct {
	ID           int64    `json:"id"`
	Kind         string   `json:"kind"`         // backup | restore
	TriggerMode  string   `json:"trigger_mode"` // manual | scheduled | cli
	Status       string   `json:"status"`       // ok | partial | failed | skipped
	StartedAt    string   `json:"started_at"`
	FinishedAt   string   `json:"finished_at"`
	DurationMs   int64    `json:"duration_ms"`
	ArchiveName  string   `json:"archive_name"`
	SizeBytes    int64    `json:"size_bytes"`
	SHA256       string   `json:"sha256"`
	Modules      []string `json:"modules"`
	Destinations []string `json:"destinations"`
	Source       string   `json:"source"`
	Summary      string   `json:"summary"`
	LogsText     string   `json:"logs_text"`
}

// InsertBackupRun 写入一条备份/还原记录并保留最近 keep 条（默认 100）。
func (s *Store) InsertBackupRun(ctx context.Context, rec BackupRunRecord, keep int) (int64, error) {
	if rec.Kind == "" {
		rec.Kind = "backup"
	}
	if rec.TriggerMode == "" {
		rec.TriggerMode = "manual"
	}
	if rec.StartedAt == "" {
		rec.StartedAt = nowUTC()
	}
	if rec.Modules == nil {
		rec.Modules = []string{}
	}
	if rec.Destinations == nil {
		rec.Destinations = []string{}
	}
	modJSON, _ := json.Marshal(rec.Modules)
	destJSON, _ := json.Marshal(rec.Destinations)

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO backup_runs (
			kind, trigger_mode, status, started_at, finished_at, duration_ms,
			archive_name, size_bytes, sha256, modules_json, destinations_json,
			source, summary, logs_text
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.Kind, rec.TriggerMode, rec.Status, rec.StartedAt, rec.FinishedAt, rec.DurationMs,
		strings.TrimSpace(rec.ArchiveName), rec.SizeBytes, strings.TrimSpace(rec.SHA256),
		string(modJSON), string(destJSON), strings.TrimSpace(rec.Source),
		rec.Summary, rec.LogsText)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()

	if keep > 0 {
		_, _ = s.db.ExecContext(ctx, `
			DELETE FROM backup_runs
			WHERE id NOT IN (
				SELECT id FROM backup_runs ORDER BY id DESC LIMIT ?
			)
		`, keep)
	}
	return id, nil
}

// ListBackupRuns 按时间倒序列出最近 limit 条备份与还原记录。
func (s *Store) ListBackupRuns(ctx context.Context, limit int) ([]BackupRunRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kind, trigger_mode, status, started_at, finished_at, duration_ms,
		       archive_name, size_bytes, sha256, modules_json, destinations_json,
		       source, summary, logs_text
		FROM backup_runs
		ORDER BY id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BackupRunRecord, 0)
	for rows.Next() {
		var rec BackupRunRecord
		var modJSON, destJSON string
		if err := rows.Scan(
			&rec.ID, &rec.Kind, &rec.TriggerMode, &rec.Status, &rec.StartedAt,
			&rec.FinishedAt, &rec.DurationMs, &rec.ArchiveName, &rec.SizeBytes,
			&rec.SHA256, &modJSON, &destJSON, &rec.Source, &rec.Summary, &rec.LogsText,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(modJSON), &rec.Modules)
		_ = json.Unmarshal([]byte(destJSON), &rec.Destinations)
		if rec.Modules == nil {
			rec.Modules = []string{}
		}
		if rec.Destinations == nil {
			rec.Destinations = []string{}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
