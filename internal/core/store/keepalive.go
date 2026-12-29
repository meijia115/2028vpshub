package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// KeepaliveTaskRecord 保存单个网站自动保活任务记录（凭证 JSON 仅后端使用，禁止直接透出明文密码）。
type KeepaliveTaskRecord struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	TemplateID        string            `json:"template_id"`
	Enabled           bool              `json:"enabled"`
	ScheduleMode      string            `json:"schedule_mode"` // daily | weekly | interval_days | monthly
	ScheduleDays      []int             `json:"schedule_days"` // weekly 模式使用：0=周日..6=周六
	IntervalDays      int               `json:"interval_days"` // interval_days 模式使用：1..90
	DayOfMonth        int               `json:"day_of_month"`  // monthly 模式使用：1..28
	DwellMinSec       int               `json:"dwell_min_sec"` // 登录后随机停留最小秒数（60..600）
	DwellMaxSec       int               `json:"dwell_max_sec"` // 登录后随机停留最大秒数（60..600）
	WindowStart       string            `json:"window_start"`  // HH:MM
	WindowEnd         string            `json:"window_end"`    // HH:MM
	Credentials       map[string]string `json:"-"`
	StepsOverrideJSON string            `json:"steps_override_json"`
	CheckURLOverride  string            `json:"check_url_override"`
	LastRunAt         string            `json:"last_run_at"`
	LastStatus        string            `json:"last_status"`
	LastMessage       string            `json:"last_message"`
	LastReusedSession bool              `json:"last_reused_session"`
	NextRunAt         string            `json:"next_run_at"`
	DeferCount        int               `json:"defer_count"`
	CreatedAt         string            `json:"created_at"`
	UpdatedAt         string            `json:"updated_at"`
}

// KeepaliveRunRecord 保存单次保活运行日志记录。
type KeepaliveRunRecord struct {
	ID              int64  `json:"id"`
	TaskID          string `json:"task_id"`
	TriggerMode     string `json:"trigger_mode"` // scheduled | manual
	Status          string `json:"status"`       // ok | failed | skipped
	StartedAt       string `json:"started_at"`
	FinishedAt      string `json:"finished_at"`
	DurationMs      int64  `json:"duration_ms"`
	ReusedSession   bool   `json:"reused_session"`
	DeferCount      int    `json:"defer_count"`
	CacheFreedBytes int64  `json:"cache_freed_bytes"`
	AlertSent       bool   `json:"alert_sent"`
	Summary         string `json:"summary"`
	LogsText        string `json:"logs_text"`
	FinalURL        string `json:"final_url"`
	PageTitle       string `json:"page_title"`
	HasScreenshot   bool   `json:"has_screenshot"`
}

// ListKeepaliveTasks 按创建时间列出所有保活任务。
func (s *Store) ListKeepaliveTasks(ctx context.Context) ([]KeepaliveTaskRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, template_id, enabled, schedule_mode, schedule_days_json,
		       interval_days, day_of_month, dwell_min_sec, dwell_max_sec,
		       window_start, window_end, credentials_json, steps_override_json,
		       check_url_override, last_run_at, last_status, last_message,
		       last_reused_session, next_run_at, defer_count, created_at, updated_at
		FROM keepalive_tasks
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]KeepaliveTaskRecord, 0)
	for rows.Next() {
		rec, err := scanKeepaliveTask(rows, s)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetKeepaliveTask 按 ID 读取单个保活任务。
func (s *Store) GetKeepaliveTask(ctx context.Context, id string) (KeepaliveTaskRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, template_id, enabled, schedule_mode, schedule_days_json,
		       interval_days, day_of_month, dwell_min_sec, dwell_max_sec,
		       window_start, window_end, credentials_json, steps_override_json,
		       check_url_override, last_run_at, last_status, last_message,
		       last_reused_session, next_run_at, defer_count, created_at, updated_at
		FROM keepalive_tasks
		WHERE id = ?
	`, strings.TrimSpace(id))
	rec, err := scanKeepaliveTask(row, s)
	if errors.Is(err, sql.ErrNoRows) {
		return KeepaliveTaskRecord{}, ErrNotFound
	}
	return rec, err
}

// UpsertKeepaliveTask 创建或更新保活任务。
func (s *Store) UpsertKeepaliveTask(ctx context.Context, rec KeepaliveTaskRecord) error {
	now := nowUTC()
	if rec.CreatedAt == "" {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if rec.ScheduleDays == nil {
		rec.ScheduleDays = []int{}
	}
	if rec.Credentials == nil {
		rec.Credentials = map[string]string{}
	}
	daysJSON, err := json.Marshal(rec.ScheduleDays)
	if err != nil {
		return err
	}
	credJSON, err := json.Marshal(rec.Credentials)
	if err != nil {
		return err
	}
	sealedCred, err := s.EncryptSecret(string(credJSON))
	if err != nil {
		return err
	}
	enInt := 0
	if rec.Enabled {
		enInt = 1
	}
	reusedInt := 0
	if rec.LastReusedSession {
		reusedInt = 1
	}
	if rec.DwellMinSec == 0 && rec.DwellMaxSec == 0 {
		rec.DwellMinSec = 60
		rec.DwellMaxSec = 600
	} else {
		if rec.DwellMinSec == 0 {
			rec.DwellMinSec = 60
		}
		if rec.DwellMaxSec == 0 {
			rec.DwellMaxSec = 600
		}
		if rec.DwellMinSec > rec.DwellMaxSec {
			rec.DwellMaxSec = rec.DwellMinSec
		}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO keepalive_tasks (
			id, name, template_id, enabled, schedule_mode, schedule_days_json,
			interval_days, day_of_month, dwell_min_sec, dwell_max_sec,
			window_start, window_end, credentials_json, steps_override_json,
			check_url_override, last_run_at, last_status, last_message,
			last_reused_session, next_run_at, defer_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			template_id = excluded.template_id,
			enabled = excluded.enabled,
			schedule_mode = excluded.schedule_mode,
			schedule_days_json = excluded.schedule_days_json,
			interval_days = excluded.interval_days,
			day_of_month = excluded.day_of_month,
			dwell_min_sec = excluded.dwell_min_sec,
			dwell_max_sec = excluded.dwell_max_sec,
			window_start = excluded.window_start,
			window_end = excluded.window_end,
			credentials_json = excluded.credentials_json,
			steps_override_json = excluded.steps_override_json,
			check_url_override = excluded.check_url_override,
			last_run_at = excluded.last_run_at,
			last_status = excluded.last_status,
			last_message = excluded.last_message,
			last_reused_session = excluded.last_reused_session,
			next_run_at = excluded.next_run_at,
			defer_count = excluded.defer_count,
			updated_at = excluded.updated_at
	`,
		rec.ID, rec.Name, rec.TemplateID, enInt, rec.ScheduleMode, string(daysJSON),
		rec.IntervalDays, rec.DayOfMonth, rec.DwellMinSec, rec.DwellMaxSec,
		rec.WindowStart, rec.WindowEnd, sealedCred, rec.StepsOverrideJSON,
		rec.CheckURLOverride, rec.LastRunAt, rec.LastStatus, rec.LastMessage,
		reusedInt, rec.NextRunAt, rec.DeferCount, rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

// UpdateKeepaliveTaskRuntime 仅更新任务的运行结果与下次调度时间，避免覆盖并发编辑的配置字段。
func (s *Store) UpdateKeepaliveTaskRuntime(ctx context.Context, id, lastRunAt, lastStatus, lastMsg string, reused bool, nextRunAt string, deferCount int) error {
	reusedInt := 0
	if reused {
		reusedInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE keepalive_tasks
		SET last_run_at = ?, last_status = ?, last_message = ?,
		    last_reused_session = ?, next_run_at = ?, defer_count = ?, updated_at = ?
		WHERE id = ?
	`, lastRunAt, lastStatus, lastMsg, reusedInt, nextRunAt, deferCount, nowUTC(), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteKeepaliveTask 删除保活任务及其全部运行记录。
func (s *Store) DeleteKeepaliveTask(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	cleanID := strings.TrimSpace(id)
	if _, err := tx.ExecContext(ctx, `DELETE FROM keepalive_runs WHERE task_id = ?`, cleanID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM keepalive_tasks WHERE id = ?`, cleanID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// AppendKeepaliveRun 记录一条运行日志并自动裁剪只保留最近 keepPerTask 条（防 SQLite 膨胀）。
func (s *Store) AppendKeepaliveRun(ctx context.Context, rec KeepaliveRunRecord, keepPerTask int) (int64, error) {
	if keepPerTask <= 0 {
		keepPerTask = 50
	}
	reusedInt := 0
	if rec.ReusedSession {
		reusedInt = 1
	}
	alertInt := 0
	if rec.AlertSent {
		alertInt = 1
	}
	ssInt := 0
	if rec.HasScreenshot {
		ssInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO keepalive_runs (
			task_id, trigger_mode, status, started_at, finished_at, duration_ms,
			reused_session, defer_count, cache_freed_bytes, alert_sent, summary, logs_text,
			final_url, page_title, has_screenshot
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.TaskID, rec.TriggerMode, rec.Status, rec.StartedAt, rec.FinishedAt, rec.DurationMs,
		reusedInt, rec.DeferCount, rec.CacheFreedBytes, alertInt, rec.Summary, rec.LogsText,
		rec.FinalURL, rec.PageTitle, ssInt)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()

	_, _ = s.db.ExecContext(ctx, `
		DELETE FROM keepalive_runs
		WHERE task_id = ? AND id NOT IN (
			SELECT id FROM keepalive_runs WHERE task_id = ? ORDER BY id DESC LIMIT ?
		)
	`, rec.TaskID, rec.TaskID, keepPerTask)
	return id, nil
}

// ListKeepaliveRuns 按倒序查询指定任务最近 limit 条运行日志。
func (s *Store) ListKeepaliveRuns(ctx context.Context, taskID string, limit int) ([]KeepaliveRunRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, task_id, trigger_mode, status, started_at, finished_at, duration_ms,
		       reused_session, defer_count, cache_freed_bytes, alert_sent, summary, logs_text,
		       final_url, page_title, has_screenshot
		FROM keepalive_runs
		WHERE task_id = ?
		ORDER BY id DESC
		LIMIT ?
	`, strings.TrimSpace(taskID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]KeepaliveRunRecord, 0)
	for rows.Next() {
		var rec KeepaliveRunRecord
		var reusedInt, alertInt, ssInt int
		if err := rows.Scan(
			&rec.ID, &rec.TaskID, &rec.TriggerMode, &rec.Status, &rec.StartedAt, &rec.FinishedAt, &rec.DurationMs,
			&reusedInt, &rec.DeferCount, &rec.CacheFreedBytes, &alertInt, &rec.Summary, &rec.LogsText,
			&rec.FinalURL, &rec.PageTitle, &ssInt,
		); err != nil {
			return nil, err
		}
		rec.ReusedSession = reusedInt != 0
		rec.AlertSent = alertInt != 0
		rec.HasScreenshot = ssInt != 0
		out = append(out, rec)
	}
	return out, rows.Err()
}

type keepaliveRowScanner interface {
	Scan(dest ...any) error
}

func scanKeepaliveTask(row keepaliveRowScanner, s *Store) (KeepaliveTaskRecord, error) {
	var rec KeepaliveTaskRecord
	var enInt, reusedInt int
	var daysJSON, credJSON string
	if err := row.Scan(
		&rec.ID, &rec.Name, &rec.TemplateID, &enInt, &rec.ScheduleMode, &daysJSON,
		&rec.IntervalDays, &rec.DayOfMonth, &rec.DwellMinSec, &rec.DwellMaxSec,
		&rec.WindowStart, &rec.WindowEnd, &credJSON, &rec.StepsOverrideJSON,
		&rec.CheckURLOverride, &rec.LastRunAt, &rec.LastStatus, &rec.LastMessage,
		&reusedInt, &rec.NextRunAt, &rec.DeferCount, &rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return KeepaliveTaskRecord{}, err
	}
	if rec.DayOfMonth < 1 || rec.DayOfMonth > 28 {
		rec.DayOfMonth = 1
	}
	if rec.DwellMinSec == 0 && rec.DwellMaxSec == 0 {
		rec.DwellMinSec = 60
		rec.DwellMaxSec = 600
	} else {
		if rec.DwellMinSec == 0 {
			rec.DwellMinSec = 60
		}
		if rec.DwellMaxSec == 0 {
			rec.DwellMaxSec = 600
		}
		if rec.DwellMinSec > rec.DwellMaxSec {
			rec.DwellMaxSec = rec.DwellMinSec
		}
	}
	rec.Enabled = enInt != 0
	rec.LastReusedSession = reusedInt != 0
	if strings.TrimSpace(daysJSON) != "" {
		_ = json.Unmarshal([]byte(daysJSON), &rec.ScheduleDays)
	}
	if rec.ScheduleDays == nil {
		rec.ScheduleDays = []int{}
	}
	if strings.TrimSpace(credJSON) != "" {
		plainCred := credJSON
		if s != nil {
			var derr error
			plainCred, derr = s.DecryptSecret(credJSON)
			if derr != nil {
				return KeepaliveTaskRecord{}, derr
			}
		}
		_ = json.Unmarshal([]byte(plainCred), &rec.Credentials)
	}
	if rec.Credentials == nil {
		rec.Credentials = map[string]string{}
	}
	return rec, nil
}
