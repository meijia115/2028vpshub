package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// TrafficCycle 持久化单个计费周期的月度出站流量累计、内核快照与告警去重状态。
type TrafficCycle struct {
	CycleKey           string `json:"cycle_key"`
	Interface          string `json:"iface"`
	AccumulatedTXBytes uint64 `json:"accumulated_tx_bytes"`
	LastKernelTXBytes  uint64 `json:"last_kernel_tx_bytes"`
	LastSampledAt      string `json:"last_sampled_at"`
	AlertedThresholds  string `json:"alerted_thresholds"` // JSON 数组，如 "[80,90]"
	GuardTriggered     bool   `json:"guard_triggered"`
	GuardAction        string `json:"guard_action"`
	UpdatedAt          string `json:"updated_at"`
}

// GetTrafficCycle 读取指定计费周期记录，不存在时返回 ErrNotFound。
func (s *Store) GetTrafficCycle(ctx context.Context, cycleKey string) (TrafficCycle, error) {
	var (
		c              TrafficCycle
		accum, lastRaw int64
		triggered      int
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT cycle_key, iface, accumulated_tx_bytes, last_kernel_tx_bytes,
		       last_sampled_at, alerted_thresholds, guard_triggered, guard_action, updated_at
		FROM traffic_cycles
		WHERE cycle_key = ?
	`, cycleKey).Scan(
		&c.CycleKey,
		&c.Interface,
		&accum,
		&lastRaw,
		&c.LastSampledAt,
		&c.AlertedThresholds,
		&triggered,
		&c.GuardAction,
		&c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TrafficCycle{}, ErrNotFound
	}
	if err != nil {
		return TrafficCycle{}, err
	}
	if accum > 0 {
		c.AccumulatedTXBytes = uint64(accum)
	}
	if lastRaw > 0 {
		c.LastKernelTXBytes = uint64(lastRaw)
	}
	c.GuardTriggered = triggered != 0
	return c, nil
}

// UpsertTrafficCycle 幂等写入或更新计费周期快照。
func (s *Store) UpsertTrafficCycle(ctx context.Context, c TrafficCycle) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if c.UpdatedAt == "" {
		c.UpdatedAt = now
	}
	if c.AlertedThresholds == "" {
		c.AlertedThresholds = "[]"
	}
	triggered := 0
	if c.GuardTriggered {
		triggered = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO traffic_cycles (
			cycle_key, iface, accumulated_tx_bytes, last_kernel_tx_bytes,
			last_sampled_at, alerted_thresholds, guard_triggered, guard_action, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cycle_key) DO UPDATE SET
			iface = excluded.iface,
			accumulated_tx_bytes = excluded.accumulated_tx_bytes,
			last_kernel_tx_bytes = excluded.last_kernel_tx_bytes,
			last_sampled_at = excluded.last_sampled_at,
			alerted_thresholds = excluded.alerted_thresholds,
			guard_triggered = excluded.guard_triggered,
			guard_action = excluded.guard_action,
			updated_at = excluded.updated_at
	`,
		c.CycleKey,
		c.Interface,
		int64(c.AccumulatedTXBytes),
		int64(c.LastKernelTXBytes),
		c.LastSampledAt,
		c.AlertedThresholds,
		triggered,
		c.GuardAction,
		c.UpdatedAt,
	)
	return err
}

// ListTrafficCycles 按周期倒序返回最近的流量统计记录。
func (s *Store) ListTrafficCycles(ctx context.Context, limit int) ([]TrafficCycle, error) {
	if limit <= 0 || limit > 60 {
		limit = 12
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT cycle_key, iface, accumulated_tx_bytes, last_kernel_tx_bytes,
		       last_sampled_at, alerted_thresholds, guard_triggered, guard_action, updated_at
		FROM traffic_cycles
		ORDER BY cycle_key DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []TrafficCycle
	for rows.Next() {
		var (
			c              TrafficCycle
			accum, lastRaw int64
			triggered      int
		)
		if err := rows.Scan(
			&c.CycleKey,
			&c.Interface,
			&accum,
			&lastRaw,
			&c.LastSampledAt,
			&c.AlertedThresholds,
			&triggered,
			&c.GuardAction,
			&c.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if accum > 0 {
			c.AccumulatedTXBytes = uint64(accum)
		}
		if lastRaw > 0 {
			c.LastKernelTXBytes = uint64(lastRaw)
		}
		c.GuardTriggered = triggered != 0
		items = append(items, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if items == nil {
		items = []TrafficCycle{}
	}
	return items, nil
}
