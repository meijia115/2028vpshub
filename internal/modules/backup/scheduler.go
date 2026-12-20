package backup

import (
	"context"
	"strings"
	"time"
)

// ComputeNextRunTime 根据定时策略计算下一次执行时间（UTC）。
func ComputeNextRunTime(cfg Config, now time.Time) time.Time {
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	n := now.In(loc)

	switch cfg.ScheduleMode {
	case ScheduleCustom:
		hrs := cfg.CustomEveryHrs
		if hrs < 1 {
			hrs = 24
		}
		return now.Add(time.Duration(hrs) * time.Hour).UTC()
	case ScheduleWeekly:
		targetWD := time.Weekday(cfg.DayOfWeek % 7)
		candidate := time.Date(n.Year(), n.Month(), n.Day(), cfg.Hour, cfg.Minute, 0, 0, loc)
		daysAhead := (int(targetWD) - int(n.Weekday()) + 7) % 7
		candidate = candidate.AddDate(0, 0, daysAhead)
		if !candidate.After(n) {
			candidate = candidate.AddDate(0, 0, 7)
		}
		return candidate.UTC()
	case ScheduleMonthly:
		dom := cfg.DayOfMonth
		if dom < 1 {
			dom = 1
		}
		if dom > 28 {
			dom = 28
		}
		candidate := time.Date(n.Year(), n.Month(), dom, cfg.Hour, cfg.Minute, 0, 0, loc)
		if !candidate.After(n) {
			candidate = candidate.AddDate(0, 1, 0)
		}
		return candidate.UTC()
	default: // daily
		candidate := time.Date(n.Year(), n.Month(), n.Day(), cfg.Hour, cfg.Minute, 0, 0, loc)
		if !candidate.After(n) {
			candidate = candidate.AddDate(0, 0, 1)
		}
		return candidate.UTC()
	}
}

// Start 启动后台定时加密备份调度器（低开销每 30 秒检查一次到期任务）。
func (s *Service) Start() {
	s.schedMu.Lock()
	if s.schedRunning {
		s.schedMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.schedCancel = cancel
	s.schedRunning = true
	s.schedMu.Unlock()

	go s.schedulerLoop(ctx)
}

// Stop 优雅停止后台定时备份调度器。
func (s *Service) Stop() {
	s.schedMu.Lock()
	cancel := s.schedCancel
	s.schedCancel = nil
	s.schedRunning = false
	s.schedMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Service) schedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tickScheduler(ctx)
		}
	}
}

func (s *Service) tickScheduler(ctx context.Context) {
	cfg, err := s.LoadConfig(ctx)
	if err != nil || !cfg.ScheduleEnabled {
		return
	}
	if cfg.Password == "" || (!cfg.GitHub.Enabled && !cfg.FTP.Enabled) {
		return
	}
	meta, _ := s.LoadLastRunMeta(ctx)
	now := s.now().UTC()

	if strings.TrimSpace(meta.NextRunAt) == "" {
		meta.NextRunAt = ComputeNextRunTime(cfg, now).Format(time.RFC3339)
		_ = s.saveLastRunMeta(ctx, meta)
		return
	}
	nextAt, err := time.Parse(time.RFC3339, meta.NextRunAt)
	if err != nil {
		meta.NextRunAt = ComputeNextRunTime(cfg, now).Format(time.RFC3339)
		_ = s.saveLastRunMeta(ctx, meta)
		return
	}
	if now.Before(nextAt) {
		return
	}

	// 到期：尝试触发定时加密备份（遇 heavylock 或 Aria2 忙碌时自动顺延 5 分钟）
	_, startErr := s.StartBackup(ctx, "scheduled", nil, "scheduler", "local")
	if startErr != nil {
		meta.DeferCount++
		meta.NextRunAt = now.Add(5 * time.Minute).Format(time.RFC3339)
		meta.LastMessage = "定时备份顺延：" + startErr.Error()
		_ = s.saveLastRunMeta(ctx, meta)
		return
	}
	meta.DeferCount = 0
	meta.NextRunAt = ComputeNextRunTime(cfg, now).Format(time.RFC3339)
	_ = s.saveLastRunMeta(ctx, meta)
}
