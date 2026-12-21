package keepalive

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseHHMM 解析 "HH:MM" 格式并返回当日分钟数（0..1439）。
func ParseHHMM(raw string) (int, error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("时间格式应为 HH:MM，当前值：%q", raw)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("时间范围无效：%q（须在 00:00–23:59 之间）", raw)
	}
	return h*60 + m, nil
}

// ComputeNextRun 在指定按天/按周策略和随机时间窗口内计算下一次执行时间（UTC RFC3339）。
// 兼容旧调用方；新模式请使用 ComputeNextRunEx。
func ComputeNextRun(now time.Time, mode string, days []int, windowStart, windowEnd string, randIntFn func(int) int) time.Time {
	return ComputeNextRunEx(now, mode, days, 0, 1, windowStart, windowEnd, randIntFn)
}

// ComputeNextRunEx 支持 daily / weekly / interval_days（每 N 天 1..90）/ monthly（每月 1..28 日）。
func ComputeNextRunEx(now time.Time, mode string, days []int, intervalDays, dayOfMonth int, windowStart, windowEnd string, randIntFn func(int) int) time.Time {
	if randIntFn == nil {
		randIntFn = cryptoRandInt
	}
	local := now.In(time.Local)
	startMin, err := ParseHHMM(windowStart)
	if err != nil {
		startMin = 8 * 60
	}
	endMin, err := ParseHHMM(windowEnd)
	if err != nil {
		endMin = 22 * 60
	}
	if endMin < startMin {
		endMin = startMin
	}

	pickInDay := func(day time.Time, isToday bool) (time.Time, bool) {
		winStart := day.Add(time.Duration(startMin) * time.Minute)
		winEnd := day.Add(time.Duration(endMin) * time.Minute)
		if isToday {
			minAllowed := local.Add(2 * time.Minute)
			if minAllowed.After(winEnd) {
				return time.Time{}, false
			}
			if minAllowed.After(winStart) {
				winStart = minAllowed
			}
		}
		spanSec := int(winEnd.Sub(winStart).Seconds())
		if spanSec <= 0 {
			return winStart.UTC(), true
		}
		return winStart.Add(time.Duration(randIntFn(spanSec+1)) * time.Second).UTC(), true
	}

	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "interval_days":
		if intervalDays < 1 || intervalDays > 90 {
			intervalDays = 7
		}
		targetDay := time.Date(local.Year(), local.Month(), local.Day()+intervalDays, 0, 0, 0, 0, local.Location())
		next, _ := pickInDay(targetDay, false)
		return next

	case "monthly":
		if dayOfMonth < 1 || dayOfMonth > 28 {
			dayOfMonth = 1
		}
		for mOff := 0; mOff <= 3; mOff++ {
			targetDay := time.Date(local.Year(), local.Month()+time.Month(mOff), dayOfMonth, 0, 0, 0, 0, local.Location())
			if targetDay.Before(time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, local.Location())) {
				continue
			}
			isToday := targetDay.Year() == local.Year() && targetDay.Month() == local.Month() && targetDay.Day() == local.Day()
			if next, ok := pickInDay(targetDay, isToday); ok {
				return next
			}
		}
		targetDay := time.Date(local.Year(), local.Month()+1, dayOfMonth, 0, 0, 0, 0, local.Location())
		next, _ := pickInDay(targetDay, false)
		return next
	}

	dayAllowed := func(wd time.Weekday) bool {
		if m != "weekly" || len(days) == 0 {
			return true
		}
		target := int(wd)
		for _, d := range days {
			if d == target {
				return true
			}
		}
		return false
	}

	for offset := 0; offset <= 14; offset++ {
		day := time.Date(local.Year(), local.Month(), local.Day()+offset, 0, 0, 0, 0, local.Location())
		if !dayAllowed(day.Weekday()) {
			continue
		}
		if next, ok := pickInDay(day, offset == 0); ok {
			return next
		}
	}
	return local.Add(24 * time.Hour).UTC()
}

// ComputeDeferTime 当互斥锁被占用或 Aria2 正在下载时，自动顺延几分钟（默认 3–8 分钟随机）。
func ComputeDeferTime(now time.Time, baseMinutes int, randIntFn func(int) int) time.Time {
	if baseMinutes <= 0 {
		baseMinutes = 5
	}
	if randIntFn == nil {
		randIntFn = cryptoRandInt
	}
	minMin := baseMinutes - 2
	if minMin < 1 {
		minMin = 1
	}
	jitterSec := randIntFn(5*60 + 1)
	return now.UTC().Add(time.Duration(minMin)*time.Minute + time.Duration(jitterSec)*time.Second)
}
