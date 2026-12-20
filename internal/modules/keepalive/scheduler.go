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

// ComputeNextRun 在指定按天/周策略和随机时间窗口内计算下一次执行时间（UTC RFC3339）。
// 若当前时间尚未超过今日窗口结束时间且今日匹配，则从当前+1分钟到窗口结束之间随机选点（避免新建立即触发）。
func ComputeNextRun(now time.Time, mode string, days []int, windowStart, windowEnd string, randIntFn func(int) int) time.Time {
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

	dayAllowed := func(wd time.Weekday) bool {
		if strings.ToLower(strings.TrimSpace(mode)) != "weekly" || len(days) == 0 {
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
		winStart := day.Add(time.Duration(startMin) * time.Minute)
		winEnd := day.Add(time.Duration(endMin) * time.Minute)
		if offset == 0 {
			minAllowed := local.Add(2 * time.Minute)
			if minAllowed.After(winEnd) {
				continue
			}
			if minAllowed.After(winStart) {
				winStart = minAllowed
			}
		}
		spanSec := int(winEnd.Sub(winStart).Seconds())
		if spanSec <= 0 {
			return winStart.UTC()
		}
		return winStart.Add(time.Duration(randIntFn(spanSec+1)) * time.Second).UTC()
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
