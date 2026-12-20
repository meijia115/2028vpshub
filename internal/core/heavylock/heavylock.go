package heavylock

import (
	"strings"
	"sync"
	"time"
)

// Info 描述当前持有公共重任务互斥锁的作业信息。
type Info struct {
	Owner       string `json:"owner"`
	Description string `json:"description"`
	AcquiredAt  string `json:"acquired_at"`
}

// StatusSnapshot 返回锁的实时状态快照，便于前端展示与错峰判断。
type StatusSnapshot struct {
	Busy        bool   `json:"busy"`
	Owner       string `json:"owner,omitempty"`
	Description string `json:"description,omitempty"`
	AcquiredAt  string `json:"acquired_at,omitempty"`
	DurationSec int64  `json:"duration_sec,omitempty"`
}

// Manager 为「网站自动保活」「M5.2 定时加密备份」「Aria2 高速离线下载」提供进程内共享重任务互斥锁。
type Manager struct {
	mu      sync.Mutex
	nowFn   func() time.Time
	locked  bool
	owner   string
	desc    string
	since   time.Time
}

// New 创建一个新的重任务互斥锁管理器。
func New() *Manager {
	return &Manager{
		nowFn: time.Now,
	}
}

func (m *Manager) now() time.Time {
	if m != nil && m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// TryAcquire 尝试非阻塞获取重任务互斥锁。
// 若获取成功返回 (true, 本次持有者信息)；若已被占用则返回 (false, 当前持有者信息)。
func (m *Manager) TryAcquire(owner, desc string) (bool, Info) {
	if m == nil {
		return true, Info{
			Owner:       strings.TrimSpace(owner),
			Description: strings.TrimSpace(desc),
			AcquiredAt:  time.Now().UTC().Format(time.RFC3339),
		}
	}
	o := strings.TrimSpace(owner)
	d := strings.TrimSpace(desc)
	if o == "" {
		o = "unknown"
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.locked {
		return false, Info{
			Owner:       m.owner,
			Description: m.desc,
			AcquiredAt:  m.since.UTC().Format(time.RFC3339),
		}
	}

	now := m.now().UTC()
	m.locked = true
	m.owner = o
	m.desc = d
	m.since = now
	return true, Info{
		Owner:       m.owner,
		Description: m.desc,
		AcquiredAt:  now.Format(time.RFC3339),
	}
}

// Release 释放重任务互斥锁；仅允许当前 owner 释放，防止并发误释放他人锁。
func (m *Manager) Release(owner string) bool {
	if m == nil {
		return false
	}
	o := strings.TrimSpace(owner)

	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.locked || m.owner != o {
		return false
	}
	m.locked = false
	m.owner = ""
	m.desc = ""
	m.since = time.Time{}
	return true
}

// Status 返回当前互斥锁状态快照。
func (m *Manager) Status() StatusSnapshot {
	if m == nil {
		return StatusSnapshot{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.locked {
		return StatusSnapshot{Busy: false}
	}
	dur := int64(m.now().UTC().Sub(m.since).Seconds())
	if dur < 0 {
		dur = 0
	}
	return StatusSnapshot{
		Busy:        true,
		Owner:       m.owner,
		Description: m.desc,
		AcquiredAt:  m.since.UTC().Format(time.RFC3339),
		DurationSec: dur,
	}
}
