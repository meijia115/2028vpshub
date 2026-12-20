package heavylock

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeavyLockMutualExclusion(t *testing.T) {
	m := New()
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m.nowFn = func() time.Time { return base }

	if st := m.Status(); st.Busy {
		t.Fatalf("expected initially free, got %+v", st)
	}

	ok, info := m.TryAcquire("keepalive:task1", "网站保活任务1")
	if !ok || info.Owner != "keepalive:task1" {
		t.Fatalf("expected acquire success, got ok=%v info=%+v", ok, info)
	}

	// 另一任务无法抢占
	ok2, holder := m.TryAcquire("backup:daily", "定时加密备份")
	if ok2 || holder.Owner != "keepalive:task1" || holder.Description != "网站保活任务1" {
		t.Fatalf("expected blocked by keepalive:task1, got ok=%v holder=%+v", ok2, holder)
	}

	// 非持有者无法误释放
	if released := m.Release("backup:daily"); released {
		t.Fatal("non-owner should not release lock")
	}

	base = base.Add(42 * time.Second)
	st := m.Status()
	if !st.Busy || st.Owner != "keepalive:task1" || st.DurationSec != 42 {
		t.Fatalf("unexpected status snapshot: %+v", st)
	}

	// 持有者正常释放
	if released := m.Release("keepalive:task1"); !released {
		t.Fatal("owner should release lock")
	}
	if st := m.Status(); st.Busy {
		t.Fatalf("expected free after release, got %+v", st)
	}

	// 释放后其他任务可以重新获取
	ok3, info3 := m.TryAcquire("aria2:heavy", "离线大文件下载")
	if !ok3 || info3.Owner != "aria2:heavy" {
		t.Fatalf("expected re-acquire success, got ok=%v info=%+v", ok3, info3)
	}
	m.Release("aria2:heavy")
}

func TestHeavyLockConcurrentRace(t *testing.T) {
	m := New()
	var winners int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if ok, _ := m.TryAcquire("worker", "并发竞争测试"); ok {
				atomic.AddInt32(&winners, 1)
			}
		}(i)
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("expected exactly 1 winner, got %d", winners)
	}
}
