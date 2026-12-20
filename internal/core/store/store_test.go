package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/config"
)

func TestStorePersistenceAndSafetyRules(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vpshub.db")

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	initDone, genPw, err := s.EnsureDefaults(ctx, Defaults{
		Port:            19443,
		EntryPath:       "/safe",
		PreferredSource: config.SourceAlwaysdata,
		AdminUsername:   "admin",
		AdminPassword:   "StrongPass123!",
	})
	if err != nil || !initDone || genPw != "" {
		t.Fatalf("EnsureDefaults: init=%v genPw=%q err=%v", initDone, genPw, err)
	}

	// 绑定域名后，重置 verified 与 disable_ip_access
	if err := s.SetBoundDomain(ctx, "panel.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDomainLoginVerified(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, config.SettingDisableIPAccess, "true"); err != nil {
		t.Fatal(err)
	}
	// 换另一个域名时必须自动撤销验证并重新开放 IP 访问
	if err := s.SetBoundDomain(ctx, "newpanel.example.com"); err != nil {
		t.Fatal(err)
	}
	st, err := s.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.DomainLoginVerified || st.DisableIPAccess {
		t.Fatalf("expected domain switch to reset verified/disable_ip_access, got %+v", st)
	}

	// 关闭重开后数据持久化仍在
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	u, h, err := s2.GetAdminAuth(ctx)
	if err != nil || u != "admin" || !VerifyPassword("StrongPass123!", h) {
		t.Fatalf("persisted admin auth failed: user=%q err=%v", u, err)
	}
	st2, err := s2.LoadSettings(ctx)
	if err != nil || st2.Port != 19443 || st2.EntryPath != "/safe" || st2.BoundDomain != "newpanel.example.com" {
		t.Fatalf("persisted settings mismatch: %+v err=%v", st2, err)
	}
}

func TestStoreSessionAndLockoutAndRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// 会话过期自动清理
	tok, _, err := s.CreateSession(ctx, "admin", "203.0.113.10", false, "1.2.3.4", 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAndTouchSession(ctx, tok, 10); err != nil {
		t.Fatalf("expected active session, got %v", err)
	}
	// 人为把过期时间改到过去
	past := time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339Nano)
	if _, err := s.DB().ExecContext(ctx, `UPDATE sessions SET expires_at = ? WHERE token_hash = ?`, past, HashToken(tok)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAndTouchSession(ctx, tok, 10); err != ErrNotFound {
		t.Fatalf("expected expired session ErrNotFound, got %v", err)
	}

	// 防爆破锁定
	for i := 0; i < 3; i++ {
		lock, err := s.RecordLoginFailure(ctx, "198.51.100.7", 3, 5)
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 && lock.Locked {
			t.Fatalf("locked too early at attempt %d", i+1)
		}
		if i == 2 && !lock.Locked {
			t.Fatalf("expected lock at attempt 3")
		}
	}
	if err := s.ResetLoginFailures(ctx, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	lock, _ := s.GetLockout(ctx, "198.51.100.7")
	if lock.Locked || lock.FailCount != 0 {
		t.Fatalf("expected lockout cleared, got %+v", lock)
	}

	// 一次性应急恢复码
	h1 := HashToken(NormalizeRecoveryCode("ABCDE-12345"))
	if err := s.EnableTOTP(ctx, "JBSWY3DPEHPK3PXP", []string{h1}); err != nil {
		t.Fatal(err)
	}
	ok, err := s.ConsumeRecoveryCode(ctx, "abcde 12345")
	if err != nil || !ok {
		t.Fatalf("first recovery code use should succeed: ok=%v err=%v", ok, err)
	}
	ok, err = s.ConsumeRecoveryCode(ctx, "ABCDE-12345")
	if err != nil || ok {
		t.Fatalf("second recovery code use must fail: ok=%v err=%v", ok, err)
	}
}
