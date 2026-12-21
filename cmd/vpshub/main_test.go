package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

func TestEnsureSelfSignedCertIncludesSAN(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls", "panel.crt")
	keyPath := filepath.Join(dir, "tls", "panel.key")

	cert, created, err := EnsureSelfSignedCert(certPath, keyPath, []string{"203.0.113.88", "panel.example.com"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert failed: %v", err)
	}
	if !created {
		t.Fatal("expected certificate to be created on first call")
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(leaf.DNSNames, "localhost") {
		t.Fatalf("SAN DNSNames missing localhost: %v", leaf.DNSNames)
	}
	if !slices.Contains(leaf.DNSNames, "panel.example.com") {
		t.Fatalf("SAN DNSNames missing panel.example.com: %v", leaf.DNSNames)
	}
	for _, wantIP := range []string{"127.0.0.1", "::1", "203.0.113.88"} {
		found := false
		target := net.ParseIP(wantIP)
		for _, ip := range leaf.IPAddresses {
			if ip.Equal(target) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("SAN IPAddresses missing %s: %v", wantIP, leaf.IPAddresses)
		}
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatal("certificate missing ExtKeyUsageServerAuth")
	}

	// 第二次调用应复用已存在的有效证书
	_, created2, err := EnsureSelfSignedCert(certPath, keyPath, nil)
	if err != nil || created2 {
		t.Fatalf("expected existing cert to be reused: created=%v err=%v", created2, err)
	}
}

func TestInitSubcommand(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("VPSHUB_INIT_PASSWORD", "InitSubCmdPass88!")

	if err := run([]string{
		"init",
		"--data-dir", dataDir,
		"--port", "20443",
		"--entry-path", "/safe-entry",
		"--source", "github",
		"--username", "boss",
		"--tls-san", "203.0.113.10",
	}); err != nil {
		t.Fatalf("init subcommand failed: %v", err)
	}

	paths := config.ResolvePaths(dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	s, err := st.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.Port != 20443 || s.EntryPath != "/safe-entry" || s.PreferredSource != config.SourceGitHub || s.AdminUsername != "boss" {
		t.Fatalf("unexpected settings after init: %+v", s)
	}
	_, h, err := st.GetAdminAuth(ctx)
	if err != nil || !store.VerifyPassword("InitSubCmdPass88!", h) {
		t.Fatal("password was not persisted by init subcommand")
	}

	// 二次执行 init 不应覆盖现有配置
	t.Setenv("VPSHUB_INIT_PASSWORD", "ShouldNotOverride99!")
	if err := run([]string{"init", "--data-dir", dataDir, "--port", "21443", "--source", "alwaysdata"}); err != nil {
		t.Fatalf("second init failed: %v", err)
	}
	s2, err := st.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Port != 20443 || s2.PreferredSource != config.SourceGitHub {
		t.Fatalf("second init overwrote existing settings: %+v", s2)
	}
}

func TestVersionInfoAndResetCommands(t *testing.T) {
	if err := run([]string{"--version"}); err != nil {
		t.Fatalf("--version failed: %v", err)
	}

	dataDir := t.TempDir()
	paths := config.ResolvePaths(dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, _, err = st.EnsureDefaults(ctx, store.Defaults{
		Port:            18443,
		EntryPath:       "/init",
		PreferredSource: config.SourceAlwaysdata,
		AdminUsername:   "admin",
		AdminPassword:   "InitPass123!",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.EnableTOTP(ctx, "JBSWY3DPEHPK3PXP", nil)
	_ = st.SetSetting(ctx, config.SettingCaptchaEnabled, "true")
	_ = st.SetSetting(ctx, config.SettingDisableIPAccess, "true")
	_ = st.Close()

	if err := run([]string{"info", "--data-dir", dataDir, "--json"}); err != nil {
		t.Fatalf("info --json failed: %v", err)
	}
	if err := run([]string{
		"reset",
		"--data-dir", dataDir,
		"--entry-path", "/recovered",
		"--password", "NewStrongPass99!",
		"--disable-2fa",
		"--disable-captcha",
		"--unlock",
		"--reopen-ip",
	}); err != nil {
		t.Fatalf("reset failed: %v", err)
	}

	st2, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	s, err := st2.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.EntryPath != "/recovered" || s.TOTPEnabled || s.CaptchaEnabled || s.DisableIPAccess {
		t.Fatalf("unexpected settings after reset: %+v", s)
	}
	_, h, err := st2.GetAdminAuth(ctx)
	if err != nil || !store.VerifyPassword("NewStrongPass99!", h) {
		t.Fatalf("password was not updated by reset")
	}
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), runErr
}

func TestInfoPublicProbeFallbackAndNoPlaintextLeak(t *testing.T) {
	dataDir := t.TempDir()
	paths := config.ResolvePaths(dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const secretPass = "SuperSecretPlain99!"
	if _, _, err := st.EnsureDefaults(ctx, store.Defaults{
		Port:            19443,
		EntryPath:       "/safe",
		PreferredSource: config.SourceAlwaysdata,
		AdminUsername:   "rootadmin",
		AdminPassword:   secretPass,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.SetBoundDomain(ctx, "panel.example.com")
	_ = st.Close()

	// 1. 测试公网 IPv4 探测失败时快速回退，且 --json 包含必要字段、不含明文密码
	oldV4, oldV6 := infoIPv4ProbeURLs, infoIPv6ProbeURLs
	t.Cleanup(func() {
		infoIPv4ProbeURLs = oldV4
		infoIPv6ProbeURLs = oldV6
	})
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer deadSrv.Close()
	infoIPv4ProbeURLs = []string{deadSrv.URL}
	infoIPv6ProbeURLs = []string{deadSrv.URL}

	outJSON, err := captureStdout(t, func() error {
		return run([]string{"info", "--data-dir", dataDir, "--json"})
	})
	if err != nil {
		t.Fatalf("info --json failed: %v", err)
	}
	if strings.Contains(outJSON, secretPass) {
		t.Fatal("info --json leaked plaintext admin password")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(outJSON), &payload); err != nil {
		t.Fatalf("invalid json from info: %v\n%s", err, outJSON)
	}
	for _, k := range []string{"public_ipv4", "ipv4_source", "public_ipv6", "ipv6_source", "panel_urls", "password_notice", "admin_username", "totp_enabled"} {
		if _, ok := payload[k]; !ok {
			t.Fatalf("info --json missing field %q: %+v", k, payload)
		}
	}
	if notice, _ := payload["password_notice"].(string); !strings.Contains(notice, "vps_reset_pwd") {
		t.Fatalf("password_notice missing vps_reset_pwd hint: %q", notice)
	}

	// 2. 人类可读输出包含 vps_reset_pwd 提示且不泄漏明文密码
	outText, err := captureStdout(t, func() error {
		return run([]string{"info", "--data-dir", dataDir, "--no-ip-probe"})
	})
	if err != nil {
		t.Fatalf("info text failed: %v", err)
	}
	if strings.Contains(outText, secretPass) {
		t.Fatal("info text output leaked plaintext admin password")
	}
	for _, want := range []string{"vps_reset_pwd", "bcrypt", "rootadmin", "https://panel.example.com/safe/", "2FA 动态码：", "人机验证：未启用"} {
		if !strings.Contains(outText, want) {
			t.Fatalf("info text output missing %q:\n%s", want, outText)
		}
	}
	if strings.Contains(outText, "provider= enabled=false") {
		t.Fatalf("info text output should not print raw empty captcha status:\n%s", outText)
	}

	// 3. 启用人机验证后应展示 provider
	st3, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st3.SetSetting(ctx, config.SettingCaptchaProvider, config.CaptchaTurnstile)
	_ = st3.SetSetting(ctx, config.SettingCaptchaEnabled, "true")
	_ = st3.Close()
	outCap, err := captureStdout(t, func() error {
		return run([]string{"info", "--data-dir", dataDir, "--no-ip-probe"})
	})
	if err != nil {
		t.Fatalf("info captcha enabled failed: %v", err)
	}
	if !strings.Contains(outCap, "人机验证：已启用（provider=turnstile）") {
		t.Fatalf("expected enabled captcha display, got:\n%s", outCap)
	}
}

func TestResetPwdUpdatesHashClearsSessionsLockoutsAndAudits(t *testing.T) {
	dataDir := t.TempDir()
	paths := config.ResolvePaths(dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := st.EnsureDefaults(ctx, store.Defaults{
		Port:          18443,
		EntryPath:     "/p",
		AdminUsername: "admin",
		AdminPassword: "OldPassword123!",
	}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, "admin", "1.2.3.4", false, "1.2.3.4", 60)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		_, _ = st.RecordLoginFailure(ctx, "1.2.3.4", 5, 15)
	}
	_ = st.Close()

	// 1. 环境变量设置新密码（避免明文进入命令行参数）
	const newPass = "FreshResetPass2026!"
	t.Setenv("VPSHUB_NEW_PASSWORD", newPass)
	out, err := captureStdout(t, func() error {
		return run([]string{"reset-pwd", "--data-dir", dataDir})
	})
	if err != nil {
		t.Fatalf("reset-pwd env failed: %v", err)
	}
	if strings.Contains(out, newPass) {
		t.Fatal("reset-pwd must not echo manually supplied password")
	}

	st2, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	_, hash, err := st2.GetAdminAuth(ctx)
	if err != nil || !store.VerifyPassword(newPass, hash) {
		t.Fatal("new password hash does not verify")
	}
	if store.VerifyPassword("OldPassword123!", hash) {
		t.Fatal("old password should no longer verify")
	}
	if _, err := st2.GetAndTouchSession(ctx, tok, 60); err == nil {
		t.Fatal("old session should be invalidated after reset-pwd")
	}
	lock, err := st2.GetLockout(ctx, "1.2.3.4")
	if err != nil || lock.Locked {
		t.Fatalf("lockout should be cleared after reset-pwd: locked=%v err=%v", lock.Locked, err)
	}
	aud := audit.New(st2)
	logs, err := aud.Search(ctx, audit.Query{Module: "auth", Limit: 10})
	if err != nil || len(logs.Items) == 0 {
		t.Fatalf("expected audit log entry after reset-pwd: err=%v items=%v", err, logs.Items)
	}
	if strings.Contains(logs.Items[0].Detail, newPass) {
		t.Fatal("audit log leaked plaintext password")
	}
	_ = st2.Close()

	// 2. --random 自动生成强密码并写入哈希
	t.Setenv("VPSHUB_NEW_PASSWORD", "")
	randOut, err := captureStdout(t, func() error {
		return run([]string{"reset-pwd", "--data-dir", dataDir, "--random"})
	})
	if err != nil {
		t.Fatalf("reset-pwd --random failed: %v", err)
	}
	if !strings.Contains(randOut, "新生成的随机密码：") {
		t.Fatalf("expected generated password notice, got:\n%s", randOut)
	}
}
