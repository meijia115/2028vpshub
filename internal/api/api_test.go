package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

type fakeCaptcha struct {
	pass bool
}

func (f *fakeCaptcha) Verify(ctx context.Context, provider, secret, token, remoteIP string) error {
	if f.pass && token == "valid-token" {
		return nil
	}
	return errors.New("invalid captcha token")
}

func newTestServer(t *testing.T, cv CaptchaVerifier) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	_, _, err = st.EnsureDefaults(context.Background(), store.Defaults{
		Port:            18443,
		EntryPath:       "/secret-entry",
		PreferredSource: config.SourceAlwaysdata,
		AdminUsername:   "admin",
		AdminPassword:   "InitPass123!",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Options{
		Store:           st,
		Audit:           audit.New(st),
		WebFS:           fstest.MapFS{"web/index.html": {Data: []byte("<h1>ok</h1>")}},
		Version:         "v0.0.1-test",
		Commit:          "testsha",
		CaptchaVerifier: cv,
		PortChecker:     func(host string, port int) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, st
}

func doJSON(t *testing.T, h http.Handler, method, path, host, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "203.0.113.99:54321"
	if host != "" {
		req.Host = host
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON failed (status=%d, body=%q): %v", rec.Code, rec.Body.String(), err)
	}
	return m
}

func TestEntryPathIsolationAndHealth(t *testing.T) {
	srv, _ := newTestServer(t, &fakeCaptcha{pass: true})

	for _, wrong := range []string{"/", "/api/health", "/wrong/api/health", "/secret-entry2/api/health"} {
		rec := doJSON(t, srv, http.MethodGet, wrong, "1.2.3.4:18443", "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("wrong path %q expected 404, got %d", wrong, rec.Code)
		}
	}
	rec := doJSON(t, srv, http.MethodGet, "/secret-entry/api/health", "1.2.3.4:18443", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid health path expected 200, got %d", rec.Code)
	}
	// 未登录访问受保护接口必须返回 401
	rec = doJSON(t, srv, http.MethodGet, "/secret-entry/api/settings", "1.2.3.4:18443", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestAuthBruteForceAndLockout(t *testing.T) {
	srv, st := newTestServer(t, &fakeCaptcha{pass: true})
	_ = st.SetSetting(context.Background(), config.SettingMaxLoginFailures, "3")
	_ = st.SetSetting(context.Background(), config.SettingLockoutMinutes, "5")

	for i := 0; i < 3; i++ {
		rec := doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "1.2.3.4:18443", "", map[string]any{
			"username": "admin",
			"password": "wrong",
		})
		if i < 2 && rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt 3 expected 429 lockout, got %d", rec.Code)
		}
	}
	// 锁定期间即使密码正确也必须被拒绝
	rec := doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "1.2.3.4:18443", "", map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 during lockout, got %d", rec.Code)
	}
}

func TestTOTPFlowAndRecoveryCode(t *testing.T) {
	srv, _ := newTestServer(t, &fakeCaptcha{pass: true})

	// 登录
	rec := doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "1.2.3.4:18443", "", map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	tok := decodeMap(t, rec)["token"].(string)

	// 1. 生成待验证密钥（此时尚未启用）
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/security/totp/setup", "", tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp setup failed: %d", rec.Code)
	}
	setup := decodeMap(t, rec)
	secret := setup["secret"].(string)
	if setup["active"].(bool) {
		t.Fatal("totp must not be active before verifying one code")
	}

	// 2. 错误动态码必须被拦截
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/security/totp/verify-enable", "", tok, map[string]any{
		"code": "000000",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected bad totp code rejection, got %d", rec.Code)
	}

	// 3. 正确动态码验证通过后才启用，并返回一次性恢复码
	code, err := ComputeTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/security/totp/verify-enable", "", tok, map[string]any{
		"code": code,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("totp verify-enable failed: %d %s", rec.Code, rec.Body.String())
	}
	codesAny := decodeMap(t, rec)["recovery_codes"].([]any)
	if len(codesAny) < 8 {
		t.Fatalf("expected >=8 recovery codes, got %d", len(codesAny))
	}
	firstRecovery := codesAny[0].(string)

	// 4. 登录未带动态码必须失败
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "", "", map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without 2FA code, got %d", rec.Code)
	}

	// 5. 使用一次性恢复码可登录一次，第二次必须失效
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "", "", map[string]any{
		"username":      "admin",
		"password":      "InitPass123!",
		"recovery_code": firstRecovery,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected recovery code login 200, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "", "", map[string]any{
		"username":      "admin",
		"password":      "InitPass123!",
		"recovery_code": firstRecovery,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected reused recovery code to fail with 401, got %d", rec.Code)
	}
}

func TestCaptchaTestBeforeEnable(t *testing.T) {
	fc := &fakeCaptcha{pass: false}
	srv, _ := newTestServer(t, fc)

	rec := doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "", "", map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	tok := decodeMap(t, rec)["token"].(string)

	// 保存配置
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/security/captcha/config", "", tok, map[string]any{
		"provider":   "turnstile",
		"site_key":   "site-123",
		"secret_key": "sec-456",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save captcha config failed: %d", rec.Code)
	}

	// 未测试直接启用 -> 必须拒绝
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/security/captcha/enable", "", tok, map[string]any{
		"enabled": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling untested captcha, got %d", rec.Code)
	}

	// 测试失败 -> 仍拒绝启用
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/security/captcha/test", "", tok, map[string]any{
		"token": "bad-token",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failed captcha test, got %d", rec.Code)
	}

	// 测试通过 -> 解锁启用
	fc.pass = true
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/security/captcha/test", "", tok, map[string]any{
		"token": "valid-token",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on passed captcha test, got %d", rec.Code)
	}
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/security/captcha/enable", "", tok, map[string]any{
		"enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 enabling tested captcha, got %d", rec.Code)
	}
}

func TestDomainUnlockGateAndAuditAPI(t *testing.T) {
	srv, _ := newTestServer(t, &fakeCaptcha{pass: true})

	rec := doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "1.2.3.4:18443", "", map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	tok := decodeMap(t, rec)["token"].(string)

	// 绑定域名
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/settings/domain", "1.2.3.4:18443", tok, map[string]any{
		"domain": "panel.example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bind domain failed: %d", rec.Code)
	}

	// 尚未通过新域名登录一次 -> 严禁关闭原 IP 端口访问！
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/settings/ip-access", "1.2.3.4:18443", tok, map[string]any{
		"disable_ip_access": true,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before domain login verified, got %d", rec.Code)
	}

	// 模拟通过 Caddy 反代从新域名登录一次（对端为回环地址 + Host=panel.example.com）
	var loginBuf bytes.Buffer
	_ = json.NewEncoder(&loginBuf).Encode(map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	loginReq := httptest.NewRequest(http.MethodPost, "/secret-entry/api/auth/login", &loginBuf)
	loginReq.RemoteAddr = "127.0.0.1:41234"
	loginReq.Host = "panel.example.com"
	loginReq.Header.Set("X-Real-IP", "203.0.113.99")
	loginReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, loginReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("domain login failed: %d", rec.Code)
	}
	if !decodeMap(t, rec)["domain_login_verified"].(bool) {
		t.Fatal("expected domain_login_verified=true after domain login")
	}

	// 现在才允许关闭原 IP+自签端口公网访问
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/settings/ip-access", "panel.example.com", tok, map[string]any{
		"disable_ip_access": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 disabling ip access after verified domain login, got %d %s", rec.Code, rec.Body.String())
	}

	// 原 IP 访问以及公网直连伪造 Host 头访问均必须返回 404，经回环反代的绑定域名可正常访问
	rec = doJSON(t, srv, http.MethodGet, "/secret-entry/api/health", "1.2.3.4:18443", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on direct IP after disable_ip_access, got %d", rec.Code)
	}
	rec = doJSON(t, srv, http.MethodGet, "/secret-entry/api/health", "panel.example.com", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on direct non-loopback spoofed Host header, got %d", rec.Code)
	}
	proxyReq := httptest.NewRequest(http.MethodGet, "/secret-entry/api/health", nil)
	proxyReq.RemoteAddr = "127.0.0.1:41235"
	proxyReq.Host = "panel.example.com"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, proxyReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on proxied bound domain, got %d", rec.Code)
	}

	// 审计日志接口有完整记录（需经回环反代访问）
	auditReq := httptest.NewRequest(http.MethodGet, "/secret-entry/api/audit?module=settings", nil)
	auditReq.RemoteAddr = "127.0.0.1:41236"
	auditReq.Host = "panel.example.com"
	auditReq.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, auditReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit api failed: %d", rec.Code)
	}
	if int(decodeMap(t, rec)["total"].(float64)) < 2 {
		t.Fatalf("expected >=2 settings audit records, got %s", rec.Body.String())
	}
}

func TestTOTPQRCodeTrailingSlashAndFirewallSync(t *testing.T) {
	srv, _ := newTestServer(t, &fakeCaptcha{pass: true})

	// 1. 访问缺少末尾斜杠的入口路径应 302 重定向到带斜杠版本
	req := httptest.NewRequest(http.MethodGet, "/secret-entry", nil)
	req.Host = "127.0.0.1:18443"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/secret-entry/" {
		t.Fatalf("expected 302 redirect to /secret-entry/, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. 登录并检查 /api/security/totp/setup 返回离线 PNG Data URL
	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/auth/login", "", "", map[string]any{
		"username": "admin",
		"password": "InitPass123!",
	})
	tok := decodeMap(t, rec)["token"].(string)

	rec = doJSON(t, srv, http.MethodPost, "/secret-entry/api/security/totp/setup", "", tok, map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("totp setup failed: %d %s", rec.Code, rec.Body.String())
	}
	qrMap := decodeMap(t, rec)
	qrURL, _ := qrMap["qr_data_url"].(string)
	if !strings.HasPrefix(qrURL, "data:image/png;base64,") {
		t.Fatalf("expected qr_data_url PNG data URI, got %q", qrURL[:min(40, len(qrURL))])
	}

	// 3. 验证修改面板端口前会先触发 FirewallPortSync
	syncedPort := 0
	srv.firewallPortSync = func(ctx context.Context, newPort int) (bool, string, error) {
		syncedPort = newPort
		return true, "ok", nil
	}
	rec = doJSON(t, srv, http.MethodPut, "/secret-entry/api/settings/endpoint", "", tok, map[string]any{
		"port":       29443,
		"entry_path": "/secret-entry",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update endpoint failed: %d %s", rec.Code, rec.Body.String())
	}
	if syncedPort != 29443 {
		t.Fatalf("expected FirewallPortSync called with 29443, got %d", syncedPort)
	}
}
