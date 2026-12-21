package keepalive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/heavylock"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
)

func TestEvaluateEnvironmentHardBlocks(t *testing.T) {
	lowNoSwap := appstore.HostFacts{MemTotalMB: 980, SwapTotalMB: 0, DiskFreeMB: 8000}
	r := EvaluateEnvironment(lowNoSwap, "/usr/bin/chromium")
	if r.CanEnable || r.CanRun || r.Status != "block" || r.ActionTarget != "dashboard" {
		t.Fatalf("expected low-mem no-swap hard block to dashboard, got %+v", r)
	}

	lowWithSwap := appstore.HostFacts{MemTotalMB: 980, SwapTotalMB: 2048, DiskFreeMB: 8000}
	r2 := EvaluateEnvironment(lowWithSwap, "/usr/bin/chromium")
	if !r2.CanEnable || !r2.CanRun || r2.Status != "ok" {
		t.Fatalf("expected low-mem with 2GB swap allowed, got %+v", r2)
	}

	r3 := EvaluateEnvironment(lowWithSwap, "")
	if !r3.CanEnable || r3.CanRun || r3.ActionTarget != "appstore" {
		t.Fatalf("expected missing chromium guide to appstore, got %+v", r3)
	}

	lowDisk := appstore.HostFacts{MemTotalMB: 4096, SwapTotalMB: 0, DiskFreeMB: 200}
	r4 := EvaluateEnvironment(lowDisk, "/usr/bin/chromium")
	if r4.CanEnable || r4.CanRun || r4.Status != "block" {
		t.Fatalf("expected low disk block, got %+v", r4)
	}

	highMem := appstore.HostFacts{MemTotalMB: 4096, SwapTotalMB: 0, DiskFreeMB: 8000}
	r5 := EvaluateEnvironment(highMem, "/usr/bin/chromium")
	if !r5.CanEnable || !r5.CanRun || r5.Status != "ok" {
		t.Fatalf("expected high-mem allowed, got %+v", r5)
	}
}

func TestProfileIdentityCacheCleanupAndReset(t *testing.T) {
	root := t.TempDir()
	if _, err := ProfileDir(root, "../escape"); err == nil {
		t.Fatal("expected path traversal rejected")
	}

	dir, id1, err := EnsureProfileAndIdentity(root, "ka_test01", "en-US", "Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	// 第二次调用必须沿用同一套固定设备身份
	_, id2, err := EnsureProfileAndIdentity(root, "ka_test01", "zh-CN", "Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	if id1.UserAgent != id2.UserAgent || id1.Width != id2.Width || id1.Timezone != id2.Timezone {
		t.Fatalf("identity should persist: %+v vs %+v", id1, id2)
	}

	// 写入必须保留的核心状态 + 必须清理的大体积缓存 + 残留锁文件
	mustWrite := func(rel string, n int) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bytes.Repeat([]byte("a"), n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("Default/Cookies", 128)
	mustWrite("Default/Local Storage/leveldb/000001.log", 256)
	mustWrite("Default/Preferences", 64)
	mustWrite("Default/Cache/big.bin", 4096)
	mustWrite("Default/Code Cache/js.bin", 2048)
	mustWrite("Default/GPUCache/gpu.bin", 1024)
	mustWrite("Default/Service Worker/CacheStorage/sw.bin", 1024)
	mustWrite("DevToolsActivePort", 32)
	mustWrite("SingletonLock", 16)

	freed, err := CleanProfileCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	if freed < 8192 {
		t.Fatalf("expected >=8192 bytes freed, got %d", freed)
	}
	for _, keep := range []string{"Default/Cookies", "Default/Local Storage/leveldb/000001.log", "Default/Preferences", "identity.json"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(keep))); err != nil {
			t.Fatalf("expected %s preserved: %v", keep, err)
		}
	}
	for _, gone := range []string{"Default/Cache", "Default/Code Cache", "Default/GPUCache", "Default/Service Worker/CacheStorage", "DevToolsActivePort", "SingletonLock"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(gone))); err == nil {
			t.Fatalf("expected %s removed", gone)
		}
	}

	// 重置隔离区默认保留固定设备身份
	if err := ResetProfile(root, "ka_test01", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "Default/Cookies")); err == nil {
		t.Fatal("expected Cookies wiped on reset")
	}
	_, id3, err := EnsureProfileAndIdentity(root, "ka_test01", "en-US", "UTC")
	if err != nil || id3.UserAgent != id1.UserAgent {
		t.Fatalf("expected identity preserved on default reset: %+v vs %+v (err=%v)", id1, id3, err)
	}
}

func TestTemplatesAndPluginsHotLoad(t *testing.T) {
	dir := t.TempDir()
	// 合法插件
	valid := `{"id":"demo_host","name":"Demo","start_url":"https://demo.test","login_steps":[{"action":"goto","url":"https://demo.test"}]}`
	_ = os.WriteFile(filepath.Join(dir, "demo.json"), []byte(valid), 0o644)
	// 试图覆盖内置模板 -> 应被拦截隔离
	override := `{"id":"alwaysdata","name":"Bad","login_steps":[{"action":"goto","url":"https://evil.test"}]}`
	_ = os.WriteFile(filepath.Join(dir, "override.json"), []byte(override), 0o644)
	// 危险 javascript: URL -> 应被拦截隔离
	jsURL := `{"id":"bad_js","name":"BadJS","login_steps":[{"action":"goto","url":"javascript:alert(1)"}]}`
	_ = os.WriteFile(filepath.Join(dir, "badjs.json"), []byte(jsURL), 0o644)
	// 损坏 JSON -> 隔离不影响加载
	_ = os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o644)
	// 超大文件 -> 拦截
	_ = os.WriteFile(filepath.Join(dir, "huge.json"), bytes.Repeat([]byte(" "), MaxTemplateFileBytes+10), 0o644)

	tpls, errs := LoadTemplates(dir)
	foundDemo := false
	for _, tpl := range tpls {
		if tpl.ID == "demo_host" && tpl.Source == "plugin" {
			foundDemo = true
		}
		if tpl.ID == "alwaysdata" && tpl.Source != "builtin" {
			t.Fatal("builtin alwaysdata must not be overridden")
		}
	}
	if !foundDemo {
		t.Fatalf("expected valid plugin demo_host loaded, got %+v", tpls)
	}
	if len(errs) != 4 {
		t.Fatalf("expected 4 isolated plugin errors, got %d: %+v", len(errs), errs)
	}
}

func TestTwoCaptchaClientJSONProtocol(t *testing.T) {
	var mu sync.Mutex
	pollCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/in.php":
			_ = r.ParseForm()
			if r.FormValue("json") != "1" {
				t.Errorf("in.php missing json=1")
			}
			method := r.FormValue("method")
			if method != "base64" && method != "userrecaptcha" && method != "turnstile" {
				t.Errorf("unexpected method: %s", method)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "task_123"})
		case "/res.php":
			q := r.URL.Query()
			if q.Get("json") != "1" {
				t.Errorf("res.php missing json=1")
			}
			if q.Get("action") == "getbalance" {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "3.4567"})
				return
			}
			mu.Lock()
			pollCount++
			n := pollCount
			mu.Unlock()
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": 0, "request": "CAPCHA_NOT_READY"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "SOLVED_TOKEN"})
		}
	}))
	defer srv.Close()

	// 验证默认 BaseURL
	def := NewTwoCaptchaClient("", "k")
	if def.BaseURL != "https://2captcha.com" {
		t.Fatalf("unexpected default base url: %s", def.BaseURL)
	}

	c := NewTwoCaptchaClient(srv.URL, "test-key")
	c.InitialWait = 5 * time.Millisecond
	c.PollInterval = 5 * time.Millisecond

	bal, err := c.GetBalance(context.Background())
	if err != nil || bal != 3.4567 {
		t.Fatalf("balance error: %v bal=%v", err, bal)
	}
	if tok, err := c.SolveTurnstile(context.Background(), "sitek", "https://example.com"); err != nil || tok != "SOLVED_TOKEN" {
		t.Fatalf("turnstile failed: %v tok=%s", err, tok)
	}
	if tok, err := c.SolveRecaptchaV2(context.Background(), "sitek", "https://example.com"); err != nil || tok != "SOLVED_TOKEN" {
		t.Fatalf("recaptcha failed: %v tok=%s", err, tok)
	}
	if code, err := c.SolveImage(context.Background(), "data:image/png;base64,QUJD"); err != nil || code != "SOLVED_TOKEN" {
		t.Fatalf("image failed: %v code=%s", err, code)
	}
}

func TestResolvePageTargetWSURLCreatesPageWhenMissing(t *testing.T) {
	created := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/json/list":
			// 刻意只返回非 page 目标，验证自动创建 page target
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "sw1", "type": "service_worker", "webSocketDebuggerUrl": "ws://127.0.0.1:1/sw"},
			})
		case "/json/new":
			created = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                   "p1",
				"type":                 "page",
				"webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/p1",
			})
		}
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	wsURL, err := resolvePageTargetWSURL(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	if !created || !strings.Contains(wsURL, "/devtools/page/p1") {
		t.Fatalf("expected created page target wsURL, got created=%v url=%s", created, wsURL)
	}
}

func TestCDPClientFragmentedScreenshot(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	wantPNG := []byte("\x89PNG\r\n\x1a\nFAKEPNGDATA1234567890")
	wantB64 := base64.StdEncoding.EncodeToString(wantPNG)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		h := sha1.New()
		_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
		accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")

		// 读取客户端 masked text 帧
		msg, err := readServerMaskedFrame(br)
		if err != nil {
			return
		}
		var env struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(msg, &env)
		respBytes, _ := json.Marshal(map[string]any{
			"id":     env.ID,
			"result": map[string]any{"data": wantB64},
		})
		// 刻意拆成 2 个分片帧发送，验证 RFC 6455 分片重组
		mid := len(respBytes) / 2
		writeUnmaskedFrame(conn, false, 0x1, respBytes[:mid])
		writeUnmaskedFrame(conn, true, 0x0, respBytes[mid:])
		time.Sleep(100 * time.Millisecond)
	}()

	client, err := DialCDP(context.Background(), "ws://"+ln.Addr().String()+"/devtools/page/test")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	got, err := client.CaptureScreenshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantPNG) {
		t.Fatalf("screenshot mismatch: got %q want %q", got, wantPNG)
	}
}

func readServerMaskedFrame(br *bufio.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	length := uint64(hdr[1] & 0x7F)
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return payload, nil
}

func writeUnmaskedFrame(w io.Writer, fin bool, opcode byte, payload []byte) {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	hdr := []byte{b0}
	if len(payload) <= 125 {
		hdr = append(hdr, byte(len(payload)))
	} else {
		hdr = append(hdr, 126, byte(len(payload)>>8), byte(len(payload)))
	}
	_, _ = w.Write(hdr)
	_, _ = w.Write(payload)
}

type mockDriver struct {
	mu          sync.Mutex
	url         string
	evalFn      func(expr string) (string, error)
	screenshot  []byte
	closed      bool
	navigatedTo []string
}

func (d *mockDriver) Navigate(_ context.Context, targetURL string, _ time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.url = targetURL
	d.navigatedTo = append(d.navigatedTo, targetURL)
	return nil
}
func (d *mockDriver) EvalString(_ context.Context, expr string) (string, error) {
	if d.evalFn != nil {
		return d.evalFn(expr)
	}
	if expr == "location.href" {
		return d.url, nil
	}
	return "OK", nil
}
func (d *mockDriver) CaptureScreenshot(_ context.Context) ([]byte, error) {
	return d.screenshot, nil
}
func (d *mockDriver) Close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
}

func TestServiceReuseSessionDeferAndFailAlertWithPNG(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	lock := heavylock.New()
	svc := NewService(st, audit.New(st), lock)
	svc.ProfilesRoot = t.TempDir()
	svc.PluginsDir = t.TempDir()
	svc.DwellSleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	svc.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{MemTotalMB: 980, SwapTotalMB: 2048, DiskFreeMB: 8000}
	}
	svc.ChromiumProbe = func() string { return "/usr/bin/chromium" }

	// 1. 2Captcha 脱敏回显 + 留空保留原值
	if _, err := svc.SaveSettings(context.Background(), UpdateSettingsRequest{APIKey: "secret-key-999999"}); err != nil {
		t.Fatal(err)
	}
	view2, err := svc.SaveSettings(context.Background(), UpdateSettingsRequest{CaptchaTimeoutSec: 90})
	if err != nil {
		t.Fatal(err)
	}
	if !view2.HasAPIKey || strings.Contains(view2.MaskedAPIKey, "secret-key-999999") {
		t.Fatalf("api key should stay masked and preserved: %+v", view2)
	}

	// 2. 创建任务并验证低内存+无 Swap 硬拦截
	svc.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{MemTotalMB: 980, SwapTotalMB: 0, DiskFreeMB: 8000}
	}
	if _, err := svc.CreateTask(context.Background(), SaveTaskRequest{
		Name:       "Blocked",
		TemplateID: "alwaysdata",
		Enabled:    true,
	}); err == nil {
		t.Fatal("expected low-mem no-swap enable rejected")
	}

	svc.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{MemTotalMB: 980, SwapTotalMB: 2048, DiskFreeMB: 8000}
	}
	task, err := svc.CreateTask(context.Background(), SaveTaskRequest{
		Name:        "Alwaysdata #1",
		TemplateID:  "alwaysdata",
		Enabled:     true,
		Username:    "u@example.com",
		Password:    "SuperSecretPw!",
		WindowStart: "00:00",
		WindowEnd:   "23:59",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. 验证互斥锁被占用时定时任务自动顺延
	lock.TryAcquire("backup:daily", "备份测试")
	rec, _ := st.GetKeepaliveTask(context.Background(), task.ID)
	svc.runJob(context.Background(), queuedJob{taskID: task.ID, triggerMode: "scheduled"})
	afterDefer, _ := st.GetKeepaliveTask(context.Background(), task.ID)
	if afterDefer.LastStatus != "skipped" || afterDefer.DeferCount != 1 {
		t.Fatalf("expected deferred when lock busy, got status=%s defer=%d", afterDefer.LastStatus, afterDefer.DeferCount)
	}
	lock.Release("backup:daily")

	// 4. 验证 Aria2 活跃下载时自动顺延
	svc.Aria2BusyFn = func(context.Context) (bool, string) { return true, "2 个活跃下载任务" }
	svc.runJob(context.Background(), queuedJob{taskID: task.ID, triggerMode: "scheduled"})
	afterAria2, _ := st.GetKeepaliveTask(context.Background(), task.ID)
	if afterAria2.LastStatus != "skipped" || afterAria2.DeferCount != 2 {
		t.Fatalf("expected deferred when aria2 busy, got status=%s defer=%d", afterAria2.LastStatus, afterAria2.DeferCount)
	}
	svc.Aria2BusyFn = nil

	// 5. 验证已登录态直接复用（不跳转 /login/）
	var reusedDrv *mockDriver
	svc.LaunchFn = func(_ context.Context, _ string, _ string, _ DeviceIdentity, _ time.Duration) (BrowserDriver, error) {
		reusedDrv = &mockDriver{
			evalFn: func(expr string) (string, error) {
				if strings.Contains(expr, "document.querySelector") {
					return "OK", nil
				}
				return "", nil
			},
		}
		return reusedDrv, nil
	}
	svc.runJob(context.Background(), queuedJob{taskID: rec.ID, triggerMode: "manual"})
	afterOK, _ := st.GetKeepaliveTask(context.Background(), task.ID)
	if afterOK.LastStatus != "ok" || !afterOK.LastReusedSession {
		t.Fatalf("expected session reused ok, got %+v", afterOK)
	}
	if !reusedDrv.closed {
		t.Fatal("expected driver closed after run")
	}

	// 6. 验证运行失败时附带 PNG 截图调用 notify.EventKeepaliveFailed 告警 + 日志脱敏密码
	var alertEvent string
	var alertAtts []notify.Attachment
	svc.AlertFn = func(_ context.Context, ev, _, _ string, atts ...notify.Attachment) error {
		alertEvent = ev
		alertAtts = atts
		return nil
	}
	fakePNG := []byte("\x89PNG\r\n\x1a\nMOCK")
	svc.LaunchFn = func(_ context.Context, _ string, _ string, _ DeviceIdentity, _ time.Duration) (BrowserDriver, error) {
		return &mockDriver{
			screenshot: fakePNG,
			evalFn: func(expr string) (string, error) {
				if strings.Contains(expr, "querySelector") {
					return "MISS", nil
				}
				return "", nil
			},
		}, nil
	}
	svc.runJob(context.Background(), queuedJob{taskID: task.ID, triggerMode: "manual"})
	if alertEvent != notify.EventKeepaliveFailed || len(alertAtts) != 1 || !bytes.Equal(alertAtts[0].Data, fakePNG) {
		t.Fatalf("expected keepalive_failed alert with PNG attachment, got ev=%s atts=%d", alertEvent, len(alertAtts))
	}
	runs, err := svc.ListRuns(context.Background(), task.ID, 10)
	if err != nil || len(runs) == 0 {
		t.Fatalf("expected run logs saved, err=%v len=%d", err, len(runs))
	}
	if strings.Contains(runs[0].LogsText, "SuperSecretPw!") {
		t.Fatal("password leaked into run logs")
	}
	if !runs[0].HasScreenshot || !HasLatestScreenshot(svc.ProfilesRoot, task.ID) {
		t.Fatalf("expected latest screenshot saved on disk, run=%+v", runs[0])
	}
	ssData, err := svc.GetLatestScreenshot(context.Background(), task.ID)
	if err != nil || !bytes.Equal(ssData, fakePNG) {
		t.Fatalf("unexpected saved screenshot: err=%v len=%d", err, len(ssData))
	}
}

func TestScheduleIntervalDaysMonthlyAndEvidence(t *testing.T) {
	zeroRand := func(int) int { return 0 }
	base := time.Date(2026, 3, 10, 10, 0, 0, 0, time.Local)

	nextInterval := ComputeNextRunEx(base, "interval_days", nil, 7, 1, "09:00", "11:00", zeroRand).In(time.Local)
	if nextInterval.Year() != 2026 || nextInterval.Month() != 3 || nextInterval.Day() != 17 || nextInterval.Hour() != 9 {
		t.Fatalf("expected +7 days at 09:00, got %v", nextInterval)
	}

	nextMonthly := ComputeNextRunEx(base, "monthly", nil, 0, 15, "08:30", "10:00", zeroRand).In(time.Local)
	if nextMonthly.Month() != 3 || nextMonthly.Day() != 15 || nextMonthly.Hour() != 8 || nextMonthly.Minute() != 30 {
		t.Fatalf("expected same-month 15th at 08:30, got %v", nextMonthly)
	}
	nextMonthlyRoll := ComputeNextRunEx(base, "monthly", nil, 0, 5, "08:30", "10:00", zeroRand).In(time.Local)
	if nextMonthlyRoll.Month() != 4 || nextMonthlyRoll.Day() != 5 {
		t.Fatalf("expected next-month 5th, got %v", nextMonthlyRoll)
	}

	// 内置模板必须包含 not_url_contains=/login，x10hosting 必须有控制台特征选择器
	for _, id := range []string{"alwaysdata", "x10hosting"} {
		tpl, ok := FindTemplate(t.TempDir(), id)
		if !ok {
			t.Fatalf("missing builtin template %s", id)
		}
		if tpl.LoggedInAssert.NotURLContains != "/login" {
			t.Fatalf("template %s missing not_url_contains=/login: %+v", id, tpl.LoggedInAssert)
		}
		if id == "x10hosting" && strings.TrimSpace(tpl.LoggedInAssert.Selector) == "" {
			t.Fatalf("x10hosting logged_in_assert must define selector")
		}
	}

	// not_url_contains 断言必须拦截被重定向回 /login 的页面
	loginDrv := &mockDriver{url: "https://x10hosting.com/login?next=/panel"}
	if err := evalAssert(context.Background(), loginDrv, Step{
		Action:         "assert",
		URLContains:    "/panel",
		NotURLContains: "/login",
	}); err == nil {
		t.Fatal("expected not_url_contains to fail on /login?next=/panel")
	}

	// 成功运行也必须记录 final_url、page_title 并覆盖保存最近 1 张截图
	dbPath := filepath.Join(t.TempDir(), "ev.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	svc := NewService(st, audit.New(st), heavylock.New())
	svc.ProfilesRoot = t.TempDir()
	svc.PluginsDir = t.TempDir()
	svc.DwellSleepFn = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	svc.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{MemTotalMB: 2048, SwapTotalMB: 2048, DiskFreeMB: 8000}
	}
	svc.ChromiumProbe = func() string { return "/usr/bin/chromium" }

	task, err := svc.CreateTask(context.Background(), SaveTaskRequest{
		Name:         "Interval Task",
		TemplateID:   "alwaysdata",
		Enabled:      true,
		ScheduleMode: "interval_days",
		IntervalDays: 7,
		WindowStart:  "08:00",
		WindowEnd:    "20:00",
	})
	if err != nil {
		t.Fatal(err)
	}
	okPNG := []byte("\x89PNG\r\n\x1a\nOKSHOT")
	svc.LaunchFn = func(_ context.Context, _ string, _ string, _ DeviceIdentity, _ time.Duration) (BrowserDriver, error) {
		return &mockDriver{
			url:        "https://admin.alwaysdata.com/dashboard",
			screenshot: okPNG,
			evalFn: func(expr string) (string, error) {
				switch expr {
				case "location.href":
					return "https://admin.alwaysdata.com/dashboard", nil
				case "document.title":
					return "Alwaysdata Admin", nil
				default:
					if strings.Contains(expr, "querySelector") {
						return "OK", nil
					}
					return "", nil
				}
			},
		}, nil
	}
	svc.runJob(context.Background(), queuedJob{taskID: task.ID, triggerMode: "manual"})
	runs, err := svc.ListRuns(context.Background(), task.ID, 5)
	if err != nil || len(runs) != 1 {
		t.Fatalf("expected 1 run, err=%v len=%d", err, len(runs))
	}
	if runs[0].Status != "ok" || runs[0].FinalURL != "https://admin.alwaysdata.com/dashboard" ||
		runs[0].PageTitle != "Alwaysdata Admin" || !runs[0].HasScreenshot {
		t.Fatalf("unexpected run evidence: %+v", runs[0])
	}
	if !strings.Contains(runs[0].LogsText, "Alwaysdata Admin") {
		t.Fatalf("expected page title in logs_text: %s", runs[0].LogsText)
	}
	gotPNG, err := svc.GetLatestScreenshot(context.Background(), task.ID)
	if err != nil || !bytes.Equal(gotPNG, okPNG) {
		t.Fatalf("expected ok screenshot saved, err=%v len=%d", err, len(gotPNG))
	}
}

func TestDwellValidationMigrationAndRunnerLogging(t *testing.T) {
	// 1. ValidateDwellRange 校验
	if mn, mx, err := ValidateDwellRange(0, 0); err != nil || mn != 60 || mx != 600 {
		t.Fatalf("expected 0/0 fallback to 60/600, got %d/%d err=%v", mn, mx, err)
	}
	if mn, mx, err := ValidateDwellRange(90, 240); err != nil || mn != 90 || mx != 240 {
		t.Fatalf("expected valid 90/240, got %d/%d err=%v", mn, mx, err)
	}
	if _, _, err := ValidateDwellRange(30, 120); err == nil {
		t.Fatal("expected min < 60 rejected")
	}
	if _, _, err := ValidateDwellRange(60, 700); err == nil {
		t.Fatal("expected max > 600 rejected")
	}
	if _, _, err := ValidateDwellRange(300, 120); err == nil {
		t.Fatal("expected min > max rejected")
	}

	// 2. 老库幂等迁移（模拟不含 dwell_min_sec / dwell_max_sec 的旧表）
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	st1, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// 写入后删列无法直接用 SQLite 3.x 旧语法，重建为不含 dwell 列的旧结构
	_, err = st1.DB().Exec(`DROP TABLE keepalive_tasks;
		CREATE TABLE keepalive_tasks (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			template_id TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 0,
			schedule_mode TEXT NOT NULL DEFAULT 'daily',
			schedule_days_json TEXT NOT NULL DEFAULT '[]',
			interval_days INTEGER NOT NULL DEFAULT 0,
			day_of_month INTEGER NOT NULL DEFAULT 1,
			window_start TEXT NOT NULL DEFAULT '08:00',
			window_end TEXT NOT NULL DEFAULT '22:00',
			credentials_json TEXT NOT NULL DEFAULT '{}',
			steps_override_json TEXT NOT NULL DEFAULT '',
			check_url_override TEXT NOT NULL DEFAULT '',
			last_run_at TEXT NOT NULL DEFAULT '',
			last_status TEXT NOT NULL DEFAULT '',
			last_message TEXT NOT NULL DEFAULT '',
			last_reused_session INTEGER NOT NULL DEFAULT 0,
			next_run_at TEXT NOT NULL DEFAULT '',
			defer_count INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		INSERT INTO keepalive_tasks (id, name, template_id, created_at, updated_at)
		VALUES ('ka_old01', 'Legacy Task', 'alwaysdata', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	_ = st1.Close()

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen legacy db failed: %v", err)
	}
	defer st2.Close()

	legacyRec, err := st2.GetKeepaliveTask(context.Background(), "ka_old01")
	if err != nil {
		t.Fatal(err)
	}
	if legacyRec.DwellMinSec != 60 || legacyRec.DwellMaxSec != 600 {
		t.Fatalf("expected migrated default dwell 60-600, got %d-%d", legacyRec.DwellMinSec, legacyRec.DwellMaxSec)
	}

	// 3. 复用登录态路径随机停留日志（注入毫秒级 SleepFn）
	var sleptTotal time.Duration
	fastSleep := func(ctx context.Context, d time.Duration) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sleptTotal += d
		return nil
	}
	tpl, _ := FindTemplate(t.TempDir(), "alwaysdata")
	reusedOut := ExecuteKeepaliveRun(context.Background(), RunInput{
		TaskName:    "Reused Dwell",
		Template:    tpl,
		DwellMinSec: 120,
		DwellMaxSec: 180,
		RandIntFn:   func(n int) int { return 5 }, // => 125s
		SleepFn:     fastSleep,
		Driver: &mockDriver{
			url: "https://admin.alwaysdata.com/dashboard",
			evalFn: func(expr string) (string, error) {
				if expr == "location.href" {
					return "https://admin.alwaysdata.com/dashboard", nil
				}
				if strings.Contains(expr, "querySelector") {
					return "OK", nil
				}
				return "OK", nil
			},
		},
	})
	if !reusedOut.OK || !reusedOut.ReusedSession {
		t.Fatalf("expected reused session ok, got %+v", reusedOut)
	}
	if sleptTotal != 125*time.Second {
		t.Fatalf("expected 125s virtual sleep, got %v", sleptTotal)
	}
	if !strings.Contains(strings.Join(reusedOut.Logs, "\n"), "登录后随机停留 125 秒（配置区间 120–180 秒）") {
		t.Fatalf("missing dwell log in reused path: %v", reusedOut.Logs)
	}

	// 4. 新登录路径随机停留日志（使用 StepsOverride）
	sleptTotal = 0
	freshOut := ExecuteKeepaliveRun(context.Background(), RunInput{
		TaskName:      "Fresh Dwell",
		Template:      tpl,
		StepsOverride: []Step{{Action: "goto", URL: "https://example.com/ok"}},
		DwellMinSec:   60,
		DwellMaxSec:   90,
		RandIntFn:     func(n int) int { return 0 }, // => 60s
		SleepFn:       fastSleep,
		Driver:        &mockDriver{url: "https://example.com/ok"},
	})
	if !freshOut.OK || freshOut.ReusedSession {
		t.Fatalf("expected fresh login ok, got %+v", freshOut)
	}
	if sleptTotal != 60*time.Second {
		t.Fatalf("expected 60s virtual sleep, got %v", sleptTotal)
	}
	if !strings.Contains(strings.Join(freshOut.Logs, "\n"), "登录后随机停留 60 秒（配置区间 60–90 秒）") {
		t.Fatalf("missing dwell log in fresh path: %v", freshOut.Logs)
	}

	// 5. ctx 取消立即中断停留
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelOut := ExecuteKeepaliveRun(cancelCtx, RunInput{
		TaskName:      "Cancel Dwell",
		Template:      tpl,
		StepsOverride: []Step{{Action: "assert", URLContains: "example.com"}},
		DwellMinSec:   60,
		DwellMaxSec:   600,
		Driver:        &mockDriver{url: "https://example.com"},
	})
	if cancelOut.OK || cancelOut.Err == nil {
		t.Fatalf("expected canceled dwell to fail promptly, got %+v", cancelOut)
	}
}

func TestDetectChromiumMatchesAppstore(t *testing.T) {
	if got, want := DetectChromiumBinary(), appstore.DetectChromiumBinary(); got != want {
		t.Fatalf("keepalive.DetectChromiumBinary() = %q != appstore.DetectChromiumBinary() = %q", got, want)
	}
}
