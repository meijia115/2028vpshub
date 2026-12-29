package keepalive

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultChromiumStartTimeout = 15 * time.Second
	maxWSFramePayload           = 32 * 1024 * 1024 // 32 MiB，兼容高清页面 PNG base64 截图
)

// BuildChromiumArgs 生成低内存瘦身版无头 Chromium 启动参数（默认附带 --no-sandbox 兼容容器/root）。
func BuildChromiumArgs(profileDir string, id DeviceIdentity) []string {
	return BuildChromiumArgsWithOptions(profileDir, id, true)
}

// BuildChromiumArgsWithOptions 生成无头 Chromium 启动参数，按权限环境决定是否附加 --no-sandbox。
func BuildChromiumArgsWithOptions(profileDir string, id DeviceIdentity, noSandbox bool) []string {
	lang := defaultLocale(id.Locale)
	w, h := id.Width, id.Height
	if w < 800 {
		w = 1366
	}
	if h < 600 {
		h = 768
	}
	args := []string{
		"--headless=new",
	}
	if noSandbox {
		args = append(args, "--no-sandbox")
	}
	args = append(args,
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--disable-software-rasterizer",
		"--disable-extensions",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-translate",
		"--disable-default-apps",
		"--disable-component-update",
		"--disable-domain-reliability",
		"--disable-breakpad",
		"--no-first-run",
		"--no-default-browser-check",
		"--renderer-process-limit=1",
		"--disable-features=TranslateUI,BlinkGenPropertyTrees,MediaRouter,OptimizationHints",
		"--js-flags=--max-old-space-size=192",
		"--disable-blink-features=AutomationControlled",
		"--remote-debugging-address=127.0.0.1",
		"--remote-debugging-port=0",
		"--user-data-dir=" + profileDir,
		"--lang=" + lang,
		fmt.Sprintf("--window-size=%d,%d", w, h),
	}
	if strings.TrimSpace(id.UserAgent) != "" {
		args = append(args, "--user-agent="+strings.TrimSpace(id.UserAgent))
	}
	args = append(args, "about:blank")
	return args
}

// ChromiumSession 管理一次按需启动的 headless Chromium 进程组与其 CDP Page 会话。
type ChromiumSession struct {
	cmd        *exec.Cmd
	pgid       int
	port       int
	profileDir string
	client     *CDPClient
	closeOnce  sync.Once
}

// LaunchChromium 启动独立进程组 Chromium，先清理旧 DevToolsActivePort/Singleton*，
// 轮询新生成的 DevToolsActivePort（冷启动宽容至 15 秒适配 1C1G），并确保附加到 type=="page" 的页面目标。
func LaunchChromium(ctx context.Context, binaryPath, profileDir string, id DeviceIdentity, startTimeout time.Duration) (*ChromiumSession, error) {
	if strings.TrimSpace(binaryPath) == "" {
		return nil, errors.New("未找到 Chromium 可执行文件，请先在软件商城安装")
	}
	if startTimeout <= 0 {
		startTimeout = defaultChromiumStartTimeout
	}

	// 真机防串端口：启动前先彻底清理旧 DevToolsActivePort 与残留 Singleton*
	CleanupStaleLaunchFiles(profileDir)

	args := BuildChromiumArgsWithOptions(profileDir, id, false)
	cmd, _ := configureChromiumExec(binaryPath, profileDir, args, id)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 Chromium 失败: %w", err)
	}
	pgid := cmd.Process.Pid

	sess := &ChromiumSession{
		cmd:        cmd,
		pgid:       pgid,
		profileDir: profileDir,
	}

	waitExited := make(chan error, 1)
	go func() {
		waitExited <- cmd.Wait()
	}()

	port, err := pollDevToolsActivePort(ctx, profileDir, startTimeout, waitExited)
	if err != nil {
		sess.forceKillGroup()
		CleanupStaleLaunchFiles(profileDir)
		return nil, err
	}
	sess.port = port

	wsURL, err := resolvePageTargetWSURL(ctx, port)
	if err != nil {
		sess.forceKillGroup()
		CleanupStaleLaunchFiles(profileDir)
		return nil, err
	}

	client, err := DialCDP(ctx, wsURL)
	if err != nil {
		sess.forceKillGroup()
		CleanupStaleLaunchFiles(profileDir)
		return nil, fmt.Errorf("连接 Chromium CDP 失败: %w", err)
	}
	sess.client = client

	// 初始化必要域并锁定固定设备指纹
	if err := sess.applyIdentity(ctx, id); err != nil {
		sess.Close()
		return nil, err
	}
	return sess, nil
}

func pollDevToolsActivePort(ctx context.Context, profileDir string, timeout time.Duration, exited <-chan error) (int, error) {
	portFile := filepath.Join(profileDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()

	for {
		if raw, err := os.ReadFile(portFile); err == nil && len(raw) > 0 {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) > 0 {
				if p, perr := strconv.Atoi(strings.TrimSpace(lines[0])); perr == nil && p > 0 && p <= 65535 {
					return p, nil
				}
			}
		}
		select {
		case err := <-exited:
			if err != nil {
				return 0, fmt.Errorf("Chromium 启动后提前退出: %w", err)
			}
			return 0, errors.New("Chromium 启动后提前退出")
		case <-ctx.Done():
			return 0, fmt.Errorf("等待 Chromium 调试端口已取消: %w", ctx.Err())
		case <-ticker.C:
			if time.Now().After(deadline) {
				return 0, fmt.Errorf("等待 Chromium DevToolsActivePort 超时（已等待 %s）", timeout)
			}
		}
	}
}

type cdpTargetInfo struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// resolvePageTargetWSURL 确保附加到 type=="page" 的页面目标；若不存在则主动新建一个 page target。
func resolvePageTargetWSURL(ctx context.Context, port int) (string, error) {
	httpClient := &http.Client{Timeout: 4 * time.Second}
	listURL := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)

	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
		resp, err := httpClient.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var targets []cdpTargetInfo
				if json.Unmarshal(raw, &targets) == nil {
					for _, t := range targets {
						if t.Type == "page" && strings.TrimSpace(t.WebSocketDebuggerURL) != "" {
							return strings.TrimSpace(t.WebSocketDebuggerURL), nil
						}
					}
					// 没有现成 page target，主动新建一个
					wsURL, cerr := createPageTarget(ctx, httpClient, port)
					if cerr == nil && wsURL != "" {
						return wsURL, nil
					}
					lastErr = cerr
				}
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return "", fmt.Errorf("未找到可用的 Chromium 页面目标（type=page）: %w", lastErr)
	}
	return "", errors.New("未找到可用的 Chromium 页面目标（type=page）")
}

func createPageTarget(ctx context.Context, httpClient *http.Client, port int) (string, error) {
	newURL := fmt.Sprintf("http://127.0.0.1:%d/json/new?about:blank", port)
	// Chrome/Chromium 新版推荐 PUT /json/new，旧版兼容 GET /json/new
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		req, err := http.NewRequestWithContext(ctx, method, newURL, nil)
		if err != nil {
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var target cdpTargetInfo
		if json.Unmarshal(raw, &target) == nil && target.Type == "page" && strings.TrimSpace(target.WebSocketDebuggerURL) != "" {
			return strings.TrimSpace(target.WebSocketDebuggerURL), nil
		}
	}
	return "", errors.New("创建 Chromium page 目标失败")
}

func (s *ChromiumSession) applyIdentity(ctx context.Context, id DeviceIdentity) error {
	for _, method := range []string{"Page.enable", "Runtime.enable", "Network.enable"} {
		if _, err := s.client.Call(ctx, method, nil); err != nil {
			return fmt.Errorf("启用 CDP 域 %s 失败: %w", method, err)
		}
	}
	if strings.TrimSpace(id.UserAgent) != "" {
		_, _ = s.client.Call(ctx, "Network.setUserAgentOverride", map[string]any{
			"userAgent":      id.UserAgent,
			"acceptLanguage": buildAcceptLanguage(id.Locale),
		})
	}
	if id.Width >= 800 && id.Height >= 600 {
		_, _ = s.client.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
			"width":             id.Width,
			"height":            id.Height,
			"deviceScaleFactor": 1,
			"mobile":            false,
		})
	}
	if tz := defaultTimezone(id.Timezone); tz != "" {
		_, _ = s.client.Call(ctx, "Emulation.setTimezoneOverride", map[string]any{
			"timezoneId": tz,
		})
	}
	langJSON, _ := json.Marshal(defaultLocale(id.Locale))
	initScript := fmt.Sprintf(
		`try{Object.defineProperty(navigator,'webdriver',{get:()=>undefined});Object.defineProperty(navigator,'language',{get:()=>%s});Object.defineProperty(navigator,'languages',{get:()=>[%s]});}catch(e){}`,
		string(langJSON), string(langJSON),
	)
	_, _ = s.client.Call(ctx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": initScript,
	})
	return nil
}

func buildAcceptLanguage(locale string) string {
	l := defaultLocale(locale)
	if base, _, ok := strings.Cut(l, "-"); ok && base != "" {
		return fmt.Sprintf("%s,%s;q=0.9", l, base)
	}
	return l
}

// Client 返回底层 CDP 客户端。
func (s *ChromiumSession) Client() *CDPClient {
	if s == nil {
		return nil
	}
	return s.client
}

// Close 优雅关闭 Browser 并彻底销毁整个 Chromium 进程组，杜绝僵尸/孤儿进程。
func (s *ChromiumSession) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.client != nil {
			bctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			_, _ = s.client.Call(bctx, "Browser.close", nil)
			cancel()
			_ = s.client.Close()
		}
		s.forceKillGroup()
		CleanupStaleLaunchFiles(s.profileDir)
	})
}

func (s *ChromiumSession) forceKillGroup() {
	if s.pgid <= 0 {
		return
	}
	// 先发 SIGTERM 给整个进程组
	_ = syscall.Kill(-s.pgid, syscall.SIGTERM)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(-s.pgid, 0); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	// 超时仍未退出则 SIGKILL 强杀整个进程组并尽力回收子进程
	_ = syscall.Kill(-s.pgid, syscall.SIGKILL)
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
}

// CDPClient 是零外部依赖的纯 Go RFC 6455 WebSocket + CDP JSON-RPC 客户端（仅用于本机 ws:// 调试连接）。
type CDPClient struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex

	nextID    int64
	pendingMu sync.Mutex
	pending   map[int64]chan cdpRawResponse

	closed    int32
	closeOnce sync.Once
	done      chan struct{}
}

type cdpRawResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	err error
}

// DialCDP 建立到本机 ws://127.0.0.1:<port>/devtools/... 的 WebSocket 连接。
func DialCDP(ctx context.Context, wsURL string) (*CDPClient, error) {
	u, err := url.Parse(strings.TrimSpace(wsURL))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ws" {
		return nil, fmt.Errorf("CDP 仅支持本机 ws:// 协议，当前为 %q", u.Scheme)
	}
	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "80")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	handshake := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, wsKey,
	)
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := io.WriteString(conn, handshake); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("读取 WebSocket 握手响应失败: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("WebSocket 握手失败，HTTP 状态：%d", resp.StatusCode)
	}
	expectedAccept := computeWSAccept(wsKey)
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")), expectedAccept) {
		_ = conn.Close()
		return nil, errors.New("WebSocket Sec-WebSocket-Accept 校验失败")
	}
	_ = conn.SetDeadline(time.Time{})

	c := &CDPClient{
		conn:    conn,
		br:      br,
		pending: make(map[int64]chan cdpRawResponse),
		done:    make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Call 发送单条 CDP 命令并同步等待同 id 的响应结果。
func (c *CDPClient) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if c == nil || atomic.LoadInt32(&c.closed) != 0 {
		return nil, errors.New("CDP 连接已关闭")
	}
	id := atomic.AddInt64(&c.nextID, 1)
	req := map[string]any{
		"id":     id,
		"method": method,
	}
	if params != nil {
		req["params"] = params
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	ch := make(chan cdpRawResponse, 1)
	c.pendingMu.Lock()
	c.pending[id] = ch
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
	}()

	if err := c.writeFrame(0x1, payload); err != nil {
		return nil, err
	}

	select {
	case resp := <-ch:
		if resp.err != nil {
			return nil, resp.err
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("CDP %s 错误 (%d): %s", method, resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	case <-c.done:
		return nil, errors.New("CDP 连接已断开")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close 关闭底层 WebSocket 连接。
func (c *CDPClient) Close() error {
	if c == nil {
		return nil
	}
	var err error
	c.closeOnce.Do(func() {
		atomic.StoreInt32(&c.closed, 1)
		_ = c.writeFrame(0x8, nil)
		err = c.conn.Close()
		close(c.done)
		c.pendingMu.Lock()
		for id, ch := range c.pending {
			ch <- cdpRawResponse{err: errors.New("CDP 连接已关闭")}
			delete(c.pending, id)
		}
		c.pendingMu.Unlock()
	})
	return err
}

func (c *CDPClient) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var header []byte
	header = append(header, 0x80|opcode) // FIN=1

	plen := len(payload)
	switch {
	case plen <= 125:
		header = append(header, 0x80|byte(plen))
	case plen <= 65535:
		header = append(header, 0x80|126, byte(plen>>8), byte(plen))
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		header = append(header, ext[:]...)
	}

	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	header = append(header, mask[:]...)

	buf := make([]byte, len(header)+plen)
	copy(buf, header)
	for i := 0; i < plen; i++ {
		buf[len(header)+i] = payload[i] ^ mask[i%4]
	}

	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(buf)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *CDPClient) readLoop() {
	defer func() {
		_ = c.Close()
	}()

	var fragBuf []byte
	inFrag := false

	for {
		fin, opcode, data, err := c.readFrame()
		if err != nil {
			return
		}
		switch opcode {
		case 0x9: // Ping -> Pong
			_ = c.writeFrame(0xA, data)
		case 0xA: // Pong
			continue
		case 0x8: // Close
			return
		case 0x1: // Text
			if fin {
				c.handleMessage(data)
			} else {
				fragBuf = append(fragBuf[:0], data...)
				inFrag = true
			}
		case 0x0: // Continuation
			if !inFrag {
				continue
			}
			if len(fragBuf)+len(data) > maxWSFramePayload {
				return
			}
			fragBuf = append(fragBuf, data...)
			if fin {
				msg := make([]byte, len(fragBuf))
				copy(msg, fragBuf)
				fragBuf = fragBuf[:0]
				inFrag = false
				c.handleMessage(msg)
			}
		}
	}
}

func (c *CDPClient) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > maxWSFramePayload {
		return false, 0, nil, fmt.Errorf("WebSocket 帧过大：%d 字节", length)
	}

	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := uint64(0); i < length; i++ {
				payload[i] ^= mask[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

func (c *CDPClient) handleMessage(data []byte) {
	var env struct {
		ID     *int64          `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &env); err != nil || env.ID == nil {
		return
	}
	c.pendingMu.Lock()
	ch, ok := c.pending[*env.ID]
	if ok {
		delete(c.pending, *env.ID)
	}
	c.pendingMu.Unlock()
	if ok {
		ch <- cdpRawResponse{
			Result: env.Result,
			Error:  env.Error,
		}
	}
}

// Navigate 跳转 URL 并短暂等待文档就绪。
func (c *CDPClient) Navigate(ctx context.Context, targetURL string, waitLoad time.Duration) error {
	if _, err := c.Call(ctx, "Page.navigate", map[string]any{"url": targetURL}); err != nil {
		return err
	}
	if waitLoad <= 0 {
		waitLoad = 12 * time.Second
	}
	deadline := time.Now().Add(waitLoad)
	for time.Now().Before(deadline) {
		val, err := c.EvalString(ctx, "document.readyState")
		if err == nil && (val == "interactive" || val == "complete") {
			time.Sleep(600 * time.Millisecond)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return nil
}

// EvalString 执行 JS 表达式并以字符串形式返回结果（用于 DOM 查询/表单交互）。
func (c *CDPClient) EvalString(ctx context.Context, expr string) (string, error) {
	raw, err := c.Call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"returnByValue": true,
		"awaitPromise":  false,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Result struct {
			Type  string `json:"type"`
			Value any    `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	if out.ExceptionDetails != nil {
		return "", fmt.Errorf("页面脚本执行异常: %s", out.ExceptionDetails.Text)
	}
	switch v := out.Result.Value.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	default:
		b, _ := json.Marshal(v)
		return string(b), nil
	}
}

// CaptureScreenshot 截取当前页面 PNG 图片字节（用于失败邮件附件）。
func (c *CDPClient) CaptureScreenshot(ctx context.Context) ([]byte, error) {
	raw, err := c.Call(ctx, "Page.captureScreenshot", map[string]any{
		"format": "png",
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.Data) == "" {
		return nil, errors.New("CDP 截图返回空数据")
	}
	return base64.StdEncoding.DecodeString(out.Data)
}
