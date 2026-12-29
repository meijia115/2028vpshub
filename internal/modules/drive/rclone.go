package drive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/sysops"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"golang.org/x/crypto/bcrypt"
)

const (
	SettingRcloneConfig = "drive.rclone.config_json"
	SettingWebDAVConfig = "drive.webdav.config_json"

	DefaultRcloneBin      = "/usr/local/bin/rclone"
	DefaultRcloneConfig   = "/etc/rclone/rclone.conf"
	DefaultRcloneHomeDir  = "/var/lib/rclone"
	DefaultWebDAVEnvPath  = "/etc/rclone/webdav.env"
	DefaultWebDAVHtpasswd = "/etc/rclone/webdav.htpasswd"
	DefaultWebDAVUnitPath = "/etc/systemd/system/rclone-webdav.service"
	DefaultWebDAVUnit     = "rclone-webdav.service"
	DefaultWebDAVAddr     = "127.0.0.1:5245"
	DefaultWebDAVUser     = "openlist_dav"
	DefaultTeldriveAPI    = "http://127.0.0.1:8080"
)

var (
	chunkSizeRe  = regexp.MustCompile(`^(\d+)Mi$`)
	webdavUserRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,48}$`)
)

// RcloneConfig 保存专版 tgdrive/rclone v1.76.1 的 [teldrive] 参数。
type RcloneConfig struct {
	APIHost           string `json:"api_host"`
	APIKey            string `json:"api_key"`
	ChunkSize         string `json:"chunk_size"`
	UploadConcurrency int    `json:"upload_concurrency"`
	EncryptFiles      bool   `json:"encrypt_files"`
	HashEnabled       bool   `json:"hash_enabled"`
	PageSize          int    `json:"page_size"`
	ChannelID         int64  `json:"channel_id"`
}

// WebDAVConfig 保存透明化本机 Rclone WebDAV 桥接配置。
type WebDAVConfig struct {
	Addr     string `json:"addr"`
	Username string `json:"username"`
	Password string `json:"password"`
	Enabled  bool   `json:"enabled"`
}

// RcloneView 返回给前端的脱敏 Rclone v1.76.1 状态视图。
type RcloneView struct {
	Installed                    bool     `json:"installed"`
	BinaryPath                   string   `json:"binary_path"`
	ConfigPath                   string   `json:"config_path"`
	ConfigExists                 bool     `json:"config_exists"`
	ConfigPerm                   string   `json:"config_perm,omitempty"`
	APIHost                      string   `json:"api_host"`
	HasAPIKey                    bool     `json:"has_api_key"`
	MaskedAPIKey                 string   `json:"masked_api_key"`
	ChunkSize                    string   `json:"chunk_size"`
	UploadConcurrency            int      `json:"upload_concurrency"`
	EncryptFiles                 bool     `json:"encrypt_files"`
	HashEnabled                  bool     `json:"hash_enabled"`
	PageSize                     int      `json:"page_size"`
	ChannelID                    int64    `json:"channel_id"`
	IsLowMem                     bool     `json:"is_low_mem"`
	RecommendedChunkSize         string   `json:"recommended_chunk_size"`
	RecommendedUploadConcurrency int      `json:"recommended_upload_concurrency"`
	ChunkSizeOptions             []string `json:"chunk_size_options"`
	ConcurrencyOptions           []int    `json:"concurrency_options"`
	MemoryTip                    string   `json:"memory_tip"`
}

// WebDAVView 返回给前端的透明化 WebDAV 桥接状态（密码脱敏展示）。
type WebDAVView struct {
	Addr          string `json:"addr"`
	URL           string `json:"url"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	HasPassword   bool   `json:"has_password"`
	EnvPath       string `json:"env_path"`
	EnvExists     bool   `json:"env_exists"`
	EnvPerm       string `json:"env_perm,omitempty"`
	UnitPath      string `json:"unit_path"`
	ServiceStatus string `json:"service_status"`
	ServiceActive bool   `json:"service_active"`
	BufferSize    string `json:"buffer_size"`
	ExecPreview   string `json:"exec_preview"`
	OOMScore      int    `json:"oom_score"`
}

// SaveRcloneRequest 保存专版 Rclone 配置请求体。
type SaveRcloneRequest struct {
	APIHost           string `json:"api_host"`
	APIKey            string `json:"api_key"`
	ChunkSize         string `json:"chunk_size"`
	UploadConcurrency int    `json:"upload_concurrency"`
	EncryptFiles      *bool  `json:"encrypt_files"`
	HashEnabled       *bool  `json:"hash_enabled"`
	PageSize          int    `json:"page_size"`
	ChannelID         int64  `json:"channel_id"`
	Actor             string `json:"-"`
	ClientIP          string `json:"-"`
}

// SaveWebDAVRequest 保存并启停透明 WebDAV 桥接请求体。
type SaveWebDAVRequest struct {
	Addr     string `json:"addr"`
	Username string `json:"username"`
	Password string `json:"password"`
	Start    *bool  `json:"start"`
	Actor    string `json:"-"`
	ClientIP string `json:"-"`
}

// RcloneTestResult 返回 rclone lsd teldrive: 测试结果。
type RcloneTestResult struct {
	OK      bool     `json:"ok"`
	Dirs    []string `json:"dirs,omitempty"`
	Output  string   `json:"output,omitempty"`
	Message string   `json:"message"`
}

func (m *Manager) rcloneBin() string {
	if strings.TrimSpace(m.RcloneBin) != "" {
		return m.RcloneBin
	}
	return DefaultRcloneBin
}

func (m *Manager) rcloneConfigPath() string {
	if strings.TrimSpace(m.RcloneConfigPath) != "" {
		return m.RcloneConfigPath
	}
	return DefaultRcloneConfig
}

func (m *Manager) rcloneHomeDir() string {
	if strings.TrimSpace(m.RcloneHomeDir) != "" {
		return m.RcloneHomeDir
	}
	return DefaultRcloneHomeDir
}

func (m *Manager) webdavEnvPath() string {
	if strings.TrimSpace(m.WebDAVEnvPath) != "" {
		return m.WebDAVEnvPath
	}
	return DefaultWebDAVEnvPath
}

func (m *Manager) webdavHtpasswdPath() string {
	if strings.TrimSpace(m.WebDAVHtpasswdPath) != "" {
		return m.WebDAVHtpasswdPath
	}
	return DefaultWebDAVHtpasswd
}

func (m *Manager) webdavUnitPath() string {
	if strings.TrimSpace(m.WebDAVUnitPath) != "" {
		return m.WebDAVUnitPath
	}
	return DefaultWebDAVUnitPath
}

func (m *Manager) webdavUnit() string {
	if strings.TrimSpace(m.WebDAVUnit) != "" {
		return m.WebDAVUnit
	}
	return DefaultWebDAVUnit
}

// RecommendRclonePreset 根据本机物理内存计算防 OOM 预设（1C1G 严禁使用 512Mi x 4）。
func RecommendRclonePreset(facts appstore.HostFacts) (isLowMem bool, chunk string, conc int, chunkOpts []string, concOpts []int, tip string) {
	if facts.MemTotalMB > 0 && facts.MemTotalMB <= 1152 {
		return true, "64Mi", 1,
			[]string{"64Mi", "128Mi"},
			[]int{1, 2},
			fmt.Sprintf("检测到低内存主机（%d MB）：每个并发线程会缓冲一个完整分片，已默认锁定 chunk_size=64Mi、upload_concurrency=1（最高可选 128Mi / 2），防止爆内存被系统杀进程。", facts.MemTotalMB)
	}
	return false, "128Mi", 2,
		[]string{"64Mi", "128Mi", "256Mi", "512Mi", "1024Mi"},
		[]int{1, 2, 3, 4},
		fmt.Sprintf("当前物理内存 %d MB：可按网速与稳定性选择 128Mi–1024Mi 分片与 1–4 并发上传（官方范围 64Mi–2000Mi，16Mi 对齐）。", facts.MemTotalMB)
}

func (m *Manager) loadRcloneConfig(ctx context.Context, facts appstore.HostFacts) RcloneConfig {
	_, recChunk, recConc, _, _, _ := RecommendRclonePreset(facts)
	cfg := RcloneConfig{
		APIHost:           DefaultTeldriveAPI,
		ChunkSize:         recChunk,
		UploadConcurrency: recConc,
		EncryptFiles:      false,
		HashEnabled:       true,
		PageSize:          200,
		ChannelID:         0,
	}
	if m.Store != nil {
		if raw, ok, err := m.Store.GetSetting(ctx, SettingRcloneConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
			var saved RcloneConfig
			if json.Unmarshal([]byte(raw), &saved) == nil {
				if strings.TrimSpace(saved.APIHost) != "" {
					cfg.APIHost = strings.TrimSpace(saved.APIHost)
				}
				if strings.TrimSpace(saved.APIKey) != "" {
					cfg.APIKey = strings.TrimSpace(saved.APIKey)
				}
				if strings.TrimSpace(saved.ChunkSize) != "" {
					cfg.ChunkSize = strings.TrimSpace(saved.ChunkSize)
				}
				if saved.UploadConcurrency > 0 {
					cfg.UploadConcurrency = saved.UploadConcurrency
				}
				cfg.EncryptFiles = saved.EncryptFiles
				cfg.HashEnabled = saved.HashEnabled
				if saved.PageSize > 0 {
					cfg.PageSize = saved.PageSize
				}
				if saved.ChannelID >= 0 {
					cfg.ChannelID = saved.ChannelID
				}
			}
		}
	}
	if cfg.APIKey == "" {
		if k := parseExistingRcloneAPIKey(m.rcloneConfigPath()); k != "" {
			cfg.APIKey = k
		}
	}
	return cfg
}

func (m *Manager) buildRcloneView(facts appstore.HostFacts, cfg RcloneConfig) RcloneView {
	isLow, recChunk, recConc, chunkOpts, concOpts, tip := RecommendRclonePreset(facts)
	return RcloneView{
		Installed:                    fileExists(m.rcloneBin()),
		BinaryPath:                   m.rcloneBin(),
		ConfigPath:                   m.rcloneConfigPath(),
		ConfigExists:                 fileExists(m.rcloneConfigPath()),
		ConfigPerm:                   filePerm(m.rcloneConfigPath()),
		APIHost:                      cfg.APIHost,
		HasAPIKey:                    cfg.APIKey != "",
		MaskedAPIKey:                 maskSecret(cfg.APIKey),
		ChunkSize:                    cfg.ChunkSize,
		UploadConcurrency:            cfg.UploadConcurrency,
		EncryptFiles:                 cfg.EncryptFiles,
		HashEnabled:                  cfg.HashEnabled,
		PageSize:                     cfg.PageSize,
		ChannelID:                    cfg.ChannelID,
		IsLowMem:                     isLow,
		RecommendedChunkSize:         recChunk,
		RecommendedUploadConcurrency: recConc,
		ChunkSizeOptions:             chunkOpts,
		ConcurrencyOptions:           concOpts,
		MemoryTip:                    tip,
	}
}

func (m *Manager) loadWebDAVConfig(ctx context.Context) WebDAVConfig {
	cfg := WebDAVConfig{
		Addr:     DefaultWebDAVAddr,
		Username: DefaultWebDAVUser,
	}
	if m.Store != nil {
		if raw, ok, err := m.Store.GetSetting(ctx, SettingWebDAVConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
			var saved WebDAVConfig
			if json.Unmarshal([]byte(raw), &saved) == nil {
				if strings.TrimSpace(saved.Addr) != "" {
					cfg.Addr = strings.TrimSpace(saved.Addr)
				}
				if strings.TrimSpace(saved.Username) != "" {
					cfg.Username = strings.TrimSpace(saved.Username)
				}
				if strings.TrimSpace(saved.Password) != "" {
					cfg.Password = strings.TrimSpace(saved.Password)
				}
				cfg.Enabled = saved.Enabled
			}
		}
	}
	if cfg.Password == "" {
		// 仅使用字母和数字，避免 systemd EnvironmentFile 解析特殊字符出错。
		if pw, err := randomAlphanumeric(24); err == nil {
			cfg.Password = pw
		}
	}
	return cfg
}

func (m *Manager) buildWebDAVView(ctx context.Context, cfg WebDAVConfig) WebDAVView {
	st := m.queryUnit(ctx, m.webdavUnit())
	execPreview := fmt.Sprintf("%s serve webdav teldrive: --config %s --addr %s --buffer-size 16M --htpasswd %s",
		m.rcloneBin(), m.rcloneConfigPath(), cfg.Addr, m.webdavHtpasswdPath())
	return WebDAVView{
		Addr:          cfg.Addr,
		URL:           "http://" + cfg.Addr,
		Username:      cfg.Username,
		Password:      maskSecret(cfg.Password),
		HasPassword:   cfg.Password != "",
		EnvPath:       m.webdavEnvPath(),
		EnvExists:     fileExists(m.webdavEnvPath()),
		EnvPerm:       filePerm(m.webdavEnvPath()),
		UnitPath:      m.webdavUnitPath(),
		ServiceStatus: unitStateLabel(st),
		ServiceActive: st.IsRunning(),
		BufferSize:    "16M",
		ExecPreview:   execPreview,
		OOMScore:      sysops.OOMScoreDrive,
	}
}

// ValidateChunkSize 校验 tgdrive/rclone v1.76.1 分片大小（64Mi–2000Mi 且 16MiB 对齐）。
func ValidateChunkSize(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	m := chunkSizeRe.FindStringSubmatch(s)
	if len(m) != 2 {
		return "", fmt.Errorf("chunk_size %q 格式不正确（示例 64Mi、128Mi、256Mi）", raw)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 64 || n > 2000 {
		return "", errors.New("chunk_size 必须在 64Mi 到 2000Mi 之间")
	}
	if n%16 != 0 {
		return "", errors.New("chunk_size 必须按 16Mi 对齐（如 64Mi、80Mi、128Mi、256Mi、512Mi）")
	}
	return s, nil
}

// RenderRcloneConf 严格对齐 tgdrive/rclone v1.76.1 生成 [teldrive] 段（严禁写入旧版 access_token 等字段）。
func RenderRcloneConf(cfg RcloneConfig) (string, error) {
	host := strings.TrimSpace(cfg.APIHost)
	u, err := url.Parse(host)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("api_host %q 必须是有效的 http:// 或 https:// 地址", cfg.APIHost)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return "", errors.New("请填写 Teldrive 2.0 控制台生成的 API Key")
	}
	if strings.ContainsAny(cfg.APIKey, "\r\n") {
		return "", errors.New("api_key 不能包含换行符")
	}
	chunk, err := ValidateChunkSize(cfg.ChunkSize)
	if err != nil {
		return "", err
	}
	conc := clampInt(cfg.UploadConcurrency, 1, 8, 1)
	page := clampInt(cfg.PageSize, 10, 1000, 200)
	chID := cfg.ChannelID
	if chID < 0 {
		chID = 0
	}

	var b strings.Builder
	b.WriteString("# 由 VPS Hub 生成 — 严格对齐 tgdrive/rclone v1.76.1\n")
	b.WriteString("[teldrive]\n")
	b.WriteString("type = teldrive\n")
	fmt.Fprintf(&b, "api_host = %s\n", strings.TrimRight(host, "/"))
	fmt.Fprintf(&b, "api_key = %s\n", strings.TrimSpace(cfg.APIKey))
	fmt.Fprintf(&b, "chunk_size = %s\n", chunk)
	fmt.Fprintf(&b, "upload_concurrency = %d\n", conc)
	fmt.Fprintf(&b, "encrypt_files = %t\n", cfg.EncryptFiles)
	fmt.Fprintf(&b, "hash_enabled = %t\n", cfg.HashEnabled)
	fmt.Fprintf(&b, "page_size = %d\n", page)
	fmt.Fprintf(&b, "channel_id = %d\n", chID)
	return b.String(), nil
}

// ValidateRcloneConf 确保不含旧版废弃字段（按配置键名精确校验，避免密钥子串误报）。
func ValidateRcloneConf(content string) error {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "[") {
			continue
		}
		if k, _, ok := strings.Cut(t, "="); ok {
			key := strings.TrimSpace(k)
			switch key {
			case "access_token", "random_chunk_name", "multi_threads":
				return fmt.Errorf("检测到旧版废弃字段 %s，tgdrive/rclone v1.76.1 必须使用 api_key", key)
			}
		}
	}
	if !strings.Contains(content, "[teldrive]") || !strings.Contains(content, "type = teldrive") || !strings.Contains(content, "api_key =") {
		return errors.New("rclone.conf 缺少必需的 [teldrive] / type / api_key 字段")
	}
	return nil
}

// SaveRclone 原子写入 /etc/rclone/rclone.conf（0600），api_key 留空则保留原值。
func (m *Manager) SaveRclone(ctx context.Context, req SaveRcloneRequest) (RcloneView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	facts := m.hostFacts()
	cfg := m.loadRcloneConfig(ctx, facts)

	if strings.TrimSpace(req.APIHost) != "" {
		cfg.APIHost = strings.TrimSpace(req.APIHost)
	}
	if strings.TrimSpace(req.APIKey) != "" {
		cfg.APIKey = strings.TrimSpace(req.APIKey)
	}
	if strings.TrimSpace(req.ChunkSize) != "" {
		cfg.ChunkSize = strings.TrimSpace(req.ChunkSize)
	}
	if req.UploadConcurrency > 0 {
		cfg.UploadConcurrency = req.UploadConcurrency
	}
	if req.EncryptFiles != nil {
		cfg.EncryptFiles = *req.EncryptFiles
	}
	if req.HashEnabled != nil {
		cfg.HashEnabled = *req.HashEnabled
	}
	if req.PageSize > 0 {
		cfg.PageSize = req.PageSize
	}
	if req.ChannelID >= 0 {
		cfg.ChannelID = req.ChannelID
	}

	confText, err := RenderRcloneConf(cfg)
	if err != nil {
		return RcloneView{}, err
	}
	if err := ValidateRcloneConf(confText); err != nil {
		return RcloneView{}, err
	}

	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.rcloneConfigPath(),
		Content: []byte(confText),
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			b, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			return ValidateRcloneConf(string(b))
		},
	}); err != nil {
		return RcloneView{}, err
	}

	if m.Store != nil {
		if b, err := json.Marshal(cfg); err == nil {
			_ = m.Store.SetSetting(ctx, SettingRcloneConfig, string(b))
		}
	}
	if m.Audit != nil {
		detail := fmt.Sprintf("api_host=%s chunk_size=%s upload_concurrency=%d hash_enabled=%t encrypt=%t",
			cfg.APIHost, cfg.ChunkSize, cfg.UploadConcurrency, cfg.HashEnabled, cfg.EncryptFiles)
		_ = m.Audit.Log(ctx, req.Actor, req.ClientIP, "drive", "rclone_save", detail)
	}
	return m.buildRcloneView(facts, cfg), nil
}

// TestRclone 执行 rclone --config /etc/rclone/rclone.conf lsd teldrive: 并翻译中文诊断。
func (m *Manager) TestRclone(ctx context.Context) RcloneTestResult {
	if !fileExists(m.rcloneBin()) {
		return RcloneTestResult{OK: false, Message: "尚未安装专版 Rclone v1.76.1，请先前往软件商城安装。"}
	}
	if !fileExists(m.rcloneConfigPath()) {
		return RcloneTestResult{OK: false, Message: "尚未保存 rclone.conf 配置文件，请先点击「保存 Rclone 配置」。"}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	out, err := m.runSys(cctx, m.rcloneBin(), "--config", m.rcloneConfigPath(), "lsd", "teldrive:")
	text := strings.TrimSpace(string(out))
	if err != nil {
		return RcloneTestResult{
			OK:      false,
			Output:  truncateText(text, 800),
			Message: TranslateRcloneError(err, text),
		}
	}
	dirs := make([]string, 0)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			dirs = append(dirs, strings.Join(fields[4:], " "))
		} else if strings.TrimSpace(line) != "" {
			dirs = append(dirs, strings.TrimSpace(line))
		}
	}
	msg := "连接成功，已成功读取 Teldrive 根目录"
	if len(dirs) > 0 {
		msg += fmt.Sprintf("（共发现 %d 个目录）", len(dirs))
	} else {
		msg += "（当前根目录暂无子文件夹，属正常状态）"
	}
	return RcloneTestResult{
		OK:      true,
		Dirs:    dirs,
		Output:  truncateText(text, 800),
		Message: msg,
	}
}

// TranslateRcloneError 将常见 Rclone 对接错误翻译为中文大白话。
func TranslateRcloneError(err error, out string) string {
	low := strings.ToLower(out + " " + err.Error())
	switch {
	case strings.Contains(low, "401"), strings.Contains(low, "unauthorized"), strings.Contains(low, "invalid api"), strings.Contains(low, "api key"):
		return "鉴权失败（401）：请检查填写的 api_key 是否完整复制自 Teldrive 2.0 控制台，且未被撤销。"
	case strings.Contains(low, "connection refused"):
		return "无法连接 Teldrive 服务：请先确认第一步的 Teldrive 2.0 已启动运行，且 api_host 地址/端口一致。"
	case strings.Contains(low, "deadline exceeded"), strings.Contains(low, "timeout"):
		return "连接超时：请检查 api_host 是否可达或 Teldrive 是否响应缓慢。"
	case strings.Contains(low, "didn't find section"), strings.Contains(low, "unknown backend"):
		return "未找到 [teldrive] 配置或当前安装的不是 tgdrive 专版 Rclone v1.76.1，请从软件商城重新安装。"
	case strings.Contains(low, "404"):
		return "接口返回 404：请确认 api_host 只填到根域名/端口（如 http://127.0.0.1:8080），不要带多余路径。"
	default:
		if out != "" {
			return "连通性测试失败：" + truncateText(out, 240)
		}
		return "连通性测试失败：" + err.Error()
	}
}

// ValidateLoopbackAddr 强制 WebDAV 桥接仅监听本机回环，防止无 HTTPS 暴露公网。
func ValidateLoopbackAddr(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		addr = DefaultWebDAVAddr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("监听地址 %q 格式不正确（示例 127.0.0.1:5245）", addr)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", errors.New("监听端口必须在 1–65535 之间")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("为防止未加密暴露公网，本机 WebDAV 桥接仅允许监听回环地址（如 127.0.0.1:5245）")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(p)), nil
}

// RenderWebDAVEnv 生成 systemd EnvironmentFile（0600），使用 RCLONE_USER/RCLONE_PASS 严格隔离凭据。
func RenderWebDAVEnv(username, password string) (string, error) {
	u := strings.TrimSpace(username)
	if !webdavUserRe.MatchString(u) {
		return "", errors.New("WebDAV 内部用户名只能包含字母、数字、点、下划线或连字符（3–48 位）")
	}
	pw := strings.TrimSpace(password)
	if len(pw) < 8 || len(pw) > 128 {
		return "", errors.New("WebDAV 内部密码长度需在 8–128 位之间")
	}
	if strings.ContainsAny(pw, "\r\n\x00'\"$`\\ ") {
		return "", errors.New("为避免 systemd EnvironmentFile 解析异常，WebDAV 密码请仅使用字母、数字或简单符号（不含空格、引号、$、\\）")
	}
	return fmt.Sprintf("RCLONE_USER=%s\nRCLONE_PASS=%s\n", u, pw), nil
}

// RenderWebDAVHtpasswd 生成供 rclone --htpasswd 使用的 bcrypt 凭据文件内容（0600，避免命令行 --pass 明文暴露）。
func RenderWebDAVHtpasswd(username, password string) (string, error) {
	u := strings.TrimSpace(username)
	if !webdavUserRe.MatchString(u) {
		return "", errors.New("WebDAV 内部用户名只能包含字母、数字、点、下划线或连字符（3–48 位）")
	}
	pw := strings.TrimSpace(password)
	if len(pw) < 8 || len(pw) > 128 {
		return "", errors.New("WebDAV 内部密码长度需在 8–128 位之间")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("生成 WebDAV htpasswd 哈希失败: %w", err)
	}
	return fmt.Sprintf("%s:%s\n", u, string(hash)), nil
}

// RenderWebDAVUnit 生成 rclone-webdav.service 内容（强制 OOMScoreAdjust=-200、--buffer-size 16M、禁用 --vfs-cache-mode full，
// 使用 --htpasswd 与 EnvironmentFile=- 避免命令行明文暴露 --pass，并补齐 After=teldrive.service / HOME / XDG_CACHE_HOME）。
func RenderWebDAVUnit(rcloneBin, rcloneConf, envPath, htpasswdPath, addr string, homeDirs ...string) (string, error) {
	homeDir := DefaultRcloneHomeDir
	if len(homeDirs) > 0 && strings.TrimSpace(homeDirs[0]) != "" {
		homeDir = strings.TrimSpace(homeDirs[0])
	}
	if strings.TrimSpace(htpasswdPath) == "" {
		htpasswdPath = DefaultWebDAVHtpasswd
	}
	cacheDir := filepath.Join(homeDir, ".cache")
	execStart := fmt.Sprintf("%s serve webdav teldrive: --config %s --addr %s --buffer-size 16M --htpasswd %s",
		rcloneBin, rcloneConf, addr, htpasswdPath)
	return sysops.RenderUnitTemplate(sysops.UnitTemplate{
		Description:         "Rclone WebDAV Bridge for Teldrive 2.0 (VPS Hub)",
		After:               []string{"network-online.target", "teldrive.service"},
		ConditionPathExists: rcloneConf,
		WorkingDirectory:    homeDir,
		Environment: []string{
			`"` + "HOME=" + homeDir + `"`,
			`"` + "XDG_CACHE_HOME=" + cacheDir + `"`,
		},
		ExecStart:      execStart,
		OOMScoreAdjust: sysops.OOMScoreDrive,
		Restart:        "on-failure",
		LimitNOFILE:    65536,
		ExtraService: []string{
			"EnvironmentFile=-" + envPath,
		},
	})
}

// SaveWebDAV 保存透明 WebDAV 桥接配置，写入 webdav.env（0600）、webdav.htpasswd（0600）与 rclone-webdav.service 并按需启停。
func (m *Manager) SaveWebDAV(ctx context.Context, req SaveWebDAVRequest) (WebDAVView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := m.loadWebDAVConfig(ctx)
	addr, err := ValidateLoopbackAddr(req.Addr)
	if err != nil {
		return WebDAVView{}, err
	}
	cfg.Addr = addr
	if strings.TrimSpace(req.Username) != "" {
		cfg.Username = strings.TrimSpace(req.Username)
	}
	if pw := strings.TrimSpace(req.Password); pw != "" && pw != maskSecret(cfg.Password) {
		cfg.Password = pw
	}

	homeDir := m.rcloneHomeDir()
	cacheDir := filepath.Join(homeDir, ".cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return WebDAVView{}, fmt.Errorf("创建 Rclone 工作目录 %s 失败: %w", cacheDir, err)
	}
	envText, err := RenderWebDAVEnv(cfg.Username, cfg.Password)
	if err != nil {
		return WebDAVView{}, err
	}
	htpasswdText, err := RenderWebDAVHtpasswd(cfg.Username, cfg.Password)
	if err != nil {
		return WebDAVView{}, err
	}
	unitText, err := RenderWebDAVUnit(m.rcloneBin(), m.rcloneConfigPath(), m.webdavEnvPath(), m.webdavHtpasswdPath(), cfg.Addr, homeDir)
	if err != nil {
		return WebDAVView{}, err
	}

	envSnap := takeFileSnapshot(m.webdavEnvPath())
	htSnap := takeFileSnapshot(m.webdavHtpasswdPath())
	unitSnap := takeFileSnapshot(m.webdavUnitPath())
	rollbackAll := func() {
		restoreFileSnapshot(m.webdavEnvPath(), envSnap)
		restoreFileSnapshot(m.webdavHtpasswdPath(), htSnap)
		restoreFileSnapshot(m.webdavUnitPath(), unitSnap)
		_ = m.daemonReload(ctx)
	}

	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.webdavEnvPath(),
		Content: []byte(envText),
		Perm:    0o600,
	}); err != nil {
		return WebDAVView{}, fmt.Errorf("写入 WebDAV 凭据文件失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.webdavHtpasswdPath(),
		Content: []byte(htpasswdText),
		Perm:    0o600,
	}); err != nil {
		rollbackAll()
		return WebDAVView{}, fmt.Errorf("写入 WebDAV htpasswd 凭据文件失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.webdavUnitPath(),
		Content: []byte(unitText),
		Perm:    0o644,
	}); err != nil {
		rollbackAll()
		return WebDAVView{}, fmt.Errorf("写入 %s 失败: %w", m.webdavUnitPath(), err)
	}
	_ = m.daemonReload(ctx)

	startSvc := true
	if req.Start != nil {
		startSvc = *req.Start
	}
	cfg.Enabled = startSvc
	if startSvc && fileExists(m.rcloneBin()) {
		if !fileExists(m.rcloneConfigPath()) {
			return WebDAVView{}, errors.New("已保存 WebDAV 桥接配置，但尚未配置 /etc/rclone/rclone.conf，请先保存 Rclone 参数后再启动")
		}
		m.enableUnit(ctx, m.webdavUnit())
		if err := m.controlUnit(ctx, m.webdavUnit(), "restart"); err != nil {
			rollbackAll()
			return WebDAVView{}, fmt.Errorf("配置已回滚，启动 %s 失败：%w", m.webdavUnit(), err)
		}
	} else if !startSvc && fileExists(m.rcloneBin()) {
		_ = m.controlUnit(ctx, m.webdavUnit(), "stop")
	}

	if m.Store != nil {
		if b, err := json.Marshal(cfg); err == nil {
			_ = m.Store.SetSetting(ctx, SettingWebDAVConfig, string(b))
		}
	}

	if m.Audit != nil {
		_ = m.Audit.Log(ctx, req.Actor, req.ClientIP, "drive", "webdav_save", fmt.Sprintf("addr=%s user=%s start=%t buffer=16M", cfg.Addr, cfg.Username, startSvc))
	}
	return m.buildWebDAVView(ctx, cfg), nil
}

// ControlWebDAV 启停/重启 rclone-webdav.service。
func (m *Manager) ControlWebDAV(ctx context.Context, action, actor, clientIP string) (sysops.UnitStatus, error) {
	act, err := sysops.ValidateControlAction(action)
	if err != nil {
		return sysops.UnitStatus{}, err
	}
	if act == "start" || act == "restart" {
		cacheDir := filepath.Join(m.rcloneHomeDir(), ".cache")
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return sysops.UnitStatus{}, fmt.Errorf("创建 Rclone 工作目录 %s 失败: %w", cacheDir, err)
		}
	}
	if err := m.controlUnit(ctx, m.webdavUnit(), act); err != nil {
		return sysops.UnitStatus{}, err
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "webdav_service_"+act, m.webdavUnit())
	}
	return m.queryUnit(ctx, m.webdavUnit()), nil
}

func parseExistingRcloneAPIKey(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	section := ""
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.ToLower(strings.TrimSpace(t[1 : len(t)-1]))
			continue
		}
		if section != "teldrive" {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if ok && strings.TrimSpace(k) == "api_key" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
