package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/sysops"
	"github.com/meijia115/2028vpshub/internal/core/verify"
	"github.com/meijia115/2028vpshub/internal/modules/routing"
)

const (
	SettingAria2Config = "drive.aria2.config_json"

	DefaultAria2Bin         = "/usr/local/bin/aria2c"
	DefaultAria2Config      = "/etc/aria2/aria2.conf"
	DefaultAria2HomeDir     = "/var/lib/aria2"
	DefaultAria2Session     = "/etc/aria2/aria2.session"
	DefaultAria2DownloadDir = "/opt/openlist/data/temp/aria2"
	DefaultAria2UnitPath    = "/etc/systemd/system/aria2.service"
	DefaultAria2Unit        = "aria2.service"
	DefaultAria2RPCPort     = 6800
	DefaultAria2DiskCache   = "16M"
	DefaultAria2MaxConc     = 2
	DefaultAria2MinFreeGB   = 3

	Aria2TrackerListFile = "aria2-trackers.md"
	Aria2SHA256ListFile  = "lists-sha256.txt"

	ErrCodeDiskLow           = "DISK_LOW"
	ErrCodeSourceUnreachable = "SOURCE_UNREACHABLE"
)

// DriveError 结构化业务错误，携带给前端用于精准弹窗或拦截提示。
type DriveError struct {
	HTTPStatus        int    `json:"-"`
	Code              string `json:"code"`
	Message           string `json:"error"`
	FailedSource      string `json:"failed_source,omitempty"`
	SuggestedFallback string `json:"suggested_fallback,omitempty"`
	RolledBack        bool   `json:"rolled_back,omitempty"`
}

func (e *DriveError) Error() string {
	return e.Message
}

// Aria2Config 保存 Aria2 1.37.0 持久化配置（含已保留的 bt-tracker 列表）。
type Aria2Config struct {
	RPCPort                int      `json:"rpc_port"`
	RPCSecret              string   `json:"rpc_secret"`
	DownloadDir            string   `json:"download_dir"`
	DiskCache              string   `json:"disk_cache"`
	MaxConcurrentDownloads int      `json:"max_concurrent_downloads"`
	MinFreeGB              int      `json:"min_free_gb"`
	BTTrackers             []string `json:"bt_trackers"`
	TrackerSource          string   `json:"tracker_source,omitempty"`
	TrackerSHA256          string   `json:"tracker_sha256,omitempty"`
	TrackerUpdatedAt       string   `json:"tracker_updated_at,omitempty"`
	OpenListSyncedAt       string   `json:"openlist_synced_at,omitempty"`
}

// DiskSpaceInfo 描述下载目录所在分区的剩余空间与防爆阈值状态。
type DiskSpaceInfo struct {
	Path           string  `json:"path"`
	FreeBytes      uint64  `json:"free_bytes"`
	TotalBytes     uint64  `json:"total_bytes"`
	FreeGB         float64 `json:"free_gb"`
	TotalGB        float64 `json:"total_gb"`
	MinFreeGB      int     `json:"min_free_gb"`
	ThresholdBytes uint64  `json:"threshold_bytes"`
	DiskLow        bool    `json:"disk_low"`
	Message        string  `json:"message"`
}

// Aria2View 返回给前端的脱敏 Aria2 1.37.0 状态视图。
type Aria2View struct {
	Installed              bool          `json:"installed"`
	BinaryPath             string        `json:"binary_path"`
	ConfigPath             string        `json:"config_path"`
	ConfigExists           bool          `json:"config_exists"`
	ConfigPerm             string        `json:"config_perm,omitempty"`
	SessionPath            string        `json:"session_path"`
	SessionExists          bool          `json:"session_exists"`
	UnitPath               string        `json:"unit_path"`
	ServiceStatus          string        `json:"service_status"`
	ServiceActive          bool          `json:"service_active"`
	RPCPort                int           `json:"rpc_port"`
	RPCURI                 string        `json:"rpc_uri"`
	HasRPCSecret           bool          `json:"has_rpc_secret"`
	MaskedRPCSecret        string        `json:"masked_rpc_secret"`
	DownloadDir            string        `json:"download_dir"`
	DiskCache              string        `json:"disk_cache"`
	MaxConcurrentDownloads int           `json:"max_concurrent_downloads"`
	MinFreeGB              int           `json:"min_free_gb"`
	TrackerCount           int           `json:"tracker_count"`
	TrackerPreview         string        `json:"tracker_preview"`
	TrackerSource          string        `json:"tracker_source,omitempty"`
	TrackerSHA256          string        `json:"tracker_sha256,omitempty"`
	TrackerUpdatedAt       string        `json:"tracker_updated_at,omitempty"`
	OpenListSyncedAt       string        `json:"openlist_synced_at,omitempty"`
	Disk                   DiskSpaceInfo `json:"disk"`
	RelayPolicyTip         string        `json:"relay_policy_tip"`
}

// SaveAria2Request 保存低配机 Aria2 配置请求体。
type SaveAria2Request struct {
	RPCPort                int    `json:"rpc_port"`
	RPCSecret              string `json:"rpc_secret"`
	RegenerateSecret       bool   `json:"regenerate_secret"`
	DownloadDir            string `json:"download_dir"`
	DiskCache              string `json:"disk_cache"`
	MaxConcurrentDownloads int    `json:"max_concurrent_downloads"`
	MinFreeGB              int    `json:"min_free_gb"`
	StartService           *bool  `json:"start_service"`
	Actor                  string `json:"-"`
	ClientIP               string `json:"-"`
}

// Aria2RPCTestResult 返回 aria2.getVersion 健康检测结果（低空间附带警告不拦截）。
type Aria2RPCTestResult struct {
	OK              bool     `json:"ok"`
	Version         string   `json:"version,omitempty"`
	EnabledFeatures []string `json:"enabled_features,omitempty"`
	DiskLow         bool     `json:"disk_low"`
	DiskWarning     string   `json:"disk_warning,omitempty"`
	Message         string   `json:"message"`
}

// SyncAria2OpenListRequest 同步 Aria2 RPC 参数到 OpenList 后台设置请求体。
type SyncAria2OpenListRequest struct {
	AdminUsername string `json:"admin_username"`
	AdminPassword string `json:"admin_password"`
	Actor         string `json:"-"`
	ClientIP      string `json:"-"`
}

// RevealAria2SecretResult 供用户复制手动填入 OpenList 后台使用。
type RevealAria2SecretResult struct {
	RPCURI    string `json:"rpc_uri"`
	RPCSecret string `json:"rpc_secret"`
}

func (m *Manager) aria2Bin() string {
	if strings.TrimSpace(m.Aria2Bin) != "" {
		return m.Aria2Bin
	}
	return DefaultAria2Bin
}

func (m *Manager) aria2ConfigPath() string {
	if strings.TrimSpace(m.Aria2ConfigPath) != "" {
		return m.Aria2ConfigPath
	}
	return DefaultAria2Config
}

func (m *Manager) aria2HomeDir() string {
	if strings.TrimSpace(m.Aria2HomeDir) != "" {
		return m.Aria2HomeDir
	}
	return DefaultAria2HomeDir
}

func (m *Manager) aria2SessionPath() string {
	if strings.TrimSpace(m.Aria2SessionPath) != "" {
		return m.Aria2SessionPath
	}
	return DefaultAria2Session
}

func (m *Manager) aria2UnitPath() string {
	if strings.TrimSpace(m.Aria2UnitPath) != "" {
		return m.Aria2UnitPath
	}
	return DefaultAria2UnitPath
}

func (m *Manager) aria2Unit() string {
	if strings.TrimSpace(m.Aria2Unit) != "" {
		return m.Aria2Unit
	}
	return DefaultAria2Unit
}

func (m *Manager) loadAria2Config(ctx context.Context) Aria2Config {
	cfg := Aria2Config{
		RPCPort:                DefaultAria2RPCPort,
		DownloadDir:            DefaultAria2DownloadDir,
		DiskCache:              DefaultAria2DiskCache,
		MaxConcurrentDownloads: DefaultAria2MaxConc,
		MinFreeGB:              DefaultAria2MinFreeGB,
		BTTrackers:             []string{},
	}
	if m.Store != nil {
		if raw, ok, err := m.Store.GetSetting(ctx, SettingAria2Config); err == nil && ok && strings.TrimSpace(raw) != "" {
			var saved Aria2Config
			if json.Unmarshal([]byte(raw), &saved) == nil {
				if saved.RPCPort > 0 && saved.RPCPort <= 65535 {
					cfg.RPCPort = saved.RPCPort
				}
				if strings.TrimSpace(saved.RPCSecret) != "" {
					cfg.RPCSecret = strings.TrimSpace(saved.RPCSecret)
				}
				if strings.TrimSpace(saved.DownloadDir) != "" {
					cfg.DownloadDir = strings.TrimSpace(saved.DownloadDir)
				}
				if strings.TrimSpace(saved.DiskCache) != "" {
					cfg.DiskCache = strings.TrimSpace(saved.DiskCache)
				}
				if saved.MaxConcurrentDownloads > 0 {
					cfg.MaxConcurrentDownloads = saved.MaxConcurrentDownloads
				}
				if saved.MinFreeGB > 0 {
					cfg.MinFreeGB = saved.MinFreeGB
				}
				if len(saved.BTTrackers) > 0 {
					cfg.BTTrackers = saved.BTTrackers
				}
				cfg.TrackerSource = saved.TrackerSource
				cfg.TrackerSHA256 = saved.TrackerSHA256
				cfg.TrackerUpdatedAt = saved.TrackerUpdatedAt
				cfg.OpenListSyncedAt = saved.OpenListSyncedAt
			}
		}
	}
	// 兜底：若 DB 未记录密钥或 tracker，则从现有 aria2.conf 回读，防止意外覆盖丢失。
	if cfg.RPCSecret == "" || len(cfg.BTTrackers) == 0 {
		diskSecret, diskTrackers := parseExistingAria2Conf(m.aria2ConfigPath())
		if cfg.RPCSecret == "" && diskSecret != "" {
			cfg.RPCSecret = diskSecret
		}
		if len(cfg.BTTrackers) == 0 && len(diskTrackers) > 0 {
			cfg.BTTrackers = diskTrackers
		}
	}
	return cfg
}

func (m *Manager) persistAria2Config(ctx context.Context, cfg Aria2Config) error {
	if m.Store == nil {
		return nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(ctx, SettingAria2Config, string(b))
}

func (m *Manager) probeDiskSpace(dir string, minFreeGB int) DiskSpaceInfo {
	if minFreeGB <= 0 {
		minFreeGB = DefaultAria2MinFreeGB
	}
	threshold := uint64(minFreeGB) * 1024 * 1024 * 1024
	target := findExistingParent(dir)
	var freeBytes, totalBytes uint64
	var err error
	if m.DiskFreeFn != nil {
		freeBytes, totalBytes, err = m.DiskFreeFn(dir)
	} else {
		var st syscall.Statfs_t
		if err = syscall.Statfs(target, &st); err == nil {
			freeBytes = uint64(st.Bavail) * uint64(st.Bsize)
			totalBytes = uint64(st.Blocks) * uint64(st.Bsize)
		}
	}
	if err != nil {
		return DiskSpaceInfo{
			Path:           target,
			MinFreeGB:      minFreeGB,
			ThresholdBytes: threshold,
			DiskLow:        false,
			Message:        fmt.Sprintf("无法读取目录 %s 磁盘空间：%v", target, err),
		}
	}
	freeGB := float64(freeBytes) / (1024 * 1024 * 1024)
	totalGB := float64(totalBytes) / (1024 * 1024 * 1024)
	low := freeBytes < threshold
	msg := fmt.Sprintf("所在分区可用空间充足：%.2f GB / %.2f GB（安全阈值 %d GB）", freeGB, totalGB, minFreeGB)
	if low {
		msg = fmt.Sprintf("磁盘空间不足告警：仅剩 %.2f GB，低于安全阈值 %d GB！请先清理缓存或更换分区，再同步离线下载。", freeGB, minFreeGB)
	}
	return DiskSpaceInfo{
		Path:           target,
		FreeBytes:      freeBytes,
		TotalBytes:     totalBytes,
		FreeGB:         freeGB,
		TotalGB:        totalGB,
		MinFreeGB:      minFreeGB,
		ThresholdBytes: threshold,
		DiskLow:        low,
		Message:        msg,
	}
}

func findExistingParent(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return "/"
	}
	p = filepath.Clean(p)
	for {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "/"
		}
		p = parent
	}
}

func (m *Manager) buildAria2View(ctx context.Context, cfg Aria2Config) Aria2View {
	st := m.queryUnit(ctx, m.aria2Unit())
	disk := m.probeDiskSpace(cfg.DownloadDir, cfg.MinFreeGB)
	preview := ""
	if len(cfg.BTTrackers) > 0 {
		limit := len(cfg.BTTrackers)
		if limit > 5 {
			limit = 5
		}
		preview = strings.Join(cfg.BTTrackers[:limit], "\n")
		if len(cfg.BTTrackers) > limit {
			preview += fmt.Sprintf("\n...（共 %d 条有效 Tracker，修改密钥或下载目录时将自动保留）", len(cfg.BTTrackers))
		}
	}
	return Aria2View{
		Installed:              fileExists(m.aria2Bin()),
		BinaryPath:             m.aria2Bin(),
		ConfigPath:             m.aria2ConfigPath(),
		ConfigExists:           fileExists(m.aria2ConfigPath()),
		ConfigPerm:             filePerm(m.aria2ConfigPath()),
		SessionPath:            m.aria2SessionPath(),
		SessionExists:          fileExists(m.aria2SessionPath()),
		UnitPath:               m.aria2UnitPath(),
		ServiceStatus:          unitStateLabel(st),
		ServiceActive:          st.IsRunning(),
		RPCPort:                cfg.RPCPort,
		RPCURI:                 fmt.Sprintf("http://127.0.0.1:%d/jsonrpc", cfg.RPCPort),
		HasRPCSecret:           cfg.RPCSecret != "",
		MaskedRPCSecret:        maskSecret(cfg.RPCSecret),
		DownloadDir:            cfg.DownloadDir,
		DiskCache:              cfg.DiskCache,
		MaxConcurrentDownloads: cfg.MaxConcurrentDownloads,
		MinFreeGB:              cfg.MinFreeGB,
		TrackerCount:           len(cfg.BTTrackers),
		TrackerPreview:         preview,
		TrackerSource:          cfg.TrackerSource,
		TrackerSHA256:          cfg.TrackerSHA256,
		TrackerUpdatedAt:       cfg.TrackerUpdatedAt,
		OpenListSyncedAt:       cfg.OpenListSyncedAt,
		Disk:                   disk,
		RelayPolicyTip:         "上传接力清理策略：离线文件通过 OpenList 成功上传到 Teldrive 后自动删除本地缓存文件；若上传失败则保留本地文件待手动重试（切勿在重试前重启 OpenList，因为 data/temp 会在重启时被清空）。",
	}
}

// RenderAria2Conf 严格对齐 docs/vps_hub_software_config_guide.md §11.1 生成低配机 aria2.conf。
func RenderAria2Conf(cfg Aria2Config, sessionPath string) (string, error) {
	if cfg.RPCPort < 1 || cfg.RPCPort > 65535 {
		return "", errors.New("RPC 端口必须在 1–65535 之间")
	}
	secret := strings.TrimSpace(cfg.RPCSecret)
	if len(secret) < 8 || strings.ContainsAny(secret, "\r\n") {
		return "", errors.New("RPC 密钥长度至少 8 位且不能包含换行符")
	}
	dlDir := strings.TrimSpace(cfg.DownloadDir)
	if !filepath.IsAbs(dlDir) || strings.ContainsAny(dlDir, "\r\n\x00") || strings.Contains(dlDir, "..") {
		return "", errors.New("下载缓存目录必须是合法的绝对路径（如 /opt/openlist/data/temp/aria2）")
	}
	cleanDL := filepath.Clean(dlDir)
	for _, forbidden := range []string{"/", "/etc", "/root", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var/lib/vpshub", "/etc/vpshub"} {
		if cleanDL == forbidden || (forbidden != "/" && strings.HasPrefix(cleanDL, forbidden+string(os.PathSeparator))) {
			return "", fmt.Errorf("出于安全保护，禁止将 Aria2 下载目录设为系统路径：%s", cleanDL)
		}
	}
	sess := strings.TrimSpace(sessionPath)
	if sess == "" {
		sess = DefaultAria2Session
	}
	if strings.ContainsAny(sess, "\r\n\x00") {
		return "", errors.New("session 路径包含非法控制字符")
	}
	secret = strings.TrimSpace(secret)
	if strings.ContainsAny(secret, "\r\n\x00") {
		return "", errors.New("RPC 密钥包含非法控制字符")
	}
	diskCache := defaultStr(cfg.DiskCache, DefaultAria2DiskCache)
	if !memSizeRe.MatchString(diskCache) {
		return "", fmt.Errorf("disk-cache 格式不合法：%q（仅允许如 16M 或 512K）", diskCache)
	}
	for _, tr := range cfg.BTTrackers {
		if strings.ContainsAny(tr, "\r\n\x00,") {
			return "", errors.New("bt-tracker 包含非法控制字符或逗号")
		}
	}
	maxConc := clampInt(cfg.MaxConcurrentDownloads, 1, 8, DefaultAria2MaxConc)

	var b strings.Builder
	b.WriteString("# 由 VPS Hub 生成 — 严格对齐 Aria2 1.37.0 低配机与 OpenList 联动规范\n")
	b.WriteString("# RPC（仅限本机回环，严禁暴露公网）\n")
	b.WriteString("enable-rpc=true\n")
	b.WriteString("rpc-listen-all=false\n")
	fmt.Fprintf(&b, "rpc-listen-port=%d\n", cfg.RPCPort)
	fmt.Fprintf(&b, "rpc-secret=%s\n", secret)
	b.WriteString("rpc-allow-origin-all=false\n\n")

	b.WriteString("# 目录与会话持久化\n")
	fmt.Fprintf(&b, "dir=%s\n", filepath.Clean(dlDir))
	fmt.Fprintf(&b, "input-file=%s\n", sess)
	fmt.Fprintf(&b, "save-session=%s\n", sess)
	b.WriteString("save-session-interval=60\n")
	b.WriteString("continue=true\n\n")

	b.WriteString("# 1C1G 低内存与防卡盘调优\n")
	fmt.Fprintf(&b, "disk-cache=%s\n", diskCache)
	b.WriteString("file-allocation=none\n")
	fmt.Fprintf(&b, "max-concurrent-downloads=%d\n", maxConc)
	b.WriteString("max-connection-per-server=8\n")
	b.WriteString("split=8\n")
	b.WriteString("min-split-size=10M\n\n")

	b.WriteString("# BT 与防无限做种挂起\n")
	b.WriteString("enable-dht=true\n")
	b.WriteString("enable-dht6=true\n")
	b.WriteString("bt-enable-lpd=true\n")
	b.WriteString("bt-max-peers=40\n")
	b.WriteString("seed-ratio=0.1\n")
	b.WriteString("seed-time=0\n")
	fmt.Fprintf(&b, "bt-tracker=%s\n", strings.Join(cfg.BTTrackers, ","))
	return b.String(), nil
}

// ValidateAria2Conf 检查关键安全与低配项是否齐全，且逐行校验防止注入附加指令或钩子。
func ValidateAria2Conf(content string) error {
	allowedKeys := map[string]bool{
		"enable-rpc": true, "rpc-listen-all": true, "rpc-listen-port": true,
		"rpc-secret": true, "rpc-allow-origin-all": true, "dir": true,
		"input-file": true, "save-session": true, "save-session-interval": true,
		"continue": true, "disk-cache": true, "file-allocation": true,
		"max-concurrent-downloads": true, "max-connection-per-server": true,
		"split": true, "min-split-size": true, "enable-dht": true,
		"enable-dht6": true, "bt-enable-lpd": true, "bt-max-peers": true,
		"seed-ratio": true, "seed-time": true, "bt-tracker": true,
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		eq := strings.IndexByte(t, '=')
		if eq <= 0 {
			return fmt.Errorf("aria2.conf 包含非法配置行：%q", t)
		}
		k := strings.TrimSpace(t[:eq])
		if !allowedKeys[k] {
			return fmt.Errorf("aria2.conf 包含未授权配置项：%q", k)
		}
		if seen[k] {
			return fmt.Errorf("aria2.conf 包含重复配置项：%q", k)
		}
		seen[k] = true
	}
	for _, must := range []string{
		"enable-rpc=true",
		"rpc-listen-all=false",
		"file-allocation=none",
		"seed-time=0",
		"rpc-secret=",
		"bt-tracker=",
	} {
		if !strings.Contains(content, must) {
			return fmt.Errorf("aria2.conf 缺少必需配置项：%s", must)
		}
	}
	return nil
}

// SaveAria2 预建会话与下载目录，原子写入低配 aria2.conf（0600），严格保留 bt-tracker 列表。
func (m *Manager) SaveAria2(ctx context.Context, req SaveAria2Request) (Aria2View, error) {
	cfg := m.loadAria2Config(ctx)
	prevConfBytes, prevConfErr := os.ReadFile(m.aria2ConfigPath())

	if req.RPCPort > 0 {
		cfg.RPCPort = req.RPCPort
	}
	if req.RegenerateSecret {
		pw, err := randomAlphanumeric(28)
		if err != nil {
			return Aria2View{}, fmt.Errorf("生成 RPC 密钥失败: %w", err)
		}
		cfg.RPCSecret = pw
	} else if strings.TrimSpace(req.RPCSecret) != "" {
		cfg.RPCSecret = strings.TrimSpace(req.RPCSecret)
	}
	if cfg.RPCSecret == "" {
		pw, err := randomAlphanumeric(28)
		if err != nil {
			return Aria2View{}, fmt.Errorf("生成初始 RPC 密钥失败: %w", err)
		}
		cfg.RPCSecret = pw
	}
	if strings.TrimSpace(req.DownloadDir) != "" {
		rawDir := strings.TrimSpace(req.DownloadDir)
		if strings.Contains(rawDir, "..") || strings.ContainsAny(rawDir, "\r\n\x00") {
			return Aria2View{}, errors.New("下载缓存目录包含非法路径段或控制字符")
		}
		cfg.DownloadDir = filepath.Clean(rawDir)
	}
	if strings.TrimSpace(req.DiskCache) != "" {
		cfg.DiskCache = strings.TrimSpace(req.DiskCache)
	}
	if req.MaxConcurrentDownloads > 0 {
		cfg.MaxConcurrentDownloads = clampInt(req.MaxConcurrentDownloads, 1, 8, DefaultAria2MaxConc)
	}
	if req.MinFreeGB > 0 {
		cfg.MinFreeGB = clampInt(req.MinFreeGB, 1, 100, DefaultAria2MinFreeGB)
	}

	// 严格保留既有 bt-tracker：若 DB 与磁盘有一方有数据则绝不清空
	if len(cfg.BTTrackers) == 0 {
		_, diskTrackers := parseExistingAria2Conf(m.aria2ConfigPath())
		if len(diskTrackers) > 0 {
			cfg.BTTrackers = diskTrackers
		}
	}

	// 先渲染校验，避免错误输入触发创建目录
	confText, err := RenderAria2Conf(cfg, m.aria2SessionPath())
	if err != nil {
		return Aria2View{}, err
	}
	if err := ValidateAria2Conf(confText); err != nil {
		return Aria2View{}, err
	}

	// 自动预建空会话文件与下载缓存目录
	if err := ensureEmptyFile(m.aria2SessionPath(), 0o600); err != nil {
		return Aria2View{}, fmt.Errorf("预创建 aria2.session 失败: %w", err)
	}
	if err := os.MkdirAll(cfg.DownloadDir, 0o755); err != nil {
		return Aria2View{}, fmt.Errorf("预创建下载缓存目录 %s 失败: %w", cfg.DownloadDir, err)
	}

	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.aria2ConfigPath(),
		Content: []byte(confText),
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			b, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			return ValidateAria2Conf(string(b))
		},
	}); err != nil {
		return Aria2View{}, err
	}

	if fileExists(m.aria2Bin()) {
		if err := m.ensureAria2Unit(ctx); err != nil {
			return Aria2View{}, err
		}
	}

	startSvc := true
	if req.StartService != nil {
		startSvc = *req.StartService
	}
	if startSvc && fileExists(m.aria2Bin()) {
		m.enableUnit(ctx, m.aria2Unit())
		if err := m.controlUnit(ctx, m.aria2Unit(), "restart"); err != nil {
			// 重启失败自动回滚旧配置文件
			if prevConfErr == nil {
				_ = atomic.AtomicWriteAndReload(atomic.WriteOptions{
					Path:    m.aria2ConfigPath(),
					Content: prevConfBytes,
					Perm:    0o600,
				})
			}
			return Aria2View{}, &DriveError{
				HTTPStatus: http.StatusInternalServerError,
				Code:       "ARIA2_RESTART_FAILED",
				Message:    fmt.Sprintf("重启 %s 失败，已自动回滚原配置：%v", m.aria2Unit(), err),
				RolledBack: prevConfErr == nil,
			}
		}
	}

	if err := m.persistAria2Config(ctx, cfg); err != nil {
		return Aria2View{}, err
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, req.Actor, req.ClientIP, "drive", "aria2_save",
			fmt.Sprintf("rpc_port=%d dir=%s disk_cache=%s max_conc=%d min_free_gb=%d trackers=%d",
				cfg.RPCPort, cfg.DownloadDir, cfg.DiskCache, cfg.MaxConcurrentDownloads, cfg.MinFreeGB, len(cfg.BTTrackers)))
	}
	return m.buildAria2View(ctx, cfg), nil
}

func (m *Manager) ensureAria2Unit(ctx context.Context) error {
	homeDir := m.aria2HomeDir()
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		return fmt.Errorf("创建 Aria2 工作目录 %s 失败: %w", homeDir, err)
	}
	unitContent, err := sysops.RenderUnitTemplate(sysops.UnitTemplate{
		Description:         "Aria2 Offline Downloader (VPS Hub 1.37.0)",
		ConditionPathExists: m.aria2ConfigPath(),
		WorkingDirectory:    homeDir,
		Environment: []string{
			`"` + "HOME=" + homeDir + `"`,
		},
		ExecStart:      m.aria2Bin() + " --conf-path=" + m.aria2ConfigPath(),
		OOMScoreAdjust: sysops.OOMScoreHeavyJob,
		MemoryHigh:     "256M",
		MemoryMax:      "384M",
		Restart:        "on-failure",
		LimitNOFILE:    32768,
	})
	if err != nil {
		return err
	}
	existing, readErr := os.ReadFile(m.aria2UnitPath())
	if readErr == nil && string(existing) == unitContent {
		return nil
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.aria2UnitPath(),
		Content: []byte(unitContent),
		Perm:    0o644,
	}); err != nil {
		return fmt.Errorf("更新 %s 失败: %w", m.aria2UnitPath(), err)
	}
	_ = m.daemonReload(ctx)
	return nil
}

// ControlAria2 启停/重启 aria2.service。
func (m *Manager) ControlAria2(ctx context.Context, action, actor, clientIP string) (sysops.UnitStatus, error) {
	act, err := sysops.ValidateControlAction(action)
	if err != nil {
		return sysops.UnitStatus{}, err
	}
	if err := m.controlUnit(ctx, m.aria2Unit(), act); err != nil {
		return sysops.UnitStatus{}, err
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "aria2_service_"+act, m.aria2Unit())
	}
	return m.queryUnit(ctx, m.aria2Unit()), nil
}

// RevealAria2Secret 返回 RPC 地址与密钥供用户核对或手工复制进 OpenList 后台。
func (m *Manager) RevealAria2Secret(ctx context.Context, actor, clientIP string) (RevealAria2SecretResult, error) {
	cfg := m.loadAria2Config(ctx)
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "aria2_reveal_secret", "管理员查看 Aria2 RPC 密钥（供 OpenList 对接）")
	}
	return RevealAria2SecretResult{
		RPCURI:    fmt.Sprintf("http://127.0.0.1:%d/jsonrpc", cfg.RPCPort),
		RPCSecret: cfg.RPCSecret,
	}, nil
}

// HasActiveDownloads 只读探测本机 Aria2 是否存在活跃下载任务（供 M5 网站保活与重任务错峰互斥锁联动）。
// 若 Aria2 未安装、未配置密钥、未运行或连接超时，视为当前无活跃下载，绝不误拦保活任务。
func (m *Manager) HasActiveDownloads(ctx context.Context) (bool, string) {
	if m == nil {
		return false, ""
	}
	cfg := m.loadAria2Config(ctx)
	if strings.TrimSpace(cfg.RPCSecret) == "" {
		return false, ""
	}
	rpcURL := fmt.Sprintf("http://127.0.0.1:%d/jsonrpc", cfg.RPCPort)
	if strings.TrimSpace(m.Aria2RPCURL) != "" {
		rpcURL = strings.TrimSpace(m.Aria2RPCURL)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "vpshub-busy",
		"method":  "aria2.getGlobalStat",
		"params":  []string{"token:" + cfg.RPCSecret},
	})
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, rpcURL, bytes.NewReader(reqBody))
	if err != nil {
		return false, ""
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.openListClient().Do(req)
	if err != nil {
		return false, ""
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var rpcResp struct {
		Result struct {
			NumActive string `json:"numActive"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpcResp); err != nil || rpcResp.Error != nil {
		return false, ""
	}
	active := strings.TrimSpace(rpcResp.Result.NumActive)
	if active != "" && active != "0" {
		return true, fmt.Sprintf("%s 个活跃下载任务", active)
	}
	return false, ""
}

// TestAria2RPC 调用 aria2.getVersion 检测本机 JSON-RPC 连通性。
// 确认策略：磁盘空间低于阈值时允许执行以方便排障与换目录，但附带醒目低空间警告。
func (m *Manager) TestAria2RPC(ctx context.Context) Aria2RPCTestResult {
	cfg := m.loadAria2Config(ctx)
	disk := m.probeDiskSpace(cfg.DownloadDir, cfg.MinFreeGB)
	res := Aria2RPCTestResult{
		DiskLow: disk.DiskLow,
	}
	if disk.DiskLow {
		res.DiskWarning = disk.Message
	}
	if cfg.RPCSecret == "" {
		res.Message = "尚未生成 RPC 密钥，请先点击「保存并应用 Aria2 配置」"
		return res
	}
	rpcURL := fmt.Sprintf("http://127.0.0.1:%d/jsonrpc", cfg.RPCPort)
	if strings.TrimSpace(m.Aria2RPCURL) != "" {
		rpcURL = strings.TrimSpace(m.Aria2RPCURL)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "vpshub",
		"method":  "aria2.getVersion",
		"params":  []string{"token:" + cfg.RPCSecret},
	})
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, rpcURL, bytes.NewReader(reqBody))
	if err != nil {
		res.Message = "构造 Aria2 RPC 请求失败：" + err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.openListClient().Do(req)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			res.Message = fmt.Sprintf("无法连接 Aria2 RPC（%s）：请确认 aria2.service 已启动且端口一致", rpcURL)
		} else {
			res.Message = "连接 Aria2 RPC 失败：" + err.Error()
		}
		return res
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var rpcResp struct {
		Result struct {
			Version         string   `json:"version"`
			EnabledFeatures []string `json:"enabledFeatures"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		res.Message = fmt.Sprintf("Aria2 RPC 返回非 JSON 响应（HTTP %d）", resp.StatusCode)
		return res
	}
	if rpcResp.Error != nil {
		lowMsg := strings.ToLower(rpcResp.Error.Message)
		if strings.Contains(lowMsg, "unauthorized") || rpcResp.Error.Code == 1 {
			res.Message = "Aria2 RPC 鉴权失败（Unauthorized）：密钥与运行中的 aria2.service 不一致，请重新保存并重启服务"
		} else {
			res.Message = fmt.Sprintf("Aria2 RPC 返回错误：%s（code=%d）", rpcResp.Error.Message, rpcResp.Error.Code)
		}
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Message = fmt.Sprintf("Aria2 RPC HTTP 状态异常：%d", resp.StatusCode)
		return res
	}
	res.OK = true
	res.Version = rpcResp.Result.Version
	res.EnabledFeatures = rpcResp.Result.EnabledFeatures
	res.Message = fmt.Sprintf("RPC 连通正常，Aria2 版本：%s", rpcResp.Result.Version)
	return res
}

// SyncAria2ToOpenList 同步 Aria2 URI 与密钥到 OpenList 后台「设置 → 其他 → 离线下载 Aria2」。
// 磁盘低于阈值时硬拦截并返回 DISK_LOW。
func (m *Manager) SyncAria2ToOpenList(ctx context.Context, req SyncAria2OpenListRequest) (Aria2View, error) {
	cfg := m.loadAria2Config(ctx)
	disk := m.probeDiskSpace(cfg.DownloadDir, cfg.MinFreeGB)
	if disk.DiskLow {
		return Aria2View{}, &DriveError{
			HTTPStatus: http.StatusBadRequest,
			Code:       ErrCodeDiskLow,
			Message:    disk.Message,
		}
	}
	if cfg.RPCSecret == "" {
		return Aria2View{}, errors.New("尚未生成 Aria2 RPC 密钥，请先保存 Aria2 配置")
	}
	adminUser := strings.TrimSpace(req.AdminUsername)
	adminPass := req.AdminPassword
	if adminUser == "" || adminPass == "" {
		return Aria2View{}, errors.New("请填写 OpenList 管理员用户名与密码（仅本次内存调用，绝不保存）")
	}
	rpcURI := fmt.Sprintf("http://127.0.0.1:%d/jsonrpc", cfg.RPCPort)
	if err := m.syncAria2SettingsToOpenList(ctx, adminUser, adminPass, rpcURI, cfg.RPCSecret); err != nil {
		return Aria2View{}, err
	}
	cfg.OpenListSyncedAt = time.Now().UTC().Format(time.RFC3339)
	_ = m.persistAria2Config(ctx, cfg)
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, req.Actor, req.ClientIP, "drive", "aria2_sync_openlist", fmt.Sprintf("uri=%s", rpcURI))
	}
	return m.buildAria2View(ctx, cfg), nil
}

// UpdateAria2Trackers 按首选源（或用户明确确认后的临时备选源）拉取 aria2-trackers.md 与 lists-sha256.txt，
// 强制校验 SHA-256，原子写入 aria2.conf 并重启；失败绝不静默切源，重启失败自动回滚。
func (m *Manager) UpdateAria2Trackers(ctx context.Context, sourceOverride, actor, clientIP string) (Aria2View, error) {
	if m.Downloader == nil {
		return Aria2View{}, errors.New("未初始化清单下载器")
	}
	src := strings.TrimSpace(sourceOverride)
	if src == "" && m.Store != nil {
		if s, err := m.Store.LoadSettings(ctx); err == nil && s.PreferredSource != "" {
			src = s.PreferredSource
		}
	}
	if src == "" {
		src = "alwaysdata"
	}

	shaRaw, err := m.Downloader.FetchListFile(ctx, src, Aria2SHA256ListFile)
	if err != nil {
		return Aria2View{}, wrapDriveSourceError(err)
	}
	expectedSHA, err := routing.ParseSHA256FromListsFile(string(shaRaw), Aria2TrackerListFile)
	if err != nil {
		return Aria2View{}, err
	}
	listRaw, err := m.Downloader.FetchListFile(ctx, src, Aria2TrackerListFile)
	if err != nil {
		return Aria2View{}, wrapDriveSourceError(err)
	}
	actualSHA, err := routing.VerifySHA256(listRaw, expectedSHA)
	if err != nil {
		return Aria2View{}, err
	}

	trackers, err := ParseAria2TrackersMarkdown(string(listRaw))
	if err != nil {
		return Aria2View{}, err
	}

	cfg := m.loadAria2Config(ctx)
	prevCfg := cfg
	prevConfBytes, prevConfErr := os.ReadFile(m.aria2ConfigPath())

	if cfg.RPCSecret == "" {
		pw, err := randomAlphanumeric(28)
		if err != nil {
			return Aria2View{}, fmt.Errorf("生成 RPC 密钥失败: %w", err)
		}
		cfg.RPCSecret = pw
	}
	cfg.BTTrackers = trackers
	cfg.TrackerSource = src
	cfg.TrackerSHA256 = actualSHA
	cfg.TrackerUpdatedAt = time.Now().UTC().Format(time.RFC3339)

	confText, err := RenderAria2Conf(cfg, m.aria2SessionPath())
	if err != nil {
		return Aria2View{}, err
	}
	if err := ensureEmptyFile(m.aria2SessionPath(), 0o600); err != nil {
		return Aria2View{}, fmt.Errorf("预创建 aria2.session 失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.aria2ConfigPath(),
		Content: []byte(confText),
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			b, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			return ValidateAria2Conf(string(b))
		},
	}); err != nil {
		return Aria2View{}, err
	}

	if fileExists(m.aria2Bin()) {
		st := m.queryUnit(ctx, m.aria2Unit())
		if st.IsRunning() {
			if err := m.controlUnit(ctx, m.aria2Unit(), "restart"); err != nil {
				// 自动回滚旧 aria2.conf 与旧配置
				if prevConfErr == nil {
					_ = atomic.AtomicWriteAndReload(atomic.WriteOptions{
						Path:    m.aria2ConfigPath(),
						Content: prevConfBytes,
						Perm:    0o600,
					})
				}
				_ = m.persistAria2Config(ctx, prevCfg)
				return Aria2View{}, &DriveError{
					HTTPStatus: http.StatusInternalServerError,
					Code:       "TRACKER_RELOAD_FAILED",
					Message:    fmt.Sprintf("已写入新 Tracker 但重启 %s 失败，已自动回滚原配置：%v", m.aria2Unit(), err),
					RolledBack: true,
				}
			}
		}
	}

	if err := m.persistAria2Config(ctx, cfg); err != nil {
		return Aria2View{}, err
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "aria2_update_trackers",
			fmt.Sprintf("source=%s count=%d sha256=%s", src, len(trackers), actualSHA[:12]))
	}
	return m.buildAria2View(ctx, cfg), nil
}

// ParseAria2TrackersMarkdown 解析 <!-- TRACKERS:START --> ... <!-- TRACKERS:END --> 中的合法 Tracker 地址并去重。
func ParseAria2TrackersMarkdown(md string) ([]string, error) {
	const startMark = "<!-- TRACKERS:START -->"
	const endMark = "<!-- TRACKERS:END -->"
	sIdx := strings.Index(md, startMark)
	eIdx := strings.Index(md, endMark)
	body := md
	if sIdx >= 0 && eIdx > sIdx {
		body = md[sIdx+len(startMark) : eIdx]
	}

	seen := make(map[string]struct{})
	result := make([]string, 0)
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "```") || strings.HasPrefix(line, ">") {
			continue
		}
		if strings.ContainsAny(line, " \t,") {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Host == "" {
			continue
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "udp", "ws", "wss":
		default:
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		result = append(result, line)
	}
	if len(result) == 0 {
		return nil, errors.New("未从 aria2-trackers.md 解析出任何有效 Tracker 地址")
	}
	return result, nil
}

func wrapDriveSourceError(err error) error {
	var se *verify.SourceError
	if errors.As(err, &se) {
		return &DriveError{
			HTTPStatus:        http.StatusBadGateway,
			Code:              ErrCodeSourceUnreachable,
			Message:           se.Error(),
			FailedSource:      se.Source,
			SuggestedFallback: se.SuggestedFallback,
		}
	}
	return err
}

func ensureEmptyFile(path string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	return f.Close()
}

func parseExistingAria2Conf(path string) (secret string, trackers []string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "rpc-secret":
			if secret == "" && val != "" {
				secret = val
			}
		case "bt-tracker":
			if val != "" {
				for _, it := range strings.Split(val, ",") {
					item := strings.TrimSpace(it)
					if item != "" {
						trackers = append(trackers, item)
					}
				}
			}
		}
	}
	return secret, trackers
}
