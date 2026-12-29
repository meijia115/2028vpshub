package drive

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/sysops"
	"github.com/meijia115/2028vpshub/internal/core/verify"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/sites"
)

const (
	SettingTeldriveConfig = "drive.teldrive.config_json"

	DefaultTeldriveBin      = "/usr/local/bin/teldrive"
	DefaultTeldriveConfig   = "/etc/teldrive/config.toml"
	DefaultTeldriveHomeDir  = "/var/lib/teldrive"
	DefaultTeldriveUnit     = "teldrive.service"
	DefaultTeldriveUnitPath = "/etc/systemd/system/teldrive.service"
	DefaultTeldriveAddr     = "127.0.0.1:8080"
	DefaultTeldriveSchema   = "teldrive"
	DefaultTGAppID          = 2496
	DefaultTGAppHash        = "8da85b0d5bfe62527e5b244c209159c3"

	DefaultPGLocalBin = "/usr/bin/psql"
	DefaultPGUnit     = "postgresql.service"

	DBModeExternal = "external"
	DBModeLocal    = "local"
)

var (
	schemaNameRe  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
	pgUserCleanRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	durationRe    = regexp.MustCompile(`^\d+(ms|s|m|h)$`)
	memSizeRe     = regexp.MustCompile(`^\d+(KB|MB|GB|KiB|MiB|GiB)$`)
	alnumChars    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// TeldriveConfig 保存 Teldrive 2.0.17 完整结构化配置（持久化于 settings 表）。
type TeldriveConfig struct {
	DBMode                 string   `json:"db_mode"`
	DBURL                  string   `json:"db_url"`
	DBSchema               string   `json:"db_schema"`
	DBMaxConnections       int      `json:"db_max_connections"`
	DBMinConnections       int      `json:"db_min_connections"`
	AutoMigrateLegacy      bool     `json:"auto_migrate_legacy"`
	HTTPAddress            string   `json:"http_address"`
	TrustedProxies         []string `json:"trusted_proxies"`
	TGAppID                int64    `json:"tg_app_id"`
	TGAppHash              string   `json:"tg_app_hash"`
	TGRateLimit            bool     `json:"tg_rate_limit"`
	TGRateInterval         string   `json:"tg_rate_interval"`
	TGRateBurst            int      `json:"tg_rate_burst"`
	TGUploadThreads        int      `json:"tg_upload_threads"`
	TGDownloadBots         int      `json:"tg_download_bots"`
	TGDownloadClientPool   bool     `json:"tg_download_client_pool"`
	TGDownloadReadBuffers  int      `json:"tg_download_read_buffers"`
	TGDownloadReadParallel int      `json:"tg_download_read_parallel"`
	TGRandomizePartNames   bool     `json:"tg_randomize_part_names"`
	TGAutoChannelCreate    bool     `json:"tg_auto_channel_create"`
	TGChannelPartLimit     int      `json:"tg_channel_part_limit"`
	TGChannelNamePrefix    string   `json:"tg_channel_name_prefix"`
	SigningKey             string   `json:"signing_key"`
	DataKey                string   `json:"data_key"`
	SecurityIssuer         string   `json:"security_issuer"`
	AllowedUsers           []string `json:"allowed_users"`
	AccessTokenTTL         string   `json:"access_token_ttl"`
	RefreshTokenTTL        string   `json:"refresh_token_ttl"`
	LoginFlowTTL           string   `json:"login_flow_ttl"`
	UploadSessionTTL       string   `json:"upload_session_ttl"`
	UploadHashingEnabled   bool     `json:"upload_hashing_enabled"`
	CacheMemorySize        string   `json:"cache_memory_size"`
	LogLevel               string   `json:"log_level"`
	LogFormat              string   `json:"log_format"`
	BoundDomain            string   `json:"bound_domain,omitempty"`
}

// TeldriveView 返回给前端的脱敏 Teldrive 状态视图。
type TeldriveView struct {
	Installed              bool                    `json:"installed"`
	BinaryPath             string                  `json:"binary_path"`
	ConfigPath             string                  `json:"config_path"`
	ConfigExists           bool                    `json:"config_exists"`
	ConfigPerm             string                  `json:"config_perm,omitempty"`
	ServiceStatus          string                  `json:"service_status"`
	ServiceActive          bool                    `json:"service_active"`
	Healthy                bool                    `json:"healthy"`
	HealthMessage          string                  `json:"health_message"`
	DBMode                 string                  `json:"db_mode"`
	HasDBURL               bool                    `json:"has_db_url"`
	MaskedDBURL            string                  `json:"masked_db_url"`
	DBSchema               string                  `json:"db_schema"`
	DBMaxConnections       int                     `json:"db_max_connections"`
	DBMinConnections       int                     `json:"db_min_connections"`
	AutoMigrateLegacy      bool                    `json:"auto_migrate_legacy"`
	HTTPAddress            string                  `json:"http_address"`
	TrustedProxies         []string                `json:"trusted_proxies"`
	TGAppID                int64                   `json:"tg_app_id"`
	TGAppHash              string                  `json:"tg_app_hash"`
	UsingDefaultTG         bool                    `json:"using_default_tg"`
	TGRateLimit            bool                    `json:"tg_rate_limit"`
	TGRateInterval         string                  `json:"tg_rate_interval"`
	TGRateBurst            int                     `json:"tg_rate_burst"`
	TGUploadThreads        int                     `json:"tg_upload_threads"`
	TGDownloadBots         int                     `json:"tg_download_bots"`
	TGDownloadClientPool   bool                    `json:"tg_download_client_pool"`
	TGDownloadReadBuffers  int                     `json:"tg_download_read_buffers"`
	TGDownloadReadParallel int                     `json:"tg_download_read_parallel"`
	TGRandomizePartNames   bool                    `json:"tg_randomize_part_names"`
	TGAutoChannelCreate    bool                    `json:"tg_auto_channel_create"`
	TGChannelPartLimit     int                     `json:"tg_channel_part_limit"`
	TGChannelNamePrefix    string                  `json:"tg_channel_name_prefix"`
	HasSigningKey          bool                    `json:"has_signing_key"`
	HasDataKey             bool                    `json:"has_data_key"`
	MaskedSigningKey       string                  `json:"masked_signing_key"`
	MaskedDataKey          string                  `json:"masked_data_key"`
	SecurityIssuer         string                  `json:"security_issuer"`
	AllowedUsers           []string                `json:"allowed_users"`
	AccessTokenTTL         string                  `json:"access_token_ttl"`
	RefreshTokenTTL        string                  `json:"refresh_token_ttl"`
	LoginFlowTTL           string                  `json:"login_flow_ttl"`
	UploadSessionTTL       string                  `json:"upload_session_ttl"`
	UploadHashingEnabled   bool                    `json:"upload_hashing_enabled"`
	CacheMemorySize        string                  `json:"cache_memory_size"`
	LogLevel               string                  `json:"log_level"`
	LogFormat              string                  `json:"log_format"`
	BoundDomain            string                  `json:"bound_domain"`
	PGInstalled            bool                    `json:"pg_installed"`
	PGServiceActive        bool                    `json:"pg_service_active"`
	PGServiceStatus        string                  `json:"pg_service_status"`
	PGPrecheck             appstore.PrecheckResult `json:"pg_precheck"`
}

// SaveTeldriveRequest 描述前端保存 Teldrive 2.0.17 配置的请求体。
type SaveTeldriveRequest struct {
	DBMode                 string   `json:"db_mode"`
	DBURL                  string   `json:"db_url"`
	DBSchema               string   `json:"db_schema"`
	DBMaxConnections       int      `json:"db_max_connections"`
	DBMinConnections       int      `json:"db_min_connections"`
	AutoMigrateLegacy      *bool    `json:"auto_migrate_legacy"`
	HTTPAddress            string   `json:"http_address"`
	TrustedProxies         []string `json:"trusted_proxies"`
	TGAppID                int64    `json:"tg_app_id"`
	TGAppHash              string   `json:"tg_app_hash"`
	TGRateLimit            *bool    `json:"tg_rate_limit"`
	TGRateInterval         string   `json:"tg_rate_interval"`
	TGRateBurst            int      `json:"tg_rate_burst"`
	TGUploadThreads        int      `json:"tg_upload_threads"`
	TGDownloadBots         int      `json:"tg_download_bots"`
	TGDownloadClientPool   *bool    `json:"tg_download_client_pool"`
	TGDownloadReadBuffers  int      `json:"tg_download_read_buffers"`
	TGDownloadReadParallel int      `json:"tg_download_read_parallel"`
	TGRandomizePartNames   *bool    `json:"tg_randomize_part_names"`
	TGAutoChannelCreate    *bool    `json:"tg_auto_channel_create"`
	TGChannelPartLimit     int      `json:"tg_channel_part_limit"`
	TGChannelNamePrefix    string   `json:"tg_channel_name_prefix"`
	SecurityIssuer         string   `json:"security_issuer"`
	SigningKey             string   `json:"signing_key"` // 可选：手动导入已有 signing-key（留空则保留原值或首次自动生成）
	DataKey                string   `json:"data_key"`    // 可选：手动导入已有 data-key（留空则保留原值或首次自动生成）
	AllowedUsers           []string `json:"allowed_users"`
	AccessTokenTTL         string   `json:"access_token_ttl"`
	RefreshTokenTTL        string   `json:"refresh_token_ttl"`
	LoginFlowTTL           string   `json:"login_flow_ttl"`
	UploadSessionTTL       string   `json:"upload_session_ttl"`
	UploadHashingEnabled   *bool    `json:"upload_hashing_enabled"`
	CacheMemorySize        string   `json:"cache_memory_size"`
	LogLevel               string   `json:"log_level"`
	LogFormat              string   `json:"log_format"`
	RotateKeys             bool     `json:"rotate_keys"`
	ConfirmRotateKeys      bool     `json:"confirm_rotate_keys"`
	StartService           *bool    `json:"start_service"`
	Actor                  string   `json:"-"`
	ClientIP               string   `json:"-"`
}

// DBTestResult 描述 PostgreSQL 连通性测试结果。
type DBTestResult struct {
	OK           bool   `json:"ok"`
	ServerVer    string `json:"server_version,omitempty"`
	Schema       string `json:"schema"`
	SchemaExists bool   `json:"schema_exists"`
	CanCreate    bool   `json:"can_create"`
	LatencyMS    int64  `json:"latency_ms"`
	Message      string `json:"message"`
}

// StatusSnapshot 为前端四步向导提供 M4.1 + M4.2 全量初始化状态。
type StatusSnapshot struct {
	Host         appstore.HostFacts        `json:"host"`
	Teldrive     TeldriveView              `json:"teldrive"`
	Rclone       RcloneView                `json:"rclone"`
	WebDAV       WebDAVView                `json:"webdav"`
	OpenList     OpenListView              `json:"openlist"`
	Aria2        Aria2View                 `json:"aria2"`
	Certificates []store.CertificateRecord `json:"certificates"`
	BoundSites   []store.SiteRecord        `json:"bound_sites"`
}

// Manager 封装 M4.1（Teldrive 2.0.17 + 专版 Rclone v1.76.1 + 透明 WebDAV 桥接）与 M4.2（OpenList v4.2.10 + Aria2 1.37.0）核心能力。
type Manager struct {
	mu                 sync.Mutex
	Store              *store.Store
	Audit              *audit.Logger
	AppStore           *appstore.Service
	Sites              *sites.Manager
	Downloader         *verify.Downloader
	TeldriveBin        string
	TeldriveConfigPath string
	TeldriveHomeDir    string
	TeldriveUnitPath   string
	TeldriveUnit       string
	RcloneBin          string
	RcloneConfigPath   string
	RcloneHomeDir      string
	WebDAVEnvPath      string
	WebDAVHtpasswdPath string
	WebDAVUnitPath     string
	WebDAVUnit         string
	OpenListBin        string
	OpenListConfigPath string
	OpenListUnitPath   string
	OpenListUnit       string
	OpenListAPIURL     string
	Aria2Bin           string
	Aria2ConfigPath    string
	Aria2HomeDir       string
	Aria2SessionPath   string
	Aria2UnitPath      string
	Aria2Unit          string
	Aria2RPCURL        string
	PGLocalBin         string
	PGUnit             string
	HostProbe          appstore.HostProbe
	DiskFreeFn         func(path string) (freeBytes, totalBytes uint64, err error)
	SysRunner          sysops.Runner
	SQLRunner          func(ctx context.Context, sqlText string) ([]byte, error)
	DBTestFn           func(ctx context.Context, dsn, schema string) DBTestResult
	HTTPClient         *http.Client
	HealthTimeout      time.Duration
	ReloadUnitFn       func(ctx context.Context, unit, action string) error
}

// NewManager 创建默认网盘管理器。
func NewManager(st *store.Store, aud *audit.Logger, appSvc *appstore.Service, siteMgr *sites.Manager) *Manager {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Manager{
		Store:              st,
		Audit:              aud,
		AppStore:           appSvc,
		Sites:              siteMgr,
		TeldriveBin:        DefaultTeldriveBin,
		TeldriveConfigPath: DefaultTeldriveConfig,
		TeldriveUnitPath:   DefaultTeldriveUnitPath,
		TeldriveUnit:       DefaultTeldriveUnit,
		RcloneBin:          DefaultRcloneBin,
		RcloneConfigPath:   DefaultRcloneConfig,
		WebDAVEnvPath:      DefaultWebDAVEnvPath,
		WebDAVHtpasswdPath: DefaultWebDAVHtpasswd,
		WebDAVUnitPath:     DefaultWebDAVUnitPath,
		WebDAVUnit:         DefaultWebDAVUnit,
		PGLocalBin:         DefaultPGLocalBin,
		PGUnit:             DefaultPGUnit,
		HostProbe:          appstore.DetectHostFacts,
		HTTPClient:         &http.Client{Timeout: 3 * time.Second},
		HealthTimeout:      6 * time.Second,
	}
}

func (m *Manager) teldriveBin() string {
	if strings.TrimSpace(m.TeldriveBin) != "" {
		return m.TeldriveBin
	}
	return DefaultTeldriveBin
}

func (m *Manager) teldriveConfigPath() string {
	if strings.TrimSpace(m.TeldriveConfigPath) != "" {
		return m.TeldriveConfigPath
	}
	return DefaultTeldriveConfig
}

func (m *Manager) teldriveHomeDir() string {
	if strings.TrimSpace(m.TeldriveHomeDir) != "" {
		return m.TeldriveHomeDir
	}
	return DefaultTeldriveHomeDir
}

func (m *Manager) teldriveUnitPath() string {
	if strings.TrimSpace(m.TeldriveUnitPath) != "" {
		return m.TeldriveUnitPath
	}
	return DefaultTeldriveUnitPath
}

func (m *Manager) teldriveUnit() string {
	if strings.TrimSpace(m.TeldriveUnit) != "" {
		return m.TeldriveUnit
	}
	return DefaultTeldriveUnit
}

func (m *Manager) pgLocalBin() string {
	if strings.TrimSpace(m.PGLocalBin) != "" {
		return m.PGLocalBin
	}
	return DefaultPGLocalBin
}

func (m *Manager) pgUnit() string {
	if strings.TrimSpace(m.PGUnit) != "" {
		return m.PGUnit
	}
	return DefaultPGUnit
}

func (m *Manager) hostFacts() appstore.HostFacts {
	if m.HostProbe != nil {
		return m.HostProbe()
	}
	return appstore.DetectHostFacts()
}

func (m *Manager) runSys(ctx context.Context, name string, args ...string) ([]byte, error) {
	if m.SysRunner != nil {
		return m.SysRunner(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (m *Manager) controlUnit(ctx context.Context, unit, action string) error {
	if m.ReloadUnitFn != nil {
		return m.ReloadUnitFn(ctx, unit, action)
	}
	return sysops.ControlUnitWithRunner(ctx, unit, action, m.SysRunner)
}

func (m *Manager) queryUnit(ctx context.Context, unit string) sysops.UnitStatus {
	st, err := sysops.QueryUnitStatusWithRunner(ctx, unit, m.SysRunner)
	if err != nil {
		if st.Unit == "" {
			st.Unit = unit
		}
		if st.ActiveState == "" {
			st.ActiveState = "unknown"
		}
	}
	return st
}

func (m *Manager) daemonReload(ctx context.Context) error {
	if m.SysRunner != nil {
		_, err := m.SysRunner(ctx, "systemctl", "daemon-reload")
		return err
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	_, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput()
	return err
}

func (m *Manager) enableUnit(ctx context.Context, unit string) {
	name, err := sysops.ValidateUnitName(unit)
	if err != nil {
		return
	}
	if m.SysRunner != nil {
		_, _ = m.SysRunner(ctx, "systemctl", "enable", name)
		return
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return
	}
	_, _ = exec.CommandContext(ctx, "systemctl", "enable", name).CombinedOutput()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func filePerm(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%04o", info.Mode().Perm())
}

// DefaultTeldriveConfigForHost 根据宿主机内存给出合理的默认 Teldrive 2.0.17 配置。
func DefaultTeldriveConfigForHost(facts appstore.HostFacts) TeldriveConfig {
	maxConn := 25
	if facts.MemTotalMB > 0 && facts.MemTotalMB <= 1152 {
		maxConn = 10
	}
	return TeldriveConfig{
		DBMode:                 DBModeExternal,
		DBSchema:               DefaultTeldriveSchema,
		DBMaxConnections:       maxConn,
		DBMinConnections:       2,
		AutoMigrateLegacy:      true,
		HTTPAddress:            DefaultTeldriveAddr,
		TrustedProxies:         []string{"127.0.0.1/32"},
		TGAppID:                DefaultTGAppID,
		TGAppHash:              DefaultTGAppHash,
		TGRateLimit:            true,
		TGRateInterval:         "50ms",
		TGRateBurst:            10,
		TGUploadThreads:        8,
		TGDownloadBots:         0,
		TGDownloadClientPool:   false,
		TGDownloadReadBuffers:  32,
		TGDownloadReadParallel: 4,
		TGRandomizePartNames:   true,
		TGAutoChannelCreate:    true,
		TGChannelPartLimit:     500000,
		TGChannelNamePrefix:    "teldrive",
		SecurityIssuer:         "teldrive-v2",
		AllowedUsers:           []string{},
		AccessTokenTTL:         "15m",
		RefreshTokenTTL:        "720h",
		LoginFlowTTL:           "10m",
		UploadSessionTTL:       "168h",
		UploadHashingEnabled:   true,
		CacheMemorySize:        "5MB",
		LogLevel:               "info",
		LogFormat:              "json",
	}
}

// Snapshot 返回 M4.1 完整页面状态（绝不泄露明文密钥或密码）。
func (m *Manager) Snapshot(ctx context.Context) (StatusSnapshot, error) {
	facts := m.hostFacts()
	tdCfg := m.loadTeldriveConfig(ctx, facts)
	rcCfg := m.loadRcloneConfig(ctx, facts)
	wdCfg := m.loadWebDAVConfig(ctx)

	var certsList []store.CertificateRecord
	var boundSites []store.SiteRecord
	if m.Store != nil {
		if c, err := m.Store.ListCertificates(ctx); err == nil {
			certsList = c
		}
		if s, err := m.Store.ListSites(ctx); err == nil {
			for _, item := range s {
				if item.Mode == sites.ModeProxy && item.ProxyTemplate == sites.ProxyTemplateTeldrive {
					boundSites = append(boundSites, item)
					if tdCfg.BoundDomain == "" {
						tdCfg.BoundDomain = item.Domain
					}
				}
			}
		}
	}

	tdInstalled := fileExists(m.teldriveBin())
	tdUnitSt := m.queryUnit(ctx, m.teldriveUnit())
	tdHealthy, tdHealthMsg := false, "尚未启动"
	if tdUnitSt.IsRunning() {
		tdHealthy, tdHealthMsg = m.probeHTTPHealth(ctx, tdCfg.HTTPAddress)
	} else if !tdInstalled {
		tdHealthMsg = "尚未安装 Teldrive 2.0.17"
	} else if !fileExists(m.teldriveConfigPath()) {
		tdHealthMsg = "尚未生成配置文件"
	}

	pgSpec, _ := appstore.LookupApp("postgresql")
	pgPre := appstore.EvaluatePrecheck(pgSpec, facts)
	pgInstalled := fileExists(m.pgLocalBin())
	pgUnitSt := m.queryUnit(ctx, m.pgUnit())

	tdView := TeldriveView{
		Installed:              tdInstalled,
		BinaryPath:             m.teldriveBin(),
		ConfigPath:             m.teldriveConfigPath(),
		ConfigExists:           fileExists(m.teldriveConfigPath()),
		ConfigPerm:             filePerm(m.teldriveConfigPath()),
		ServiceStatus:          unitStateLabel(tdUnitSt),
		ServiceActive:          tdUnitSt.IsRunning(),
		Healthy:                tdHealthy,
		HealthMessage:          tdHealthMsg,
		DBMode:                 tdCfg.DBMode,
		HasDBURL:               tdCfg.DBURL != "",
		MaskedDBURL:            MaskDSN(tdCfg.DBURL),
		DBSchema:               tdCfg.DBSchema,
		DBMaxConnections:       tdCfg.DBMaxConnections,
		DBMinConnections:       tdCfg.DBMinConnections,
		AutoMigrateLegacy:      tdCfg.AutoMigrateLegacy,
		HTTPAddress:            tdCfg.HTTPAddress,
		TrustedProxies:         tdCfg.TrustedProxies,
		TGAppID:                tdCfg.TGAppID,
		TGAppHash:              func() string {
			if tdCfg.TGAppID == DefaultTGAppID && tdCfg.TGAppHash == DefaultTGAppHash {
				return tdCfg.TGAppHash
			}
			return maskSecret(tdCfg.TGAppHash)
		}(),
		UsingDefaultTG:         tdCfg.TGAppID == DefaultTGAppID && tdCfg.TGAppHash == DefaultTGAppHash,
		TGRateLimit:            tdCfg.TGRateLimit,
		TGRateInterval:         tdCfg.TGRateInterval,
		TGRateBurst:            tdCfg.TGRateBurst,
		TGUploadThreads:        tdCfg.TGUploadThreads,
		TGDownloadBots:         tdCfg.TGDownloadBots,
		TGDownloadClientPool:   tdCfg.TGDownloadClientPool,
		TGDownloadReadBuffers:  tdCfg.TGDownloadReadBuffers,
		TGDownloadReadParallel: tdCfg.TGDownloadReadParallel,
		TGRandomizePartNames:   tdCfg.TGRandomizePartNames,
		TGAutoChannelCreate:    tdCfg.TGAutoChannelCreate,
		TGChannelPartLimit:     tdCfg.TGChannelPartLimit,
		TGChannelNamePrefix:    tdCfg.TGChannelNamePrefix,
		HasSigningKey:          tdCfg.SigningKey != "",
		HasDataKey:             tdCfg.DataKey != "",
		MaskedSigningKey:       maskSecret(tdCfg.SigningKey),
		MaskedDataKey:          maskSecret(tdCfg.DataKey),
		SecurityIssuer:         tdCfg.SecurityIssuer,
		AllowedUsers:           tdCfg.AllowedUsers,
		AccessTokenTTL:         tdCfg.AccessTokenTTL,
		RefreshTokenTTL:        tdCfg.RefreshTokenTTL,
		LoginFlowTTL:           tdCfg.LoginFlowTTL,
		UploadSessionTTL:       tdCfg.UploadSessionTTL,
		UploadHashingEnabled:   tdCfg.UploadHashingEnabled,
		CacheMemorySize:        tdCfg.CacheMemorySize,
		LogLevel:               tdCfg.LogLevel,
		LogFormat:              tdCfg.LogFormat,
		BoundDomain:            tdCfg.BoundDomain,
		PGInstalled:            pgInstalled,
		PGServiceActive:        pgUnitSt.IsRunning(),
		PGServiceStatus:        unitStateLabel(pgUnitSt),
		PGPrecheck:             pgPre,
	}

	olCfg := m.loadOpenListConfig(ctx)
	arCfg := m.loadAria2Config(ctx)

	return StatusSnapshot{
		Host:         facts,
		Teldrive:     tdView,
		Rclone:       m.buildRcloneView(facts, rcCfg),
		WebDAV:       m.buildWebDAVView(ctx, wdCfg),
		OpenList:     m.buildOpenListView(ctx, olCfg, wdCfg),
		Aria2:        m.buildAria2View(ctx, arCfg),
		Certificates: certsList,
		BoundSites:   boundSites,
	}, nil
}

func (m *Manager) loadTeldriveConfig(ctx context.Context, facts appstore.HostFacts) TeldriveConfig {
	cfg := DefaultTeldriveConfigForHost(facts)
	if m.Store != nil {
		if raw, ok, err := m.Store.GetSetting(ctx, SettingTeldriveConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
			var saved TeldriveConfig
			if json.Unmarshal([]byte(raw), &saved) == nil {
				mergeTeldriveDefaults(&cfg, saved)
			}
		}
	}
	// 兜底：若数据库暂无密钥但磁盘上已有 config.toml，则读回已有密钥避免覆盖丢失 data-key。
	if cfg.SigningKey == "" || cfg.DataKey == "" {
		sk, dk, dsn := parseExistingTeldriveKeys(m.teldriveConfigPath())
		if cfg.SigningKey == "" && sk != "" {
			cfg.SigningKey = sk
		}
		if cfg.DataKey == "" && dk != "" {
			cfg.DataKey = dk
		}
		if cfg.DBURL == "" && dsn != "" {
			cfg.DBURL = dsn
		}
	}
	return cfg
}

func mergeTeldriveDefaults(dst *TeldriveConfig, src TeldriveConfig) {
	if src.DBMode == DBModeLocal || src.DBMode == DBModeExternal {
		dst.DBMode = src.DBMode
	}
	if strings.TrimSpace(src.DBURL) != "" {
		dst.DBURL = strings.TrimSpace(src.DBURL)
	}
	if strings.TrimSpace(src.DBSchema) != "" {
		dst.DBSchema = strings.TrimSpace(src.DBSchema)
	}
	if src.DBMaxConnections > 0 {
		dst.DBMaxConnections = src.DBMaxConnections
	}
	if src.DBMinConnections > 0 {
		dst.DBMinConnections = src.DBMinConnections
	}
	dst.AutoMigrateLegacy = src.AutoMigrateLegacy
	if strings.TrimSpace(src.HTTPAddress) != "" {
		dst.HTTPAddress = strings.TrimSpace(src.HTTPAddress)
	}
	if len(src.TrustedProxies) > 0 {
		dst.TrustedProxies = src.TrustedProxies
	}
	if src.TGAppID > 0 {
		dst.TGAppID = src.TGAppID
	}
	if strings.TrimSpace(src.TGAppHash) != "" {
		dst.TGAppHash = strings.TrimSpace(src.TGAppHash)
	}
	dst.TGRateLimit = src.TGRateLimit
	if strings.TrimSpace(src.TGRateInterval) != "" {
		dst.TGRateInterval = strings.TrimSpace(src.TGRateInterval)
	}
	if src.TGRateBurst > 0 {
		dst.TGRateBurst = src.TGRateBurst
	}
	if src.TGUploadThreads > 0 {
		dst.TGUploadThreads = src.TGUploadThreads
	}
	if src.TGDownloadBots >= 0 {
		dst.TGDownloadBots = src.TGDownloadBots
	}
	dst.TGDownloadClientPool = src.TGDownloadClientPool
	if src.TGDownloadReadBuffers > 0 {
		dst.TGDownloadReadBuffers = src.TGDownloadReadBuffers
	}
	if src.TGDownloadReadParallel > 0 {
		dst.TGDownloadReadParallel = src.TGDownloadReadParallel
	}
	dst.TGRandomizePartNames = src.TGRandomizePartNames
	dst.TGAutoChannelCreate = src.TGAutoChannelCreate
	if src.TGChannelPartLimit > 0 {
		dst.TGChannelPartLimit = src.TGChannelPartLimit
	}
	if strings.TrimSpace(src.TGChannelNamePrefix) != "" {
		dst.TGChannelNamePrefix = strings.TrimSpace(src.TGChannelNamePrefix)
	}
	if strings.TrimSpace(src.SigningKey) != "" {
		dst.SigningKey = strings.TrimSpace(src.SigningKey)
	}
	if strings.TrimSpace(src.DataKey) != "" {
		dst.DataKey = strings.TrimSpace(src.DataKey)
	}
	if strings.TrimSpace(src.SecurityIssuer) != "" {
		dst.SecurityIssuer = strings.TrimSpace(src.SecurityIssuer)
	}
	dst.AllowedUsers = NormalizeAllowedUsers(src.AllowedUsers)
	if strings.TrimSpace(src.AccessTokenTTL) != "" {
		dst.AccessTokenTTL = strings.TrimSpace(src.AccessTokenTTL)
	}
	if strings.TrimSpace(src.RefreshTokenTTL) != "" {
		dst.RefreshTokenTTL = strings.TrimSpace(src.RefreshTokenTTL)
	}
	if strings.TrimSpace(src.LoginFlowTTL) != "" {
		dst.LoginFlowTTL = strings.TrimSpace(src.LoginFlowTTL)
	}
	if strings.TrimSpace(src.UploadSessionTTL) != "" {
		dst.UploadSessionTTL = strings.TrimSpace(src.UploadSessionTTL)
	}
	dst.UploadHashingEnabled = src.UploadHashingEnabled
	if strings.TrimSpace(src.CacheMemorySize) != "" {
		dst.CacheMemorySize = strings.TrimSpace(src.CacheMemorySize)
	}
	if strings.TrimSpace(src.LogLevel) != "" {
		dst.LogLevel = strings.TrimSpace(src.LogLevel)
	}
	if strings.TrimSpace(src.LogFormat) != "" {
		dst.LogFormat = strings.TrimSpace(src.LogFormat)
	}
	if strings.TrimSpace(src.BoundDomain) != "" {
		dst.BoundDomain = strings.TrimSpace(src.BoundDomain)
	}
}

// NormalizeAllowedUsers 清洗 Telegram 允许用户名列表（去掉空白与前导 @，去重）。
func NormalizeAllowedUsers(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, item := range raw {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ';'
		}) {
			u := strings.TrimSpace(part)
			u = strings.TrimLeft(u, "@")
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			key := strings.ToLower(u)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, u)
		}
	}
	return out
}

// ValidatePostgresDSN 校验 PostgreSQL 连接串基础格式，并拦截本机文件读取/云元数据探测参数。
func ValidatePostgresDSN(raw string) (string, error) {
	dsn := strings.TrimSpace(raw)
	if dsn == "" {
		return "", errors.New("PostgreSQL 连接串不能为空")
	}
	if strings.ContainsAny(dsn, "\r\n\x00") {
		return "", errors.New("连接串包含非法换行或空字节")
	}
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return "", errors.New("连接串必须以 postgres:// 或 postgresql:// 开头")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("连接串格式不正确：%w", err)
	}
	h := strings.TrimSpace(u.Hostname())
	if h == "" {
		return "", errors.New("连接串缺少数据库主机地址")
	}
	if strings.HasPrefix(h, "/") {
		return "", errors.New("安全策略拦截：禁止使用 Unix Socket 文件路径作为数据库主机")
	}
	if ip, ierr := netip.ParseAddr(h); ierr == nil {
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || h == "100.100.100.200" {
			return "", fmt.Errorf("安全策略拦截：禁止连接链路本地或云元数据地址 %q", h)
		}
	}
	for k, vals := range u.Query() {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "sslkey", "sslcert", "sslrootcert", "sslpassword", "passfile", "service", "servicefile", "krbsrvname":
			return "", fmt.Errorf("安全策略拦截：禁止在连接串中使用本机凭据文件参数 %q", k)
		case "host":
			for _, v := range vals {
				if strings.HasPrefix(strings.TrimSpace(v), "/") {
					return "", errors.New("安全策略拦截：禁止使用 Unix Socket 路径连接数据库")
				}
			}
		}
	}
	return dsn, nil
}

// TestDB 使用纯 Go pgx/v5（QueryExecModeSimpleProtocol 兼容 Supabase Transaction Pooler / Neon）测试数据库连接。
func (m *Manager) TestDB(ctx context.Context, rawDSN, rawSchema string) DBTestResult {
	schema := strings.TrimSpace(rawSchema)
	if schema == "" {
		schema = DefaultTeldriveSchema
	}
	if !schemaNameRe.MatchString(schema) {
		return DBTestResult{OK: false, Schema: schema, Message: "Schema 名称只能包含字母、数字和下划线，且不能以数字开头"}
	}
	dsn, err := ValidatePostgresDSN(rawDSN)
	if err != nil {
		return DBTestResult{OK: false, Schema: schema, Message: err.Error()}
	}
	if m.DBTestFn != nil {
		return m.DBTestFn(ctx, dsn, schema)
	}

	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	pgCfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return DBTestResult{OK: false, Schema: schema, Message: TranslatePGError(err)}
	}
	// 关键真机兼容性：Supabase 6543 Transaction Pooler 与 Neon Pooler 下必须使用 SimpleProtocol，避免 prepared statement 报错。
	pgCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	pgCfg.ConnectTimeout = 8 * time.Second

	conn, err := pgx.ConnectConfig(cctx, pgCfg)
	if err != nil {
		return DBTestResult{
			OK:        false,
			Schema:    schema,
			LatencyMS: time.Since(start).Milliseconds(),
			Message:   TranslatePGError(err),
		}
	}
	defer conn.Close(context.Background())

	var ver string
	if err := conn.QueryRow(cctx, "SELECT version()").Scan(&ver); err != nil {
		return DBTestResult{
			OK:        false,
			Schema:    schema,
			LatencyMS: time.Since(start).Milliseconds(),
			Message:   "连接已建立，但查询版本失败：" + TranslatePGError(err),
		}
	}
	if len(ver) > 80 {
		ver = ver[:80] + "..."
	}

	var exists bool
	_ = conn.QueryRow(cctx, "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)", schema).Scan(&exists)
	var canCreate bool
	if exists {
		_ = conn.QueryRow(cctx, "SELECT has_schema_privilege(current_user, $1, 'CREATE')", schema).Scan(&canCreate)
	} else {
		_ = conn.QueryRow(cctx, "SELECT has_database_privilege(current_user, current_database(), 'CREATE')").Scan(&canCreate)
	}

	msg := fmt.Sprintf("连接成功（耗时 %d ms）", time.Since(start).Milliseconds())
	if exists && !canCreate {
		msg += fmt.Sprintf("，但当前账号对 schema %q 缺少 CREATE 权限，请检查授权。", schema)
	} else if !exists && !canCreate {
		msg += fmt.Sprintf("，但当前账号无法在数据库中自动创建 schema %q，请先在云库后台手动创建。", schema)
	} else {
		msg += fmt.Sprintf("，schema %q 可正常使用。", schema)
	}
	return DBTestResult{
		OK:           true,
		ServerVer:    ver,
		Schema:       schema,
		SchemaExists: exists,
		CanCreate:    canCreate,
		LatencyMS:    time.Since(start).Milliseconds(),
		Message:      msg,
	}
}

// TranslatePGError 将常见 PostgreSQL 报错翻译为非程序员易懂的中文排错提示。
func TranslatePGError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "password authentication failed"), strings.Contains(low, "28p01"):
		return "数据库用户名或密码错误，请重新复制连接串核对密码（若密码含特殊字符请做 URL 编码）。"
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝：请确认 PostgreSQL 服务已启动，或检查主机地址与端口（本机库默认为 127.0.0.1:5432）。"
	case strings.Contains(low, "no such host"), strings.Contains(low, "lookup "):
		return "无法解析数据库域名，请检查云库连接串中的主机名是否正确。"
	case strings.Contains(low, "timeout"), strings.Contains(low, "deadline exceeded"):
		return "连接数据库超时：请检查云库是否处于休眠/暂停状态，或 VPS 出站网络是否可达。"
	case strings.Contains(low, "ssl"), strings.Contains(low, "tls"):
		return "SSL/TLS 握手失败：外部云库通常需要 ?sslmode=require，本机库通常使用 ?sslmode=disable。"
	case strings.Contains(low, "does not exist") && strings.Contains(low, "database"):
		return "目标数据库不存在，请检查连接串末尾的数据库名。"
	case strings.Contains(low, "cannot parse"):
		return "连接串格式无法解析，请确认是完整的 postgres:// 或 postgresql:// 地址。"
	default:
		return "数据库连接失败：" + msg
	}
}

// RenderTeldriveTOML 严格按 Teldrive 2.0.17 官方 config.toml 结构生成配置（不含任何 1.x 废弃段）。
func RenderTeldriveTOML(cfg TeldriveConfig) (string, error) {
	if _, err := ValidatePostgresDSN(cfg.DBURL); err != nil {
		return "", err
	}
	if !schemaNameRe.MatchString(cfg.DBSchema) {
		return "", fmt.Errorf("数据库 schema %q 不合法", cfg.DBSchema)
	}
	if len(cfg.SigningKey) < 32 {
		return "", errors.New("[security] signing-key 长度必须至少 32 位")
	}
	if _, err := ValidateTeldriveDataKey(cfg.DataKey); err != nil {
		return "", fmt.Errorf("[security] %w", err)
	}
	if _, _, err := net.SplitHostPort(cfg.HTTPAddress); err != nil {
		return "", fmt.Errorf("[http] address %q 格式不正确（示例 127.0.0.1:8080）", cfg.HTTPAddress)
	}
	if cfg.TGAppID <= 0 || strings.TrimSpace(cfg.TGAppHash) == "" {
		return "", errors.New("[telegram] app-id 与 app-hash 不能为空")
	}
	proxies := cfg.TrustedProxies
	if len(proxies) == 0 {
		proxies = []string{"127.0.0.1/32"}
	}
	allowed := NormalizeAllowedUsers(cfg.AllowedUsers)

	var b strings.Builder
	b.WriteString("# 由 VPS Hub 生成 — 严格对齐 Teldrive 2.0.17 官方配置结构\n")
	b.WriteString("[http]\n")
	fmt.Fprintf(&b, "address = %s\n", tomlQuote(cfg.HTTPAddress))
	b.WriteString("read-header-timeout = \"10s\"\n")
	b.WriteString("read-timeout = \"1h\"\n")
	b.WriteString("write-timeout = \"1h\"\n")
	b.WriteString("idle-timeout = \"2m\"\n")
	b.WriteString("shutdown-timeout = \"10s\"\n")
	fmt.Fprintf(&b, "trusted-proxies = %s\n\n", tomlStringArray(proxies))

	b.WriteString("[database]\n")
	fmt.Fprintf(&b, "schema = %s\n", tomlQuote(cfg.DBSchema))
	fmt.Fprintf(&b, "url = %s\n", tomlQuote(cfg.DBURL))
	fmt.Fprintf(&b, "max-connections = %d\n", clampInt(cfg.DBMaxConnections, 2, 100, 10))
	fmt.Fprintf(&b, "min-connections = %d\n", clampInt(cfg.DBMinConnections, 1, 20, 2))
	fmt.Fprintf(&b, "auto-migrate-legacy = %t\n\n", cfg.AutoMigrateLegacy)

	b.WriteString("[telegram]\n")
	b.WriteString("backend = \"remote\"\n")
	fmt.Fprintf(&b, "app-id = %d\n", cfg.TGAppID)
	fmt.Fprintf(&b, "app-hash = %s\n", tomlQuote(cfg.TGAppHash))
	fmt.Fprintf(&b, "rate-limit = %t\n", cfg.TGRateLimit)
	fmt.Fprintf(&b, "rate-interval = %s\n", tomlQuote(defaultStr(cfg.TGRateInterval, "50ms")))
	fmt.Fprintf(&b, "rate-burst = %d\n", clampInt(cfg.TGRateBurst, 1, 100, 10))
	b.WriteString("ntp = false\n")
	fmt.Fprintf(&b, "upload-threads = %d\n", clampInt(cfg.TGUploadThreads, 1, 16, 8))
	fmt.Fprintf(&b, "download-bots = %d\n", clampInt(cfg.TGDownloadBots, 0, 20, 0))
	fmt.Fprintf(&b, "download-client-pool = %t\n", cfg.TGDownloadClientPool)
	fmt.Fprintf(&b, "download-read-buffers = %d\n", clampInt(cfg.TGDownloadReadBuffers, 4, 256, 32))
	fmt.Fprintf(&b, "download-read-parallel = %d\n", clampInt(cfg.TGDownloadReadParallel, 1, 16, 4))
	fmt.Fprintf(&b, "randomize-part-names = %t\n", cfg.TGRandomizePartNames)
	fmt.Fprintf(&b, "auto-channel-create = %t\n", cfg.TGAutoChannelCreate)
	fmt.Fprintf(&b, "channel-part-limit = %d\n", clampInt(cfg.TGChannelPartLimit, 1000, 1000000, 500000))
	fmt.Fprintf(&b, "channel-name-prefix = %s\n\n", tomlQuote(defaultStr(cfg.TGChannelNamePrefix, "teldrive")))

	b.WriteString("[encryption]\n")
	b.WriteString("active-key-version = 0\n")
	b.WriteString("keys = \"\"\n\n")

	b.WriteString("[security]\n")
	fmt.Fprintf(&b, "signing-key = %s\n", tomlQuote(cfg.SigningKey))
	fmt.Fprintf(&b, "data-key = %s\n", tomlQuote(cfg.DataKey))
	fmt.Fprintf(&b, "issuer = %s\n", tomlQuote(defaultStr(cfg.SecurityIssuer, "teldrive-v2")))
	fmt.Fprintf(&b, "allowed-users = %s\n", tomlStringArray(allowed))
	fmt.Fprintf(&b, "access-token-ttl = %s\n", tomlQuote(defaultStr(cfg.AccessTokenTTL, "15m")))
	fmt.Fprintf(&b, "refresh-token-ttl = %s\n", tomlQuote(defaultStr(cfg.RefreshTokenTTL, "720h")))
	fmt.Fprintf(&b, "login-flow-ttl = %s\n\n", tomlQuote(defaultStr(cfg.LoginFlowTTL, "10m")))

	b.WriteString("[uploads]\n")
	fmt.Fprintf(&b, "session-ttl = %s\n", tomlQuote(defaultStr(cfg.UploadSessionTTL, "168h")))
	fmt.Fprintf(&b, "hashing-enabled = %t\n\n", cfg.UploadHashingEnabled)

	b.WriteString("[cache.memory]\n")
	fmt.Fprintf(&b, "size = %s\n\n", tomlQuote(defaultStr(cfg.CacheMemorySize, "5MB")))

	b.WriteString("[logging]\n")
	fmt.Fprintf(&b, "log-level = %s\n", tomlQuote(defaultStr(cfg.LogLevel, "info")))
	fmt.Fprintf(&b, "log-format = %s\n", tomlQuote(defaultStr(cfg.LogFormat, "json")))
	return b.String(), nil
}

// ValidateTeldriveTOML 做基础结构与红线校验（严禁出现 1.x 废弃段）。
func ValidateTeldriveTOML(content string) error {
	sections := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			sec := strings.ToLower(strings.TrimSpace(t[1 : len(t)-1]))
			switch sec {
			case "db", "jwt", "tg", "server":
				return fmt.Errorf("检测到已废弃的 Teldrive 1.x 配置段 [%s]，已拦截写入", sec)
			}
			sections[sec] = true
		} else if strings.Contains(t, "session.db") {
			return errors.New("检测到已废弃的 Teldrive 1.x 字段 session.db，已拦截写入")
		}
	}
	for _, required := range []string{"http", "database", "telegram", "encryption", "security", "uploads", "cache.memory", "logging"} {
		if !sections[required] {
			return fmt.Errorf("缺少必需的配置段 [%s]", required)
		}
	}
	return nil
}

// SaveTeldrive 保存 Teldrive 2.0.17 配置（默认保留原有 signing-key / data-key）、原子落盘 0600 并重启检测健康状态。
func (m *Manager) SaveTeldrive(ctx context.Context, req SaveTeldriveRequest) (TeldriveView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	facts := m.hostFacts()
	cfg := m.loadTeldriveConfig(ctx, facts)

	if req.RotateKeys && !req.ConfirmRotateKeys {
		return TeldriveView{}, errors.New("轮换 security 密钥会导致旧数据库内加密的 Telegram 凭证无法解密，请先勾选二次确认")
	}

	// 数据库模式与连接串（留空则保留已保存的连接串）
	mode := strings.ToLower(strings.TrimSpace(req.DBMode))
	if mode == DBModeLocal || mode == DBModeExternal {
		cfg.DBMode = mode
	}
	if strings.TrimSpace(req.DBURL) != "" {
		dsn, err := ValidatePostgresDSN(req.DBURL)
		if err != nil {
			return TeldriveView{}, err
		}
		cfg.DBURL = dsn
	}
	if cfg.DBURL == "" {
		return TeldriveView{}, errors.New("请先填写 PostgreSQL 数据库连接串（或选择本机轻量 PostgreSQL 并执行一键初始化）")
	}
	if strings.TrimSpace(req.DBSchema) != "" {
		sc := strings.TrimSpace(req.DBSchema)
		if !schemaNameRe.MatchString(sc) {
			return TeldriveView{}, errors.New("Schema 名称只能包含字母、数字和下划线，且不能以数字开头")
		}
		cfg.DBSchema = sc
	}
	if req.DBMaxConnections > 0 {
		cfg.DBMaxConnections = clampInt(req.DBMaxConnections, 2, 100, cfg.DBMaxConnections)
	}
	if req.DBMinConnections > 0 {
		cfg.DBMinConnections = clampInt(req.DBMinConnections, 1, 20, cfg.DBMinConnections)
	}
	if cfg.DBMinConnections > cfg.DBMaxConnections {
		cfg.DBMinConnections = cfg.DBMaxConnections
	}
	if req.AutoMigrateLegacy != nil {
		cfg.AutoMigrateLegacy = *req.AutoMigrateLegacy
	}

	// HTTP 监听与反代信任（强制回环，避免无 HTTPS 暴露后端端口）
	if strings.TrimSpace(req.HTTPAddress) != "" {
		addr := strings.TrimSpace(req.HTTPAddress)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return TeldriveView{}, fmt.Errorf("监听地址 %q 格式错误（示例 127.0.0.1:8080）", addr)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return TeldriveView{}, errors.New("为防止明文暴露服务，Teldrive 仅允许监听本机回环地址（如 127.0.0.1:8080）")
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return TeldriveView{}, errors.New("监听端口必须在 1–65535 之间")
		}
		cfg.HTTPAddress = net.JoinHostPort(ip.String(), strconv.Itoa(p))
	}
	if len(req.TrustedProxies) > 0 {
		cleaned := make([]string, 0, len(req.TrustedProxies))
		for _, item := range req.TrustedProxies {
			t := strings.TrimSpace(item)
			if t == "" {
				continue
			}
			if strings.ContainsAny(t, "\r\n\x00\"\\") {
				return TeldriveView{}, fmt.Errorf("trusted_proxies 包含非法字符：%q", item)
			}
			if p, perr := netip.ParsePrefix(t); perr == nil {
				cleaned = append(cleaned, p.Masked().String())
			} else if a, aerr := netip.ParseAddr(t); aerr == nil {
				a = a.Unmap()
				cleaned = append(cleaned, netip.PrefixFrom(a, a.BitLen()).String())
			} else {
				return TeldriveView{}, fmt.Errorf("trusted_proxies 项 %q 不是合法的 IP 或 CIDR 网段", item)
			}
		}
		if len(cleaned) > 0 {
			cfg.TrustedProxies = cleaned
		}
	}

	// Telegram 凭证与高级参数
	if req.TGAppID > 0 {
		cfg.TGAppID = req.TGAppID
	}
	if h := strings.TrimSpace(req.TGAppHash); h != "" && h != maskSecret(cfg.TGAppHash) {
		cfg.TGAppHash = h
	}
	if req.TGRateLimit != nil {
		cfg.TGRateLimit = *req.TGRateLimit
	}
	if d := strings.TrimSpace(req.TGRateInterval); d != "" && durationRe.MatchString(d) {
		cfg.TGRateInterval = d
	}
	if req.TGRateBurst > 0 {
		cfg.TGRateBurst = clampInt(req.TGRateBurst, 1, 100, cfg.TGRateBurst)
	}
	if req.TGUploadThreads > 0 {
		cfg.TGUploadThreads = clampInt(req.TGUploadThreads, 1, 16, cfg.TGUploadThreads)
	}
	if req.TGDownloadBots >= 0 && req.TGDownloadBots <= 20 {
		cfg.TGDownloadBots = req.TGDownloadBots
	}
	if req.TGDownloadClientPool != nil {
		cfg.TGDownloadClientPool = *req.TGDownloadClientPool
	}
	if req.TGDownloadReadBuffers > 0 {
		cfg.TGDownloadReadBuffers = clampInt(req.TGDownloadReadBuffers, 4, 256, cfg.TGDownloadReadBuffers)
	}
	if req.TGDownloadReadParallel > 0 {
		cfg.TGDownloadReadParallel = clampInt(req.TGDownloadReadParallel, 1, 16, cfg.TGDownloadReadParallel)
	}
	if req.TGRandomizePartNames != nil {
		cfg.TGRandomizePartNames = *req.TGRandomizePartNames
	}
	if req.TGAutoChannelCreate != nil {
		cfg.TGAutoChannelCreate = *req.TGAutoChannelCreate
	}
	if req.TGChannelPartLimit > 0 {
		cfg.TGChannelPartLimit = clampInt(req.TGChannelPartLimit, 1000, 1000000, cfg.TGChannelPartLimit)
	}
	if strings.TrimSpace(req.TGChannelNamePrefix) != "" {
		cfg.TGChannelNamePrefix = strings.TrimSpace(req.TGChannelNamePrefix)
	}

	// [security] 密钥保护：支持手动导入已有密钥；留空默认保留旧值，仅缺失或明确二次确认轮换时生成
	customSK := strings.TrimSpace(req.SigningKey)
	customDK := strings.TrimSpace(req.DataKey)
	if customSK != "" {
		if len(customSK) < 32 {
			return TeldriveView{}, errors.New("自定义 signing-key 长度必须至少为 32 个字符")
		}
		cfg.SigningKey = customSK
	}
	if customDK != "" {
		validatedDK, err := ValidateTeldriveDataKey(customDK)
		if err != nil {
			return TeldriveView{}, fmt.Errorf("自定义 %w", err)
		}
		cfg.DataKey = validatedDK
	}
	if req.RotateKeys && req.ConfirmRotateKeys && customSK == "" && customDK == "" {
		cfg.SigningKey = ""
		cfg.DataKey = ""
	}
	if len(cfg.SigningKey) < 32 {
		sk, err := randomHex(32) // 64 位十六进制字符
		if err != nil {
			return TeldriveView{}, fmt.Errorf("生成 signing-key 失败: %w", err)
		}
		cfg.SigningKey = sk
	}
	if cfg.DataKey == "" {
		dk, err := GenerateTeldriveDataKey()
		if err != nil {
			return TeldriveView{}, fmt.Errorf("生成 data-key 失败: %w", err)
		}
		cfg.DataKey = dk
	}
	if strings.TrimSpace(req.SecurityIssuer) != "" {
		cfg.SecurityIssuer = strings.TrimSpace(req.SecurityIssuer)
	}
	if req.AllowedUsers != nil {
		cfg.AllowedUsers = NormalizeAllowedUsers(req.AllowedUsers)
	}
	if d := strings.TrimSpace(req.AccessTokenTTL); d != "" && durationRe.MatchString(d) {
		cfg.AccessTokenTTL = d
	}
	if d := strings.TrimSpace(req.RefreshTokenTTL); d != "" && durationRe.MatchString(d) {
		cfg.RefreshTokenTTL = d
	}
	if d := strings.TrimSpace(req.LoginFlowTTL); d != "" && durationRe.MatchString(d) {
		cfg.LoginFlowTTL = d
	}
	if d := strings.TrimSpace(req.UploadSessionTTL); d != "" && durationRe.MatchString(d) {
		cfg.UploadSessionTTL = d
	}
	if req.UploadHashingEnabled != nil {
		cfg.UploadHashingEnabled = *req.UploadHashingEnabled
	}
	if sz := strings.TrimSpace(req.CacheMemorySize); sz != "" && memSizeRe.MatchString(sz) {
		cfg.CacheMemorySize = sz
	}
	switch strings.ToLower(strings.TrimSpace(req.LogLevel)) {
	case "debug", "info", "warn", "error":
		cfg.LogLevel = strings.ToLower(strings.TrimSpace(req.LogLevel))
	}
	switch strings.ToLower(strings.TrimSpace(req.LogFormat)) {
	case "json", "text":
		cfg.LogFormat = strings.ToLower(strings.TrimSpace(req.LogFormat))
	}

	tomlText, err := RenderTeldriveTOML(cfg)
	if err != nil {
		return TeldriveView{}, err
	}
	if err := ValidateTeldriveTOML(tomlText); err != nil {
		return TeldriveView{}, err
	}

	cfgSnap := takeFileSnapshot(m.teldriveConfigPath())
	unitSnap := takeFileSnapshot(m.teldriveUnitPath())
	rollbackFiles := func() {
		restoreFileSnapshot(m.teldriveConfigPath(), cfgSnap)
		restoreFileSnapshot(m.teldriveUnitPath(), unitSnap)
		_ = m.daemonReload(ctx)
	}

	// 原子写入 /etc/teldrive/config.toml（0600 保护密钥与连接串）
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.teldriveConfigPath(),
		Content: []byte(tomlText),
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			b, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			return ValidateTeldriveTOML(string(b))
		},
	}); err != nil {
		return TeldriveView{}, err
	}

	// 确保 systemd 单元存在且参数与 appstore / 配置手册一致（--config /etc/teldrive/config.toml）
	if fileExists(m.teldriveBin()) {
		if err := m.ensureTeldriveUnit(ctx); err != nil {
			rollbackFiles()
			return TeldriveView{}, err
		}
	}

	startSvc := true
	if req.StartService != nil {
		startSvc = *req.StartService
	}
	if startSvc && fileExists(m.teldriveBin()) {
		m.enableUnit(ctx, m.teldriveUnit())
		if err := m.controlUnit(ctx, m.teldriveUnit(), "restart"); err != nil {
			rollbackFiles()
			return TeldriveView{}, fmt.Errorf("配置已回滚，重启 %s 失败：%w", m.teldriveUnit(), err)
		}
	}

	if err := m.persistTeldriveConfig(ctx, cfg); err != nil {
		rollbackFiles()
		return TeldriveView{}, err
	}

	if m.Audit != nil {
		detail := fmt.Sprintf("db_mode=%s schema=%s addr=%s rotated_keys=%t", cfg.DBMode, cfg.DBSchema, cfg.HTTPAddress, req.RotateKeys && req.ConfirmRotateKeys)
		_ = m.Audit.Log(ctx, req.Actor, req.ClientIP, "drive", "teldrive_save", detail)
	}

	snap, err := m.Snapshot(ctx)
	if err != nil {
		return TeldriveView{}, err
	}
	return snap.Teldrive, nil
}

// RenderTeldriveUnit 生成带 HOME / XDG_CACHE_HOME 与防空跑保护的 teldrive.service 单元内容。
func RenderTeldriveUnit(binPath, confPath, homeDir string) (string, error) {
	hd := strings.TrimSpace(homeDir)
	if hd == "" {
		hd = DefaultTeldriveHomeDir
	}
	cacheDir := filepath.Join(hd, ".cache")
	return sysops.RenderUnitTemplate(sysops.UnitTemplate{
		Description:         "Teldrive 2.0 (VPS Hub 2.0.17)",
		ConditionPathExists: confPath,
		WorkingDirectory:    hd,
		Environment: []string{
			`"` + "HOME=" + hd + `"`,
			`"` + "XDG_CACHE_HOME=" + cacheDir + `"`,
		},
		ExecStart:      binPath + " run --config " + confPath,
		OOMScoreAdjust: sysops.OOMScoreDrive,
		Restart:        "on-failure",
		LimitNOFILE:    65536,
	})
}

func (m *Manager) ensureTeldriveUnit(ctx context.Context) error {
	homeDir := m.teldriveHomeDir()
	cacheDir := filepath.Join(homeDir, ".cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return fmt.Errorf("创建 Teldrive 工作目录 %s 失败: %w", cacheDir, err)
	}
	unitContent, err := RenderTeldriveUnit(m.teldriveBin(), m.teldriveConfigPath(), homeDir)
	if err != nil {
		return err
	}
	existing, readErr := os.ReadFile(m.teldriveUnitPath())
	if readErr == nil && string(existing) == unitContent {
		return nil
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.teldriveUnitPath(),
		Content: []byte(unitContent),
		Perm:    0o644,
	}); err != nil {
		return fmt.Errorf("更新 %s 失败: %w", m.teldriveUnitPath(), err)
	}
	_ = m.daemonReload(ctx)
	return nil
}

func (m *Manager) persistTeldriveConfig(ctx context.Context, cfg TeldriveConfig) error {
	if m.Store == nil {
		return nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(ctx, SettingTeldriveConfig, string(b))
}

// RevealTeldriveSecrets 在二次确认后返回密钥与连接串（供离线备份核对，写审计日志）。
func (m *Manager) RevealTeldriveSecrets(ctx context.Context, actor, clientIP string) (map[string]string, error) {
	cfg := m.loadTeldriveConfig(ctx, m.hostFacts())
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "teldrive_reveal_keys", "管理员查看 Teldrive security 密钥与连接串")
	}
	return map[string]string{
		"signing_key": cfg.SigningKey,
		"data_key":    cfg.DataKey,
		"db_url":      cfg.DBURL,
	}, nil
}

// InitLocalPG 幂等初始化本机 PostgreSQL（创建 teldrive 用户、数据库与 schema），并返回可用连接串。
func (m *Manager) InitLocalPG(ctx context.Context, schema, actor, clientIP string) (string, DBTestResult, error) {
	if !fileExists(m.pgLocalBin()) {
		return "", DBTestResult{}, errors.New("未检测到本机 PostgreSQL，请先点击「一键安装本机 PostgreSQL」")
	}
	sc := strings.TrimSpace(schema)
	if sc == "" {
		sc = DefaultTeldriveSchema
	}
	if !schemaNameRe.MatchString(sc) {
		return "", DBTestResult{}, errors.New("Schema 名称只能包含字母、数字和下划线，且不能以数字开头")
	}

	// 确保 postgresql.service 正在运行
	st := m.queryUnit(ctx, m.pgUnit())
	if !st.IsRunning() {
		_ = m.controlUnit(ctx, m.pgUnit(), "start")
	}

	pw, err := randomAlphanumeric(24)
	if err != nil {
		return "", DBTestResult{}, fmt.Errorf("生成本机数据库密码失败: %w", err)
	}
	// 通过 stdin 执行 SQL，避免密码出现在进程命令行参数中。
	sqlScript := fmt.Sprintf(`DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'teldrive') THEN
    CREATE ROLE teldrive WITH LOGIN PASSWORD '%s';
  ELSE
    ALTER ROLE teldrive WITH LOGIN PASSWORD '%s';
  END IF;
END
$$;
SELECT 'CREATE DATABASE teldrive OWNER teldrive'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'teldrive')\gexec
\connect teldrive
CREATE SCHEMA IF NOT EXISTS "%s" AUTHORIZATION teldrive;
GRANT ALL PRIVILEGES ON DATABASE teldrive TO teldrive;
GRANT ALL PRIVILEGES ON SCHEMA "%s" TO teldrive;
`, pw, pw, sc, sc)

	if m.SQLRunner != nil {
		if out, err := m.SQLRunner(ctx, sqlScript); err != nil {
			return "", DBTestResult{}, fmt.Errorf("初始化本机 PostgreSQL 失败：%w (%s)", err, strings.TrimSpace(string(out)))
		}
	} else {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, "su", "-", "postgres", "-c", "psql -v ON_ERROR_STOP=1")
		cmd.Stdin = strings.NewReader(sqlScript)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return "", DBTestResult{}, fmt.Errorf("初始化本机 PostgreSQL 失败：%w (%s)", err, strings.TrimSpace(out.String()))
		}
	}

	dsn := fmt.Sprintf("postgres://teldrive:%s@127.0.0.1:5432/teldrive?sslmode=disable", pw)
	res := m.TestDB(ctx, dsn, sc)

	// 同步保存本机连接串到本地配置状态，但仍由用户在表单核对保存后再启动 Teldrive。
	cfg := m.loadTeldriveConfig(ctx, m.hostFacts())
	cfg.DBMode = DBModeLocal
	cfg.DBURL = dsn
	cfg.DBSchema = sc
	_ = m.persistTeldriveConfig(ctx, cfg)

	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "teldrive_init_local_pg", "已初始化本机 PostgreSQL（角色/库=teldrive，schema="+sc+"）")
	}
	return dsn, res, nil
}

// BindTeldriveDomain 复用现有网站管理的 Teldrive 反代模板（默认 flush_interval -1）。
func (m *Manager) BindTeldriveDomain(ctx context.Context, domain, certDomain, actor, clientIP string) (store.SiteRecord, string, error) {
	if m.Sites == nil {
		return store.SiteRecord{}, "", errors.New("网站管理服务未初始化")
	}
	cfg := m.loadTeldriveConfig(ctx, m.hostFacts())
	addr := strings.TrimSpace(cfg.HTTPAddress)
	if addr == "" {
		addr = DefaultTeldriveAddr
	}
	upstream := "http://" + addr
	site, xrayHint, err := m.Sites.SaveSite(ctx, sites.SaveSiteRequest{
		Domain:             domain,
		Mode:               sites.ModeProxy,
		CertDomain:         certDomain,
		ProxyTemplate:      sites.ProxyTemplateTeldrive,
		ProxyUpstream:      upstream,
		ProxyFlushInterval: "-1",
		ProxyReadTimeoutSec:  3600,
		ProxyWriteTimeoutSec: 3600,
		Notes:              "由网盘向导一键绑定（Teldrive 2.0）",
		Actor:              actor,
		ClientIP:           clientIP,
	})
	if err != nil {
		return store.SiteRecord{}, "", err
	}
	cfg.BoundDomain = site.Domain
	_ = m.persistTeldriveConfig(ctx, cfg)
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "teldrive_bind_domain", fmt.Sprintf("domain=%s upstream=%s flush_interval=-1", site.Domain, upstream))
	}
	return site, xrayHint, nil
}

// ControlTeldrive 启停/重启 teldrive.service。
func (m *Manager) ControlTeldrive(ctx context.Context, action, actor, clientIP string) (sysops.UnitStatus, error) {
	act, err := sysops.ValidateControlAction(action)
	if err != nil {
		return sysops.UnitStatus{}, err
	}
	if act == "start" || act == "restart" {
		cacheDir := filepath.Join(m.teldriveHomeDir(), ".cache")
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return sysops.UnitStatus{}, fmt.Errorf("创建 Teldrive 工作目录 %s 失败: %w", cacheDir, err)
		}
	}
	if err := m.controlUnit(ctx, m.teldriveUnit(), act); err != nil {
		return sysops.UnitStatus{}, err
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "teldrive_service_"+act, m.teldriveUnit())
	}
	return m.queryUnit(ctx, m.teldriveUnit()), nil
}

func (m *Manager) probeHTTPHealth(ctx context.Context, listenAddr string) (bool, string) {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = DefaultTeldriveAddr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false, "监听地址格式异常"
	}
	if host == "0.0.0.0" || host == "::" || host == "" {
		host = "127.0.0.1"
	}
	target := net.JoinHostPort(host, port)
	timeout := m.HealthTimeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	deadline := time.Now().Add(timeout)
	cli := m.HTTPClient
	if cli == nil {
		cli = &http.Client{Timeout: 2 * time.Second}
	}
	var lastStatus int
	for {
		// 优先探测 /healthz（要求 200 <= status < 400）
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target+"/healthz", nil); err == nil {
			if resp, rerr := cli.Do(req); rerr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 400 {
					return true, fmt.Sprintf("服务已监听 %s（/healthz HTTP %d）", target, resp.StatusCode)
				}
				lastStatus = resp.StatusCode
			}
		}
		// 回退探测 /（要求 status < 500，不再仅以 err == nil 判健康）
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target+"/", nil); err == nil {
			if resp, rerr := cli.Do(req); rerr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 500 {
					return true, fmt.Sprintf("服务已监听 %s（HTTP %d）", target, resp.StatusCode)
				}
				lastStatus = resp.StatusCode
			}
		}
		if time.Now().After(deadline) {
			if lastStatus > 0 {
				return false, fmt.Sprintf("服务已监听 %s，但健康检查返回异常状态（HTTP %d）", target, lastStatus)
			}
			return false, fmt.Sprintf("服务进程已启动，但暂未响应 %s，请前往软件商城查看 Teldrive 日志", target)
		}
		select {
		case <-ctx.Done():
			return false, "健康检测已中断"
		case <-time.After(400 * time.Millisecond):
		}
	}
}

func parseExistingTeldriveKeys(path string) (signingKey, dataKey, dbURL string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", ""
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
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if unq, err := strconv.Unquote(val); err == nil {
			val = unq
		}
		switch section {
		case "security":
			if key == "signing-key" && signingKey == "" {
				signingKey = val
			} else if key == "data-key" && dataKey == "" {
				dataKey = val
			}
		case "database":
			if key == "url" && dbURL == "" {
				dbURL = val
			}
		}
	}
	return signingKey, dataKey, dbURL
}

func tomlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func tomlStringArray(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	quoted := make([]string, 0, len(items))
	for _, it := range items {
		quoted = append(quoted, tomlQuote(it))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

type fileSnapshot struct {
	existed bool
	perm    os.FileMode
	data    []byte
}

func takeFileSnapshot(path string) fileSnapshot {
	info, err := os.Stat(path)
	if err != nil {
		return fileSnapshot{}
	}
	b, rerr := os.ReadFile(path)
	if rerr != nil {
		return fileSnapshot{}
	}
	return fileSnapshot{existed: true, perm: info.Mode().Perm(), data: b}
}

func restoreFileSnapshot(path string, snap fileSnapshot) {
	if !snap.existed {
		_ = os.Remove(path)
		return
	}
	perm := snap.perm
	if perm == 0 {
		perm = 0o600
	}
	_ = atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    path,
		Content: snap.data,
		Perm:    perm,
	})
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

func clampInt(v, minV, maxV, fallback int) int {
	if v == 0 {
		return fallback
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

// GenerateTeldriveDataKey 使用 crypto/rand 生成 32 字节随机数据并通过标准 Base64 编码（固定 44 位）。
func GenerateTeldriveDataKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ValidateTeldriveDataKey 校验 Teldrive data-key 是否为标准 Base64 且解码后严格等于 32 字节。
func ValidateTeldriveDataKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" || strings.ContainsAny(key, "\r\n \t") {
		return "", errors.New("data-key 需为解码后 32 字节的 44 位 Base64 密钥（不能为空或包含空白字符）")
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", errors.New("data-key 格式错误：需为解码后 32 字节的 44 位 Base64 密钥（当前不是合法的标准 Base64）")
	}
	if len(decoded) != 32 {
		return "", fmt.Errorf("data-key 长度错误：需为解码后 32 字节的 44 位 Base64 密钥（当前解码后为 %d 字节）", len(decoded))
	}
	return key, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// randomAlphanumeric 生成纯字母和数字的强随机字符串（避免 systemd EnvironmentFile 解析特殊字符出错）。
func randomAlphanumeric(length int) (string, error) {
	if length <= 0 {
		length = 24
	}
	buf := make([]byte, length)
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = alnumChars[int(raw[i])%len(alnumChars)]
	}
	return string(buf), nil
}

func maskSecret(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return ""
	}
	if len(t) <= 8 {
		return "****"
	}
	return t[:4] + "****" + t[len(t)-4:]
}

// MaskDSN 脱敏 PostgreSQL 连接串中的密码。
func MaskDSN(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	u, err := url.Parse(t)
	if err != nil {
		return maskSecret(t)
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return u.String()
}

func unitStateLabel(st sysops.UnitStatus) string {
	if st.ActiveState == "" {
		return "unknown"
	}
	if st.SubState != "" && st.ActiveState == "active" {
		return st.ActiveState + " (" + st.SubState + ")"
	}
	return st.ActiveState
}
