package backup

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	SettingKeyConfig      = "backup.config_json"
	SettingKeyLastRunMeta = "backup.last_run_meta"

	ArchiveSuffix    = ".tar.gz.vhsb"
	ArchivePrefix    = "vpshub-backup-"
	DefaultLogFile   = "BACKUP_LOG.md"
	DefaultKeepCount = 7
	MaxKeepCount     = 90
	MinFreeDiskBytes = 512 * 1024 * 1024 // 512 MiB 保底临时空间
	HeavyLockOwner   = "backup"
	HeavyLockDesc    = "多地 AES-256 加密备份"

	// 模块 ID 唯一定义（按依赖顺序排列）。
	ModPanel     = "panel"
	ModCerts     = "certs"
	ModSites     = "sites"
	ModDrive     = "drive"
	ModKeepalive = "keepalive"
	ModProxy     = "proxy"
	ModRouting   = "routing"
	ModFirewall  = "firewall"
	ModNotify    = "notify"

	DestGitHub = "github"
	DestFTP    = "ftp"
	DestFile   = "file"

	ScheduleDaily   = "daily"
	ScheduleWeekly  = "weekly"
	ScheduleMonthly = "monthly"
	ScheduleCustom  = "custom"

	FTPProtoFTPS         = "ftps"          // 显式 FTPS（AUTH TLS + PBSZ 0 + PROT P，适配 Alwaysdata）
	FTPProtoFTPSImplicit = "ftps-implicit" // 隐式 FTPS（通常 990 端口）
	FTPProtoFTP          = "ftp"           // 明文 FTP

	ErrCodeLockBusy         = "LOCK_BUSY"
	ErrCodeAria2Busy        = "ARIA2_BUSY"
	ErrCodeDiskLow          = "DISK_LOW"
	ErrCodeSourceSwitchAsk  = "SOURCE_SWITCH_REQUIRED"
	ErrCodeWrongPassword    = "WRONG_PASSWORD"
	ErrCodePasswordRequired = "PASSWORD_REQUIRED"
)

// BackupError 携带结构化错误码，方便前端与 CLI 精准提示。
type BackupError struct {
	HTTPStatus        int    `json:"-"`
	Code              string `json:"code"`
	Message           string `json:"error"`
	FailedSource      string `json:"failed_source,omitempty"`
	SuggestedFallback string `json:"suggested_fallback,omitempty"`
}

func (e *BackupError) Error() string {
	return e.Message
}

// ModuleMeta 描述可勾选备份/还原的模块元信息。
type ModuleMeta struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	DefaultOn   bool   `json:"default_on"`
}

// AllModules 定义全部 9 大模块（顺序即还原依赖顺序）。
var AllModules = []ModuleMeta{
	{ID: ModCerts, Label: "SSL 证书与 DNS 凭证", Description: "acme.sh（含根域名 DNS API 凭证与续签信息）及 /etc/ssl/vpshub 证书目录", DefaultOn: true},
	{ID: ModPanel, Label: "面板配置与安全", Description: "原生热备后的 vpshub.db（站点、证书记录、代理/分流元数据、保活任务、防火墙与安全设置）与自签 tls/", DefaultOn: true},
	{ID: ModSites, Label: "网站文件与 SQLite", Description: "/var/www 全部站点（排除 _acme，所有 .db/.sqlite/.sqlite3 先做原生热备）、Caddyfile、PHP 8.3 配置", DefaultOn: true},
	{ID: ModDrive, Label: "TG 网盘与离线下载", Description: "Teldrive config.toml（含 signing-key/data-key）、PG 快照或外部连接串、rclone.conf、webdav.env、webdav.htpasswd、OpenList 配置与热备 data.db、Aria2 配置", DefaultOn: true},
	{ID: ModKeepalive, Label: "网站保活隔离区", Description: "去缓存后的独立浏览器隔离区（保留 Cookie、LocalStorage、identity.json 与自定义保活模板 /etc/vpshub/keepalive-templates）", DefaultOn: true},
	{ID: ModProxy, Label: "代理服务（Xray / Hy2）", Description: "Xray 443 配置、Hysteria 2 配置与端口跳跃 nftables 表", DefaultOn: true},
	{ID: ModRouting, Label: "dae 透明分流", Description: "/etc/dae/config.dae（还原自动锁定 0600）与 cdn.dat", DefaultOn: true},
	{ID: ModFirewall, Label: "防火墙规则", Description: "/etc/nftables.d/vpshub.nft（还原时强制重新锁定新机 SSH 与面板端口防锁死）", DefaultOn: true},
	{ID: ModNotify, Label: "邮件通知配置", Description: "独立导出 SMTP 配置与 7 类告警开关（便于单独勾选恢复）", DefaultOn: true},
}

// DefaultModuleIDs 返回全部默认开启的模块 ID 列表。
func DefaultModuleIDs() []string {
	out := make([]string, 0, len(AllModules))
	for _, m := range AllModules {
		if m.DefaultOn {
			out = append(out, m.ID)
		}
	}
	return out
}

// IsValidModule 判断模块 ID 是否合法。
func IsValidModule(id string) bool {
	for _, m := range AllModules {
		if m.ID == id {
			return true
		}
	}
	return false
}

// NormalizeModules 过滤并按 AllModules 固定依赖顺序去重。
func NormalizeModules(ids []string) []string {
	if len(ids) == 0 {
		return DefaultModuleIDs()
	}
	want := make(map[string]bool, len(ids))
	for _, raw := range ids {
		id := strings.ToLower(strings.TrimSpace(raw))
		if IsValidModule(id) {
			want[id] = true
		}
	}
	out := make([]string, 0, len(want))
	for _, m := range AllModules {
		if want[m.ID] {
			out = append(out, m.ID)
		}
	}
	return out
}

// GitHubConfig 保存 GitHub 私有仓库备份配置（含 Token，严禁直接返回前端）。
type GitHubConfig struct {
	Enabled bool   `json:"enabled"`
	Owner   string `json:"owner"`
	Repo    string `json:"repo"`
	Token   string `json:"token"`
	LogPath string `json:"log_path"`
	Branch  string `json:"branch"`
}

// GitHubConfigView 脱敏视图。
type GitHubConfigView struct {
	Enabled  bool   `json:"enabled"`
	Owner    string `json:"owner"`
	Repo     string `json:"repo"`
	HasToken bool   `json:"has_token"`
	LogPath  string `json:"log_path"`
	Branch   string `json:"branch"`
}

// FTPConfig 保存 FTP / FTPS 目的地配置（含密码，严禁直接返回前端）。
type FTPConfig struct {
	Enabled            bool   `json:"enabled"`
	Protocol           string `json:"protocol"` // ftps | ftps-implicit | ftp
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	RemoteDir          string `json:"remote_dir"`
	LogPath            string `json:"log_path"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
}

// FTPConfigView 脱敏视图。
type FTPConfigView struct {
	Enabled            bool   `json:"enabled"`
	Protocol           string `json:"protocol"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username"`
	HasPassword        bool   `json:"has_password"`
	RemoteDir          string `json:"remote_dir"`
	LogPath            string `json:"log_path"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
}

// Config 为持久化在 settings 表中的完整备份配置。
type Config struct {
	ScheduleEnabled bool         `json:"schedule_enabled"`
	ScheduleMode    string       `json:"schedule_mode"` // daily | weekly | monthly | custom
	Hour            int          `json:"hour"`
	Minute          int          `json:"minute"`
	DayOfWeek       int          `json:"day_of_week"`  // 0=周日..6=周六
	DayOfMonth      int          `json:"day_of_month"` // 1..28
	CustomEveryHrs  int          `json:"custom_every_hrs"`
	KeepCount       int          `json:"keep_count"`
	Modules         []string     `json:"modules"`
	Password        string       `json:"password"` // 仅后端保存供定时备份使用，绝不返给前端
	GitHub          GitHubConfig `json:"github"`
	FTP             FTPConfig    `json:"ftp"`
}

// ConfigView 为返回给前端的脱敏配置视图。
type ConfigView struct {
	ScheduleEnabled bool             `json:"schedule_enabled"`
	ScheduleMode    string           `json:"schedule_mode"`
	Hour            int              `json:"hour"`
	Minute          int              `json:"minute"`
	DayOfWeek       int              `json:"day_of_week"`
	DayOfMonth      int              `json:"day_of_month"`
	CustomEveryHrs  int              `json:"custom_every_hrs"`
	KeepCount       int              `json:"keep_count"`
	Modules         []string         `json:"modules"`
	HasPassword     bool             `json:"has_password"`
	GitHub          GitHubConfigView `json:"github"`
	FTP             FTPConfigView    `json:"ftp"`
}

// LastRunMeta 记录最近一次备份摘要与下次计划时间。
type LastRunMeta struct {
	LastRunAt      string `json:"last_run_at,omitempty"`
	LastSuccessAt  string `json:"last_success_at,omitempty"`
	LastStatus     string `json:"last_status,omitempty"`
	LastArchive    string `json:"last_archive,omitempty"`
	LastSHA256     string `json:"last_sha256,omitempty"`
	LastSizeBytes  int64  `json:"last_size_bytes,omitempty"`
	LastMessage    string `json:"last_message,omitempty"`
	NextRunAt      string `json:"next_run_at,omitempty"`
	DeferCount     int    `json:"defer_count,omitempty"`
}

// DefaultConfig 返回合理的默认备份配置。
func DefaultConfig() Config {
	return Config{
		ScheduleEnabled: false,
		ScheduleMode:    ScheduleDaily,
		Hour:            3,
		Minute:          30,
		DayOfWeek:       0,
		DayOfMonth:      1,
		CustomEveryHrs:  24,
		KeepCount:       DefaultKeepCount,
		Modules:         DefaultModuleIDs(),
		GitHub: GitHubConfig{
			LogPath: DefaultLogFile,
			Branch:  "",
		},
		FTP: FTPConfig{
			Protocol:  FTPProtoFTPS,
			Port:      21,
			RemoteDir: "/backups/vpshub",
			LogPath:   DefaultLogFile,
		},
	}
}

// ToView 转为脱敏配置视图。
func (c Config) ToView() ConfigView {
	mods := c.Modules
	if len(mods) == 0 {
		mods = DefaultModuleIDs()
	}
	return ConfigView{
		ScheduleEnabled: c.ScheduleEnabled,
		ScheduleMode:    c.ScheduleMode,
		Hour:            c.Hour,
		Minute:          c.Minute,
		DayOfWeek:       c.DayOfWeek,
		DayOfMonth:      c.DayOfMonth,
		CustomEveryHrs:  c.CustomEveryHrs,
		KeepCount:       c.KeepCount,
		Modules:         mods,
		HasPassword:     c.Password != "",
		GitHub: GitHubConfigView{
			Enabled:  c.GitHub.Enabled,
			Owner:    c.GitHub.Owner,
			Repo:     c.GitHub.Repo,
			HasToken: c.GitHub.Token != "",
			LogPath:  c.GitHub.LogPath,
			Branch:   c.GitHub.Branch,
		},
		FTP: FTPConfigView{
			Enabled:            c.FTP.Enabled,
			Protocol:           c.FTP.Protocol,
			Host:               c.FTP.Host,
			Port:               c.FTP.Port,
			Username:           c.FTP.Username,
			HasPassword:        c.FTP.Password != "",
			RemoteDir:          c.FTP.RemoteDir,
			LogPath:            c.FTP.LogPath,
			InsecureSkipVerify: c.FTP.InsecureSkipVerify,
		},
	}
}

var ghNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// NormalizeAndValidate 规范化并校验备份配置。
func (c *Config) NormalizeAndValidate() error {
	switch strings.ToLower(strings.TrimSpace(c.ScheduleMode)) {
	case "", ScheduleDaily:
		c.ScheduleMode = ScheduleDaily
	case ScheduleWeekly:
		c.ScheduleMode = ScheduleWeekly
	case ScheduleMonthly:
		c.ScheduleMode = ScheduleMonthly
	case ScheduleCustom:
		c.ScheduleMode = ScheduleCustom
	default:
		return fmt.Errorf("不支持的定时频率：%s", c.ScheduleMode)
	}
	if c.Hour < 0 || c.Hour > 23 {
		c.Hour = 3
	}
	if c.Minute < 0 || c.Minute > 59 {
		c.Minute = 30
	}
	if c.DayOfWeek < 0 || c.DayOfWeek > 6 {
		c.DayOfWeek = 0
	}
	if c.DayOfMonth < 1 || c.DayOfMonth > 28 {
		c.DayOfMonth = 1
	}
	if c.CustomEveryHrs < 1 {
		c.CustomEveryHrs = 24
	}
	if c.CustomEveryHrs > 720 {
		c.CustomEveryHrs = 720
	}
	if c.KeepCount < 1 {
		c.KeepCount = DefaultKeepCount
	}
	if c.KeepCount > MaxKeepCount {
		c.KeepCount = MaxKeepCount
	}
	c.Modules = NormalizeModules(c.Modules)

	c.GitHub.Owner = strings.TrimSpace(c.GitHub.Owner)
	c.GitHub.Repo = strings.TrimSpace(c.GitHub.Repo)
	c.GitHub.Token = strings.TrimSpace(c.GitHub.Token)
	c.GitHub.Branch = strings.TrimSpace(c.GitHub.Branch)
	c.GitHub.LogPath = strings.TrimPrefix(strings.TrimSpace(c.GitHub.LogPath), "/")
	if c.GitHub.LogPath == "" {
		c.GitHub.LogPath = DefaultLogFile
	}
	if strings.Contains(c.GitHub.LogPath, "..") {
		return errors.New("GitHub 日志文件路径不能包含 ..")
	}
	if c.GitHub.Owner != "" && !ghNameRe.MatchString(c.GitHub.Owner) {
		return errors.New("GitHub Owner 格式不正确")
	}
	if c.GitHub.Repo != "" && !ghNameRe.MatchString(c.GitHub.Repo) {
		return errors.New("GitHub 仓库名格式不正确")
	}
	if c.GitHub.Enabled && (c.GitHub.Owner == "" || c.GitHub.Repo == "" || c.GitHub.Token == "") {
		return errors.New("启用 GitHub 备份前必须填写 Owner、仓库名与 Token")
	}

	c.FTP.Protocol = strings.ToLower(strings.TrimSpace(c.FTP.Protocol))
	if c.FTP.Protocol == "" {
		c.FTP.Protocol = FTPProtoFTPS
	}
	switch c.FTP.Protocol {
	case FTPProtoFTPS, FTPProtoFTPSImplicit, FTPProtoFTP:
	default:
		return fmt.Errorf("不支持的 FTP 协议：%s（仅支持 ftps / ftps-implicit / ftp）", c.FTP.Protocol)
	}
	c.FTP.Host = strings.TrimSpace(c.FTP.Host)
	c.FTP.Username = strings.TrimSpace(c.FTP.Username)
	if c.FTP.Port <= 0 || c.FTP.Port > 65535 {
		if c.FTP.Protocol == FTPProtoFTPSImplicit {
			c.FTP.Port = 990
		} else {
			c.FTP.Port = 21
		}
	}
	c.FTP.RemoteDir = NormalizeRemoteDir(c.FTP.RemoteDir)
	c.FTP.LogPath = strings.Trim(strings.TrimSpace(c.FTP.LogPath), "/")
	if c.FTP.LogPath == "" {
		c.FTP.LogPath = DefaultLogFile
	}
	if strings.Contains(c.FTP.LogPath, "..") || strings.ContainsAny(c.FTP.LogPath, "/\\") {
		return errors.New("FTP 日志文件名不能包含路径分隔符或 ..")
	}
	if c.FTP.Enabled && (c.FTP.Host == "" || c.FTP.Username == "") {
		return errors.New("启用 FTP/FTPS 备份前必须填写主机地址与用户名")
	}
	if c.ScheduleEnabled && !c.GitHub.Enabled && !c.FTP.Enabled {
		return errors.New("开启定时备份前，请至少启用一个目的地（GitHub 私有仓库或 FTP/FTPS）")
	}
	if c.ScheduleEnabled && c.Password == "" {
		return errors.New("开启定时备份前，必须先设置 AES-256 备份加密密码")
	}
	return nil
}

// NormalizeRemoteDir 规范化远端 FTP 目录路径（始终以 / 开头，去除 .. 穿越）。
func NormalizeRemoteDir(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" {
		return "/"
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	parts := strings.Split(s, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			if len(clean) > 0 {
				clean = clean[:len(clean)-1]
			}
			continue
		}
		clean = append(clean, p)
	}
	if len(clean) == 0 {
		return "/"
	}
	return "/" + strings.Join(clean, "/")
}

// Manifest 描述写入加密归档根目录的 manifest.json 元信息。
type Manifest struct {
	FormatVersion int               `json:"format_version"`
	CreatedAt     string            `json:"created_at"`
	PanelVersion  string            `json:"panel_version"`
	Hostname      string            `json:"hostname"`
	Arch          string            `json:"arch"`
	PublicIP      string            `json:"public_ip"`
	Modules       []string          `json:"modules"`
	InstalledApps []string          `json:"installed_apps"`
	Domains       []string          `json:"domains"`
	PGMode        string            `json:"pg_mode,omitempty"`
	HasPGDump     bool              `json:"has_pg_dump,omitempty"`
	SQLiteHotList []string          `json:"sqlite_hot_list,omitempty"`
	ModuleStats   map[string]int    `json:"module_stats,omitempty"`
	Notes         map[string]string `json:"notes,omitempty"`
}

// BackupVersionItem 统一表示 GitHub Release 或 FTP 目录中的单个历史加密包。
type BackupVersionItem struct {
	Source      string `json:"source"` // github | ftp
	ID          string `json:"id"`     // GitHub Release ID 或 FTP 全路径
	Tag         string `json:"tag,omitempty"`
	Name        string `json:"name"`
	SizeBytes   int64  `json:"size_bytes"`
	CreatedAt   string `json:"created_at"`
	DownloadURL string `json:"download_url,omitempty"`
}

// TaskStatus 表示异步备份或还原任务的实时进度快照。
type TaskStatus struct {
	ID                string         `json:"id"`
	Kind              string         `json:"kind"`  // backup | restore
	State             string         `json:"state"` // running | succeeded | partial | failed
	Step              string         `json:"step"`
	Progress          int            `json:"progress"`
	Message           string         `json:"message"`
	ArchiveName       string         `json:"archive_name,omitempty"`
	SizeBytes         int64          `json:"size_bytes,omitempty"`
	SHA256            string         `json:"sha256,omitempty"`
	ErrorCode         string         `json:"error_code,omitempty"`
	FailedSource      string         `json:"failed_source,omitempty"`
	SuggestedFallback string         `json:"suggested_fallback,omitempty"`
	Logs              []string       `json:"logs"`
	Report            *RestoreReport `json:"report,omitempty"`
	StartedAt         string         `json:"started_at"`
	UpdatedAt         string         `json:"updated_at"`
}

// ServiceCheckItem 描述还原后单服务的自检状态。
type ServiceCheckItem struct {
	Name    string `json:"name"`
	Unit    string `json:"unit"`
	Status  string `json:"status"` // ok | warn | failed | skipped
	Message string `json:"message"`
}

// DNSChecklistItem 描述换机收尾 DNS 修改清单单条记录。
type DNSChecklistItem struct {
	Domain string `json:"domain"`
	Role   string `json:"role"`
	NewIP  string `json:"new_ip"`
	Hint   string `json:"hint"`
}

// RestoreReport 为新机搬家或模块回滚完成后返回的完整报告。
type RestoreReport struct {
	ArchiveName          string             `json:"archive_name"`
	OldIP                string             `json:"old_ip"`
	NewIP                string             `json:"new_ip"`
	IPReplaced           bool               `json:"ip_replaced"`
	SourceArch           string             `json:"source_arch,omitempty"`
	TargetArch           string             `json:"target_arch,omitempty"`
	CrossArch            bool               `json:"cross_arch,omitempty"`
	PanelRestartRequired bool               `json:"panel_restart_required,omitempty"`
	RestoredModules      []string           `json:"restored_modules"`
	InstalledApps        []string           `json:"installed_apps"`
	SkippedApps          []string           `json:"skipped_apps,omitempty"`
	ServiceChecks        []ServiceCheckItem `json:"service_checks"`
	DNSChecklist         []DNSChecklistItem `json:"dns_checklist"`
	Warnings             []string           `json:"warnings,omitempty"`
	CompletedAt          string             `json:"completed_at"`
}
