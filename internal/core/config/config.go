package config

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	SourceAlwaysdata = "alwaysdata"
	SourceGitHub     = "github"

	DefaultAlwaysdataBaseURL = "https://guitu.alwaysdata.net/"
	DefaultGitHubBaseURL     = "https://github.com/meijia115/2028vpshub/"

	DefaultPort               = 18443
	DefaultEntryPath          = "/vpshub"
	DefaultAdminUsername      = "admin"
	DefaultSessionIdleMinutes = 60
	DefaultMaxLoginFailures   = 5
	DefaultLockoutMinutes     = 15

	CaptchaNone      = ""
	CaptchaTurnstile = "turnstile"
	CaptchaReCAPTCHA = "recaptcha"

	SettingPort                = "panel.port"
	SettingEntryPath           = "panel.entry_path"
	SettingPreferredSource     = "panel.preferred_source"
	SettingAdminUsername       = "auth.admin_username"
	SettingAdminPasswordHash   = "auth.admin_password_hash"
	SettingBoundDomain         = "panel.bound_domain"
	SettingDomainLoginVerified = "panel.domain_login_verified"
	SettingDisableIPAccess     = "panel.disable_ip_access"
	SettingSessionIdleMinutes  = "auth.session_idle_minutes"
	SettingMaxLoginFailures    = "auth.max_login_failures"
	SettingLockoutMinutes      = "auth.lockout_minutes"
	SettingTOTPEnabled         = "auth.totp_enabled"
	SettingTOTPSecret          = "auth.totp_secret"
	SettingTOTPPendingSecret   = "auth.totp_pending_secret"
	SettingCaptchaProvider     = "auth.captcha_provider"
	SettingCaptchaSiteKey      = "auth.captcha_site_key"
	SettingCaptchaSecretKey    = "auth.captcha_secret_key"
	SettingCaptchaTested       = "auth.captcha_tested"
	SettingCaptchaEnabled      = "auth.captcha_enabled"
	SettingOnboardingDismissed = "dashboard.onboarding_dismissed"
)

var (
	entryPathSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	usernameRe         = regexp.MustCompile(`^[A-Za-z0-9._-]{3,32}$`)
	domainRe           = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)
)

// Settings 面板可持久化的核心配置快照（不包含明文密码、密钥哈希等敏感内部字段）。
type Settings struct {
	Port                int    `json:"port"`
	EntryPath           string `json:"entry_path"`
	PreferredSource     string `json:"preferred_source"`
	AdminUsername       string `json:"admin_username"`
	BoundDomain         string `json:"bound_domain"`
	DomainLoginVerified bool   `json:"domain_login_verified"`
	DisableIPAccess     bool   `json:"disable_ip_access"`
	SessionIdleMinutes  int    `json:"session_idle_minutes"`
	MaxLoginFailures    int    `json:"max_login_failures"`
	LockoutMinutes      int    `json:"lockout_minutes"`
	TOTPEnabled         bool   `json:"totp_enabled"`
	CaptchaProvider     string `json:"captcha_provider"`
	CaptchaSiteKey      string `json:"captcha_site_key"`
	CaptchaHasSecret    bool   `json:"captcha_has_secret"`
	CaptchaTested       bool   `json:"captcha_tested"`
	CaptchaEnabled      bool   `json:"captcha_enabled"`
	OnboardingDismissed bool   `json:"onboarding_dismissed"`
}

// RuntimePaths 面板运行期文件目录规划。
type RuntimePaths struct {
	DataDir     string
	DBPath      string
	TLSCertPath string
	TLSKeyPath  string
}

// ResolvePaths 根据数据目录计算数据库与自签 TLS 证书路径。
func ResolvePaths(dataDir string) RuntimePaths {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		dir = "/var/lib/vpshub"
	}
	return RuntimePaths{
		DataDir:     dir,
		DBPath:      filepath.Join(dir, "vpshub.db"),
		TLSCertPath: filepath.Join(dir, "tls", "panel.crt"),
		TLSKeyPath:  filepath.Join(dir, "tls", "panel.key"),
	}
}

// ValidatePort 校验面板端口合法性（避开系统关键保留端口 80/443/8443）。
func ValidatePort(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("面板端口必须在 1024–65535 之间，当前值：%d", port)
	}
	switch port {
	case 8443:
		return errors.New("端口 8443 专供 Caddy 本机回落使用，严禁设为面板端口")
	}
	return nil
}

// NormalizeEntryPath 规范化并校验面板入口路径（例如 "/vpshub"）。
func NormalizeEntryPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("入口路径不能为空")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/" {
		return "", errors.New("入口路径不能是根路径 /，请设置至少一段安全路径（如 /a8k3m9p2）")
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return "", errors.New("入口路径不能包含 .. 或连续斜杠")
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for _, seg := range parts {
		if seg == "." || !entryPathSegmentRe.MatchString(seg) {
			return "", fmt.Errorf("入口路径片段 %q 只能包含字母、数字、点、下划线和短横线", seg)
		}
	}
	return p, nil
}

// ValidatePreferredSource 校验首选下载源（仅允许 alwaysdata 或 github）。
func ValidatePreferredSource(src string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(src))
	switch s {
	case SourceAlwaysdata, SourceGitHub:
		return s, nil
	default:
		return "", fmt.Errorf("不支持的下载源 %q，仅允许 %q 或 %q", src, SourceAlwaysdata, SourceGitHub)
	}
}

// ValidateUsername 校验管理员用户名。
func ValidateUsername(u string) (string, error) {
	name := strings.TrimSpace(u)
	if !usernameRe.MatchString(name) {
		return "", errors.New("用户名长度须为 3–32 位，且只能包含字母、数字、点、下划线或短横线")
	}
	return name, nil
}

// ValidatePassword 校验管理员密码基本强度（适配 bcrypt 72 字节上限）。
func ValidatePassword(pw string) error {
	if len(pw) < 8 {
		return errors.New("密码长度至少 8 位")
	}
	if len([]byte(pw)) > 72 {
		return errors.New("密码长度不能超过 72 字节（bcrypt 上限）")
	}
	return nil
}

// ValidateDomain 规范化并校验绑定域名（允许留空以解除绑定）。
func ValidateDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	if d == "" {
		return "", nil
	}
	if !domainRe.MatchString(d) {
		return "", fmt.Errorf("域名格式不合法：%q", raw)
	}
	return d, nil
}

// ValidateCaptchaProvider 校验人机验证类型。
func ValidateCaptchaProvider(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case CaptchaNone, CaptchaTurnstile, CaptchaReCAPTCHA:
		return p, nil
	default:
		return "", fmt.Errorf("不支持的人机验证类型 %q，仅支持 turnstile 或 recaptcha", raw)
	}
}

// CheckPortAvailable 检测本机 TCP 端口当前是否未被其他进程占用。
func CheckPortAvailable(host string, port int) error {
	if err := ValidatePort(port); err != nil {
		return err
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("端口 %d 已被占用或无法监听：%w", port, err)
	}
	_ = ln.Close()
	return nil
}

// RandomPassword 生成适合小白默认初始化的强随机密码。
func RandomPassword(length int) (string, error) {
	if length < 12 {
		length = 16
	}
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
	if len(enc) > length {
		enc = enc[:length]
	}
	return strings.ToLower(enc[:length/2]) + strings.ToUpper(enc[length/2:]), nil
}
