package certs

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

const (
	DefaultAcmeHome    = "/root/.acme.sh"
	DefaultAcmeScript  = "/root/.acme.sh/acme.sh"
	DefaultAcmeWebroot = "/var/www/_acme"
	DefaultCertDir     = "/etc/ssl/vpshub"
	DefaultKeyLength   = "ec-384"
	// DefaultReloadCmd 严禁同步重启 Xray（self_steal 模式下 Xray 不读证书，且同步重启会切断正在通过域名访问面板的 HTTPS 连接）。
	// 仅平滑重载 Caddy；若检测到 Xray 显式引用证书目录或 Hysteria 2 在运行，则通过脱离主进程的后台延迟重启完成，避免中断 acme.sh --install-cert 收尾与面板响应。
	DefaultReloadCmd   = `/bin/sh -c 'chmod 644 /etc/ssl/vpshub/*.fullchain.pem 2>/dev/null || true; if getent group ssl-cert >/dev/null 2>&1; then chgrp ssl-cert /etc/ssl/vpshub/*.key.pem 2>/dev/null || true; fi; chmod 640 /etc/ssl/vpshub/*.key.pem 2>/dev/null || true; systemctl reload caddy 2>/dev/null || true; if systemctl is-active --quiet hysteria-server || { grep -qF "/etc/ssl/vpshub" /usr/local/etc/xray/config.json 2>/dev/null && systemctl is-active --quiet xray; }; then nohup /bin/sh -c "sleep 3; if grep -qF /etc/ssl/vpshub /usr/local/etc/xray/config.json 2>/dev/null && systemctl is-active --quiet xray; then systemctl restart xray 2>/dev/null || true; fi; systemctl is-active --quiet hysteria-server && systemctl restart hysteria-server 2>/dev/null || true" </dev/null >/dev/null 2>&1 & fi'`

	CALetsEncrypt = "letsencrypt"
	CAGoogle      = "google"

	settingDefaultCA          = "certs.ca.default"
	settingGoogleCAEmail      = "certs.ca.google.email"
	settingGoogleCAKID        = "certs.ca.google.eab_kid"
	settingGoogleCAKIDMasked  = "certs.ca.google.eab_kid_masked"
	settingGoogleCAHMAC       = "certs.ca.google.eab_hmac"
	settingGoogleCAHMACReady  = "certs.ca.google.hmac_configured"
	settingGoogleCARegistered = "certs.ca.google.registered"
	settingGoogleCARegAt      = "certs.ca.google.registered_at"
	settingCertCAPrefix       = "certs.cert_ca."
)

// IssueError 携带脱敏后的完整 acme.sh 执行日志，便于前端弹窗直接展示失败全过程。
type IssueError struct {
	Message string
	Log     string
}

func (e *IssueError) Error() string {
	return e.Message
}

// CmdResult 描述一次外部命令执行的输出结果。
type CmdResult struct {
	Output string
	Err    error
}

// CmdRunner 抽象命令行执行器（便于免 root 单元测试注入模拟实现）。
type CmdRunner interface {
	Run(ctx context.Context, env []string, name string, args ...string) CmdResult
}

type execCmdRunner struct{}

func (execCmdRunner) Run(ctx context.Context, env []string, name string, args ...string) CmdResult {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return CmdResult{Output: buf.String(), Err: err}
}

// X509Info 保存通过 Go crypto/x509 真实解析出的证书详情。
type X509Info struct {
	Issuer        string   `json:"issuer"`
	Subject       string   `json:"subject"`
	DNSNames      []string `json:"dns_names"`
	NotBefore     string   `json:"not_before"`
	NotAfter      string   `json:"not_after"`
	DaysRemaining int      `json:"days_remaining"`
	KeyAlgorithm  string   `json:"key_algorithm"`
	ValidFile     bool     `json:"valid_file"`
	ParseError    string   `json:"parse_error,omitempty"`
}

// CertView 返回给前端的证书完整视图（包含实时 x509 到期信息与引用计数）。
type CertView struct {
	store.CertificateRecord
	ProviderName string   `json:"provider_name,omitempty"`
	CAServer     string   `json:"ca_server,omitempty"`
	X509         X509Info `json:"x509"`
	UsedBySites  int      `json:"used_by_sites"`
	HasLog       bool     `json:"has_log"`
}

// GoogleCAView 返回给前端的 Google Public CA（Google Trust Services）脱敏账户状态。
type GoogleCAView struct {
	DefaultCA      string `json:"default_ca"` // letsencrypt | google
	Registered     bool   `json:"registered"`
	RegisteredAt   string `json:"registered_at,omitempty"`
	Email          string `json:"email,omitempty"`
	EABKIDMasked   string `json:"eab_kid_masked,omitempty"`
	KIDConfigured  bool   `json:"kid_configured"`
	HMACConfigured bool   `json:"hmac_configured"`
}

// GoogleCAConfigRequest 保存或注册 Google Public CA 账户请求参数。
type GoogleCAConfigRequest struct {
	CAServer         string `json:"ca_server,omitempty"`
	GoogleEmail      string `json:"google_email"`
	GoogleEABKID     string `json:"google_eab_kid"`
	GoogleEABHMACKey string `json:"google_eab_hmac_key"`
	RegisterNow      bool   `json:"register_now"`
	Actor            string `json:"-"`
	ClientIP         string `json:"-"`
}

// MaskedField 是脱敏后的 DNS 凭证字段展示。
type MaskedField struct {
	EnvKey      string `json:"env_key"`
	Label       string `json:"label"`
	MaskedValue string `json:"masked_value"`
	Configured  bool   `json:"configured"`
}

// CredentialView 返回给前端的脱敏 DNS 凭证视图（绝不含明文密钥）。
type CredentialView struct {
	ID           int64         `json:"id"`
	RootDomain   string        `json:"root_domain"`
	Provider     string        `json:"provider"`
	ProviderName string        `json:"provider_name"`
	Label        string        `json:"label"`
	Fields       []MaskedField `json:"fields"`
	CreatedAt    string        `json:"created_at"`
	UpdatedAt    string        `json:"updated_at"`
}

// StatusSnapshot 返回 SSL 证书页初始化所需的状态快照。
type StatusSnapshot struct {
	AcmeInstalled bool              `json:"acme_installed"`
	AcmePath      string            `json:"acme_path"`
	AcmeVersion   string            `json:"acme_version,omitempty"`
	WebrootDir    string            `json:"webroot_dir"`
	CertDir       string            `json:"cert_dir"`
	GoogleCA      GoogleCAView      `json:"google_ca"`
	Providers     []DNSProviderSpec `json:"providers"`
	Credentials   []CredentialView  `json:"credentials"`
	Certificates  []CertView        `json:"certificates"`
}

// IssueRequest 描述一次证书签发请求。
type IssueRequest struct {
	Domain             string            `json:"domain"`
	IncludeRoot        bool              `json:"include_root"`
	Method             string            `json:"method"` // webroot | dns
	CAServer           string            `json:"ca_server,omitempty"`
	GoogleEmail        string            `json:"google_email,omitempty"`
	GoogleEABKID       string            `json:"google_eab_kid,omitempty"`
	GoogleEABHMACKey   string            `json:"google_eab_hmac_key,omitempty"`
	DNSProvider        string            `json:"dns_provider"`
	DNSCredentialID    int64             `json:"dns_credential_id"`
	DNSSecrets         map[string]string `json:"dns_secrets"`
	SaveDNSCredential  bool              `json:"save_dns_credential"`
	DNSCredentialLabel string            `json:"dns_credential_label"`
	Force              bool              `json:"force,omitempty"`
	Actor              string            `json:"-"`
	ClientIP           string            `json:"-"`
}

// Manager 封装模块 4 证书管理全部核心业务逻辑。
type Manager struct {
	mu         sync.Mutex
	Store      *store.Store
	Audit      *audit.Logger
	Runner     CmdRunner
	LookPath   func(file string) (string, error) // 可注入命令探测函数（便于单测验证缺失 gcloud CLI 提示）
	AlertFn    func(ctx context.Context, event, subject, body string) error
	AcmeScript string
	WebrootDir string
	CertDir    string
	ReloadCmd  string
	Now        func() time.Time

	stopCh chan struct{}
	stopMu sync.Mutex
	wg     sync.WaitGroup
}

// NewManager 创建默认证书管理器实例。
func NewManager(st *store.Store, aud *audit.Logger) *Manager {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Manager{
		Store:      st,
		Audit:      aud,
		Runner:     execCmdRunner{},
		AcmeScript: DefaultAcmeScript,
		WebrootDir: DefaultAcmeWebroot,
		CertDir:    DefaultCertDir,
		ReloadCmd:  DefaultReloadCmd,
		Now:        time.Now,
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) runner() CmdRunner {
	if m.Runner != nil {
		return m.Runner
	}
	return execCmdRunner{}
}

func (m *Manager) lookPath(file string) (string, error) {
	if m.LookPath != nil {
		return m.LookPath(file)
	}
	return exec.LookPath(file)
}

func (m *Manager) checkGCloudCLI() error {
	if _, err := m.lookPath("gcloud"); err != nil {
		return errors.New("未检测到 gcloud CLI（Google Cloud SDK），无法使用 Google Cloud DNS（dns_gcloud）签发或续签证书。请先在服务器安装 google-cloud-cli 并确保 gcloud 在 PATH 中后重试")
	}
	return nil
}

func (m *Manager) writeGCloudSAKeyFile(rootDomain, rawJSON string) (filePath, email string, err error) {
	info, err := ParseGCloudServiceAccountJSON(rawJSON)
	if err != nil {
		return "", "", err
	}
	dir := m.acmeHome()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("创建 acme.sh 目录失败: %w", err)
	}
	safeName := "gcloud-sa-" + SafeCertBaseName(rootDomain) + ".json"
	dst := filepath.Join(dir, safeName)
	tmp, err := os.CreateTemp(dir, ".gcloud-sa-*.tmp")
	if err != nil {
		return "", "", fmt.Errorf("创建临时密钥文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(strings.TrimSpace(rawJSON) + "\n"); err != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("写入 Service Account 密钥失败: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("设置密钥文件 0600 权限失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("刷盘 Service Account 密钥失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", "", fmt.Errorf("关闭密钥文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", "", fmt.Errorf("保存 Service Account 密钥文件失败: %w", err)
	}
	_ = os.Chmod(dst, 0o600)
	ok = true
	return dst, info.ClientEmail, nil
}

func (m *Manager) writeTempGCloudSAKeyFile(rawJSON string) (filePath, privateKey string, err error) {
	info, err := ParseGCloudServiceAccountJSON(rawJSON)
	if err != nil {
		return "", "", err
	}
	tmp, err := os.CreateTemp("", "vpshub-gcloud-sa-*.json")
	if err != nil {
		return "", "", fmt.Errorf("创建临时 Service Account 密钥文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(strings.TrimSpace(rawJSON) + "\n"); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	ok = true
	return tmpPath, info.PrivateKey, nil
}

func (m *Manager) removeManagedGCloudSAKeyFile(filePath string) {
	if strings.TrimSpace(filePath) == "" {
		return
	}
	cleanHome := filepath.Clean(m.acmeHome())
	cleanFile := filepath.Clean(filePath)
	base := filepath.Base(cleanFile)
	if filepath.Dir(cleanFile) == cleanHome && strings.HasPrefix(base, "gcloud-sa-") && strings.HasSuffix(base, ".json") {
		_ = os.Remove(cleanFile)
	}
}

func buildProviderEnv(providerID string, secrets map[string]string) []string {
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys)+1)
	hasActiveCfg := false
	for _, k := range keys {
		if k == GCloudSAKeyJSONKey || k == GCloudSAEmailMetaKey {
			continue
		}
		v := strings.TrimSpace(secrets[k])
		if v == "" {
			continue
		}
		if k == GCloudActiveConfigKey {
			hasActiveCfg = true
		}
		env = append(env, k+"="+v)
	}
	if providerID == ProviderGCloud && !hasActiveCfg {
		env = append(env, GCloudActiveConfigKey+"=default")
	}
	return env
}

func (m *Manager) acmeScript() string {
	if strings.TrimSpace(m.AcmeScript) != "" {
		return m.AcmeScript
	}
	return DefaultAcmeScript
}

func (m *Manager) acmeHome() string {
	if strings.TrimSpace(m.AcmeScript) != "" && m.AcmeScript != DefaultAcmeScript {
		return filepath.Dir(m.AcmeScript)
	}
	return DefaultAcmeHome
}

// runAcme 统一注入 HOME=/root 与 --home 参数，防止 systemd 缺少 HOME 时 acme.sh 写入 /.acme.sh/。
func (m *Manager) runAcme(ctx context.Context, extraEnv []string, args ...string) CmdResult {
	env := make([]string, 0, len(extraEnv)+1)
	env = append(env, "HOME=/root")
	env = append(env, extraEnv...)
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, "--home", m.acmeHome())
	fullArgs = append(fullArgs, args...)
	return m.runner().Run(ctx, env, m.acmeScript(), fullArgs...)
}

func (m *Manager) webrootDir() string {
	if strings.TrimSpace(m.WebrootDir) != "" {
		return m.WebrootDir
	}
	return DefaultAcmeWebroot
}

func (m *Manager) certDir() string {
	if strings.TrimSpace(m.CertDir) != "" {
		return m.CertDir
	}
	return DefaultCertDir
}

func (m *Manager) reloadCmd() string {
	if strings.TrimSpace(m.ReloadCmd) != "" {
		return m.ReloadCmd
	}
	dir := filepath.Clean(m.certDir())
	if dir == DefaultCertDir {
		return DefaultReloadCmd
	}
	sq := strings.ReplaceAll(dir, "'", `'\''`)
	return fmt.Sprintf(`/bin/sh -c 'chmod 644 "%s"/*.fullchain.pem 2>/dev/null || true; if getent group ssl-cert >/dev/null 2>&1; then chgrp ssl-cert "%s"/*.key.pem 2>/dev/null || true; fi; chmod 640 "%s"/*.key.pem 2>/dev/null || true; systemctl reload caddy 2>/dev/null || true; if systemctl is-active --quiet hysteria-server || { grep -qF "%s" /usr/local/etc/xray/config.json 2>/dev/null && systemctl is-active --quiet xray; }; then nohup /bin/sh -c "sleep 3; if grep -qF '\''%s'\'' /usr/local/etc/xray/config.json 2>/dev/null && systemctl is-active --quiet xray; then systemctl restart xray 2>/dev/null || true; fi; systemctl is-active --quiet hysteria-server && systemctl restart hysteria-server 2>/dev/null || true" </dev/null >/dev/null 2>&1 & fi'`, sq, sq, sq, sq, sq)
}

// CertPathsForDomain 返回独立目录 /etc/ssl/vpshub/ 下的目标证书与私钥路径。
func (m *Manager) CertPathsForDomain(domain string) (certPath, keyPath string) {
	safe := SafeCertBaseName(domain)
	dir := m.certDir()
	return filepath.Join(dir, safe+".fullchain.pem"), filepath.Join(dir, safe+".key.pem")
}

// IsAcmeInstalled 检查 acme.sh 是否已安装。
func (m *Manager) IsAcmeInstalled() (bool, string) {
	p := m.acmeScript()
	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return false, ""
	}
	// 读取版本（不阻断主流程）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := m.runAcme(ctx, nil, "--version")
	ver := ""
	if res.Err == nil {
		for _, line := range strings.Split(res.Output, "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "v") || (len(t) > 0 && t[0] >= '0' && t[0] <= '9') {
				ver = t
				break
			}
		}
	}
	return true, ver
}

// Snapshot 返回模块 4 完整界面状态快照。
func (m *Manager) Snapshot(ctx context.Context) (StatusSnapshot, error) {
	installed, ver := m.IsAcmeInstalled()
	creds, err := m.ListCredentials(ctx)
	if err != nil {
		return StatusSnapshot{}, err
	}
	certs, err := m.ListCertificates(ctx)
	if err != nil {
		return StatusSnapshot{}, err
	}
	return StatusSnapshot{
		AcmeInstalled: installed,
		AcmePath:      m.acmeScript(),
		AcmeVersion:   ver,
		WebrootDir:    m.webrootDir(),
		CertDir:       m.certDir(),
		GoogleCA:      m.GetGoogleCAView(ctx),
		Providers:     DNSProviders,
		Credentials:   creds,
		Certificates:  certs,
	}, nil
}

// NormalizeCAServer 校验并规范化证书签发机构（仅允许 letsencrypt / google）。
func NormalizeCAServer(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", CALetsEncrypt, "le":
		return CALetsEncrypt, nil
	case CAGoogle, "gts":
		return CAGoogle, nil
	default:
		return "", fmt.Errorf("不支持的签发机构（CA）：%q（仅支持 letsencrypt 或 google）", raw)
	}
}

func (m *Manager) getSettingStr(ctx context.Context, key string) string {
	if m.Store == nil {
		return ""
	}
	v, ok, err := m.Store.GetSetting(ctx, key)
	if err != nil || !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func (m *Manager) getCertCAServer(ctx context.Context, domain string) string {
	v := m.getSettingStr(ctx, settingCertCAPrefix+strings.ToLower(strings.TrimSpace(domain)))
	if v == CAGoogle {
		return CAGoogle
	}
	return CALetsEncrypt
}

func (m *Manager) setCertCAServer(ctx context.Context, domain, caServer string) {
	if m.Store == nil {
		return
	}
	_ = m.Store.SetSetting(ctx, settingCertCAPrefix+strings.ToLower(strings.TrimSpace(domain)), caServer)
}

// GetGoogleCAView 返回 Google Public CA 账户的严格脱敏视图（绝不含明文 EAB KID / HMAC Key）。
func (m *Manager) GetGoogleCAView(ctx context.Context) GoogleCAView {
	defCA := m.getSettingStr(ctx, settingDefaultCA)
	if defCA != CAGoogle {
		defCA = CALetsEncrypt
	}
	email := m.getSettingStr(ctx, settingGoogleCAEmail)
	kidMasked := m.getSettingStr(ctx, settingGoogleCAKIDMasked)
	rawKID := m.getSettingStr(ctx, settingGoogleCAKID)
	if kidMasked == "" && rawKID != "" {
		kidMasked = MaskSecret(rawKID)
	}
	kidOK := kidMasked != "" || rawKID != ""
	hmacOK := m.getSettingStr(ctx, settingGoogleCAHMACReady) == "true" || m.getSettingStr(ctx, settingGoogleCAHMAC) != ""
	registered := m.getSettingStr(ctx, settingGoogleCARegistered) == "true"
	regAt := m.getSettingStr(ctx, settingGoogleCARegAt)
	return GoogleCAView{
		DefaultCA:      defCA,
		Registered:     registered,
		RegisteredAt:   regAt,
		Email:          email,
		EABKIDMasked:   kidMasked,
		KIDConfigured:  kidOK,
		HMACConfigured: hmacOK,
	}
}

func friendlyGoogleCAError(output string) string {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "publicca") && (strings.Contains(lower, "disabled") || strings.Contains(lower, "not been used") || strings.Contains(lower, "403")):
		return "GCP 项目尚未启用 Public Certificate Authority API，请先执行：gcloud services enable publicca.googleapis.com"
	case strings.Contains(lower, "externalaccount") || strings.Contains(lower, "eab") || strings.Contains(lower, "already used") || strings.Contains(lower, "expired") || strings.Contains(lower, "invalid mac") || strings.Contains(lower, "hmac"):
		return "Google EAB 密钥无效、已过期或已被使用（每个 EAB 仅限一次性注册），请重新执行 gcloud publicca external-account-keys create 获取新的 keyId 与 b64MacKey"
	default:
		return ""
	}
}

// SaveGoogleCAConfig 保存 Google Public CA 账户配置（可选立即向 acme.sh 注册账户），严禁回显明文 EAB。
func (m *Manager) SaveGoogleCAConfig(ctx context.Context, req GoogleCAConfigRequest) (GoogleCAView, string, error) {
	if strings.TrimSpace(req.CAServer) != "" {
		ca, err := NormalizeCAServer(req.CAServer)
		if err != nil {
			return GoogleCAView{}, "", err
		}
		if err := m.Store.SetSetting(ctx, settingDefaultCA, ca); err != nil {
			return GoogleCAView{}, "", err
		}
	}

	email := strings.TrimSpace(req.GoogleEmail)
	kid := strings.TrimSpace(req.GoogleEABKID)
	hmacKey := strings.TrimSpace(req.GoogleEABHMACKey)

	if email != "" {
		if !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n") {
			return GoogleCAView{}, "", errors.New("Google Public CA 联系邮箱格式不正确")
		}
		if err := m.Store.SetSetting(ctx, settingGoogleCAEmail, email); err != nil {
			return GoogleCAView{}, "", err
		}
	}
	if kid != "" {
		if err := m.Store.SetSetting(ctx, settingGoogleCAKID, kid); err != nil {
			return GoogleCAView{}, "", err
		}
		if err := m.Store.SetSetting(ctx, settingGoogleCAKIDMasked, MaskSecret(kid)); err != nil {
			return GoogleCAView{}, "", err
		}
	}
	if hmacKey != "" {
		if err := m.Store.SetSetting(ctx, settingGoogleCAHMAC, hmacKey); err != nil {
			return GoogleCAView{}, "", err
		}
		if err := m.Store.SetSetting(ctx, settingGoogleCAHMACReady, "true"); err != nil {
			return GoogleCAView{}, "", err
		}
	}

	if req.RegisterNow {
		view, regLog, err := m.RegisterGoogleAccount(ctx, email, kid, hmacKey, req.Actor, req.ClientIP)
		return view, regLog, err
	}
	m.audit(ctx, req.Actor, req.ClientIP, "cert_google_ca_save", "更新 Google Public CA 配置（EAB 已脱敏）")
	return m.GetGoogleCAView(ctx), "", nil
}

// RegisterGoogleAccount 调用 acme.sh --register-account --server google 完成一次性 EAB 账户绑定。
func (m *Manager) RegisterGoogleAccount(ctx context.Context, email, kid, hmacKey, actor, clientIP string) (GoogleCAView, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.registerGoogleAccountLocked(ctx, email, kid, hmacKey, actor, clientIP)
}

func (m *Manager) registerGoogleAccountLocked(ctx context.Context, email, kid, hmacKey, actor, clientIP string) (GoogleCAView, string, error) {
	installed, _ := m.IsAcmeInstalled()
	if !installed {
		return m.GetGoogleCAView(ctx), "", errors.New("尚未安装 acme.sh，请先前往「软件商城」一键安装后再绑定 Google Public CA 账户")
	}

	email = strings.TrimSpace(email)
	kid = strings.TrimSpace(kid)
	hmacKey = strings.TrimSpace(hmacKey)
	if email == "" {
		email = m.getSettingStr(ctx, settingGoogleCAEmail)
	}
	if kid == "" {
		kid = m.getSettingStr(ctx, settingGoogleCAKID)
	}
	if hmacKey == "" {
		hmacKey = m.getSettingStr(ctx, settingGoogleCAHMAC)
	}
	if email == "" || !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n\x00") || strings.HasPrefix(email, "-") {
		return m.GetGoogleCAView(ctx), "", errors.New("请填写有效的 Google Public CA 联系邮箱")
	}
	if kid == "" || hmacKey == "" {
		return m.GetGoogleCAView(ctx), "", errors.New("尚未绑定 Google Public CA 账户，请填写一次性 EAB keyId 与 b64MacKey（可通过 gcloud services enable publicca.googleapis.com 与 gcloud publicca external-account-keys create 获取）")
	}
	if strings.ContainsAny(kid+hmacKey, " \t\r\n\x00") || strings.HasPrefix(kid, "-") || strings.HasPrefix(hmacKey, "-") {
		return m.GetGoogleCAView(ctx), "", errors.New("EAB keyId 或 b64MacKey 包含非法字符")
	}

	redactEnv := []string{
		"__VPSHUB_REDACT__=" + kid,
		"__VPSHUB_REDACT__=" + hmacKey,
	}
	args := []string{
		"--register-account",
		"-m", email,
		"--server", CAGoogle,
		"--eab-kid", kid,
		"--eab-hmac-key", hmacKey,
	}
	res := m.runAcme(ctx, nil, args...)
	safeOut := redactSecrets(res.Output, redactEnv)
	logText := fmt.Sprintf("[Google CA 账户注册] acme.sh --register-account -m %s --server google --eab-kid [已脱敏] --eab-hmac-key [已脱敏]\n%s\n", email, safeOut)
	if res.Err != nil {
		hint := friendlyGoogleCAError(safeOut)
		msg := fmt.Sprintf("Google Public CA 账户注册失败：%s", tailString(safeOut, 300))
		if hint != "" {
			msg = fmt.Sprintf("Google Public CA 账户注册失败：%s（%s）", hint, tailString(safeOut, 240))
		}
		m.audit(ctx, actor, clientIP, "cert_google_ca_register_failed", "Google Public CA 账户注册失败（EAB 已脱敏）")
		return m.GetGoogleCAView(ctx), logText, &IssueError{Message: msg, Log: logText}
	}

	nowStr := m.now().UTC().Format(time.RFC3339)
	if err := m.Store.SetSetting(ctx, settingGoogleCAEmail, email); err != nil {
		return m.GetGoogleCAView(ctx), logText, err
	}
	if err := m.Store.SetSetting(ctx, settingGoogleCAKIDMasked, MaskSecret(kid)); err != nil {
		return m.GetGoogleCAView(ctx), logText, err
	}
	if err := m.Store.SetSetting(ctx, settingGoogleCAHMACReady, "true"); err != nil {
		return m.GetGoogleCAView(ctx), logText, err
	}
	if err := m.Store.SetSetting(ctx, settingGoogleCARegistered, "true"); err != nil {
		return m.GetGoogleCAView(ctx), logText, err
	}
	if err := m.Store.SetSetting(ctx, settingGoogleCARegAt, nowStr); err != nil {
		return m.GetGoogleCAView(ctx), logText, err
	}
	// 注册成功后清除一次性 EAB 明文，防止长期落库留存敏感凭证。
	if err := m.Store.SetSetting(ctx, settingGoogleCAKID, ""); err != nil {
		return m.GetGoogleCAView(ctx), logText, fmt.Errorf("清除临时 EAB KID 失败: %w", err)
	}
	if err := m.Store.SetSetting(ctx, settingGoogleCAHMAC, ""); err != nil {
		return m.GetGoogleCAView(ctx), logText, fmt.Errorf("清除临时 EAB HMAC 失败: %w", err)
	}

	m.audit(ctx, actor, clientIP, "cert_google_ca_register", fmt.Sprintf("成功绑定 Google Public CA 账户（%s）", email))
	return m.GetGoogleCAView(ctx), logText, nil
}

// ListCredentials 返回脱敏后的 DNS 凭证列表。
func (m *Manager) ListCredentials(ctx context.Context) ([]CredentialView, error) {
	items, err := m.Store.ListDNSCredentials(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CredentialView, 0, len(items))
	for _, item := range items {
		out = append(out, toCredentialView(item))
	}
	return out, nil
}

func toCredentialView(c store.DNSCredential) CredentialView {
	spec, ok := FindProvider(c.Provider)
	provName := c.Provider
	var fields []MaskedField
	if ok {
		provName = spec.Name
		for _, f := range spec.Fields {
			if spec.ID == ProviderGCloud && f.EnvKey == GCloudSAKeyJSONKey {
				keyFile := strings.TrimSpace(c.Secrets[GCloudAuthFileOverrideKey])
				if keyFile == "" {
					keyFile = strings.TrimSpace(c.Secrets[GCloudADCEnvKey])
				}
				if keyFile != "" {
					email := strings.TrimSpace(c.Secrets[GCloudSAEmailMetaKey])
					masked := "已落盘密钥文件（0600）"
					if email != "" {
						masked = fmt.Sprintf("已落盘 0600（%s）", MaskEmail(email))
					}
					fields = append(fields, MaskedField{
						EnvKey:      f.EnvKey,
						Label:       f.Label,
						MaskedValue: masked,
						Configured:  true,
					})
				} else {
					fields = append(fields, MaskedField{
						EnvKey:      f.EnvKey,
						Label:       f.Label,
						MaskedValue: "",
						Configured:  false,
					})
				}
				continue
			}
			val := strings.TrimSpace(c.Secrets[f.EnvKey])
			if spec.ID == ProviderGCloud && f.EnvKey == GCloudActiveConfigKey {
				disp := val
				if disp == "" {
					disp = "default（默认）"
				}
				fields = append(fields, MaskedField{
					EnvKey:      f.EnvKey,
					Label:       f.Label,
					MaskedValue: disp,
					Configured:  true,
				})
				continue
			}
			if spec.ID == ProviderGCloud && f.EnvKey == GCloudProjectKey {
				fields = append(fields, MaskedField{
					EnvKey:      f.EnvKey,
					Label:       f.Label,
					MaskedValue: val,
					Configured:  val != "",
				})
				continue
			}
			masked := MaskSecret(val)
			fields = append(fields, MaskedField{
				EnvKey:      f.EnvKey,
				Label:       f.Label,
				MaskedValue: masked,
				Configured:  val != "",
			})
		}
	} else {
		keys := make([]string, 0, len(c.Secrets))
		for k := range c.Secrets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := strings.TrimSpace(c.Secrets[k])
			fields = append(fields, MaskedField{
				EnvKey:      k,
				Label:       k,
				MaskedValue: MaskSecret(v),
				Configured:  v != "",
			})
		}
	}
	return CredentialView{
		ID:           c.ID,
		RootDomain:   c.RootDomain,
		Provider:     c.Provider,
		ProviderName: provName,
		Label:        c.Label,
		Fields:       fields,
		CreatedAt:    c.CreatedAt,
		UpdatedAt:    c.UpdatedAt,
	}
}

// SaveCredential 保存或更新根域名 DNS API 凭证。
func (m *Manager) SaveCredential(ctx context.Context, rootDomain, provider, label string, secrets map[string]string, actor, clientIP string) (CredentialView, error) {
	normRoot, err := ValidateCertDomain(rootDomain, false)
	if err != nil {
		return CredentialView{}, fmt.Errorf("根域名格式不正确：%w", err)
	}
	normRoot = ExtractRootDomain(normRoot)

	// 仅拷贝当前服务商字段白名单，禁止调用方注入内部路径键（如 CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE）。
	specDef, ok := FindProvider(provider)
	if !ok {
		return CredentialView{}, fmt.Errorf("不支持的 DNS 服务商：%q", provider)
	}
	allowedKeys := make(map[string]struct{}, len(specDef.Fields))
	for _, f := range specDef.Fields {
		allowedKeys[f.EnvKey] = struct{}{}
	}

	// 若同根域名已有记录且某密钥字段留空，则保留原有密钥，避免编辑备注时误清。
	merged := map[string]string{}
	var prevGCloudKeyFile string
	if existing, err := m.Store.GetDNSCredentialByRoot(ctx, normRoot); err == nil {
		if existing.Provider == provider {
			for k, v := range existing.Secrets {
				merged[k] = v
			}
		} else if existing.Provider == ProviderGCloud {
			prevGCloudKeyFile = existing.Secrets[GCloudAuthFileOverrideKey]
		}
	}
	for k, v := range secrets {
		if _, allowed := allowedKeys[k]; !allowed {
			continue
		}
		if strings.TrimSpace(v) != "" {
			merged[k] = strings.TrimSpace(v)
		}
	}

	spec, cleaned, err := ValidateProviderSecrets(provider, merged)
	if err != nil {
		return CredentialView{}, err
	}
	if spec.ID == ProviderGCloud {
		if rawJSON := cleaned[GCloudSAKeyJSONKey]; rawJSON != "" {
			keyFile, email, werr := m.writeGCloudSAKeyFile(normRoot, rawJSON)
			if werr != nil {
				return CredentialView{}, werr
			}
			cleaned[GCloudAuthFileOverrideKey] = keyFile
			cleaned[GCloudADCEnvKey] = keyFile
			cleaned[GCloudSAEmailMetaKey] = email
		} else {
			if kf := strings.TrimSpace(merged[GCloudAuthFileOverrideKey]); kf != "" {
				cleaned[GCloudAuthFileOverrideKey] = kf
			}
			if adc := strings.TrimSpace(merged[GCloudADCEnvKey]); adc != "" {
				cleaned[GCloudADCEnvKey] = adc
			}
			if em := strings.TrimSpace(merged[GCloudSAEmailMetaKey]); em != "" {
				cleaned[GCloudSAEmailMetaKey] = em
			}
		}
		// 严禁把完整私钥 JSON 原文写入 SQLite。
		delete(cleaned, GCloudSAKeyJSONKey)
	}
	saved, err := m.Store.UpsertDNSCredential(ctx, store.DNSCredential{
		RootDomain: normRoot,
		Provider:   spec.ID,
		Label:      strings.TrimSpace(label),
		Secrets:    cleaned,
	})
	if err != nil {
		return CredentialView{}, err
	}
	if prevGCloudKeyFile != "" && prevGCloudKeyFile != cleaned[GCloudAuthFileOverrideKey] {
		m.removeManagedGCloudSAKeyFile(prevGCloudKeyFile)
	}
	m.audit(ctx, actor, clientIP, "dns_credential_save", fmt.Sprintf("保存根域名 %s 的 %s DNS 凭证", normRoot, spec.Name))
	return toCredentialView(saved), nil
}

// DeleteCredential 删除指定 DNS API 凭证。
func (m *Manager) DeleteCredential(ctx context.Context, id int64, actor, clientIP string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cred, err := m.Store.GetDNSCredential(ctx, id)
	if err != nil {
		return err
	}
	if err := m.Store.DeleteDNSCredential(ctx, id); err != nil {
		return err
	}
	if cred.Provider == ProviderGCloud {
		m.removeManagedGCloudSAKeyFile(cred.Secrets[GCloudAuthFileOverrideKey])
	}
	m.audit(ctx, actor, clientIP, "dns_credential_delete", fmt.Sprintf("删除根域名 %s（%s）DNS 凭证", cred.RootDomain, cred.Provider))
	return nil
}

// MatchCredentialForDomain 根据任意子域名或泛域名自动匹配同根域名已保存的凭证（脱敏返回）。
func (m *Manager) MatchCredentialForDomain(ctx context.Context, domain string) (*CredentialView, string, error) {
	norm, err := ValidateCertDomain(domain, true)
	if err != nil {
		return nil, "", err
	}
	root := ExtractRootDomain(norm)
	cred, err := m.Store.GetDNSCredentialByRoot(ctx, root)
	if errors.Is(err, store.ErrNotFound) {
		return nil, root, nil
	}
	if err != nil {
		return nil, root, err
	}
	view := toCredentialView(cred)
	return &view, root, nil
}

// ListCertificates 返回带真实 x509 到期解析结果与站点引用计数的证书列表。
func (m *Manager) ListCertificates(ctx context.Context) ([]CertView, error) {
	recs, err := m.Store.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CertView, 0, len(recs))
	now := m.now()
	for _, r := range recs {
		info := ParseCertFile(r.CertPath, now)
		if info.ValidFile {
			switch {
			case info.DaysRemaining < 0:
				r.Status = "expired"
			case info.DaysRemaining <= 15:
				r.Status = "expiring"
			default:
				r.Status = "valid"
			}
		} else if r.Status != "error" {
			r.Status = "missing"
		}
		used, _ := m.Store.CountSitesUsingCert(ctx, r.Domain)
		provName := ""
		if r.DNSProvider != "" {
			if spec, ok := FindProvider(r.DNSProvider); ok {
				provName = spec.Name
			} else {
				provName = r.DNSProvider
			}
		}
		out = append(out, CertView{
			CertificateRecord: r,
			ProviderName:      provName,
			CAServer:          m.getCertCAServer(ctx, r.Domain),
			X509:              info,
			UsedBySites:       used,
			HasLog:            strings.TrimSpace(r.LastLog) != "",
		})
	}
	return out, nil
}

// GetCertificateLog 返回单张证书最近一次签发/续签完整日志。
func (m *Manager) GetCertificateLog(ctx context.Context, id int64) (string, string, error) {
	rec, err := m.Store.GetCertificate(ctx, id)
	if err != nil {
		return "", "", err
	}
	return rec.Domain, rec.LastLog, nil
}

// Issue 使用 acme.sh 申请 ec-384 证书，并以 --ecc 安装至 /etc/ssl/vpshub/。
func (m *Manager) Issue(ctx context.Context, req IssueRequest) (CertView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	installed, _ := m.IsAcmeInstalled()
	if !installed {
		return CertView{}, errors.New("尚未安装 acme.sh，请先前往「软件商城」一键安装后再申请证书")
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != MethodWebroot && method != MethodDNS {
		return CertView{}, fmt.Errorf("不支持的验证方式：%q（仅支持 webroot 或 dns）", req.Method)
	}
	caServer, err := NormalizeCAServer(req.CAServer)
	if err != nil {
		return CertView{}, err
	}
	domain, err := ValidateCertDomain(req.Domain, method == MethodDNS)
	if err != nil {
		return CertView{}, err
	}
	rootDomain := ExtractRootDomain(domain)

	var (
		altDomains   []string
		issueDomains = []string{domain}
		env          []string
		dnsProvider  string
		credID       int64
	)

	if method == MethodDNS && strings.HasPrefix(domain, "*.") && req.IncludeRoot {
		bare := strings.TrimPrefix(domain, "*.")
		issueDomains = []string{bare, domain}
		altDomains = []string{bare}
	}

	if err := os.MkdirAll(m.certDir(), 0o755); err != nil {
		return CertView{}, fmt.Errorf("创建证书目录 %s 失败: %w", m.certDir(), err)
	}
	if method == MethodWebroot {
		if err := os.MkdirAll(m.webrootDir(), 0o755); err != nil {
			return CertView{}, fmt.Errorf("创建 webroot 验证目录 %s 失败: %w", m.webrootDir(), err)
		}
	} else {
		var secrets map[string]string
		var extraRedact []string
		if req.DNSCredentialID > 0 {
			cred, err := m.Store.GetDNSCredential(ctx, req.DNSCredentialID)
			if err != nil {
				return CertView{}, fmt.Errorf("所选 DNS 凭证不存在: %w", err)
			}
			dnsProvider = cred.Provider
			secrets = cred.Secrets
			credID = cred.ID
			if dnsProvider == ProviderGCloud {
				if err := m.checkGCloudCLI(); err != nil {
					return CertView{}, err
				}
				if keyFile := strings.TrimSpace(secrets[GCloudAuthFileOverrideKey]); keyFile != "" {
					if _, statErr := os.Stat(keyFile); statErr != nil {
						return CertView{}, fmt.Errorf("Google Cloud Service Account 密钥文件缺失（%s），请在「1. DNS 配置」重新上传或粘贴", keyFile)
					}
				}
			}
		} else {
			spec, cleaned, err := ValidateProviderSecrets(req.DNSProvider, req.DNSSecrets)
			if err != nil {
				return CertView{}, err
			}
			dnsProvider = spec.ID
			if dnsProvider == ProviderGCloud {
				if err := m.checkGCloudCLI(); err != nil {
					return CertView{}, err
				}
				if rawJSON := cleaned[GCloudSAKeyJSONKey]; rawJSON != "" {
					if saInfo, perr := ParseGCloudServiceAccountJSON(rawJSON); perr == nil && saInfo.PrivateKey != "" {
						extraRedact = append(extraRedact, saInfo.PrivateKey, rawJSON)
					}
					if req.SaveDNSCredential {
						keyFile, email, werr := m.writeGCloudSAKeyFile(rootDomain, rawJSON)
						if werr != nil {
							return CertView{}, werr
						}
						cleaned[GCloudAuthFileOverrideKey] = keyFile
						cleaned[GCloudADCEnvKey] = keyFile
						cleaned[GCloudSAEmailMetaKey] = email
					} else {
						tmpPath, privKey, werr := m.writeTempGCloudSAKeyFile(rawJSON)
						if werr != nil {
							return CertView{}, werr
						}
						defer os.Remove(tmpPath)
						if privKey != "" {
							extraRedact = append(extraRedact, privKey)
						}
						cleaned[GCloudAuthFileOverrideKey] = tmpPath
						cleaned[GCloudADCEnvKey] = tmpPath
					}
					delete(cleaned, GCloudSAKeyJSONKey)
				}
			}
			secrets = cleaned
			if req.SaveDNSCredential {
				saved, err := m.Store.UpsertDNSCredential(ctx, store.DNSCredential{
					RootDomain: rootDomain,
					Provider:   spec.ID,
					Label:      strings.TrimSpace(req.DNSCredentialLabel),
					Secrets:    cleaned,
				})
				if err != nil {
					return CertView{}, fmt.Errorf("保存 DNS 凭证失败: %w", err)
				}
				credID = saved.ID
			}
		}
		env = buildProviderEnv(dnsProvider, secrets)
		if len(extraRedact) > 0 {
			for _, er := range extraRedact {
				env = append(env, "__VPSHUB_REDACT__="+er)
			}
		}
	}

	var logBuf strings.Builder
	// 1. 初始化/确认签发机构（Let's Encrypt 或 Google Public CA）。
	if caServer == CAGoogle {
		gView := m.GetGoogleCAView(ctx)
		hasNewEAB := strings.TrimSpace(req.GoogleEABKID) != "" || strings.TrimSpace(req.GoogleEABHMACKey) != ""
		if !gView.Registered || hasNewEAB {
			if strings.TrimSpace(req.GoogleEABKID) != "" {
				env = append(env, "__VPSHUB_REDACT__="+strings.TrimSpace(req.GoogleEABKID))
			}
			if strings.TrimSpace(req.GoogleEABHMACKey) != "" {
				env = append(env, "__VPSHUB_REDACT__="+strings.TrimSpace(req.GoogleEABHMACKey))
			}
			logBuf.WriteString("[步骤 1/3] 正在注册并绑定 Google Public CA 账户（EAB 参数已脱敏）\n")
			_, regLog, regErr := m.registerGoogleAccountLocked(ctx, req.GoogleEmail, req.GoogleEABKID, req.GoogleEABHMACKey, req.Actor, req.ClientIP)
			logBuf.WriteString(redactSecrets(regLog, env))
			if regErr != nil {
				return CertView{}, &IssueError{
					Message: regErr.Error(),
					Log:     redactSecrets(logBuf.String(), env),
				}
			}
		} else {
			logBuf.WriteString(fmt.Sprintf("[步骤 1/3] 检测到已绑定 Google Public CA 账户（%s），免重复填写 EAB\n", gView.Email))
		}
	} else {
		// 强制将 acme.sh 默认 CA 切换为 Let's Encrypt（避免 ZeroSSL 需要额外邮箱注册）。
		logBuf.WriteString("[步骤 1/3] 初始化默认 CA 为 Let's Encrypt\n")
		caRes := m.runAcme(ctx, nil, "--set-default-ca", "--server", "letsencrypt")
		logBuf.WriteString(caRes.Output + "\n")
		if caRes.Err != nil {
			return CertView{}, &IssueError{
				Message: fmt.Sprintf("设置 acme.sh 默认 CA 为 Let's Encrypt 失败: %v（输出：%s）", caRes.Err, tailString(caRes.Output, 300)),
				Log:     logBuf.String(),
			}
		}
	}

	// 2. 执行证书签发（强制 ec-384，适配 acme.sh 3.1.8+）。
	issueArgs := []string{"--issue"}
	if caServer == CAGoogle {
		issueArgs = append(issueArgs, "--server", CAGoogle)
	}
	if method == MethodWebroot {
		for _, d := range issueDomains {
			issueArgs = append(issueArgs, "-d", d)
		}
		issueArgs = append(issueArgs, "-w", m.webrootDir(), "--keylength", DefaultKeyLength)
		if req.Force {
			issueArgs = append(issueArgs, "--force")
		}
		logBuf.WriteString(fmt.Sprintf("[步骤 2/3] webroot 模式签发证书（CA：%s）：%s（目录：%s）\n", caServer, strings.Join(issueDomains, ", "), m.webrootDir()))
	} else {
		issueArgs = append(issueArgs, "--dns", dnsProvider)
		for _, d := range issueDomains {
			issueArgs = append(issueArgs, "-d", d)
		}
		issueArgs = append(issueArgs, "--keylength", DefaultKeyLength)
		if req.Force {
			issueArgs = append(issueArgs, "--force")
		}
		logBuf.WriteString(fmt.Sprintf("[步骤 2/3] DNS API（%s，CA：%s）模式签发证书：%s\n", dnsProvider, caServer, strings.Join(issueDomains, ", ")))
	}

	certPath, keyPath := m.CertPathsForDomain(domain)
	existingCert, existingErr := m.Store.GetCertificateByDomain(ctx, domain)
	hasValidExisting := existingErr == nil && existingCert.Status == "valid"
	// 若用户显式切换了 CA（如 Let's Encrypt <-> Google），即使本机尚未到期也不得跳过签发，避免张冠李戴。
	if caServer != m.getCertCAServer(ctx, domain) && !req.Force {
		hasDifferentCA := existingErr == nil
		if hasDifferentCA {
			issueArgs = append(issueArgs, "--force")
		}
	}
	// 传给 acme.sh 的真实环境变量需剔除仅用于日志脱敏的占位键。
	execEnv := filterExecEnv(env)
	issueRes := m.runAcme(ctx, execEnv, issueArgs...)
	logBuf.WriteString(redactSecrets(issueRes.Output, env) + "\n")
	if issueRes.Err != nil {
		if isAcmeIssueSkipped(issueRes) {
			logBuf.WriteString("[步骤 2/3] 检测到本机已存在有效证书，跳过重复签发，直接安装并登记\n")
		} else {
			if hasValidExisting {
				_ = m.Store.UpdateCertificateLog(ctx, existingCert.ID, existingCert.Status, redactSecrets(logBuf.String(), env), "")
			} else {
				_, _ = m.Store.UpsertCertificate(ctx, store.CertificateRecord{
					Domain:          domain,
					AltDomains:      altDomains,
					RootDomain:      rootDomain,
					Method:          method,
					DNSProvider:     dnsProvider,
					DNSCredentialID: credID,
					KeyType:         DefaultKeyLength,
					CertPath:        certPath,
					KeyPath:         keyPath,
					Status:          "error",
					LastLog:         redactSecrets(logBuf.String(), env),
				})
			}
			m.audit(ctx, req.Actor, req.ClientIP, "cert_issue_failed", fmt.Sprintf("签发证书 %s（%s）失败", domain, method))
			return CertView{}, &IssueError{
				Message: fmt.Sprintf("证书签发失败：%s", tailString(redactSecrets(issueRes.Output, env), 400)),
				Log:     redactSecrets(logBuf.String(), env),
			}
		}
	}

	// 3. 强制带 --ecc 安装到独立证书目录 /etc/ssl/vpshub/（绝不引用 ~/.acme.sh/）。
	installPrimary := issueDomains[0]
	installArgs := []string{
		"--install-cert",
		"-d", installPrimary,
		"--ecc",
		"--key-file", keyPath,
		"--fullchain-file", certPath,
		"--reloadcmd", m.reloadCmd(),
	}
	logBuf.WriteString(fmt.Sprintf("[步骤 3/3] 安装 ECC 证书至 %s 与 %s\n", certPath, keyPath))
	instRes := m.runAcme(ctx, nil, installArgs...)
	safeInstOut := redactSecrets(instRes.Output, env)
	logBuf.WriteString(safeInstOut + "\n")
	if instRes.Err != nil {
		if hasValidExisting {
			_ = m.Store.UpdateCertificateLog(ctx, existingCert.ID, existingCert.Status, redactSecrets(logBuf.String(), env), "")
		} else {
			_, _ = m.Store.UpsertCertificate(ctx, store.CertificateRecord{
				Domain:          domain,
				AltDomains:      altDomains,
				RootDomain:      rootDomain,
				Method:          method,
				DNSProvider:     dnsProvider,
				DNSCredentialID: credID,
				KeyType:         DefaultKeyLength,
				CertPath:        certPath,
				KeyPath:         keyPath,
				Status:          "error",
				LastLog:         redactSecrets(logBuf.String(), env),
			})
		}
		m.audit(ctx, req.Actor, req.ClientIP, "cert_install_failed", fmt.Sprintf("安装证书 %s 到独立目录失败", domain))
		return CertView{}, &IssueError{
			Message: fmt.Sprintf("证书安装落盘失败：%s", tailString(safeInstOut, 400)),
			Log:     redactSecrets(logBuf.String(), env),
		}
	}

	// 确保权限适合 caddy / xray / hysteria 读取（非 root 环境下允许忽略 chgrp）。
	_ = os.Chmod(certPath, 0o644)
	_ = os.Chmod(keyPath, 0o640)

	nowStr := m.now().UTC().Format(time.RFC3339)
	info := ParseCertFile(certPath, m.now())
	status := "missing"
	if info.ValidFile {
		status = "valid"
		if info.DaysRemaining < 0 {
			status = "expired"
		} else if info.DaysRemaining <= 15 {
			status = "expiring"
		}
	}

	saved, err := m.Store.UpsertCertificate(ctx, store.CertificateRecord{
		Domain:          domain,
		AltDomains:      altDomains,
		RootDomain:      rootDomain,
		Method:          method,
		DNSProvider:     dnsProvider,
		DNSCredentialID: credID,
		KeyType:         DefaultKeyLength,
		CertPath:        certPath,
		KeyPath:         keyPath,
		Status:          status,
		LastLog:         redactSecrets(logBuf.String(), env),
		LastIssuedAt:    nowStr,
		LastRenewedAt:   nowStr,
	})
	if err != nil {
		return CertView{}, err
	}
	m.setCertCAServer(ctx, saved.Domain, caServer)
	m.audit(ctx, req.Actor, req.ClientIP, "cert_issue", fmt.Sprintf("成功签发并安装证书 %s（CA：%s，方式：%s，路径：%s）", domain, caServer, method, certPath))
	used, _ := m.Store.CountSitesUsingCert(ctx, saved.Domain)
	provName := ""
	if saved.DNSProvider != "" {
		if sp, ok := FindProvider(saved.DNSProvider); ok {
			provName = sp.Name
		}
	}
	return CertView{
		CertificateRecord: saved,
		ProviderName:      provName,
		CAServer:          caServer,
		X509:              info,
		UsedBySites:       used,
		HasLog:            true,
	}, nil
}

// Renew 手动强制续签指定证书并重新解析到期时间。
func (m *Manager) Renew(ctx context.Context, id int64, actor, clientIP string) (CertView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	installed, _ := m.IsAcmeInstalled()
	if !installed {
		return CertView{}, errors.New("尚未安装 acme.sh，请先前往「软件商城」安装")
	}
	rec, err := m.Store.GetCertificate(ctx, id)
	if err != nil {
		return CertView{}, err
	}

	var env []string
	if rec.Method == MethodDNS {
		if rec.DNSProvider == ProviderGCloud {
			if err := m.checkGCloudCLI(); err != nil {
				return CertView{}, err
			}
		}
		var secrets map[string]string
		if rec.DNSCredentialID > 0 {
			cred, cerr := m.Store.GetDNSCredential(ctx, rec.DNSCredentialID)
			if cerr != nil {
				return CertView{}, fmt.Errorf("读取关联 DNS 凭证（ID=%d）失败: %w", rec.DNSCredentialID, cerr)
			}
			secrets = cred.Secrets
			if rec.DNSProvider == ProviderGCloud {
				if keyFile := strings.TrimSpace(secrets[GCloudAuthFileOverrideKey]); keyFile != "" {
					if _, statErr := os.Stat(keyFile); statErr != nil {
						return CertView{}, fmt.Errorf("Google Cloud Service Account 密钥文件缺失（%s），请在「1. DNS 配置」重新上传或粘贴", keyFile)
					}
				}
			}
		}
		env = buildProviderEnv(rec.DNSProvider, secrets)
	}

	targetDomain := rec.Domain
	if len(rec.AltDomains) > 0 && strings.HasPrefix(rec.Domain, "*.") {
		targetDomain = rec.AltDomains[0]
	}

	var logBuf strings.Builder
	logBuf.WriteString(fmt.Sprintf("[手动续签] %s — %s\n", m.now().UTC().Format(time.RFC3339), targetDomain))
	res := m.runAcme(ctx, filterExecEnv(env), "--renew", "-d", targetDomain, "--ecc", "--force")
	safeRenewOut := redactSecrets(res.Output, env)
	logBuf.WriteString(safeRenewOut + "\n")
	if res.Err != nil {
		_ = m.Store.UpdateCertificateLog(ctx, rec.ID, "error", redactSecrets(logBuf.String(), env), "")
		m.audit(ctx, actor, clientIP, "cert_renew_failed", fmt.Sprintf("手动续签证书 %s 失败", rec.Domain))
		m.notifyRenewFailed(ctx, rec.Domain, tailString(safeRenewOut, 400))
		return CertView{}, fmt.Errorf("证书续签失败：%s", tailString(safeRenewOut, 400))
	}

	// 续签后再次执行 --install-cert --ecc 保证落盘路径与重载命令一致。
	instRes := m.runAcme(ctx, nil,
		"--install-cert", "-d", targetDomain, "--ecc",
		"--key-file", rec.KeyPath,
		"--fullchain-file", rec.CertPath,
		"--reloadcmd", m.reloadCmd(),
	)
	safeInstOut := redactSecrets(instRes.Output, env)
	logBuf.WriteString(safeInstOut + "\n")
	if instRes.Err != nil {
		_ = m.Store.UpdateCertificateLog(ctx, rec.ID, "error", redactSecrets(logBuf.String(), env), "")
		m.audit(ctx, actor, clientIP, "cert_install_failed", fmt.Sprintf("续签后安装证书 %s 失败", rec.Domain))
		m.notifyRenewFailed(ctx, rec.Domain, tailString(safeInstOut, 400))
		return CertView{}, fmt.Errorf("续签后安装证书失败：%s", tailString(safeInstOut, 400))
	}

	_ = os.Chmod(rec.CertPath, 0o644)
	_ = os.Chmod(rec.KeyPath, 0o640)

	nowStr := m.now().UTC().Format(time.RFC3339)
	info := ParseCertFile(rec.CertPath, m.now())
	status := "missing"
	if info.ValidFile {
		status = "valid"
		if info.DaysRemaining < 0 {
			status = "expired"
		} else if info.DaysRemaining <= 15 {
			status = "expiring"
		}
	}
	_ = m.Store.UpdateCertificateLog(ctx, rec.ID, status, redactSecrets(logBuf.String(), env), nowStr)
	m.audit(ctx, actor, clientIP, "cert_renew", fmt.Sprintf("手动续签证书 %s 成功", rec.Domain))

	updated, err := m.Store.GetCertificate(ctx, id)
	if err != nil {
		return CertView{}, err
	}
	used, _ := m.Store.CountSitesUsingCert(ctx, updated.Domain)
	provName := ""
	if updated.DNSProvider != "" {
		if sp, ok := FindProvider(updated.DNSProvider); ok {
			provName = sp.Name
		}
	}
	return CertView{
		CertificateRecord: updated,
		ProviderName:      provName,
		CAServer:          m.getCertCAServer(ctx, updated.Domain),
		X509:              info,
		UsedBySites:       used,
		HasLog:            true,
	}, nil
}

// DeleteCertificate 删除证书记录（若正被站点引用则拦截，防止网站挂掉）。
func (m *Manager) DeleteCertificate(ctx context.Context, id int64, deleteFiles bool, actor, clientIP string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.Store.GetCertificate(ctx, id)
	if err != nil {
		return err
	}
	used, err := m.Store.CountSitesUsingCert(ctx, rec.Domain)
	if err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf("证书 %s 仍被 %d 个站点使用，请先在「网站管理」更换或删除相关站点", rec.Domain, used)
	}
	if err := m.Store.DeleteCertificate(ctx, id); err != nil {
		return err
	}
	if deleteFiles {
		base := filepath.Clean(m.certDir()) + string(os.PathSeparator)
		if cp := filepath.Clean(rec.CertPath); strings.HasPrefix(cp, base) {
			_ = os.Remove(cp)
		}
		if kp := filepath.Clean(rec.KeyPath); strings.HasPrefix(kp, base) {
			_ = os.Remove(kp)
		}
	}
	m.audit(ctx, actor, clientIP, "cert_delete", fmt.Sprintf("删除证书记录 %s（delete_files=%v）", rec.Domain, deleteFiles))
	return nil
}

func (m *Manager) notifyRenewFailed(ctx context.Context, domain, detail string) {
	if m.AlertFn == nil {
		return
	}
	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	subj := fmt.Sprintf("[VPS Hub 告警] SSL 证书续签失败：%s", domain)
	body := fmt.Sprintf("域名：%s\n时间（UTC）：%s\n错误摘要：\n%s\n", domain, m.now().UTC().Format(time.RFC3339), detail)
	_ = m.AlertFn(alertCtx, "cert_renew_failed", subj, body)
}

// Start 启动内建 SSL 证书自动续签调度器（弥补仅解压 acme.sh 时无系统 cron 的缺陷）。
func (m *Manager) Start() {
	m.stopMu.Lock()
	if m.stopCh != nil {
		m.stopMu.Unlock()
		return
	}
	ch := make(chan struct{})
	m.stopCh = ch
	m.stopMu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		// 启动后延迟 30 秒执行一次权限整理与系统 cron 自愈，之后每 12 小时触发 acme.sh --cron。
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		select {
		case <-ch:
			return
		case <-timer.C:
			m.ensureAcmeCronAndPerms()
			m.runAutoRenewTick()
		}

		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ch:
				return
			case <-ticker.C:
				m.runAutoRenewTick()
			}
		}
	}()
}

// Stop 安全停止自动续签后台协程。
func (m *Manager) Stop() {
	m.stopMu.Lock()
	ch := m.stopCh
	m.stopCh = nil
	m.stopMu.Unlock()
	if ch != nil {
		close(ch)
	}
	m.wg.Wait()
}

func (m *Manager) ensureAcmeCronAndPerms() {
	if installed, _ := m.IsAcmeInstalled(); !installed {
		return
	}
	home := m.acmeHome()
	_ = os.Chmod(home, 0o700)
	if info, err := os.Stat(filepath.Join(home, "account.conf")); err == nil && !info.IsDir() {
		_ = os.Chmod(filepath.Join(home, "account.conf"), 0o600)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = m.runAcme(ctx, nil, "--install-cronjob")
}

func (m *Manager) runAutoRenewTick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if installed, _ := m.IsAcmeInstalled(); !installed {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	res := m.runAcme(ctx, nil, "--cron")
	if res.Err != nil {
		safeOut := redactSecrets(res.Output, nil)
		m.audit(ctx, "system", "", "cert_renew_failed", "自动续签任务 acme.sh --cron 失败："+tailString(safeOut, 300))
		m.notifyRenewFailed(ctx, "acme.sh --cron", tailString(safeOut, 500))
	}
}

// ParseCertFile 使用 Go crypto/x509 真实解析 PEM 证书文件并计算剩余有效天数。
func ParseCertFile(certPath string, now time.Time) X509Info {
	if strings.TrimSpace(certPath) == "" {
		return X509Info{ParseError: "证书路径为空"}
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return X509Info{ParseError: err.Error()}
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return X509Info{ParseError: "证书文件不是有效的 PEM 格式"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return X509Info{ParseError: err.Error()}
	}
	rem := cert.NotAfter.Sub(now)
	days := int(rem.Hours() / 24)
	if rem < 0 && days == 0 {
		days = -1
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}
	names := make([]string, len(cert.DNSNames))
	copy(names, cert.DNSNames)
	return X509Info{
		Issuer:        issuer,
		Subject:       cert.Subject.CommonName,
		DNSNames:      names,
		NotBefore:     cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:      cert.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining: days,
		KeyAlgorithm:  cert.PublicKeyAlgorithm.String(),
		ValidFile:     true,
	}
}

// MatchCertForSite 从已有证书中查找可覆盖目标域名的精确证书或泛域名证书（精确优先）。
func MatchCertForSite(siteDomain string, certs []store.CertificateRecord) (store.CertificateRecord, bool) {
	target := strings.ToLower(strings.TrimSpace(siteDomain))
	// 1. 精确匹配主域名
	for _, c := range certs {
		if strings.EqualFold(c.Domain, target) {
			return c, true
		}
		for _, alt := range c.AltDomains {
			if strings.EqualFold(alt, target) {
				return c, true
			}
		}
	}
	// 2. 匹配同级泛域名 *.example.com
	if idx := strings.IndexByte(target, '.'); idx > 0 {
		wildcard := "*" + target[idx:]
		for _, c := range certs {
			if strings.EqualFold(c.Domain, wildcard) {
				return c, true
			}
		}
	}
	return store.CertificateRecord{}, false
}

func (m *Manager) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "certs", action, detail)
	}
}

var (
	privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	privateKeyJSONRe  = regexp.MustCompile(`"private_key"\s*:\s*"[^"]*"`)
	eabArgRe          = regexp.MustCompile(`(--eab-(?:kid|hmac-key)(?:\s+|=))([^\s]+)`)
)

func filterExecEnv(env []string) []string {
	if len(env) == 0 {
		return nil
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "__VPSHUB_REDACT__=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func redactSecrets(text string, env []string) string {
	out := text
	for _, kv := range env {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, val := parts[0], parts[1]
		if key == GCloudActiveConfigKey || key == GCloudProjectKey || key == GCloudAuthFileOverrideKey || key == GCloudADCEnvKey {
			continue
		}
		if len(val) >= 4 {
			out = strings.ReplaceAll(out, val, "[已脱敏]")
		}
	}
	out = privateKeyBlockRe.ReplaceAllString(out, "[已脱敏私钥]")
	out = privateKeyJSONRe.ReplaceAllString(out, `"private_key":"[已脱敏]"`)
	out = eabArgRe.ReplaceAllString(out, `${1}[已脱敏]`)
	return out
}

// isAcmeIssueSkipped 判断 acme.sh --issue 是否因“本机已存在有效且无需续签的证书”而跳过（退出码 2 或标准 Skipping 输出）。
func isAcmeIssueSkipped(res CmdResult) bool {
	if res.Err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(res.Err, &exitErr) && exitErr.ExitCode() == 2 {
		return true
	}
	out := res.Output
	if strings.Contains(out, "Skipping.") && (strings.Contains(out, "Domains not changed") || strings.Contains(out, "Next renewal time is:")) {
		return true
	}
	return false
}

func tailString(s string, max int) string {
	t := strings.TrimSpace(s)
	if len(t) <= max {
		return t
	}
	return "..." + t[len(t)-max:]
}
