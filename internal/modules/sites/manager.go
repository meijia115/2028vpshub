package sites

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/certs"
)

const (
	DefaultWebRootBase = "/var/www"
	DefaultXrayConfig  = "/usr/local/etc/xray/config.json"
	DefaultPHPBin      = "/usr/local/bin/php-fpm"
)

// SaveSiteRequest 描述新增或编辑站点的请求参数。
type SaveSiteRequest struct {
	ID                      int64             `json:"id"`
	Domain                  string            `json:"domain"`
	Mode                    string            `json:"mode"` // static | php | proxy
	Enabled                 *bool             `json:"enabled"`
	CertDomain              string            `json:"cert_domain"`
	RewriteTemplate         string            `json:"rewrite_template"`
	RewriteCustom           string            `json:"rewrite_custom"`
	PHPUploadMB             int               `json:"php_upload_mb"`
	PHPTimeoutSec           int               `json:"php_timeout_sec"`
	ProxyTemplate           string            `json:"proxy_template"`
	ProxyUpstream           string            `json:"proxy_upstream"`
	ProxyInsecureSkipVerify bool              `json:"proxy_insecure_skip_verify"`
	ProxyFlushInterval      string            `json:"proxy_flush_interval"`
	ProxyReadTimeoutSec     int               `json:"proxy_read_timeout_sec"`
	ProxyWriteTimeoutSec    int               `json:"proxy_write_timeout_sec"`
	ProxyMaxBodyMB          int               `json:"proxy_max_body_mb"`
	ProxyHeaders            map[string]string `json:"proxy_headers"`
	Notes                   string            `json:"notes"`
	Actor                   string            `json:"-"`
	ClientIP                string            `json:"-"`
}

// SiteMetaSnapshot 返回网站管理页初始化所需的环境状态、模板与可用证书。
type SiteMetaSnapshot struct {
	PHPInstalled     bool                      `json:"php_installed"`
	PHPSockPath      string                    `json:"php_sock_path"`
	WebRootBase      string                    `json:"web_root_base"`
	CaddyfilePath    string                    `json:"caddyfile_path"`
	PanelPort        int                       `json:"panel_port"`
	PanelBoundDomain string                    `json:"panel_bound_domain"`
	XrayHint         string                    `json:"xray_hint"`
	XrayReady        bool                      `json:"xray_ready"`
	RewriteTemplates []RewriteTemplate         `json:"rewrite_templates"`
	ProxyTemplates   []ProxyTemplate           `json:"proxy_templates"`
	Certificates     []store.CertificateRecord `json:"certificates"`
	Sites            []store.SiteRecord        `json:"sites"`
}

// Manager 封装模块 3（网站管理）完整核心逻辑。
type Manager struct {
	Store          *store.Store
	Audit          *audit.Logger
	WebRootBase    string
	WebrootDir     string
	CaddyfilePath  string
	CaddyBin       string
	PHPSockPath    string
	PHPBinPath     string
	XrayConfigPath string
	ValidateFn     func(tmpPath string) error
	ReloadFn       func() error
}

// NewManager 创建默认网站管理器。
func NewManager(st *store.Store, aud *audit.Logger) *Manager {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Manager{
		Store:          st,
		Audit:          aud,
		WebRootBase:    DefaultWebRootBase,
		WebrootDir:     DefaultAcmeWebroot,
		CaddyfilePath:  DefaultCaddyfilePath,
		CaddyBin:       DefaultCaddyBin,
		PHPSockPath:    DefaultPHPSock,
		PHPBinPath:     DefaultPHPBin,
		XrayConfigPath: DefaultXrayConfig,
	}
}

func (m *Manager) webRootBase() string {
	if strings.TrimSpace(m.WebRootBase) != "" {
		return m.WebRootBase
	}
	return DefaultWebRootBase
}

func (m *Manager) webrootDir() string {
	if strings.TrimSpace(m.WebrootDir) != "" {
		return m.WebrootDir
	}
	return DefaultAcmeWebroot
}

func (m *Manager) caddyfilePath() string {
	if strings.TrimSpace(m.CaddyfilePath) != "" {
		return m.CaddyfilePath
	}
	return DefaultCaddyfilePath
}

func (m *Manager) caddyBin() string {
	if strings.TrimSpace(m.CaddyBin) != "" {
		return m.CaddyBin
	}
	return DefaultCaddyBin
}

func (m *Manager) phpSockPath() string {
	if strings.TrimSpace(m.PHPSockPath) != "" {
		return m.PHPSockPath
	}
	return DefaultPHPSock
}

func (m *Manager) phpBinPath() string {
	if strings.TrimSpace(m.PHPBinPath) != "" {
		return m.PHPBinPath
	}
	return DefaultPHPBin
}

func (m *Manager) xrayConfigPath() string {
	if strings.TrimSpace(m.XrayConfigPath) != "" {
		return m.XrayConfigPath
	}
	return DefaultXrayConfig
}

// IsPHPInstalled 检查 PHP 8.3 FPM 是否已安装。
func (m *Manager) IsPHPInstalled() bool {
	if info, err := os.Stat(m.phpBinPath()); err == nil && !info.IsDir() {
		return true
	}
	if _, err := os.Stat(m.phpSockPath()); err == nil {
		return true
	}
	return false
}

// CheckXrayHint 只读检查 Xray 443 配置状态并返回温和提示（绝不修改 Xray 配置）。
func (m *Manager) CheckXrayHint() (ready bool, hint string) {
	raw, err := os.ReadFile(m.xrayConfigPath())
	if err != nil {
		return false, "尚未检测到 Xray 配置文件。网站已通过 Caddy 8443 就绪，稍后可在「代理服务」按需配置 443 入口并回落到本机站点（本操作不会自动改动 Xray）。"
	}
	var cfg struct {
		Inbounds []struct {
			Port           int `json:"port"`
			StreamSettings struct {
				RealitySettings struct {
					Target string `json:"target"`
					Dest   string `json:"dest"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return false, "无法解析现有 Xray 配置。请前往「代理服务」检查 443 入口是否已正确回落至 127.0.0.1:8443（本操作不会自动改动 Xray）。"
	}
	if len(cfg.Inbounds) == 0 {
		return false, "提示：Xray 443 当前尚未配置任何节点（初始无默认节点）。建好网站并签好证书后，可前往「代理服务」创建节点并一键下拉选择本机公开站点作为自偷伪装目标，系统绝不会强制改写 Xray 配置。"
	}
	for _, inb := range cfg.Inbounds {
		if inb.Port != 443 {
			continue
		}
		target := strings.TrimSpace(inb.StreamSettings.RealitySettings.Target)
		if target == "" {
			target = strings.TrimSpace(inb.StreamSettings.RealitySettings.Dest)
		}
		if target == "127.0.0.1:8443" {
			return true, ""
		}
	}
	return false, "提示：当前 Xray 443 尚未指向本机 Caddy（127.0.0.1:8443）。如需通过 443 正常访问网站并透传真实访客 IP，请前往「代理服务」手动将伪装回落切换为本机公开站点（建站不会强制自动改写 Xray）。"
}

// Snapshot 返回网站管理页面初始化快照。
func (m *Manager) Snapshot(ctx context.Context) (SiteMetaSnapshot, error) {
	sites, err := m.Store.ListSites(ctx)
	if err != nil {
		return SiteMetaSnapshot{}, err
	}
	allCerts, err := m.Store.ListCertificates(ctx)
	if err != nil {
		return SiteMetaSnapshot{}, err
	}
	settings, err := m.Store.LoadSettings(ctx)
	if err != nil {
		return SiteMetaSnapshot{}, err
	}
	xrayReady, xrayHint := m.CheckXrayHint()
	return SiteMetaSnapshot{
		PHPInstalled:     m.IsPHPInstalled(),
		PHPSockPath:      m.phpSockPath(),
		WebRootBase:      m.webRootBase(),
		CaddyfilePath:    m.caddyfilePath(),
		PanelPort:        settings.Port,
		PanelBoundDomain: settings.BoundDomain,
		XrayHint:         xrayHint,
		XrayReady:        xrayReady,
		RewriteTemplates: RewriteTemplates,
		ProxyTemplates:   BuildProxyTemplates(settings.Port),
		Certificates:     allCerts,
		Sites:            sites,
	}, nil
}

// PreviewCaddyfile 根据当前数据库站点列表渲染完整 Caddyfile 预览。
func (m *Manager) PreviewCaddyfile(ctx context.Context) (string, error) {
	sites, err := m.Store.ListSites(ctx)
	if err != nil {
		return "", err
	}
	return RenderCaddyfile(sites, RenderOptions{
		WebrootDir: m.webrootDir(),
		PHPSock:    m.phpSockPath(),
	})
}

// SaveSite 新增或修改站点，原子写入并校验 Caddyfile；若失败自动回滚且不破坏数据库与线上站点。
func (m *Manager) SaveSite(ctx context.Context, req SaveSiteRequest) (store.SiteRecord, string, error) {
	domain, err := certs.ValidateCertDomain(req.Domain, false)
	if err != nil {
		return store.SiteRecord{}, "", err
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != ModeStatic && mode != ModePHP && mode != ModeProxy {
		return store.SiteRecord{}, "", fmt.Errorf("不支持的建站模式：%q（仅支持 static / php / proxy）", req.Mode)
	}
	if mode == ModePHP && !m.IsPHPInstalled() {
		return store.SiteRecord{}, "", errors.New("尚未安装 PHP 8.3 FPM，请先前往「软件商城」一键安装后再创建 PHP 站点")
	}

	settings, err := m.Store.LoadSettings(ctx)
	if err != nil {
		return store.SiteRecord{}, "", err
	}
	allCerts, err := m.Store.ListCertificates(ctx)
	if err != nil {
		return store.SiteRecord{}, "", err
	}

	var certRec store.CertificateRecord
	if strings.TrimSpace(req.CertDomain) != "" {
		found := false
		for _, c := range allCerts {
			if strings.EqualFold(c.Domain, strings.TrimSpace(req.CertDomain)) {
				certRec = c
				found = true
				break
			}
		}
		if !found {
			return store.SiteRecord{}, "", fmt.Errorf("未找到所选证书 %q，请先在「SSL 证书」签发", req.CertDomain)
		}
	} else {
		matched, ok := certs.MatchCertForSite(domain, allCerts)
		if !ok {
			return store.SiteRecord{}, "", fmt.Errorf("域名 %s 尚未有可用证书（含泛域名匹配），请先前往「SSL 证书」签发", domain)
		}
		certRec = matched
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	rootDir := filepath.Join(m.webRootBase(), domain)
	rec := store.SiteRecord{
		ID:         req.ID,
		Domain:     domain,
		Mode:       mode,
		Enabled:    enabled,
		RootDir:    rootDir,
		CertDomain: certRec.Domain,
		CertPath:   certRec.CertPath,
		KeyPath:    certRec.KeyPath,
		Notes:      strings.TrimSpace(req.Notes),
	}

	if req.ID > 0 {
		existing, err := m.Store.GetSite(ctx, req.ID)
		if err != nil {
			return store.SiteRecord{}, "", err
		}
		rec.Domain = existing.Domain
		rec.RootDir = filepath.Join(m.webRootBase(), existing.Domain)
	}

	switch mode {
	case ModeStatic, ModePHP:
		rw := strings.ToLower(strings.TrimSpace(req.RewriteTemplate))
		if rw == "" {
			rw = RewriteNone
		}
		if _, ok := FindRewriteTemplate(rw); !ok {
			return store.SiteRecord{}, "", fmt.Errorf("不支持的伪静态模板：%q", rw)
		}
		rec.RewriteTemplate = rw
		rec.RewriteCustom = strings.TrimSpace(req.RewriteCustom)
		if mode == ModePHP {
			rec.PHPUploadMB = req.PHPUploadMB
			if rec.PHPUploadMB <= 0 {
				rec.PHPUploadMB = 32
			}
			if rec.PHPUploadMB > 1024 {
				return store.SiteRecord{}, "", errors.New("PHP 单站点上传上限不能超过 1024 MB")
			}
			rec.PHPTimeoutSec = req.PHPTimeoutSec
			if rec.PHPTimeoutSec <= 0 {
				rec.PHPTimeoutSec = 60
			}
			if rec.PHPTimeoutSec > 600 {
				return store.SiteRecord{}, "", errors.New("PHP 单站点超时不能超过 600 秒")
			}
		}

	case ModeProxy:
		tplID := strings.ToLower(strings.TrimSpace(req.ProxyTemplate))
		if tplID == "" {
			tplID = ProxyTemplateCustom
		}
		tpl, ok := FindProxyTemplate(tplID, settings.Port)
		if !ok {
			return store.SiteRecord{}, "", fmt.Errorf("不支持的反向代理模板：%q", tplID)
		}
		rec.ProxyTemplate = tpl.ID
		rec.IsPanel = tpl.IsPanel
		if rec.IsPanel && m.isXraySelfStealDomain(rec.Domain) {
			return store.SiteRecord{}, "", fmt.Errorf("域名 %s 当前正被 Xray 443 用作自偷伪装目标，不可直接绑定为面板入口（请先在「代理与分流」切换伪装目标）", rec.Domain)
		}
		rec.ProxyUpstream = strings.TrimSpace(req.ProxyUpstream)
		if rec.ProxyUpstream == "" {
			rec.ProxyUpstream = tpl.DefaultUpstream
		}
		if !strings.HasPrefix(rec.ProxyUpstream, "http://") && !strings.HasPrefix(rec.ProxyUpstream, "https://") {
			rec.ProxyUpstream = "http://" + rec.ProxyUpstream
		}
		rec.ProxyInsecureSkipVerify = req.ProxyInsecureSkipVerify || tpl.InsecureSkipVerify
		rec.ProxyFlushInterval = strings.TrimSpace(req.ProxyFlushInterval)
		if rec.ProxyFlushInterval == "" && tpl.ID == ProxyTemplateTeldrive {
			rec.ProxyFlushInterval = "-1"
		}
		rec.ProxyReadTimeoutSec = req.ProxyReadTimeoutSec
		if rec.ProxyReadTimeoutSec <= 0 {
			rec.ProxyReadTimeoutSec = tpl.ReadTimeoutSec
		}
		rec.ProxyWriteTimeoutSec = req.ProxyWriteTimeoutSec
		if rec.ProxyWriteTimeoutSec <= 0 {
			rec.ProxyWriteTimeoutSec = tpl.WriteTimeoutSec
		}
		rec.ProxyMaxBodyMB = req.ProxyMaxBodyMB
		if rec.ProxyMaxBodyMB < 0 {
			rec.ProxyMaxBodyMB = 0
		}
		rec.ProxyHeaders = map[string]string{}
		for k, v := range req.ProxyHeaders {
			kk := strings.TrimSpace(k)
			vv := strings.TrimSpace(v)
			if kk != "" && vv != "" {
				rec.ProxyHeaders[kk] = vv
			}
		}
	}

	// 准备站点根目录与默认占位页（仅静态/PHP 且目录为空时）。
	if mode == ModeStatic || mode == ModePHP {
		if err := os.MkdirAll(rec.RootDir, 0o755); err != nil {
			return store.SiteRecord{}, "", fmt.Errorf("创建站点目录 %s 失败: %w", rec.RootDir, err)
		}
		if err := writeDefaultIndexIfEmpty(rec.RootDir, rec.Domain, rec.Mode); err != nil {
			return store.SiteRecord{}, "", err
		}
		if mode == ModePHP {
			if err := writePHPUserINI(rec.RootDir, rec.PHPUploadMB, rec.PHPTimeoutSec); err != nil {
				return store.SiteRecord{}, "", err
			}
		}
	}

	// 构造包含本次变更后的完整站点集合，先校验 Caddyfile 再原子落盘与重载。
	currentSites, err := m.Store.ListSites(ctx)
	if err != nil {
		return store.SiteRecord{}, "", err
	}
	nextSites := make([]store.SiteRecord, 0, len(currentSites)+1)
	replaced := false
	for _, s := range currentSites {
		if (rec.ID > 0 && s.ID == rec.ID) || strings.EqualFold(s.Domain, rec.Domain) {
			nextSites = append(nextSites, rec)
			replaced = true
		} else {
			nextSites = append(nextSites, s)
		}
	}
	if !replaced {
		nextSites = append(nextSites, rec)
	}

	if err := m.applyCaddyfile(nextSites); err != nil {
		return store.SiteRecord{}, "", err
	}

	// Caddy 校验与重载成功后才提交数据库。
	saved, err := m.Store.SaveSite(ctx, rec)
	if err != nil {
		// 数据库落库异常时尽量回滚 Caddyfile 至原状态。
		_ = m.applyCaddyfile(currentSites)
		return store.SiteRecord{}, "", err
	}

	// 若使用 VPS Hub 面板反代模板，自动同步面板绑定域名字段（触发防锁死重置规则）。
	if saved.IsPanel {
		if err := m.Store.SetBoundDomain(ctx, saved.Domain); err != nil {
			return saved, "", fmt.Errorf("站点已创建，但同步面板绑定域名失败: %w", err)
		}
	}

	action := "site_create"
	if req.ID > 0 {
		action = "site_update"
	}
	m.audit(ctx, req.Actor, req.ClientIP, action, fmt.Sprintf("保存站点 %s（模式：%s，证书：%s，is_panel=%v）", saved.Domain, saved.Mode, saved.CertDomain, saved.IsPanel))

	_, xrayHint := m.CheckXrayHint()
	return saved, xrayHint, nil
}

// DeleteSite 删除站点并原子重载 Caddyfile（可选是否保留站点文件）。
func (m *Manager) DeleteSite(ctx context.Context, id int64, removeFiles bool, actor, clientIP string) error {
	target, err := m.Store.GetSite(ctx, id)
	if err != nil {
		return err
	}
	if target.IsPanel {
		return errors.New("当前站点已绑定为面板 HTTPS 访问入口（is_panel=true），禁止直接删除以防锁死；如需解除请先在「系统与安全」恢复 IP 访问并解绑域名")
	}
	currentSites, err := m.Store.ListSites(ctx)
	if err != nil {
		return err
	}
	remaining := make([]store.SiteRecord, 0, len(currentSites))
	for _, s := range currentSites {
		if s.ID != id {
			remaining = append(remaining, s)
		}
	}
	if err := m.applyCaddyfile(remaining); err != nil {
		return err
	}
	if err := m.Store.DeleteSite(ctx, id); err != nil {
		_ = m.applyCaddyfile(currentSites)
		return err
	}
	if removeFiles && (target.Mode == ModeStatic || target.Mode == ModePHP) {
		safeRoot := filepath.Clean(filepath.Join(m.webRootBase(), target.Domain))
		if strings.HasPrefix(safeRoot, filepath.Clean(m.webRootBase())+string(os.PathSeparator)) {
			_ = os.RemoveAll(safeRoot)
		}
	}
	m.audit(ctx, actor, clientIP, "site_delete", fmt.Sprintf("删除站点 %s（remove_files=%v）", target.Domain, removeFiles))
	return nil
}

// ExtractUploadedArchive 将上传的压缩包安全解压至指定站点的根目录 /var/www/<domain>。
func (m *Manager) ExtractUploadedArchive(ctx context.Context, id int64, archivePath, origName, actor, clientIP string) (ExtractResult, error) {
	site, err := m.Store.GetSite(ctx, id)
	if err != nil {
		return ExtractResult{}, err
	}
	if site.Mode != ModeStatic && site.Mode != ModePHP {
		return ExtractResult{}, errors.New("仅静态站点或 PHP 站点支持上传网站压缩包解压")
	}
	dest := filepath.Join(m.webRootBase(), site.Domain)
	res, err := SafeExtractArchive(archivePath, origName, dest)
	if err != nil {
		m.audit(ctx, actor, clientIP, "site_upload_blocked", fmt.Sprintf("站点 %s 上传解压被拦截：%v", site.Domain, err))
		return ExtractResult{}, err
	}
	if site.Mode == ModePHP {
		_ = writePHPUserINI(dest, site.PHPUploadMB, site.PHPTimeoutSec)
	}
	m.audit(ctx, actor, clientIP, "site_upload_extract", fmt.Sprintf("站点 %s 解压 %s 成功（文件=%d，剥离目录=%q）", site.Domain, origName, res.FilesExtracted, res.StrippedPrefix))
	return res, nil
}

func (m *Manager) applyCaddyfile(sites []store.SiteRecord) error {
	content, err := RenderCaddyfile(sites, RenderOptions{
		WebrootDir: m.webrootDir(),
		PHPSock:    m.phpSockPath(),
	})
	if err != nil {
		return err
	}

	validateFn := m.ValidateFn
	if validateFn == nil {
		caddyBin := m.caddyBin()
		validateFn = func(tmpPath string) error {
			// 临时文件名不以 Caddyfile 结尾，必须显式传入 --adapter caddyfile。
			cmd := exec.Command(caddyBin, "validate", "--config", tmpPath, "--adapter", "caddyfile")
			var buf bytes.Buffer
			cmd.Stdout = &buf
			cmd.Stderr = &buf
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("caddy validate 校验失败: %s", strings.TrimSpace(buf.String()))
			}
			// 通过 caddy adapt 复核渲染后的 JSON AST，确保持续满足 auto_https off 红线。
			adaptCmd := exec.Command(caddyBin, "adapt", "--config", tmpPath, "--adapter", "caddyfile")
			var adaptOut, adaptErr bytes.Buffer
			adaptCmd.Stdout = &adaptOut
			adaptCmd.Stderr = &adaptErr
			if err := adaptCmd.Run(); err == nil {
				if verr := verifyAdaptedCaddyJSON(adaptOut.Bytes()); verr != nil {
					return verr
				}
			}
			return nil
		}
	}

	reloadFn := m.ReloadFn
	if reloadFn == nil {
		reloadFn = func() error {
			cmd := exec.Command("systemctl", "reload", "caddy")
			var buf bytes.Buffer
			cmd.Stdout = &buf
			cmd.Stderr = &buf
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("平滑重载 Caddy 失败: %s", strings.TrimSpace(buf.String()))
			}
			return nil
		}
	}

	return atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:     m.caddyfilePath(),
		Content:  []byte(content),
		Perm:     0o644,
		Validate: validateFn,
		Reload:   reloadFn,
	})
}

func (m *Manager) isXraySelfStealDomain(domain string) bool {
	raw, err := os.ReadFile(m.xrayConfigPath())
	if err != nil {
		return false
	}
	var cfg struct {
		Inbounds []struct {
			Port           int `json:"port"`
			StreamSettings struct {
				RealitySettings struct {
					Target      string   `json:"target"`
					Dest        string   `json:"dest"`
					Xver        int      `json:"xver"`
					ServerNames []string `json:"serverNames"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return false
	}
	for _, inb := range cfg.Inbounds {
		if inb.Port != 443 {
			continue
		}
		rs := inb.StreamSettings.RealitySettings
		target := strings.TrimSpace(rs.Target)
		if target == "" {
			target = strings.TrimSpace(rs.Dest)
		}
		if target == "127.0.0.1:8443" && (rs.Xver == 1 || rs.Xver == 2) {
			for _, sn := range rs.ServerNames {
				if strings.EqualFold(strings.TrimSpace(sn), domain) {
					return true
				}
			}
		}
	}
	return false
}

func verifyAdaptedCaddyJSON(raw []byte) error {
	var parsed struct {
		Apps struct {
			TLS struct {
				Automation json.RawMessage `json:"automation"`
			} `json:"tls"`
			HTTP struct {
				Servers map[string]struct {
					AutomaticHTTPS *struct {
						Disable bool `json:"disable"`
					} `json:"automatic_https"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("解析 Caddy JSON AST 失败: %w", err)
	}
	for name, srv := range parsed.Apps.HTTP.Servers {
		if srv.AutomaticHTTPS == nil || !srv.AutomaticHTTPS.Disable {
			return fmt.Errorf("安全红线拦截：server %s 未禁用 auto_https", name)
		}
	}
	autoTrim := strings.TrimSpace(string(parsed.Apps.TLS.Automation))
	if autoTrim != "" && autoTrim != "null" {
		return errors.New("安全红线拦截：禁止 Caddy 配置自动证书申请策略")
	}
	return nil
}

func writeDefaultIndexIfEmpty(rootDir, domain, mode string) error {
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != ".user.ini" {
			return nil
		}
	}
	html := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>%s — 站点已就绪</title>
<style>body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{border:1px solid #30363d;background:#161b22;border-radius:10px;padding:28px 36px;max-width:520px}h1{margin:0 0 8px;font-size:20px}p{color:#8b949e;line-height:1.6;margin:0}</style>
</head>
<body><main><h1>%s 已成功创建</h1><p>当前模式：%s。请前往 VPS Hub 面板「网站管理」上传网站压缩包解压至本站点根目录。</p></main></body>
</html>
`, domain, domain, mode)
	return os.WriteFile(filepath.Join(rootDir, "index.html"), []byte(html), 0o644)
}

func writePHPUserINI(rootDir string, uploadMB, timeoutSec int) error {
	if uploadMB <= 0 {
		uploadMB = 32
	}
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	content := fmt.Sprintf("upload_max_filesize = %dM\npost_max_size = %dM\nmax_execution_time = %d\n",
		uploadMB, uploadMB+4, timeoutSec)
	return os.WriteFile(filepath.Join(rootDir, ".user.ini"), []byte(content), 0o644)
}

func (m *Manager) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "sites", action, detail)
	}
}
