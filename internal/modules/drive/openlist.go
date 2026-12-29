package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/sysops"
	"github.com/meijia115/2028vpshub/internal/modules/sites"
)

const (
	SettingOpenListConfig = "drive.openlist.config_json"

	// DefaultOpenListBin 与 software catalog.go 保持唯一真相源一致。
	DefaultOpenListBin       = "/opt/openlist/openlist"
	AltOpenListBin           = "/usr/local/bin/openlist"
	DefaultOpenListConfig    = "/opt/openlist/data/config.json"
	DefaultOpenListUnitPath  = "/etc/systemd/system/openlist.service"
	DefaultOpenListUnit      = "openlist.service"
	DefaultOpenListAddr      = "127.0.0.1:5244"
	DefaultOpenListPort      = 5244
	DefaultOpenListMountPath = "/Teldrive"
	DefaultOpenListRemark    = "Teldrive 2.0 (Rclone WebDAV)"
	DefaultOpenListTempDir   = "data/temp"
	OpenListWebDAVDriver     = "WebDav"
)

// OpenListConfig 持久化 OpenList 非敏感向导元数据（严禁保存管理员密码）。
type OpenListConfig struct {
	BoundDomain   string `json:"bound_domain,omitempty"`
	MountPath     string `json:"mount_path,omitempty"`
	Remark        string `json:"remark,omitempty"`
	LastMountPath string `json:"last_mount_path,omitempty"`
	LastMountedAt string `json:"last_mounted_at,omitempty"`
}

// OpenListMountPreview 透明展示给用户核对的 OpenList v4 原生 WebDAV 挂载表单参数。
type OpenListMountPreview struct {
	Driver                string `json:"driver"`
	MountPath             string `json:"mount_path"`
	Order                 int    `json:"order"`
	Remark                string `json:"remark"`
	CacheExpiration       int    `json:"cache_expiration"`
	WebProxy              bool   `json:"web_proxy"`
	WebDAVPolicy          string `json:"webdav_policy"`
	Vendor                string `json:"vendor"`
	Address               string `json:"address"`
	Username              string `json:"username"`
	Password              string `json:"password"`
	RootFolderPath        string `json:"root_folder_path"`
	TLSSkipVerify         bool   `json:"tls_insecure_skip_verify"`
	WebProxyExplain       string `json:"web_proxy_explain"`
	WebDAVPolicyExplain   string `json:"webdav_policy_explain"`
}

// OpenListView 返回给前端的 OpenList v4.2.10 状态视图。
type OpenListView struct {
	Installed      bool                 `json:"installed"`
	BinaryPath     string               `json:"binary_path"`
	ConfigPath     string               `json:"config_path"`
	ConfigExists   bool                 `json:"config_exists"`
	ConfigPerm     string               `json:"config_perm,omitempty"`
	UnitPath       string               `json:"unit_path"`
	ServiceStatus  string               `json:"service_status"`
	ServiceActive  bool                 `json:"service_active"`
	ListenAddress  string               `json:"listen_address"`
	LockedLocal    bool                 `json:"locked_local"`
	SiteURL        string               `json:"site_url"`
	TempDir        string               `json:"temp_dir"`
	BoundDomain    string               `json:"bound_domain"`
	LastMountPath  string               `json:"last_mount_path,omitempty"`
	LastMountedAt  string               `json:"last_mounted_at,omitempty"`
	TempDirWarning string               `json:"temp_dir_warning"`
	MountPreview   OpenListMountPreview `json:"mount_preview"`
}

// MountWebDAVRequest 一键通过 OpenList v4 HTTP API 创建/更新 WebDAV 挂载请求体。
// AdminPassword 仅在本次请求内存中用于换取临时 Token，绝不落盘或写入审计日志。
type MountWebDAVRequest struct {
	AdminUsername string `json:"admin_username"`
	AdminPassword string `json:"admin_password"`
	MountPath     string `json:"mount_path"`
	Remark        string `json:"remark"`
	Address       string `json:"address"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	RootFolder    string `json:"root_folder_path"`
	WebProxy      *bool  `json:"web_proxy"`
	WebDAVPolicy  string `json:"webdav_policy"`
	Overwrite     bool   `json:"overwrite"`
	Actor         string `json:"-"`
	ClientIP      string `json:"-"`
}

// MountWebDAVResult 返回 OpenList WebDAV 挂载执行结果。
type MountWebDAVResult struct {
	Action       string `json:"action"` // created | updated
	MountPath    string `json:"mount_path"`
	WebProxy     bool   `json:"web_proxy"`
	WebDAVPolicy string `json:"webdav_policy"`
	Address      string `json:"address"`
	Message      string `json:"message"`
}

type openListAPIResp struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type openListStorageItem struct {
	ID        int64  `json:"id"`
	MountPath string `json:"mount_path"`
	Driver    string `json:"driver"`
	Status    string `json:"status"`
}

func (m *Manager) openListBin() string {
	if strings.TrimSpace(m.OpenListBin) != "" {
		return m.OpenListBin
	}
	if fileExists(DefaultOpenListBin) {
		return DefaultOpenListBin
	}
	if fileExists(AltOpenListBin) {
		return AltOpenListBin
	}
	return DefaultOpenListBin
}

func (m *Manager) openListConfigPath() string {
	if strings.TrimSpace(m.OpenListConfigPath) != "" {
		return m.OpenListConfigPath
	}
	return DefaultOpenListConfig
}

func (m *Manager) openListUnitPath() string {
	if strings.TrimSpace(m.OpenListUnitPath) != "" {
		return m.OpenListUnitPath
	}
	return DefaultOpenListUnitPath
}

func (m *Manager) openListUnit() string {
	if strings.TrimSpace(m.OpenListUnit) != "" {
		return m.OpenListUnit
	}
	return DefaultOpenListUnit
}

func (m *Manager) openListAPIURL() string {
	if strings.TrimSpace(m.OpenListAPIURL) != "" {
		return strings.TrimRight(strings.TrimSpace(m.OpenListAPIURL), "/")
	}
	return "http://" + DefaultOpenListAddr
}

func (m *Manager) openListClient() *http.Client {
	if m.HTTPClient != nil {
		return m.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (m *Manager) loadOpenListConfig(ctx context.Context) OpenListConfig {
	cfg := OpenListConfig{
		MountPath: DefaultOpenListMountPath,
		Remark:    DefaultOpenListRemark,
	}
	if m.Store != nil {
		if raw, ok, err := m.Store.GetSetting(ctx, SettingOpenListConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
			var saved OpenListConfig
			if json.Unmarshal([]byte(raw), &saved) == nil {
				if strings.TrimSpace(saved.BoundDomain) != "" {
					cfg.BoundDomain = strings.TrimSpace(saved.BoundDomain)
				}
				if strings.TrimSpace(saved.MountPath) != "" {
					cfg.MountPath = strings.TrimSpace(saved.MountPath)
				}
				if strings.TrimSpace(saved.Remark) != "" {
					cfg.Remark = strings.TrimSpace(saved.Remark)
				}
				cfg.LastMountPath = strings.TrimSpace(saved.LastMountPath)
				cfg.LastMountedAt = strings.TrimSpace(saved.LastMountedAt)
			}
		}
		if cfg.BoundDomain == "" {
			if list, err := m.Store.ListSites(ctx); err == nil {
				for _, item := range list {
					if item.Mode == sites.ModeProxy && item.ProxyTemplate == sites.ProxyTemplateOpenList {
						cfg.BoundDomain = item.Domain
						break
					}
				}
			}
		}
	}
	return cfg
}

func (m *Manager) persistOpenListConfig(ctx context.Context, cfg OpenListConfig) error {
	if m.Store == nil {
		return nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(ctx, SettingOpenListConfig, string(b))
}

func readOpenListJSONState(path string) (listenAddr string, lockedLocal bool, siteURL, tempDir string) {
	listenAddr = DefaultOpenListAddr
	tempDir = DefaultOpenListTempDir
	b, err := os.ReadFile(path)
	if err != nil {
		return listenAddr, false, "", tempDir
	}
	var doc map[string]any
	if json.Unmarshal(b, &doc) != nil {
		return listenAddr, false, "", tempDir
	}
	if s, ok := doc["site_url"].(string); ok {
		siteURL = strings.TrimSpace(s)
	}
	if t, ok := doc["temp_dir"].(string); ok && strings.TrimSpace(t) != "" {
		tempDir = strings.TrimSpace(t)
	}
	scheme, ok := doc["scheme"].(map[string]any)
	if !ok {
		return listenAddr, false, siteURL, tempDir
	}
	addrStr, _ := scheme["address"].(string)
	addrStr = strings.TrimSpace(addrStr)
	httpPort := intFromAny(scheme["http_port"], DefaultOpenListPort)
	httpsPort := intFromAny(scheme["https_port"], -1)
	forceHTTPS, _ := scheme["force_https"].(bool)
	if addrStr != "" {
		listenAddr = net.JoinHostPort(addrStr, fmt.Sprintf("%d", httpPort))
	} else {
		listenAddr = fmt.Sprintf(":%d", httpPort)
	}
	ip := net.ParseIP(addrStr)
	lockedLocal = ip != nil && ip.IsLoopback() && httpPort > 0 && httpsPort == -1 && !forceHTTPS
	return listenAddr, lockedLocal, siteURL, tempDir
}

func intFromAny(v any, fallback int) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return fallback
	}
}

func (m *Manager) buildOpenListView(ctx context.Context, cfg OpenListConfig, wdCfg WebDAVConfig) OpenListView {
	bin := m.openListBin()
	confPath := m.openListConfigPath()
	st := m.queryUnit(ctx, m.openListUnit())
	listenAddr, lockedLocal, siteURL, tempDir := readOpenListJSONState(confPath)

	addr := wdCfg.Addr
	if strings.TrimSpace(addr) == "" {
		addr = DefaultWebDAVAddr
	}
	preview := OpenListMountPreview{
		Driver:              OpenListWebDAVDriver,
		MountPath:           normalizeMountPath(cfg.MountPath),
		Order:               0,
		Remark:              defaultStr(cfg.Remark, DefaultOpenListRemark),
		CacheExpiration:     30,
		WebProxy:            true,
		WebDAVPolicy:        "native_proxy",
		Vendor:              "other",
		Address:             "http://" + addr,
		Username:            wdCfg.Username,
		Password:            maskSecret(wdCfg.Password),
		RootFolderPath:      "/",
		TLSSkipVerify:       false,
		WebProxyExplain:     "必须开启！否则浏览器点击下载时会被跳转到本机 127.0.0.1:5245 内网地址导致打不开。",
		WebDAVPolicyExplain: "推荐 native_proxy（本地代理）：所有流量经 OpenList 转发给本机 WebDAV 桥接，避免暴露内网地址。",
	}

	return OpenListView{
		Installed:      fileExists(bin),
		BinaryPath:     bin,
		ConfigPath:     confPath,
		ConfigExists:   fileExists(confPath),
		ConfigPerm:     filePerm(confPath),
		UnitPath:       m.openListUnitPath(),
		ServiceStatus:  unitStateLabel(st),
		ServiceActive:  st.IsRunning(),
		ListenAddress:  listenAddr,
		LockedLocal:    lockedLocal,
		SiteURL:        siteURL,
		TempDir:        tempDir,
		BoundDomain:    cfg.BoundDomain,
		LastMountPath:  cfg.LastMountPath,
		LastMountedAt:  cfg.LastMountedAt,
		TempDirWarning: "注意：OpenList 的 data/temp 目录在每次重启服务时都会被自动清空，切勿在其中存放任何永久文件！",
		MountPreview:   preview,
	}
}

// LockOpenListConfig 合并锁定 /opt/openlist/data/config.json 仅监听 127.0.0.1:5244，保留其他已有字段。
func (m *Manager) LockOpenListConfig(ctx context.Context, actor, clientIP string) (OpenListView, error) {
	cfg := m.loadOpenListConfig(ctx)
	confPath := m.openListConfigPath()

	doc := map[string]any{}
	if b, err := os.ReadFile(confPath); err == nil && len(bytes.TrimSpace(b)) > 0 {
		if err := json.Unmarshal(b, &doc); err != nil {
			return OpenListView{}, fmt.Errorf("现有 OpenList config.json 格式损坏，已拦截覆盖：%w", err)
		}
	} else {
		// 对齐 docs/vps_hub_software_config_guide.md §10.1 最小初始化结构
		doc["database"] = map[string]any{
			"type":         "sqlite3",
			"db_file":      "data/data.db",
			"table_prefix": "x_",
		}
		doc["log"] = map[string]any{
			"enable":      true,
			"name":        "data/log/log.log",
			"max_size":    50,
			"max_backups": 5,
			"max_age":     14,
		}
	}

	scheme, ok := doc["scheme"].(map[string]any)
	if !ok || scheme == nil {
		scheme = map[string]any{}
	}
	scheme["address"] = "127.0.0.1"
	scheme["http_port"] = DefaultOpenListPort
	scheme["https_port"] = -1
	scheme["force_https"] = false
	doc["scheme"] = scheme

	if td, ok := doc["temp_dir"].(string); !ok || strings.TrimSpace(td) == "" {
		doc["temp_dir"] = DefaultOpenListTempDir
	}
	if cfg.BoundDomain != "" {
		doc["site_url"] = "https://" + cfg.BoundDomain
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return OpenListView{}, err
	}
	encoded = append(encoded, '\n')

	if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
		return OpenListView{}, fmt.Errorf("创建 OpenList 配置目录失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    confPath,
		Content: encoded,
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			raw, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			var check map[string]any
			return json.Unmarshal(raw, &check)
		},
	}); err != nil {
		return OpenListView{}, err
	}

	// 若服务已运行，则平滑重启让本机回环锁定生效
	if fileExists(m.openListBin()) {
		st := m.queryUnit(ctx, m.openListUnit())
		if st.IsRunning() {
			if err := m.controlUnit(ctx, m.openListUnit(), "restart"); err != nil {
				return OpenListView{}, fmt.Errorf("配置已锁定为 127.0.0.1:5244，但重启 %s 失败：%w", m.openListUnit(), err)
			}
		}
	}

	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "openlist_lock_config", "address=127.0.0.1:5244 https_port=-1")
	}
	return m.buildOpenListView(ctx, cfg, m.loadWebDAVConfig(ctx)), nil
}

// ControlOpenList 启停/重启 openlist.service。
func (m *Manager) ControlOpenList(ctx context.Context, action, actor, clientIP string) (sysops.UnitStatus, error) {
	act, err := sysops.ValidateControlAction(action)
	if err != nil {
		return sysops.UnitStatus{}, err
	}
	if err := m.controlUnit(ctx, m.openListUnit(), act); err != nil {
		return sysops.UnitStatus{}, err
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "openlist_service_"+act, m.openListUnit())
	}
	return m.queryUnit(ctx, m.openListUnit()), nil
}

// BindOpenListDomain 复用网站管理 openlist 反代模板一键绑定域名。
func (m *Manager) BindOpenListDomain(ctx context.Context, domain, certDomain, actor, clientIP string) (store.SiteRecord, string, error) {
	if m.Sites == nil {
		return store.SiteRecord{}, "", errors.New("网站管理服务未初始化")
	}
	upstream := "http://" + DefaultOpenListAddr
	site, xrayHint, err := m.Sites.SaveSite(ctx, sites.SaveSiteRequest{
		Domain:               domain,
		Mode:                 sites.ModeProxy,
		CertDomain:           certDomain,
		ProxyTemplate:        sites.ProxyTemplateOpenList,
		ProxyUpstream:        upstream,
		ProxyFlushInterval:   "-1",
		ProxyReadTimeoutSec:  3600,
		ProxyWriteTimeoutSec: 3600,
		Notes:                "由网盘向导一键绑定（OpenList v4.2.10）",
		Actor:                actor,
		ClientIP:             clientIP,
	})
	if err != nil {
		return store.SiteRecord{}, "", err
	}
	cfg := m.loadOpenListConfig(ctx)
	cfg.BoundDomain = site.Domain
	_ = m.persistOpenListConfig(ctx, cfg)

	// 若 config.json 已存在，无损同步 site_url
	if fileExists(m.openListConfigPath()) {
		_, _ = m.syncOpenListSiteURL(m.openListConfigPath(), "https://"+site.Domain)
	}
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "drive", "openlist_bind_domain", fmt.Sprintf("domain=%s upstream=%s flush_interval=-1", site.Domain, upstream))
	}
	return site, xrayHint, nil
}

func (m *Manager) syncOpenListSiteURL(confPath, siteURL string) (bool, error) {
	b, err := os.ReadFile(confPath)
	if err != nil {
		return false, err
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return false, err
	}
	if cur, _ := doc["site_url"].(string); cur == siteURL {
		return false, nil
	}
	doc["site_url"] = siteURL
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	encoded = append(encoded, '\n')
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    confPath,
		Content: encoded,
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			raw, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			var check map[string]any
			return json.Unmarshal(raw, &check)
		},
	}); err != nil {
		return false, err
	}
	return true, nil
}

func normalizeMountPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return DefaultOpenListMountPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func validateMountPath(raw string) (string, error) {
	p := normalizeMountPath(raw)
	if p == "/" {
		return "", errors.New("挂载路径不能为根路径 /，建议填写如 /Teldrive")
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "\r\n\\") {
		return "", errors.New("挂载路径包含非法字符")
	}
	return p, nil
}

// MountOpenListWebDAV 调用 OpenList v4 官方 HTTP API 登录并创建/更新本地 WebDAV 挂载。
func (m *Manager) MountOpenListWebDAV(ctx context.Context, req MountWebDAVRequest) (MountWebDAVResult, error) {
	adminUser := strings.TrimSpace(req.AdminUsername)
	adminPass := req.AdminPassword
	if adminUser == "" || adminPass == "" {
		return MountWebDAVResult{}, errors.New("请先填写你刚在 OpenList 网页自助设置的管理员用户名与密码（仅本次内存调用，绝不保存）")
	}
	mountPath, err := validateMountPath(req.MountPath)
	if err != nil {
		return MountWebDAVResult{}, err
	}

	wdCfg := m.loadWebDAVConfig(ctx)
	davAddr := strings.TrimSpace(req.Address)
	if davAddr == "" {
		davAddr = "http://" + wdCfg.Addr
	}
	u, err := url.Parse(davAddr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return MountWebDAVResult{}, fmt.Errorf("WebDAV 地址 %q 格式不正确（示例 http://127.0.0.1:5245）", davAddr)
	}
	if u.User != nil {
		return MountWebDAVResult{}, errors.New("WebDAV 地址严禁内嵌用户名或密码")
	}
	hostOnly := strings.TrimSpace(u.Hostname())
	hostIP := net.ParseIP(hostOnly)
	if !strings.EqualFold(hostOnly, "localhost") && (hostIP == nil || !hostIP.IsLoopback()) {
		return MountWebDAVResult{}, errors.New("安全策略限制：OpenList WebDAV 挂载目标仅允许本机回环地址（127.0.0.1 / ::1 / localhost），防止本地密码外泄或内网代理")
	}
	cleanURL := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}
	sanitizedDavAddr := cleanURL.String()

	davUser := strings.TrimSpace(req.Username)
	if davUser == "" {
		davUser = wdCfg.Username
	}
	davPass := req.Password
	if davPass == "" || davPass == maskSecret(wdCfg.Password) {
		davPass = wdCfg.Password
	}
	rootFolder := strings.TrimSpace(req.RootFolder)
	if rootFolder == "" {
		rootFolder = "/"
	}
	remark := strings.TrimSpace(req.Remark)
	if remark == "" {
		remark = DefaultOpenListRemark
	}

	// OpenList v4 对接本机 127.0.0.1:5245 默认必须开启 web_proxy 与 native_proxy，
	// 防止浏览器下载时被 302 重定向到内网回环地址打不开。
	webProxy := true
	if req.WebProxy != nil {
		webProxy = *req.WebProxy
	}
	webdavPolicy := strings.TrimSpace(req.WebDAVPolicy)
	if webdavPolicy == "" {
		webdavPolicy = "native_proxy"
	}
	switch webdavPolicy {
	case "native_proxy", "302_redirect", "use_proxy_url":
	default:
		return MountWebDAVResult{}, fmt.Errorf("不支持的 webdav_policy：%s", webdavPolicy)
	}

	baseURL := m.openListAPIURL()
	token, err := m.openListLogin(ctx, baseURL, adminUser, adminPass)
	if err != nil {
		return MountWebDAVResult{}, err
	}

	// 预检是否已存在同名挂载路径（严禁静默吞掉列表查询错误）
	items, listErr := m.openListListStorages(ctx, baseURL, token)
	if listErr != nil {
		return MountWebDAVResult{}, fmt.Errorf("读取 OpenList 现有存储列表失败：%w", listErr)
	}
	var existingID int64
	for _, it := range items {
		if normalizeMountPath(it.MountPath) == mountPath {
			existingID = it.ID
			break
		}
	}
	if existingID > 0 && !req.Overwrite {
		return MountWebDAVResult{}, fmt.Errorf("OpenList 中已存在挂载路径 %s（ID=%d），如需更新配置请勾选「覆盖更新同名挂载」后重试", mountPath, existingID)
	}

	// OpenList v4.2.10 WebDav 标准 addition 仅保留 6 个字段，且须为 JSON 编码后的字符串
	additionMap := map[string]any{
		"vendor":                   "other",
		"address":                  sanitizedDavAddr,
		"username":                 davUser,
		"password":                 davPass,
		"root_folder_path":         rootFolder,
		"tls_insecure_skip_verify": false,
	}
	additionJSON, err := json.Marshal(additionMap)
	if err != nil {
		return MountWebDAVResult{}, err
	}

	payload := map[string]any{
		"mount_path":       mountPath,
		"order":            0,
		"remark":           remark,
		"cache_expiration": 30,
		"web_proxy":        webProxy,
		"webdav_policy":    webdavPolicy,
		"down_proxy_url":   "",
		"driver":           OpenListWebDAVDriver,
		"addition":         string(additionJSON),
	}

	endpoint := "/api/admin/storage/create"
	action := "created"
	if existingID > 0 && req.Overwrite {
		payload["id"] = existingID
		endpoint = "/api/admin/storage/update"
		action = "updated"
	}

	if err := m.openListAdminPost(ctx, baseURL, token, endpoint, payload); err != nil {
		return MountWebDAVResult{}, err
	}

	olCfg := m.loadOpenListConfig(ctx)
	olCfg.MountPath = mountPath
	olCfg.Remark = remark
	olCfg.LastMountPath = mountPath
	olCfg.LastMountedAt = time.Now().UTC().Format(time.RFC3339)
	_ = m.persistOpenListConfig(ctx, olCfg)

	if m.Audit != nil {
		_ = m.Audit.Log(ctx, req.Actor, req.ClientIP, "drive", "openlist_mount_webdav",
			fmt.Sprintf("action=%s mount_path=%s address=%s web_proxy=%t policy=%s", action, mountPath, sanitizedDavAddr, webProxy, webdavPolicy))
	}

	msg := fmt.Sprintf("已成功挂载 WebDAV 存储 %s（web_proxy=%t，policy=%s）", mountPath, webProxy, webdavPolicy)
	if action == "updated" {
		msg = fmt.Sprintf("已成功覆盖更新 WebDAV 存储 %s（web_proxy=%t，policy=%s）", mountPath, webProxy, webdavPolicy)
	}
	return MountWebDAVResult{
		Action:       action,
		MountPath:    mountPath,
		WebProxy:     webProxy,
		WebDAVPolicy: webdavPolicy,
		Address:      sanitizedDavAddr,
		Message:      msg,
	}, nil
}

func (m *Manager) openListLogin(ctx context.Context, baseURL, username, password string) (string, error) {
	body, err := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.openListClient().Do(req)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			return "", fmt.Errorf("无法连接本机 OpenList（%s）：请确认 openlist.service 已启动运行", baseURL)
		}
		return "", fmt.Errorf("请求 OpenList 登录接口失败：%w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var apiResp openListAPIResp
	if err := json.Unmarshal(raw, &apiResp); err != nil {
		return "", fmt.Errorf("OpenList 登录接口返回非 JSON 内容（HTTP %d）", resp.StatusCode)
	}
	if apiResp.Code != 200 {
		msg := strings.TrimSpace(apiResp.Message)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d / code=%d", resp.StatusCode, apiResp.Code)
		}
		return "", fmt.Errorf("OpenList 管理员登录失败（%s）：请核对网页端设置的用户名与密码是否正确", msg)
	}
	var data struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(apiResp.Data, &data); err != nil || strings.TrimSpace(data.Token) == "" {
		return "", errors.New("OpenList 登录成功但未返回有效 Token，请确认当前版本为 v4.2.10")
	}
	return strings.TrimSpace(data.Token), nil
}

func (m *Manager) openListListStorages(ctx context.Context, baseURL, token string) ([]openListStorageItem, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/admin/storage/list?page=1&per_page=200", nil)
	if err != nil {
		return nil, err
	}
	// OpenList/AList v4 规范：Authorization 直接传原始 JWT，不带 Bearer 前缀
	req.Header.Set("Authorization", token)
	resp, err := m.openListClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var apiResp openListAPIResp
	if err := json.Unmarshal(raw, &apiResp); err != nil || apiResp.Code != 200 {
		return nil, errors.New("读取 OpenList 存储列表失败")
	}
	var data struct {
		Content []openListStorageItem `json:"content"`
	}
	if err := json.Unmarshal(apiResp.Data, &data); err != nil {
		return nil, err
	}
	return data.Content, nil
}

func (m *Manager) openListAdminPost(ctx context.Context, baseURL, token, endpoint string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", token)
	resp, err := m.openListClient().Do(req)
	if err != nil {
		return fmt.Errorf("调用 OpenList 接口 %s 失败：%w", endpoint, err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var apiResp openListAPIResp
	if err := json.Unmarshal(raw, &apiResp); err != nil {
		return fmt.Errorf("OpenList 接口 %s 返回非 JSON 内容（HTTP %d）", endpoint, resp.StatusCode)
	}
	if apiResp.Code != 200 {
		msg := strings.TrimSpace(apiResp.Message)
		if msg == "" {
			msg = fmt.Sprintf("code=%d", apiResp.Code)
		}
		return fmt.Errorf("OpenList 接口 %s 返回错误（%s）", endpoint, msg)
	}
	return nil
}

// syncAria2SettingsToOpenList 按 OpenList v4 规范提交 JSON 数组同步 aria2_uri 与 aria2_secret。
func (m *Manager) syncAria2SettingsToOpenList(ctx context.Context, adminUser, adminPass, aria2URI, aria2Secret string) error {
	baseURL := m.openListAPIURL()
	token, err := m.openListLogin(ctx, baseURL, adminUser, adminPass)
	if err != nil {
		return err
	}
	items := []map[string]string{
		{"key": "aria2_uri", "value": aria2URI},
		{"key": "aria2_secret", "value": aria2Secret},
	}
	return m.openListAdminPost(ctx, baseURL, token, "/api/admin/setting/save", items)
}
