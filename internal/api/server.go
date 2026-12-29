package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/backup"
	"github.com/meijia115/2028vpshub/internal/modules/certs"
	"github.com/meijia115/2028vpshub/internal/modules/dashboard"
	"github.com/meijia115/2028vpshub/internal/modules/drive"
	"github.com/meijia115/2028vpshub/internal/modules/firewall"
	"github.com/meijia115/2028vpshub/internal/modules/keepalive"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
	"github.com/meijia115/2028vpshub/internal/modules/proxy"
	"github.com/meijia115/2028vpshub/internal/modules/routing"
	"github.com/meijia115/2028vpshub/internal/modules/sites"
)

const sessionCookieName = "vpshub_session"

type contextKey string

const sessionContextKey contextKey = "vpshub_session_ctx"

// CaptchaVerifier 抽象 Cloudflare Turnstile / Google reCAPTCHA 校验器（便于单元测试注入模拟实现）。
type CaptchaVerifier interface {
	Verify(ctx context.Context, provider, secret, token, remoteIP string) error
}

// Options 配置 API Server 依赖项。
type Options struct {
	Store           *store.Store
	Audit           *audit.Logger
	WebFS           fs.FS
	Version         string
	Commit          string
	CaptchaVerifier CaptchaVerifier
	// PortChecker 允许单元测试注入自定义端口占用检查函数。
	PortChecker func(host string, port int) error
	// Dashboard 允许注入定制的仪表盘 Handler（为空时自动创建默认实例）。
	Dashboard *dashboard.Handler
	// Firewall 允许注入定制的防火墙 Handler（为空时自动创建默认实例）。
	Firewall *firewall.Handler
	// AppStore 允许注入定制的软件商城 Handler（为空时自动创建默认实例）。
	AppStore *appstore.Handler
	// Certs 允许注入定制的 SSL 证书 Handler（为空时自动创建默认实例）。
	Certs *certs.Handler
	// Sites 允许注入定制的网站管理 Handler（为空时自动创建默认实例）。
	Sites *sites.Handler
	// Proxy 允许注入定制的代理服务（Xray）Handler（为空时自动创建默认实例）。
	Proxy *proxy.Handler
	// Hysteria 允许注入定制的 Hysteria 2 Handler（为空时自动创建默认实例）。
	Hysteria *proxy.HysteriaHandler
	// Notify 允许注入定制的邮件通知 Handler（为空时自动创建默认实例）。
	Notify *notify.Handler
	// Routing 允许注入定制的分流与防超额 Handler（为空时自动创建默认实例）。
	Routing *routing.Handler
	// Drive 允许注入定制的网盘与离线下载 Handler（为空时自动创建默认实例）。
	Drive *drive.Handler
	// Keepalive 允许注入定制的网站自动保活 Handler（为空时自动创建默认实例）。
	Keepalive *keepalive.Handler
	// Backup 允许注入定制的多地加密备份与换机还原 Handler（为空时自动创建默认实例）。
	Backup *backup.Handler
	// OnLoginBruteforce 在同一 IP 触发防爆破锁定时异步触发告警（可选）。
	OnLoginBruteforce func(ctx context.Context, clientIP, username string, failCount, lockoutMinutes int)
	// FirewallPortSync 在修改面板端口前联动放行新端口；返回 (synced, notice, err)。
	FirewallPortSync func(ctx context.Context, newPort int) (bool, string, error)
}

// Server 提供入口路径隔离、登录鉴权、2FA、人机验证、仪表盘、软件商城、防火墙、设置与审计日志 API。
type Server struct {
	store             *store.Store
	audit             *audit.Logger
	webSubFS          fs.FS
	version           string
	commit            string
	captchaVerifier   CaptchaVerifier
	portChecker       func(host string, port int) error
	dashboard         *dashboard.Handler
	firewall          *firewall.Handler
	appstore          *appstore.Handler
	certs             *certs.Handler
	sites             *sites.Handler
	proxy             *proxy.Handler
	hysteria          *proxy.HysteriaHandler
	notify            *notify.Handler
	routing           *routing.Handler
	drive             *drive.Handler
	keepalive         *keepalive.Handler
	backup            *backup.Handler
	onLoginBruteforce func(ctx context.Context, clientIP, username string, failCount, lockoutMinutes int)
	firewallPortSync  func(ctx context.Context, newPort int) (bool, string, error)
	mux               *http.ServeMux
}

// NewServer 创建并装配全部 M1.1 HTTP 路由。
func NewServer(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("api.Server 需要有效的 Store")
	}
	aud := opts.Audit
	if aud == nil {
		aud = audit.New(opts.Store)
	}
	cv := opts.CaptchaVerifier
	if cv == nil {
		cv = &HTTPCaptchaVerifier{Client: &http.Client{Timeout: 10 * time.Second}}
	}
	pc := opts.PortChecker
	if pc == nil {
		pc = config.CheckPortAvailable
	}
	var subFS fs.FS
	if opts.WebFS != nil {
		if sub, err := fs.Sub(opts.WebFS, "web"); err == nil {
			subFS = sub
		} else {
			subFS = opts.WebFS
		}
	}

	identityFn := func(r *http.Request) (string, string) {
		return currentSession(r).Username, extractClientIP(r)
	}
	dash := opts.Dashboard
	if dash == nil {
		dash = dashboard.NewHandler(opts.Store, aud, identityFn)
	} else if dash.Identity == nil {
		dash.Identity = identityFn
	}
	fw := opts.Firewall
	if fw == nil {
		fw = firewall.NewHandler(firewall.NewService(opts.Store), aud, identityFn)
	} else if fw.Identity == nil {
		fw.Identity = identityFn
	}
	as := opts.AppStore
	if as == nil {
		as = appstore.NewHandler(appstore.NewService(opts.Store, aud, nil), identityFn)
	} else if as.Identity == nil {
		as.Identity = identityFn
	}
	ch := opts.Certs
	if ch == nil {
		ch = certs.NewHandler(certs.NewManager(opts.Store, aud), identityFn)
	} else if ch.Identity == nil {
		ch.Identity = identityFn
	}
	sh := opts.Sites
	if sh == nil {
		sh = sites.NewHandler(sites.NewManager(opts.Store, aud), identityFn)
	} else if sh.Identity == nil {
		sh.Identity = identityFn
	}
	ph := opts.Proxy
	if ph == nil {
		ph = proxy.NewHandler(proxy.NewManager(opts.Store, aud), identityFn)
	} else if ph.Identity == nil {
		ph.Identity = identityFn
	}
	hh := opts.Hysteria
	if hh == nil {
		hh = proxy.NewHysteriaHandler(proxy.NewHysteriaManager(opts.Store, aud), identityFn)
	} else if hh.Identity == nil {
		hh.Identity = identityFn
	}
	nh := opts.Notify
	if nh == nil {
		nh = notify.NewHandler(notify.NewService(opts.Store, aud), identityFn)
	} else if nh.Identity == nil {
		nh.Identity = identityFn
	}
	rh := opts.Routing
	if rh == nil {
		rh = routing.NewHandler(routing.NewDaeManager(opts.Store, aud, nil), routing.NewTrafficGuard(opts.Store, aud), identityFn)
	} else if rh.Identity == nil {
		rh.Identity = identityFn
	}
	dh := opts.Drive
	if dh == nil {
		dh = drive.NewHandler(drive.NewManager(opts.Store, aud, as.Service, sh.Manager), identityFn)
	} else if dh.Identity == nil {
		dh.Identity = identityFn
	}
	kh := opts.Keepalive
	if kh == nil {
		kh = keepalive.NewHandler(keepalive.NewService(opts.Store, aud, nil), identityFn)
	} else if kh.Identity == nil {
		kh.Identity = identityFn
	}
	bh := opts.Backup
	if bh == nil {
		bh = backup.NewHandler(backup.NewService(opts.Store, aud, nil, "", opts.Version), identityFn)
	} else if bh.Identity == nil {
		bh.Identity = identityFn
	}

	s := &Server{
		store:             opts.Store,
		audit:             aud,
		webSubFS:          subFS,
		version:           opts.Version,
		commit:            opts.Commit,
		captchaVerifier:   cv,
		portChecker:       pc,
		dashboard:         dash,
		firewall:          fw,
		appstore:          as,
		certs:             ch,
		sites:             sh,
		proxy:             ph,
		hysteria:          hh,
		notify:            nh,
		routing:           rh,
		drive:             dh,
		keepalive:         kh,
		backup:            bh,
		onLoginBruteforce: opts.OnLoginBruteforce,
		firewallPortSync:  opts.FirewallPortSync,
		mux:               http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) registerRoutes() {
	// 入口路径内免登录基础接口
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// 受会话保护的设置与安全接口
	s.mux.Handle("GET /api/settings", s.requireAuth(http.HandlerFunc(s.handleGetSettings)))
	s.mux.Handle("PUT /api/settings/credentials", s.requireAuth(http.HandlerFunc(s.handleUpdateCredentials)))
	s.mux.Handle("POST /api/settings/endpoint/preview", s.requireAuth(http.HandlerFunc(s.handlePreviewEndpoint)))
	s.mux.Handle("PUT /api/settings/endpoint", s.requireAuth(http.HandlerFunc(s.handleUpdateEndpoint)))
	s.mux.Handle("PUT /api/settings/source", s.requireAuth(http.HandlerFunc(s.handleUpdateSource)))
	s.mux.Handle("PUT /api/settings/domain", s.requireAuth(http.HandlerFunc(s.handleUpdateDomain)))
	s.mux.Handle("PUT /api/settings/ip-access", s.requireAuth(http.HandlerFunc(s.handleUpdateIPAccess)))
	s.mux.Handle("PUT /api/settings/security", s.requireAuth(http.HandlerFunc(s.handleUpdateSecurityPolicy)))

	// TOTP 2FA
	s.mux.Handle("POST /api/security/totp/setup", s.requireAuth(http.HandlerFunc(s.handleTOTPSetup)))
	s.mux.Handle("POST /api/security/totp/verify-enable", s.requireAuth(http.HandlerFunc(s.handleTOTPVerifyEnable)))
	s.mux.Handle("POST /api/security/totp/disable", s.requireAuth(http.HandlerFunc(s.handleTOTPDisable)))

	// 人机验证（先测后启）
	s.mux.Handle("PUT /api/security/captcha/config", s.requireAuth(http.HandlerFunc(s.handleSaveCaptchaConfig)))
	s.mux.Handle("POST /api/security/captcha/test", s.requireAuth(http.HandlerFunc(s.handleTestCaptcha)))
	s.mux.Handle("PUT /api/security/captcha/enable", s.requireAuth(http.HandlerFunc(s.handleToggleCaptcha)))

	// 审计日志检索
	s.mux.Handle("GET /api/audit", s.requireAuth(http.HandlerFunc(s.handleSearchAudit)))

	// 模块 1：首页仪表盘（监控、引导条、BBR、Swap、底座核心服务）
	s.mux.Handle("GET /api/dashboard/snapshot", s.requireAuth(http.HandlerFunc(s.dashboard.HandleSnapshot)))
	s.mux.Handle("PUT /api/dashboard/onboarding", s.requireAuth(http.HandlerFunc(s.dashboard.HandleOnboarding)))
	s.mux.Handle("POST /api/dashboard/bbr/enable", s.requireAuth(http.HandlerFunc(s.dashboard.HandleEnableBBR)))
	s.mux.Handle("POST /api/dashboard/swap", s.requireAuth(http.HandlerFunc(s.dashboard.HandleApplySwap)))
	s.mux.Handle("GET /api/dashboard/services", s.requireAuth(http.HandlerFunc(s.dashboard.HandleListServices)))
	s.mux.Handle("POST /api/dashboard/services/{id}/action", s.requireAuth(http.HandlerFunc(s.dashboard.HandleControlService)))

	// 模块 2：软件商城（按需安装、验签下载、前置自检、日志、卸载、受控升级与自动回滚）
	s.mux.Handle("GET /api/appstore/apps", s.requireAuth(http.HandlerFunc(s.appstore.HandleListApps)))
	s.mux.Handle("GET /api/appstore/apps/{id}/precheck", s.requireAuth(http.HandlerFunc(s.appstore.HandlePrecheck)))
	s.mux.Handle("POST /api/appstore/apps/{id}/install", s.requireAuth(http.HandlerFunc(s.appstore.HandleInstall)))
	s.mux.Handle("GET /api/appstore/tasks/{id}", s.requireAuth(http.HandlerFunc(s.appstore.HandleGetTask)))
	s.mux.Handle("GET /api/appstore/jobs/{id}", s.requireAuth(http.HandlerFunc(s.appstore.HandleGetTask)))
	s.mux.Handle("GET /api/appstore/apps/{id}/job", s.requireAuth(http.HandlerFunc(s.appstore.HandleGetAppJob)))
	s.mux.Handle("POST /api/appstore/apps/{id}/action", s.requireAuth(http.HandlerFunc(s.appstore.HandleAction)))
	s.mux.Handle("GET /api/appstore/apps/{id}/logs", s.requireAuth(http.HandlerFunc(s.appstore.HandleLogs)))
	s.mux.Handle("POST /api/appstore/apps/{id}/uninstall", s.requireAuth(http.HandlerFunc(s.appstore.HandleUninstall)))
	s.mux.Handle("POST /api/appstore/apps/{id}/check-upgrade", s.requireAuth(http.HandlerFunc(s.appstore.HandleCheckUpgrade)))
	s.mux.Handle("POST /api/appstore/apps/{id}/upgrade", s.requireAuth(http.HandlerFunc(s.appstore.HandleUpgrade)))

	// 模块 3：网站管理（Caddy v2.11.9 原生 Proxy Protocol + PHP 8.3 + 安全解压 + 4 大反代模板）
	s.mux.Handle("GET /api/sites", s.requireAuth(http.HandlerFunc(s.sites.HandleSnapshot)))
	s.mux.Handle("GET /api/sites/caddyfile", s.requireAuth(http.HandlerFunc(s.sites.HandlePreviewCaddyfile)))
	s.mux.Handle("POST /api/sites", s.requireAuth(http.HandlerFunc(s.sites.HandleCreate)))
	s.mux.Handle("PUT /api/sites/{id}", s.requireAuth(http.HandlerFunc(s.sites.HandleUpdate)))
	s.mux.Handle("DELETE /api/sites/{id}", s.requireAuth(http.HandlerFunc(s.sites.HandleDelete)))
	s.mux.Handle("POST /api/sites/{id}/upload", s.requireAuth(http.HandlerFunc(s.sites.HandleUploadArchive)))

	// 模块 4：SSL 证书管理（acme.sh + webroot/DNS API + 同根域名凭证库 + x509 到期解析）
	s.mux.Handle("GET /api/certs", s.requireAuth(http.HandlerFunc(s.certs.HandleStatus)))
	s.mux.Handle("GET /api/certs/credentials/match", s.requireAuth(http.HandlerFunc(s.certs.HandleMatchCredential)))
	s.mux.Handle("POST /api/certs/credentials", s.requireAuth(http.HandlerFunc(s.certs.HandleSaveCredential)))
	s.mux.Handle("DELETE /api/certs/credentials/{id}", s.requireAuth(http.HandlerFunc(s.certs.HandleDeleteCredential)))
	s.mux.Handle("POST /api/certs/ca/google", s.requireAuth(http.HandlerFunc(s.certs.HandleSaveGoogleCA)))
	s.mux.Handle("POST /api/certs/issue", s.requireAuth(http.HandlerFunc(s.certs.HandleIssue)))
	s.mux.Handle("POST /api/certs/{id}/renew", s.requireAuth(http.HandlerFunc(s.certs.HandleRenew)))
	s.mux.Handle("GET /api/certs/{id}/log", s.requireAuth(http.HandlerFunc(s.certs.HandleLog)))
	s.mux.Handle("DELETE /api/certs/{id}", s.requireAuth(http.HandlerFunc(s.certs.HandleDelete)))

	// 模块 5.1：代理服务 — Xray v26.11.9（独占 443，自偷本机公开站点，双模式 + 1.5s 延迟平滑重启）
	s.mux.Handle("GET /api/proxy/xray", s.requireAuth(http.HandlerFunc(s.proxy.HandleStatus)))
	s.mux.Handle("POST /api/proxy/xray/generate", s.requireAuth(http.HandlerFunc(s.proxy.HandleGenerate)))
	s.mux.Handle("POST /api/proxy/xray/simple", s.requireAuth(http.HandlerFunc(s.proxy.HandleSaveSimple)))
	s.mux.Handle("POST /api/proxy/xray/advanced", s.requireAuth(http.HandlerFunc(s.proxy.HandleSaveAdvanced)))
	s.mux.Handle("POST /api/proxy/xray/raw", s.requireAuth(http.HandlerFunc(s.proxy.HandleSaveRaw)))

	// 模块 5.2：代理服务 — Hysteria 2（app/v2.14.1，双模式 + 端口跳跃 + 防火墙联动）
	s.mux.Handle("GET /api/proxy/hysteria", s.requireAuth(http.HandlerFunc(s.hysteria.HandleStatus)))
	s.mux.Handle("POST /api/proxy/hysteria/generate", s.requireAuth(http.HandlerFunc(s.hysteria.HandleGenerate)))
	s.mux.Handle("POST /api/proxy/hysteria/simple", s.requireAuth(http.HandlerFunc(s.hysteria.HandleSaveSimple)))
	s.mux.Handle("POST /api/proxy/hysteria/advanced", s.requireAuth(http.HandlerFunc(s.hysteria.HandleSaveAdvanced)))
	s.mux.Handle("POST /api/proxy/hysteria/raw", s.requireAuth(http.HandlerFunc(s.hysteria.HandleSaveRaw)))

	// 模块 6：分流与防超额专区（dae v1.1.0 CDN 白名单分流 + 月流量统计与防超额保护）
	s.mux.Handle("GET /api/routing/dae", s.requireAuth(http.HandlerFunc(s.routing.HandleDaeStatus)))
	s.mux.Handle("POST /api/routing/dae/save", s.requireAuth(http.HandlerFunc(s.routing.HandleDaeSave)))
	s.mux.Handle("POST /api/routing/dae/test-node", s.requireAuth(http.HandlerFunc(s.routing.HandleDaeTestNode)))
	s.mux.Handle("POST /api/routing/dae/update-lists", s.requireAuth(http.HandlerFunc(s.routing.HandleDaeUpdateLists)))
	s.mux.Handle("POST /api/routing/dae/custom-cidrs", s.requireAuth(http.HandlerFunc(s.routing.HandleDaeSaveCustomCIDRs)))
	s.mux.Handle("GET /api/routing/traffic", s.requireAuth(http.HandlerFunc(s.routing.HandleTrafficStatus)))
	s.mux.Handle("PUT /api/routing/traffic/config", s.requireAuth(http.HandlerFunc(s.routing.HandleTrafficSaveConfig)))
	s.mux.Handle("POST /api/routing/traffic/sample", s.requireAuth(http.HandlerFunc(s.routing.HandleTrafficSample)))
	s.mux.Handle("POST /api/routing/traffic/release", s.requireAuth(http.HandlerFunc(s.routing.HandleTrafficRelease)))

	// 模块 7.1（M4.1 + M4.2）：网盘与离线下载向导（Teldrive 2.0.17 + 专版 Rclone v1.76.1 + OpenList v4.2.10 + Aria2 1.37.0）
	s.mux.Handle("GET /api/drive/status", s.requireAuth(http.HandlerFunc(s.drive.HandleStatus)))
	s.mux.Handle("POST /api/drive/teldrive/test-db", s.requireAuth(http.HandlerFunc(s.drive.HandleTestDB)))
	s.mux.Handle("POST /api/drive/teldrive/install-pg", s.requireAuth(http.HandlerFunc(s.drive.HandleInstallPG)))
	s.mux.Handle("POST /api/drive/teldrive/init-local-pg", s.requireAuth(http.HandlerFunc(s.drive.HandleInitLocalPG)))
	s.mux.Handle("POST /api/drive/teldrive/save", s.requireAuth(http.HandlerFunc(s.drive.HandleSaveTeldrive)))
	s.mux.Handle("POST /api/drive/teldrive/service", s.requireAuth(http.HandlerFunc(s.drive.HandleTeldriveService)))
	s.mux.Handle("POST /api/drive/teldrive/reveal-keys", s.requireAuth(http.HandlerFunc(s.drive.HandleRevealTeldriveKeys)))
	s.mux.Handle("POST /api/drive/teldrive/bind-domain", s.requireAuth(http.HandlerFunc(s.drive.HandleBindTeldriveDomain)))
	s.mux.Handle("POST /api/drive/rclone/save", s.requireAuth(http.HandlerFunc(s.drive.HandleSaveRclone)))
	s.mux.Handle("POST /api/drive/rclone/test", s.requireAuth(http.HandlerFunc(s.drive.HandleTestRclone)))
	s.mux.Handle("POST /api/drive/webdav/save", s.requireAuth(http.HandlerFunc(s.drive.HandleSaveWebDAV)))
	s.mux.Handle("POST /api/drive/webdav/service", s.requireAuth(http.HandlerFunc(s.drive.HandleWebDAVService)))
	s.mux.Handle("POST /api/drive/openlist/lock-config", s.requireAuth(http.HandlerFunc(s.drive.HandleOpenListLockConfig)))
	s.mux.Handle("POST /api/drive/openlist/service", s.requireAuth(http.HandlerFunc(s.drive.HandleOpenListService)))
	s.mux.Handle("POST /api/drive/openlist/bind-domain", s.requireAuth(http.HandlerFunc(s.drive.HandleBindOpenListDomain)))
	s.mux.Handle("POST /api/drive/openlist/mount-webdav", s.requireAuth(http.HandlerFunc(s.drive.HandleMountOpenListWebDAV)))
	s.mux.Handle("POST /api/drive/aria2/save", s.requireAuth(http.HandlerFunc(s.drive.HandleSaveAria2)))
	s.mux.Handle("POST /api/drive/aria2/service", s.requireAuth(http.HandlerFunc(s.drive.HandleAria2Service)))
	s.mux.Handle("POST /api/drive/aria2/reveal-secret", s.requireAuth(http.HandlerFunc(s.drive.HandleAria2RevealSecret)))
	s.mux.Handle("POST /api/drive/aria2/test-rpc", s.requireAuth(http.HandlerFunc(s.drive.HandleAria2TestRPC)))
	s.mux.Handle("POST /api/drive/aria2/sync-openlist", s.requireAuth(http.HandlerFunc(s.drive.HandleAria2SyncOpenList)))
	s.mux.Handle("POST /api/drive/aria2/update-trackers", s.requireAuth(http.HandlerFunc(s.drive.HandleAria2UpdateTrackers)))

	// 模块 8（M5.1）：网站自动保活（资源/Swap 硬拦截 + 独立隔离区 + 纯 Go CDP + 2Captcha + 重任务互斥锁）
	s.mux.Handle("GET /api/keepalive/status", s.requireAuth(http.HandlerFunc(s.keepalive.HandleStatus)))
	s.mux.Handle("PUT /api/keepalive/settings", s.requireAuth(http.HandlerFunc(s.keepalive.HandleSaveSettings)))
	s.mux.Handle("POST /api/keepalive/captcha/test", s.requireAuth(http.HandlerFunc(s.keepalive.HandleTestCaptcha)))
	s.mux.Handle("GET /api/keepalive/templates", s.requireAuth(http.HandlerFunc(s.keepalive.HandleListTemplates)))
	s.mux.Handle("POST /api/keepalive/tasks", s.requireAuth(http.HandlerFunc(s.keepalive.HandleCreateTask)))
	s.mux.Handle("PUT /api/keepalive/tasks/{id}", s.requireAuth(http.HandlerFunc(s.keepalive.HandleUpdateTask)))
	s.mux.Handle("DELETE /api/keepalive/tasks/{id}", s.requireAuth(http.HandlerFunc(s.keepalive.HandleDeleteTask)))
	s.mux.Handle("POST /api/keepalive/tasks/{id}/run", s.requireAuth(http.HandlerFunc(s.keepalive.HandleRunTask)))
	s.mux.Handle("POST /api/keepalive/tasks/{id}/reset-profile", s.requireAuth(http.HandlerFunc(s.keepalive.HandleResetProfile)))
	s.mux.Handle("GET /api/keepalive/tasks/{id}/runs", s.requireAuth(http.HandlerFunc(s.keepalive.HandleListRuns)))
	s.mux.Handle("GET /api/keepalive/tasks/{id}/screenshot", s.requireAuth(http.HandlerFunc(s.keepalive.HandleScreenshot)))

	// 模块 9（M5.2）：多地 AES-256 加密备份与新机一键搬家还原
	s.mux.Handle("GET /api/backup/status", s.requireAuth(http.HandlerFunc(s.backup.HandleStatus)))
	s.mux.Handle("PUT /api/backup/config", s.requireAuth(http.HandlerFunc(s.backup.HandleSaveConfig)))
	s.mux.Handle("POST /api/backup/password/validate", s.requireAuth(http.HandlerFunc(s.backup.HandleValidatePassword)))
	s.mux.Handle("POST /api/backup/github/test", s.requireAuth(http.HandlerFunc(s.backup.HandleGitHubTest)))
	s.mux.Handle("POST /api/backup/ftp/test", s.requireAuth(http.HandlerFunc(s.backup.HandleFTPTest)))
	s.mux.Handle("POST /api/backup/ftp/dirs", s.requireAuth(http.HandlerFunc(s.backup.HandleFTPDirs)))
	s.mux.Handle("POST /api/backup/ftp/mkdir", s.requireAuth(http.HandlerFunc(s.backup.HandleFTPMkdir)))
	s.mux.Handle("POST /api/backup/run", s.requireAuth(http.HandlerFunc(s.backup.HandleRunBackup)))
	s.mux.Handle("GET /api/backup/tasks/{id}", s.requireAuth(http.HandlerFunc(s.backup.HandleGetTask)))
	s.mux.Handle("GET /api/backup/versions", s.requireAuth(http.HandlerFunc(s.backup.HandleListVersions)))
	s.mux.Handle("POST /api/backup/inspect", s.requireAuth(http.HandlerFunc(s.backup.HandleInspect)))
	s.mux.Handle("POST /api/backup/restore", s.requireAuth(http.HandlerFunc(s.backup.HandleRestore)))

	// 模块 10.1：防火墙管理（nftables 独立表 + SSH/面板端口硬锁定）
	s.mux.Handle("GET /api/firewall/rules", s.requireAuth(http.HandlerFunc(s.firewall.HandleList)))
	s.mux.Handle("POST /api/firewall/rules", s.requireAuth(http.HandlerFunc(s.firewall.HandleAdd)))
	s.mux.Handle("DELETE /api/firewall/rules/{id}", s.requireAuth(http.HandlerFunc(s.firewall.HandleDelete)))

	// 模块 10.2：邮件通知（纯 Go SMTP + 附件 + 7 类独立告警事件）
	s.mux.Handle("GET /api/notify/config", s.requireAuth(http.HandlerFunc(s.notify.HandleGetConfig)))
	s.mux.Handle("PUT /api/notify/config", s.requireAuth(http.HandlerFunc(s.notify.HandleSaveConfig)))
	s.mux.Handle("POST /api/notify/test", s.requireAuth(http.HandlerFunc(s.notify.HandleSendTest)))

	// 原生零构建静态前端（全部内嵌进 embed.FS）
	if s.webSubFS != nil {
		fileServer := http.FileServer(http.FS(s.webSubFS))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "接口不存在")
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	} else {
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "未找到静态资源")
		})
	}
}

// ServeHTTP 实现入口路径隔离、IP 直连关闭策略与基础安全响应头。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// 若已开启“关闭原 IP+自签端口公网访问”且确实已通过新域名登录验证：
	// 仅允许来自本机回环反代（Caddy）且 Host 精确匹配已绑定域名的请求，禁止公网直连伪造 Host 头绕过。
	if settings.DisableIPAccess && settings.BoundDomain != "" && settings.DomainLoginVerified {
		reqHost := extractRequestHost(r)
		if !isLoopbackPeer(r.RemoteAddr) || !strings.EqualFold(reqHost, settings.BoundDomain) {
			http.NotFound(w, r)
			return
		}
	}

	entry := strings.TrimRight(settings.EntryPath, "/")
	if entry == "" {
		entry = config.DefaultEntryPath
	}

	reqPath := r.URL.Path
	if reqPath != entry && !strings.HasPrefix(reqPath, entry+"/") {
		// 严格入口路径隔离：错误路径直接返回普通 404，绝不泄露任何面板特征
		http.NotFound(w, r)
		return
	}

	setSecurityHeaders(w, isHTTPSRequest(r))

	defer func() {
		if rec := recover(); rec != nil {
			writeError(w, http.StatusInternalServerError, "面板内部处理异常")
		}
	}()

	// 访问入口路径且缺少末尾斜杠时（如 /vpshub），302 补齐斜杠 /vpshub/，确保原生 ES 模块相对路径正常加载。
	if reqPath == entry && r.Method == http.MethodGet {
		target := entry + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	// 规范化 stripped path 交给内部 mux 路由
	trimmed := strings.TrimPrefix(reqPath, entry)
	if trimmed == "" {
		trimmed = "/"
	}
	clone := r.Clone(r.Context())
	clone.URL.Path = trimmed
	clone.URL.RawPath = ""
	s.mux.ServeHTTP(w, clone)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.version,
		"commit":  s.commit,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func setSecurityHeaders(w http.ResponseWriter, isHTTPS bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://challenges.cloudflare.com https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src https://challenges.cloudflare.com https://www.google.com; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
	if isHTTPS {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func verifySameOriginCSRF(r *http.Request) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Hostname(), extractRequestHost(r)) {
			return false
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || !strings.EqualFold(u.Hostname(), extractRequestHost(r)) {
			return false
		}
	}
	if strings.TrimSpace(r.Header.Get("X-VPSHub-Request")) == "1" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin") {
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": message,
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("请求体包含多余数据")
	}
	return nil
}

func isLoopbackPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}

// extractClientIP 仅在直连对端是本机回环（例如 Caddy 反代）时才信任转发 IP 头，防止伪造来源 IP 绕过防爆破。
func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.TrimSpace(host)

	if isLoopbackPeer(r.RemoteAddr) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if net.ParseIP(xri) != nil {
				return xri
			}
		}
	}
	return host
}

// extractRequestHost 获取请求 Host（去掉端口）。仅当对端是本机回环反代时才允许读取 X-Forwarded-Host。
func extractRequestHost(r *http.Request) string {
	raw := strings.TrimSpace(r.Host)
	if isLoopbackPeer(r.RemoteAddr) {
		if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
			raw = strings.TrimSpace(strings.Split(xfh, ",")[0])
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.TrimSpace(h))
	}
	return strings.ToLower(strings.Trim(raw, "[]"))
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if isLoopbackPeer(r.RemoteAddr) {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			return true
		}
	}
	return false
}
