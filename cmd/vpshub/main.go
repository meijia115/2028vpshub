package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	vpshub "github.com/meijia115/2028vpshub"
	"github.com/meijia115/2028vpshub/internal/api"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/heavylock"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/verify"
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

// Version 与 Commit 由 M0 .github/workflows/release-panel.yml 通过 -ldflags 注入。
var (
	Version = "dev"
	Commit  = "local"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-v", "version":
			fmt.Printf("vpshub %s (commit=%s, os=%s, arch=%s)\n", Version, Commit, runtime.GOOS, runtime.GOARCH)
			return nil
		case "info":
			return cmdInfo(args[1:])
		case "init":
			return cmdInit(args[1:])
		case "reset":
			return cmdReset(args[1:])
		case "restore":
			return cmdRestore(args[1:])
		case "serve":
			return cmdServe(args[1:])
		}
	}
	return cmdServe(args)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	showVersion := fs.Bool("version", false, "打印版本信息并退出")
	dataDir := fs.String("data-dir", "/var/lib/vpshub", "面板数据目录（SQLite 与自签 TLS 证书）")
	listenHost := fs.String("listen-host", "0.0.0.0", "监听地址")
	portOverride := fs.Int("port", 0, "临时覆盖监听端口（默认读取数据库配置）")
	tlsSAN := fs.String("tls-san", "", "附加写入自签证书 SAN 的 IP 或域名（多个用逗号分隔）")
	initPort := fs.Int("init-port", 0, "首次初始化数据库时的面板端口")
	initPath := fs.String("init-path", "", "首次初始化数据库时的入口路径")
	initSource := fs.String("init-source", "", "首次初始化数据库时的首选下载源（alwaysdata/github）")
	initUser := fs.String("init-user", "", "首次初始化数据库时的管理员用户名")
	initPassword := fs.String("init-password", "", "首次初始化数据库时的管理员密码")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("vpshub %s (commit=%s, os=%s, arch=%s)\n", Version, Commit, runtime.GOOS, runtime.GOARCH)
		return nil
	}

	// 启动前先强校验内嵌 Ed25519 公钥（与 M0 keys/ed25519_public.key 唯一真相源对齐）
	edPub, err := verify.ParsePublicKeyBase64(vpshub.PublicKeyBytes)
	if err != nil {
		return fmt.Errorf("内嵌 Ed25519 公钥校验失败: %w", err)
	}

	paths := config.ResolvePaths(*dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := context.Background()
	initialized, genPass, err := st.EnsureDefaults(ctx, store.Defaults{
		Port:            *initPort,
		EntryPath:       *initPath,
		PreferredSource: *initSource,
		AdminUsername:   *initUser,
		AdminPassword:   *initPassword,
	})
	if err != nil {
		return fmt.Errorf("初始化数据库默认值失败: %w", err)
	}

	settings, err := st.LoadSettings(ctx)
	if err != nil {
		return fmt.Errorf("加载面板配置失败: %w", err)
	}

	if initialized {
		fmt.Printf("已完成首次数据库初始化：用户=%s，入口路径=%s，首选源=%s\n",
			settings.AdminUsername, settings.EntryPath, settings.PreferredSource)
		if genPass != "" {
			fmt.Printf("已自动生成初始管理员密码（请立即登录修改或执行 vps_reset）：%s\n", genPass)
		}
	}

	var extraSANs []string
	if strings.TrimSpace(*tlsSAN) != "" {
		extraSANs = append(extraSANs, *tlsSAN)
	}
	if settings.BoundDomain != "" {
		extraSANs = append(extraSANs, settings.BoundDomain)
	}
	cert, created, err := EnsureSelfSignedCert(paths.TLSCertPath, paths.TLSKeyPath, extraSANs)
	if err != nil {
		return fmt.Errorf("准备自签 TLS 证书失败: %w", err)
	}
	if created {
		fmt.Printf("已生成含 SAN 的自签 ECDSA TLS 证书：%s\n", paths.TLSCertPath)
	}

	aud := audit.New(st)
	dashHandler := dashboard.NewHandler(st, aud, nil)
	fwSvc := firewall.NewService(st)
	fwHandler := firewall.NewHandler(fwSvc, aud, nil)
	dl := verify.NewDownloader(edPub)
	dl.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	appSvc := appstore.NewService(st, aud, dl)
	appHandler := appstore.NewHandler(appSvc, nil)
	certHandler := certs.NewHandler(certs.NewManager(st, aud), nil)
	siteMgr := sites.NewManager(st, aud)
	siteHandler := sites.NewHandler(siteMgr, nil)
	driveMgr := drive.NewManager(st, aud, appSvc, siteMgr)
	driveMgr.Downloader = dl
	driveHandler := drive.NewHandler(driveMgr, nil)
	proxyMgr := proxy.NewManager(st, aud)
	proxyHandler := proxy.NewHandler(proxyMgr, nil)
	hyMgr := proxy.NewHysteriaManager(st, aud)
	hyMgr.FirewallSyncFn = func(ctx context.Context, oldSpecs []string, newMainPort int, newHopSpec string) (bool, string, error) {
		if !fwSvc.CheckNFTAvailable() {
			return false, "当前系统未安装 nftables，未执行防火墙 UDP 端口联动", nil
		}
		desired := []firewall.ManagedUDPRule{
			{PortSpec: strconv.Itoa(newMainPort), Comment: "Hysteria 2 主端口（自动联动）"},
		}
		if newHopSpec != "" {
			desired = append(desired, firewall.ManagedUDPRule{
				PortSpec: newHopSpec,
				Comment:  "Hysteria 2 端口跳跃（自动联动）",
			})
		}
		if err := fwSvc.SyncManagedUDPRules(ctx, oldSpecs, desired, "Hysteria 2"); err != nil {
			return false, "", err
		}
		if newHopSpec != "" {
			return true, fmt.Sprintf("已在防火墙放行 UDP %d 与跳跃段 %s（并持久化至 %s）", newMainPort, newHopSpec, hyMgr.NFTPath), nil
		}
		return true, fmt.Sprintf("已在防火墙放行 UDP %d（已清理旧端口跳跃规则）", newMainPort), nil
	}
	if fwSvc.CheckNFTAvailable() {
		if err := hyMgr.EnsurePortHoppingOnStartup(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] 启动自动重载 Hysteria 2 端口跳跃表失败: %v\n", err)
		}
	}
	hyHandler := proxy.NewHysteriaHandler(hyMgr, nil)
	notifySvc := notify.NewService(st, aud)
	notifyHandler := notify.NewHandler(notifySvc, nil)

	heavyLock := heavylock.New()
	keepaliveSvc := keepalive.NewService(st, aud, heavyLock)
	keepaliveSvc.AlertFn = notifySvc.SendAlert
	keepaliveSvc.Aria2BusyFn = driveMgr.HasActiveDownloads
	keepaliveSvc.Start()
	defer keepaliveSvc.Stop()
	keepaliveHandler := keepalive.NewHandler(keepaliveSvc, nil)

	backupSvc := backup.NewService(st, aud, heavyLock, paths.DataDir, Version)
	backupSvc.AppStore = appSvc
	backupSvc.AlertFn = notifySvc.SendAlert
	backupSvc.Aria2BusyFn = driveMgr.HasActiveDownloads
	backupSvc.FirewallSyncFn = func(ctx context.Context) error {
		if !fwSvc.CheckNFTAvailable() {
			return nil
		}
		return fwSvc.Apply(ctx)
	}
	backupSvc.Start()
	defer backupSvc.Stop()
	backupHandler := backup.NewHandler(backupSvc, nil)

	daeMgr := routing.NewDaeManager(st, aud, dl)
	daeMgr.ProtectedPortsFn = func(ctx context.Context) firewall.ProtectedPorts {
		return fwSvc.ProtectedPorts(ctx)
	}
	daeMgr.HysteriaInfoFn = func(ctx context.Context) routing.HysteriaPortInfo {
		snap, err := hyMgr.Snapshot(ctx)
		if err != nil || !snap.Configured || snap.Config == nil {
			return routing.HysteriaPortInfo{}
		}
		port, perr := proxy.ParseListenPort(snap.Config.Listen)
		if perr != nil {
			return routing.HysteriaPortInfo{}
		}
		return routing.HysteriaPortInfo{
			Configured:  true,
			MainPort:    port,
			PortHopping: snap.Meta.PortHopping,
			HopStart:    snap.Meta.HopStart,
			HopEnd:      snap.Meta.HopEnd,
		}
	}
	trafficGuard := routing.NewTrafficGuard(st, aud)
	trafficGuard.ProtectedPortsFn = func(ctx context.Context) firewall.ProtectedPorts {
		return fwSvc.ProtectedPorts(ctx)
	}
	trafficGuard.AlertFn = notifySvc.SendAlert
	if fwSvc.CheckNFTAvailable() {
		if err := trafficGuard.EnsureGuardOnStartup(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] 启动自动重载月流量防超额阻断表失败: %v\n", err)
		}
	}
	trafficGuard.Start()
	defer trafficGuard.Stop()
	routingHandler := routing.NewHandler(daeMgr, trafficGuard, nil)

	apiSrv, err := api.NewServer(api.Options{
		Store:     st,
		Audit:     aud,
		WebFS:     vpshub.WebFS,
		Version:   Version,
		Commit:    Commit,
		Dashboard: dashHandler,
		Firewall:  fwHandler,
		AppStore:  appHandler,
		Certs:     certHandler,
		Sites:     siteHandler,
		Proxy:     proxyHandler,
		Hysteria:  hyHandler,
		Notify:    notifyHandler,
		Routing:   routingHandler,
		Drive:     driveHandler,
		Keepalive: keepaliveHandler,
		Backup:    backupHandler,
		OnLoginBruteforce: func(ctx context.Context, clientIP, username string, failCount, lockoutMinutes int) {
			subj := "[VPS Hub 安全告警] 检测到面板登录爆破并已临时锁定"
			body := fmt.Sprintf("来源 IP：%s\n尝试用户名：%s\n连续失败次数：%d 次\n临时锁定时长：%d 分钟\n触发时间：%s\n\n如非本人操作，建议检查入口路径与 2FA 设置。",
				clientIP, username, failCount, lockoutMinutes, time.Now().Format("2006-01-02 15:04:05 MST"))
			if err := notifySvc.SendAlert(ctx, notify.EventLoginBruteforce, subj, body); err != nil {
				fmt.Fprintf(os.Stderr, "[WARN] 发送登录爆破告警邮件失败: %v\n", err)
			}
		},
		FirewallPortSync: func(ctx context.Context, newPort int) (bool, string, error) {
			if !fwSvc.CheckNFTAvailable() {
				return false, "当前系统未安装 nftables，未执行防火墙规则联动（请在真机确认新端口已放行）", nil
			}
			if err := fwSvc.SyncPanelPort(ctx, newPort); err != nil {
				return false, "", err
			}
			return true, fmt.Sprintf("已先在 nftables 放行新端口 %d", newPort), nil
		},
	})
	if err != nil {
		return err
	}

	listenPort := settings.Port
	if *portOverride > 0 {
		listenPort = *portOverride
	}
	addr := net.JoinHostPort(*listenHost, strconv.Itoa(listenPort))

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           apiSrv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		},
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("VPS Hub %s 正在监听 https://%s%s\n", Version, addr, settings.EntryPath)
		if err := httpSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return fmt.Errorf("HTTPS 服务启动失败: %w", err)
	case sig := <-sigCh:
		fmt.Printf("收到信号 %s，正在优雅关闭...\n", sig)
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := httpSrv.Shutdown(shutCtx)
		proxyMgr.WaitPendingReload()
		return err
	}
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "/var/lib/vpshub", "面板数据目录（SQLite 与自签 TLS 证书）")
	port := fs.Int("port", 0, "首次初始化数据库时的面板端口")
	entryPath := fs.String("entry-path", "", "首次初始化数据库时的入口路径")
	source := fs.String("source", "", "首次初始化数据库时的首选下载源（alwaysdata/github）")
	username := fs.String("username", "", "首次初始化数据库时的管理员用户名")
	password := fs.String("password", "", "首次初始化数据库时的管理员密码（推荐改用环境变量 VPSHUB_INIT_PASSWORD）")
	tlsSAN := fs.String("tls-san", "", "附加写入自签证书 SAN 的 IP 或域名（多个用逗号分隔）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if _, err := verify.ParsePublicKeyBase64(vpshub.PublicKeyBytes); err != nil {
		return fmt.Errorf("内嵌 Ed25519 公钥校验失败: %w", err)
	}

	initPass := *password
	if initPass == "" {
		initPass = os.Getenv("VPSHUB_INIT_PASSWORD")
	}
	if initPass != "" {
		if err := config.ValidatePassword(initPass); err != nil {
			return err
		}
	}

	paths := config.ResolvePaths(*dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := context.Background()
	initialized, genPass, err := st.EnsureDefaults(ctx, store.Defaults{
		Port:            *port,
		EntryPath:       *entryPath,
		PreferredSource: *source,
		AdminUsername:   *username,
		AdminPassword:   initPass,
	})
	if err != nil {
		return fmt.Errorf("初始化数据库默认值失败: %w", err)
	}

	settings, err := st.LoadSettings(ctx)
	if err != nil {
		return fmt.Errorf("加载面板配置失败: %w", err)
	}

	var extraSANs []string
	if strings.TrimSpace(*tlsSAN) != "" {
		extraSANs = append(extraSANs, *tlsSAN)
	}
	if settings.BoundDomain != "" {
		extraSANs = append(extraSANs, settings.BoundDomain)
	}
	_, created, err := EnsureSelfSignedCert(paths.TLSCertPath, paths.TLSKeyPath, extraSANs)
	if err != nil {
		return fmt.Errorf("准备自签 TLS 证书失败: %w", err)
	}

	if initialized {
		fmt.Printf("已完成初始化：端口=%d，入口路径=%s，用户=%s，首选源=%s\n",
			settings.Port, settings.EntryPath, settings.AdminUsername, settings.PreferredSource)
		if genPass != "" {
			fmt.Printf("自动生成的初始管理员密码：%s\n", genPass)
		}
	} else {
		fmt.Printf("检测到已有数据库，已保留现有配置：端口=%d，入口路径=%s，用户=%s，首选源=%s\n",
			settings.Port, settings.EntryPath, settings.AdminUsername, settings.PreferredSource)
	}
	if created {
		fmt.Printf("已生成自签 ECDSA TLS 证书：%s\n", paths.TLSCertPath)
	}
	return nil
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "/var/lib/vpshub", "面板数据目录")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出（便于脚本解析）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	paths := config.ResolvePaths(*dataDir)
	if !fileExists(paths.DBPath) {
		return fmt.Errorf("未找到面板数据库：%s（请先初始化或启动过一次服务）", paths.DBPath)
	}
	st, err := store.Open(paths.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := context.Background()
	settings, err := st.LoadSettings(ctx)
	if err != nil {
		return err
	}
	remainCodes, _ := st.CountRemainingRecoveryCodes(ctx)

	if *asJSON {
		out := map[string]any{
			"version":                  Version,
			"commit":                   Commit,
			"data_dir":                 paths.DataDir,
			"db_path":                  paths.DBPath,
			"port":                     settings.Port,
			"entry_path":               settings.EntryPath,
			"preferred_source":         settings.PreferredSource,
			"admin_username":           settings.AdminUsername,
			"bound_domain":             settings.BoundDomain,
			"domain_login_verified":    settings.DomainLoginVerified,
			"disable_ip_access":        settings.DisableIPAccess,
			"totp_enabled":             settings.TOTPEnabled,
			"recovery_codes_remaining": remainCodes,
			"captcha_provider":         settings.CaptchaProvider,
			"captcha_enabled":          settings.CaptchaEnabled,
			"session_idle_minutes":     settings.SessionIdleMinutes,
			"max_login_failures":       settings.MaxLoginFailures,
			"lockout_minutes":          settings.LockoutMinutes,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Println("=== VPS Hub 面板信息 ===")
	fmt.Printf("版本：%s (%s)\n", Version, Commit)
	fmt.Printf("数据目录：%s\n", paths.DataDir)
	fmt.Printf("监听端口：%d\n", settings.Port)
	fmt.Printf("入口路径：%s\n", settings.EntryPath)
	fmt.Printf("IP 访问参考：https://<服务器IP>:%d%s\n", settings.Port, settings.EntryPath)
	if settings.BoundDomain != "" {
		fmt.Printf("绑定域名：%s（已通过域名登录验证：%v，已关闭 IP 访问：%v）\n",
			settings.BoundDomain, settings.DomainLoginVerified, settings.DisableIPAccess)
	} else {
		fmt.Println("绑定域名：未绑定")
	}
	fmt.Printf("管理员用户名：%s\n", settings.AdminUsername)
	fmt.Printf("首选下载源：%s\n", settings.PreferredSource)
	fmt.Printf("2FA 动态码：enabled=%v（剩余应急恢复码：%d）\n", settings.TOTPEnabled, remainCodes)
	fmt.Printf("人机验证：provider=%s enabled=%v\n", settings.CaptchaProvider, settings.CaptchaEnabled)
	fmt.Printf("会话空闲退出：%d 分钟 | 防爆破：%d 次失败锁定 %d 分钟\n",
		settings.SessionIdleMinutes, settings.MaxLoginFailures, settings.LockoutMinutes)
	return nil
}

func cmdReset(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "/var/lib/vpshub", "面板数据目录")
	username := fs.String("username", "", "重置管理员用户名")
	password := fs.String("password", "", "重置管理员密码（至少 8 位）")
	port := fs.Int("port", 0, "重置面板监听端口")
	entryPath := fs.String("entry-path", "", "重置面板入口路径")
	source := fs.String("source", "", "重置首选下载源（alwaysdata/github）")
	disable2FA := fs.Bool("disable-2fa", false, "紧急关闭 TOTP 2FA 二次验证")
	disableCaptcha := fs.Bool("disable-captcha", false, "紧急关闭人机验证")
	unlock := fs.Bool("unlock", false, "清除所有 IP 的防爆破临时锁定")
	reopenIP := fs.Bool("reopen-ip", false, "重新允许原 IP+自签端口访问（防域名失效锁死）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	paths := config.ResolvePaths(*dataDir)
	if !fileExists(paths.DBPath) {
		return fmt.Errorf("未找到面板数据库：%s", paths.DBPath)
	}
	st, err := store.Open(paths.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	hasFlag := *username != "" || *password != "" || *port > 0 || *entryPath != "" ||
		*source != "" || *disable2FA || *disableCaptcha || *unlock || *reopenIP

	if !hasFlag {
		// 极简交互式菜单（方便终端直接调用）
		reader := bufio.NewReader(os.Stdin)
		fmt.Println("=== VPS Hub 应急重置 ===")
		fmt.Println("1) 重置管理员密码")
		fmt.Println("2) 重置入口路径")
		fmt.Println("3) 紧急关闭 2FA 二次验证")
		fmt.Println("4) 紧急关闭人机验证")
		fmt.Println("5) 解除防爆破锁定并恢复 IP 访问")
		fmt.Print("请选择编号 (1-5)：")
		choice, _ := reader.ReadString('\n')
		switch strings.TrimSpace(choice) {
		case "1":
			fmt.Print("请输入新密码（留空则自动生成强随机密码）：")
			pw, _ := reader.ReadString('\n')
			pw = strings.TrimSpace(pw)
			if pw == "" {
				pw, err = config.RandomPassword(16)
				if err != nil {
					return err
				}
				fmt.Printf("已生成新密码：%s\n", pw)
			}
			*password = pw
		case "2":
			fmt.Print("请输入新入口路径（例如 /my-panel）：")
			p, _ := reader.ReadString('\n')
			*entryPath = strings.TrimSpace(p)
		case "3":
			*disable2FA = true
		case "4":
			*disableCaptcha = true
		case "5":
			*unlock = true
			*reopenIP = true
		default:
			return errors.New("已取消或选项无效")
		}
	}

	ctx := context.Background()
	aud := audit.New(st)
	var actions []string

	if *username != "" {
		u, err := config.ValidateUsername(*username)
		if err != nil {
			return err
		}
		if err := st.UpdateAdminCredentials(ctx, u, ""); err != nil {
			return err
		}
		actions = append(actions, "重置用户名="+u)
	}
	if *password != "" {
		if err := config.ValidatePassword(*password); err != nil {
			return err
		}
		h, err := store.HashPassword(*password)
		if err != nil {
			return err
		}
		if err := st.UpdateAdminCredentials(ctx, "", h); err != nil {
			return err
		}
		_ = st.DeleteAllSessions(ctx)
		actions = append(actions, "重置密码并清空旧会话")
	}
	if *port > 0 {
		if err := config.ValidatePort(*port); err != nil {
			return err
		}
		if err := st.SetSetting(ctx, config.SettingPort, strconv.Itoa(*port)); err != nil {
			return err
		}
		actions = append(actions, fmt.Sprintf("重置端口=%d", *port))
	}
	if *entryPath != "" {
		np, err := config.NormalizeEntryPath(*entryPath)
		if err != nil {
			return err
		}
		if err := st.SetSetting(ctx, config.SettingEntryPath, np); err != nil {
			return err
		}
		actions = append(actions, "重置入口路径="+np)
	}
	if *source != "" {
		src, err := config.ValidatePreferredSource(*source)
		if err != nil {
			return err
		}
		if err := st.SetSetting(ctx, config.SettingPreferredSource, src); err != nil {
			return err
		}
		actions = append(actions, "重置首选源="+src)
	}
	if *disable2FA {
		if err := st.DisableTOTP(ctx); err != nil {
			return err
		}
		actions = append(actions, "关闭 2FA")
	}
	if *disableCaptcha {
		if err := st.DisableCaptcha(ctx); err != nil {
			return err
		}
		actions = append(actions, "关闭人机验证")
	}
	if *unlock {
		if err := st.ClearAllLockouts(ctx); err != nil {
			return err
		}
		actions = append(actions, "清空防爆破锁定")
	}
	if *reopenIP {
		if err := st.SetSetting(ctx, config.SettingDisableIPAccess, "false"); err != nil {
			return err
		}
		actions = append(actions, "重新开放 IP+自签端口访问")
	}

	summary := strings.Join(actions, "；")
	_ = aud.Log(ctx, "cli:vps_reset", "local", "settings", "cli_reset", summary)
	fmt.Printf("重置完成：%s\n", summary)
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "/var/lib/vpshub", "面板数据目录")
	source := fs.String("source", "", "备份来源：github / ftp / file")
	filePath := fs.String("file", "", "本地加密备份包路径（source=file 时使用）")
	password := fs.String("password", "", "AES-256 备份解密密码（建议留空通过终端隐藏输入或环境变量 VPSHUB_BACKUP_PASSWORD）")
	modulesRaw := fs.String("modules", "", "要恢复的模块列表（逗号分隔，留空则恢复备份包内全部模块）")
	autoInstall := fs.Bool("auto-install", true, "自动从软件商城补装新机缺失的已用软件")
	replaceIP := fs.Bool("replace-ip", true, "自动探测新机公网 IPv4 并替换代理与面板记录中的旧 IP")
	startServices := fs.Bool("start-services", true, "恢复后按依赖顺序启动/重载服务并自检")
	sourceOverride := fs.String("app-source", "", "补装缺失软件时显式指定下载源（alwaysdata / github）")
	// GitHub 选项
	ghOwner := fs.String("gh-owner", "", "GitHub 私有仓库 Owner")
	ghRepo := fs.String("gh-repo", "", "GitHub 私有仓库名")
	ghToken := fs.String("gh-token", "", "GitHub Token（也可设 VPSHUB_GH_TOKEN）")
	// FTP / FTPS 选项
	ftpProto := fs.String("ftp-proto", "ftps", "FTP 协议：ftps / ftps-implicit / ftp")
	ftpHost := fs.String("ftp-host", "", "FTP/FTPS 主机地址")
	ftpPort := fs.Int("ftp-port", 0, "FTP/FTPS 端口（默认 21 或隐式 990）")
	ftpUser := fs.String("ftp-user", "", "FTP/FTPS 用户名")
	ftpPass := fs.String("ftp-pass", "", "FTP/FTPS 密码（也可设 VPSHUB_FTP_PASS）")
	ftpDir := fs.String("ftp-dir", "/backups/vpshub", "FTP/FTPS 备份目录")
	ftpInsecure := fs.Bool("ftp-insecure", false, "跳过 FTP/FTPS TLS 证书校验（仅自签证书时启用）")
	if err := fs.Parse(args); err != nil {
		return err
	}

	reader := bufio.NewReader(os.Stdin)
	prompt := func(label, def string) string {
		if def != "" {
			fmt.Printf("%s [%s]: ", label, def)
		} else {
			fmt.Printf("%s: ", label)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}
	promptSecret := func(label string) string {
		fi, err := os.Stdin.Stat()
		isTTY := err == nil && (fi.Mode()&os.ModeCharDevice) != 0
		if isTTY {
			if sttyBin, lerr := exec.LookPath("stty"); lerr == nil {
				fmt.Printf("%s（输入已隐藏）: ", label)
				off := exec.Command(sttyBin, "-echo")
				off.Stdin = os.Stdin
				if off.Run() == nil {
					defer func() {
						on := exec.Command(sttyBin, "echo")
						on.Stdin = os.Stdin
						_ = on.Run()
						fmt.Println()
					}()
					line, _ := reader.ReadString('\n')
					return strings.TrimSpace(line)
				}
				fmt.Println()
			}
		}
		return prompt(label+"（当前终端不支持隐藏输入）", "")
	}
	paths := config.ResolvePaths(*dataDir)
	createDownloadTemp := func() (*os.File, error) {
		tmpParent := paths.DataDir
		if err := os.MkdirAll(tmpParent, 0o700); err != nil {
			tmpParent = ""
		}
		return os.CreateTemp(tmpParent, "vpshub-cli-restore-*"+backup.ArchiveSuffix)
	}

	src := strings.ToLower(strings.TrimSpace(*source))
	if src == "" {
		fmt.Println("=== VPS Hub 换机一键还原向导 ===")
		fmt.Println("1) GitHub 私有加密仓库（Releases）")
		fmt.Println("2) FTP / FTPS 空间（适配 Alwaysdata，TLS 会话复用）")
		fmt.Println("3) 本地加密备份文件（.tar.gz.vhsb）")
		choice := prompt("请选择备份来源编号 (1-3)", "1")
		switch choice {
		case "1":
			src = backup.DestGitHub
		case "2":
			src = backup.DestFTP
		case "3":
			src = backup.DestFile
		default:
			return errors.New("选项无效，已退出")
		}
	}

	edPub, err := verify.ParsePublicKeyBase64(vpshub.PublicKeyBytes)
	if err != nil {
		return fmt.Errorf("内嵌 Ed25519 公钥校验失败: %w", err)
	}
	var st *store.Store
	if fileExists(paths.DBPath) {
		if opened, oerr := store.Open(paths.DBPath); oerr == nil {
			st = opened
			defer st.Close()
		}
	}
	var aud *audit.Logger
	if st != nil {
		aud = audit.New(st)
	}
	dl := verify.NewDownloader(edPub)
	dl.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	var appSvc *appstore.Service
	if st != nil {
		appSvc = appstore.NewService(st, aud, dl)
	}
	bSvc := backup.NewService(st, aud, heavylock.New(), paths.DataDir, Version)
	bSvc.AppStore = appSvc
	if st != nil {
		fwSvc := firewall.NewService(st)
		bSvc.FirewallSyncFn = func(ctx context.Context) error {
			if !fwSvc.CheckNFTAvailable() {
				return nil
			}
			return fwSvc.Apply(ctx)
		}
	}

	ctx := context.Background()
	localArchive := strings.TrimSpace(*filePath)
	cleanupArchive := false

	switch src {
	case backup.DestGitHub:
		owner := strings.TrimSpace(*ghOwner)
		if owner == "" {
			owner = prompt("GitHub 仓库 Owner", "")
		}
		repo := strings.TrimSpace(*ghRepo)
		if repo == "" {
			repo = prompt("GitHub 私有仓库名", "")
		}
		token := strings.TrimSpace(*ghToken)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("VPSHUB_GH_TOKEN"))
		}
		if token == "" {
			token = promptSecret("GitHub Personal Access Token（需 repo 权限）")
		}
		ghCfg := backup.GitHubConfig{Owner: owner, Repo: repo, Token: token}
		fmt.Println("正在拉取 GitHub Releases 备份列表...")
		versions, err := bSvc.GitHub.ListBackups(ctx, ghCfg)
		if err != nil {
			return err
		}
		if len(versions) == 0 {
			return errors.New("未在该 GitHub 仓库找到任何 .tar.gz.vhsb 加密备份包")
		}
		for i, v := range versions {
			fmt.Printf("  %d) %s  (%s, %d bytes)\n", i+1, v.Name, v.Tag, v.SizeBytes)
		}
		idxStr := prompt("请选择要还原的编号", "1")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 1 || idx > len(versions) {
			return errors.New("编号无效")
		}
		chosen := versions[idx-1]
		tmp, err := createDownloadTemp()
		if err != nil {
			return err
		}
		localArchive = tmp.Name()
		_ = tmp.Close()
		cleanupArchive = true
		fmt.Printf("正在下载 %s ...\n", chosen.Name)
		if err := bSvc.GitHub.DownloadAsset(ctx, ghCfg, chosen.ID, localArchive); err != nil {
			_ = os.Remove(localArchive)
			return err
		}
	case backup.DestFTP:
		proto := strings.ToLower(strings.TrimSpace(*ftpProto))
		host := strings.TrimSpace(*ftpHost)
		if host == "" {
			host = prompt("FTP/FTPS 主机地址（如 ftp-xxx.alwaysdata.net）", "")
		}
		port := *ftpPort
		if port <= 0 {
			if proto == backup.FTPProtoFTPSImplicit {
				port = 990
			} else {
				port = 21
			}
		}
		user := strings.TrimSpace(*ftpUser)
		if user == "" {
			user = prompt("FTP/FTPS 用户名", "")
		}
		pass := *ftpPass
		if pass == "" {
			pass = os.Getenv("VPSHUB_FTP_PASS")
		}
		if pass == "" {
			pass = promptSecret("FTP/FTPS 密码")
		}
		rdir := strings.TrimSpace(*ftpDir)
		if rdir == "" {
			rdir = prompt("远端备份目录", "/backups/vpshub")
		}
		ftpCfg := backup.FTPConfig{
			Protocol:           proto,
			Host:               host,
			Port:               port,
			Username:           user,
			Password:           pass,
			RemoteDir:          backup.NormalizeRemoteDir(rdir),
			InsecureSkipVerify: *ftpInsecure,
		}
		fmt.Printf("正在连接 %s %s:%d%s 拉取备份列表...\n", strings.ToUpper(proto), host, port, ftpCfg.RemoteDir)
		versions, err := bSvc.FTP.ListBackups(ctx, ftpCfg)
		if err != nil {
			return err
		}
		if len(versions) == 0 {
			return errors.New("该 FTP 目录内未找到任何 .tar.gz.vhsb 加密备份包")
		}
		for i, v := range versions {
			fmt.Printf("  %d) %s  (%d bytes)\n", i+1, v.Name, v.SizeBytes)
		}
		idxStr := prompt("请选择要还原的编号", "1")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 1 || idx > len(versions) {
			return errors.New("编号无效")
		}
		chosen := versions[idx-1]
		tmp, err := createDownloadTemp()
		if err != nil {
			return err
		}
		localArchive = tmp.Name()
		_ = tmp.Close()
		cleanupArchive = true
		fmt.Printf("正在下载 %s ...\n", chosen.Name)
		if err := bSvc.FTP.DownloadFile(ctx, ftpCfg, chosen.ID, localArchive); err != nil {
			_ = os.Remove(localArchive)
			return err
		}
	case backup.DestFile:
		if localArchive == "" {
			localArchive = prompt("请输入本地 .tar.gz.vhsb 加密备份包路径", "")
		}
		if !fileExists(localArchive) {
			return fmt.Errorf("找不到备份文件：%s", localArchive)
		}
	default:
		return fmt.Errorf("不支持的来源：%s（仅支持 github / ftp / file）", src)
	}
	if cleanupArchive {
		defer os.Remove(localArchive)
	}

	pw := *password
	if pw == "" {
		pw = os.Getenv("VPSHUB_BACKUP_PASSWORD")
	}
	if pw == "" {
		pw = promptSecret("请输入 AES-256 备份解密密码")
	}
	if pw == "" {
		return errors.New("解密密码不能为空")
	}

	fmt.Println("正在校验加密包并读取 manifest.json ...")
	manifest, err := backup.InspectEncryptedBackup(ctx, localArchive, pw)
	if err != nil {
		return err
	}
	fmt.Printf("校验通过！备份时间=%s | 源主机=%s | 旧IP=%s | 包含模块=%s | 已用软件=%s\n",
		manifest.CreatedAt, manifest.Hostname, manifest.PublicIP,
		strings.Join(manifest.Modules, ","), strings.Join(manifest.InstalledApps, ","))

	var selectedMods []string
	if strings.TrimSpace(*modulesRaw) != "" {
		for _, p := range strings.Split(*modulesRaw, ",") {
			if t := strings.TrimSpace(p); t != "" {
				selectedMods = append(selectedMods, t)
			}
		}
	} else {
		ans := prompt("请输入要恢复的模块（逗号分隔，直接回车恢复全部）", strings.Join(manifest.Modules, ","))
		for _, p := range strings.Split(ans, ",") {
			if t := strings.TrimSpace(p); t != "" {
				selectedMods = append(selectedMods, t)
			}
		}
	}

	activeAppSrc := strings.TrimSpace(*sourceOverride)
	var installFn func(ctx context.Context, appID, srcOverride string) error
	if appSvc != nil {
		installFn = func(ictx context.Context, appID, _ string) error {
			for {
				task, err := appSvc.InstallApp(ictx, appID, appstore.InstallOptions{
					SourceOverride: activeAppSrc,
					ConfirmRisk:    true,
					Actor:          "cli:vps_restore",
					ClientIP:       "local",
				})
				if err != nil {
					return err
				}
				var last appstore.TaskStatus
				for i := 0; i < 180; i++ {
					cur, ok := appSvc.GetTask(task.ID)
					if !ok {
						break
					}
					last = cur
					if cur.State == "succeeded" || cur.State == "failed" {
						break
					}
					time.Sleep(1 * time.Second)
				}
				if last.State == "succeeded" {
					return nil
				}
				if last.ErrorCode == appstore.ErrCodeSourceUnreachable {
					ans := prompt(fmt.Sprintf("补装 %s 时下载源 %s 不可达，是否临时切换到 %s 重试？[y/N]", appID, last.FailedSource, last.SuggestedFallback), "N")
					if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
						activeAppSrc = last.SuggestedFallback
						continue
					}
					return errors.New("用户取消切源，跳过自动补装")
				}
				return errors.New(last.Message)
			}
		}
	}

	report, err := backup.ExecuteRestore(ctx, backup.DefaultPaths(paths.DataDir), st, backup.RestoreOptions{
		ArchivePath:    localArchive,
		Password:       pw,
		Modules:        selectedMods,
		AutoInstallApp: *autoInstall,
		SourceOverride: activeAppSrc,
		ReplaceIP:      *replaceIP,
		StartServices:  *startServices,
		Actor:          "cli:vps_restore",
		ClientIP:       "local",
		InstallAppFn:   installFn,
		Logf: func(format string, a ...any) {
			fmt.Printf("[还原] "+format+"\n", a...)
		},
	})
	if err != nil {
		return err
	}

	fmt.Println("\n==================== 换机还原自检报告 ====================")
	fmt.Printf("旧公网 IP：%s  ->  新公网 IPv4：%s（已自动替换：%v）\n", report.OldIP, report.NewIP, report.IPReplaced)
	fmt.Printf("已恢复模块：%s\n", strings.Join(report.RestoredModules, ", "))
	if len(report.InstalledApps) > 0 {
		fmt.Printf("已自动补装软件：%s\n", strings.Join(report.InstalledApps, ", "))
	}
	if len(report.ServiceChecks) > 0 {
		fmt.Println("\n--- 服务状态自检 ---")
		for _, sc := range report.ServiceChecks {
			fmt.Printf("  [%s] %s (%s): %s\n", strings.ToUpper(sc.Status), sc.Name, sc.Unit, sc.Message)
		}
	}
	if len(report.Warnings) > 0 {
		fmt.Println("\n--- 提醒与警告 ---")
		for _, w := range report.Warnings {
			fmt.Printf("  [!] %s\n", w)
		}
	}
	if len(report.DNSChecklist) > 0 {
		fmt.Println("\n================ 换机收尾 DNS 修改清单 ================")
		for _, item := range report.DNSChecklist {
			fmt.Printf("  - %-28s  [%s]  -> 请修改 A 记录指向 %s\n", item.Domain, item.Role, item.NewIP)
		}
		fmt.Println("提示：DNS 生效后，网站访问、代理节点连接与 acme.sh 自动续签即全面恢复。")
	}
	fmt.Println("==========================================================")
	return nil
}
