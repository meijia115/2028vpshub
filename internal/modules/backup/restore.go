package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/drive"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
	"github.com/meijia115/2028vpshub/internal/modules/proxy"
)

// RestoreOptions 描述按需回滚或新机一键搬家的控制选项。
type RestoreOptions struct {
	ArchivePath    string
	Password       string
	Modules        []string // 为空则恢复备份包内的全部模块
	AutoInstallApp bool     // 自动调用 appstore 补装新机缺失软件
	SourceOverride string   // 补装软件时用户显式同意临时切源（alwaysdata / github）
	ReplaceIP      bool     // 自动探测新机公网 IPv4 并替换旧 IP
	NewIPOverride  string   // 测试/CLI 手动指定新机公网 IPv4
	StartServices  bool     // 恢复完成后按序启动/重载服务并自检
	Actor          string
	ClientIP       string
	// 可注入钩子（便于免 root 单元测试）
	PublicIPFn     func(ctx context.Context) string
	InstallAppFn   func(ctx context.Context, appID, sourceOverride string) error
	PGRestoreFn    func(ctx context.Context, dbURL, dumpPath string) error
	StopServiceFn  func(ctx context.Context, unit string) error
	DaemonReloadFn func(ctx context.Context) error
	ServiceCtrlFn  func(ctx context.Context, unit string) ServiceCheckItem
	FirewallSyncFn func(ctx context.Context) error
	Logf           func(format string, args ...any)
}

func defaultStopService(ctx context.Context, unit string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	listCmd := exec.CommandContext(ctx, "systemctl", "list-unit-files", unit)
	if out, err := listCmd.CombinedOutput(); err != nil || !strings.Contains(string(out), unit) {
		return nil
	}
	cmd := exec.CommandContext(ctx, "systemctl", "stop", unit)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("停止服务 %s 失败: %v (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultDaemonReload(ctx context.Context) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, "systemctl", "daemon-reload")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type rollbackEntry struct {
	dstPath  string
	snapPath string
	existed  bool
	isDir    bool
	perm     os.FileMode
}

type restoreRollback struct {
	root          string
	entries       []rollbackEntry
	seen          map[string]bool
	panelSnapPath string
	panelLive     bool
}

func newRestoreRollback(root string) *restoreRollback {
	return &restoreRollback{
		root: root,
		seen: map[string]bool{},
	}
}

func (rb *restoreRollback) snapshotPath(dst string) error {
	if rb == nil || strings.TrimSpace(dst) == "" {
		return nil
	}
	clean := filepath.Clean(dst)
	if rb.seen[clean] {
		return nil
	}
	rb.seen[clean] = true
	info, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			rb.entries = append(rb.entries, rollbackEntry{dstPath: clean, existed: false})
			return nil
		}
		return fmt.Errorf("检查回滚目标 %s 失败: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("检测到符号链接回滚目标，已拦截：%s", clean)
	}
	snapPath := filepath.Join(rb.root, fmt.Sprintf("entry-%d", len(rb.entries)))
	if info.IsDir() {
		if err := copyDirContents(clean, snapPath, 0); err != nil {
			return fmt.Errorf("创建目录回滚快照 %s 失败: %w", clean, err)
		}
		rb.entries = append(rb.entries, rollbackEntry{
			dstPath:  clean,
			snapPath: snapPath,
			existed:  true,
			isDir:    true,
			perm:     info.Mode().Perm(),
		})
		return nil
	}
	if err := copyFileStream(clean, snapPath, info.Mode().Perm()); err != nil {
		return fmt.Errorf("创建文件回滚快照 %s 失败: %w", clean, err)
	}
	rb.entries = append(rb.entries, rollbackEntry{
		dstPath:  clean,
		snapPath: snapPath,
		existed:  true,
		isDir:    false,
		perm:     info.Mode().Perm(),
	})
	return nil
}

func (rb *restoreRollback) restoreAll(ctx context.Context, liveStore *store.Store, panelDBPath, keepBackupCfgRaw string, logf func(string, ...any)) {
	if rb == nil {
		return
	}
	logf("检测到还原步骤失败，正在自动回滚已覆盖的文件与数据库...")
	if rb.panelLive && rb.panelSnapPath != "" && fileExists(rb.panelSnapPath) && liveStore != nil {
		if err := restorePanelDB(ctx, liveStore, rb.panelSnapPath, panelDBPath, keepBackupCfgRaw); err != nil {
			logf("[警告] 回滚面板数据库失败: %v", err)
		}
	}
	for i := len(rb.entries) - 1; i >= 0; i-- {
		e := rb.entries[i]
		if !e.existed {
			_ = os.RemoveAll(e.dstPath)
			continue
		}
		if e.isDir {
			_ = os.RemoveAll(e.dstPath)
			if err := copyDirContents(e.snapPath, e.dstPath, e.perm); err != nil {
				logf("[警告] 回滚目录 %s 失败: %v", e.dstPath, err)
			}
			continue
		}
		removeSQLiteSidecars(e.dstPath)
		if err := atomicWriteFile(e.dstPath, e.snapPath, e.perm); err != nil {
			logf("[警告] 回滚文件 %s 失败: %v", e.dstPath, err)
		}
	}
}

func defaultPGRestore(ctx context.Context, dbURL, dumpPath string) error {
	bin, err := exec.LookPath("pg_restore")
	if err != nil {
		return errors.New("未找到 pg_restore 命令，无法自动导入本机 PostgreSQL 快照")
	}
	cleanURL, pgEnv := sanitizePGConnEnv(dbURL)
	cmd := exec.CommandContext(ctx, bin, "--clean", "--if-exists", "--no-owner", "--no-privileges", "-d", cleanURL, dumpPath)
	if len(pgEnv) > 0 {
		cmd.Env = append(os.Environ(), pgEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pg_restore 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultServiceCtrl(ctx context.Context, unit string) ServiceCheckItem {
	item := ServiceCheckItem{Name: strings.TrimSuffix(unit, ".service"), Unit: unit, Status: "skipped"}
	if _, err := exec.LookPath("systemctl"); err != nil {
		item.Message = "当前环境无 systemctl，已跳过服务启停"
		return item
	}
	// 检查 unit 是否存在
	listCmd := exec.CommandContext(ctx, "systemctl", "list-unit-files", unit)
	if out, err := listCmd.CombinedOutput(); err != nil || !strings.Contains(string(out), unit) {
		item.Message = "系统未注册该服务单元，已跳过"
		return item
	}
	action := "restart"
	if unit == "caddy.service" {
		action = "reload"
	}
	cmd := exec.CommandContext(ctx, "systemctl", action, unit)
	if _, err := cmd.CombinedOutput(); err != nil && unit == "caddy.service" {
		cmd = exec.CommandContext(ctx, "systemctl", "restart", unit)
		_, err = cmd.CombinedOutput()
		if err != nil {
			item.Status = "failed"
			item.Message = "启动/重载失败：" + err.Error()
			return item
		}
	} else if err != nil {
		item.Status = "failed"
		item.Message = "启动失败：" + err.Error()
		return item
	}
	activeCmd := exec.CommandContext(ctx, "systemctl", "is-active", unit)
	out, err := activeCmd.CombinedOutput()
	st := strings.TrimSpace(string(out))
	if err == nil && st == "active" {
		item.Status = "ok"
		item.Message = "运行正常 (active)"
	} else {
		item.Status = "warn"
		item.Message = fmt.Sprintf("服务状态：%s", st)
	}
	return item
}

// ExecuteRestore 执行解密校验、补装缺失软件、按依赖顺序恢复、IPv4 替换、服务自检与 DNS 收尾清单生成。
func ExecuteRestore(ctx context.Context, paths Paths, st *store.Store, opts RestoreOptions) (RestoreReport, error) {
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if opts.ArchivePath == "" {
		return RestoreReport{}, errors.New("缺少备份包路径")
	}

	tmpDir, err := os.MkdirTemp(ensureParentDir(paths.DataDir), "vpshub-restore-*")
	if err != nil {
		return RestoreReport{}, fmt.Errorf("创建临时解压目录失败: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer os.RemoveAll(tmpDir)

	logf("正在流式解密并校验备份包...")
	manifest, err := DecryptAndExtract(ctx, opts.ArchivePath, opts.Password, tmpDir)
	if err != nil {
		return RestoreReport{}, err
	}

	// 计算本次实际要恢复的模块（与包内模块取交集，按依赖顺序）
	avail := map[string]bool{}
	for _, m := range manifest.Modules {
		avail[m] = true
	}
	requested := opts.Modules
	if len(requested) == 0 {
		requested = manifest.Modules
	}
	var toRestore []string
	for _, m := range NormalizeModules(requested) {
		if avail[m] {
			toRestore = append(toRestore, m)
		}
	}
	if len(toRestore) == 0 {
		return RestoreReport{}, errors.New("所选模块均不在该备份包中")
	}
	want := map[string]bool{}
	for _, m := range toRestore {
		want[m] = true
	}

	report := RestoreReport{
		ArchiveName:     filepath.Base(opts.ArchivePath),
		OldIP:           strings.TrimSpace(manifest.PublicIP),
		SourceArch:      strings.TrimSpace(manifest.Arch),
		TargetArch:      runtime.GOARCH,
		RestoredModules: toRestore,
		ServiceChecks:   make([]ServiceCheckItem, 0),
		DNSChecklist:    make([]DNSChecklistItem, 0),
	}
	if report.SourceArch != "" && report.TargetArch != "" && !strings.EqualFold(report.SourceArch, report.TargetArch) {
		report.CrossArch = true
		msg := fmt.Sprintf("检测到跨架构迁移（备份源：%s → 当前主机：%s）。配置文件可通用恢复，请确保已安装的程序二进制均为 %s 架构（建议开启自动补装或通过软件商城重装）。",
			report.SourceArch, report.TargetArch, report.TargetArch)
		logf("[提示] %s", msg)
		report.Warnings = append(report.Warnings, msg)
	}

	// 1. 新机自动补装缺失的已用软件（绝不静默切源）
	if opts.AutoInstallApp && len(manifest.InstalledApps) > 0 {
		missing := filterMissingApps(paths, manifest.InstalledApps, want)
		for _, appID := range missing {
			spec, ok := appstore.LookupApp(appID)
			if !ok {
				continue
			}
			logf("检测到新机缺少软件 %s（%s），正在从软件商城自动补装...", spec.Name, spec.ID)
			if opts.InstallAppFn == nil {
				report.SkippedApps = append(report.SkippedApps, appID)
				report.Warnings = append(report.Warnings, fmt.Sprintf("未接入自动安装器，请稍后前往软件商城手动安装 %s", spec.Name))
				continue
			}
			if err := opts.InstallAppFn(ctx, appID, opts.SourceOverride); err != nil {
				var appErr *appstore.AppError
				if errors.As(err, &appErr) && appErr.Code == appstore.ErrCodeSourceUnreachable {
					return report, &BackupError{
						HTTPStatus:        502,
						Code:              ErrCodeSourceSwitchAsk,
						Message:           fmt.Sprintf("补装 %s 时首选源 %s 不可达，绝不静默切源。请确认是否临时切换到 %s 重试。", spec.Name, appErr.FailedSource, appErr.SuggestedFallback),
						FailedSource:      appErr.FailedSource,
						SuggestedFallback: appErr.SuggestedFallback,
					}
				}
				report.Warnings = append(report.Warnings, fmt.Sprintf("补装 %s 失败（已继续恢复其余数据）：%s", spec.Name, err.Error()))
				report.SkippedApps = append(report.SkippedApps, appID)
				continue
			}
			report.InstalledApps = append(report.InstalledApps, appID)
		}
	}

	// 2. 还原前创建本地回滚快照（任一关键快照/恢复步骤失败自动回滚）
	rollbackDir := filepath.Join(tmpDir, "_rollback")
	if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
		return report, fmt.Errorf("创建本地回滚快照目录失败: %w", err)
	}
	rb := newRestoreRollback(rollbackDir)
	var savedBackupCfgRaw string
	snapOrErr := func(p string) error {
		return rb.snapshotPath(p)
	}
	if want[ModCerts] {
		if err := snapOrErr(paths.AcmeHome); err != nil {
			return report, err
		}
		if err := snapOrErr(paths.SSLDir); err != nil {
			return report, err
		}
	}
	if want[ModPanel] {
		if st != nil {
			savedBackupCfgRaw, _, _ = st.GetSetting(ctx, SettingKeyConfig)
			if fileExists(paths.PanelDB) {
				snapDB := filepath.Join(rollbackDir, "panel-rollback.db")
				if err := HotBackupSQLite(ctx, paths.PanelDB, snapDB); err != nil {
					return report, fmt.Errorf("创建面板数据库回滚快照失败: %w", err)
				}
				rb.panelSnapPath = snapDB
				rb.panelLive = true
			}
		} else if err := snapOrErr(paths.PanelDB); err != nil {
			return report, err
		}
		if err := snapOrErr(paths.PanelTLSDir); err != nil {
			return report, err
		}
	}
	if want[ModSites] {
		for _, p := range []string{paths.WebRoot, paths.Caddyfile, paths.PHPDir} {
			if err := snapOrErr(p); err != nil {
				return report, err
			}
		}
	}
	if want[ModDrive] {
		for _, p := range []string{paths.TeldriveConfig, paths.RcloneConfig, paths.WebDAVEnv, paths.WebDAVHtpasswd, paths.OpenListConfig, paths.OpenListDB, paths.Aria2Config, paths.Aria2Session} {
			if err := snapOrErr(p); err != nil {
				return report, err
			}
		}
	}
	if want[ModKeepalive] {
		for _, p := range []string{paths.KeepaliveRoot, paths.KeepalivePluginsDir} {
			if err := snapOrErr(p); err != nil {
				return report, err
			}
		}
	}
	if want[ModProxy] {
		for _, p := range []string{paths.XrayConfig, paths.HysteriaConfig, paths.HysteriaNFT} {
			if err := snapOrErr(p); err != nil {
				return report, err
			}
		}
	}
	if want[ModRouting] {
		for _, p := range []string{paths.DaeConfig, paths.DaeCDNDat} {
			if err := snapOrErr(p); err != nil {
				return report, err
			}
		}
	}
	if want[ModFirewall] {
		if err := snapOrErr(paths.FirewallNFT); err != nil {
			return report, err
		}
	}

	stopFn := opts.StopServiceFn
	if stopFn == nil && opts.StartServices {
		stopFn = defaultStopService
	}
	stoppedUnits := make([]string, 0, 6)
	stopUnit := func(unit string) {
		if stopFn == nil {
			return
		}
		logf("正在停止服务 %s 以安全覆盖数据文件...", unit)
		if err := stopFn(ctx, unit); err != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("停止 %s 警告：%s", unit, err.Error()))
		} else {
			stoppedUnits = append(stoppedUnits, unit)
		}
	}
	restartStoppedOnRollback := func() {
		if len(stoppedUnits) == 0 {
			return
		}
		ctrlFn := opts.ServiceCtrlFn
		if ctrlFn == nil {
			ctrlFn = defaultServiceCtrl
		}
		for _, u := range stoppedUnits {
			_ = ctrlFn(ctx, u)
		}
	}
	failWithRollback := func(err error) (RestoreReport, error) {
		rb.restoreAll(ctx, st, paths.PanelDB, savedBackupCfgRaw, logf)
		restartStoppedOnRollback()
		return report, err
	}

	// 2.0 覆盖 DB/Session 前先停相关服务
	if want[ModSites] {
		stopUnit("php8.3-fpm.service")
		stopUnit("caddy.service")
	}
	if want[ModDrive] {
		stopUnit("openlist.service")
		stopUnit("aria2.service")
		stopUnit("rclone-webdav.service")
		stopUnit("teldrive.service")
	}

	// 2.1 SSL 证书与 DNS 凭证
	if want[ModCerts] {
		logf("正在恢复 SSL 证书与 acme.sh 凭证...")
		if err := copyDirContents(filepath.Join(tmpDir, "modules/certs/acme.sh"), paths.AcmeHome, 0); err != nil {
			return failWithRollback(fmt.Errorf("恢复 acme.sh 目录失败: %w", err))
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/certs/ssl"), paths.SSLDir, 0); err != nil {
			return failWithRollback(fmt.Errorf("恢复证书目录失败: %w", err))
		}
	}

	// 2.2 面板配置与安全（保存当前备份目标配置以免回滚后丢失新机配置）
	if want[ModPanel] {
		logf("正在恢复面板数据库与自签 TLS 证书...")
		if err := restorePanelDB(ctx, st, filepath.Join(tmpDir, "modules/panel/vpshub.db"), paths.PanelDB, savedBackupCfgRaw); err != nil {
			return failWithRollback(fmt.Errorf("恢复面板数据库失败: %w", err))
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/panel/tls"), paths.PanelTLSDir, 0o700); err != nil {
			return failWithRollback(fmt.Errorf("恢复面板自签证书失败: %w", err))
		}
		report.PanelRestartRequired = true
		report.Warnings = append(report.Warnings, "已恢复面板数据库或 TLS 证书，请执行 vps_restart 或 systemctl restart vpshub.service 以使内存配置、端口与证书彻底生效。")
	}

	// 2.3 网站文件与 SQLite 数据库（清理目标站点库残留 WAL/SHM/Journal，并恢复 www-data 属主与权限）
	if want[ModSites] {
		logf("正在恢复网站文件、SQLite 热备快照、Caddyfile 与 PHP 8.3 配置...")
		srcWWW := filepath.Join(tmpDir, "modules/sites/www")
		if sqlites, scanErr := ScanSQLiteFiles(srcWWW, map[string]bool{"_acme": true}); scanErr != nil {
			report.Warnings = append(report.Warnings, "扫描待恢复网站 SQLite 数据库失败: "+scanErr.Error())
		} else if len(sqlites) > 0 {
			for _, sf := range sqlites {
				if rel, rerr := filepath.Rel(srcWWW, sf); rerr == nil {
					removeSQLiteSidecars(filepath.Join(paths.WebRoot, rel))
				}
			}
		}
		if err := copyDirContents(srcWWW, paths.WebRoot, 0); err != nil {
			return failWithRollback(fmt.Errorf("恢复网站文件失败: %w", err))
		}
		if werr := normalizeRestoredSitesOwnership(srcWWW, paths.WebRoot, logf); werr != nil {
			report.Warnings = append(report.Warnings, "恢复网站目录属主/权限出现警告: "+werr.Error())
		}
		if src := filepath.Join(tmpDir, "modules/sites/Caddyfile"); fileExists(src) {
			if err := atomicWriteFile(paths.Caddyfile, src, 0o644); err != nil {
				return failWithRollback(fmt.Errorf("恢复 Caddyfile 失败: %w", err))
			}
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/sites/php83"), paths.PHPDir, 0); err != nil {
			report.Warnings = append(report.Warnings, "恢复 PHP 8.3 配置出现警告: "+err.Error())
		}
	}

	// 2.4 TG 网盘与离线下载
	var driveMeta DriveBackupMeta
	if want[ModDrive] {
		logf("正在恢复 TG 网盘（Teldrive 2.0 密钥/配置、Rclone/htpasswd、OpenList 与 Aria2）...")
		if b, err := os.ReadFile(filepath.Join(tmpDir, "modules/drive/drive-meta.json")); err == nil {
			_ = json.Unmarshal(b, &driveMeta)
		}
		copyPairs := []struct {
			src      string
			dst      string
			perm     os.FileMode
			critical bool
			sqliteDB bool
		}{
			{"modules/drive/teldrive/config.toml", paths.TeldriveConfig, 0o600, false, false},
			{"modules/drive/rclone/rclone.conf", paths.RcloneConfig, 0o600, false, false},
			{"modules/drive/rclone/webdav.env", paths.WebDAVEnv, 0o600, false, false},
			{"modules/drive/rclone/webdav.htpasswd", paths.WebDAVHtpasswd, 0o600, false, false},
			{"modules/drive/openlist/config.json", paths.OpenListConfig, 0o600, false, false},
			{"modules/drive/openlist/data.db", paths.OpenListDB, 0o600, true, true},
			{"modules/drive/aria2/aria2.conf", paths.Aria2Config, 0o600, false, false},
			{"modules/drive/aria2/aria2.session", paths.Aria2Session, 0o600, false, false},
		}
		for _, pair := range copyPairs {
			src := filepath.Join(tmpDir, pair.src)
			if fileExists(src) {
				if pair.sqliteDB {
					removeSQLiteSidecars(pair.dst)
				}
				if err := atomicWriteFile(pair.dst, src, pair.perm); err != nil {
					if pair.critical {
						return failWithRollback(fmt.Errorf("恢复关键文件 %s 失败: %w", pair.dst, err))
					}
					report.Warnings = append(report.Warnings, fmt.Sprintf("恢复 %s 失败: %v", pair.dst, err))
				}
			}
		}
		// 若为本机 PostgreSQL 模式且含 pg_dump 快照，自动导入
		pgDump := filepath.Join(tmpDir, "modules/drive/postgresql/teldrive.pgdump")
		if driveMeta.HasPGDump && fileExists(pgDump) && strings.TrimSpace(driveMeta.DBURL) != "" {
			logf("正在通过 pg_restore 导入本机 PostgreSQL 快照...")
			restoreFn := opts.PGRestoreFn
			if restoreFn == nil {
				restoreFn = defaultPGRestore
			}
			if err := restoreFn(ctx, driveMeta.DBURL, pgDump); err != nil {
				report.Warnings = append(report.Warnings, "本机 PostgreSQL 导入失败（请确认 PG 已启动后重试）: "+err.Error())
			}
		} else if driveMeta.PGMode == drive.DBModeExternal && driveMeta.DBURL != "" {
			logf("检测到外部云 PostgreSQL，完整连接串已随 config.toml 与面板库恢复，无需重新建库。")
		}
	}

	// 2.5 网站保活隔离区与自定义模板
	if want[ModKeepalive] {
		logf("正在恢复去缓存后的保活浏览器隔离区（含 Cookie、identity.json 与自定义模板）...")
		if err := copyDirContents(filepath.Join(tmpDir, "modules/keepalive/profiles"), paths.KeepaliveRoot, 0o700); err != nil {
			report.Warnings = append(report.Warnings, "恢复保活隔离区出现警告: "+err.Error())
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/keepalive/templates"), paths.KeepalivePluginsDir, 0o755); err != nil {
			report.Warnings = append(report.Warnings, "恢复自定义保活模板出现警告: "+err.Error())
		}
	}

	// 2.6 代理服务（Xray / Hysteria 2）
	if want[ModProxy] {
		logf("正在恢复 Xray 443 与 Hysteria 2 配置（锁定 Hy2 0600 权限）...")
		if src := filepath.Join(tmpDir, "modules/proxy/xray-config.json"); fileExists(src) {
			if err := atomicWriteFile(paths.XrayConfig, src, 0o644); err != nil {
				return failWithRollback(fmt.Errorf("恢复 Xray 配置失败: %w", err))
			}
		}
		if src := filepath.Join(tmpDir, "modules/proxy/hysteria-config.yaml"); fileExists(src) {
			if err := atomicWriteFile(paths.HysteriaConfig, src, 0o600); err != nil {
				return failWithRollback(fmt.Errorf("恢复 Hysteria 2 配置失败: %w", err))
			}
			_ = os.Chmod(paths.HysteriaConfig, 0o600)
		}
		if src := filepath.Join(tmpDir, "modules/proxy/hysteria_porthopping.nft"); fileExists(src) {
			if err := atomicWriteFile(paths.HysteriaNFT, src, 0o644); err != nil {
				return failWithRollback(fmt.Errorf("恢复 Hysteria 2 端口跳跃规则失败: %w", err))
			}
		}
	}

	// 2.7 dae 透明分流（严格目录 0700、配置 0600 权限）
	if want[ModRouting] {
		logf("正在恢复 dae 透明分流配置并锁定目录 0700 / 文件 0600 权限...")
		if src := filepath.Join(tmpDir, "modules/routing/config.dae"); fileExists(src) {
			if err := atomicWriteFileWithDirPerm(paths.DaeConfig, src, 0o600, 0o700); err != nil {
				return failWithRollback(fmt.Errorf("恢复 dae 配置失败: %w", err))
			}
			_ = os.Chmod(paths.DaeConfig, 0o600)
		}
		if src := filepath.Join(tmpDir, "modules/routing/cdn.dat"); fileExists(src) {
			if err := atomicWriteFileWithDirPerm(paths.DaeCDNDat, src, 0o644, 0o700); err != nil {
				return failWithRollback(fmt.Errorf("恢复 cdn.dat 失败: %w", err))
			}
		}
	}

	// 2.8 防火墙规则（恢复后强制联动重写以确保锁定新机 SSH 与面板端口）
	if want[ModFirewall] {
		logf("正在恢复防火墙规则并确保锁定当前 SSH 与面板端口...")
		if src := filepath.Join(tmpDir, "modules/firewall/vpshub.nft"); fileExists(src) {
			if err := atomicWriteFile(paths.FirewallNFT, src, 0o644); err != nil {
				return failWithRollback(fmt.Errorf("恢复防火墙文件失败: %w", err))
			}
		}
		if opts.FirewallSyncFn != nil {
			if err := opts.FirewallSyncFn(ctx); err != nil {
				return failWithRollback(fmt.Errorf("重新锁定 SSH/面板端口并重载防火墙失败: %w", err))
			}
		}
	}

	// 2.9 独立邮件通知配置（即使未勾选 panel 也能单独恢复）
	if want[ModNotify] && st != nil {
		if b, err := os.ReadFile(filepath.Join(tmpDir, "modules/notify/notify-config.json")); err == nil {
			var kv map[string]string
			if json.Unmarshal(b, &kv) == nil {
				toWrite := map[string]string{}
				if v := kv[notify.SettingKeySMTP]; strings.TrimSpace(v) != "" {
					toWrite[notify.SettingKeySMTP] = v
				}
				if v := kv[notify.SettingKeyEvents]; strings.TrimSpace(v) != "" {
					toWrite[notify.SettingKeyEvents] = v
				}
				if len(toWrite) > 0 {
					_ = st.SetSettings(ctx, toWrite)
				}
			}
		}
	}

	// 3. 自动探测新机公网 IPv4 并替换 Xray / Hysteria 2 分享链接及面板配置中的旧 IP
	newIP := strings.TrimSpace(opts.NewIPOverride)
	if newIP == "" {
		if opts.PublicIPFn != nil {
			newIP = strings.TrimSpace(opts.PublicIPFn(ctx))
		} else {
			newIP = DetectPublicIPv4(ctx)
		}
	}
	report.NewIP = newIP

	if opts.ReplaceIP && newIP != "" && st != nil {
		replaced, rwarn := replaceOldIPInStore(ctx, st, report.OldIP, newIP)
		report.IPReplaced = replaced
		if rwarn != "" {
			report.Warnings = append(report.Warnings, rwarn)
		}
		if replaced {
			logf("已将代理分享链接及面板记录中的旧 IP (%s) 自动替换为新机 IPv4 (%s)。", report.OldIP, newIP)
		}
	}

	// 4. 先 daemon-reload 再依次启动/重载相关服务并输出逐项自检报告
	if opts.StartServices {
		reloadFn := opts.DaemonReloadFn
		if reloadFn == nil {
			reloadFn = defaultDaemonReload
		}
		if err := reloadFn(ctx); err != nil {
			report.Warnings = append(report.Warnings, "执行 systemctl daemon-reload 警告："+err.Error())
		}
		ctrlFn := opts.ServiceCtrlFn
		if ctrlFn == nil {
			ctrlFn = defaultServiceCtrl
		}
		units := unitsForModules(want)
		for _, unit := range units {
			logf("正在启动/重载并自检服务 %s ...", unit)
			report.ServiceChecks = append(report.ServiceChecks, ctrlFn(ctx, unit))
		}
	}

	// 5. 自动生成「换机收尾 DNS 修改清单」
	report.DNSChecklist = buildDNSChecklist(ctx, st, manifest, newIP)
	report.CompletedAt = time.Now().UTC().Format(time.RFC3339)

	return report, nil
}

func filterMissingApps(paths Paths, usedApps []string, wantModules map[string]bool) []string {
	installed := map[string]bool{}
	for _, id := range detectInstalledAppIDs(paths) {
		installed[id] = true
	}
	var missing []string
	for _, appID := range usedApps {
		if installed[appID] {
			continue
		}
		// 仅补装本次所选模块依赖的软件
		switch appID {
		case "acme":
			if !wantModules[ModCerts] {
				continue
			}
		case "php":
			if !wantModules[ModSites] {
				continue
			}
		case "hysteria":
			if !wantModules[ModProxy] {
				continue
			}
		case "dae":
			if !wantModules[ModRouting] {
				continue
			}
		case "teldrive", "rclone", "openlist", "aria2", "postgresql":
			if !wantModules[ModDrive] {
				continue
			}
		case "chromium":
			if !wantModules[ModKeepalive] {
				continue
			}
		}
		missing = append(missing, appID)
	}
	return missing
}

func unitsForModules(want map[string]bool) []string {
	var units []string
	add := func(u string) { units = append(units, u) }
	if want[ModDrive] {
		add("postgresql.service")
	}
	if want[ModSites] {
		add("php8.3-fpm.service")
		add("caddy.service")
	}
	if want[ModProxy] {
		add("xray.service")
		add("hysteria-server.service")
	}
	if want[ModDrive] {
		add("teldrive.service")
		add("rclone-webdav.service")
		add("openlist.service")
		add("aria2.service")
	}
	if want[ModRouting] {
		add("dae.service")
	}
	if want[ModFirewall] {
		add("nftables.service")
	}
	return units
}

func replaceOldIPInStore(ctx context.Context, st *store.Store, oldIP, newIP string) (bool, string) {
	if oldIP == "" || newIP == "" || oldIP == newIP {
		return false, ""
	}
	changed := false

	// 1. 替换 Xray 元数据中的 server_address
	if raw, ok, err := st.GetSetting(ctx, proxy.MetaSettingKey); err == nil && ok && strings.TrimSpace(raw) != "" {
		var meta proxy.MetaState
		if json.Unmarshal([]byte(raw), &meta) == nil {
			if strings.TrimSpace(meta.ServerAddress) == oldIP || strings.TrimSpace(meta.ServerAddress) == "" {
				meta.ServerAddress = newIP
				if b, err := json.Marshal(meta); err == nil {
					if err := st.SetSetting(ctx, proxy.MetaSettingKey, string(b)); err == nil {
						changed = true
					}
				}
			}
		}
	}

	// 2. 替换 Hysteria 2 元数据中的 server_address
	if raw, ok, err := st.GetSetting(ctx, proxy.SettingKeyHysteriaMeta); err == nil && ok && strings.TrimSpace(raw) != "" {
		var meta proxy.HysteriaMeta
		if json.Unmarshal([]byte(raw), &meta) == nil {
			if strings.TrimSpace(meta.ServerAddress) == oldIP || strings.TrimSpace(meta.ServerAddress) == "" {
				meta.ServerAddress = newIP
				if b, err := json.Marshal(meta); err == nil {
					if err := st.SetSetting(ctx, proxy.SettingKeyHysteriaMeta, string(b)); err == nil {
						changed = true
					}
				}
			}
		}
	}

	// 3. 记录面板最后已知公网 IPv4
	_ = st.SetSetting(ctx, "panel.last_public_ip", newIP)
	return changed, ""
}

func buildDNSChecklist(ctx context.Context, st *store.Store, manifest Manifest, newIP string) []DNSChecklistItem {
	type roleEntry struct {
		domain string
		role   string
	}
	seen := map[string]int{}
	entries := make([]roleEntry, 0)
	add := func(domain, role string) {
		d := strings.ToLower(strings.TrimSpace(domain))
		if d == "" || d == "localhost" {
			return
		}
		if idx, ok := seen[d]; ok {
			if !strings.Contains(entries[idx].role, role) {
				entries[idx].role += " / " + role
			}
			return
		}
		seen[d] = len(entries)
		entries = append(entries, roleEntry{domain: d, role: role})
	}

	if st != nil {
		if settings, err := st.LoadSettings(ctx); err == nil {
			add(settings.BoundDomain, "面板后台")
		}
		if list, err := st.ListSites(ctx); err == nil {
			for _, s := range list {
				role := "网站站点"
				if s.IsPanel {
					role = "面板后台"
				} else if s.ProxyTemplate != "" {
					role = "反代(" + s.ProxyTemplate + ")"
				}
				add(s.Domain, role)
			}
		}
		if list, err := st.ListCertificates(ctx); err == nil {
			for _, c := range list {
				add(c.Domain, "SSL证书")
			}
		}
	}
	for _, d := range manifest.Domains {
		add(d, "已备份域名")
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].domain < entries[j].domain
	})

	hintIP := newIP
	if hintIP == "" {
		hintIP = "<新机公网IPv4>"
	}
	out := make([]DNSChecklistItem, 0, len(entries))
	for _, e := range entries {
		out = append(out, DNSChecklistItem{
			Domain: e.domain,
			Role:   e.role,
			NewIP:  hintIP,
			Hint:   fmt.Sprintf("请前往 DNS 服务商将 %s 的 A 记录修改为 %s", e.domain, hintIP),
		})
	}
	return out
}

// restorePanelDB 将热备的 vpshub.db 的关键配置与业务表安全合并回目标数据库。
// （注：运行期在线回滚时直接通过 SQL 事务合并可避免正在使用中的连接出现文件句柄错乱。）
func restorePanelDB(ctx context.Context, liveStore *store.Store, srcDBPath, dstDBPath, keepBackupCfgRaw string) error {
	if !fileExists(srcDBPath) {
		return nil
	}
	srcKeyPath := filepath.Join(filepath.Dir(srcDBPath), "secret.key")
	// 如果没有 liveStore（例如 CLI 离线还原），先清理旧 WAL/SHM/Journal 再原子替换数据库与信封密钥
	if liveStore == nil {
		if fileExists(srcKeyPath) {
			dstKeyPath := filepath.Join(filepath.Dir(dstDBPath), "secret.key")
			if err := atomicWriteFileWithDirPerm(dstKeyPath, srcKeyPath, 0o600, 0o700); err != nil {
				return err
			}
		}
		removeSQLiteSidecars(dstDBPath)
		return atomicWriteFileWithDirPerm(dstDBPath, srcDBPath, 0o600, 0o700)
	}
	srcStore, err := store.Open(srcDBPath)
	if err != nil {
		return err
	}
	defer srcStore.Close()

	// 1. 合并 settings 表（先通过 srcStore 解密旧信封密文，再经 liveStore 重新封存；保留当前备份目的地配置）
	rows, err := srcStore.DB().QueryContext(ctx, `SELECT key FROM settings`)
	if err != nil {
		return fmt.Errorf("读取备份 settings 失败: %w", err)
	}
	var keys []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			if k == SettingKeyConfig && strings.TrimSpace(keepBackupCfgRaw) != "" {
				continue
			}
			keys = append(keys, k)
		}
	}
	_ = rows.Close()
	if len(keys) > 0 {
		kv := make(map[string]string, len(keys))
		for _, k := range keys {
			if v, ok, gerr := srcStore.GetSetting(ctx, k); gerr != nil {
				return fmt.Errorf("解密备份配置 %s 失败: %w", k, gerr)
			} else if ok {
				kv[k] = v
			}
		}
		if len(kv) > 0 {
			if err := liveStore.SetSettings(ctx, kv); err != nil {
				return err
			}
		}
	}

	// 2. 合并业务表（sites / certificates / dns_credentials / firewall_rules / keepalive_tasks / recovery_codes / traffic_cycles）
	mergeTables := []struct {
		table        string
		cols         string
		fallbackCols []string
	}{
		{"certificates", "id, domain, alt_domains, root_domain, method, dns_provider, dns_credential_id, key_type, cert_path, key_path, status, last_log, last_issued_at, last_renewed_at, created_at, updated_at", nil},
		{"sites", "id, domain, mode, enabled, root_dir, cert_domain, cert_path, key_path, rewrite_template, rewrite_custom, php_upload_mb, php_timeout_sec, proxy_template, proxy_upstream, proxy_insecure_skip_verify, proxy_flush_interval, proxy_read_timeout_sec, proxy_write_timeout_sec, proxy_max_body_mb, proxy_headers_json, is_panel, notes, created_at, updated_at", nil},
		{"firewall_rules", "id, protocol, port_spec, action, comment, created_at", nil},
		{"recovery_codes", "id, code_hash, used_at", nil},
		{"traffic_cycles", "cycle_key, iface, accumulated_tx_bytes, last_kernel_tx_bytes, last_sampled_at, alerted_thresholds, guard_triggered, guard_action, updated_at", nil},
	}

	for _, mt := range mergeTables {
		if err := copySQLiteTable(ctx, srcStore.DB(), liveStore.DB(), mt.table, mt.cols); err != nil {
			for _, fb := range mt.fallbackCols {
				if fbErr := copySQLiteTable(ctx, srcStore.DB(), liveStore.DB(), mt.table, fb); fbErr == nil {
					break
				}
			}
			continue
		}
	}

	// 含加密字段的表通过 Store API 重新转加密（保证新机器密钥一致且兼容旧明文备份）
	if creds, err := srcStore.ListDNSCredentials(ctx); err == nil {
		for _, c := range creds {
			_, _ = liveStore.UpsertDNSCredential(ctx, c)
		}
	}
	if tasks, err := srcStore.ListKeepaliveTasks(ctx); err == nil {
		for _, t := range tasks {
			_ = liveStore.UpsertKeepaliveTask(ctx, t)
		}
	}
	return nil
}
