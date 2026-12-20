package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	PublicIPFn    func(ctx context.Context) string
	InstallAppFn  func(ctx context.Context, appID, sourceOverride string) error
	PGRestoreFn   func(ctx context.Context, dbURL, dumpPath string) error
	ServiceCtrlFn func(ctx context.Context, unit string) ServiceCheckItem
	FirewallSyncFn func(ctx context.Context) error
	Logf          func(format string, args ...any)
}

func defaultPGRestore(ctx context.Context, dbURL, dumpPath string) error {
	bin, err := exec.LookPath("pg_restore")
	if err != nil {
		return errors.New("未找到 pg_restore 命令，无法自动导入本机 PostgreSQL 快照")
	}
	cmd := exec.CommandContext(ctx, bin, "--clean", "--if-exists", "--no-owner", "--no-privileges", "-d", dbURL, dumpPath)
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
		RestoredModules: toRestore,
		ServiceChecks:   make([]ServiceCheckItem, 0),
		DNSChecklist:    make([]DNSChecklistItem, 0),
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

	// 2. 按依赖顺序恢复文件与数据库
	// 2.1 SSL 证书与 DNS 凭证
	if want[ModCerts] {
		logf("正在恢复 SSL 证书与 acme.sh 凭证...")
		if err := copyDirContents(filepath.Join(tmpDir, "modules/certs/acme.sh"), paths.AcmeHome, 0); err != nil {
			report.Warnings = append(report.Warnings, "恢复 acme.sh 目录出现警告: "+err.Error())
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/certs/ssl"), paths.SSLDir, 0); err != nil {
			report.Warnings = append(report.Warnings, "恢复证书目录出现警告: "+err.Error())
		}
	}

	// 2.2 面板配置与安全（保存当前备份目标配置以免回滚后丢失新机配置）
	var savedBackupCfgRaw string
	if want[ModPanel] {
		logf("正在恢复面板数据库与自签 TLS 证书...")
		if st != nil {
			savedBackupCfgRaw, _, _ = st.GetSetting(ctx, SettingKeyConfig)
		}
		if err := restorePanelDB(ctx, st, filepath.Join(tmpDir, "modules/panel/vpshub.db"), paths.PanelDB, savedBackupCfgRaw); err != nil {
			return report, fmt.Errorf("恢复面板数据库失败: %w", err)
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/panel/tls"), paths.PanelTLSDir, 0); err != nil {
			report.Warnings = append(report.Warnings, "恢复面板自签证书出现警告: "+err.Error())
		}
	}

	// 2.3 网站文件与 SQLite 数据库
	if want[ModSites] {
		logf("正在恢复网站文件、SQLite 热备快照、Caddyfile 与 PHP 8.3 配置...")
		if err := copyDirContents(filepath.Join(tmpDir, "modules/sites/www"), paths.WebRoot, 0); err != nil {
			return report, fmt.Errorf("恢复网站文件失败: %w", err)
		}
		if src := filepath.Join(tmpDir, "modules/sites/Caddyfile"); fileExists(src) {
			if err := atomicWriteFile(paths.Caddyfile, src, 0o644); err != nil {
				report.Warnings = append(report.Warnings, "恢复 Caddyfile 失败: "+err.Error())
			}
		}
		if err := copyDirContents(filepath.Join(tmpDir, "modules/sites/php83"), paths.PHPDir, 0); err != nil {
			report.Warnings = append(report.Warnings, "恢复 PHP 8.3 配置出现警告: "+err.Error())
		}
	}

	// 2.4 TG 网盘与离线下载
	var driveMeta DriveBackupMeta
	if want[ModDrive] {
		logf("正在恢复 TG 网盘（Teldrive 2.0 密钥/配置、Rclone、OpenList 与 Aria2）...")
		if b, err := os.ReadFile(filepath.Join(tmpDir, "modules/drive/drive-meta.json")); err == nil {
			_ = json.Unmarshal(b, &driveMeta)
		}
		copyPairs := []struct {
			src  string
			dst  string
			perm os.FileMode
		}{
			{"modules/drive/teldrive/config.toml", paths.TeldriveConfig, 0o600},
			{"modules/drive/rclone/rclone.conf", paths.RcloneConfig, 0o600},
			{"modules/drive/rclone/webdav.env", paths.WebDAVEnv, 0o600},
			{"modules/drive/openlist/config.json", paths.OpenListConfig, 0o600},
			{"modules/drive/openlist/data.db", paths.OpenListDB, 0o600},
			{"modules/drive/aria2/aria2.conf", paths.Aria2Config, 0o600},
			{"modules/drive/aria2/aria2.session", paths.Aria2Session, 0o600},
		}
		for _, pair := range copyPairs {
			src := filepath.Join(tmpDir, pair.src)
			if fileExists(src) {
				if err := atomicWriteFile(pair.dst, src, pair.perm); err != nil {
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

	// 2.5 网站保活隔离区
	if want[ModKeepalive] {
		logf("正在恢复去缓存后的保活浏览器隔离区（含 Cookie 与 identity.json）...")
		if err := copyDirContents(filepath.Join(tmpDir, "modules/keepalive/profiles"), paths.KeepaliveRoot, 0o700); err != nil {
			report.Warnings = append(report.Warnings, "恢复保活隔离区出现警告: "+err.Error())
		}
	}

	// 2.6 代理服务（Xray / Hysteria 2）
	if want[ModProxy] {
		logf("正在恢复 Xray 443 与 Hysteria 2 配置...")
		if src := filepath.Join(tmpDir, "modules/proxy/xray-config.json"); fileExists(src) {
			if err := atomicWriteFile(paths.XrayConfig, src, 0o644); err != nil {
				report.Warnings = append(report.Warnings, "恢复 Xray 配置失败: "+err.Error())
			}
		}
		if src := filepath.Join(tmpDir, "modules/proxy/hysteria-config.yaml"); fileExists(src) {
			if err := atomicWriteFile(paths.HysteriaConfig, src, 0o640); err != nil {
				report.Warnings = append(report.Warnings, "恢复 Hysteria 2 配置失败: "+err.Error())
			}
		}
		if src := filepath.Join(tmpDir, "modules/proxy/hysteria_porthopping.nft"); fileExists(src) {
			if err := atomicWriteFile(paths.HysteriaNFT, src, 0o644); err != nil {
				report.Warnings = append(report.Warnings, "恢复 Hysteria 2 端口跳跃规则失败: "+err.Error())
			}
		}
	}

	// 2.7 dae 透明分流（严格 0600 权限）
	if want[ModRouting] {
		logf("正在恢复 dae 透明分流配置并锁定 0600 权限...")
		if src := filepath.Join(tmpDir, "modules/routing/config.dae"); fileExists(src) {
			if err := atomicWriteFile(paths.DaeConfig, src, 0o600); err != nil {
				report.Warnings = append(report.Warnings, "恢复 dae 配置失败: "+err.Error())
			} else {
				_ = os.Chmod(paths.DaeConfig, 0o600)
			}
		}
		if src := filepath.Join(tmpDir, "modules/routing/cdn.dat"); fileExists(src) {
			if err := atomicWriteFile(paths.DaeCDNDat, src, 0o644); err != nil {
				report.Warnings = append(report.Warnings, "恢复 cdn.dat 失败: "+err.Error())
			}
		}
	}

	// 2.8 防火墙规则（恢复后强制联动重写以确保锁定新机 SSH 与面板端口）
	if want[ModFirewall] {
		logf("正在恢复防火墙规则并确保锁定当前 SSH 与面板端口...")
		if src := filepath.Join(tmpDir, "modules/firewall/vpshub.nft"); fileExists(src) {
			if err := atomicWriteFile(paths.FirewallNFT, src, 0o644); err != nil {
				report.Warnings = append(report.Warnings, "恢复防火墙文件失败: "+err.Error())
			}
		}
		if opts.FirewallSyncFn != nil {
			if err := opts.FirewallSyncFn(ctx); err != nil {
				report.Warnings = append(report.Warnings, "重新锁定 SSH/面板端口并重载防火墙失败: "+err.Error())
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

	// 4. 依次启动/重载相关服务并输出逐项自检报告
	if opts.StartServices {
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
		add("php-fpm.service")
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
	// 如果没有 liveStore（例如 CLI 离线还原），直接原子替换文件
	if liveStore == nil {
		return atomicWriteFile(dstDBPath, srcDBPath, 0o600)
	}
	srcStore, err := store.Open(srcDBPath)
	if err != nil {
		return err
	}
	defer srcStore.Close()

	// 1. 合并 settings 表（保留当前备份目的地配置，避免覆盖刚填好的新机拉取凭证）
	rows, err := srcStore.DB().QueryContext(ctx, `SELECT key, value FROM settings`)
	if err == nil {
		kv := map[string]string{}
		for rows.Next() {
			var k, v string
			if rows.Scan(&k, &v) == nil {
				if k == SettingKeyConfig && strings.TrimSpace(keepBackupCfgRaw) != "" {
					continue
				}
				kv[k] = v
			}
		}
		_ = rows.Close()
		if len(kv) > 0 {
			if err := liveStore.SetSettings(ctx, kv); err != nil {
				return err
			}
		}
	}

	// 2. 合并业务表（sites / certificates / dns_credentials / firewall_rules / keepalive_tasks）
	mergeTables := []struct {
		table string
		cols  string
	}{
		{"dns_credentials", "id, root_domain, provider, label, secrets_json, created_at, updated_at"},
		{"certificates", "id, domain, alt_domains, root_domain, method, dns_provider, dns_credential_id, key_type, cert_path, key_path, status, last_log, last_issued_at, last_renewed_at, created_at, updated_at"},
		{"sites", "id, domain, mode, enabled, root_dir, cert_domain, cert_path, key_path, rewrite_template, rewrite_custom, php_upload_mb, php_timeout_sec, proxy_template, proxy_upstream, proxy_insecure_skip_verify, proxy_flush_interval, proxy_read_timeout_sec, proxy_write_timeout_sec, proxy_max_body_mb, proxy_headers_json, is_panel, notes, created_at, updated_at"},
		{"firewall_rules", "id, protocol, port_spec, action, comment, created_at"},
		{"keepalive_tasks", "id, name, template_id, enabled, schedule_mode, schedule_days_json, window_start, window_end, credentials_json, steps_override_json, check_url_override, last_run_at, last_status, last_message, last_reused_session, next_run_at, defer_count, created_at, updated_at"},
	}

	for _, mt := range mergeTables {
		if err := copySQLiteTable(ctx, srcStore.DB(), liveStore.DB(), mt.table, mt.cols); err != nil {
			// 旧备份可能没有新表（如 keepalive_tasks），忽略缺表错误
			continue
		}
	}
	return nil
}
