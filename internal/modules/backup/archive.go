package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/certs"
	"github.com/meijia115/2028vpshub/internal/modules/drive"
	"github.com/meijia115/2028vpshub/internal/modules/firewall"
	"github.com/meijia115/2028vpshub/internal/modules/keepalive"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
	"github.com/meijia115/2028vpshub/internal/modules/proxy"
	"github.com/meijia115/2028vpshub/internal/modules/routing"
	"github.com/meijia115/2028vpshub/internal/modules/sites"
)

// 保活隔离区缓存排除目录（与 keepalive/profile.go 严格对齐，绝不剔除 Cookies / Local Storage / IndexedDB / Preferences / identity.json）。
var keepaliveCacheSkipRel = map[string]bool{
	"Default/Cache":                         true,
	"Default/Code Cache":                    true,
	"Default/GPUCache":                      true,
	"Default/DawnCache":                     true,
	"Default/DawnWebGPUCache":               true,
	"Default/DawnGraphiteCache":             true,
	"Default/ShaderCache":                   true,
	"Default/Media Cache":                   true,
	"Default/Service Worker/CacheStorage":   true,
	"Default/Service Worker/ScriptCache":    true,
	"Default/Application Cache":             true,
	"ShaderCache":                           true,
	"GrShaderCache":                         true,
	"GraphiteDawnCache":                     true,
	"GPUPersistentCache":                    true,
	"segmentation_platform":                 true,
	"component_crx_cache":                   true,
	"extensions_crx_cache":                  true,
	"Crashpad":                              true,
	"BrowserMetrics":                        true,
	"DevToolsActivePort":                    true,
	"SingletonLock":                         true,
	"SingletonCookie":                       true,
	"SingletonSocket":                       true,
}

// Paths 定义备份/还原所涉及的全部系统路径（生产默认绝对路径，单元测试可整体重定向到临时目录）。
type Paths struct {
	DataDir          string
	PanelDB          string
	PanelTLSDir      string
	AcmeHome         string
	SSLDir           string
	WebRoot          string
	Caddyfile        string
	PHPDir           string
	TeldriveConfig      string
	RcloneConfig        string
	WebDAVEnv           string
	WebDAVHtpasswd      string
	OpenListConfig      string
	OpenListDB          string
	Aria2Config         string
	Aria2Session        string
	KeepaliveRoot       string
	KeepalivePluginsDir string
	XrayConfig          string
	HysteriaConfig   string
	HysteriaNFT      string
	DaeConfig        string
	DaeCDNDat        string
	FirewallNFT      string
	NFTMainConf      string
}

// DefaultPaths 返回生产环境默认路径集合。
func DefaultPaths(dataDir string) Paths {
	dd := strings.TrimSpace(dataDir)
	if dd == "" {
		dd = "/var/lib/vpshub"
	}
	return Paths{
		DataDir:        dd,
		PanelDB:        filepath.Join(dd, "vpshub.db"),
		PanelTLSDir:    filepath.Join(dd, "tls"),
		AcmeHome:       certs.DefaultAcmeHome,
		SSLDir:         certs.DefaultCertDir,
		WebRoot:        sites.DefaultWebRootBase,
		Caddyfile:      "/etc/caddy/Caddyfile",
		PHPDir:         "/etc/php/8.3",
		TeldriveConfig:      drive.DefaultTeldriveConfig,
		RcloneConfig:        drive.DefaultRcloneConfig,
		WebDAVEnv:           drive.DefaultWebDAVEnvPath,
		WebDAVHtpasswd:      drive.DefaultWebDAVHtpasswd,
		OpenListConfig:      drive.DefaultOpenListConfig,
		OpenListDB:          "/opt/openlist/data/data.db",
		Aria2Config:         drive.DefaultAria2Config,
		Aria2Session:        drive.DefaultAria2Session,
		KeepaliveRoot:       keepalive.DefaultProfilesRoot,
		KeepalivePluginsDir: keepalive.DefaultPluginsDir,
		XrayConfig:          sites.DefaultXrayConfig,
		HysteriaConfig: proxy.DefaultHysteriaConfigPath,
		HysteriaNFT:    proxy.DefaultHysteriaNFTPath,
		DaeConfig:      routing.DefaultDaeConfigPath,
		DaeCDNDat:      routing.DefaultCDNDatPath,
		FirewallNFT:    firewall.DefaultNFTPath,
		NFTMainConf:    proxy.DefaultNFTMainConfPath,
	}
}

// DetectPublicIPv4 强制通过 tcp4 拨号探测当前主机公网 IPv4 地址（防止双栈机器返回 IPv6）。
func DetectPublicIPv4(ctx context.Context) string {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _ string, addr string) (net.Conn, error) {
				return dialer.DialContext(dctx, "tcp4", addr)
			},
		},
	}
	endpoints := []string{
		"https://api.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://ifconfig.me/ip",
	}
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		candidate := strings.TrimSpace(string(b))
		ip := net.ParseIP(candidate)
		if ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
	}
	return ""
}

// EstimateSizeBytes 粗略估算所选模块待备份数据大小（用于备份前磁盘预检）。
func EstimateSizeBytes(paths Paths, modules []string) int64 {
	want := make(map[string]bool, len(modules))
	for _, m := range modules {
		want[m] = true
	}
	var total int64
	addPath := func(p string) {
		info, err := os.Stat(p)
		if err != nil {
			return
		}
		if !info.IsDir() {
			total += info.Size()
			return
		}
		_ = filepath.WalkDir(p, func(wp string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
			return nil
		})
	}
	if want[ModPanel] {
		addPath(paths.PanelDB)
		addPath(paths.PanelTLSDir)
	}
	if want[ModCerts] {
		addPath(paths.AcmeHome)
		addPath(paths.SSLDir)
	}
	if want[ModSites] {
		addPath(paths.WebRoot)
		addPath(paths.Caddyfile)
		addPath(paths.PHPDir)
	}
	if want[ModDrive] {
		addPath(paths.TeldriveConfig)
		addPath(paths.RcloneConfig)
		addPath(paths.WebDAVEnv)
		addPath(paths.WebDAVHtpasswd)
		addPath(paths.OpenListConfig)
		addPath(paths.OpenListDB)
		addPath(paths.Aria2Config)
		addPath(paths.Aria2Session)
	}
	if want[ModKeepalive] {
		addPath(paths.KeepaliveRoot)
		addPath(paths.KeepalivePluginsDir)
	}
	if want[ModProxy] {
		addPath(paths.XrayConfig)
		addPath(paths.HysteriaConfig)
		addPath(paths.HysteriaNFT)
	}
	if want[ModRouting] {
		addPath(paths.DaeConfig)
		addPath(paths.DaeCDNDat)
	}
	if want[ModFirewall] {
		addPath(paths.FirewallNFT)
	}
	return total
}

type tarWriter struct {
	tw    *tar.Writer
	stats map[string]int
}

func (w *tarWriter) addBytes(arcPath string, data []byte, mode int64, mod string) error {
	clean := cleanArchivePath(arcPath)
	hdr := &tar.Header{
		Name:    clean,
		Mode:    mode,
		Size:    int64(len(data)),
		ModTime: time.Now(),
	}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := w.tw.Write(data); err != nil {
		return err
	}
	if mod != "" {
		w.stats[mod]++
	}
	return nil
}

func (w *tarWriter) addFile(srcPath, arcPath, mod string) error {
	info, err := os.Stat(srcPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return nil
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := &tar.Header{
		Name:    cleanArchivePath(arcPath),
		Mode:    int64(info.Mode().Perm()),
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := io.Copy(w.tw, f); err != nil {
		return err
	}
	if mod != "" {
		w.stats[mod]++
	}
	return nil
}

func (w *tarWriter) addDir(srcDir, arcBase, mod string, skip func(rel string, d fs.DirEntry) bool, replaceFile map[string]string) error {
	info, err := os.Stat(srcDir)
	if err != nil || !info.IsDir() {
		return nil
	}
	return filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if skip != nil && skip(relSlash, d) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// 安全策略：仅打包普通文件，跳过外部符号链接防逃逸
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		actualSrc := path
		if alt, ok := replaceFile[path]; ok {
			actualSrc = alt
		}
		return w.addFile(actualSrc, filepath.ToSlash(filepath.Join(arcBase, relSlash)), mod)
	})
}

func cleanArchivePath(p string) string {
	s := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "/")
	return s
}

func isKeepaliveCachePath(relSlash string) bool {
	parts := strings.SplitN(relSlash, "/", 2)
	if len(parts) < 2 {
		return false
	}
	sub := parts[1]
	for skip := range keepaliveCacheSkipRel {
		if sub == skip || strings.HasPrefix(sub, skip+"/") {
			return true
		}
	}
	return false
}

// DriveBackupMeta 保存 TG 网盘恢复元数据（外部云库加密保存完整连接串与 Schema）。
type DriveBackupMeta struct {
	PGMode         string `json:"pg_mode"`
	DBURL          string `json:"db_url,omitempty"`
	DBSchema       string `json:"db_schema,omitempty"`
	HasPGDump      bool   `json:"has_pg_dump"`
	TeldriveDomain string `json:"teldrive_domain,omitempty"`
	OpenListDomain string `json:"openlist_domain,omitempty"`
}

// BuildEncryptedBackupArgs 构建加密备份包所需参数。
type BuildEncryptedBackupArgs struct {
	Paths        Paths
	Store        *store.Store
	WorkDir      string
	OutputPath   string
	Password     string
	Modules      []string
	PanelVersion string
	Arch         string
	PublicIPFn   func(ctx context.Context) string
	PGDumpFn     func(ctx context.Context, dbURL, outPath string) error
	Logf         func(format string, args ...any)
}

func sanitizePGConnEnv(dbURL string) (cleanURL string, extraEnv []string) {
	u, err := url.Parse(strings.TrimSpace(dbURL))
	if err != nil {
		return dbURL, nil
	}
	if u.User != nil {
		if pw, hasPw := u.User.Password(); hasPw {
			extraEnv = append(extraEnv, "PGPASSWORD="+pw)
			u.User = url.User(u.User.Username())
		}
	}
	return u.String(), extraEnv
}

func defaultPGDump(ctx context.Context, dbURL, outPath string) error {
	pgDumpBin, err := exec.LookPath("pg_dump")
	if err != nil {
		return errors.New("未找到 pg_dump 命令，无法为本机 PostgreSQL 创建一致性快照")
	}
	cleanURL, pgEnv := sanitizePGConnEnv(dbURL)
	cmd := exec.CommandContext(ctx, pgDumpBin, "--format=custom", "--no-owner", "--no-privileges", "--file="+outPath, cleanURL)
	if len(pgEnv) > 0 {
		cmd.Env = append(os.Environ(), pgEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pg_dump 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(outPath, 0o600)
	return nil
}

// BuildEncryptedBackup 执行热备快照、打包并流式 AES-256-GCM 加密。
func BuildEncryptedBackup(ctx context.Context, args BuildEncryptedBackupArgs) (Manifest, int64, string, error) {
	logf := args.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	modules := NormalizeModules(args.Modules)
	want := make(map[string]bool, len(modules))
	for _, m := range modules {
		want[m] = true
	}

	hotDir := filepath.Join(args.WorkDir, "hot")
	if err := os.MkdirAll(hotDir, 0o700); err != nil {
		return Manifest{}, 0, "", err
	}

	host, _ := os.Hostname()
	pubIP := ""
	if args.PublicIPFn != nil {
		pubIP = args.PublicIPFn(ctx)
	} else {
		pubIP = DetectPublicIPv4(ctx)
	}

	manifest := Manifest{
		FormatVersion: 1,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		PanelVersion:  args.PanelVersion,
		Hostname:      host,
		Arch:          args.Arch,
		PublicIP:      pubIP,
		Modules:       modules,
		ModuleStats:   map[string]int{},
		Notes:         map[string]string{},
	}

	// 采集已安装软件商城组件列表与域名列表（供新机搬家补装与 DNS 收尾清单使用）
	manifest.InstalledApps = detectInstalledAppIDs(args.Paths)
	manifest.Domains = collectDomains(ctx, args.Store)

	// 先对全部 SQLite 数据库做纯 Go 在线热备快照
	siteReplacements := map[string]string{}
	var panelHotPath, openListHotPath, pgDumpPath string
	var driveMeta DriveBackupMeta

	if want[ModPanel] && fileExists(args.Paths.PanelDB) {
		panelHotPath = filepath.Join(hotDir, "vpshub.db")
		logf("正在原生热备面板数据库 vpshub.db ...")
		if err := HotBackupSQLite(ctx, args.Paths.PanelDB, panelHotPath); err != nil {
			return Manifest{}, 0, "", err
		}
		manifest.SQLiteHotList = append(manifest.SQLiteHotList, args.Paths.PanelDB)
	}

	if want[ModSites] {
		sqliteFiles, scanErr := ScanSQLiteFiles(args.Paths.WebRoot, map[string]bool{"_acme": true})
		if scanErr != nil {
			logf("警告：扫描网站目录 SQLite 数据库失败 (%s): %v", args.Paths.WebRoot, scanErr)
			return Manifest{}, 0, "", fmt.Errorf("扫描网站 SQLite 数据库失败: %w", scanErr)
		}
		for i, sf := range sqliteFiles {
			dst := filepath.Join(hotDir, fmt.Sprintf("site-%d.sqlite", i))
			logf("正在原生热备网站数据库 %s ...", sf)
			if err := HotBackupSQLite(ctx, sf, dst); err != nil {
				return Manifest{}, 0, "", err
			}
			siteReplacements[sf] = dst
			manifest.SQLiteHotList = append(manifest.SQLiteHotList, sf)
		}
	}

	if want[ModDrive] {
		if fileExists(args.Paths.OpenListDB) {
			openListHotPath = filepath.Join(hotDir, "openlist-data.db")
			logf("正在原生热备 OpenList 数据库 data.db ...")
			if err := HotBackupSQLite(ctx, args.Paths.OpenListDB, openListHotPath); err != nil {
				return Manifest{}, 0, "", err
			}
			manifest.SQLiteHotList = append(manifest.SQLiteHotList, args.Paths.OpenListDB)
		}
		// 解析 Teldrive 配置以区分本机 PG 与外部云 PG
		if args.Store != nil {
			if raw, ok, err := args.Store.GetSetting(ctx, drive.SettingTeldriveConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
				var tdCfg drive.TeldriveConfig
				if json.Unmarshal([]byte(raw), &tdCfg) == nil {
					driveMeta.PGMode = tdCfg.DBMode
					driveMeta.DBURL = tdCfg.DBURL
					driveMeta.DBSchema = tdCfg.DBSchema
					driveMeta.TeldriveDomain = tdCfg.BoundDomain
					manifest.PGMode = tdCfg.DBMode
					if tdCfg.DBMode == drive.DBModeLocal && strings.TrimSpace(tdCfg.DBURL) != "" {
						pgDumpPath = filepath.Join(hotDir, "teldrive.pgdump")
						logf("正在执行本机 PostgreSQL pg_dump 一致性快照 ...")
						dumpFn := args.PGDumpFn
						if dumpFn == nil {
							dumpFn = defaultPGDump
						}
						if err := dumpFn(ctx, tdCfg.DBURL, pgDumpPath); err != nil {
							return Manifest{}, 0, "", err
						}
						driveMeta.HasPGDump = true
						manifest.HasPGDump = true
					} else if tdCfg.DBURL != "" {
						manifest.Notes["postgresql"] = "外部云 PostgreSQL 已随加密包保存完整连接串与 Schema 元数据"
					}
				}
			}
			if raw, ok, err := args.Store.GetSetting(ctx, drive.SettingOpenListConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
				var olCfg drive.OpenListConfig
				if json.Unmarshal([]byte(raw), &olCfg) == nil {
					driveMeta.OpenListDomain = olCfg.BoundDomain
				}
			}
		}
	}

	// 流式管道：tar -> gzip -> AES-256-GCM 密文文件（绝不把整个归档缓存在内存）
	outFile, err := os.OpenFile(args.OutputPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return Manifest{}, 0, "", err
	}

	pr, pw := io.Pipe()
	tarErrCh := make(chan error, 1)

	go func() {
		defer close(tarErrCh)
		gz := gzip.NewWriter(pw)
		tw := tar.NewWriter(gz)
		w := &tarWriter{tw: tw, stats: manifest.ModuleStats}

		writeAll := func() error {
			if want[ModPanel] {
				if panelHotPath != "" {
					if err := w.addFile(panelHotPath, "modules/panel/vpshub.db", ModPanel); err != nil {
						return err
					}
				}
				secretKeyPath := filepath.Join(filepath.Dir(args.Paths.PanelDB), "secret.key")
				if fileExists(secretKeyPath) {
					if err := w.addFile(secretKeyPath, "modules/panel/secret.key", ModPanel); err != nil {
						return err
					}
				}
				if err := w.addDir(args.Paths.PanelTLSDir, "modules/panel/tls", ModPanel, nil, nil); err != nil {
					return err
				}
			}
			if want[ModCerts] {
				if err := w.addDir(args.Paths.AcmeHome, "modules/certs/acme.sh", ModCerts, nil, nil); err != nil {
					return err
				}
				if err := w.addDir(args.Paths.SSLDir, "modules/certs/ssl", ModCerts, nil, nil); err != nil {
					return err
				}
			}
			if want[ModSites] {
				if err := w.addDir(args.Paths.WebRoot, "modules/sites/www", ModSites, func(rel string, d fs.DirEntry) bool {
					if d.IsDir() && rel == "_acme" {
						return true
					}
					if !d.IsDir() && IsSQLiteSidecar(rel) {
						return true
					}
					return false
				}, siteReplacements); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.Caddyfile, "modules/sites/Caddyfile", ModSites); err != nil {
					return err
				}
				if err := w.addDir(args.Paths.PHPDir, "modules/sites/php83", ModSites, nil, nil); err != nil {
					return err
				}
			}
			if want[ModDrive] {
				if err := w.addFile(args.Paths.TeldriveConfig, "modules/drive/teldrive/config.toml", ModDrive); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.RcloneConfig, "modules/drive/rclone/rclone.conf", ModDrive); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.WebDAVEnv, "modules/drive/rclone/webdav.env", ModDrive); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.WebDAVHtpasswd, "modules/drive/rclone/webdav.htpasswd", ModDrive); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.OpenListConfig, "modules/drive/openlist/config.json", ModDrive); err != nil {
					return err
				}
				if openListHotPath != "" {
					if err := w.addFile(openListHotPath, "modules/drive/openlist/data.db", ModDrive); err != nil {
						return err
					}
				}
				if err := w.addFile(args.Paths.Aria2Config, "modules/drive/aria2/aria2.conf", ModDrive); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.Aria2Session, "modules/drive/aria2/aria2.session", ModDrive); err != nil {
					return err
				}
				if pgDumpPath != "" {
					if err := w.addFile(pgDumpPath, "modules/drive/postgresql/teldrive.pgdump", ModDrive); err != nil {
						return err
					}
				}
				if metaBytes, err := json.MarshalIndent(driveMeta, "", "  "); err == nil {
					if err := w.addBytes("modules/drive/drive-meta.json", metaBytes, 0o600, ModDrive); err != nil {
						return err
					}
				}
			}
			if want[ModKeepalive] {
				if err := w.addDir(args.Paths.KeepaliveRoot, "modules/keepalive/profiles", ModKeepalive, func(rel string, d fs.DirEntry) bool {
					return isKeepaliveCachePath(rel)
				}, nil); err != nil {
					return err
				}
				if err := w.addDir(args.Paths.KeepalivePluginsDir, "modules/keepalive/templates", ModKeepalive, nil, nil); err != nil {
					return err
				}
			}
			if want[ModProxy] {
				if err := w.addFile(args.Paths.XrayConfig, "modules/proxy/xray-config.json", ModProxy); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.HysteriaConfig, "modules/proxy/hysteria-config.yaml", ModProxy); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.HysteriaNFT, "modules/proxy/hysteria_porthopping.nft", ModProxy); err != nil {
					return err
				}
			}
			if want[ModRouting] {
				if err := w.addFile(args.Paths.DaeConfig, "modules/routing/config.dae", ModRouting); err != nil {
					return err
				}
				if err := w.addFile(args.Paths.DaeCDNDat, "modules/routing/cdn.dat", ModRouting); err != nil {
					return err
				}
			}
			if want[ModFirewall] {
				if err := w.addFile(args.Paths.FirewallNFT, "modules/firewall/vpshub.nft", ModFirewall); err != nil {
					return err
				}
			}
			if want[ModNotify] && args.Store != nil {
				smtpRaw, _, _ := args.Store.GetSetting(ctx, notify.SettingKeySMTP)
				evRaw, _, _ := args.Store.GetSetting(ctx, notify.SettingKeyEvents)
				payload := map[string]string{
					notify.SettingKeySMTP:   smtpRaw,
					notify.SettingKeyEvents: evRaw,
				}
				if b, err := json.MarshalIndent(payload, "", "  "); err == nil {
					if err := w.addBytes("modules/notify/notify-config.json", b, 0o600, ModNotify); err != nil {
						return err
					}
				}
			}

			// 写入 manifest.json
			mBytes, err := json.MarshalIndent(manifest, "", "  ")
			if err != nil {
				return err
			}
			return w.addBytes("manifest.json", mBytes, 0o600, "")
		}

		writeErr := writeAll()
		closeTarErr := tw.Close()
		closeGzErr := gz.Close()
		if writeErr != nil {
			_ = pw.CloseWithError(writeErr)
			tarErrCh <- writeErr
			return
		}
		if closeTarErr != nil {
			_ = pw.CloseWithError(closeTarErr)
			tarErrCh <- closeTarErr
			return
		}
		if closeGzErr != nil {
			_ = pw.CloseWithError(closeGzErr)
			tarErrCh <- closeGzErr
			return
		}
		_ = pw.Close()
		tarErrCh <- nil
	}()

	sizeBytes, shaHex, encErr := EncryptStream(pr, outFile, args.Password, defaultChunkSize)
	_ = pr.Close()
	closeFileErr := outFile.Close()
	tarErr := <-tarErrCh

	if tarErr != nil {
		_ = os.Remove(args.OutputPath)
		return Manifest{}, 0, "", tarErr
	}
	if encErr != nil {
		_ = os.Remove(args.OutputPath)
		return Manifest{}, 0, "", encErr
	}
	if closeFileErr != nil {
		_ = os.Remove(args.OutputPath)
		return Manifest{}, 0, "", closeFileErr
	}
	return manifest, sizeBytes, shaHex, nil
}

func hasDotDotSegment(slashPath string) bool {
	for _, seg := range strings.Split(slashPath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// DecryptAndExtract 解密备份包到指定目录并返回 manifest.json（严格防路径穿越与 symlink 攻击）。
func DecryptAndExtract(ctx context.Context, encPath, password, extractDir string) (Manifest, error) {
	f, err := os.Open(encPath)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()

	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		return Manifest{}, err
	}
	cleanRoot := filepath.Clean(extractDir)

	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		defer close(decErrCh)
		_, err := DecryptStream(f, pw, password)
		if err != nil {
			_ = pw.CloseWithError(err)
		} else {
			_ = pw.Close()
		}
		decErrCh <- err
	}()

	var stopOnce sync.Once
	var decErr error
	stopDec := func() error {
		stopOnce.Do(func() {
			_ = pr.Close()
			decErr = <-decErrCh
		})
		return decErr
	}
	defer func() { _ = stopDec() }()

	gz, gzErr := gzip.NewReader(pr)
	if gzErr != nil {
		if derr := stopDec(); derr != nil {
			return Manifest{}, derr
		}
		return Manifest{}, fmt.Errorf("解压备份流失败: %w", gzErr)
	}
	defer gz.Close()

	const (
		maxExtractTotalBytes int64 = 2 * 1024 * 1024 * 1024 // 2 GiB 总解压上限
		maxExtractSingleByte int64 = 1 * 1024 * 1024 * 1024 // 1 GiB 单文件上限
		maxExtractEntries          = 50000
	)

	tr := tar.NewReader(gz)
	var manifest Manifest
	foundManifest := false
	var totalExtracted int64
	entries := 0

	for {
		if err := ctx.Err(); err != nil {
			_ = stopDec()
			return Manifest{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if derr := stopDec(); derr != nil {
				return Manifest{}, derr
			}
			return Manifest{}, fmt.Errorf("读取备份归档失败: %w", err)
		}
		entries++
		if entries > maxExtractEntries {
			_ = stopDec()
			return Manifest{}, fmt.Errorf("备份归档条目数超过安全上限 %d", maxExtractEntries)
		}
		if hdr.Size > maxExtractSingleByte {
			_ = stopDec()
			return Manifest{}, fmt.Errorf("备份归档单文件 %s 体积超过上限", hdr.Name)
		}
		name := filepath.ToSlash(hdr.Name)
		if strings.HasPrefix(name, "/") || hasDotDotSegment(name) {
			_ = stopDec()
			return Manifest{}, fmt.Errorf("检测到非法归档路径，已拦截：%s", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			continue
		}
		target := filepath.Join(cleanRoot, filepath.FromSlash(name))
		rel, rerr := filepath.Rel(cleanRoot, target)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			_ = stopDec()
			return Manifest{}, fmt.Errorf("检测到路径穿越风险，已拦截：%s", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return Manifest{}, err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return Manifest{}, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)
		if err != nil {
			return Manifest{}, err
		}
		remain := maxExtractTotalBytes - totalExtracted
		if remain < 0 {
			remain = 0
		}
		limit := maxExtractSingleByte
		if remain < limit {
			limit = remain
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, limit+1))
		_ = out.Close()
		if copyErr != nil {
			_ = stopDec()
			return Manifest{}, copyErr
		}
		totalExtracted += n
		if n > limit || totalExtracted > maxExtractTotalBytes {
			_ = stopDec()
			return Manifest{}, errors.New("备份归档解压总大小超过安全上限（2 GiB）")
		}

		if name == "manifest.json" {
			if b, err := os.ReadFile(target); err == nil {
				if err := json.Unmarshal(b, &manifest); err == nil {
					foundManifest = true
				}
			}
		}
	}

	_ = gz.Close()
	if derr := stopDec(); derr != nil {
		return Manifest{}, derr
	}
	if !foundManifest {
		return Manifest{}, errors.New("备份包中缺少 manifest.json 元信息")
	}
	return manifest, nil
}

// InspectEncryptedBackup 仅解密校验并读取 manifest.json（不提取全部文件，节省 1C1G 磁盘与 IO）。
func InspectEncryptedBackup(ctx context.Context, encPath, password string) (Manifest, error) {
	f, err := os.Open(encPath)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()

	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		defer close(decErrCh)
		_, err := DecryptStream(f, pw, password)
		if err != nil {
			_ = pw.CloseWithError(err)
		} else {
			_ = pw.Close()
		}
		decErrCh <- err
	}()

	gz, gzErr := gzip.NewReader(pr)
	if gzErr != nil {
		_ = pr.Close()
		if decErr := <-decErrCh; decErr != nil {
			return Manifest{}, decErr
		}
		return Manifest{}, fmt.Errorf("解压备份流失败: %w", gzErr)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var manifest Manifest
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = pr.Close()
			if decErr := <-decErrCh; decErr != nil {
				return Manifest{}, decErr
			}
			return Manifest{}, fmt.Errorf("读取备份归档失败: %w", err)
		}
		if filepath.ToSlash(hdr.Name) == "manifest.json" {
			b, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err != nil {
				_ = pr.Close()
				<-decErrCh
				return Manifest{}, err
			}
			if err := json.Unmarshal(b, &manifest); err != nil {
				_ = pr.Close()
				<-decErrCh
				return Manifest{}, fmt.Errorf("解析 manifest.json 失败: %w", err)
			}
			found = true
			// 继续读完流以确保所有 AES-GCM 分块校验通过（防后部篡改）
		} else {
			if _, err := io.Copy(io.Discard, tr); err != nil {
				_ = pr.Close()
				if decErr := <-decErrCh; decErr != nil {
					return Manifest{}, decErr
				}
				return Manifest{}, err
			}
		}
	}
	_ = gz.Close()
	_ = pr.Close()
	if decErr := <-decErrCh; decErr != nil {
		return Manifest{}, decErr
	}
	if !found {
		return Manifest{}, errors.New("备份包中缺少 manifest.json")
	}
	return manifest, nil
}

func detectInstalledAppIDs(p Paths) []string {
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, spec := range appstore.Catalog {
		if spec.IsBase {
			continue
		}
		if spec.BinaryPath != "" && fileExists(spec.BinaryPath) {
			add(spec.ID)
			continue
		}
		if spec.ID == "acme" && fileExists(filepath.Join(p.AcmeHome, "acme.sh")) {
			add(spec.ID)
		} else if spec.ID == "postgresql" && fileExists("/usr/bin/psql") {
			add(spec.ID)
		}
	}
	return out
}

func collectDomains(ctx context.Context, st *store.Store) []string {
	if st == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	if settings, err := st.LoadSettings(ctx); err == nil {
		add(settings.BoundDomain)
	}
	if list, err := st.ListSites(ctx); err == nil {
		for _, s := range list {
			add(s.Domain)
		}
	}
	if list, err := st.ListCertificates(ctx); err == nil {
		for _, c := range list {
			add(c.Domain)
		}
	}
	if raw, ok, err := st.GetSetting(ctx, drive.SettingTeldriveConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
		var td drive.TeldriveConfig
		if json.Unmarshal([]byte(raw), &td) == nil {
			add(td.BoundDomain)
		}
	}
	if raw, ok, err := st.GetSetting(ctx, drive.SettingOpenListConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
		var ol drive.OpenListConfig
		if json.Unmarshal([]byte(raw), &ol) == nil {
			add(ol.BoundDomain)
		}
	}
	return out
}

func fileExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
