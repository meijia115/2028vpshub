package sites

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/ulikunitz/xz"
)

func newTestSiteEnv(t *testing.T, withPHP bool) (*Manager, *store.Store, string) {
	t.Helper()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _, _ = st.EnsureDefaults(context.Background(), store.Defaults{Port: 18443})

	phpBin := filepath.Join(tmp, "php-fpm")
	if withPHP {
		_ = os.WriteFile(phpBin, []byte("#!/bin/sh\n"), 0o755)
	}
	xrayCfg := filepath.Join(tmp, "xray-config.json")
	_ = os.WriteFile(xrayCfg, []byte(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`), 0o644)

	mgr := &Manager{
		Store:          st,
		Audit:          audit.New(st),
		WebRootBase:    filepath.Join(tmp, "www"),
		WebrootDir:     filepath.Join(tmp, "_acme"),
		CaddyfilePath:  filepath.Join(tmp, "Caddyfile"),
		PHPSockPath:    "/run/php/php8.3-fpm.sock",
		PHPBinPath:     phpBin,
		XrayConfigPath: xrayCfg,
		ValidateFn:     func(string) error { return nil },
		ReloadFn:       func() error { return nil },
	}
	// Seed a wildcard cert in isolated dir
	certDir := filepath.Join(tmp, "ssl")
	_ = os.MkdirAll(certDir, 0o755)
	_, err = st.UpsertCertificate(context.Background(), store.CertificateRecord{
		Domain:     "*.example.com",
		AltDomains: []string{"example.com"},
		RootDomain: "example.com",
		Method:     "dns",
		KeyType:    "ec-256",
		CertPath:   filepath.Join(certDir, "_wildcard_.example.com.fullchain.pem"),
		KeyPath:    filepath.Join(certDir, "_wildcard_.example.com.key.pem"),
		Status:     "valid",
	})
	if err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	return mgr, st, tmp
}

func TestCaddyfileRedlinesAndMultiSiteCoexistence(t *testing.T) {
	mgr, st, _ := newTestSiteEnv(t, true)
	ctx := context.Background()

	// 1. Static site with SPA rewrite
	if _, _, err := mgr.SaveSite(ctx, SaveSiteRequest{
		Domain:          "home.example.com",
		Mode:            ModeStatic,
		RewriteTemplate: RewriteSPA,
		Actor:           "admin",
	}); err != nil {
		t.Fatalf("create static site: %v", err)
	}
	// 2. PHP 8.3 site with WordPress rewrite + custom upload/timeout
	if _, _, err := mgr.SaveSite(ctx, SaveSiteRequest{
		Domain:          "blog.example.com",
		Mode:            ModePHP,
		RewriteTemplate: RewriteWordPress,
		PHPUploadMB:     64,
		PHPTimeoutSec:   120,
		Actor:           "admin",
	}); err != nil {
		t.Fatalf("create php site: %v", err)
	}
	// 3. Teldrive proxy template (must default flush_interval -1)
	tdSite, _, err := mgr.SaveSite(ctx, SaveSiteRequest{
		Domain:        "td.example.com",
		Mode:          ModeProxy,
		ProxyTemplate: ProxyTemplateTeldrive,
		ProxyHeaders:  map[string]string{"X-Drive-Mode": "stream"},
		Actor:         "admin",
	})
	if err != nil {
		t.Fatalf("create teldrive site: %v", err)
	}
	if tdSite.ProxyFlushInterval != "-1" {
		t.Fatalf("expected teldrive flush_interval=-1, got %q", tdSite.ProxyFlushInterval)
	}
	// 4. OpenList proxy template
	if _, _, err := mgr.SaveSite(ctx, SaveSiteRequest{
		Domain:        "pan.example.com",
		Mode:          ModeProxy,
		ProxyTemplate: ProxyTemplateOpenList,
		Actor:         "admin",
	}); err != nil {
		t.Fatalf("create openlist site: %v", err)
	}
	// 5. Aria2 RPC template
	if _, _, err := mgr.SaveSite(ctx, SaveSiteRequest{
		Domain:        "aria2.example.com",
		Mode:          ModeProxy,
		ProxyTemplate: ProxyTemplateAria2,
		Actor:         "admin",
	}); err != nil {
		t.Fatalf("create aria2 site: %v", err)
	}
	// 6. VPS Hub panel template (syncs bound_domain and sets is_panel=true)
	panelSite, xrayHint, err := mgr.SaveSite(ctx, SaveSiteRequest{
		Domain:        "panel.example.com",
		Mode:          ModeProxy,
		ProxyTemplate: ProxyTemplatePanel,
		Actor:         "admin",
	})
	if err != nil {
		t.Fatalf("create panel site: %v", err)
	}
	if !panelSite.IsPanel {
		t.Fatalf("expected panel site IsPanel=true")
	}
	if xrayHint == "" {
		t.Fatalf("expected gentle xray hint when Xray has no inbounds")
	}
	settings, _ := st.LoadSettings(ctx)
	if settings.BoundDomain != "panel.example.com" {
		t.Fatalf("expected panel bound_domain synced to panel.example.com, got %q", settings.BoundDomain)
	}

	// Verify Xray config was NOT modified
	xrayRaw, _ := os.ReadFile(mgr.XrayConfigPath)
	if string(xrayRaw) != `{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}` {
		t.Fatalf("site creation MUST NOT modify Xray config! got: %s", string(xrayRaw))
	}

	// Read generated Caddyfile and verify every redline
	cfBytes, err := os.ReadFile(mgr.CaddyfilePath)
	if err != nil {
		t.Fatalf("read Caddyfile: %v", err)
	}
	cf := string(cfBytes)

	mustContain := []string{
		"auto_https off",
		"admin unix//run/caddy/admin.sock",
		"servers 127.0.0.1:8443",
		"protocols h1 h2",
		"bind 127.0.0.1",
		"trusted_proxies static 127.0.0.1/32 ::1/128",
		"trusted_proxies_strict",
		"/.well-known/acme-challenge/*",
		"redir https://{host}{uri} 308",
		"php_fastcgi unix//run/php/php8.3-fpm.sock",
		"env REMOTE_ADDR {client_ip}",
		"env HTTP_X_FORWARDED_FOR {client_ip}",
		"read_timeout 120s",
		"write_timeout 120s",
		"@blocked_sqlite path *.db *.sqlite *.sqlite3",
		"respond @blocked_sqlite 403",
		"flush_interval -1",
		"reverse_proxy http://127.0.0.1:5244",
		"reverse_proxy http://127.0.0.1:8080",
		"reverse_proxy http://127.0.0.1:6800",
		"reverse_proxy https://127.0.0.1:18443",
		"tls_insecure_skip_verify",
		`header_up X-Drive-Mode "stream"`,
		"try_files {path} /index.html",
		"try_files {path} {path}/ /index.php?{query}",
	}
	for _, s := range mustContain {
		if !strings.Contains(cf, s) {
			t.Fatalf("Caddyfile missing required directive %q\n---\n%s", s, cf)
		}
	}
	// Crucial order check: proxy_protocol strictly before tls inside listener_wrappers
	ppIdx := strings.Index(cf, "proxy_protocol {")
	tlsIdx := strings.Index(cf[ppIdx:], "\n\t\t\ttls\n")
	if ppIdx < 0 || tlsIdx <= 0 {
		t.Fatalf("proxy_protocol must appear strictly BEFORE tls inside listener_wrappers!\n%s", cf)
	}
	if strings.Contains(cf, ".acme.sh") {
		t.Fatalf("Caddyfile must never reference .acme.sh internal paths")
	}
	for _, forbidden := range []string{
		"transport fastcgi",
		"header_up X-Forwarded-Proto",
		"header_up X-Forwarded-Host",
	} {
		if strings.Contains(cf, forbidden) {
			t.Fatalf("Caddyfile must NOT contain %q\n---\n%s", forbidden, cf)
		}
	}

	// Verify per-site .user.ini generated for PHP site
	userINI, err := os.ReadFile(filepath.Join(mgr.WebRootBase, "blog.example.com", ".user.ini"))
	if err != nil {
		t.Fatalf("expected PHP .user.ini: %v", err)
	}
	if !strings.Contains(string(userINI), "upload_max_filesize = 64M") {
		t.Fatalf("unexpected .user.ini: %s", string(userINI))
	}

	// Verify Xray ready check returns empty hint when pointed at 127.0.0.1:8443
	_ = os.WriteFile(mgr.XrayConfigPath, []byte(`{"inbounds":[{"port":443,"streamSettings":{"realitySettings":{"target":"127.0.0.1:8443"}}}]}`), 0o644)
	if ready, hint := mgr.CheckXrayHint(); !ready || hint != "" {
		t.Fatalf("expected xray ready with empty hint, got ready=%v hint=%q", ready, hint)
	}
}

func TestAtomicRollbackOnValidateFailure(t *testing.T) {
	mgr, st, _ := newTestSiteEnv(t, false)
	ctx := context.Background()

	// Create first valid site
	if _, _, err := mgr.SaveSite(ctx, SaveSiteRequest{Domain: "a.example.com", Mode: ModeStatic}); err != nil {
		t.Fatalf("create first site: %v", err)
	}
	before, _ := os.ReadFile(mgr.CaddyfilePath)

	// Force validation failure on second site
	mgr.ValidateFn = func(string) error { return errors.New("syntax boom") }
	_, _, err := mgr.SaveSite(ctx, SaveSiteRequest{Domain: "bad.example.com", Mode: ModeStatic})
	if err == nil {
		t.Fatalf("expected error when caddy validate fails")
	}
	after, _ := os.ReadFile(mgr.CaddyfilePath)
	if string(before) != string(after) {
		t.Fatalf("Caddyfile was corrupted after validate failure!")
	}
	list, _ := st.ListSites(ctx)
	if len(list) != 1 {
		t.Fatalf("expected DB untouched (1 site), got %d", len(list))
	}

	// Verify PHP site creation blocked cleanly when PHP not installed
	mgr.ValidateFn = func(string) error { return nil }
	_, _, err = mgr.SaveSite(ctx, SaveSiteRequest{Domain: "php.example.com", Mode: ModePHP})
	if err == nil || !strings.Contains(err.Error(), "软件商城") {
		t.Fatalf("expected PHP missing guidance error, got: %v", err)
	}
}

func makeZip(t *testing.T, entries map[string]string, symlinks map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "site.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		_, _ = w.Write([]byte(content))
	}
	for name, target := range symlinks {
		hdr := &zip.FileHeader{Name: name, Method: zip.Store}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip symlink %s: %v", name, err)
		}
		_, _ = w.Write([]byte(target))
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	return p
}

func makeTarGz(t *testing.T, files []tar.Header, bodies []string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "site.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for i, h := range files {
		h.Size = int64(len(bodies[i]))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if len(bodies[i]) > 0 {
			_, _ = tw.Write([]byte(bodies[i]))
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	_ = f.Close()
	return p
}

func makeTarXz(t *testing.T, files map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "site.tar.xz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create tar.xz: %v", err)
	}
	xw, err := xz.NewWriter(f)
	if err != nil {
		t.Fatalf("xz writer: %v", err)
	}
	tw := tar.NewWriter(xw)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = xw.Close()
	_ = f.Close()
	return p
}

func TestSafeExtractArchiveAndSecurityBlocks(t *testing.T) {
	// 1. Zip with single-layer wrapper directory -> stripped cleanly
	dest1 := filepath.Join(t.TempDir(), "site1")
	z1 := makeZip(t, map[string]string{
		"wordpress/index.php":         "<?php echo 'ok';",
		"wordpress/wp-content/a.txt":  "hello",
	}, nil)
	res1, err := SafeExtractArchive(z1, "wordpress.zip", dest1)
	if err != nil {
		t.Fatalf("valid wrapped zip failed: %v", err)
	}
	if res1.StrippedPrefix != "wordpress" || res1.FilesExtracted != 2 {
		t.Fatalf("unexpected strip result: %+v", res1)
	}
	if _, err := os.Stat(filepath.Join(dest1, "index.php")); err != nil {
		t.Fatalf("expected stripped index.php at root: %v", err)
	}

	// 2. Zip with multiple top-level items -> NOT stripped
	dest2 := filepath.Join(t.TempDir(), "site2")
	z2 := makeZip(t, map[string]string{
		"index.html":   "hi",
		"assets/a.css": "body{}",
	}, nil)
	res2, err := SafeExtractArchive(z2, "multi.zip", dest2)
	if err != nil || res2.StrippedPrefix != "" {
		t.Fatalf("expected no stripping for multi-root zip, err=%v res=%+v", err, res2)
	}

	// 3. Zip traversal ../ blocked
	zTrav := makeZip(t, map[string]string{"../evil.txt": "pwn"}, nil)
	if _, err := SafeExtractArchive(zTrav, "evil.zip", filepath.Join(t.TempDir(), "site3")); err == nil {
		t.Fatalf("expected ../ traversal zip to be blocked")
	}

	// 4. Zip symlink blocked
	zSym := makeZip(t, map[string]string{"ok.txt": "hi"}, map[string]string{"link": "/etc/passwd"})
	if _, err := SafeExtractArchive(zSym, "sym.zip", filepath.Join(t.TempDir(), "site4")); err == nil {
		t.Fatalf("expected symlink zip to be blocked")
	}

	// 5. tar.gz absolute path blocked
	tgAbs := makeTarGz(t, []tar.Header{{Name: "/etc/passwd", Mode: 0o644, Typeflag: tar.TypeReg}}, []string{"x"})
	if _, err := SafeExtractArchive(tgAbs, "abs.tar.gz", filepath.Join(t.TempDir(), "site5")); err == nil {
		t.Fatalf("expected absolute path tar.gz to be blocked")
	}

	// 6. tar.gz hardlink blocked
	tgLink := makeTarGz(t, []tar.Header{{Name: "hl", Linkname: "/etc/passwd", Typeflag: tar.TypeLink}}, []string{""})
	if _, err := SafeExtractArchive(tgLink, "hl.tar.gz", filepath.Join(t.TempDir(), "site6")); err == nil {
		t.Fatalf("expected hardlink tar.gz to be blocked")
	}

	// 7. tar.gz symlink blocked
	tgSym := makeTarGz(t, []tar.Header{{Name: "sl", Linkname: "/etc/shadow", Typeflag: tar.TypeSymlink}}, []string{""})
	if _, err := SafeExtractArchive(tgSym, "sl.tar.gz", filepath.Join(t.TempDir(), "site7")); err == nil {
		t.Fatalf("expected symlink tar.gz to be blocked")
	}

	// 8. Pure Go tar.xz extraction with wrapper stripping
	dest8 := filepath.Join(t.TempDir(), "site8")
	txz := makeTarXz(t, map[string]string{
		"typecho/index.php": "<?php echo 'txz';",
		"typecho/usr/a.txt": "data",
	})
	res8, err := SafeExtractArchive(txz, "typecho.tar.xz", dest8)
	if err != nil {
		t.Fatalf("valid tar.xz extraction failed: %v", err)
	}
	if res8.StrippedPrefix != "typecho" || res8.FilesExtracted != 2 {
		t.Fatalf("unexpected tar.xz result: %+v", res8)
	}
	data, err := os.ReadFile(filepath.Join(dest8, "index.php"))
	if err != nil || !strings.Contains(string(data), "txz") {
		t.Fatalf("expected extracted tar.xz index.php, err=%v data=%q", err, string(data))
	}
}

func TestPHPAndPHPSQLiteCaddyfileRendering(t *testing.T) {
	cases := []struct {
		name            string
		site            store.SiteRecord
		wantTimeoutLine bool
		wantTimeoutStr  string
		wantRewrite     string
	}{
		{
			name: "php_default_timeout_zero",
			site: store.SiteRecord{
				Domain:          "plain.example.com",
				Mode:            ModePHP,
				Enabled:         true,
				RootDir:         "/var/www/plain.example.com",
				CertPath:        "/etc/ssl/vpshub/plain.example.com.fullchain.pem",
				KeyPath:         "/etc/ssl/vpshub/plain.example.com.key.pem",
				RewriteTemplate: RewriteNone,
				PHPUploadMB:     32,
				PHPTimeoutSec:   0,
			},
			wantTimeoutLine: false,
		},
		{
			name: "php_sqlite_typecho_with_timeout",
			site: store.SiteRecord{
				Domain:          "blog.example.com",
				Mode:            ModePHP,
				Enabled:         true,
				RootDir:         "/var/www/blog.example.com",
				CertPath:        "/etc/ssl/vpshub/blog.example.com.fullchain.pem",
				KeyPath:         "/etc/ssl/vpshub/blog.example.com.key.pem",
				RewriteTemplate: RewriteTypecho,
				PHPUploadMB:     32,
				PHPTimeoutSec:   60,
			},
			wantTimeoutLine: true,
			wantTimeoutStr:  "60s",
			wantRewrite:     "try_files {path} {path}/ /index.php/{path}?{query}",
		},
		{
			name: "php_sqlite_wordpress_custom_timeout",
			site: store.SiteRecord{
				Domain:          "wp.example.com",
				Mode:            ModePHP,
				Enabled:         true,
				RootDir:         "/var/www/wp.example.com",
				CertPath:        "/etc/ssl/vpshub/wp.example.com.fullchain.pem",
				KeyPath:         "/etc/ssl/vpshub/wp.example.com.key.pem",
				RewriteTemplate: RewriteWordPress,
				PHPUploadMB:     64,
				PHPTimeoutSec:   180,
			},
			wantTimeoutLine: true,
			wantTimeoutStr:  "180s",
			wantRewrite:     "try_files {path} {path}/ /index.php?{query}",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cf, err := RenderCaddyfile([]store.SiteRecord{tc.site}, RenderOptions{})
			if err != nil {
				t.Fatalf("RenderCaddyfile failed: %v", err)
			}
			// 绝不能在 php_fastcgi 内嵌套 transport 块或出现多余参数。
			if strings.Contains(cf, "transport fastcgi") || strings.Contains(cf, "\t\ttransport ") {
				t.Fatalf("php_fastcgi must not nest transport block:\n%s", cf)
			}
			if !strings.Contains(cf, "php_fastcgi unix//run/php/php8.3-fpm.sock {\n") {
				t.Fatalf("missing expected php_fastcgi opening line:\n%s", cf)
			}
			if strings.Count(cf, "php_fastcgi ") != 1 {
				t.Fatalf("expected exactly 1 php_fastcgi directive, got:\n%s", cf)
			}
			if !strings.Contains(cf, "env REMOTE_ADDR {client_ip}") || !strings.Contains(cf, "env HTTP_X_FORWARDED_FOR {client_ip}") {
				t.Fatalf("missing client IP env pass-through:\n%s", cf)
			}
			// 保护 SQLite 数据库及 WAL/SHM/Journal 附属文件不被外网直接下载。
			for _, ext := range []string{"*.db", "*.sqlite", "*.sqlite3", "*.db-wal", "*.db-shm", "*.db-journal", "*.sqlite-wal", "*.sqlite-shm", "*.sqlite-journal", "*.sqlite3-wal", "*.sqlite3-shm", "*.sqlite3-journal"} {
				if !strings.Contains(cf, ext) {
					t.Fatalf("missing sqlite protection pattern %q:\n%s", ext, cf)
				}
			}
			if !strings.Contains(cf, "respond @blocked_sqlite 403") {
				t.Fatalf("missing 403 respond rule for @blocked_sqlite:\n%s", cf)
			}
			// Caddy 不解析 .htaccess，显式拦截敏感目录与配置文件。
			for _, pat := range []string{"/data/*", "/uploads/_private/*", "/uploads/backup/*", "/config.php"} {
				if !strings.Contains(cf, pat) {
					t.Fatalf("missing sensitive path protection pattern %q:\n%s", pat, cf)
				}
			}
			if !strings.Contains(cf, "@blocked_sensitive path /data/* /uploads/_private/* /uploads/backup/* /config.php") || !strings.Contains(cf, "respond @blocked_sensitive 403") {
				t.Fatalf("missing 403 respond rule for @blocked_sensitive:\n%s", cf)
			}
			if tc.wantRewrite != "" && !strings.Contains(cf, tc.wantRewrite) {
				t.Fatalf("missing rewrite rule %q:\n%s", tc.wantRewrite, cf)
			}
			if tc.wantTimeoutLine {
				if !strings.Contains(cf, "\t\tread_timeout "+tc.wantTimeoutStr+"\n") {
					t.Fatalf("missing direct read_timeout %s inside php_fastcgi:\n%s", tc.wantTimeoutStr, cf)
				}
				if !strings.Contains(cf, "\t\twrite_timeout "+tc.wantTimeoutStr+"\n") {
					t.Fatalf("missing direct write_timeout %s inside php_fastcgi:\n%s", tc.wantTimeoutStr, cf)
				}
			} else {
				if strings.Contains(cf, "read_timeout") || strings.Contains(cf, "write_timeout") {
					t.Fatalf("unexpected timeout directives when PHPTimeoutSec=0:\n%s", cf)
				}
			}
		})
	}
}
