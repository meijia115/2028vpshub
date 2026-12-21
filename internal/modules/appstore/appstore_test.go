package appstore

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/verify"
)

func newTestStoreAndAudit(t *testing.T) (*store.Store, *audit.Logger) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "vpshub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _, err = st.EnsureDefaults(context.Background(), store.Defaults{
		Port:            18443,
		EntryPath:       "/vpshub",
		PreferredSource: config.SourceAlwaysdata,
		AdminUsername:   "admin",
		AdminPassword:   "TestPass123!",
	})
	if err != nil {
		t.Fatalf("ensure defaults: %v", err)
	}
	return st, audit.New(st)
}

func makeTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func signManifest(t *testing.T, priv ed25519.PrivateKey, pkgs []verify.DepPackage) (rawJSON, rawSig []byte) {
	t.Helper()
	m := verify.DepsManifest{
		SchemaVersion:      1,
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		ReleaseTag:         "deps-latest",
		SourceCommit:       "test",
		SignatureAlgorithm: "ed25519",
		Packages:           pkgs,
	}
	var err error
	rawJSON, err = json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sig := ed25519.Sign(priv, rawJSON)
	rawSig = []byte(base64.StdEncoding.EncodeToString(sig))
	return rawJSON, rawSig
}

func newTestMirror(t *testing.T, files map[string][]byte, hits *int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			atomic.AddInt64(hits, 1)
		}
		key := strings.TrimPrefix(r.URL.Path, "/")
		data, ok := files[key]
		if !ok {
			http.Error(w, "mirror unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}))
}

func TestCatalogVersionsAndUpgradeAllowlist(t *testing.T) {
	wantVersions := map[string]string{
		"xray":       "v26.11.9",
		"caddy":      "v2.11.9",
		"acme":       "3.1.8",
		"php":        "8.3.38",
		"hysteria":   "app/v2.14.1",
		"dae":        "v1.1.0",
		"teldrive":   "2.0.17",
		"rclone":     "v1.76.1",
		"openlist":   "v4.2.10",
		"aria2":      "release-1.37.0",
		"postgresql": "APT 稳定源",
		"chromium":   "APT 稳定源",
	}
	if len(Catalog) != len(wantVersions) {
		t.Fatalf("catalog count mismatch: got %d want %d", len(Catalog), len(wantVersions))
	}
	for id, wantVer := range wantVersions {
		spec, ok := LookupApp(id)
		if !ok {
			t.Fatalf("missing catalog app %q", id)
		}
		if spec.TargetVersion != wantVer {
			t.Errorf("app %s version mismatch: got %q want %q", id, spec.TargetVersion, wantVer)
		}
	}

	// 严格检查可升级白名单仅允许 xray / hysteria / acme
	allowed := map[string]bool{"xray": true, "hysteria": true, "acme": true}
	for _, spec := range Catalog {
		if CanUpgrade(spec.ID) != allowed[spec.ID] {
			t.Errorf("app %s allow_upgrade=%v, want %v", spec.ID, CanUpgrade(spec.ID), allowed[spec.ID])
		}
	}
}

func TestPrechecks(t *testing.T) {
	pg, _ := LookupApp("postgresql")
	cr, _ := LookupApp("chromium")
	dae, _ := LookupApp("dae")

	lowNoSwap := HostFacts{Arch: "amd64", MemTotalMB: 980, SwapTotalMB: 0, DiskFreeMB: 10000, KernelRelease: "6.1.0-28-amd64", KernelMajor: 6, KernelMinor: 1, HasBTF: true}
	lowWithSwap := HostFacts{Arch: "amd64", MemTotalMB: 980, SwapTotalMB: 2048, DiskFreeMB: 10000, KernelRelease: "6.1.0-28-amd64", KernelMajor: 6, KernelMinor: 1, HasBTF: true}
	highMem := HostFacts{Arch: "amd64", MemTotalMB: 4096, SwapTotalMB: 0, DiskFreeMB: 10000, KernelRelease: "6.8.0-45-generic", KernelMajor: 6, KernelMinor: 8, HasBTF: true}

	if res := EvaluatePrecheck(pg, lowNoSwap); res.Status != PrecheckWarn || !res.NeedsConfirm || res.ActionTarget != "dashboard" {
		t.Fatalf("pg lowNoSwap unexpected: %+v", res)
	}
	if res := EvaluatePrecheck(pg, highMem); res.Status != PrecheckOK {
		t.Fatalf("pg highMem unexpected: %+v", res)
	}

	if res := EvaluatePrecheck(cr, lowNoSwap); res.Status != PrecheckBlock || res.ActionTarget != "dashboard" {
		t.Fatalf("chromium lowNoSwap should block: %+v", res)
	}
	if res := EvaluatePrecheck(cr, lowWithSwap); res.Status != PrecheckOK {
		t.Fatalf("chromium lowWithSwap should pass: %+v", res)
	}

	ovz := HostFacts{Arch: "amd64", MemTotalMB: 2048, DiskFreeMB: 10000, KernelRelease: "6.1.0", KernelMajor: 6, KernelMinor: 1, HasBTF: true, IsOpenVZ: true}
	if res := EvaluatePrecheck(dae, ovz); res.Status != PrecheckBlock {
		t.Fatalf("dae OpenVZ should block: %+v", res)
	}
	oldKernel := HostFacts{Arch: "amd64", MemTotalMB: 2048, DiskFreeMB: 10000, KernelRelease: "5.15.0", KernelMajor: 5, KernelMinor: 15, HasBTF: true}
	if res := EvaluatePrecheck(dae, oldKernel); res.Status != PrecheckBlock {
		t.Fatalf("dae kernel 5.15 should block: %+v", res)
	}
	noBTF := HostFacts{Arch: "amd64", MemTotalMB: 2048, DiskFreeMB: 10000, KernelRelease: "6.1.0", KernelMajor: 6, KernelMinor: 1, HasBTF: false}
	if res := EvaluatePrecheck(dae, noBTF); res.Status != PrecheckBlock {
		t.Fatalf("dae noBTF should block: %+v", res)
	}
	if res := EvaluatePrecheck(dae, lowWithSwap); res.Status != PrecheckOK {
		t.Fatalf("dae 6.1+BTF should pass: %+v", res)
	}
}

func TestNeverSilentSwitchSource(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	archive := makeTarGz(t, map[string][]byte{"openlist": []byte("fake-openlist-musl-bin")})
	digest := sha256Hex(archive)
	rawJSON, rawSig := signManifest(t, priv, []verify.DepPackage{
		{
			ID:      "openlist",
			Name:    "OpenList",
			Version: "v4.2.10",
			Flavor:  "musl",
			Assets: []verify.DepAsset{
				{
					Arch:           "amd64",
					Filename:       "openlist-v4.2.10-linux-musl-amd64.tar.gz",
					SHA256:         digest,
					SizeBytes:      int64(len(archive)),
					StaticVerified: true,
					AlwaysdataPath: "deps/openlist-v4.2.10-linux-musl-amd64.tar.gz",
					GitHubPath:     "releases/download/deps-latest/openlist-v4.2.10-linux-musl-amd64.tar.gz",
				},
			},
		},
	})

	var adHits, ghHits int64
	adSrv := newTestMirror(t, map[string][]byte{}, &adHits) // 全部返回 503
	defer adSrv.Close()
	ghSrv := newTestMirror(t, map[string][]byte{
		"releases/download/deps-latest/deps-manifest.json":                       rawJSON,
		"releases/download/deps-latest/deps-manifest.sig":                        rawSig,
		"releases/download/deps-latest/openlist-v4.2.10-linux-musl-amd64.tar.gz": archive,
	}, &ghHits)
	defer ghSrv.Close()

	st, aud := newTestStoreAndAudit(t)
	dl := verify.NewDownloader(pub)
	dl.AlwaysdataBaseURL = adSrv.URL + "/"
	dl.GitHubBaseURL = ghSrv.URL + "/"

	svc := NewService(st, aud, dl)
	svc.RootDir = t.TempDir()
	svc.Arch = "amd64"
	svc.HostProbe = func() HostFacts { return HostFacts{Arch: "amd64", MemTotalMB: 1024, DiskFreeMB: 5000} }

	// 1. 默认首选源 alwaysdata 失败 -> 必须返回 SOURCE_UNREACHABLE，且 GitHub 请求次数严格为 0
	_, err = svc.InstallApp(context.Background(), "openlist", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
	var appErr *AppError
	if !errors.As(err, &appErr) || appErr.Code != ErrCodeSourceUnreachable {
		t.Fatalf("expected SOURCE_UNREACHABLE, got %v", err)
	}
	if appErr.SuggestedFallback != config.SourceGitHub {
		t.Fatalf("expected suggested fallback github, got %q", appErr.SuggestedFallback)
	}
	if got := atomic.LoadInt64(&ghHits); got != 0 {
		t.Fatalf("绝不允许静默切源！github 备用源请求次数应为 0，实际为 %d", got)
	}
	if got := atomic.LoadInt64(&adHits); got == 0 {
		t.Fatalf("expected alwaysdata to be tried first")
	}

	// 2. 用户显式确认临时切源 github -> 必须成功并验签，且不篡改持久化首选源
	task, err := svc.InstallApp(context.Background(), "openlist", InstallOptions{
		SourceOverride: config.SourceGitHub,
		Actor:          "admin",
		ClientIP:       "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("explicit override install failed: %v", err)
	}
	if !task.ManifestVerified || !task.SHA256Verified || !task.TempSwitched || task.Source != config.SourceGitHub {
		t.Fatalf("unexpected task snapshot: %+v", task)
	}
	settings, _ := st.LoadSettings(context.Background())
	if settings.PreferredSource != config.SourceAlwaysdata {
		t.Fatalf("temporary switch must not overwrite persisted preferred source, got %q", settings.PreferredSource)
	}
}

func TestTamperedSignatureAndSHA256Rejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	archive := makeTarGz(t, map[string][]byte{"openlist": []byte("good-bin")})
	rawJSON, _ := signManifest(t, priv, []verify.DepPackage{
		{
			ID:      "openlist",
			Name:    "OpenList",
			Version: "v4.2.10",
			Assets: []verify.DepAsset{{
				Arch:           "amd64",
				Filename:       "openlist.tar.gz",
				SHA256:         strings.Repeat("a", 64),
				SizeBytes:      int64(len(archive)),
				StaticVerified: true,
				AlwaysdataPath: "deps/openlist.tar.gz",
				GitHubPath:     "releases/download/deps-latest/openlist.tar.gz",
			}},
		},
	})
	badSig := []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, ed25519.SignatureSize)))
	srv := newTestMirror(t, map[string][]byte{
		"deps/deps-manifest.json": rawJSON,
		"deps/deps-manifest.sig":  badSig,
		"deps/openlist.tar.gz":    archive,
	}, nil)
	defer srv.Close()

	st, aud := newTestStoreAndAudit(t)
	dl := verify.NewDownloader(pub)
	dl.AlwaysdataBaseURL = srv.URL + "/"
	svc := NewService(st, aud, dl)
	svc.RootDir = t.TempDir()
	svc.Arch = "amd64"
	svc.HostProbe = func() HostFacts { return HostFacts{Arch: "amd64", MemTotalMB: 2048, DiskFreeMB: 5000} }

	_, err := svc.InstallApp(context.Background(), "openlist", InstallOptions{})
	var appErr *AppError
	if !errors.As(err, &appErr) || appErr.Code != ErrCodeSecurityVerifyFailed {
		t.Fatalf("expected SECURITY_VERIFY_FAILED, got %v", err)
	}
	if _, statErr := os.Stat(svc.targetPath("/opt/openlist/openlist")); !os.IsNotExist(statErr) {
		t.Fatalf("tampered package must not be installed")
	}
}

func TestSafeExtractRejectsPathTraversal(t *testing.T) {
	evilTar := makeTarGz(t, map[string][]byte{
		"../evil.txt": []byte("pwned"),
	})
	tmp := t.TempDir()
	arcPath := filepath.Join(tmp, "evil.tar.gz")
	if err := os.WriteFile(arcPath, evilTar, 0o600); err != nil {
		t.Fatalf("write tar: %v", err)
	}
	dst := filepath.Join(tmp, "out")
	if err := extractSafeOrSingle(arcPath, dst, []string{"evil.txt"}); err == nil {
		t.Fatalf("expected path traversal rejection")
	}
	if _, err := os.Stat(filepath.Join(tmp, "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("evil file escaped extraction dir!")
	}
}

func TestPHP1C1GProfileAndRuntimeDirectory(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	archive := makeTarGz(t, map[string][]byte{
		"php-fpm": []byte("fake-php-fpm"),
		"php":     []byte("fake-php-cli"),
	})
	rawJSON, rawSig := signManifest(t, priv, []verify.DepPackage{
		{
			ID:      "php",
			Name:    "PHP 8.3 FPM",
			Version: "8.3.38",
			Flavor:  "spc-musl-static",
			Assets: []verify.DepAsset{{
				Arch:           "amd64",
				Filename:       "php-8.3.38-linux-amd64.tar.gz",
				SHA256:         sha256Hex(archive),
				SizeBytes:      int64(len(archive)),
				StaticVerified: true,
				AlwaysdataPath: "deps/php-8.3.38-linux-amd64.tar.gz",
				GitHubPath:     "releases/download/deps-latest/php-8.3.38-linux-amd64.tar.gz",
			}},
		},
	})
	srv := newTestMirror(t, map[string][]byte{
		"deps/deps-manifest.json":            rawJSON,
		"deps/deps-manifest.sig":             rawSig,
		"deps/php-8.3.38-linux-amd64.tar.gz": archive,
	}, nil)
	defer srv.Close()

	st, aud := newTestStoreAndAudit(t)
	dl := verify.NewDownloader(pub)
	dl.AlwaysdataBaseURL = srv.URL + "/"
	svc := NewService(st, aud, dl)
	svc.RootDir = t.TempDir()
	svc.Arch = "amd64"
	svc.UserExists = func(name string) bool { return name == "caddy" || name == "www-data" }
	svc.HostProbe = func() HostFacts { return HostFacts{Arch: "amd64", MemTotalMB: 1024, DiskFreeMB: 5000} }

	if _, err := svc.InstallApp(context.Background(), "php", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"}); err != nil {
		t.Fatalf("install php failed: %v", err)
	}

	fpmBytes, _ := os.ReadFile(svc.targetPath("/etc/php/8.3/php-fpm.conf"))
	fpm := string(fpmBytes)
	for _, must := range []string{"pm = ondemand", "pm.max_children = 3", "listen = /run/php/php8.3-fpm.sock", "listen.owner = caddy", "listen.group = caddy", "listen.mode = 0660"} {
		if !strings.Contains(fpm, must) {
			t.Errorf("php-fpm.conf missing %q:\n%s", must, fpm)
		}
	}

	iniBytes, _ := os.ReadFile(svc.targetPath("/etc/php/8.3/php.ini"))
	if !strings.Contains(string(iniBytes), "memory_limit = 256M") {
		t.Errorf("php.ini missing memory_limit = 256M")
	}

	unitBytes, _ := os.ReadFile(svc.targetPath("/etc/systemd/system/php8.3-fpm.service"))
	unit := string(unitBytes)
	if !strings.Contains(unit, "RuntimeDirectory=php") || !strings.Contains(unit, "RuntimeDirectoryMode=0755") {
		t.Fatalf("php8.3-fpm.service missing RuntimeDirectory=php:\n%s", unit)
	}
}

func TestControlledUpgradeAndAutoRollback(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	newArchive := makeTarGz(t, map[string][]byte{"xray": []byte("XRAY-NEW-v26.11.9-BROKEN")})
	rawJSON, rawSig := signManifest(t, priv, []verify.DepPackage{
		{
			ID:      "xray",
			Name:    "Xray-core",
			Version: "v26.11.9",
			Assets: []verify.DepAsset{{
				Arch:           "amd64",
				Filename:       "xray-v26.11.9-linux-amd64.tar.gz",
				SHA256:         sha256Hex(newArchive),
				SizeBytes:      int64(len(newArchive)),
				StaticVerified: true,
				AlwaysdataPath: "deps/xray-v26.11.9-linux-amd64.tar.gz",
				GitHubPath:     "releases/download/deps-latest/xray-v26.11.9-linux-amd64.tar.gz",
			}},
		},
	})
	srv := newTestMirror(t, map[string][]byte{
		"deps/deps-manifest.json":             rawJSON,
		"deps/deps-manifest.sig":              rawSig,
		"deps/xray-v26.11.9-linux-amd64.tar.gz": newArchive,
	}, nil)
	defer srv.Close()

	st, aud := newTestStoreAndAudit(t)
	dl := verify.NewDownloader(pub)
	dl.AlwaysdataBaseURL = srv.URL + "/"
	svc := NewService(st, aud, dl)
	svc.RootDir = t.TempDir()
	svc.Arch = "amd64"
	svc.HealthWait = 10 * time.Millisecond
	svc.HealthTries = 2

	// 1. 策略禁止升级的组件必须被 403 拒绝
	for _, forbidden := range []string{"caddy", "dae", "teldrive", "rclone", "openlist", "php", "aria2"} {
		_, err := svc.CheckUpgrade(context.Background(), forbidden, "")
		var appErr *AppError
		if !errors.As(err, &appErr) || appErr.Code != ErrCodeUpgradeForbidden || appErr.HTTPStatus != 403 {
			t.Errorf("expected 403 UPGRADE_FORBIDDEN for %s, got %v", forbidden, err)
		}
	}

	// 2. 预置旧版 Xray 二进制
	oldBytes := []byte("XRAY-OLD-v26.11.8-GOOD")
	xrayBin := svc.targetPath("/usr/local/bin/xray")
	if err := os.MkdirAll(filepath.Dir(xrayBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xrayBin, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(context.Background(), "appstore.version.xray", "v26.11.8")

	// 3. 模拟新版本启动失败 -> 断言自动回滚还原旧二进制字节 + 重启旧服务 + 写审计日志
	var restartCount int64
	svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
			atomic.AddInt64(&restartCount, 1)
			return []byte(""), nil
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
			return []byte("LoadState=loaded\nActiveState=failed\nSubState=failed\n"), nil
		}
		return []byte(""), nil
	}

	task, err := svc.UpgradeApp(context.Background(), "xray", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
	var appErr *AppError
	if !errors.As(err, &appErr) || !appErr.RolledBack || appErr.Code != "UPGRADE_ROLLED_BACK" {
		t.Fatalf("expected UPGRADE_ROLLED_BACK, got err=%v task=%+v", err, task)
	}
	gotAfterRollback, _ := os.ReadFile(xrayBin)
	if !bytes.Equal(gotAfterRollback, oldBytes) {
		t.Fatalf("binary was NOT rolled back! got=%q want=%q", gotAfterRollback, oldBytes)
	}
	if atomic.LoadInt64(&restartCount) < 2 {
		t.Fatalf("expected at least 2 restarts (new + rollback), got %d", restartCount)
	}

	logs, _ := aud.Search(context.Background(), audit.Query{Module: "appstore", Keyword: "回滚"})
	if logs.Total == 0 {
		t.Fatalf("expected audit log entry for rollback")
	}

	// 4. 模拟新版本健康运行 -> 断言升级成功并更新版本
	svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
			return []byte("LoadState=loaded\nActiveState=active\nSubState=running\n"), nil
		}
		return []byte(""), nil
	}
	okTask, err := svc.UpgradeApp(context.Background(), "xray", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
	if err != nil || okTask.State != "succeeded" {
		t.Fatalf("expected healthy upgrade success, got err=%v task=%+v", err, okTask)
	}
	gotNew, _ := os.ReadFile(xrayBin)
	if !bytes.Equal(gotNew, []byte("XRAY-NEW-v26.11.9-BROKEN")) {
		t.Fatalf("unexpected upgraded binary bytes: %q", gotNew)
	}
}

func TestUninstallKeepDataAndLogsAllowlist(t *testing.T) {
	st, aud := newTestStoreAndAudit(t)
	svc := NewService(st, aud, nil)
	svc.RootDir = t.TempDir()
	svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("2026-12-20T10:00:00Z host xray[1]: started"), nil
	}

	bin := svc.targetPath("/opt/openlist/openlist")
	conf := svc.targetPath("/opt/openlist/data/config.json")
	_ = os.MkdirAll(filepath.Dir(conf), 0o755)
	_ = os.WriteFile(bin, []byte("bin"), 0o755)
	_ = os.WriteFile(conf, []byte("{}"), 0o644)

	// keep_data = true
	if err := svc.UninstallApp(context.Background(), "openlist", true, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("uninstall keep_data=true failed: %v", err)
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Fatalf("expected binary removed")
	}
	if _, err := os.Stat(conf); err != nil {
		t.Fatalf("expected config preserved when keep_data=true")
	}

	// keep_data = false
	_ = os.WriteFile(bin, []byte("bin"), 0o755)
	if err := svc.UninstallApp(context.Background(), "openlist", false, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("uninstall keep_data=false failed: %v", err)
	}
	if _, err := os.Stat(conf); !os.IsNotExist(err) {
		t.Fatalf("expected data dir cleaned when keep_data=false")
	}

	// acme 无常驻服务日志
	if _, _, err := svc.ReadServiceLogs(context.Background(), "acme", 50); err == nil {
		t.Fatalf("expected error for acme logs")
	}
	unit, text, err := svc.ReadServiceLogs(context.Background(), "xray", 9999)
	if err != nil || unit != "xray.service" || !strings.Contains(text, "started") {
		t.Fatalf("unexpected logs result: unit=%s text=%s err=%v", unit, text, err)
	}
}

func TestInstallChromiumDebianAndUbuntu(t *testing.T) {
	healthyHost := func() HostFacts {
		return HostFacts{
			MemTotalMB:  2048,
			SwapTotalMB: 2048,
			DiskFreeMB:  10240,
		}
	}

	t.Run("Debian_NativeAPTAndDpkgHeal", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.HostProbe = healthyHost
		svc.OSIDProbe = func() string { return "debian" }

		var cmds []string
		svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			cmds = append(cmds, line)
			if strings.Contains(line, "apt-get install") {
				bin := svc.targetPath(chromiumBinPath)
				_ = os.MkdirAll(filepath.Dir(bin), 0o755)
				_ = os.WriteFile(bin, []byte("\x7fELF-native-chromium"), 0o755)
			}
			return []byte("ok"), nil
		}

		task, err := svc.InstallApp(context.Background(), "chromium", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
		if err != nil || task.State != "succeeded" {
			t.Fatalf("expected debian chromium install success, got err=%v task=%+v", err, task)
		}

		joined := strings.Join(cmds, "\n")
		if !strings.Contains(joined, "DEBIAN_FRONTEND=noninteractive dpkg --configure -a") {
			t.Fatalf("expected dpkg --configure -a self-heal, got cmds:\n%s", joined)
		}
		if strings.Contains(joined, "add-apt-repository") || strings.Contains(joined, "xtradeb") {
			t.Fatalf("debian should NOT add ubuntu xtradeb PPA, got cmds:\n%s", joined)
		}
		if !strings.Contains(joined, "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Acquire::Retries=2 chromium") {
			t.Fatalf("expected native debian chromium install, got cmds:\n%s", joined)
		}
		if _, err := os.Stat(svc.targetPath(chromiumPrefPath)); !os.IsNotExist(err) {
			t.Fatalf("debian should NOT create ubuntu preference pinning file")
		}
	})

	t.Run("Ubuntu_XtradebPPAAndPinning", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.HostProbe = healthyHost

		// Verify /etc/os-release fallback parsing (no OSIDProbe override)
		osRelPath := svc.targetPath("/etc/os-release")
		_ = os.MkdirAll(filepath.Dir(osRelPath), 0o755)
		_ = os.WriteFile(osRelPath, []byte("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n"), 0o644)

		var cmds []string
		svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			cmds = append(cmds, line)
			// Simulate transitional package not installed (non-zero ignored cleanly)
			if strings.Contains(line, "dpkg --remove --force-remove-reinstreq chromium-browser") {
				return []byte("package is not installed"), errors.New("exit status 1")
			}
			if strings.Contains(line, "apt-get install") && strings.Contains(line, " chromium ") {
				bin := svc.targetPath(chromiumBinPath)
				_ = os.MkdirAll(filepath.Dir(bin), 0o755)
				_ = os.WriteFile(bin, []byte("\x7fELF-native-xtradeb-chromium"), 0o755)
			}
			return []byte("ok"), nil
		}

		task, err := svc.InstallApp(context.Background(), "chromium", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
		if err != nil || task.State != "succeeded" {
			t.Fatalf("expected ubuntu chromium install success, got err=%v task=%+v", err, task)
		}

		// Verify command order
		joined := strings.Join(cmds, "\n")
		expectedSeq := []string{
			"DEBIAN_FRONTEND=noninteractive dpkg --remove --force-remove-reinstreq chromium-browser",
			"DEBIAN_FRONTEND=noninteractive dpkg --configure -a",
			"DEBIAN_FRONTEND=noninteractive apt-get update",
			"software-properties-common ca-certificates gnupg",
			"DEBIAN_FRONTEND=noninteractive add-apt-repository -y ppa:xtradeb/apps",
			"DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Acquire::Retries=2 chromium",
		}
		lastIdx := -1
		for _, want := range expectedSeq {
			idx := strings.Index(joined, want)
			if idx < 0 {
				t.Fatalf("missing expected command %q in:\n%s", want, joined)
			}
			if idx < lastIdx {
				t.Fatalf("command %q ran out of order in:\n%s", want, joined)
			}
			lastIdx = idx
		}

		// Verify APT preference pinning file
		prefBytes, err := os.ReadFile(svc.targetPath(chromiumPrefPath))
		if err != nil {
			t.Fatalf("expected preference pinning file %s: %v", chromiumPrefPath, err)
		}
		pref := string(prefBytes)
		if !strings.Contains(pref, "Package: *") || !strings.Contains(pref, "Pin-Priority: 100") ||
			!strings.Contains(pref, "Package: chromium*") || !strings.Contains(pref, "Pin: release o=LP-PPA-xtradeb-apps") ||
			!strings.Contains(pref, "Pin-Priority: 700") {
			t.Fatalf("unexpected preference pinning content:\n%s", pref)
		}
	})

	t.Run("RejectSnapWrapperScript", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.HostProbe = healthyHost
		svc.OSIDProbe = func() string { return "ubuntu" }

		svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			if strings.Contains(line, "apt-get install") && strings.Contains(line, " chromium ") {
				bin := svc.targetPath(chromiumBinPath)
				_ = os.MkdirAll(filepath.Dir(bin), 0o755)
				_ = os.WriteFile(bin, []byte("#!/bin/sh\nexec /snap/bin/chromium \"$@\"\n"), 0o755)
			}
			return []byte("ok"), nil
		}

		task, err := svc.InstallApp(context.Background(), "chromium", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
		if err == nil || task.State != "failed" || !strings.Contains(err.Error(), "Snap") {
			t.Fatalf("expected Snap wrapper rejection error, got err=%v task=%+v", err, task)
		}
	})
}

func TestDriveSystemdUnitsHaveHomeAndCondition(t *testing.T) {
	st, aud := newTestStoreAndAudit(t)
	svc := NewService(st, aud, nil)
	svc.RootDir = t.TempDir()

	cases := []struct {
		appID    string
		unitFile string
		wantDir  string
		contains []string
	}{
		{
			appID:    "teldrive",
			unitFile: "teldrive.service",
			wantDir:  "/var/lib/teldrive/.cache",
			contains: []string{
				"ConditionPathExists=/etc/teldrive/config.toml",
				"WorkingDirectory=/var/lib/teldrive",
				`Environment="HOME=/var/lib/teldrive"`,
				`Environment="XDG_CACHE_HOME=/var/lib/teldrive/.cache"`,
			},
		},
		{
			appID:    "rclone",
			unitFile: "rclone-webdav.service",
			wantDir:  "/var/lib/rclone/.cache",
			contains: []string{
				"After=network-online.target teldrive.service",
				"ConditionPathExists=/etc/rclone/rclone.conf",
				"WorkingDirectory=/var/lib/rclone",
				`Environment="HOME=/var/lib/rclone"`,
				`Environment="XDG_CACHE_HOME=/var/lib/rclone/.cache"`,
				"EnvironmentFile=-/etc/rclone/webdav.env",
				"--htpasswd /etc/rclone/webdav.htpasswd",
			},
		},
		{
			appID:    "openlist",
			unitFile: "openlist.service",
			wantDir:  "/opt/openlist/data",
			contains: []string{
				"After=network-online.target rclone-webdav.service",
				"WorkingDirectory=/opt/openlist",
				`Environment="HOME=/opt/openlist"`,
			},
		},
		{
			appID:    "aria2",
			unitFile: "aria2.service",
			wantDir:  "/var/lib/aria2",
			contains: []string{
				"ConditionPathExists=/etc/aria2/aria2.conf",
				"WorkingDirectory=/var/lib/aria2",
				`Environment="HOME=/var/lib/aria2"`,
			},
		},
	}

	for _, tc := range cases {
		spec, ok := LookupApp(tc.appID)
		if !ok {
			t.Fatalf("missing app %s", tc.appID)
		}
		if _, err := svc.configureAndRegister(context.Background(), spec); err != nil {
			t.Fatalf("configureAndRegister(%s) failed: %v", tc.appID, err)
		}
		if _, err := os.Stat(svc.targetPath(tc.wantDir)); err != nil {
			t.Fatalf("expected dir %s created for %s: %v", tc.wantDir, tc.appID, err)
		}
		raw, err := os.ReadFile(svc.targetPath(filepath.Join("/etc/systemd/system", tc.unitFile)))
		if err != nil {
			t.Fatalf("read %s failed: %v", tc.unitFile, err)
		}
		content := string(raw)
		for _, want := range tc.contains {
			if !strings.Contains(content, want) {
				t.Errorf("%s missing %q:\n%s", tc.unitFile, want, content)
			}
		}
		if tc.appID == "rclone" && strings.Contains(content, "--pass") {
			t.Errorf("rclone-webdav.service must not pass --pass on command line:\n%s", content)
		}
	}
}

func TestPostgreSQLUninstallAndVersionDetection(t *testing.T) {
	// 1. 版本正则验证：正确提取两段式 16.16，不误抓 0.24.04.1
	sample := "psql (PostgreSQL) 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)"
	pm := pgVersionRe.FindStringSubmatch(sample)
	if len(pm) != 2 || pm[1] != "16.16" {
		t.Fatalf("expected pg version 16.16, got %v", pm)
	}
	if got := versionTokenRe.FindString("PostgreSQL 16.16"); got != "16.16" {
		t.Fatalf("expected two-segment version 16.16, got %q", got)
	}

	// 2. 卸载验证：即使元包已删，仍探测并 purge 版本包 + autoremove，且残留时报错、清完后 Installed=false
	st, aud := newTestStoreAndAudit(t)
	svc := NewService(st, aud, nil)
	svc.RootDir = t.TempDir()
	// 模拟残留 /usr/bin/psql 软链文件
	psqlPath := svc.targetPath("/usr/bin/psql")
	if err := os.MkdirAll(filepath.Dir(psqlPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(psqlPath, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	var cmds []string
	stillInstalled := true
	svc.SysRunner = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "dpkg-query" {
			if stillInstalled {
				return []byte("postgresql-16\tinstalled\npostgresql-client-16\tinstalled\npostgresql-common\tinstalled\n"), nil
			}
			return []byte("dpkg-query: no packages found matching postgresql\n"), errors.New("exit 1")
		}
		if name == "env" && strings.Contains(line, "apt-get purge") {
			if !strings.Contains(line, "postgresql-16") || !strings.Contains(line, "postgresql-client-16") {
				t.Errorf("expected versioned postgresql packages in purge command, got: %s", line)
			}
			stillInstalled = false
			return []byte("ok"), nil
		}
		return []byte(""), nil
	}

	if err := svc.UninstallApp(context.Background(), "postgresql", false, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("expected clean uninstall, got %v", err)
	}
	sawAutoremove := false
	for _, c := range cmds {
		if strings.Contains(c, "apt-get autoremove --purge -y") {
			sawAutoremove = true
		}
	}
	if !sawAutoremove {
		t.Fatalf("expected apt-get autoremove --purge -y to be executed, cmds=%v", cmds)
	}

	// 即使 /usr/bin/psql 残留，dpkg-query 无已安装包时 inspectApp 应判 Installed=false
	pgSpec, _ := LookupApp("postgresql")
	view := svc.inspectApp(context.Background(), pgSpec, HostFacts{})
	if view.Installed {
		t.Fatalf("expected Installed=false when dpkg-query reports no postgresql installed, got %+v", view)
	}

	// 模拟 purge 后仍残留 postgresql-16 -> 必须返回 UNINSTALL_FAILED 而非误报成功
	stillInstalled = true
	svc.SysRunner = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "dpkg-query" {
			return []byte("postgresql-16\tinstalled\n"), nil
		}
		return []byte(""), nil
	}
	err := svc.UninstallApp(context.Background(), "postgresql", false, "admin", "127.0.0.1")
	var appErr *AppError
	if !errors.As(err, &appErr) || appErr.Code != "UNINSTALL_FAILED" {
		t.Fatalf("expected UNINSTALL_FAILED when package remains installed, got %v", err)
	}
}

func TestAsyncJobsSubmitConcurrencyAndPolling(t *testing.T) {
	t.Run("InstallAsync_202_PreventDuplicate_PollSucceeded", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.OSIDProbe = func() string { return "debian" }
		svc.HostProbe = func() HostFacts {
			return HostFacts{MemTotalMB: 2048, SwapTotalMB: 2048, DiskFreeMB: 10240}
		}

		release := make(chan struct{})
		started := make(chan struct{}, 1)
		svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			if strings.Contains(line, "apt-get install") {
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				bin := svc.targetPath(chromiumBinPath)
				_ = os.MkdirAll(filepath.Dir(bin), 0o755)
				_ = os.WriteFile(bin, []byte("\x7fELF-native-chromium"), 0o755)
			}
			return []byte("ok"), nil
		}

		h := NewHandler(svc, nil)
		mux := http.NewServeMux()
		mux.HandleFunc("POST /api/appstore/apps/{id}/install", h.HandleInstall)
		mux.HandleFunc("GET /api/appstore/jobs/{id}", h.HandleGetTask)
		mux.HandleFunc("GET /api/appstore/apps/{id}/job", h.HandleGetAppJob)

		// 1. 提交安装立即返回 202 running
		req := httptest.NewRequest(http.MethodPost, "/api/appstore/apps/chromium/install", strings.NewReader(`{}`))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusAccepted {
			t.Fatalf("expected HTTP 202, got %d body=%s", rr.Code, rr.Body.String())
		}
		var submitResp struct {
			OK     bool       `json:"ok"`
			TaskID string     `json:"task_id"`
			State  string     `json:"state"`
			Task   TaskStatus `json:"task"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &submitResp); err != nil {
			t.Fatalf("decode 202 response: %v", err)
		}
		if !submitResp.OK || submitResp.TaskID == "" || submitResp.State != "running" {
			t.Fatalf("unexpected 202 payload: %+v", submitResp)
		}

		// 等待 apt-get install 真正开始运行（处于阻塞状态）
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for async install to reach apt-get install")
		}

		// 2. 并发重复提交同一应用必须返回 409 TASK_ALREADY_RUNNING 并附带运行中任务
		dupReq := httptest.NewRequest(http.MethodPost, "/api/appstore/apps/chromium/install", strings.NewReader(`{}`))
		dupRR := httptest.NewRecorder()
		mux.ServeHTTP(dupRR, dupReq)
		if dupRR.Code != http.StatusConflict {
			t.Fatalf("expected HTTP 409 on duplicate submit, got %d body=%s", dupRR.Code, dupRR.Body.String())
		}
		var dupResp struct {
			Code string     `json:"code"`
			Task TaskStatus `json:"task"`
		}
		if err := json.Unmarshal(dupRR.Body.Bytes(), &dupResp); err != nil {
			t.Fatalf("decode 409 response: %v", err)
		}
		if dupResp.Code != ErrCodeTaskRunning || dupResp.Task.ID != submitResp.TaskID {
			t.Fatalf("expected TASK_ALREADY_RUNNING with same task ID, got %+v", dupResp)
		}

		// 3. ListApps 返回 ActiveTask 供刷新页面接续轮询
		_, _, apps := svc.ListApps(context.Background())
		var foundActive bool
		for _, a := range apps {
			if a.ID == "chromium" && a.ActiveTask != nil && a.ActiveTask.ID == submitResp.TaskID {
				foundActive = true
			}
		}
		if !foundActive {
			t.Fatalf("expected ListApps to expose ActiveTask for running chromium install")
		}

		// 4. 放行任务并轮询 /api/appstore/jobs/{id} 直到 succeeded
		close(release)
		var finalTask TaskStatus
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			pReq := httptest.NewRequest(http.MethodGet, "/api/appstore/jobs/"+submitResp.TaskID, nil)
			pRR := httptest.NewRecorder()
			mux.ServeHTTP(pRR, pReq)
			if pRR.Code != http.StatusOK {
				t.Fatalf("poll job code=%d body=%s", pRR.Code, pRR.Body.String())
			}
			var pollResp struct {
				Task TaskStatus `json:"task"`
			}
			if err := json.Unmarshal(pRR.Body.Bytes(), &pollResp); err != nil {
				t.Fatalf("decode poll response: %v", err)
			}
			finalTask = pollResp.Task
			if finalTask.State != "running" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if finalTask.State != "succeeded" || finalTask.Progress != 100 || finalTask.FinishedAt == "" {
			t.Fatalf("expected succeeded task after polling, got %+v", finalTask)
		}

		// 5. 按 app ID 查询最新任务也返回相同完成状态
		appJobReq := httptest.NewRequest(http.MethodGet, "/api/appstore/apps/chromium/job", nil)
		appJobRR := httptest.NewRecorder()
		mux.ServeHTTP(appJobRR, appJobReq)
		if appJobRR.Code != http.StatusOK || !strings.Contains(appJobRR.Body.String(), `"succeeded"`) {
			t.Fatalf("expected /apps/chromium/job to return succeeded, code=%d body=%s", appJobRR.Code, appJobRR.Body.String())
		}
	})

	t.Run("InstallAsync_FailureReportedViaPolling", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.OSIDProbe = func() string { return "debian" }
		svc.HostProbe = func() HostFacts {
			return HostFacts{MemTotalMB: 2048, SwapTotalMB: 2048, DiskFreeMB: 10240}
		}
		svc.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			if strings.Contains(line, "apt-get install") {
				return []byte("E: Unable to locate package chromium"), errors.New("exit status 100")
			}
			return []byte("ok"), nil
		}

		task, err := svc.StartInstall(context.Background(), "chromium", InstallOptions{Actor: "admin", ClientIP: "127.0.0.1"})
		if err != nil || task.State != "running" {
			t.Fatalf("expected StartInstall running, got err=%v task=%+v", err, task)
		}
		var final TaskStatus
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			cur, ok := svc.GetTask(task.ID)
			if !ok {
				t.Fatalf("task disappeared")
			}
			final = cur
			if final.State != "running" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if final.State != "failed" || final.ErrorCode != "INSTALL_FAILED" || !strings.Contains(final.Message, "Unable to locate package chromium") {
			t.Fatalf("expected failed task with apt error detail, got %+v", final)
		}
		if _, busy := svc.GetActiveTaskForApp("chromium"); busy {
			t.Fatalf("expected active slot released after failure")
		}
	})

	t.Run("UninstallAsync_202_AndComplete", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		binPath := svc.targetPath("/usr/local/bin/openlist")
		_ = os.MkdirAll(filepath.Dir(binPath), 0o755)
		_ = os.WriteFile(binPath, []byte("bin"), 0o755)

		h := NewHandler(svc, nil)
		req := httptest.NewRequest(http.MethodPost, "/api/appstore/apps/openlist/uninstall", strings.NewReader(`{"keep_data":true}`))
		req.SetPathValue("id", "openlist")
		rr := httptest.NewRecorder()
		h.HandleUninstall(rr, req)
		if rr.Code != http.StatusAccepted {
			t.Fatalf("expected HTTP 202 for async uninstall, got %d body=%s", rr.Code, rr.Body.String())
		}
		var resp struct {
			TaskID string `json:"task_id"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		deadline := time.Now().Add(5 * time.Second)
		var final TaskStatus
		for time.Now().Before(deadline) {
			final, _ = svc.GetTask(resp.TaskID)
			if final.State != "running" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if final.State != "succeeded" || final.Kind != "uninstall" {
			t.Fatalf("expected uninstall succeeded, got %+v", final)
		}
	})
}

func TestChromiumDetectionConsistency(t *testing.T) {
	spec, ok := LookupApp("chromium")
	if !ok {
		t.Fatal("chromium spec missing")
	}

	// 1. aptQueryPatterns 必须只检查 chromium 主包，不能把 libnss3/libgbm1/fonts-noto-cjk 算作已安装
	if pats := aptQueryPatterns(spec); len(pats) != 1 || pats[0] != "chromium" {
		t.Fatalf("expected aptQueryPatterns(chromium) = [chromium], got %v", pats)
	}

	// 2. 复现 pro2028 现场：仅系统共享库 libnss3 已安装，无 chromium 主包也无可执行文件 -> 必须判定 Installed=false
	t.Run("OnlySharedLibInstalled_NotInstalled", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.SysRunner = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "dpkg-query" {
				return []byte("libnss3\tinstalled\n"), nil
			}
			return []byte(""), nil
		}
		view := svc.inspectApp(context.Background(), spec, HostFacts{})
		if view.Installed {
			t.Fatalf("expected Installed=false when only libnss3 is installed, got %+v", view)
		}
	})

	// 3. /usr/bin/chromium 存在但无执行权限 -> 必须判定未安装
	t.Run("NonExecutableFile_Skipped", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		bin := svc.targetPath("/usr/bin/chromium")
		if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, []byte("\x7fELF-not-exec"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := DetectChromiumBinaryInRoot(svc.RootDir); got != "" {
			t.Fatalf("expected non-executable file skipped, got %q", got)
		}
		if view := svc.inspectApp(context.Background(), spec, HostFacts{}); view.Installed {
			t.Fatalf("expected Installed=false for non-executable file")
		}
	})

	// 4. Snap 包装脚本或指向 /snap/ 的软链 -> 必须跳过
	t.Run("SnapWrapperAndSymlink_Skipped", func(t *testing.T) {
		root := t.TempDir()
		bin := filepath.Join(root, "usr/bin/chromium")
		if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec /snap/bin/chromium \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := DetectChromiumBinaryInRoot(root); got != "" {
			t.Fatalf("expected snap wrapper skipped, got %q", got)
		}

		_ = os.Remove(bin)
		snapTarget := filepath.Join(root, "snap/bin/chromium")
		if err := os.MkdirAll(filepath.Dir(snapTarget), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(snapTarget, []byte("\x7fELF-snap-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(snapTarget, bin); err != nil {
			t.Fatal(err)
		}
		if got := DetectChromiumBinaryInRoot(root); got != "" {
			t.Fatalf("expected symlink to /snap/ skipped, got %q", got)
		}
	})

	// 5. 原生 /usr/bin/chromium-browser 即使 dpkg-query 不含 chromium 也应与保活模块一致判定 Installed=true
	t.Run("AlternateCandidatePath_Installed", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.SysRunner = func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name == "dpkg-query" {
				return []byte("dpkg-query: no packages found matching chromium\n"), errors.New("exit 1")
			}
			return []byte(""), nil
		}
		alt := svc.targetPath("/usr/bin/chromium-browser")
		if err := os.MkdirAll(filepath.Dir(alt), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(alt, []byte("\x7fELF-native-browser"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := DetectChromiumBinaryInRoot(svc.RootDir); got != alt {
			t.Fatalf("expected %q, got %q", alt, got)
		}
		if view := svc.inspectApp(context.Background(), spec, HostFacts{}); !view.Installed {
			t.Fatalf("expected Installed=true for native /usr/bin/chromium-browser")
		}
	})

	// 6. LookPath 回退应跳过 Snap 包装脚本并选中可用的原生浏览器
	t.Run("LookPathFallback_SkipSnapAndPickNative", func(t *testing.T) {
		tmp := t.TempDir()
		snapBin := filepath.Join(tmp, "chromium-snap")
		nativeChrome := filepath.Join(tmp, "google-chrome")
		if err := os.WriteFile(snapBin, []byte("#!/bin/sh\nsnap run chromium\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nativeChrome, []byte("\x7fELF-native-chrome"), 0o755); err != nil {
			t.Fatal(err)
		}
		// 若宿主机本身装有 /usr/bin/chromium 等候选路径，只直接验证 isValidNativeChromiumBinary 与 LookPath 分支
		if isValidNativeChromiumBinary(snapBin, "") {
			t.Fatalf("expected snap wrapper rejected by isValidNativeChromiumBinary")
		}
		if !isValidNativeChromiumBinary(nativeChrome, "") {
			t.Fatalf("expected native chrome accepted by isValidNativeChromiumBinary")
		}
		if DetectChromiumBinary() == "" {
			got := detectChromiumBinaryWithLookPath("", func(name string) (string, error) {
				switch name {
				case "chromium":
					return snapBin, nil
				case "google-chrome":
					return nativeChrome, nil
				default:
					return "", exec.ErrNotFound
				}
			})
			if got != nativeChrome {
				t.Fatalf("expected LookPath fallback to pick %q, got %q", nativeChrome, got)
			}
		}
	})

	// 7. 卸载残留复核只看 chromium 主包，不会因 libnss3 仍在而被误报 UNINSTALL_FAILED
	t.Run("UninstallVerification_IgnoresSharedLib", func(t *testing.T) {
		st, aud := newTestStoreAndAudit(t)
		svc := NewService(st, aud, nil)
		svc.RootDir = t.TempDir()
		svc.SysRunner = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "dpkg-query" {
				for _, a := range args {
					if a == "libnss3" {
						return []byte("libnss3\tinstalled\n"), nil
					}
				}
				return []byte("dpkg-query: no packages found matching chromium\n"), errors.New("exit 1")
			}
			return []byte("ok"), nil
		}
		if err := svc.UninstallApp(context.Background(), "chromium", false, "admin", "127.0.0.1"); err != nil {
			t.Fatalf("expected chromium uninstall to succeed when only libnss3 remains, got %v", err)
		}
	})
}
