package drive

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/sites"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeFakeBin(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}
	return p
}

func TestRenderTeldriveTOMLAndValidate(t *testing.T) {
	cfg := DefaultTeldriveConfigForHost(appstore.HostFacts{MemTotalMB: 980})
	cfg.DBURL = "postgres://user:p@ss@db.example.com:6543/postgres?sslmode=require"
	cfg.SigningKey = strings.Repeat("a", 64)
	cfg.DataKey = strings.Repeat("b", 64)
	cfg.AllowedUsers = []string{}

	out, err := RenderTeldriveTOML(cfg)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if err := ValidateTeldriveTOML(out); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if !strings.Contains(out, "allowed-users = []") {
		t.Fatalf("expected empty allowed-users = [], got:\n%s", out)
	}
	if !strings.Contains(out, "app-id = 2496") || !strings.Contains(out, DefaultTGAppHash) {
		t.Fatalf("expected official default TG credentials")
	}
	for _, bad := range []string{"[db]", "[jwt]", "[tg]", "[server]", "session.db"} {
		if strings.Contains(out, bad) {
			t.Fatalf("must not contain deprecated 1.x token %q", bad)
		}
	}

	// 测试 allowed-users 清洗前导 @ 与空白
	cfg.AllowedUsers = []string{" @Alice , bob\n@@charlie "}
	out2, err := RenderTeldriveTOML(cfg)
	if err != nil {
		t.Fatalf("render2 failed: %v", err)
	}
	if !strings.Contains(out2, `allowed-users = ["Alice", "bob", "charlie"]`) {
		t.Fatalf("unexpected allowed-users formatting:\n%s", out2)
	}

	// 校验拦截 1.x 废弃段
	if err := ValidateTeldriveTOML("[db]\nurl = \"x\"\n"); err == nil {
		t.Fatal("expected deprecated [db] to be rejected")
	}
}

func TestTeldriveSavePreservesKeysAndPerm(t *testing.T) {
	dir := t.TempDir()
	st := newTestStore(t)
	tdBin := makeFakeBin(t, dir, "teldrive")
	tdConf := filepath.Join(dir, "etc-teldrive", "config.toml")
	tdUnit := filepath.Join(dir, "teldrive.service")

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.TeldriveBin = tdBin
	mgr.TeldriveConfigPath = tdConf
	mgr.TeldriveUnitPath = tdUnit
	mgr.HostProbe = func() appstore.HostFacts { return appstore.HostFacts{MemTotalMB: 1024} }
	var unitActions []string
	mgr.ReloadUnitFn = func(ctx context.Context, unit, action string) error {
		unitActions = append(unitActions, unit+":"+action)
		return nil
	}
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
	}

	ctx := context.Background()
	view1, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{
		DBMode: DBModeExternal,
		DBURL:  "postgres://u:secretpass@127.0.0.1:5432/teldrive?sslmode=disable",
		Actor:  "admin",
	})
	if err != nil {
		t.Fatalf("first save failed: %v", err)
	}
	if !view1.HasSigningKey || !view1.HasDataKey {
		t.Fatal("expected generated signing-key and data-key")
	}
	if strings.Contains(view1.MaskedDBURL, "secretpass") {
		t.Fatalf("expected DB password to be masked, got %s", view1.MaskedDBURL)
	}
	if info, err := os.Stat(tdConf); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perm on config.toml, got err=%v perm=%v", err, info.Mode().Perm())
	}
	unitBytes, err := os.ReadFile(tdUnit)
	if err != nil {
		t.Fatalf("read unit: %v", err)
	}
	if !strings.Contains(string(unitBytes), "run --config "+tdConf) || !strings.Contains(string(unitBytes), "OOMScoreAdjust=-200") {
		t.Fatalf("unexpected teldrive.service:\n%s", string(unitBytes))
	}

	sec1, _ := mgr.RevealTeldriveSecrets(ctx, "admin", "127.0.0.1")
	if len(sec1["signing_key"]) < 32 || sec1["data_key"] == "" {
		t.Fatalf("invalid generated secrets: %v", sec1)
	}

	// 二次保存不填 DBURL 且不勾选轮换：必须保留原 signing-key / data-key / DBURL
	if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{
		DBSchema:     "teldrive",
		AllowedUsers: []string{"@owner"},
		Actor:        "admin",
	}); err != nil {
		t.Fatalf("second save failed: %v", err)
	}
	sec2, _ := mgr.RevealTeldriveSecrets(ctx, "admin", "127.0.0.1")
	if sec2["signing_key"] != sec1["signing_key"] || sec2["data_key"] != sec1["data_key"] || sec2["db_url"] != sec1["db_url"] {
		t.Fatalf("expected keys and db_url to be preserved across saves")
	}

	// 未勾选二次确认时拒绝轮换
	if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{RotateKeys: true, ConfirmRotateKeys: false}); err == nil {
		t.Fatal("expected unconfirmed rotate to fail")
	}
	// 确认轮换后生成新密钥
	if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{RotateKeys: true, ConfirmRotateKeys: true}); err != nil {
		t.Fatalf("confirmed rotate failed: %v", err)
	}
	sec3, _ := mgr.RevealTeldriveSecrets(ctx, "admin", "127.0.0.1")
	if sec3["signing_key"] == sec1["signing_key"] || sec3["data_key"] == sec1["data_key"] {
		t.Fatal("expected new keys after confirmed rotate")
	}
	if len(unitActions) == 0 {
		t.Fatal("expected restart action on teldrive.service")
	}
}

func TestBindTeldriveDomainReusesSitesManager(t *testing.T) {
	dir := t.TempDir()
	st := newTestStore(t)
	ctx := context.Background()

	// 预置一张证书记录
	certFile := filepath.Join(dir, "td.example.com.fullchain.pem")
	keyFile := filepath.Join(dir, "td.example.com.key.pem")
	_ = os.WriteFile(certFile, []byte("cert"), 0o644)
	_ = os.WriteFile(keyFile, []byte("key"), 0o600)
	if _, err := st.UpsertCertificate(ctx, store.CertificateRecord{
		Domain:     "td.example.com",
		RootDomain: "example.com",
		Method:     "webroot",
		KeyType:    "ec-256",
		CertPath:   certFile,
		KeyPath:    keyFile,
		Status:     "valid",
	}); err != nil {
		t.Fatalf("seed cert: %v", err)
	}

	xrayPath := filepath.Join(dir, "xray.json")
	_ = os.WriteFile(xrayPath, []byte(`{"inbounds":[]}`), 0o600)

	siteMgr := sites.NewManager(st, audit.New(st))
	siteMgr.WebRootBase = filepath.Join(dir, "www")
	siteMgr.CaddyfilePath = filepath.Join(dir, "Caddyfile")
	siteMgr.XrayConfigPath = xrayPath
	siteMgr.ValidateFn = func(tmpPath string) error { return nil }
	siteMgr.ReloadFn = func() error { return nil }

	mgr := NewManager(st, audit.New(st), nil, siteMgr)
	site, hint, err := mgr.BindTeldriveDomain(ctx, "td.example.com", "td.example.com", "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("bind domain failed: %v", err)
	}
	if site.ProxyTemplate != sites.ProxyTemplateTeldrive || site.ProxyFlushInterval != "-1" {
		t.Fatalf("unexpected site record: %+v", site)
	}
	if hint == "" {
		t.Fatal("expected gentle xray hint when xray has no inbounds")
	}
	cf, _ := os.ReadFile(siteMgr.CaddyfilePath)
	if !strings.Contains(string(cf), "flush_interval -1") || !strings.Contains(string(cf), "127.0.0.1:8080") {
		t.Fatalf("unexpected Caddyfile:\n%s", string(cf))
	}
	// Xray 配置绝对不能被自动改写
	xrayAfter, _ := os.ReadFile(xrayPath)
	if string(xrayAfter) != `{"inbounds":[]}` {
		t.Fatalf("xray config must not be modified: %s", string(xrayAfter))
	}
}

func TestRecommendRclonePresetAndSave(t *testing.T) {
	low, chunk, conc, cOpts, kOpts, _ := RecommendRclonePreset(appstore.HostFacts{MemTotalMB: 990})
	if !low || chunk != "64Mi" || conc != 1 || len(cOpts) != 2 || len(kOpts) != 2 {
		t.Fatalf("unexpected 1C1G preset: low=%v chunk=%s conc=%d cOpts=%v kOpts=%v", low, chunk, conc, cOpts, kOpts)
	}
	low2, chunk2, conc2, cOpts2, _, _ := RecommendRclonePreset(appstore.HostFacts{MemTotalMB: 4096})
	if low2 || chunk2 != "128Mi" || conc2 != 2 || len(cOpts2) < 5 {
		t.Fatalf("unexpected 4GB preset: low=%v chunk=%s conc=%d cOpts=%v", low2, chunk2, conc2, cOpts2)
	}

	if _, err := ValidateChunkSize("100Mi"); err == nil {
		t.Fatal("expected non-16Mi-aligned chunk_size to fail")
	}
	if _, err := ValidateChunkSize("32Mi"); err == nil {
		t.Fatal("expected <64Mi chunk_size to fail")
	}
	if _, err := ValidateChunkSize("128Mi"); err != nil {
		t.Fatalf("expected 128Mi valid: %v", err)
	}

	dir := t.TempDir()
	st := newTestStore(t)
	rcBin := makeFakeBin(t, dir, "rclone")
	rcConf := filepath.Join(dir, "etc-rclone", "rclone.conf")

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.RcloneBin = rcBin
	mgr.RcloneConfigPath = rcConf
	mgr.HostProbe = func() appstore.HostFacts { return appstore.HostFacts{MemTotalMB: 1024} }
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("          -1 2026-12-20 10:00:00        -1 Movies\n"), nil
	}

	ctx := context.Background()
	v1, err := mgr.SaveRclone(ctx, SaveRcloneRequest{
		APIHost:           "http://127.0.0.1:8080",
		APIKey:            "td_secret_api_key_12345",
		ChunkSize:         "64Mi",
		UploadConcurrency: 1,
		Actor:             "admin",
	})
	if err != nil {
		t.Fatalf("save rclone failed: %v", err)
	}
	if !v1.HasAPIKey || strings.Contains(v1.MaskedAPIKey, "secret_api_key") {
		t.Fatalf("expected masked api_key, got %s", v1.MaskedAPIKey)
	}
	raw, _ := os.ReadFile(rcConf)
	if !strings.Contains(string(raw), "api_key = td_secret_api_key_12345") || strings.Contains(string(raw), "access_token") {
		t.Fatalf("unexpected rclone.conf:\n%s", string(raw))
	}
	if info, err := os.Stat(rcConf); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on rclone.conf, got err=%v perm=%v", err, info.Mode().Perm())
	}

	// api_key 留空保留原密钥
	if _, err := mgr.SaveRclone(ctx, SaveRcloneRequest{ChunkSize: "128Mi", UploadConcurrency: 2}); err != nil {
		t.Fatalf("second save rclone failed: %v", err)
	}
	raw2, _ := os.ReadFile(rcConf)
	if !strings.Contains(string(raw2), "api_key = td_secret_api_key_12345") || !strings.Contains(string(raw2), "chunk_size = 128Mi") {
		t.Fatalf("expected api_key preserved:\n%s", string(raw2))
	}

	// 连通性测试
	res := mgr.TestRclone(ctx)
	if !res.OK || len(res.Dirs) != 1 || res.Dirs[0] != "Movies" {
		t.Fatalf("unexpected rclone test result: %+v", res)
	}
	// 错误诊断
	diag := TranslateRcloneError(errors.New("exit 1"), "401 Unauthorized invalid api key")
	if !strings.Contains(diag, "401") || !strings.Contains(diag, "api_key") {
		t.Fatalf("unexpected error translation: %s", diag)
	}
}

func TestWebDAVBridgeLowMemAndCredIsolation(t *testing.T) {
	if _, err := ValidateLoopbackAddr("0.0.0.0:5245"); err == nil {
		t.Fatal("expected non-loopback addr to be rejected")
	}
	if _, err := ValidateLoopbackAddr("127.0.0.1:5245"); err != nil {
		t.Fatalf("expected loopback valid: %v", err)
	}
	if _, err := RenderWebDAVEnv("openlist_dav", "bad$pass'quote"); err == nil {
		t.Fatal("expected unsafe systemd env chars to be rejected")
	}

	// 校验自动密码仅含字母与数字
	pw, err := randomAlphanumeric(32)
	if err != nil {
		t.Fatalf("randomAlphanumeric: %v", err)
	}
	for _, r := range pw {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			t.Fatalf("non-alphanumeric char %q in generated password %q", r, pw)
		}
	}

	dir := t.TempDir()
	st := newTestStore(t)
	rcBin := makeFakeBin(t, dir, "rclone")
	rcConf := filepath.Join(dir, "rclone.conf")
	_ = os.WriteFile(rcConf, []byte("[teldrive]\ntype = teldrive\napi_key = abc\n"), 0o600)
	envPath := filepath.Join(dir, "webdav.env")
	unitPath := filepath.Join(dir, "rclone-webdav.service")

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.RcloneBin = rcBin
	mgr.RcloneConfigPath = rcConf
	mgr.WebDAVEnvPath = envPath
	mgr.WebDAVUnitPath = unitPath
	mgr.ReloadUnitFn = func(ctx context.Context, unit, action string) error { return nil }
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("LoadState=loaded\nActiveState=active\nSubState=running\n"), nil
	}

	ctx := context.Background()
	view, err := mgr.SaveWebDAV(ctx, SaveWebDAVRequest{
		Addr:     "127.0.0.1:5245",
		Username: "openlist_dav",
		Password: pw,
		Actor:    "admin",
	})
	if err != nil {
		t.Fatalf("save webdav failed: %v", err)
	}
	if view.BufferSize != "16M" || view.OOMScore != -200 {
		t.Fatalf("unexpected webdav view: %+v", view)
	}

	info, err := os.Stat(envPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on webdav.env, got err=%v perm=%v", err, info.Mode().Perm())
	}
	envBytes, _ := os.ReadFile(envPath)
	if !strings.Contains(string(envBytes), "WEBDAV_USER=openlist_dav") || !strings.Contains(string(envBytes), "WEBDAV_PASS="+pw) {
		t.Fatalf("unexpected webdav.env:\n%s", string(envBytes))
	}

	unitBytes, _ := os.ReadFile(unitPath)
	unitStr := string(unitBytes)
	if strings.Contains(unitStr, pw) {
		t.Fatal("password must NOT be embedded directly in systemd unit file")
	}
	if !strings.Contains(unitStr, "EnvironmentFile="+envPath) ||
		!strings.Contains(unitStr, "--buffer-size 16M") ||
		strings.Contains(unitStr, "--vfs-cache-mode full") ||
		!strings.Contains(unitStr, "OOMScoreAdjust=-200") {
		t.Fatalf("unexpected rclone-webdav.service:\n%s", unitStr)
	}
}

func TestTranslatePGErrorAndInitLocalPG(t *testing.T) {
	if _, err := ValidatePostgresDSN("mysql://127.0.0.1:3306/db"); err == nil {
		t.Fatal("expected non-postgres DSN rejected")
	}
	if !strings.Contains(TranslatePGError(errors.New("FATAL: password authentication failed for user")), "密码错误") {
		t.Fatal("expected chinese password hint")
	}
	if !strings.Contains(TranslatePGError(errors.New("tls: handshake failure")), "sslmode") {
		t.Fatal("expected chinese sslmode hint")
	}

	dir := t.TempDir()
	st := newTestStore(t)
	pgBin := makeFakeBin(t, dir, "psql")
	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.PGLocalBin = pgBin
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("LoadState=loaded\nActiveState=active\nSubState=running\n"), nil
	}
	var gotSQL string
	mgr.SQLRunner = func(ctx context.Context, sqlText string) ([]byte, error) {
		gotSQL = sqlText
		return []byte("CREATE ROLE\n"), nil
	}
	mgr.DBTestFn = func(ctx context.Context, dsn, schema string) DBTestResult {
		return DBTestResult{OK: true, Schema: schema, SchemaExists: true, CanCreate: true, Message: "连接成功"}
	}

	dsn, res, err := mgr.InitLocalPG(context.Background(), "teldrive", "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("init local pg failed: %v", err)
	}
	if !res.OK || !strings.HasPrefix(dsn, "postgres://teldrive:") {
		t.Fatalf("unexpected init result: dsn=%s res=%+v", dsn, res)
	}
	if !strings.Contains(gotSQL, "CREATE SCHEMA IF NOT EXISTS \"teldrive\"") {
		t.Fatalf("unexpected sql:\n%s", gotSQL)
	}
}
