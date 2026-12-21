package drive

import (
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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/verify"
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
	validDK, err := GenerateTeldriveDataKey()
	if err != nil {
		t.Fatalf("generate data-key failed: %v", err)
	}
	cfg.DataKey = validDK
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
	tdHome := filepath.Join(dir, "var-lib-teldrive")
	tdUnit := filepath.Join(dir, "teldrive.service")

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.TeldriveBin = tdBin
	mgr.TeldriveConfigPath = tdConf
	mgr.TeldriveHomeDir = tdHome
	mgr.TeldriveUnitPath = tdUnit
	mgr.HostProbe = func() appstore.HostFacts { return appstore.HostFacts{MemTotalMB: 1024} }
	var unitActions []string
	var sysCmds []string
	mgr.ReloadUnitFn = func(ctx context.Context, unit, action string) error {
		unitActions = append(unitActions, unit+":"+action)
		return nil
	}
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		sysCmds = append(sysCmds, name+" "+strings.Join(args, " "))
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
	unitStr := string(unitBytes)
	for _, want := range []string{
		"run --config " + tdConf,
		"OOMScoreAdjust=-200",
		"ConditionPathExists=" + tdConf,
		`Environment="HOME=` + tdHome + `"`,
		`Environment="XDG_CACHE_HOME=` + filepath.Join(tdHome, ".cache") + `"`,
		"WorkingDirectory=" + tdHome,
	} {
		if !strings.Contains(unitStr, want) {
			t.Fatalf("teldrive.service missing %q:\n%s", want, unitStr)
		}
	}
	if _, err := os.Stat(filepath.Join(tdHome, ".cache")); err != nil {
		t.Fatalf("expected teldrive cache dir created: %v", err)
	}

	sec1, _ := mgr.RevealTeldriveSecrets(ctx, "admin", "127.0.0.1")
	if len(sec1["signing_key"]) < 32 {
		t.Fatalf("invalid generated signing_key: %v", sec1)
	}
	if _, err := ValidateTeldriveDataKey(sec1["data_key"]); err != nil || len(sec1["data_key"]) != 44 {
		t.Fatalf("expected generated data_key to be valid 44-char base64 (32 bytes), got %q err=%v", sec1["data_key"], err)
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

	// 自定义导入 signing-key 过短时必须拦截
	if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{SigningKey: "too-short-key"}); err == nil {
		t.Fatal("expected short custom signing-key to be rejected")
	}
	// 自定义导入非法 data-key（非 Base64 或解码后非 32 字节）必须拦截
	for _, badDK := range []string{
		"not-base64!!!",
		"custom_imported_data_key_xyz987654321",
		strings.Repeat("b", 64),
		base64.StdEncoding.EncodeToString([]byte("only-16-bytes-12")),
	} {
		if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{DataKey: badDK}); err == nil {
			t.Fatalf("expected invalid custom data-key %q to be rejected", badDK)
		}
	}
	// 自定义导入合法 signing-key 与 32 字节 Base64 data-key（带前后空白验证 trim）写入 config.toml，随后留空保存须保留
	customSK := "custom_imported_signing_key_0123456789abcdef"
	customDK := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{SigningKey: customSK, DataKey: "  " + customDK + "\n", Actor: "admin"}); err != nil {
		t.Fatalf("custom key save failed: %v", err)
	}
	secCustom, _ := mgr.RevealTeldriveSecrets(ctx, "admin", "127.0.0.1")
	if secCustom["signing_key"] != customSK || secCustom["data_key"] != customDK {
		t.Fatalf("expected custom keys persisted, got %+v", secCustom)
	}
	// 模拟老机器旧版 teldrive.service（缺少 HOME/XDG_CACHE_HOME/ConditionPathExists）：再次保存须重写并 daemon-reload
	if err := os.WriteFile(tdUnit, []byte("[Unit]\nDescription=old\n[Service]\nExecStart=old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sysCmds = nil
	if _, err := mgr.SaveTeldrive(ctx, SaveTeldriveRequest{SigningKey: "", DataKey: "", AllowedUsers: []string{"@owner"}, Actor: "admin"}); err != nil {
		t.Fatalf("blank key save failed: %v", err)
	}
	reloaded := false
	for _, cmd := range sysCmds {
		if cmd == "systemctl daemon-reload" {
			reloaded = true
			break
		}
	}
	if !reloaded {
		t.Fatalf("expected systemctl daemon-reload after rewriting legacy teldrive.service, cmds=%v", sysCmds)
	}
	repairedUnit, _ := os.ReadFile(tdUnit)
	if !strings.Contains(string(repairedUnit), `Environment="HOME=`+tdHome+`"`) || !strings.Contains(string(repairedUnit), "ConditionPathExists="+tdConf) {
		t.Fatalf("expected legacy teldrive.service to be rewritten:\n%s", string(repairedUnit))
	}
	secKeep, _ := mgr.RevealTeldriveSecrets(ctx, "admin", "127.0.0.1")
	if secKeep["signing_key"] != customSK || secKeep["data_key"] != customDK {
		t.Fatalf("expected blank save to preserve custom keys, got %+v", secKeep)
	}
	tomlBytes, _ := os.ReadFile(tdConf)
	if !strings.Contains(string(tomlBytes), `signing-key = "`+customSK+`"`) || !strings.Contains(string(tomlBytes), `data-key = "`+customDK+`"`) {
		t.Fatalf("expected custom keys written to config.toml:\n%s", string(tomlBytes))
	}
	if len(unitActions) == 0 {
		t.Fatal("expected restart action on teldrive.service")
	}
}

func TestTeldriveDataKeyAndUnitTemplate(t *testing.T) {
	// 自动生成：固定 44 位标准 Base64，解码严格 32 字节
	genKey, err := GenerateTeldriveDataKey()
	if err != nil {
		t.Fatalf("GenerateTeldriveDataKey failed: %v", err)
	}
	if len(genKey) != 44 {
		t.Fatalf("expected generated data-key len 44, got %d (%q)", len(genKey), genKey)
	}
	decoded, err := base64.StdEncoding.DecodeString(genKey)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("expected generated data-key to decode to 32 bytes, got len=%d err=%v", len(decoded), err)
	}

	// 合法放行（含前后空白自动 trim）
	got, err := ValidateTeldriveDataKey("  " + genKey + " \n")
	if err != nil || got != genKey {
		t.Fatalf("expected valid key accepted and trimmed, got=%q err=%v", got, err)
	}

	// 非法拦截：空串、非 Base64、URL-safe Base64、长度不足、长度过长、旧版 hex 64 位、含内部空格
	invalidKeys := []string{
		"",
		"   ",
		"not!valid!base64$$$",
		base64.StdEncoding.EncodeToString([]byte("short")),
		base64.StdEncoding.EncodeToString(make([]byte, 31)),
		base64.StdEncoding.EncodeToString(make([]byte, 33)),
		strings.Repeat("a", 64),
		genKey[:10] + " " + genKey[10:],
		base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
	}
	for _, k := range invalidKeys {
		if _, err := ValidateTeldriveDataKey(k); err == nil {
			t.Errorf("expected invalid data-key %q to be rejected", k)
		}
	}

	// teldrive.service 生产模板包含 HOME、XDG_CACHE_HOME、ConditionPathExists
	unitText, err := RenderTeldriveUnit(DefaultTeldriveBin, DefaultTeldriveConfig, DefaultTeldriveHomeDir)
	if err != nil {
		t.Fatalf("RenderTeldriveUnit failed: %v", err)
	}
	for _, want := range []string{
		"ConditionPathExists=/etc/teldrive/config.toml",
		"WorkingDirectory=/var/lib/teldrive",
		`Environment="HOME=/var/lib/teldrive"`,
		`Environment="XDG_CACHE_HOME=/var/lib/teldrive/.cache"`,
		"ExecStart=/usr/local/bin/teldrive run --config /etc/teldrive/config.toml",
	} {
		if !strings.Contains(unitText, want) {
			t.Fatalf("teldrive.service template missing %q:\n%s", want, unitText)
		}
	}

	// rclone-webdav.service 生产模板包含 After=teldrive.service、HOME、XDG_CACHE_HOME、ConditionPathExists 与 --htpasswd（无 --pass）
	wdUnit, err := RenderWebDAVUnit(DefaultRcloneBin, DefaultRcloneConfig, DefaultWebDAVEnvPath, DefaultWebDAVHtpasswd, DefaultWebDAVAddr)
	if err != nil {
		t.Fatalf("RenderWebDAVUnit failed: %v", err)
	}
	for _, want := range []string{
		"After=network-online.target teldrive.service",
		"ConditionPathExists=/etc/rclone/rclone.conf",
		"WorkingDirectory=/var/lib/rclone",
		`Environment="HOME=/var/lib/rclone"`,
		`Environment="XDG_CACHE_HOME=/var/lib/rclone/.cache"`,
		"EnvironmentFile=-/etc/rclone/webdav.env",
		"--htpasswd /etc/rclone/webdav.htpasswd",
	} {
		if !strings.Contains(wdUnit, want) {
			t.Fatalf("rclone-webdav.service template missing %q:\n%s", want, wdUnit)
		}
	}
	if strings.Contains(wdUnit, "--pass") {
		t.Fatalf("rclone-webdav.service must NOT expose --pass in ExecStart:\n%s", wdUnit)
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
	htpasswdPath := filepath.Join(dir, "webdav.htpasswd")
	unitPath := filepath.Join(dir, "rclone-webdav.service")

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.RcloneBin = rcBin
	mgr.RcloneConfigPath = rcConf
	mgr.RcloneHomeDir = filepath.Join(dir, "var-lib-rclone")
	mgr.WebDAVEnvPath = envPath
	mgr.WebDAVHtpasswdPath = htpasswdPath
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
	if !strings.Contains(string(envBytes), "RCLONE_USER=openlist_dav") || !strings.Contains(string(envBytes), "RCLONE_PASS="+pw) {
		t.Fatalf("unexpected webdav.env:\n%s", string(envBytes))
	}

	htInfo, err := os.Stat(htpasswdPath)
	if err != nil || htInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on webdav.htpasswd, got err=%v perm=%v", err, htInfo.Mode().Perm())
	}
	htBytes, _ := os.ReadFile(htpasswdPath)
	htUser, htHash, ok := strings.Cut(strings.TrimSpace(string(htBytes)), ":")
	if !ok || htUser != "openlist_dav" || !strings.HasPrefix(htHash, "$2a$") {
		t.Fatalf("unexpected webdav.htpasswd:\n%s", string(htBytes))
	}
	if strings.Contains(string(htBytes), pw) {
		t.Fatal("plaintext password must NOT appear in htpasswd file")
	}

	unitBytes, _ := os.ReadFile(unitPath)
	unitStr := string(unitBytes)
	if strings.Contains(unitStr, pw) || strings.Contains(unitStr, "--pass") {
		t.Fatalf("password or --pass must NOT appear in systemd unit file:\n%s", unitStr)
	}
	if !strings.Contains(unitStr, "After=network-online.target teldrive.service") ||
		!strings.Contains(unitStr, "EnvironmentFile=-"+envPath) ||
		!strings.Contains(unitStr, "--htpasswd "+htpasswdPath) ||
		!strings.Contains(unitStr, "--buffer-size 16M") ||
		strings.Contains(unitStr, "--vfs-cache-mode full") ||
		!strings.Contains(unitStr, "OOMScoreAdjust=-200") ||
		!strings.Contains(unitStr, "ConditionPathExists="+rcConf) ||
		!strings.Contains(unitStr, `Environment="HOME=`+mgr.RcloneHomeDir+`"`) ||
		!strings.Contains(unitStr, `Environment="XDG_CACHE_HOME=`+filepath.Join(mgr.RcloneHomeDir, ".cache")+`"`) {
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

func TestOpenListLockConfigAndBinFallback(t *testing.T) {
	dir := t.TempDir()
	st := newTestStore(t)
	olBin := makeFakeBin(t, dir, "openlist")
	olConf := filepath.Join(dir, "data", "config.json")
	_ = os.MkdirAll(filepath.Dir(olConf), 0o755)
	initial := `{"jwt_secret":"keep-me-secret","site_title":"MyPan","scheme":{"address":"0.0.0.0","http_port":5244,"https_port":443,"force_https":true},"temp_dir":"data/temp"}`
	if err := os.WriteFile(olConf, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.OpenListBin = olBin
	mgr.OpenListConfigPath = olConf
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("LoadState=loaded\nActiveState=active\nSubState=running\n"), nil
	}
	var restarted string
	mgr.ReloadUnitFn = func(ctx context.Context, unit, action string) error {
		restarted = unit + ":" + action
		return nil
	}

	view, err := mgr.LockOpenListConfig(context.Background(), "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("lock config failed: %v", err)
	}
	if !view.LockedLocal || view.ListenAddress != "127.0.0.1:5244" || view.ConfigPerm != "0600" {
		t.Fatalf("unexpected openlist view: %+v", view)
	}
	if restarted != "openlist.service:restart" {
		t.Fatalf("expected restart, got %q", restarted)
	}

	raw, _ := os.ReadFile(olConf)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal locked config: %v", err)
	}
	if doc["jwt_secret"] != "keep-me-secret" || doc["site_title"] != "MyPan" || doc["temp_dir"] != "data/temp" {
		t.Fatalf("existing keys were lost: %v", doc)
	}
	scheme := doc["scheme"].(map[string]any)
	if scheme["address"] != "127.0.0.1" || int(scheme["http_port"].(float64)) != 5244 || int(scheme["https_port"].(float64)) != -1 || scheme["force_https"] != false {
		t.Fatalf("scheme not locked properly: %v", scheme)
	}
}

func TestOpenListBindDomainAndMountWebDAVAPI(t *testing.T) {
	dir := t.TempDir()
	st := newTestStore(t)
	ctx := context.Background()

	// 准备站点证书与模拟 OpenList v4 HTTP API
	certFile := filepath.Join(dir, "pan.example.com.fullchain.pem")
	keyFile := filepath.Join(dir, "pan.example.com.key.pem")
	_ = os.WriteFile(certFile, []byte("cert"), 0o644)
	_ = os.WriteFile(keyFile, []byte("key"), 0o600)
	_, _ = st.UpsertCertificate(ctx, store.CertificateRecord{
		Domain: "pan.example.com", RootDomain: "example.com", Method: "webroot", KeyType: "ec-256",
		CertPath: certFile, KeyPath: keyFile, Status: "valid",
	})
	siteMgr := sites.NewManager(st, audit.New(st))
	siteMgr.WebRootBase = filepath.Join(dir, "www")
	siteMgr.CaddyfilePath = filepath.Join(dir, "Caddyfile")
	siteMgr.XrayConfigPath = filepath.Join(dir, "xray.json")
	siteMgr.ValidateFn = func(tmpPath string) error { return nil }
	siteMgr.ReloadFn = func() error { return nil }

	var gotCreate map[string]any
	var gotUpdate map[string]any
	var gotSettings []map[string]string
	var existing bool
	var apiErrMode bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["username"] != "oladmin" || body["password"] != "TopSecret99!" {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 401, "message": "password is incorrect"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "message": "success", "data": map[string]any{"token": "jwt-ol-token-123"}})
		case "/api/admin/storage/list":
			if r.Header.Get("Authorization") != "jwt-ol-token-123" {
				t.Errorf("expected raw JWT Authorization header, got %q", r.Header.Get("Authorization"))
			}
			content := []map[string]any{}
			if existing {
				content = append(content, map[string]any{"id": 7, "mount_path": "/Teldrive", "driver": "WebDav"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"content": content}})
		case "/api/admin/storage/create":
			if r.Header.Get("Authorization") != "jwt-ol-token-123" {
				t.Errorf("missing raw JWT token on create")
			}
			_ = json.NewDecoder(r.Body).Decode(&gotCreate)
			existing = true
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "message": "success"})
		case "/api/admin/storage/update":
			_ = json.NewDecoder(r.Body).Decode(&gotUpdate)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "message": "success"})
		case "/api/admin/setting/save":
			if apiErrMode {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 500, "message": "db locked"})
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&gotSettings)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "message": "success"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := NewManager(st, audit.New(st), nil, siteMgr)
	mgr.OpenListAPIURL = srv.URL
	mgr.OpenListConfigPath = filepath.Join(dir, "openlist", "config.json")
	mgr.Aria2ConfigPath = filepath.Join(dir, "aria2.conf")
	mgr.Aria2SessionPath = filepath.Join(dir, "aria2.session")
	mgr.DiskFreeFn = func(path string) (uint64, uint64, error) {
		return 10 * 1024 * 1024 * 1024, 20 * 1024 * 1024 * 1024, nil
	}

	site, _, err := mgr.BindOpenListDomain(ctx, "pan.example.com", "pan.example.com", "admin", "127.0.0.1")
	if err != nil || site.ProxyTemplate != sites.ProxyTemplateOpenList {
		t.Fatalf("bind openlist domain failed: site=%+v err=%v", site, err)
	}

	// 1. 首次创建挂载（默认 web_proxy=true, webdav_policy=native_proxy, addition 为 JSON 字符串）
	res, err := mgr.MountOpenListWebDAV(ctx, MountWebDAVRequest{
		AdminUsername: "oladmin",
		AdminPassword: "TopSecret99!",
		MountPath:     "/Teldrive",
		Address:       "http://127.0.0.1:5245",
		Username:      "openlist_dav",
		Password:      "DavPass123456",
		Actor:         "admin",
	})
	if err != nil || res.Action != "created" || !res.WebProxy || res.WebDAVPolicy != "native_proxy" {
		t.Fatalf("unexpected mount result: res=%+v err=%v", res, err)
	}
	if gotCreate["web_proxy"] != true || gotCreate["webdav_policy"] != "native_proxy" || gotCreate["driver"] != "WebDav" {
		t.Fatalf("unexpected create payload: %v", gotCreate)
	}
	addStr, ok := gotCreate["addition"].(string)
	if !ok {
		t.Fatalf("addition must be JSON-encoded string, got %T", gotCreate["addition"])
	}
	var addMap map[string]any
	if err := json.Unmarshal([]byte(addStr), &addMap); err != nil {
		t.Fatalf("addition invalid json: %v", err)
	}
	if len(addMap) != 6 {
		t.Fatalf("expected exactly 6 standard WebDav addition fields, got %d: %v", len(addMap), addMap)
	}
	if addMap["vendor"] != "other" || addMap["address"] != "http://127.0.0.1:5245" || addMap["root_folder_path"] != "/" {
		t.Fatalf("unexpected addition map: %v", addMap)
	}

	// 2. 重复路径未勾选覆盖 -> 拦截
	if _, err := mgr.MountOpenListWebDAV(ctx, MountWebDAVRequest{
		AdminUsername: "oladmin", AdminPassword: "TopSecret99!", MountPath: "/Teldrive",
	}); err == nil {
		t.Fatal("expected duplicate mount path rejected without overwrite")
	}

	// 3. 勾选覆盖 -> 走 update 且携带 id=7
	res2, err := mgr.MountOpenListWebDAV(ctx, MountWebDAVRequest{
		AdminUsername: "oladmin", AdminPassword: "TopSecret99!", MountPath: "/Teldrive", Overwrite: true,
	})
	if err != nil || res2.Action != "updated" || int(gotUpdate["id"].(float64)) != 7 {
		t.Fatalf("unexpected overwrite result: res=%+v update=%v err=%v", res2, gotUpdate, err)
	}

	// 4. 确认管理员密码未落盘
	savedRaw, _, _ := st.GetSetting(ctx, SettingOpenListConfig)
	if strings.Contains(savedRaw, "TopSecret99!") || strings.Contains(savedRaw, "jwt-ol-token") {
		t.Fatalf("admin password/token must NOT be persisted: %s", savedRaw)
	}

	// 5. Aria2 同步到 OpenList（验证 JSON 数组格式与 code != 200 错误提示）
	_, err = mgr.SaveAria2(ctx, SaveAria2Request{
		RPCPort: 6800, RPCSecret: "AriaSecret123456", DownloadDir: filepath.Join(dir, "dl"), MinFreeGB: 3,
	})
	if err != nil {
		t.Fatalf("save aria2: %v", err)
	}
	if _, err := mgr.SyncAria2ToOpenList(ctx, SyncAria2OpenListRequest{
		AdminUsername: "oladmin", AdminPassword: "TopSecret99!",
	}); err != nil {
		t.Fatalf("sync aria2 to openlist failed: %v", err)
	}
	if len(gotSettings) != 2 || gotSettings[0]["key"] != "aria2_uri" || gotSettings[1]["key"] != "aria2_secret" || gotSettings[1]["value"] != "AriaSecret123456" {
		t.Fatalf("unexpected setting/save array payload: %+v", gotSettings)
	}
	apiErrMode = true
	if _, err := mgr.SyncAria2ToOpenList(ctx, SyncAria2OpenListRequest{
		AdminUsername: "oladmin", AdminPassword: "TopSecret99!",
	}); err == nil || !strings.Contains(err.Error(), "db locked") {
		t.Fatalf("expected clear error when code != 200, got %v", err)
	}
}

func TestAria2PreservesTrackersAndDiskLowGuard(t *testing.T) {
	dir := t.TempDir()
	st := newTestStore(t)
	ctx := context.Background()
	arConf := filepath.Join(dir, "aria2.conf")
	arSess := filepath.Join(dir, "aria2.session")
	dlDir1 := filepath.Join(dir, "dl1")
	dlDir2 := filepath.Join(dir, "dl2")

	// 预置带有 bt-tracker 的旧配置文件
	seed := "enable-rpc=true\nrpc-listen-all=false\nrpc-listen-port=6800\nrpc-secret=KeepMeSecret99\nbt-tracker=udp://a.example:1337/announce,https://b.example:443/announce\n"
	_ = os.WriteFile(arConf, []byte(seed), 0o600)

	// 模拟 Aria2 JSON-RPC 服务
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		params := req["params"].([]any)
		w.Header().Set("Content-Type", "application/json")
		if params[0] != "token:KeepMeSecret99" {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 1, "message": "Unauthorized"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"version": "1.37.0", "enabledFeatures": []string{"BitTorrent", "HTTPS"}}})
	}))
	defer rpcSrv.Close()

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.Aria2ConfigPath = arConf
	mgr.Aria2SessionPath = arSess
	mgr.Aria2RPCURL = rpcSrv.URL
	// 模拟低空间 1.2 GB < 3 GB 阈值
	mgr.DiskFreeFn = func(path string) (uint64, uint64, error) {
		return 1200 * 1024 * 1024, 10 * 1024 * 1024 * 1024, nil
	}

	// 保存新目录且留空密钥 -> 必须保留原密钥与原 bt-tracker，并自动预建 session 与目录
	view, err := mgr.SaveAria2(ctx, SaveAria2Request{
		DownloadDir: dlDir1, MinFreeGB: 3, Actor: "admin",
	})
	if err != nil {
		t.Fatalf("save aria2 failed: %v", err)
	}
	if !view.Disk.DiskLow || !view.SessionExists || view.TrackerCount != 2 || view.ConfigPerm != "0600" {
		t.Fatalf("unexpected aria2 view: %+v", view)
	}
	raw, _ := os.ReadFile(arConf)
	s := string(raw)
	for _, want := range []string{"rpc-secret=KeepMeSecret99", "file-allocation=none", "disk-cache=16M", "seed-time=0", "bt-tracker=udp://a.example:1337/announce,https://b.example:443/announce"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in aria2.conf:\n%s", want, s)
		}
	}

	// 重新生成随机密钥 + 切换目录 -> 仍必须保留原 bt-tracker
	view2, err := mgr.SaveAria2(ctx, SaveAria2Request{
		RegenerateSecret: true, DownloadDir: dlDir2, MinFreeGB: 3,
	})
	if err != nil || view2.TrackerCount != 2 {
		t.Fatalf("regenerate secret must preserve trackers: view=%+v err=%v", view2, err)
	}
	raw2, _ := os.ReadFile(arConf)
	if strings.Contains(string(raw2), "KeepMeSecret99") || !strings.Contains(string(raw2), "udp://a.example:1337/announce") {
		t.Fatalf("expected new secret and preserved trackers:\n%s", string(raw2))
	}

	// 磁盘低于阈值：sync-openlist 必须硬拦截返回 DISK_LOW
	_, err = mgr.SyncAria2ToOpenList(ctx, SyncAria2OpenListRequest{AdminUsername: "a", AdminPassword: "b"})
	var de *DriveError
	if !errors.As(err, &de) || de.Code != ErrCodeDiskLow {
		t.Fatalf("expected DISK_LOW error, got %v", err)
	}

	// 恢复原密钥以验证 test-rpc：低空间仍允许执行，但附带低空间警告
	_, _ = mgr.SaveAria2(ctx, SaveAria2Request{RPCSecret: "KeepMeSecret99"})
	rpcRes := mgr.TestAria2RPC(ctx)
	if !rpcRes.OK || rpcRes.Version != "1.37.0" || !rpcRes.DiskLow || rpcRes.DiskWarning == "" {
		t.Fatalf("expected test-rpc OK with low-disk warning, got %+v", rpcRes)
	}
}

func TestAria2UpdateTrackersNoSilentSwitchAndRollback(t *testing.T) {
	dir := t.TempDir()
	st := newTestStore(t)
	ctx := context.Background()
	arBin := makeFakeBin(t, dir, "aria2c")
	arConf := filepath.Join(dir, "aria2.conf")
	arSess := filepath.Join(dir, "aria2.session")

	md := strings.Join([]string{
		"# trackers",
		"<!-- TRACKERS:START -->",
		"```text",
		"udp://t1.example.com:1337/announce",
		"https://t2.example.com:443/announce",
		"udp://t1.example.com:1337/announce", // 重复
		"ftp://invalid.example.com/announce", // 非法协议
		"http://bad tracker with space/announce",
		"```",
		"<!-- TRACKERS:END -->",
	}, "\n")
	sum := sha256.Sum256([]byte(md))
	shaTxt := hex.EncodeToString(sum[:]) + "  aria2-trackers.md\n"

	var ghHits atomic.Int32
	alwaysFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer alwaysFail.Close()

	ghOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghHits.Add(1)
		switch r.URL.Path {
		case "/raw/main/lists/lists-sha256.txt":
			_, _ = w.Write([]byte(shaTxt))
		case "/raw/main/lists/aria2-trackers.md":
			_, _ = w.Write([]byte(md))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghOK.Close()

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dl := verify.NewDownloader(pub)
	dl.AlwaysdataBaseURL = alwaysFail.URL
	dl.GitHubBaseURL = ghOK.URL

	mgr := NewManager(st, audit.New(st), nil, nil)
	mgr.Downloader = dl
	mgr.Aria2Bin = arBin
	mgr.Aria2ConfigPath = arConf
	mgr.Aria2HomeDir = filepath.Join(dir, "var-lib-aria2")
	mgr.Aria2SessionPath = arSess
	mgr.Aria2UnitPath = filepath.Join(dir, "aria2.service")
	mgr.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("LoadState=loaded\nActiveState=active\nSubState=running\n"), nil
	}
	mgr.ReloadUnitFn = func(ctx context.Context, unit, action string) error { return nil }

	// 预置初始配置
	_, err := mgr.SaveAria2(ctx, SaveAria2Request{
		RPCSecret: "InitSecret123456", DownloadDir: filepath.Join(dir, "dl"), MinFreeGB: 3,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 首选源 alwaysdata 失败 -> 必须返回 SOURCE_UNREACHABLE，且 GitHub 请求严格为 0
	_, err = mgr.UpdateAria2Trackers(ctx, "", "admin", "127.0.0.1")
	var de *DriveError
	if !errors.As(err, &de) || de.Code != ErrCodeSourceUnreachable || de.SuggestedFallback != "github" {
		t.Fatalf("expected SOURCE_UNREACHABLE suggesting github, got %v", err)
	}
	if ghHits.Load() != 0 {
		t.Fatalf("must NOT silently hit github mirror, hits=%d", ghHits.Load())
	}

	// 2. 用户明确确认临时切源 github -> 校验 SHA-256、去重过滤并成功写入
	view, err := mgr.UpdateAria2Trackers(ctx, "github", "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("explicit github update failed: %v", err)
	}
	if view.TrackerCount != 2 || view.TrackerSource != "github" || view.TrackerSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected tracker update view: %+v", view)
	}
	afterGood, _ := os.ReadFile(arConf)
	if !strings.Contains(string(afterGood), "udp://t1.example.com:1337/announce,https://t2.example.com:443/announce") {
		t.Fatalf("unexpected aria2.conf trackers:\n%s", string(afterGood))
	}

	// 3. 模拟重启失败 -> 自动回滚旧 aria2.conf
	mgr.ReloadUnitFn = func(ctx context.Context, unit, action string) error {
		return errors.New("systemd restart boom")
	}
	_, err = mgr.UpdateAria2Trackers(ctx, "github", "admin", "127.0.0.1")
	if !errors.As(err, &de) || !de.RolledBack {
		t.Fatalf("expected rollback error, got %v", err)
	}
	afterRollback, _ := os.ReadFile(arConf)
	if string(afterRollback) != string(afterGood) {
		t.Fatal("aria2.conf was not rolled back cleanly")
	}
}

func TestOpenListMountFailsOnListErrorAndTeldriveHealthCheck(t *testing.T) {
	// 1. list 接口报错时 MountOpenListWebDAV 不得静默吞错
	listErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"token": "tok"}})
		case "/api/admin/storage/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 500, "message": "boom"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer listErrSrv.Close()

	mgr := NewManager(newTestStore(t), nil, nil, nil)
	mgr.OpenListAPIURL = listErrSrv.URL
	if _, err := mgr.MountOpenListWebDAV(context.Background(), MountWebDAVRequest{
		AdminUsername: "oladmin", AdminPassword: "pw", MountPath: "/Teldrive",
	}); err == nil {
		t.Fatal("expected error when storage list API fails")
	}

	// 2. probeHTTPHealth：/healthz 200 通过；500/502 判不健康；/healthz 404 回退 / 200 通过
	var hzCode, rootCode atomic.Int32
	hzCode.Store(200)
	rootCode.Store(200)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(int(hzCode.Load()))
			return
		}
		w.WriteHeader(int(rootCode.Load()))
	}))
	defer hs.Close()
	addr := strings.TrimPrefix(hs.URL, "http://")
	mgr.HealthTimeout = 600 * time.Millisecond

	if ok, msg := mgr.probeHTTPHealth(context.Background(), addr); !ok || !strings.Contains(msg, "/healthz") {
		t.Fatalf("expected /healthz 200 healthy, got ok=%v msg=%s", ok, msg)
	}
	hzCode.Store(500)
	rootCode.Store(502)
	if ok, msg := mgr.probeHTTPHealth(context.Background(), addr); ok {
		t.Fatalf("expected 500/502 unhealthy, got ok=true msg=%s", msg)
	}
	hzCode.Store(404)
	rootCode.Store(200)
	if ok, _ := mgr.probeHTTPHealth(context.Background(), addr); !ok {
		t.Fatal("expected fallback / 200 healthy when /healthz is 404")
	}
}
