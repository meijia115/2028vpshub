package main

import (
	"context"
	"crypto/x509"
	"net"
	"path/filepath"
	"slices"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

func TestEnsureSelfSignedCertIncludesSAN(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls", "panel.crt")
	keyPath := filepath.Join(dir, "tls", "panel.key")

	cert, created, err := EnsureSelfSignedCert(certPath, keyPath, []string{"203.0.113.88", "panel.example.com"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert failed: %v", err)
	}
	if !created {
		t.Fatal("expected certificate to be created on first call")
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(leaf.DNSNames, "localhost") {
		t.Fatalf("SAN DNSNames missing localhost: %v", leaf.DNSNames)
	}
	if !slices.Contains(leaf.DNSNames, "panel.example.com") {
		t.Fatalf("SAN DNSNames missing panel.example.com: %v", leaf.DNSNames)
	}
	for _, wantIP := range []string{"127.0.0.1", "::1", "203.0.113.88"} {
		found := false
		target := net.ParseIP(wantIP)
		for _, ip := range leaf.IPAddresses {
			if ip.Equal(target) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("SAN IPAddresses missing %s: %v", wantIP, leaf.IPAddresses)
		}
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatal("certificate missing ExtKeyUsageServerAuth")
	}

	// 第二次调用应复用已存在的有效证书
	_, created2, err := EnsureSelfSignedCert(certPath, keyPath, nil)
	if err != nil || created2 {
		t.Fatalf("expected existing cert to be reused: created=%v err=%v", created2, err)
	}
}

func TestInitSubcommand(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("VPSHUB_INIT_PASSWORD", "InitSubCmdPass88!")

	if err := run([]string{
		"init",
		"--data-dir", dataDir,
		"--port", "20443",
		"--entry-path", "/safe-entry",
		"--source", "github",
		"--username", "boss",
		"--tls-san", "203.0.113.10",
	}); err != nil {
		t.Fatalf("init subcommand failed: %v", err)
	}

	paths := config.ResolvePaths(dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	s, err := st.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.Port != 20443 || s.EntryPath != "/safe-entry" || s.PreferredSource != config.SourceGitHub || s.AdminUsername != "boss" {
		t.Fatalf("unexpected settings after init: %+v", s)
	}
	_, h, err := st.GetAdminAuth(ctx)
	if err != nil || !store.VerifyPassword("InitSubCmdPass88!", h) {
		t.Fatal("password was not persisted by init subcommand")
	}

	// 二次执行 init 不应覆盖现有配置
	t.Setenv("VPSHUB_INIT_PASSWORD", "ShouldNotOverride99!")
	if err := run([]string{"init", "--data-dir", dataDir, "--port", "21443", "--source", "alwaysdata"}); err != nil {
		t.Fatalf("second init failed: %v", err)
	}
	s2, err := st.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Port != 20443 || s2.PreferredSource != config.SourceGitHub {
		t.Fatalf("second init overwrote existing settings: %+v", s2)
	}
}

func TestVersionInfoAndResetCommands(t *testing.T) {
	if err := run([]string{"--version"}); err != nil {
		t.Fatalf("--version failed: %v", err)
	}

	dataDir := t.TempDir()
	paths := config.ResolvePaths(dataDir)
	st, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, _, err = st.EnsureDefaults(ctx, store.Defaults{
		Port:            18443,
		EntryPath:       "/init",
		PreferredSource: config.SourceAlwaysdata,
		AdminUsername:   "admin",
		AdminPassword:   "InitPass123!",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.EnableTOTP(ctx, "JBSWY3DPEHPK3PXP", nil)
	_ = st.SetSetting(ctx, config.SettingCaptchaEnabled, "true")
	_ = st.SetSetting(ctx, config.SettingDisableIPAccess, "true")
	_ = st.Close()

	if err := run([]string{"info", "--data-dir", dataDir, "--json"}); err != nil {
		t.Fatalf("info --json failed: %v", err)
	}
	if err := run([]string{
		"reset",
		"--data-dir", dataDir,
		"--entry-path", "/recovered",
		"--password", "NewStrongPass99!",
		"--disable-2fa",
		"--disable-captcha",
		"--unlock",
		"--reopen-ip",
	}); err != nil {
		t.Fatalf("reset failed: %v", err)
	}

	st2, err := store.Open(paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	s, err := st2.LoadSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.EntryPath != "/recovered" || s.TOTPEnabled || s.CaptchaEnabled || s.DisableIPAccess {
		t.Fatalf("unexpected settings after reset: %+v", s)
	}
	_, h, err := st2.GetAdminAuth(ctx)
	if err != nil || !store.VerifyPassword("NewStrongPass99!", h) {
		t.Fatalf("password was not updated by reset")
	}
}
