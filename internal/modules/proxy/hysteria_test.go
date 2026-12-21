package proxy

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/firewall"
)

func setupHysteriaTestEnv(t *testing.T) (*HysteriaManager, *firewall.Service, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vpshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	certPath := filepath.Join(dir, "example.com.fullchain.pem")
	keyPath := filepath.Join(dir, "example.com.key.pem")
	if err := os.WriteFile(certPath, []byte("fake-cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("fake-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(dir, "hysteria")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(dir, "hysteria-server.service")
	unitText := "[Service]\nUser=hysteria\nEnvironment=HYSTERIA_DISABLE_UPDATE_CHECK=1\nExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml\n"
	if err := os.WriteFile(unitPath, []byte(unitText), 0o644); err != nil {
		t.Fatal(err)
	}

	fwSvc := firewall.NewService(st)
	fwSvc.NFTPath = filepath.Join(dir, "vpshub.nft")
	fwSvc.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("ok"), nil
	}

	mgr := NewHysteriaManager(st, audit.New(st))
	mgr.BinaryPath = binPath
	mgr.ConfigPath = filepath.Join(dir, "config.yaml")
	mgr.UnitPath = unitPath
	mgr.NFTPath = filepath.Join(dir, "hysteria_porthopping.nft")
	mgr.NFTMainConf = filepath.Join(dir, "nftables.conf")
	mgr.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return []byte("default via 10.0.0.1 dev ens3 proto dhcp src 10.0.0.2\n"), nil
		}
		return []byte("ok"), nil
	}
	mgr.RestartFn = func() error { return nil }
	mgr.ServiceStatus = func() (bool, string) { return true, "active" }
	mgr.VersionFn = func() string { return "app/v2.14.1" }
	mgr.FirewallSyncFn = func(ctx context.Context, oldSpecs []string, newMainPort int, newHopSpec string) (bool, string, error) {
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
		return true, "synced", nil
	}

	return mgr, fwSvc, dir, certPath, keyPath
}

func TestHysteriaSimpleAndPortHoppingPersistence(t *testing.T) {
	ctx := context.Background()
	mgr, fwSvc, dir, certPath, keyPath := setupHysteriaTestEnv(t)

	// 写入已有 /etc/nftables.conf，确保 include 幂等追加且不覆写其他行
	if err := os.WriteFile(mgr.NFTMainConf, []byte("#!/usr/sbin/nft -f\ninclude \"/etc/nftables.d/vpshub.nft\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := mgr.SaveSimple(ctx, HysteriaSimpleRequest{
		CertDomain:    "hy2.example.com",
		CertPath:      certPath,
		KeyPath:       keyPath,
		PortHopping:   true,
		HopStart:      20000,
		HopEnd:        30000,
		ServerAddress: "hy2.example.com",
		Remark:        "MyHy2",
		Actor:         "admin",
	})
	if err != nil {
		t.Fatalf("SaveSimple failed: %v", err)
	}
	if snap.Config == nil || snap.Config.Listen != ":443" {
		t.Fatalf("expected default listen :443, got %+v", snap.Config)
	}
	if snap.Config.Obfs != nil {
		t.Fatalf("expected default obfs disabled (nil), got %+v", snap.Config.Obfs)
	}
	if !strings.Contains(snap.RawYAML, "mode: 46") || !strings.Contains(snap.RawYAML, "type: direct") {
		t.Fatalf("expected default outbounds direct mode: 46 in YAML:\n%s", snap.RawYAML)
	}
	if !snap.UpdateCheckDisabled {
		t.Fatalf("expected UpdateCheckDisabled=true")
	}
	if snap.ServiceUser != "hysteria" {
		t.Fatalf("expected service user hysteria, got %s", snap.ServiceUser)
	}
	if snap.PermissionWarning == "" {
		t.Fatalf("expected permission warning for 0600 key with non-root user")
	}
	if snap.DetectedInterface != "ens3" {
		t.Fatalf("expected detected iface ens3, got %s", snap.DetectedInterface)
	}
	if len(snap.ShareLinks) != 1 || !strings.Contains(snap.ShareLinks[0].Link, "mport=20000-30000") {
		t.Fatalf("expected share link with mport=20000-30000, got %+v", snap.ShareLinks)
	}
	if !strings.HasPrefix(snap.ShareLinks[0].QRDataURL, "data:image/png;base64,") {
		t.Fatalf("expected offline png data url qrcode")
	}

	// 验证 nftables 幂等原子头与 /etc/nftables.conf 持久化 include
	nftBytes, err := os.ReadFile(mgr.NFTPath)
	if err != nil {
		t.Fatalf("read hopping nft: %v", err)
	}
	nftStr := string(nftBytes)
	if !strings.Contains(nftStr, "table inet hysteria_porthopping\ndelete table inet hysteria_porthopping") {
		t.Fatalf("missing atomic table header:\n%s", nftStr)
	}
	if !strings.Contains(nftStr, `iifname "ens3" udp dport 20000-30000 counter redirect to :443`) {
		t.Fatalf("unexpected hopping rule:\n%s", nftStr)
	}
	mainConf, _ := os.ReadFile(mgr.NFTMainConf)
	if !strings.Contains(string(mainConf), `include "`+mgr.NFTPath+`"`) {
		t.Fatalf("expected nftables.conf to persist include, got:\n%s", string(mainConf))
	}

	// 验证防火墙规则已写入 udp/443 与 udp/20000-30000
	rules, _, err := fwSvc.ListRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertRuleExists := func(proto, port string, want bool) {
		t.Helper()
		found := false
		for _, r := range rules {
			if r.Protocol == proto && r.PortSpec == port && r.Action == "accept" {
				found = true
				break
			}
		}
		if found != want {
			t.Fatalf("rule %s/%s want=%v got=%v (rules=%+v)", proto, port, want, found, rules)
		}
	}
	assertRuleExists("udp", "443", true)
	assertRuleExists("udp", "20000-30000", true)

	// 验证启动幂等重载
	if err := mgr.EnsurePortHoppingOnStartup(ctx); err != nil {
		t.Fatalf("EnsurePortHoppingOnStartup failed: %v", err)
	}

	// 变更跳跃范围，确认旧规则被清理
	_, err = mgr.SaveSimple(ctx, HysteriaSimpleRequest{
		Listen:        ":443",
		CertDomain:    "hy2.example.com",
		CertPath:      certPath,
		KeyPath:       keyPath,
		ObfsEnabled:   true,
		PortHopping:   true,
		HopStart:      35000,
		HopEnd:        45000,
		ServerAddress: "hy2.example.com",
	})
	if err != nil {
		t.Fatalf("SaveSimple update range failed: %v", err)
	}
	rules, _, _ = fwSvc.ListRules(ctx)
	assertRuleExists("udp", "20000-30000", false)
	assertRuleExists("udp", "35000-45000", true)

	// 关闭端口跳跃，确认跳跃规则与 nftables.conf include 均被清理
	_, err = mgr.SaveSimple(ctx, HysteriaSimpleRequest{
		Listen:        ":443",
		CertDomain:    "hy2.example.com",
		CertPath:      certPath,
		KeyPath:       keyPath,
		ObfsEnabled:   false,
		PortHopping:   false,
		ServerAddress: "hy2.example.com",
	})
	if err != nil {
		t.Fatalf("SaveSimple disable hopping failed: %v", err)
	}
	rules, _, _ = fwSvc.ListRules(ctx)
	assertRuleExists("udp", "35000-45000", false)
	assertRuleExists("udp", "443", true)
	if _, err := os.Stat(filepath.Join(dir, "hysteria_porthopping.nft")); !os.IsNotExist(err) {
		t.Fatalf("expected hopping nft file removed")
	}
	mainConf, _ = os.ReadFile(mgr.NFTMainConf)
	if strings.Contains(string(mainConf), "hysteria_porthopping.nft") {
		t.Fatalf("expected include removed from nftables.conf, got:\n%s", string(mainConf))
	}
}

func TestHysteriaValidationAndMimicMutualExclusion(t *testing.T) {
	ctx := context.Background()
	mgr, _, _, certPath, keyPath := setupHysteriaTestEnv(t)

	// 1. acl.rules 误写应给出中文纠错提示
	_, err := ParseHysteriaYAML([]byte("listen: :4433\nacl:\n  rules:\n    - direct(all)\n"))
	if err == nil || !strings.Contains(err.Error(), "acl.inline") {
		t.Fatalf("expected acl.inline hint error, got: %v", err)
	}

	// 2. mimic 与端口跳跃互斥硬拦截（advanced + raw）
	_, err = mgr.SaveAdvanced(ctx, HysteriaAdvancedRequest{
		Config: HysteriaConfig{
			Listen: ":4433",
			TLS:    &HysteriaTLS{Cert: certPath, Key: keyPath, SNIGuard: "strict"},
			Auth:   &HysteriaAuth{Type: "password", Password: "secret"},
			Mimic:  &HysteriaMimic{Enabled: true},
		},
		PortHopping: true,
		HopStart:    20000,
		HopEnd:      30000,
	})
	if err == nil || !strings.Contains(err.Error(), "互斥") {
		t.Fatalf("expected mimic mutual exclusion error in SaveAdvanced, got: %v", err)
	}

	rawMimic := "listen: :4433\ntls:\n  cert: " + certPath + "\n  key: " + keyPath + "\nauth:\n  type: password\n  password: pw\nmimic:\n  enabled: true\n"
	_, err = mgr.SaveRawYAML(ctx, HysteriaRawRequest{
		RawYAML:      rawMimic,
		ValidateOnly: true,
		PortHopping:  true,
		HopStart:     20000,
		HopEnd:       30000,
	})
	if err == nil || !strings.Contains(err.Error(), "互斥") {
		t.Fatalf("expected mimic mutual exclusion error in SaveRawYAML, got: %v", err)
	}

	// 3. 缺失证书文件拦截
	_, err = mgr.SaveSimple(ctx, HysteriaSimpleRequest{
		Listen:   ":4433",
		CertPath: "/nonexistent/cert.pem",
		KeyPath:  "/nonexistent/key.pem",
	})
	if err == nil || !strings.Contains(err.Error(), "证书") {
		t.Fatalf("expected missing cert error, got: %v", err)
	}
}

func TestParseDefaultInterface(t *testing.T) {
	if got := ParseDefaultInterfaceFromIPRoute("default via 192.0.2.1 dev eth0 proto static\n"); got != "eth0" {
		t.Fatalf("expected eth0, got %q", got)
	}
	proc := "Iface\tDestination\tGateway\nlo\t00000000\t00000000\nenp0s3\t00000000\t0102000A\n"
	if got := ParseDefaultInterfaceFromProcRoute(proc); got != "enp0s3" {
		t.Fatalf("expected enp0s3, got %q", got)
	}
}

func TestHysteriaAdvancedFieldsValidationAndNoOverwrite(t *testing.T) {
	ctx := context.Background()
	mgr, _, _, certPath, keyPath := setupHysteriaTestEnv(t)

	// 1. 专业模式写入完整高级字段
	snap, err := mgr.SaveAdvanced(ctx, HysteriaAdvancedRequest{
		Config: HysteriaConfig{
			Listen: ":443",
			TLS: &HysteriaTLS{
				Cert:       certPath,
				Key:        keyPath,
				SNIGuard:   "dns-san",
				MinVersion: "1.2",
				MaxVersion: "1.3",
			},
			Auth: &HysteriaAuth{
				Type:     "userpass",
				UserPass: map[string]string{"alice": "pass1", "bob": "pass2"},
			},
			Obfs: &HysteriaObfs{
				Type:  "gecko",
				Gecko: &HysteriaObfsGecko{Password: "gecko-pw", Min: 64, Max: 512},
			},
			Masquerade: &HysteriaMasquerade{
				Type:       "string",
				String:     &HysteriaMasqString{Content: "ok", StatusCode: 200},
				ForceHTTPS: true,
			},
			Bandwidth:             &HysteriaBandwidth{Up: "50 mbps", Down: "100 mbps"},
			IgnoreClientBandwidth: false,
			QUIC:                  &HysteriaQUIC{MaxIdleTimeout: "45s", DisablePathMTUDiscovery: true},
			ACL:                   &HysteriaACL{Inline: []string{"reject(geoip:cn)", "direct(all)"}},
			TrafficStats:          &HysteriaTrafficStat{Listen: "127.0.0.1:9999", Secret: "sec"},
			SpeedTest:             true,
			UDPIdleTimeout:        "90s",
			Sniff:                 &HysteriaSniff{Enable: true, Timeout: "2s", RewriteDomain: true},
			Outbounds:             []any{map[string]any{"name": "direct", "type": "direct", "direct": map[string]any{"mode": 46}}},
		},
		CertDomain:    "hy2.example.com",
		ServerAddress: "hy2.example.com",
		Remark:        "AdvHy2",
	})
	if err != nil {
		t.Fatalf("SaveAdvanced full config failed: %v", err)
	}
	if snap.Config == nil || snap.Config.Auth.Type != "userpass" || !snap.Config.QUIC.DisablePathMTUDiscovery {
		t.Fatalf("unexpected advanced config persisted: %+v", snap.Config)
	}

	// 2. 小白模式仅改备注/地址并保留 obfs 开启时，绝不覆盖 userpass / bandwidth / quic / acl / trafficStats / sniff / gecko min/max / outbounds
	snap2, err := mgr.SaveSimple(ctx, HysteriaSimpleRequest{
		Listen:        ":443",
		CertDomain:    "hy2.example.com",
		CertPath:      certPath,
		KeyPath:       keyPath,
		ObfsEnabled:   true,
		ServerAddress: "hy2.example.com",
		Remark:        "RenamedHy2",
	})
	if err != nil {
		t.Fatalf("SaveSimple merge failed: %v", err)
	}
	c := snap2.Config
	if c.Auth == nil || c.Auth.Type != "userpass" || len(c.Auth.UserPass) != 2 {
		t.Fatalf("SaveSimple overwrote userpass auth: %+v", c.Auth)
	}
	if c.Obfs == nil || c.Obfs.Type != "gecko" || c.Obfs.Gecko.Min != 64 || c.Obfs.Gecko.Max != 512 {
		t.Fatalf("SaveSimple overwrote gecko obfs: %+v", c.Obfs)
	}
	if c.Bandwidth == nil || c.Bandwidth.Up != "50 mbps" || c.ACL == nil || len(c.ACL.Inline) != 2 || c.TrafficStats == nil || !c.SpeedTest || c.UDPIdleTimeout != "90s" {
		t.Fatalf("SaveSimple overwrote advanced fields: %+v", c)
	}
	if c.Masquerade == nil || c.Masquerade.Type != "string" || !c.Masquerade.ForceHTTPS {
		t.Fatalf("SaveSimple overwrote masquerade: %+v", c.Masquerade)
	}
	if len(c.Outbounds) != 1 {
		t.Fatalf("expected outbounds preserved, got %+v", c.Outbounds)
	}

	// 3. 校验新增非法字段拦截
	badCases := []HysteriaConfig{
		{Listen: ":443", TLS: &HysteriaTLS{Cert: certPath, Key: keyPath, MinVersion: "1.0"}, Auth: &HysteriaAuth{Type: "password", Password: "pw"}},
		{Listen: ":443", TLS: &HysteriaTLS{Cert: certPath, Key: keyPath}, Auth: &HysteriaAuth{Type: "password", Password: "pw"}, Masquerade: &HysteriaMasquerade{Type: "string", String: &HysteriaMasqString{StatusCode: 999}}},
		{Listen: ":443", TLS: &HysteriaTLS{Cert: certPath, Key: keyPath}, Auth: &HysteriaAuth{Type: "password", Password: "pw"}, UDPIdleTimeout: "bad"},
		{Listen: ":443", TLS: &HysteriaTLS{Cert: certPath, Key: keyPath}, Auth: &HysteriaAuth{Type: "password", Password: "pw"}, TrafficStats: &HysteriaTrafficStat{Listen: "not-a-port"}},
		{Listen: ":443", TLS: &HysteriaTLS{Cert: certPath, Key: keyPath}, Auth: &HysteriaAuth{Type: "password", Password: "pw"}, Sniff: &HysteriaSniff{Enable: true, Timeout: "abc"}},
	}
	for i, bc := range badCases {
		if _, err := ValidateHysteriaConfig(bc, ValidateHysteriaOptions{SkipFileExists: true}); err == nil {
			t.Fatalf("bad config case #%d should fail validation: %+v", i+1, bc)
		}
	}
}
