package proxy_test

import (
	"bytes"
	"context"
	"encoding/base64"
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

	"github.com/meijia115/2028vpshub/internal/api"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/proxy"
)

const m1EmptyConfig = `{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom"
    }
  ]
}
`

func newTestEnv(t *testing.T) (*store.Store, *audit.Logger, *proxy.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vpshub.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("打开临时数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, _, err := st.EnsureDefaults(context.Background(), store.Defaults{
		Port:          18443,
		EntryPath:     "/testpanel",
		AdminUsername: "admin",
		AdminPassword: "StrongPassword123!",
	}); err != nil {
		t.Fatalf("初始化默认设置失败: %v", err)
	}

	aud := audit.New(st)
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(m1EmptyConfig), 0o644); err != nil {
		t.Fatalf("写入 M1 初始空配置失败: %v", err)
	}

	mgr := proxy.NewManager(st, aud)
	mgr.XrayConfigPath = cfgPath
	mgr.ReloadDelay = 60 * time.Millisecond
	mgr.ValidateFn = func(tmpPath string) error { return nil }
	mgr.RestartFn = func() error { return nil }
	mgr.ServiceActiveFn = func() (bool, string) { return true, "active" }
	mgr.VersionFn = func() string { return "Xray 26.11.9 (test)" }

	return st, aud, mgr, cfgPath
}

func seedSite(t *testing.T, st *store.Store, domain string, enabled bool, isPanel bool, hasCert bool) {
	t.Helper()
	certPath := ""
	keyPath := ""
	if hasCert {
		certPath = "/etc/ssl/vpshub/" + domain + ".fullchain.pem"
		keyPath = "/etc/ssl/vpshub/" + domain + ".key.pem"
	}
	_, err := st.SaveSite(context.Background(), store.SiteRecord{
		Domain:     domain,
		Mode:       "static",
		Enabled:    enabled,
		RootDir:    "/var/www/" + domain,
		CertDomain: domain,
		CertPath:   certPath,
		KeyPath:    keyPath,
		IsPanel:    isPanel,
	})
	if err != nil {
		t.Fatalf("插入测试站点 %s 失败: %v", domain, err)
	}
}

func TestInitialEmptyConfig(t *testing.T) {
	_, _, mgr, _ := newTestEnv(t)

	snap, err := mgr.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot 失败: %v", err)
	}
	if snap.Configured || snap.State.Configured {
		t.Fatalf("M1 初始空配置必须返回 configured=false，实际为 true")
	}
	if len(snap.ShareLinks) != 0 {
		t.Fatalf("初始无节点状态下严禁生成分享链接或二维码，实际数量=%d", len(snap.ShareLinks))
	}
	if snap.State.PrivateKey != "" || snap.State.PublicKey != "" || len(snap.State.Clients) != 0 {
		t.Fatalf("初始无节点状态下严禁出现任何默认密钥或 UUID: %+v", snap.State)
	}
}

func TestKeysUUIDShortIDAndQR(t *testing.T) {
	kp, err := proxy.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair 失败: %v", err)
	}
	if strings.Contains(kp.PrivateKey, "=") || strings.Contains(kp.PublicKey, "=") {
		t.Fatalf("X25519 密钥不得包含 base64 padding '='")
	}
	if len(kp.PrivateKey) != 43 || len(kp.PublicKey) != 43 {
		t.Fatalf("X25519 raw Base64URL 长度应为 43，实际 priv=%d pub=%d", len(kp.PrivateKey), len(kp.PublicKey))
	}

	rawPriv, err := base64.RawURLEncoding.DecodeString(kp.PrivateKey)
	if err != nil || len(rawPriv) != 32 {
		t.Fatalf("私钥解码失败或长度不是 32 字节: %v len=%d", err, len(rawPriv))
	}
	// 验证 RFC 7748 / xray x25519 clamping
	if rawPriv[0]&7 != 0 || rawPriv[31]&128 != 0 || rawPriv[31]&64 == 0 {
		t.Fatalf("私钥未按 Curve25519 规范执行 clamping: [0]=%08b [31]=%08b", rawPriv[0], rawPriv[31])
	}

	derivedPub, err := proxy.DeriveX25519PublicKey(kp.PrivateKey)
	if err != nil || derivedPub != kp.PublicKey {
		t.Fatalf("DeriveX25519PublicKey 不一致: got=%q want=%q err=%v", derivedPub, kp.PublicKey, err)
	}

	uid, err := proxy.GenerateUUID()
	if err != nil {
		t.Fatalf("GenerateUUID 失败: %v", err)
	}
	if err := proxy.ValidateUUID(uid); err != nil {
		t.Fatalf("生成的 UUID 未通过校验: %v", err)
	}

	sid, err := proxy.GenerateShortID(12)
	if err != nil {
		t.Fatalf("GenerateShortID 失败: %v", err)
	}
	if len(sid) != 12 {
		t.Fatalf("ShortID 长度期望 12，实际 %d (%q)", len(sid), sid)
	}
	if err := proxy.ValidateShortID(sid, false); err != nil {
		t.Fatalf("生成的 ShortID 未通过校验: %v", err)
	}
	if err := proxy.ValidateShortID("abc", false); err == nil {
		t.Fatalf("奇数长度 ShortID 应被拒绝")
	}

	visionLink := proxy.BuildVLESSLink(proxy.ShareLinkInput{
		UUID: uid, ServerAddr: "blog.example.com", Port: 443,
		Scheme: proxy.SchemeVision, ServerName: "blog.example.com",
		Fingerprint: "chrome", PublicKey: kp.PublicKey, ShortID: sid,
	})
	if !strings.HasPrefix(visionLink, "vless://") ||
		!strings.Contains(visionLink, "flow=xtls-rprx-vision") ||
		!strings.Contains(visionLink, "type=tcp") ||
		!strings.Contains(visionLink, "pbk="+kp.PublicKey) {
		t.Fatalf("Vision 分享链接字段异常: %s", visionLink)
	}

	xhttpLink := proxy.BuildVLESSLink(proxy.ShareLinkInput{
		UUID: uid, ServerAddr: "2001:db8::1", Port: 443,
		Scheme: proxy.SchemeXHTTP, ServerName: "blog.example.com",
		Fingerprint: "safari", PublicKey: kp.PublicKey, ShortID: sid,
		XHTTPMode: "packet-up", XHTTPPath: "/my-path",
	})
	if !strings.Contains(xhttpLink, "@[2001:db8::1]:443?") ||
		!strings.Contains(xhttpLink, "type=xhttp") ||
		!strings.Contains(xhttpLink, "mode=packet-up") ||
		strings.Contains(xhttpLink, "flow=") {
		t.Fatalf("XHTTP 分享链接字段异常: %s", xhttpLink)
	}

	qr, err := proxy.GenerateQRDataURL(visionLink, 180)
	if err != nil || !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("离线二维码生成失败: err=%v prefix=%q", err, qr[:min(len(qr), 30)])
	}
}

func TestSimpleModeVisionAndXHTTP(t *testing.T) {
	st, _, mgr, cfgPath := newTestEnv(t)
	defer mgr.WaitPendingReload()

	seedSite(t, st, "blog.example.com", true, false, true)

	// 1. 方案 1：Vision + 自偷本机公开站点
	res, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:          proxy.SchemeVision,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
		Fingerprint:     "chrome",
		Actor:           "admin",
		ClientIP:        "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("SaveSimple Vision 失败: %v", err)
	}
	if !res.ReloadScheduled {
		t.Fatalf("保存后应调度 1.5s 延迟平滑重启")
	}
	raw, _ := os.ReadFile(cfgPath)
	rawStr := string(raw)
	if !strings.Contains(rawStr, `"method": "raw"`) ||
		!strings.Contains(rawStr, `"flow": "xtls-rprx-vision"`) ||
		!strings.Contains(rawStr, `"target": "127.0.0.1:8443"`) ||
		!strings.Contains(rawStr, `"xver": 1`) ||
		!strings.Contains(rawStr, `"sockopt"`) ||
		!strings.Contains(rawStr, `"domainStrategy": "UseIPv4v6"`) {
		t.Fatalf("Vision 自偷配置字段不符合规范:\n%s", rawStr)
	}
	if !res.Snapshot.Configured || len(res.Snapshot.ShareLinks) != 1 || !strings.HasPrefix(res.Snapshot.ShareLinks[0].QRDataURL, "data:image/png;base64,") {
		t.Fatalf("Vision 自偷后应返回有效分享链接与离线二维码: %+v", res.Snapshot.ShareLinks)
	}

	// 2. 方案 2：XHTTP + 外部伪装目标（无 server_address 时不应伪造 IP 或二维码）
	res2, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:         proxy.SchemeXHTTP,
		TargetType:     proxy.TargetExternal,
		ExternalTarget: "www.microsoft.com",
		Fingerprint:    "firefox",
	})
	if err != nil {
		t.Fatalf("SaveSimple XHTTP 失败: %v", err)
	}
	raw2, _ := os.ReadFile(cfgPath)
	raw2Str := string(raw2)
	if strings.Contains(raw2Str, "splithttp") {
		t.Fatalf("严禁生成过时的 splithttp 字段:\n%s", raw2Str)
	}
	if !strings.Contains(raw2Str, `"method": "xhttp"`) ||
		!strings.Contains(raw2Str, `"xhttpSettings"`) ||
		!strings.Contains(raw2Str, `"xver": 0`) ||
		!strings.Contains(raw2Str, `"target": "www.microsoft.com:443"`) ||
		strings.Contains(raw2Str, `"flow": "xtls-rprx-vision"`) {
		t.Fatalf("XHTTP 配置不符合 Xray v26.11.9 规范:\n%s", raw2Str)
	}
	if !res2.Snapshot.ServerAddressMissing || res2.Snapshot.ShareLinks[0].QRDataURL != "" {
		t.Fatalf("外部伪装且未填公网地址时，应提示缺失地址且不生成损坏二维码")
	}
}

func TestPanelDomainAndWildcardHardBlock(t *testing.T) {
	st, _, mgr, _ := newTestEnv(t)
	defer mgr.WaitPendingReload()

	seedSite(t, st, "blog.example.com", true, false, true)
	seedSite(t, st, "panel.example.com", true, true, true)
	seedSite(t, st, "disabled.example.com", false, false, true)
	seedSite(t, st, "nocert.example.com", true, false, false)
	if err := st.SetBoundDomain(context.Background(), "bound.example.com"); err != nil {
		t.Fatalf("设置 BoundDomain 失败: %v", err)
	}

	// 1. 候选下拉过滤
	cands, _, err := mgr.ListSelfStealCandidates(context.Background())
	if err != nil {
		t.Fatalf("ListSelfStealCandidates 失败: %v", err)
	}
	if len(cands) != 1 || cands[0].Domain != "blog.example.com" {
		t.Fatalf("候选列表应仅包含已启用且有证书的非面板公开站点 blog.example.com，实际: %+v", cands)
	}

	// 2. 小白模式拦截面板域名 / BoundDomain / 未启用 / 无证书站点
	for _, bad := range []string{"panel.example.com", "bound.example.com", "disabled.example.com", "nocert.example.com"} {
		if _, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
			Scheme:          proxy.SchemeVision,
			TargetType:      proxy.TargetSelfSteal,
			SelfStealDomain: bad,
		}); err == nil {
			t.Fatalf("小白模式必须拦截站点 %q", bad)
		}
	}

	// 3. 专业模式拦截面板域名和通配符 *
	uid, _ := proxy.GenerateUUID()
	kp, _ := proxy.GenerateX25519KeyPair()
	if _, err := mgr.SaveAdvanced(context.Background(), proxy.AdvancedSaveRequest{
		Scheme:      proxy.SchemeVision,
		TargetType:  proxy.TargetExternal,
		Clients:     []proxy.XrayClient{{ID: uid}},
		ServerNames: []string{"panel.example.com"},
		PrivateKey:  kp.PrivateKey,
		ShortIDs:    []string{"11223344aabb"},
	}); err == nil {
		t.Fatalf("专业模式必须拦截面板域名 panel.example.com")
	}
	if _, err := mgr.SaveAdvanced(context.Background(), proxy.AdvancedSaveRequest{
		Scheme:      proxy.SchemeVision,
		TargetType:  proxy.TargetExternal,
		Clients:     []proxy.XrayClient{{ID: uid}},
		ServerNames: []string{"*.example.com"},
		PrivateKey:  kp.PrivateKey,
		ShortIDs:    []string{"11223344aabb"},
	}); err == nil {
		t.Fatalf("专业模式必须拦截通配符 *")
	}

	// 4. 原始 JSON 编辑器拦截面板域名、BoundDomain、通配符、splithttp 与非法 JSON
	badRawCases := []string{
		`{not valid json`,
		`{"inbounds":[{"streamSettings":{"method":"splithttp","realitySettings":{"serverNames":["blog.example.com"]}}}]}`,
		`{"inbounds":[{"streamSettings":{"network":"splithttp","realitySettings":{"serverNames":["blog.example.com"]}}}]}`,
		`{"inbounds":[{"streamSettings":{"method":"xhttp","splithttpSettings":{"path":"/x"},"realitySettings":{"serverNames":["blog.example.com"]}}}]}`,
		`{"inbounds":[{"streamSettings":{"method":"raw","realitySettings":{"serverNames":["panel.example.com"]}}}]}`,
		`{"inbounds":[{"streamSettings":{"method":"raw","realitySettings":{"serverNames":["bound.example.com"],"target":"127.0.0.1:8443"}}}]}`,
		`{"inbounds":[{"streamSettings":{"method":"raw","realitySettings":{"serverNames":["*.example.com"]}}}]}`,
		`{"inbounds":[{"streamSettings":{"method":"raw","realitySettings":{"target":"panel.example.com:443","serverNames":["blog.example.com"]}}}]}`,
	}
	for i, raw := range badRawCases {
		if _, err := mgr.SaveRawJSON(context.Background(), proxy.RawSaveRequest{RawJSON: raw}); err == nil {
			t.Fatalf("原始 JSON 用例 #%d 应被硬拦截: %s", i+1, raw)
		}
	}
}

func TestAdvancedModeFullParams(t *testing.T) {
	st, _, mgr, cfgPath := newTestEnv(t)
	defer mgr.WaitPendingReload()

	seedSite(t, st, "blog.example.com", true, false, true)
	u1, _ := proxy.GenerateUUID()
	u2, _ := proxy.GenerateUUID()
	kp, _ := proxy.GenerateX25519KeyPair()

	res, err := mgr.SaveAdvanced(context.Background(), proxy.AdvancedSaveRequest{
		Scheme:          proxy.SchemeXHTTP,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
		ServerAddress:   "blog.example.com",
		Fingerprint:     "safari",
		Clients: []proxy.XrayClient{
			{ID: u1, Email: "alice"},
			{ID: u2, Email: "bob"},
		},
		ServerNames:  []string{"blog.example.com", "static.example.com"},
		PrivateKey:   kp.PrivateKey,
		ShortIDs:     []string{"11223344", "aabbccddeeff"},
		XHTTPMode:    "packet-up",
		XHTTPPath:    "custom-x",
		MaxTimeDiff:  60000,
		MinClientVer: "1.8.0",
		MaxClientVer: "26.12.0",
		MLDSA65Seed:  "seed-example",
		LimitFallbackUpload: &proxy.LimitFallbackConfig{
			AfterBytes: 1024, BytesPerSec: 2048, BurstBytesPerSec: 4096,
		},
		LimitFallbackDownload: &proxy.LimitFallbackConfig{
			AfterBytes: 2048, BytesPerSec: 4096, BurstBytesPerSec: 8192,
		},
	})
	if err != nil {
		t.Fatalf("SaveAdvanced 失败: %v", err)
	}
	parsed := res.Snapshot.State
	if len(parsed.Clients) != 2 || len(parsed.ServerNames) != 2 || len(parsed.ShortIDs) != 2 {
		t.Fatalf("专业模式多用户/多SNI/多ShortID 解析不一致: %+v", parsed)
	}
	if parsed.XHTTPMode != "packet-up" || parsed.XHTTPPath != "/custom-x" {
		t.Fatalf("XHTTP 参数异常: mode=%q path=%q", parsed.XHTTPMode, parsed.XHTTPPath)
	}
	if parsed.MaxTimeDiff != 60000 || parsed.MinClientVer != "1.8.0" || parsed.MLDSA65Seed != "seed-example" {
		t.Fatalf("防探测或后量子参数丢失: %+v", parsed)
	}
	if parsed.LimitFallbackUpload == nil || parsed.LimitFallbackUpload.BytesPerSec != 2048 ||
		parsed.LimitFallbackDownload == nil || parsed.LimitFallbackDownload.BytesPerSec != 4096 {
		t.Fatalf("回落限速参数丢失: up=%+v down=%+v", parsed.LimitFallbackUpload, parsed.LimitFallbackDownload)
	}
	if len(res.Snapshot.ShareLinks) != 2 {
		t.Fatalf("多用户应生成 2 条分享链接，实际 %d", len(res.Snapshot.ShareLinks))
	}
	if b, _ := os.ReadFile(cfgPath); strings.Contains(string(b), "splithttp") {
		t.Fatalf("输出配置不应包含 splithttp")
	}
}

func TestAdvancedFieldsAndNoOverwriteWithSimple(t *testing.T) {
	st, _, mgr, _ := newTestEnv(t)
	defer mgr.WaitPendingReload()

	seedSite(t, st, "blog.example.com", true, false, true)
	u1, _ := proxy.GenerateUUID()
	u2, _ := proxy.GenerateUUID()
	kp, _ := proxy.GenerateX25519KeyPair()
	xver1 := 1

	res, err := mgr.SaveAdvanced(context.Background(), proxy.AdvancedSaveRequest{
		Scheme:          proxy.SchemeVision,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
		ServerAddress:   "blog.example.com",
		Fingerprint:     "safari",
		SpiderX:         "/assets",
		Xver:            &xver1,
		DomainStrategy:  "UseIPv4",
		Sniffing: &proxy.XraySniffing{
			Enabled:      true,
			DestOverride: []string{"http", "tls", "fakedns"},
			RouteOnly:    false,
		},
		Clients: []proxy.XrayClient{
			{ID: u1, Email: "alice", Flow: "xtls-rprx-vision"},
			{ID: u2, Email: "bob", Flow: "none"},
		},
		ServerNames:  []string{"blog.example.com", "alt.example.com"},
		PrivateKey:   kp.PrivateKey,
		ShortIDs:     []string{"11223344", "aabbccdd"},
		MaxTimeDiff:  30000,
		MinClientVer: "1.8.24",
		MLDSA65Seed:  "pq-seed",
	})
	if err != nil {
		t.Fatalf("SaveAdvanced 新字段保存失败: %v", err)
	}
	parsed := res.Snapshot.State
	if parsed.DomainStrategy != "UseIPv4" {
		t.Fatalf("expected domainStrategy UseIPv4, got %q", parsed.DomainStrategy)
	}
	if parsed.Sniffing == nil || !parsed.Sniffing.Enabled || parsed.Sniffing.RouteOnly || len(parsed.Sniffing.DestOverride) != 3 {
		t.Fatalf("unexpected sniffing parsed: %+v", parsed.Sniffing)
	}
	if parsed.Clients[0].Flow != "xtls-rprx-vision" || parsed.Clients[1].Flow != "" {
		t.Fatalf("unexpected client flow values: %+v", parsed.Clients)
	}
	if !strings.Contains(res.Snapshot.ShareLinks[0].Link, "spx=%2Fassets") {
		t.Fatalf("share link missing spx param: %s", res.Snapshot.ShareLinks[0].Link)
	}

	// 再用小白模式保存备注与指纹，验证绝不覆盖多用户、额外 SNI/ShortID、sniffing、domainStrategy、spiderX 与防探测参数
	res2, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:          proxy.SchemeVision,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
		ServerAddress:   "blog.example.com",
		Fingerprint:     "chrome",
		Remark:          "UpdatedRemark",
	})
	if err != nil {
		t.Fatalf("SaveSimple 合并保存失败: %v", err)
	}
	p2 := res2.Snapshot.State
	if len(p2.Clients) != 2 || len(p2.ServerNames) != 2 || len(p2.ShortIDs) != 2 {
		t.Fatalf("SaveSimple 覆盖了多用户/多SNI/多ShortID: clients=%d snis=%d sids=%d", len(p2.Clients), len(p2.ServerNames), len(p2.ShortIDs))
	}
	if p2.DomainStrategy != "UseIPv4" || p2.MaxTimeDiff != 30000 || p2.MinClientVer != "1.8.24" || p2.MLDSA65Seed != "pq-seed" {
		t.Fatalf("SaveSimple 覆盖了专业字段: %+v", p2)
	}
	if p2.Sniffing == nil || p2.Sniffing.RouteOnly || len(p2.Sniffing.DestOverride) != 3 {
		t.Fatalf("SaveSimple 覆盖了 sniffing: %+v", p2.Sniffing)
	}
	if res2.Snapshot.Meta.SpiderX != "/assets" || res2.Snapshot.Meta.Fingerprint != "chrome" || res2.Snapshot.Meta.Remark != "UpdatedRemark" {
		t.Fatalf("SaveSimple meta 合并异常: %+v", res2.Snapshot.Meta)
	}

	// 校验非法参数被拒绝
	badXver := 5
	if _, err := mgr.SaveAdvanced(context.Background(), proxy.AdvancedSaveRequest{
		Scheme:         proxy.SchemeVision,
		TargetType:     proxy.TargetExternal,
		ExternalTarget: "www.microsoft.com:443",
		Xver:           &badXver,
		Clients:        []proxy.XrayClient{{ID: u1}},
		ServerNames:    []string{"www.microsoft.com"},
		PrivateKey:     kp.PrivateKey,
		ShortIDs:       []string{"11223344"},
	}); err == nil {
		t.Fatal("非法 xver=5 应被拒绝")
	}
	if _, err := mgr.SaveAdvanced(context.Background(), proxy.AdvancedSaveRequest{
		Scheme:         proxy.SchemeVision,
		TargetType:     proxy.TargetExternal,
		ExternalTarget: "www.microsoft.com:443",
		DomainStrategy: "InvalidMode",
		Clients:        []proxy.XrayClient{{ID: u1}},
		ServerNames:    []string{"www.microsoft.com"},
		PrivateKey:     kp.PrivateKey,
		ShortIDs:       []string{"11223344"},
	}); err == nil {
		t.Fatal("非法 domainStrategy 应被拒绝")
	}
}

func TestAtomicValidateFailureAndDelayedRestart(t *testing.T) {
	st, aud, mgr, cfgPath := newTestEnv(t)
	seedSite(t, st, "blog.example.com", true, false, true)

	// 1. ValidateFn 失败时：原文件纹丝不动且不触发重启
	var restarts atomic.Int32
	mgr.ValidateFn = func(tmpPath string) error { return errors.New("syntax boom") }
	mgr.RestartFn = func() error {
		restarts.Add(1)
		return nil
	}
	if _, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:          proxy.SchemeVision,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
	}); err == nil {
		t.Fatalf("ValidateFn 失败时必须返回错误")
	}
	afterFail, _ := os.ReadFile(cfgPath)
	if string(afterFail) != m1EmptyConfig {
		t.Fatalf("校验失败不得修改原 config.json")
	}
	if restarts.Load() != 0 {
		t.Fatalf("校验失败不得触发重启")
	}

	// 2. 校验通过 + 连续快速保存：立即返回成功，后台防抖合并为 1 次延迟重启
	mgr.ValidateFn = func(tmpPath string) error { return nil }
	mgr.ReloadDelay = 90 * time.Millisecond
	start := time.Now()
	res, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:          proxy.SchemeVision,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
	})
	if err != nil {
		t.Fatalf("首次 SaveSimple 失败: %v", err)
	}
	if time.Since(start) >= 80*time.Millisecond {
		t.Fatalf("SaveSimple 不应阻塞等待重启完成")
	}
	if !res.ReloadScheduled || restarts.Load() != 0 {
		t.Fatalf("响应返回瞬间尚未到延迟时间，不应已完成重启")
	}
	if _, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:          proxy.SchemeXHTTP,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
	}); err != nil {
		t.Fatalf("第二次 SaveSimple 失败: %v", err)
	}
	mgr.WaitPendingReload()
	if got := restarts.Load(); got != 1 {
		t.Fatalf("连续快速保存应合并为 1 次重启，实际 %d 次", got)
	}

	// 3. 延迟重启失败时：自动用备份回滚原文件并写审计日志
	goodBytes, _ := os.ReadFile(cfgPath)
	var failOnce atomic.Bool
	failOnce.Store(true)
	mgr.RestartFn = func() error {
		if failOnce.CompareAndSwap(true, false) {
			return errors.New("restart crashed")
		}
		return nil
	}
	if _, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:          proxy.SchemeVision,
		TargetType:      proxy.TargetSelfSteal,
		SelfStealDomain: "blog.example.com",
	}); err != nil {
		t.Fatalf("SaveSimple 应先返回成功并异步重启: %v", err)
	}
	mgr.WaitPendingReload()
	rolledBackBytes, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(rolledBackBytes, goodBytes) {
		t.Fatalf("延迟重启失败后应自动回滚至上一次成功配置")
	}
	snap, _ := mgr.Snapshot(context.Background())
	if !strings.Contains(snap.LastReloadError, "restart crashed") {
		t.Fatalf("Snapshot 应记录上次延迟重启失败原因，实际=%q", snap.LastReloadError)
	}
	logs, err := aud.Search(context.Background(), audit.Query{Module: "proxy", Limit: 20})
	if err != nil {
		t.Fatalf("查询审计日志失败: %v", err)
	}
	foundRollback := false
	for _, item := range logs.Items {
		if item.Action == "xray_restart_rollback" {
			foundRollback = true
		}
	}
	if !foundRollback {
		t.Fatalf("审计日志缺少 xray_restart_rollback 记录: %+v", logs.Items)
	}
}

func TestProxyHTTPRoutes(t *testing.T) {
	st, aud, mgr, _ := newTestEnv(t)
	defer mgr.WaitPendingReload()

	seedSite(t, st, "blog.example.com", true, false, true)
	seedSite(t, st, "panel.example.com", true, true, true)

	srv, err := api.NewServer(api.Options{
		Store: st,
		Audit: aud,
		Proxy: proxy.NewHandler(mgr, nil),
	})
	if err != nil {
		t.Fatalf("NewServer 失败: %v", err)
	}

	// 未登录拦截 401
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/testpanel/api/proxy/xray", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录请求应返回 401，实际 %d", rec.Code)
	}

	// 登录获取会话 Cookie
	token, _, err := st.CreateSession(context.Background(), "admin", "127.0.0.1", false, "127.0.0.1", config.DefaultSessionIdleMinutes)
	if err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	cookie := &http.Cookie{Name: "vpshub_session", Value: token}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "/testpanel"+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-VPSHub-Request", "1")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}

	// GET 初始状态
	w := doReq(http.MethodGet, "/api/proxy/xray", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("GET 初始状态异常: code=%d body=%s", w.Code, w.Body.String())
	}

	// POST generate
	w = doReq(http.MethodPost, "/api/proxy/xray/generate", map[string]any{})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"public_key"`) {
		t.Fatalf("POST generate 异常: code=%d body=%s", w.Code, w.Body.String())
	}

	// POST simple 拦截面板域名 -> 400
	w = doReq(http.MethodPost, "/api/proxy/xray/simple", map[string]any{
		"scheme":            "vision",
		"target_type":       "self_steal",
		"self_steal_domain": "panel.example.com",
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("面板域名应返回 400，实际 %d body=%s", w.Code, w.Body.String())
	}

	// POST simple 正常保存公开站点
	w = doReq(http.MethodPost, "/api/proxy/xray/simple", map[string]any{
		"scheme":            "vision",
		"target_type":       "self_steal",
		"self_steal_domain": "blog.example.com",
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reload_scheduled":true`) {
		t.Fatalf("POST simple 异常: code=%d body=%s", w.Code, w.Body.String())
	}

	// POST raw 仅校验
	w = doReq(http.MethodPost, "/api/proxy/xray/raw", map[string]any{
		"raw_json":      m1EmptyConfig,
		"validate_only": true,
	})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"validate_only":true`) {
		t.Fatalf("POST raw validate_only 异常: code=%d body=%s", w.Code, w.Body.String())
	}
}

func TestValidateCommandPassesFormatJSON(t *testing.T) {
	_, _, mgr, _ := newTestEnv(t)
	defer mgr.WaitPendingReload()

	fakeXray := filepath.Join(t.TempDir(), "fake-xray")
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	// 模拟真实 Xray：必须同时具备 -format json 且配置路径以 .json 结尾，否则模拟 Failed to get format 报错退出。
	script := `#!/bin/sh
printf '%s\n' "$@" > "` + argsFile + `"
fmt=""
cfg=""
while [ $# -gt 0 ]; do
  case "$1" in
    -format) fmt="$2"; shift 2 ;;
    -c|-config) cfg="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$fmt" != "json" ]; then
  echo "core: missing -format json" >&2
  exit 1
fi
case "$cfg" in
  *.json) exit 0 ;;
  *) echo "core: Failed to get format of $cfg" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(fakeXray, []byte(script), 0o755); err != nil {
		t.Fatalf("写入 fake-xray 失败: %v", err)
	}
	mgr.XrayBin = fakeXray
	mgr.ValidateFn = nil

	if _, err := mgr.SaveSimple(context.Background(), proxy.SimpleSaveRequest{
		Scheme:         proxy.SchemeVision,
		TargetType:     proxy.TargetExternal,
		ExternalTarget: "www.microsoft.com:443",
	}); err != nil {
		t.Fatalf("SaveSimple 通过 fake-xray 校验失败: %v", err)
	}
	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("读取 fake-xray 参数失败: %v", err)
	}
	got := strings.Fields(string(rawArgs))
	if len(got) != 6 || got[0] != "run" || got[1] != "-test" || got[2] != "-format" || got[3] != "json" || got[4] != "-c" || !strings.HasSuffix(got[5], ".tmp.json") {
		t.Fatalf("xray 校验命令参数不符合预期（必须带 -format json -c *.tmp.json），实际 args=%q", got)
	}
}
