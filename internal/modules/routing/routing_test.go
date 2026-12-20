package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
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
	"github.com/meijia115/2028vpshub/internal/modules/firewall"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestRenderDaeConfigNoGeoipAndHysteriaLinkage(t *testing.T) {
	// 1) 默认 upstream_supports_ipv6 = false：*_v6 -> block，IPv4 -> cdn_out
	cfg, err := RenderDaeConfig(
		"socks5://user:pass@1.2.3.4:1080",
		"info",
		HysteriaPortInfo{
			Configured:  true,
			MainPort:    4433,
			PortHopping: true,
			HopStart:    20000,
			HopEnd:      50000,
		},
		[]int{18443, 2222, 443, 22, 2222, 80},
		[]string{"cloudflare", "fastly", "custom", "cloudflare_v6", "fastly_v6", "custom_v6"},
		false,
	)
	if err != nil {
		t.Fatalf("RenderDaeConfig failed: %v", err)
	}

	// 必须零依赖外部 geoip.dat
	if strings.Contains(cfg, "geoip:private") {
		t.Fatalf("config.dae must NOT contain geoip:private:\n%s", cfg)
	}
	// 不得把 xray / hysteria 写进 pname -> must_direct，避免代理转发的 CDN 出站无法命中 cdn_out
	for _, line := range strings.Split(cfg, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "pname(") {
			if strings.Contains(trim, "xray") || strings.Contains(trim, "hysteria") {
				t.Fatalf("pname rule must NOT contain xray or hysteria: %s", trim)
			}
		}
	}
	mustContain := []string{
		"pname(NetworkManager, systemd-resolved, caddy, vpshub) -> must_direct",
		"l4proto(tcp) && sport(22, 80, 443, 2222, 18443) -> must_direct",
		"l4proto(udp) && sport(4433, 20000-50000) -> must_direct",
		"dip(10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, '::1/128', 'fc00::/7', 'fe80::/10') -> direct",
		"dip(224.0.0.0/3, 'ff00::/8') -> direct",
		"dport(53) -> must_direct",
		`dip(ext:"cdn.dat:cloudflare_v6", ext:"cdn.dat:fastly_v6", ext:"cdn.dat:custom_v6") -> block`,
		`dip(ext:"cdn.dat:cloudflare", ext:"cdn.dat:fastly", ext:"cdn.dat:custom") -> cdn_out`,
		"fallback: direct",
	}
	for _, want := range mustContain {
		if !strings.Contains(cfg, want) {
			t.Errorf("missing expected line %q in config:\n%s", want, cfg)
		}
	}
	// 空 akamai 不得被引用
	if strings.Contains(cfg, `ext:"cdn.dat:akamai"`) {
		t.Errorf("empty akamai tag should not be referenced:\n%s", cfg)
	}

	// 2) 开启 upstream_supports_ipv6 = true：IPv4 与 *_v6 统一走 cdn_out，不出现 block
	cfgV6, err := RenderDaeConfig(
		"socks5://user:pass@1.2.3.4:1080",
		"info",
		HysteriaPortInfo{},
		[]int{18443, 22},
		[]string{"cloudflare", "fastly", "cloudflare_v6", "fastly_v6"},
		true,
	)
	if err != nil {
		t.Fatalf("RenderDaeConfig v6 enabled failed: %v", err)
	}
	if strings.Contains(cfgV6, "-> block") {
		t.Fatalf("should NOT block ipv6 cdn when upstream_supports_ipv6=true:\n%s", cfgV6)
	}
	wantUnified := `dip(ext:"cdn.dat:cloudflare", ext:"cdn.dat:fastly", ext:"cdn.dat:cloudflare_v6", ext:"cdn.dat:fastly_v6") -> cdn_out`
	if !strings.Contains(cfgV6, wantUnified) {
		t.Fatalf("expected unified v4+v6 cdn_out rule, got:\n%s", cfgV6)
	}

	// 拒绝注入字符
	for _, bad := range []string{
		"socks5://a:b@host:1080'\nrouting{}",
		"socks5://a:b@host:1080\nbad",
		"ftp://host:21",
	} {
		if _, err := RenderDaeConfig(bad, "info", HysteriaPortInfo{}, nil, nil, false); err == nil {
			t.Errorf("expected error for malicious/unsupported node link %q", bad)
		}
	}
}

func TestGeoIPListProtobufRoundTrip(t *testing.T) {
	data, tags, err := EncodeGeoIPList(map[string][]string{
		"cloudflare": {"104.16.0.5/13", "104.16.0.0/13", "2606:4700::1/32"},
		"fastly":     {"151.101.0.0/16"},
		"akamai":     {},
		"custom":     {"23.0.0.1/12"},
	})
	if err != nil {
		t.Fatalf("EncodeGeoIPList failed: %v", err)
	}
	wantTags := "cloudflare,fastly,custom,cloudflare_v6"
	if strings.Join(tags, ",") != wantTags {
		t.Fatalf("unexpected active tags: got %v want %s", tags, wantTags)
	}

	groups, err := DecodeGeoIPList(data)
	if err != nil {
		t.Fatalf("DecodeGeoIPList failed: %v", err)
	}
	if len(groups) != 4 {
		t.Fatalf("expected 4 split v4/v6 groups, got %d", len(groups))
	}
	if groups[0].CountryCode != "CLOUDFLARE" || len(groups[0].CIDRs) != 1 {
		t.Fatalf("unexpected CLOUDFLARE v4 group: %+v", groups[0])
	}
	// 主机位须已被清零为 104.16.0.0/13
	if got := net.IP(groups[0].CIDRs[0].IP).String(); got != "104.16.0.0" || groups[0].CIDRs[0].Prefix != 13 {
		t.Fatalf("expected masked 104.16.0.0/13, got %s/%d", got, groups[0].CIDRs[0].Prefix)
	}
	if groups[2].CountryCode != "CUSTOM" || len(groups[2].CIDRs) != 1 {
		t.Fatalf("unexpected CUSTOM v4 group: %+v", groups[2])
	}
	if groups[3].CountryCode != "CLOUDFLARE_V6" || len(groups[3].CIDRs) != 1 {
		t.Fatalf("unexpected CLOUDFLARE_V6 group: %+v", groups[3])
	}
	if len(groups[3].CIDRs[0].IP) != 16 || groups[3].CIDRs[0].Prefix != 32 {
		t.Fatalf("expected IPv6 16-byte /32 CIDR, got len=%d prefix=%d", len(groups[3].CIDRs[0].IP), groups[3].CIDRs[0].Prefix)
	}
}

func TestDaePrecheckBlockAndLifecycleBranches(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "dae")
	cfgPath := filepath.Join(dir, "config.dae")
	datPath := filepath.Join(dir, "cdn.dat")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1) 内核低于 5.17 应拦截
	mgr := NewDaeManager(st, audit.New(st), nil)
	mgr.BinaryPath = bin
	mgr.ConfigPath = cfgPath
	mgr.CDNDatPath = datPath
	mgr.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{KernelRelease: "5.10.0-28-amd64", KernelMajor: 5, KernelMinor: 10, HasBTF: true}
	}
	if _, err := mgr.SaveAndApply(ctx, SaveDaeRequest{Enabled: true, NodeLink: "socks5://1.2.3.4:1080"}); err == nil {
		t.Fatal("expected precheck block for kernel 5.10")
	}

	// 2) 通过预检 + 服务未运行 -> systemctl enable --now dae + chmod 0600
	var cmds []string
	var active bool
	mgr.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{KernelRelease: "6.1.0-28-amd64", KernelMajor: 6, KernelMinor: 1, HasBTF: true}
	}
	mgr.ServiceActiveFn = func() (bool, string) {
		if active {
			return true, "active"
		}
		return false, "inactive"
	}
	mgr.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return []byte("ok"), nil
	}
	snap, err := mgr.SaveAndApply(ctx, SaveDaeRequest{Enabled: true, NodeLink: "socks5://1.2.3.4:1080"})
	if err != nil {
		t.Fatalf("SaveAndApply enable failed: %v", err)
	}
	if !snap.ConfigPermOK || snap.ConfigPerm != "0600" {
		t.Fatalf("expected config perm 0600, got %s (ok=%v)", snap.ConfigPerm, snap.ConfigPermOK)
	}
	if !hasPrefixCmd(cmds, "systemctl enable --now dae.service") {
		t.Fatalf("expected systemctl enable --now when inactive, got %v", cmds)
	}

	// 3) 服务已在运行 -> dae reload 热重载
	cmds = nil
	active = true
	if _, err := mgr.SaveAndApply(ctx, SaveDaeRequest{Enabled: true, NodeLink: "socks5://5.6.7.8:1080"}); err != nil {
		t.Fatalf("SaveAndApply reload failed: %v", err)
	}
	if !hasSuffixCmd(cmds, "reload") {
		t.Fatalf("expected dae reload when active, got %v", cmds)
	}

	// 4) 关闭分流 -> systemctl disable --now dae
	cmds = nil
	if _, err := mgr.SaveAndApply(ctx, SaveDaeRequest{Enabled: false}); err != nil {
		t.Fatalf("SaveAndApply disable failed: %v", err)
	}
	if !hasPrefixCmd(cmds, "systemctl disable --now dae.service") {
		t.Fatalf("expected systemctl disable --now on disable, got %v", cmds)
	}
}

func TestUpdateCDNListsNoSilentFallbackAndRollback(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	_ = st.SetSetting(ctx, "panel.preferred_source", "alwaysdata")

	sampleMD := `# dae CDN IP
<!-- CLOUDFLARE:START -->
` + "```text\n104.16.0.0/13\n2606:4700::/32\n```" + `
<!-- CLOUDFLARE:END -->
<!-- FASTLY:START -->
` + "```text\n151.101.0.0/16\n```" + `
<!-- FASTLY:END -->
<!-- AKAMAI:START -->
` + "```text\n# comment only\n```" + `
<!-- AKAMAI:END -->
`
	sum := sha256.Sum256([]byte(sampleMD))
	goodSHAFile := hex.EncodeToString(sum[:]) + "  dae-cdn-ips.md\n"
	badSHAFile := strings.Repeat("0", 64) + "  dae-cdn-ips.md\n"

	var githubHits atomic.Int32
	var serveBadSHA atomic.Bool

	alwaysdataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusBadGateway)
	}))
	defer alwaysdataSrv.Close()

	githubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		githubHits.Add(1)
		switch r.URL.Path {
		case "/raw/main/lists/lists-sha256.txt":
			if serveBadSHA.Load() {
				_, _ = w.Write([]byte(badSHAFile))
			} else {
				_, _ = w.Write([]byte(goodSHAFile))
			}
		case "/raw/main/lists/dae-cdn-ips.md":
			_, _ = w.Write([]byte(sampleMD))
		default:
			http.NotFound(w, r)
		}
	}))
	defer githubSrv.Close()

	dl := verify.NewDownloader(nil)
	dl.AlwaysdataBaseURL = alwaysdataSrv.URL + "/"
	dl.GitHubBaseURL = githubSrv.URL + "/"

	dir := t.TempDir()
	bin := filepath.Join(dir, "dae")
	_ = os.WriteFile(bin, []byte("fake"), 0o755)
	cfgPath := filepath.Join(dir, "config.dae")
	datPath := filepath.Join(dir, "cdn.dat")

	mgr := NewDaeManager(st, audit.New(st), dl)
	mgr.BinaryPath = bin
	mgr.ConfigPath = cfgPath
	mgr.CDNDatPath = datPath
	mgr.HostProbe = func() appstore.HostFacts {
		return appstore.HostFacts{KernelRelease: "6.1.0", KernelMajor: 6, KernelMinor: 1, HasBTF: true}
	}
	mgr.ServiceActiveFn = func() (bool, string) { return true, "active" }
	var failValidate atomic.Bool
	mgr.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) >= 1 && args[0] == "validate" && failValidate.Load() {
			return []byte("syntax error"), errors.New("exit 1")
		}
		return []byte("ok"), nil
	}

	// 先保存自定义 CIDR
	if _, err := mgr.SaveCustomCIDRs(ctx, []string{"23.0.0.0/12"}, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("SaveCustomCIDRs failed: %v", err)
	}

	// 1) 首选源 alwaysdata 502 时绝不静默请求 GitHub
	_, err := mgr.UpdateCDNLists(ctx, "", "admin", "127.0.0.1")
	var re *RoutingError
	if !errors.As(err, &re) || re.Code != "SOURCE_UNREACHABLE" || re.SuggestedFallback != "github" {
		t.Fatalf("expected SOURCE_UNREACHABLE suggesting github, got %v", err)
	}
	if githubHits.Load() != 0 {
		t.Fatalf("must NOT silently hit github fallback, hits=%d", githubHits.Load())
	}

	// 2) SHA-256 不匹配必须拦截
	serveBadSHA.Store(true)
	if _, err := mgr.UpdateCDNLists(ctx, "github", "admin", "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	serveBadSHA.Store(false)

	// 3) 显式切源成功，保留 custom CIDR，并写入有效 cdn.dat
	snap, err := mgr.UpdateCDNLists(ctx, "github", "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("explicit github update failed: %v", err)
	}
	if snap.CDNListMeta.GroupCounts["cloudflare"] != 2 || snap.CDNListMeta.GroupCounts["fastly"] != 1 || snap.CDNListMeta.GroupCounts["custom"] != 1 {
		t.Fatalf("unexpected group counts: %+v", snap.CDNListMeta.GroupCounts)
	}
	goodDatBytes, _ := os.ReadFile(datPath)
	groups, err := DecodeGeoIPList(goodDatBytes)
	if err != nil || len(groups) != 4 {
		t.Fatalf("expected 4 non-empty split v4/v6 groups in cdn.dat, got len=%d err=%v", len(groups), err)
	}

	// 4) 启用配置后，如果后续更新触发 validate 失败，必须双文件回滚
	if _, err := mgr.SaveAndApply(ctx, SaveDaeRequest{Enabled: true, NodeLink: "socks5://1.2.3.4:1080"}); err != nil {
		t.Fatalf("SaveAndApply failed: %v", err)
	}
	origCfg, _ := os.ReadFile(cfgPath)
	origDat, _ := os.ReadFile(datPath)

	failValidate.Store(true)
	_, err = mgr.SaveCustomCIDRs(ctx, []string{"23.0.0.0/12", "1.1.1.0/24"}, "admin", "127.0.0.1")
	if err == nil {
		t.Fatal("expected validate error to fail and rollback")
	}
	afterCfg, _ := os.ReadFile(cfgPath)
	afterDat, _ := os.ReadFile(datPath)
	if string(afterCfg) != string(origCfg) || string(afterDat) != string(origDat) {
		t.Fatal("expected both config.dae and cdn.dat to roll back identically")
	}
}

func TestNodeConnectivityCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
	}()

	mgr := NewDaeManager(nil, nil, nil)
	res, err := mgr.TestNodeConnectivity(context.Background(), "socks5://"+ln.Addr().String())
	if err != nil || !res.OK {
		t.Fatalf("expected TCP reachable ok, got res=%+v err=%v", res, err)
	}

	udpRes, err := mgr.TestNodeConnectivity(context.Background(), "hysteria2://pw@127.0.0.1:4433#test")
	if err != nil || !udpRes.OK || udpRes.Transport != "udp" || !strings.Contains(udpRes.Message, "QUIC") {
		t.Fatalf("unexpected udp test result: %+v err=%v", udpRes, err)
	}
}

func TestTrafficRebootCompensationAndCycleReset(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dir := t.TempDir()
	netDev := filepath.Join(dir, "net_dev")
	routeFile := filepath.Join(dir, "route")
	nftFile := filepath.Join(dir, "guard.nft")
	nftConf := filepath.Join(dir, "nftables.conf")

	writeNetDev := func(eth0TX, tun0TX uint64) {
		content := "Inter-|   Receive                                                |  Transmit\n" +
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n" +
			"  eth0: 500 1 0 0 0 0 0 0 " + itoaU64(eth0TX) + " 1 0 0 0 0 0 0\n" +
			"  tun0: 500 1 0 0 0 0 0 0 " + itoaU64(tun0TX) + " 1 0 0 0 0 0 0\n"
		if err := os.WriteFile(netDev, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)
	g := NewTrafficGuard(st, audit.New(st))
	g.ProcNetDevPath = netDev
	g.ProcRoutePath = routeFile
	g.GuardNFTPath = nftFile
	g.NFTMainConfPath = nftConf
	g.NowFn = func() time.Time { return now }
	g.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) { return []byte("ok"), nil }
	_, err := g.SaveConfig(ctx, TrafficConfig{
		ResetDay:          1,
		LimitGiB:          10,
		WarningThresholds: []int{80, 90},
		OverLimitAction:   ActionAlertOnly,
		Interface:         "eth0",
	}, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	const gb = uint64(1024 * 1024 * 1024)
	// 首次基线：100 GiB（不应计入当月）
	writeNetDev(100*gb, 999*gb)
	snap, err := g.SampleOnce(ctx)
	if err != nil || snap.AccumulatedTXBytes != 0 {
		t.Fatalf("baseline should start at 0, got %d err=%v", snap.AccumulatedTXBytes, err)
	}

	// 正常增长 +2 GiB
	writeNetDev(102*gb, 999*gb)
	snap, err = g.SampleOnce(ctx)
	if err != nil || snap.AccumulatedTXBytes != 2*gb {
		t.Fatalf("expected 2 GiB, got %d err=%v", snap.AccumulatedTXBytes, err)
	}

	// 模拟 VPS 重启：内核 TX 计数器归零后跑到 1 GiB -> 总计应为 3 GiB
	writeNetDev(1*gb, 0)
	snap, err = g.SampleOnce(ctx)
	if err != nil || snap.AccumulatedTXBytes != 3*gb {
		t.Fatalf("reboot compensation failed: expected 3 GiB, got %d err=%v", snap.AccumulatedTXBytes, err)
	}

	// 跨到次月重置日 -> 自动归零
	g.setGuardActive(ctx, true)
	now = time.Date(2027, 1, 1, 0, 5, 0, 0, time.Local)
	writeNetDev(5*gb, 0)
	snap, err = g.SampleOnce(ctx)
	if err != nil {
		t.Fatalf("rollover sample failed: %v", err)
	}
	if snap.CycleKey != "2027-01-01" || snap.AccumulatedTXBytes != 0 || snap.GuardActive {
		t.Fatalf("expected rollover reset and guard release, got key=%s tx=%d guard=%v", snap.CycleKey, snap.AccumulatedTXBytes, snap.GuardActive)
	}
}

func TestTrafficAlertDedupAndNFTGuardAntiLockout(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dir := t.TempDir()
	netDev := filepath.Join(dir, "net_dev")
	nftFile := filepath.Join(dir, "vpshub_traffic_guard.nft")
	nftConf := filepath.Join(dir, "nftables.conf")
	_ = os.WriteFile(nftConf, []byte("#!/usr/sbin/nft -f\nflush ruleset\n"), 0o644)

	writeNetDev := func(tx uint64) {
		content := "Inter-| Receive | Transmit\n face |bytes p e d f fr c m|bytes p e d f c ca co\n" +
			"  eth0: 0 0 0 0 0 0 0 0 " + itoaU64(tx) + " 0 0 0 0 0 0 0\n"
		_ = os.WriteFile(netDev, []byte(content), 0o644)
	}

	var events []string
	var nftApplied atomic.Bool
	g := NewTrafficGuard(st, audit.New(st))
	g.ProcNetDevPath = netDev
	g.GuardNFTPath = nftFile
	g.NFTMainConfPath = nftConf
	g.NowFn = func() time.Time { return time.Date(2026, 12, 5, 10, 0, 0, 0, time.Local) }
	g.ProtectedPortsFn = func(ctx context.Context) firewall.ProtectedPorts {
		return firewall.ProtectedPorts{SSHPorts: []int{2222}, PanelPort: 18443}
	}
	g.AlertFn = func(ctx context.Context, event, subject, body string, attachments ...notify.Attachment) error {
		if event != notify.EventTrafficWarning {
			t.Errorf("unexpected alert event %q", event)
		}
		// 100% 告警必须在 nftables 阻断应用前发出
		if strings.Contains(subject, "100%") && nftApplied.Load() {
			t.Errorf("100%% alert must be sent BEFORE blocking outbound")
		}
		events = append(events, subject)
		return nil
	}
	g.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" && len(args) == 2 && args[0] == "-f" {
			nftApplied.Store(true)
		}
		return []byte("ok"), nil
	}

	const gb = uint64(1024 * 1024 * 1024)
	writeNetDev(0)
	_, err := g.SaveConfig(ctx, TrafficConfig{
		ResetDay:          1,
		LimitGiB:          10,
		WarningThresholds: []int{80, 90},
		OverLimitAction:   ActionBlockOutbound,
		Interface:         "eth0",
	}, "admin", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// 82% -> 触发 80% 一次
	writeNetDev(8*gb + 200*1024*1024)
	_, _ = g.SampleOnce(ctx)
	_, _ = g.SampleOnce(ctx) // 重复采样不得重复告警
	if len(events) != 1 || !strings.Contains(events[0], "80%") {
		t.Fatalf("expected single 80%% alert, got %v", events)
	}

	// 105% -> 触发 90% + 100% 并应用 nftables 阻断
	writeNetDev(10*gb + 500*1024*1024)
	snap, err := g.SampleOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || !snap.GuardActive {
		t.Fatalf("expected 3 alerts and guard active, got events=%v active=%v", events, snap.GuardActive)
	}

	// 检查幂等原子头与防锁死端口
	nftBytes, err := os.ReadFile(nftFile)
	if err != nil {
		t.Fatalf("read guard nft: %v", err)
	}
	nftText := string(nftBytes)
	for _, want := range []string{
		"table inet vpshub_traffic_guard\ndelete table inet vpshub_traffic_guard",
		`oifname "lo" accept`,
		"tcp sport 2222 accept",
		"tcp sport 18443 accept",
		"counter drop",
	} {
		if !strings.Contains(nftText, want) {
			t.Errorf("missing %q in guard nft:\n%s", want, nftText)
		}
	}
	confBytes, _ := os.ReadFile(nftConf)
	if !strings.Contains(string(confBytes), `include "`+nftFile+`"`) {
		t.Fatalf("expected include in nftables.conf, got:\n%s", string(confBytes))
	}

	// 手动解除限流保护
	snap, err = g.ReleaseGuard(ctx, "admin", "127.0.0.1")
	if err != nil || snap.GuardActive {
		t.Fatalf("expected guard released, got active=%v err=%v", snap.GuardActive, err)
	}
	if _, err := os.Stat(nftFile); !os.IsNotExist(err) {
		t.Fatalf("expected guard nft file removed after release")
	}
	confBytes, _ = os.ReadFile(nftConf)
	if strings.Contains(string(confBytes), nftFile) {
		t.Fatalf("expected include removed from nftables.conf, got:\n%s", string(confBytes))
	}
}

func hasPrefixCmd(cmds []string, prefix string) bool {
	for _, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func hasSuffixCmd(cmds []string, suffix string) bool {
	for _, c := range cmds {
		if strings.HasSuffix(c, suffix) {
			return true
		}
	}
	return false
}

func itoaU64(v uint64) string {
	return (&storeNumber{v: v}).String()
}

type storeNumber struct{ v uint64 }

func (n *storeNumber) String() string {
	if n.v == 0 {
		return "0"
	}
	var buf [32]byte
	i := len(buf)
	x := n.v
	for x > 0 {
		i--
		buf[i] = byte('0' + x%10)
		x /= 10
	}
	return string(buf[i:])
}
