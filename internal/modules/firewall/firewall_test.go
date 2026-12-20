package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

func TestParsePortSpecAndValidation(t *testing.T) {
	pr, norm, err := ParsePortSpec("443")
	if err != nil || norm != "443" || !pr.Contains(443) {
		t.Fatalf("unexpected single port result: %+v %q %v", pr, norm, err)
	}
	pr, norm, err = ParsePortSpec("20000:50000")
	if err != nil || norm != "20000-50000" || !pr.Contains(30000) || pr.Contains(19999) {
		t.Fatalf("unexpected range result: %+v %q %v", pr, norm, err)
	}
	for _, bad := range []string{"", "0", "70000", "500-200", "abc", "1-2-3"} {
		if _, _, err := ParsePortSpec(bad); err == nil {
			t.Fatalf("expected invalid port spec %q to fail", bad)
		}
	}
	if _, err := ValidateProtocol("icmp"); err == nil {
		t.Fatal("expected unsupported protocol to fail")
	}
}

func TestDetectSSHPorts(t *testing.T) {
	tmp := t.TempDir()
	mainCfg := filepath.Join(tmp, "sshd_config")
	dropDir := filepath.Join(tmp, "sshd_config.d")
	_ = os.MkdirAll(dropDir, 0o755)

	// 读不到时回退 22
	if got := DetectSSHPorts(filepath.Join(tmp, "missing"), dropDir); !reflect.DeepEqual(got, []int{22}) {
		t.Fatalf("expected fallback [22], got %v", got)
	}

	_ = os.WriteFile(mainCfg, []byte("# Port 2222\nPort 22022\nMatch User foo\nPort 9999\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dropDir, "10-custom.conf"), []byte("Port 22222 # custom\n"), 0o644)

	got := DetectSSHPorts(mainCfg, dropDir)
	want := []int{22022, 22222}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestRenderNFTablesAtomicHeaderAndLockoutDefense(t *testing.T) {
	pp := ProtectedPorts{SSHPorts: []int{22022}, PanelPort: 18443}
	rules := []store.FirewallRule{
		{Protocol: "tcp", PortSpec: "443", Action: "accept", Comment: "Xray 443"},
		{Protocol: "udp", PortSpec: "20000-50000", Action: "accept", Comment: "Hy2 hop"},
		// 即使数据库中混入试图封禁 SSH 或面板的异常规则，生成层也必须坚决剔除
		{Protocol: "tcp", PortSpec: "22022", Action: "drop", Comment: "bad ssh drop"},
		{Protocol: "tcp", PortSpec: "18443", Action: "drop", Comment: "bad panel drop"},
	}

	out := RenderNFTables(pp, rules)

	// 必须符合首次加载兼容的原子写法
	headerIdx := strings.Index(out, "table inet vpshub\ndelete table inet vpshub\n\ntable inet vpshub {")
	if headerIdx < 0 {
		t.Fatalf("missing atomic recreate header in:\n%s", out)
	}
	if !strings.Contains(out, `tcp dport 22022 accept comment "vpshub-locked-ssh"`) {
		t.Fatalf("missing locked SSH rule in:\n%s", out)
	}
	if !strings.Contains(out, `tcp dport 18443 accept comment "vpshub-locked-panel"`) {
		t.Fatalf("missing locked panel rule in:\n%s", out)
	}
	if strings.Contains(out, "22022 drop") || strings.Contains(out, "18443 drop") {
		t.Fatalf("protected drop rule leaked into nftables output:\n%s", out)
	}
	if !strings.Contains(out, `udp dport 20000-50000 accept comment "Hy2 hop"`) {
		t.Fatalf("missing udp range rule in:\n%s", out)
	}
}

func TestServiceAddDeleteRollbackAndPanelSync(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "fw.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()
	if _, _, err := st.EnsureDefaults(context.Background(), store.Defaults{Port: 18443, AdminPassword: "Password123!"}); err != nil {
		t.Fatalf("EnsureDefaults failed: %v", err)
	}

	sshdCfg := filepath.Join(tmp, "sshd_config")
	_ = os.WriteFile(sshdCfg, []byte("Port 22022\n"), 0o644)
	nftPath := filepath.Join(tmp, "vpshub.nft")

	var cmds []string
	failValidate := false
	failReload := false
	svc := &Service{
		Store:         st,
		NFTPath:       nftPath,
		SSHDConfig:    sshdCfg,
		SSHDConfigDir: filepath.Join(tmp, "empty.d"),
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if len(args) >= 2 && args[0] == "-c" && failValidate {
				return []byte("syntax error"), errors.New("exit 1")
			}
			if len(args) >= 1 && args[0] == "-f" && failReload {
				return []byte("load error"), errors.New("exit 1")
			}
			return nil, nil
		},
	}

	ctx := context.Background()

	// 1. 严禁封禁 SSH 或面板端口（包括包含它的端口段）
	if _, err := svc.AddRule(ctx, "tcp", "22022", "drop", "nope"); err == nil {
		t.Fatal("expected dropping SSH port to be rejected")
	}
	if _, err := svc.AddRule(ctx, "tcp", "18000-19000", "drop", "nope"); err == nil {
		t.Fatal("expected dropping range containing panel port to be rejected")
	}

	// 2. 正常新增 443
	r443, err := svc.AddRule(ctx, "tcp", "443", "accept", "Xray")
	if err != nil {
		t.Fatalf("AddRule 443 failed: %v", err)
	}
	b, _ := os.ReadFile(nftPath)
	if !strings.Contains(string(b), "tcp dport 443 accept") {
		t.Fatalf("expected 443 rule in file:\n%s", string(b))
	}

	// 3. 语法校验失败时不得修改原文件，且应撤销数据库新插入的规则
	failValidate = true
	if _, err := svc.AddRule(ctx, "tcp", "80", "accept", "HTTP"); err == nil {
		t.Fatal("expected AddRule to fail when nft -c -f fails")
	}
	failValidate = false
	rules, _, _ := svc.ListRules(ctx)
	for _, rv := range rules {
		if rv.PortSpec == "80" {
			t.Fatal("expected rule 80 rolled back from DB after validate failure")
		}
	}

	// 4. 加载失败时应自动回滚文件内容
	failReload = true
	if _, err := svc.AddRule(ctx, "udp", "8443", "accept", "test"); err == nil {
		t.Fatal("expected AddRule to fail when nft -f fails")
	}
	failReload = false
	bAfter, _ := os.ReadFile(nftPath)
	if strings.Contains(string(bAfter), "udp dport 8443") {
		t.Fatalf("expected nftables file rolled back, got:\n%s", string(bAfter))
	}

	// 5. 面板修改端口前自动联动放行新端口
	if err := svc.SyncPanelPort(ctx, 29443); err != nil {
		t.Fatalf("SyncPanelPort failed: %v", err)
	}
	bSync, _ := os.ReadFile(nftPath)
	if !strings.Contains(string(bSync), "tcp dport 29443 accept") {
		t.Fatalf("expected new panel port 29443 allowed in nftables:\n%s", string(bSync))
	}

	// 6. 严禁删除 id=0 的系统锁定项；正常删除 443
	if _, err := svc.DeleteRule(ctx, 0); err == nil {
		t.Fatal("expected deleting system locked rule to be forbidden")
	}
	if _, err := svc.DeleteRule(ctx, r443.ID); err != nil {
		t.Fatalf("DeleteRule 443 failed: %v", err)
	}

	// 7. 验证 Hysteria 2 联动 SyncManagedUDPRules 后，生成的 nftables 规则仍保留 TCP 80 与 TCP 443
	err = svc.SyncManagedUDPRules(ctx, nil, []ManagedUDPRule{
		{PortSpec: "443", Comment: "Hysteria 2 主端口（自动联动）"},
		{PortSpec: "20000-50000", Comment: "Hysteria 2 端口跳跃（自动联动）"},
	}, "Hysteria 2")
	if err != nil {
		t.Fatalf("SyncManagedUDPRules failed: %v", err)
	}
	bAfterHy2, _ := os.ReadFile(nftPath)
	outHy2 := string(bAfterHy2)
	if !strings.Contains(outHy2, "tcp dport 80 accept") || !strings.Contains(outHy2, "tcp dport 443 accept") {
		t.Fatalf("SyncManagedUDPRules dropped core TCP 80/443:\n%s", outHy2)
	}
	if !strings.Contains(outHy2, "udp dport 443 accept") || !strings.Contains(outHy2, "udp dport 20000-50000 accept") {
		t.Fatalf("SyncManagedUDPRules missing Hysteria 2 UDP rules:\n%s", outHy2)
	}
}
