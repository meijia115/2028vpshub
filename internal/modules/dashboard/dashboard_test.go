package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

func TestParseCPUStatAndPercent(t *testing.T) {
	raw1 := "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 100 0 50 800 50 0 0 0 0 0\n"
	raw2 := "cpu  150 0 100 850 50 0 0 0 0 0\n"
	c1, err := ParseCPUStat(raw1)
	if err != nil {
		t.Fatalf("ParseCPUStat(1) failed: %v", err)
	}
	c2, err := ParseCPUStat(raw2)
	if err != nil {
		t.Fatalf("ParseCPUStat(2) failed: %v", err)
	}
	pct := CalcCPUPercent(c1, c2)
	// total delta = 150, idle delta = 50 -> 66.7%
	if pct < 66.0 || pct > 67.5 {
		t.Fatalf("unexpected cpu pct: %v", pct)
	}
}

func TestParseMemInfoAndWarnings(t *testing.T) {
	raw := `MemTotal:        1000000 kB
MemFree:           50000 kB
MemAvailable:     100000 kB
SwapTotal:             0 kB
SwapFree:              0 kB
`
	mem := ParseMemInfo(raw)
	if mem.TotalBytes != 1000000*1024 {
		t.Fatalf("unexpected MemTotal: %d", mem.TotalBytes)
	}
	if mem.UsedPercent != 90.0 {
		t.Fatalf("expected 90.0%%, got %.1f%%", mem.UsedPercent)
	}
	warns := EvaluateWarnings(mem, DiskInfo{TotalBytes: 100, UsedPercent: 50})
	codes := map[string]bool{}
	for _, w := range warns {
		codes[w.Code] = true
	}
	if !codes["low_mem_no_swap"] || !codes["high_mem_usage"] {
		t.Fatalf("expected low_mem_no_swap and high_mem_usage warnings, got %+v", warns)
	}
}

func TestParseUptimeLoadAndNetDev(t *testing.T) {
	if u := ParseUptime("12345.67 9999.0"); u != 12345 {
		t.Fatalf("unexpected uptime: %d", u)
	}
	la := ParseLoadAvg("0.12 0.34 0.56 1/200 1234")
	if la.One != 0.12 || la.Five != 0.34 || la.Fifteen != 0.56 {
		t.Fatalf("unexpected loadavg: %+v", la)
	}
	rawNet := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000000 100 0 0 0 0 0 0 1000000 100 0 0 0 0 0 0
  eth0: 2048 10 0 0 0 0 0 0 4096 20 0 0 0 0 0 0
  ens4: 1024 5 0 0 0 0 0 0 512 3 0 0 0 0 0 0
`
	nc := ParseNetDev(rawNet)
	if nc.RxBytes != 3072 || nc.TxBytes != 4608 {
		t.Fatalf("unexpected net counters (lo should be excluded): %+v", nc)
	}
}

func TestBBRHelpersAndAtomicWrite(t *testing.T) {
	if !KernelSupportsBBR("6.1.0-28-amd64") || !KernelSupportsBBR("4.9.0") {
		t.Fatal("expected kernel >= 4.9 to support BBR")
	}
	if KernelSupportsBBR("3.10.0-1160.el7") || KernelSupportsBBR("4.8.15") {
		t.Fatal("expected kernel < 4.9 to be rejected")
	}
	cfg := RenderBBRConfig()
	if err := ValidateBBRConfig(cfg); err != nil {
		t.Fatalf("ValidateBBRConfig failed: %v", err)
	}
	if err := ValidateBBRConfig("net.core.default_qdisc = pfifo_fast"); err == nil {
		t.Fatal("expected invalid BBR config to fail validation")
	}

	tmp := t.TempDir()
	confPath := filepath.Join(tmp, "99-vpshub-bbr.conf")
	var called []string
	opt := &Optimizer{
		BBRConfPath: confPath,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			called = append(called, name+" "+strings.Join(args, " "))
			return []byte("ok"), nil
		},
	}
	if _, err := opt.EnableBBR(context.Background()); err != nil {
		t.Fatalf("EnableBBR failed: %v", err)
	}
	b, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("expected bbr conf written: %v", err)
	}
	if !strings.Contains(string(b), "tcp_congestion_control = bbr") {
		t.Fatalf("unexpected bbr conf content: %s", string(b))
	}
	if len(called) != 1 || !strings.HasPrefix(called[0], "sysctl -p ") {
		t.Fatalf("expected sysctl -p invocation, got %v", called)
	}
}

func TestSwapHelpers(t *testing.T) {
	if mb, err := ParseSwapPreset("2G", 0); err != nil || mb != 2048 {
		t.Fatalf("expected 2048 MB, got %d (%v)", mb, err)
	}
	if mb, err := ParseSwapPreset("off", 0); err != nil || mb != 0 {
		t.Fatalf("expected 0 MB for off, got %d (%v)", mb, err)
	}
	if _, err := ParseSwapPreset("custom", 64); err == nil {
		t.Fatal("expected tiny custom swap to fail validation")
	}

	orig := "UUID=abc / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"
	disabled := UpdateFstabSwapEntry(orig, "/swapfile", false)
	if strings.Contains(disabled, "/swapfile") || !strings.Contains(disabled, "UUID=abc") {
		t.Fatalf("unexpected fstab after disable: %q", disabled)
	}
	enabled := UpdateFstabSwapEntry(disabled, "/swapfile", true)
	if strings.Count(enabled, "/swapfile none swap sw 0 0") != 1 {
		t.Fatalf("unexpected fstab after enable: %q", enabled)
	}

	swapsRaw := "Filename\tType\tSize\tUsed\tPriority\n/swapfile file 2097148 0 -2\n"
	entries := ParseProcSwaps(swapsRaw)
	if len(entries) != 1 || entries[0].Filename != "/swapfile" || entries[0].SizeBytes != 2097148*1024 {
		t.Fatalf("unexpected swap entries: %+v", entries)
	}
}

func TestOnboardingPersistenceAndServiceControl(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer st.Close()
	if _, _, err := st.EnsureDefaults(context.Background(), store.Defaults{AdminPassword: "Password123!"}); err != nil {
		t.Fatalf("EnsureDefaults failed: %v", err)
	}
	aud := audit.New(st)

	var lastCmd string
	h := NewHandler(st, aud, func(r *http.Request) (string, string) { return "admin", "127.0.0.1" })
	h.SysRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		lastCmd = name + " " + strings.Join(args, " ")
		if len(args) > 0 && args[0] == "show" {
			return []byte("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123\n"), nil
		}
		return nil, nil
	}

	// 关闭引导条
	req := httptest.NewRequest(http.MethodPut, "/api/dashboard/onboarding", bytes.NewBufferString(`{"open":false}`))
	rec := httptest.NewRecorder()
	h.HandleOnboarding(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	settings, _ := st.LoadSettings(context.Background())
	if !settings.OnboardingDismissed {
		t.Fatal("expected onboarding_dismissed persisted as true")
	}

	// 禁止直接停止 vpshub 面板自身
	if _, _, err := ValidateBaseServiceAction("vpshub", "stop"); err == nil {
		t.Fatal("expected stopping vpshub panel to be rejected")
	}
	// 允许重启 caddy
	req2 := httptest.NewRequest(http.MethodPost, "/api/dashboard/services/caddy/action", bytes.NewBufferString(`{"action":"restart"}`))
	req2.SetPathValue("id", "caddy")
	rec2 := httptest.NewRecorder()
	h.HandleControlService(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on caddy restart, got %d: %s", rec2.Code, rec2.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp)
	if resp["ok"] != true {
		t.Fatalf("unexpected response: %s", rec2.Body.String())
	}
	if !strings.Contains(lastCmd, "show caddy.service") {
		t.Fatalf("expected status refresh after action, lastCmd=%s", lastCmd)
	}
}
