package routing

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/firewall"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
	"github.com/meijia115/2028vpshub/internal/modules/proxy"
)

const (
	DefaultTrafficLimitGiB    = 180.0
	DefaultTrafficResetDay    = 1
	DefaultGuardNFTPath       = "/etc/nftables.d/vpshub_traffic_guard.nft"
	DefaultNFTMainConfPath    = "/etc/nftables.conf"
	DefaultTrafficSampleEvery = 60 * time.Second

	ActionAlertOnly     = "alert_only"
	ActionBlockOutbound = "block_outbound"
	ActionShutdown      = "shutdown"

	SettingKeyTrafficGuardUntil = "routing_traffic_guard_until"

	bytesPerGiB = 1024.0 * 1024.0 * 1024.0
)

// TrafficConfig 持久化在 settings 中的月流量防超额策略。
type TrafficConfig struct {
	ResetDay          int       `json:"reset_day"`          // 1–28，默认 1
	LimitGiB          float64   `json:"limit_gib"`          // 默认 180 GiB
	WarningThresholds []int     `json:"warning_thresholds"` // 默认 [80, 90]
	OverLimitAction   string    `json:"over_limit_action"`  // alert_only | block_outbound | shutdown
	Interface         string    `json:"interface"`          // 留空自动探测默认公网网卡
}

// DefaultTrafficConfig 返回默认月流量保护配置。
func DefaultTrafficConfig() TrafficConfig {
	return TrafficConfig{
		ResetDay:          DefaultTrafficResetDay,
		LimitGiB:          DefaultTrafficLimitGiB,
		WarningThresholds: []int{80, 90},
		OverLimitAction:   ActionAlertOnly,
	}
}

// Validate 校验并规范化月流量策略配置。
func (c *TrafficConfig) Validate() error {
	if c.ResetDay < 1 || c.ResetDay > 28 {
		return fmt.Errorf("每月重置日必须在 1–28 之间，当前值：%d", c.ResetDay)
	}
	if c.LimitGiB < 1 || c.LimitGiB > 102400 {
		return fmt.Errorf("月流量上限必须在 1–102400 GiB 之间，当前值：%.2f", c.LimitGiB)
	}
	switch c.OverLimitAction {
	case ActionAlertOnly, ActionBlockOutbound, ActionShutdown:
	default:
		return fmt.Errorf("不支持的超额动作 %q（仅支持 alert_only / block_outbound / shutdown）", c.OverLimitAction)
	}
	seen := map[int]bool{}
	var cleaned []int
	for _, t := range c.WarningThresholds {
		if t < 1 || t > 99 {
			return fmt.Errorf("分级预警阈值必须在 1–99%% 之间，当前值：%d", t)
		}
		if !seen[t] {
			seen[t] = true
			cleaned = append(cleaned, t)
		}
	}
	sort.Ints(cleaned)
	if cleaned == nil {
		cleaned = []int{}
	}
	c.WarningThresholds = cleaned
	c.Interface = strings.TrimSpace(c.Interface)
	return nil
}

// TrafficAlertFn 对接 notify.Service.SendAlert。
type TrafficAlertFn func(ctx context.Context, event, subject, body string, attachments ...notify.Attachment) error

// TrafficSnapshot 返回给前端「分流与防超额 -> 月流量保护」的完整状态。
type TrafficSnapshot struct {
	Config             TrafficConfig        `json:"config"`
	CycleKey           string               `json:"cycle_key"`
	CycleStart         string               `json:"cycle_start"`
	CycleEnd           string               `json:"cycle_end"`
	DaysRemaining      int                  `json:"days_remaining"`
	ActiveInterface    string               `json:"active_interface"`
	DetectedInterface  string               `json:"detected_interface"`
	AccumulatedTXBytes uint64               `json:"accumulated_tx_bytes"`
	UsedGiB            float64              `json:"used_gib"`
	LimitBytes         uint64               `json:"limit_bytes"`
	Percent            float64              `json:"percent"`
	AlertedThresholds  []int                `json:"alerted_thresholds"`
	GuardActive        bool                 `json:"guard_active"`
	GuardAction        string               `json:"guard_action"`
	ProtectedSSHPorts  []int                `json:"protected_ssh_ports"`
	ProtectedPanelPort int                  `json:"protected_panel_port"`
	LastSampledAt      string               `json:"last_sampled_at"`
	History            []TrafficHistoryItem `json:"history"`
}

// TrafficHistoryItem 为历史计费周期摘要行。
type TrafficHistoryItem struct {
	CycleKey           string  `json:"cycle_key"`
	Interface          string  `json:"iface"`
	AccumulatedTXBytes uint64  `json:"accumulated_tx_bytes"`
	UsedGiB            float64 `json:"used_gib"`
	AlertedThresholds  []int   `json:"alerted_thresholds"`
	GuardTriggered     bool    `json:"guard_triggered"`
	GuardAction        string  `json:"guard_action"`
	LastSampledAt      string  `json:"last_sampled_at"`
}

// TrafficGuard 管理模块 6.2 月度出站流量统计、重启防丢计数、告警去重与独立 nftables 阻断表。
type TrafficGuard struct {
	mu               sync.Mutex
	sampleMu         sync.Mutex
	Store            *store.Store
	Audit            *audit.Logger
	ProcNetDevPath   string
	ProcRoutePath    string
	GuardNFTPath     string
	NFTMainConfPath  string
	Run              CmdRunner
	ProtectedPortsFn func(ctx context.Context) firewall.ProtectedPorts
	AlertFn          TrafficAlertFn
	NowFn            func() time.Time
	NFTAvailableFn   func() bool
	SampleInterval   time.Duration

	stopCh chan struct{}
	doneCh chan struct{}
}

// NewTrafficGuard 创建默认系统路径的月流量保护管理器。
func NewTrafficGuard(st *store.Store, aud *audit.Logger) *TrafficGuard {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &TrafficGuard{
		Store:           st,
		Audit:           aud,
		ProcNetDevPath:  "/proc/net/dev",
		ProcRoutePath:   "/proc/net/route",
		GuardNFTPath:    DefaultGuardNFTPath,
		NFTMainConfPath: DefaultNFTMainConfPath,
		Run:             defaultCmdRunner,
		NowFn:           time.Now,
		SampleInterval:  DefaultTrafficSampleEvery,
	}
}

func (g *TrafficGuard) now() time.Time {
	if g.NowFn != nil {
		return g.NowFn()
	}
	return time.Now()
}

func (g *TrafficGuard) run() CmdRunner {
	if g.Run != nil {
		return g.Run
	}
	return defaultCmdRunner
}

func (g *TrafficGuard) guardNFTPath() string {
	if strings.TrimSpace(g.GuardNFTPath) != "" {
		return g.GuardNFTPath
	}
	return DefaultGuardNFTPath
}

func (g *TrafficGuard) nftMainConfPath() string {
	if strings.TrimSpace(g.NFTMainConfPath) != "" {
		return g.NFTMainConfPath
	}
	return DefaultNFTMainConfPath
}

func (g *TrafficGuard) procNetDevPath() string {
	if strings.TrimSpace(g.ProcNetDevPath) != "" {
		return g.ProcNetDevPath
	}
	return "/proc/net/dev"
}

func (g *TrafficGuard) procRoutePath() string {
	if strings.TrimSpace(g.ProcRoutePath) != "" {
		return g.ProcRoutePath
	}
	return "/proc/net/route"
}

func (g *TrafficGuard) protectedPorts(ctx context.Context) firewall.ProtectedPorts {
	if g.ProtectedPortsFn != nil {
		return g.ProtectedPortsFn(ctx)
	}
	pp := firewall.ProtectedPorts{
		SSHPorts: firewall.DetectSSHPorts(firewall.DefaultSSHDConfig, firewall.DefaultSSHDConfigDir),
	}
	if g.Store != nil {
		if s, err := g.Store.LoadSettings(ctx); err == nil {
			pp.PanelPort = s.Port
		}
	}
	return pp
}

// ComputeCycleWindow 按重置日（1–28）计算当前时间所在的计费周期键与起止时间（本地时区）。
func ComputeCycleWindow(now time.Time, resetDay int) (cycleKey string, start, end time.Time, daysLeft int) {
	if resetDay < 1 || resetDay > 28 {
		resetDay = DefaultTrafficResetDay
	}
	loc := now.Location()
	y, m, d := now.Date()
	if d >= resetDay {
		start = time.Date(y, m, resetDay, 0, 0, 0, 0, loc)
		end = time.Date(y, m+1, resetDay, 0, 0, 0, 0, loc)
	} else {
		start = time.Date(y, m-1, resetDay, 0, 0, 0, 0, loc)
		end = time.Date(y, m, resetDay, 0, 0, 0, 0, loc)
	}
	cycleKey = start.Format("2006-01-02")
	rem := end.Sub(now)
	daysLeft = int(rem.Hours() / 24)
	if rem > 0 && rem.Hours() > float64(daysLeft*24) {
		daysLeft++
	}
	if daysLeft < 0 {
		daysLeft = 0
	}
	return cycleKey, start, end, daysLeft
}

// ParseInterfaceTXBytes 从 /proc/net/dev 精确解析指定网卡的 TX 出站字节（第 9 列）。
func ParseInterfaceTXBytes(raw, targetIface string) (uint64, bool) {
	target := strings.TrimSpace(targetIface)
	if target == "" {
		return 0, false
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	lineIdx := 0
	for sc.Scan() {
		lineIdx++
		if lineIdx <= 2 {
			continue
		}
		line := strings.TrimSpace(sc.Text())
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(iface) != target {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			return 0, false
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return 0, false
		}
		return tx, true
	}
	return 0, false
}

// DetectDefaultInterface 自动探测默认公网出口网卡（优先 ip route，回退 /proc/net/route）。
func (g *TrafficGuard) DetectDefaultInterface(ctx context.Context) string {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if out, err := g.run()(cctx, "ip", "-o", "route", "show", "default"); err == nil {
		if iface := proxy.ParseDefaultInterfaceFromIPRoute(string(out)); iface != "" {
			return iface
		}
	}
	if b, err := os.ReadFile(g.procRoutePath()); err == nil {
		if iface := proxy.ParseDefaultInterfaceFromProcRoute(string(b)); iface != "" {
			return iface
		}
	}
	return ""
}

// LoadConfig 读取持久化月流量策略。
func (g *TrafficGuard) LoadConfig(ctx context.Context) TrafficConfig {
	cfg := DefaultTrafficConfig()
	if g.Store == nil {
		return cfg
	}
	if raw, ok, err := g.Store.GetSetting(ctx, SettingKeyTrafficConfig); err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.ResetDay < 1 || cfg.ResetDay > 28 {
		cfg.ResetDay = DefaultTrafficResetDay
	}
	if cfg.LimitGiB < 1 {
		cfg.LimitGiB = DefaultTrafficLimitGiB
	}
	if cfg.OverLimitAction == "" {
		cfg.OverLimitAction = ActionAlertOnly
	}
	if cfg.WarningThresholds == nil {
		cfg.WarningThresholds = []int{80, 90}
	}
	return cfg
}

// SaveConfig 保存月流量保护策略，并立即刷新一次采样状态。
func (g *TrafficGuard) SaveConfig(ctx context.Context, cfg TrafficConfig, actor, clientIP string) (TrafficSnapshot, error) {
	if err := cfg.Validate(); err != nil {
		return TrafficSnapshot{}, err
	}
	if g.Store != nil {
		b, err := json.Marshal(cfg)
		if err != nil {
			return TrafficSnapshot{}, err
		}
		if err := g.Store.SetSetting(ctx, SettingKeyTrafficConfig, string(b)); err != nil {
			return TrafficSnapshot{}, err
		}
	}
	g.audit(ctx, actor, clientIP, "traffic_config_save",
		fmt.Sprintf("已更新月流量策略：重置日=%d，上限=%.2f GiB，预警=%v，100%%动作=%s",
			cfg.ResetDay, cfg.LimitGiB, cfg.WarningThresholds, cfg.OverLimitAction))
	_, _ = g.SampleOnce(ctx)
	return g.Snapshot(ctx)
}

func (g *TrafficGuard) isGuardActive(ctx context.Context) bool {
	if g.Store == nil {
		return false
	}
	raw, ok, err := g.Store.GetSetting(ctx, SettingKeyTrafficGuardOn)
	return err == nil && ok && strings.TrimSpace(raw) == "true"
}

func (g *TrafficGuard) setGuardActive(ctx context.Context, active bool) {
	if g.Store == nil {
		return
	}
	val := "false"
	if active {
		val = "true"
	}
	_ = g.Store.SetSetting(ctx, SettingKeyTrafficGuardOn, val)
	if !active {
		_ = g.Store.SetSetting(ctx, SettingKeyTrafficGuardUntil, "")
	}
}

func (g *TrafficGuard) isGuardPastCycleEnd(ctx context.Context, now time.Time) bool {
	if g.Store == nil {
		return true
	}
	raw, ok, err := g.Store.GetSetting(ctx, SettingKeyTrafficGuardUntil)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return true
	}
	until, perr := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if perr != nil {
		return true
	}
	return !now.Before(until)
}

// RenderTrafficGuardNFT 生成独立幂等原子表 table inet vpshub_traffic_guard：
// - 头部严格包含 table + delete table 幂等原子头，确保重复应用与开机重载不报错。
// - 严格放行回环 lo、全部 SSH 端口与面板端口出站回包、ICMP/ICMPv6，其余出站一律 counter drop。
func RenderTrafficGuardNFT(pp firewall.ProtectedPorts) string {
	sshPorts := pp.SSHPorts
	if len(sshPorts) == 0 {
		sshPorts = []int{22}
	}

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Generated by VPS Hub (Module 6.2 - Traffic Guard)\n")
	b.WriteString("# 仅管理独立表 table inet vpshub_traffic_guard，严格放行 SSH 与面板端口防锁死。\n\n")
	b.WriteString("table inet vpshub_traffic_guard\n")
	b.WriteString("delete table inet vpshub_traffic_guard\n\n")
	b.WriteString("table inet vpshub_traffic_guard {\n")
	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority 0; policy accept;\n\n")
	b.WriteString("        # 防锁死放行：回环（含本机 Caddy 反代）、ICMP/ICMPv6\n")
	b.WriteString("        oifname \"lo\" accept\n")
	b.WriteString("        ip protocol icmp accept\n")
	b.WriteString("        ip6 nexthdr ipv6-icmp accept\n\n")
	b.WriteString("        # 防锁死放行：SSH 与面板管理端口响应流量\n")
	for _, sp := range sshPorts {
		if sp >= 1 && sp <= 65535 {
			fmt.Fprintf(&b, "        tcp sport %d accept comment \"vpshub-guard-ssh\"\n", sp)
		}
	}
	if pp.PanelPort >= 1 && pp.PanelPort <= 65535 {
		fmt.Fprintf(&b, "        tcp sport %d accept comment \"vpshub-guard-panel\"\n", pp.PanelPort)
	}
	b.WriteString("\n        # 超额熔断：阻断其余所有非 SSH 与非面板的出站流量\n")
	b.WriteString("        counter drop comment \"vpshub-traffic-guard\"\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

type pendingTrafficAlert struct {
	subject string
	body    string
}

type samplePrep struct {
	cfg           TrafficConfig
	now           time.Time
	iface         string
	cycleKey      string
	end           time.Time
	cycle         store.TrafficCycle
	alerted       []int
	pct           float64
	limitBytes    uint64
	alerts        []pendingTrafficAlert
	hit100        bool
	hit100Subject string
	hit100Body    string
}

// SampleOnce 读取一次 /proc/net/dev 出站计数，执行重启归零补偿、跨周期自动清零解封、阈值告警去重与 100% 保护动作。
// 注意：SMTP 发送告警邮件在释放 g.mu 后执行，避免网络超时阻塞状态读取与手动解封操作。
func (g *TrafficGuard) SampleOnce(ctx context.Context) (TrafficSnapshot, error) {
	g.sampleMu.Lock()
	defer g.sampleMu.Unlock()

	prep, earlySnap, done, err := g.prepareSampleLocked(ctx)
	if err != nil || done {
		return earlySnap, err
	}

	for _, al := range prep.alerts {
		g.sendAlert(ctx, al.subject, al.body)
	}
	if prep.hit100 {
		g.sendAlert(ctx, prep.hit100Subject, prep.hit100Body)
	}

	return g.finalizeSampleLocked(ctx, prep)
}

func (g *TrafficGuard) prepareSampleLocked(ctx context.Context) (samplePrep, TrafficSnapshot, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.Store == nil {
		return samplePrep{}, TrafficSnapshot{}, true, errors.New("TrafficGuard 缺少 Store")
	}

	now := g.now()
	cfg := g.LoadConfig(ctx)
	cycleKey, _, end, _ := ComputeCycleWindow(now, cfg.ResetDay)

	iface := strings.TrimSpace(cfg.Interface)
	if iface == "" {
		iface = g.DetectDefaultInterface(ctx)
	}
	if iface == "" {
		snap, err := g.snapshotLocked(ctx, cfg, now, "")
		return samplePrep{}, snap, true, err
	}

	rawNet, err := os.ReadFile(g.procNetDevPath())
	if err != nil {
		return samplePrep{}, TrafficSnapshot{}, true, fmt.Errorf("读取 %s 失败：%w", g.procNetDevPath(), err)
	}
	currentTX, found := ParseInterfaceTXBytes(string(rawNet), iface)
	if !found {
		return samplePrep{}, TrafficSnapshot{}, true, fmt.Errorf("在 %s 中未找到网卡 %q 的流量计数", g.procNetDevPath(), iface)
	}

	cycle, err := g.Store.GetTrafficCycle(ctx, cycleKey)
	isNewCycle := errors.Is(err, store.ErrNotFound)
	if err != nil && !isNewCycle {
		return samplePrep{}, TrafficSnapshot{}, true, err
	}

	if isNewCycle {
		// 仅在自然到达上周期结束时间（或未记录到期时间）时才自动解封，防止修改重置日绕过阻断保护。
		if g.isGuardActive(ctx) && g.isGuardPastCycleEnd(ctx, now) {
			if rerr := g.removeGuardNFTLocked(ctx); rerr == nil {
				g.setGuardActive(ctx, false)
				g.audit(ctx, "system", "", "traffic_auto_release", fmt.Sprintf("已进入新计费周期 %s，自动清零并解除限流保护", cycleKey))
			} else {
				g.audit(ctx, "system", "", "traffic_auto_release_failed", "新计费周期自动清理限流规则失败："+rerr.Error())
			}
		}
		cycle = store.TrafficCycle{
			CycleKey:           cycleKey,
			Interface:          iface,
			AccumulatedTXBytes: 0,
			LastKernelTXBytes:  currentTX,
			LastSampledAt:      now.UTC().Format(time.RFC3339),
			AlertedThresholds:  "[]",
			GuardTriggered:     false,
		}
	} else {
		var delta uint64
		if cycle.Interface != "" && cycle.Interface != iface {
			// 手动更换了监测网卡：仅重置内核基线，避免把新网卡的历史开机计数误加到当月。
			delta = 0
			cycle.Interface = iface
		} else if currentTX >= cycle.LastKernelTXBytes {
			delta = currentTX - cycle.LastKernelTXBytes
		} else {
			// 内核计数器归零（典型场景：VPS 重启或网卡复位）：保留已累计值，直接累加重启后的新出站字节。
			delta = currentTX
		}
		cycle.Interface = iface
		cycle.AccumulatedTXBytes += delta
		cycle.LastKernelTXBytes = currentTX
		cycle.LastSampledAt = now.UTC().Format(time.RFC3339)
	}

	alerted := decodeIntSlice(cycle.AlertedThresholds)
	alertedSet := make(map[int]bool, len(alerted))
	for _, v := range alerted {
		alertedSet[v] = true
	}

	limitBytes := uint64(cfg.LimitGiB * bytesPerGiB)
	var pct float64
	if limitBytes > 0 {
		pct = float64(cycle.AccumulatedTXBytes) * 100.0 / float64(limitBytes)
	}

	prep := samplePrep{
		cfg:        cfg,
		now:        now,
		iface:      iface,
		cycleKey:   cycleKey,
		end:        end,
		cycle:      cycle,
		pct:        pct,
		limitBytes: limitBytes,
	}

	// 检查分级预警线（如 80%、90%），同周期每个阈值仅触发一次。
	for _, th := range cfg.WarningThresholds {
		if pct >= float64(th) && !alertedSet[th] {
			alerted = append(alerted, th)
			alertedSet[th] = true
			sort.Ints(alerted)
			subj := fmt.Sprintf("[VPS Hub 流量预警] 当月出站已达 %d%%（%.2f / %.2f GiB）",
				th, float64(cycle.AccumulatedTXBytes)/bytesPerGiB, cfg.LimitGiB)
			body := fmt.Sprintf(
				"计费周期：%s（下次重置：%s）\n监测网卡：%s\n当前已用：%.2f GiB（%.1f%%）\n月度上限：%.2f GiB\n触发阈值：%d%%\n达到 100%% 预设动作：%s\n\n请合理安排大流量任务或前往面板「分流与防超额」查看。",
				cycleKey, end.Format("2006-01-02"), iface,
				float64(cycle.AccumulatedTXBytes)/bytesPerGiB, pct, cfg.LimitGiB, th, actionLabelCN(cfg.OverLimitAction))
			prep.alerts = append(prep.alerts, pendingTrafficAlert{subject: subj, body: body})
		}
	}

	if pct >= 100.0 && !alertedSet[100] {
		alerted = append(alerted, 100)
		alertedSet[100] = true
		sort.Ints(alerted)
		prep.hit100 = true
		prep.hit100Subject = fmt.Sprintf("[VPS Hub 紧急告警] 月流量已超限 100%%（%.2f / %.2f GiB），将执行：%s",
			float64(cycle.AccumulatedTXBytes)/bytesPerGiB, cfg.LimitGiB, actionLabelCN(cfg.OverLimitAction))
		prep.hit100Body = fmt.Sprintf(
			"计费周期：%s（下次重置：%s）\n监测网卡：%s\n当前已用：%.2f GiB（%.1f%%）\n月度上限：%.2f GiB\n已触发动作：%s\n\n如选择「自动阻断」，SSH 与面板直连端口已强制放行，注意启用后依赖本机外网解析/反代的域名服务也将被阻断，可通过 SSH 或服务器 IP 直连端口解除。",
			cycleKey, end.Format("2006-01-02"), iface,
			float64(cycle.AccumulatedTXBytes)/bytesPerGiB, pct, cfg.LimitGiB, actionLabelCN(cfg.OverLimitAction))
	}

	prep.alerted = alerted
	return prep, TrafficSnapshot{}, false, nil
}

func (g *TrafficGuard) finalizeSampleLocked(ctx context.Context, prep samplePrep) (TrafficSnapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	cycle := prep.cycle
	cfg := prep.cfg
	alerted := prep.alerted

	if prep.hit100 {
		cycle.GuardAction = cfg.OverLimitAction
		switch cfg.OverLimitAction {
		case ActionBlockOutbound:
			if aerr := g.applyGuardNFTLocked(ctx); aerr != nil {
				g.audit(ctx, "system", "", "traffic_block_failed", "自动阻断出站规则应用失败："+aerr.Error())
			} else {
				cycle.GuardTriggered = true
				g.setGuardActive(ctx, true)
				if g.Store != nil {
					_ = g.Store.SetSetting(ctx, SettingKeyTrafficGuardUntil, prep.end.UTC().Format(time.RFC3339))
				}
				g.audit(ctx, "system", "", "traffic_blocked", "月流量达到 100%，已启用独立 nftables 表 inet vpshub_traffic_guard 阻断非 SSH/面板出站")
			}
		case ActionShutdown:
			cycle.GuardTriggered = true
			g.audit(ctx, "system", "", "traffic_shutdown", "月流量达到 100%，正在执行自动关机（systemctl poweroff）")
			cycle.AlertedThresholds = encodeIntSlice(alerted)
			_ = g.Store.UpsertTrafficCycle(ctx, cycle)
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			_, _ = g.run()(cctx, "systemctl", "poweroff")
			return g.snapshotLocked(ctx, cfg, prep.now, prep.iface)
		default:
			cycle.GuardTriggered = true
			g.audit(ctx, "system", "", "traffic_limit_alert", "月流量达到 100%，仅发送邮件告警（未启用阻断/关机）")
		}
	}

	cycle.AlertedThresholds = encodeIntSlice(alerted)
	if err := g.Store.UpsertTrafficCycle(ctx, cycle); err != nil {
		return TrafficSnapshot{}, err
	}
	return g.snapshotLocked(ctx, cfg, prep.now, prep.iface)
}

// ReleaseGuard 手动解除防超额限流保护（清理独立 nftables 表与 include）。
func (g *TrafficGuard) ReleaseGuard(ctx context.Context, actor, clientIP string) (TrafficSnapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.removeGuardNFTLocked(ctx); err != nil {
		return TrafficSnapshot{}, err
	}
	g.setGuardActive(ctx, false)
	g.audit(ctx, actor, clientIP, "traffic_manual_release", "管理员已手动解除防超额出站限流保护")
	cfg := g.LoadConfig(ctx)
	return g.snapshotLocked(ctx, cfg, g.now(), g.DetectDefaultInterface(ctx))
}

// EnsureGuardOnStartup 在面板启动时幂等重载已激活的防超额阻断表（保障重启后状态一致）。
func (g *TrafficGuard) EnsureGuardOnStartup(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.isGuardActive(ctx) {
		return nil
	}
	return g.applyGuardNFTLocked(ctx)
}

func (g *TrafficGuard) applyGuardNFTLocked(ctx context.Context) error {
	pp := g.protectedPorts(ctx)
	content := RenderTrafficGuardNFT(pp)
	nftPath := g.guardNFTPath()

	err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    nftPath,
		Content: []byte(content),
		Perm:    0o644,
		Validate: func(tmpPath string) error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, rerr := g.run()(cctx, "nft", "-c", "-f", tmpPath)
			if rerr != nil {
				return fmt.Errorf("流量保护 nftables 校验失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Reload: func() error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, rerr := g.run()(cctx, "nft", "-f", nftPath)
			if rerr != nil {
				return fmt.Errorf("加载流量保护 nftables 失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	return g.setNFTInclude(nftPath, true)
}

func (g *TrafficGuard) removeGuardNFTLocked(ctx context.Context) error {
	nftPath := g.guardNFTPath()
	incErr := g.setNFTInclude(nftPath, false)
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, nftErr := g.run()(cctx, "nft", "delete", "table", "inet", "vpshub_traffic_guard")
	if nftErr != nil {
		low := strings.ToLower(string(out) + " " + nftErr.Error())
		if strings.Contains(low, "no such file") || strings.Contains(low, "does not exist") {
			nftErr = nil
		} else {
			nftErr = fmt.Errorf("卸载 nftables 阻断表失败：%w（%s）", nftErr, strings.TrimSpace(string(out)))
		}
	}
	if rmErr := os.Remove(nftPath); rmErr != nil && !os.IsNotExist(rmErr) {
		return rmErr
	}
	if nftErr != nil {
		return nftErr
	}
	return incErr
}

func (g *TrafficGuard) setNFTInclude(nftPath string, add bool) error {
	confPath := g.nftMainConfPath()
	includeLine := fmt.Sprintf(`include "%s"`, nftPath)

	raw, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			if !add {
				return nil
			}
			return atomic.AtomicWriteAndReload(atomic.WriteOptions{
				Path:    confPath,
				Content: []byte("#!/usr/sbin/nft -f\n" + includeLine + "\n"),
				Perm:    0o644,
			})
		}
		return err
	}

	lines := strings.Split(string(raw), "\n")
	var out []string
	found := false
	for _, line := range lines {
		if strings.TrimSpace(line) == includeLine {
			if add && !found {
				out = append(out, line)
				found = true
			}
			continue
		}
		out = append(out, line)
	}
	if add && !found {
		out = append(out, includeLine)
	}
	next := strings.Join(out, "\n")
	if !strings.HasSuffix(next, "\n") {
		next += "\n"
	}
	if next == string(raw) {
		return nil
	}
	return atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    confPath,
		Content: []byte(next),
		Perm:    0o644,
	})
}

// Snapshot 返回前端所需的月流量保护快照。
func (g *TrafficGuard) Snapshot(ctx context.Context) (TrafficSnapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cfg := g.LoadConfig(ctx)
	return g.snapshotLocked(ctx, cfg, g.now(), g.DetectDefaultInterface(ctx))
}

func (g *TrafficGuard) snapshotLocked(ctx context.Context, cfg TrafficConfig, now time.Time, detectedIface string) (TrafficSnapshot, error) {
	cycleKey, start, end, daysLeft := ComputeCycleWindow(now, cfg.ResetDay)
	activeIface := cfg.Interface
	if activeIface == "" {
		activeIface = detectedIface
	}
	limitBytes := uint64(cfg.LimitGiB * bytesPerGiB)
	pp := g.protectedPorts(ctx)

	snap := TrafficSnapshot{
		Config:             cfg,
		CycleKey:           cycleKey,
		CycleStart:         start.Format("2006-01-02"),
		CycleEnd:           end.AddDate(0, 0, -1).Format("2006-01-02"),
		DaysRemaining:      daysLeft,
		ActiveInterface:    activeIface,
		DetectedInterface:  detectedIface,
		LimitBytes:         limitBytes,
		AlertedThresholds:  []int{},
		GuardActive:        g.isGuardActive(ctx),
		ProtectedSSHPorts:  pp.SSHPorts,
		ProtectedPanelPort: pp.PanelPort,
		History:            []TrafficHistoryItem{},
	}

	if g.Store != nil {
		if c, err := g.Store.GetTrafficCycle(ctx, cycleKey); err == nil {
			snap.AccumulatedTXBytes = c.AccumulatedTXBytes
			snap.UsedGiB = float64(c.AccumulatedTXBytes) / bytesPerGiB
			if limitBytes > 0 {
				snap.Percent = float64(c.AccumulatedTXBytes) * 100.0 / float64(limitBytes)
			}
			snap.AlertedThresholds = decodeIntSlice(c.AlertedThresholds)
			snap.GuardAction = c.GuardAction
			snap.LastSampledAt = c.LastSampledAt
			if c.Interface != "" {
				snap.ActiveInterface = c.Interface
			}
		}
		if rows, err := g.Store.ListTrafficCycles(ctx, 12); err == nil {
			for _, r := range rows {
				snap.History = append(snap.History, TrafficHistoryItem{
					CycleKey:           r.CycleKey,
					Interface:          r.Interface,
					AccumulatedTXBytes: r.AccumulatedTXBytes,
					UsedGiB:            float64(r.AccumulatedTXBytes) / bytesPerGiB,
					AlertedThresholds:  decodeIntSlice(r.AlertedThresholds),
					GuardTriggered:     r.GuardTriggered,
					GuardAction:        r.GuardAction,
					LastSampledAt:      r.LastSampledAt,
				})
			}
		}
	}
	return snap, nil
}

// Start 启动低开销后台定时采样协程。
func (g *TrafficGuard) Start() {
	g.mu.Lock()
	if g.stopCh != nil {
		g.mu.Unlock()
		return
	}
	every := g.SampleInterval
	if every <= 0 {
		every = DefaultTrafficSampleEvery
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	g.stopCh = stopCh
	g.doneCh = doneCh
	g.mu.Unlock()

	go func() {
		defer close(doneCh)
		_, _ = g.SampleOnce(context.Background())
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				_, _ = g.SampleOnce(context.Background())
			}
		}
	}()
}

// Stop 优雅停止后台采样协程。
func (g *TrafficGuard) Stop() {
	g.mu.Lock()
	stopCh := g.stopCh
	doneCh := g.doneCh
	g.stopCh = nil
	g.doneCh = nil
	g.mu.Unlock()
	if stopCh == nil {
		return
	}
	close(stopCh)
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
		}
	}
}

func (g *TrafficGuard) sendAlert(ctx context.Context, subject, body string) {
	if g.AlertFn == nil {
		return
	}
	_ = g.AlertFn(ctx, notify.EventTrafficWarning, subject, body)
}

func (g *TrafficGuard) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if g.Audit == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	_ = g.Audit.Log(ctx, actor, clientIP, "traffic", action, detail)
}

func decodeIntSlice(raw string) []int {
	if strings.TrimSpace(raw) == "" {
		return []int{}
	}
	var out []int
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []int{}
	}
	return out
}

func encodeIntSlice(vals []int) string {
	if len(vals) == 0 {
		return "[]"
	}
	b, err := json.Marshal(vals)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func actionLabelCN(action string) string {
	switch action {
	case ActionBlockOutbound:
		return "自动阻断非 SSH 与面板的出站流量"
	case ActionShutdown:
		return "自动关机"
	default:
		return "仅发邮件告警"
	}
}
