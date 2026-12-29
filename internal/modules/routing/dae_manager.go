package routing

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/verify"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/firewall"
)

// CmdRunner 抽象系统命令执行，便于免 root 单元测试。
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// RoutingError 描述需要向前端透出结构化字段（如切源确认）的业务错误。
type RoutingError struct {
	HTTPStatus        int
	Code              string
	Message           string
	FailedSource      string
	SuggestedFallback string
	RolledBack        bool
}

func (e *RoutingError) Error() string {
	return e.Message
}

// DaeSnapshot 返回前端「分流与防超额 -> dae 分流」所需的全部状态。
type DaeSnapshot struct {
	Installed         bool                   `json:"installed"`
	BinaryPath        string                 `json:"binary_path"`
	ConfigPath        string                 `json:"config_path"`
	CDNDatPath        string                 `json:"cdn_dat_path"`
	ConfigPerm        string                 `json:"config_perm,omitempty"`
	ConfigPermOK      bool                   `json:"config_perm_ok"`
	ServiceActive     bool                   `json:"service_active"`
	ServiceStatus     string                 `json:"service_status"`
	Version           string                 `json:"version"`
	Precheck          appstore.PrecheckResult `json:"precheck"`
	Meta              DaeMeta                `json:"meta"`
	Hysteria          HysteriaPortInfo       `json:"hysteria"`
	CoreProcesses     []string               `json:"core_processes"`
	DirectTCPPorts    []int                  `json:"direct_tcp_ports"`
	PreferredSource   string                 `json:"preferred_source"`
	CDNListMeta       CDNListMeta            `json:"cdn_list_meta"`
	CustomCIDRs       []string               `json:"custom_cidrs"`
	CDNDatExists      bool                   `json:"cdn_dat_exists"`
	CDNDatSizeBytes   int64                  `json:"cdn_dat_size_bytes"`
	ConfigPreview     string                 `json:"config_preview,omitempty"`
}

// SaveDaeRequest 保存并启停 dae 分流请求。
type SaveDaeRequest struct {
	Enabled              bool   `json:"enabled"`
	NodeLink             string `json:"node_link"`
	LogLevel             string `json:"log_level"`
	UpstreamSupportsIPv6 bool   `json:"upstream_supports_ipv6"`
	Actor                string `json:"-"`
	ClientIP             string `json:"-"`
}

// NodeTestResult 返回前置节点连通性测试结论。
type NodeTestResult struct {
	OK        bool   `json:"ok"`
	Scheme    string `json:"scheme"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	LatencyMS int64  `json:"latency_ms"`
	Message   string `json:"message"`
}

// DaeManager 管理模块 6.1 dae（固定 v1.1.0）自检、白名单防环路配置、cdn.dat 编译与首选源更新。
type DaeManager struct {
	mu               sync.Mutex
	Store            *store.Store
	Audit            *audit.Logger
	Downloader       *verify.Downloader
	BinaryPath       string
	ConfigPath       string
	CDNDatPath       string
	UnitName         string
	HostProbe        appstore.HostProbe
	HysteriaInfoFn   func(ctx context.Context) HysteriaPortInfo
	ProtectedPortsFn func(ctx context.Context) firewall.ProtectedPorts
	Run              CmdRunner
	ServiceActiveFn  func() (bool, string)
	DialTimeoutFn    func(network, address string, timeout time.Duration) (net.Conn, error)
}

// NewDaeManager 创建默认系统路径的 dae 管理器。
func NewDaeManager(st *store.Store, aud *audit.Logger, dl *verify.Downloader) *DaeManager {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &DaeManager{
		Store:      st,
		Audit:      aud,
		Downloader: dl,
		BinaryPath: DefaultDaeBinPath,
		ConfigPath: DefaultDaeConfigPath,
		CDNDatPath: DefaultCDNDatPath,
		UnitName:   DefaultDaeUnitName,
		HostProbe:  appstore.DetectHostFacts,
		Run:        defaultCmdRunner,
	}
}

func (m *DaeManager) binPath() string {
	if strings.TrimSpace(m.BinaryPath) != "" {
		return m.BinaryPath
	}
	return DefaultDaeBinPath
}

func (m *DaeManager) configPath() string {
	if strings.TrimSpace(m.ConfigPath) != "" {
		return m.ConfigPath
	}
	return DefaultDaeConfigPath
}

func (m *DaeManager) cdnDatPath() string {
	if strings.TrimSpace(m.CDNDatPath) != "" {
		return m.CDNDatPath
	}
	return DefaultCDNDatPath
}

func (m *DaeManager) unitName() string {
	if strings.TrimSpace(m.UnitName) != "" {
		return m.UnitName
	}
	return DefaultDaeUnitName
}

func (m *DaeManager) run() CmdRunner {
	if m.Run != nil {
		return m.Run
	}
	return defaultCmdRunner
}

func (m *DaeManager) probeHost() appstore.HostFacts {
	if m.HostProbe != nil {
		return m.HostProbe()
	}
	return appstore.DetectHostFacts()
}

func (m *DaeManager) isInstalled() bool {
	info, err := os.Stat(m.binPath())
	return err == nil && !info.IsDir()
}

func (m *DaeManager) probeServiceStatus() (bool, string) {
	if m.ServiceActiveFn != nil {
		return m.ServiceActiveFn()
	}
	if !m.isInstalled() {
		return false, "not_installed"
	}
	cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := m.run()(cctx, "systemctl", "is-active", m.unitName())
	st := strings.TrimSpace(string(out))
	if st == "" && err != nil {
		return false, "inactive"
	}
	return st == "active", st
}

func (m *DaeManager) precheck() appstore.PrecheckResult {
	facts := m.probeHost()
	return appstore.EvaluatePrecheck(appstore.AppSpec{
		ID:           "dae",
		Name:         "dae 透明分流",
		PrecheckType: "dae",
	}, facts)
}

func (m *DaeManager) hysteriaInfo(ctx context.Context) HysteriaPortInfo {
	if m.HysteriaInfoFn != nil {
		return m.HysteriaInfoFn(ctx)
	}
	return HysteriaPortInfo{}
}

func (m *DaeManager) directTCPPorts(ctx context.Context) []int {
	var pp firewall.ProtectedPorts
	if m.ProtectedPortsFn != nil {
		pp = m.ProtectedPortsFn(ctx)
	} else {
		pp.SSHPorts = firewall.DetectSSHPorts(firewall.DefaultSSHDConfig, firewall.DefaultSSHDConfigDir)
		if m.Store != nil {
			if s, err := m.Store.LoadSettings(ctx); err == nil {
				pp.PanelPort = s.Port
			}
		}
	}
	extra := make([]int, 0, 1+len(pp.SSHPorts))
	if pp.PanelPort > 0 {
		extra = append(extra, pp.PanelPort)
	}
	extra = append(extra, pp.SSHPorts...)
	return NormalizeDirectTCPPorts(extra...)
}

func (m *DaeManager) loadMeta(ctx context.Context) DaeMeta {
	meta := DaeMeta{LogLevel: "info"}
	if m.Store == nil {
		return meta
	}
	if raw, ok, err := m.Store.GetSetting(ctx, SettingKeyDaeMeta); err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &meta)
	}
	if meta.LogLevel == "" {
		meta.LogLevel = "info"
	}
	return meta
}

func (m *DaeManager) saveMeta(ctx context.Context, meta DaeMeta) error {
	if m.Store == nil {
		return nil
	}
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(ctx, SettingKeyDaeMeta, string(b))
}

func (m *DaeManager) loadCustomCIDRs(ctx context.Context) []string {
	if m.Store == nil {
		return []string{}
	}
	raw, ok, err := m.Store.GetSetting(ctx, SettingKeyCustomCIDRs)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return []string{}
	}
	return list
}

func (m *DaeManager) loadOfficialGroups(ctx context.Context) map[string][]string {
	groups := map[string][]string{
		"cloudflare": {},
		"fastly":     {},
		"akamai":     {},
	}
	if m.Store == nil {
		return groups
	}
	raw, ok, err := m.Store.GetSetting(ctx, SettingKeyCDNListGroups)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return groups
	}
	var saved map[string][]string
	if err := json.Unmarshal([]byte(raw), &saved); err == nil {
		for _, k := range []string{"cloudflare", "fastly", "akamai"} {
			if v, exists := saved[k]; exists {
				groups[k] = v
			}
		}
	}
	return groups
}

func (m *DaeManager) loadListMeta(ctx context.Context) CDNListMeta {
	meta := CDNListMeta{
		GroupCounts: map[string]int{
			"cloudflare": 0,
			"fastly":     0,
			"akamai":     0,
			"custom":     0,
		},
	}
	if m.Store == nil {
		return meta
	}
	if raw, ok, err := m.Store.GetSetting(ctx, SettingKeyCDNListMeta); err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &meta)
	}
	if meta.GroupCounts == nil {
		meta.GroupCounts = map[string]int{}
	}
	return meta
}

// Snapshot 收集前端展示所需的完整 dae 状态。
func (m *DaeManager) Snapshot(ctx context.Context) (DaeSnapshot, error) {
	installed := m.isInstalled()
	active, svcStatus := m.probeServiceStatus()
	pre := m.precheck()
	meta := m.loadMeta(ctx)
	hy := m.hysteriaInfo(ctx)
	customCIDRs := m.loadCustomCIDRs(ctx)
	listMeta := m.loadListMeta(ctx)
	if listMeta.GroupCounts == nil {
		listMeta.GroupCounts = map[string]int{}
	}
	listMeta.GroupCounts["custom"] = len(customCIDRs)

	prefSrc := "alwaysdata"
	if m.Store != nil {
		if s, err := m.Store.LoadSettings(ctx); err == nil && s.PreferredSource != "" {
			prefSrc = s.PreferredSource
		}
	}

	snap := DaeSnapshot{
		Installed:       installed,
		BinaryPath:      m.binPath(),
		ConfigPath:      m.configPath(),
		CDNDatPath:      m.cdnDatPath(),
		ServiceActive:   active,
		ServiceStatus:   svcStatus,
		Version:         DefaultDaeVersion,
		Precheck:        pre,
		Meta:            meta,
		Hysteria:        hy,
		CoreProcesses:   CoreDirectProcesses,
		DirectTCPPorts:  m.directTCPPorts(ctx),
		PreferredSource: prefSrc,
		CDNListMeta:     listMeta,
		CustomCIDRs:     customCIDRs,
	}

	if info, err := os.Stat(m.configPath()); err == nil {
		perm := info.Mode().Perm()
		snap.ConfigPerm = fmt.Sprintf("%04o", perm)
		snap.ConfigPermOK = perm == 0o600
	}
	if info, err := os.Stat(m.cdnDatPath()); err == nil && !info.IsDir() {
		snap.CDNDatExists = true
		snap.CDNDatSizeBytes = info.Size()
	}
	if b, err := os.ReadFile(m.configPath()); err == nil {
		snap.ConfigPreview = string(b)
	}
	return snap, nil
}

// SaveAndApply 校验内核/BTF 与安装状态，原子写入 0600 权限 config.dae 并按启停分支生效：
//   - 开启分流：服务已在运行 → `dae reload`；尚未运行 → `systemctl enable --now dae`
//   - 关闭分流：执行 `systemctl disable --now dae`
func (m *DaeManager) SaveAndApply(ctx context.Context, req SaveDaeRequest) (DaeSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 关闭分流开关：保存关闭状态并停用服务（即便处于内核/BTF 阻塞或未填节点链接也允许安全关闭）。
	if !req.Enabled {
		meta := m.loadMeta(ctx)
		meta.Enabled = false
		if strings.TrimSpace(req.NodeLink) != "" {
			if _, err := ParseNodeLink(req.NodeLink); err != nil {
				return DaeSnapshot{}, err
			}
			meta.NodeLink = strings.TrimSpace(req.NodeLink)
		}
		if strings.TrimSpace(req.LogLevel) != "" {
			meta.LogLevel = strings.TrimSpace(req.LogLevel)
		}
		meta.UpstreamSupportsIPv6 = req.UpstreamSupportsIPv6
		if m.isInstalled() {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if out, err := m.run()(cctx, "systemctl", "disable", "--now", m.unitName()); err != nil {
				return DaeSnapshot{}, fmt.Errorf("停用 dae 服务失败：%w（%s）", err, strings.TrimSpace(string(out)))
			}
		}
		if err := m.saveMeta(ctx, meta); err != nil {
			return DaeSnapshot{}, err
		}
		m.audit(ctx, req.Actor, req.ClientIP, "dae_disable", "已关闭并停用 dae 透明分流服务")
		return m.Snapshot(ctx)
	}

	pre := m.precheck()
	if pre.Status == appstore.PrecheckBlock {
		return DaeSnapshot{}, &RoutingError{
			HTTPStatus: 400,
			Code:       "PRECHECK_BLOCKED",
			Message:    pre.Summary,
		}
	}

	if !m.isInstalled() {
		return DaeSnapshot{}, &RoutingError{
			HTTPStatus: 400,
			Code:       "NOT_INSTALLED",
			Message:    "尚未安装 dae 固定版 v1.1.0，请先前往「软件商城」安装后再启用。",
		}
	}

	nodeLink := strings.TrimSpace(req.NodeLink)
	if _, err := ParseNodeLink(nodeLink); err != nil {
		return DaeSnapshot{}, err
	}

	// 每次启用/保存均按当前 IPv4/IPv6 分组规则重编 cdn.dat（备份并在失败时回滚）
	official := m.loadOfficialGroups(ctx)
	custom := m.loadCustomCIDRs(ctx)
	allGroups := mergeCDNGroups(official, custom)
	datBytes, activeTags, err := EncodeGeoIPList(allGroups)
	if err != nil {
		return DaeSnapshot{}, err
	}
	datPath := m.cdnDatPath()
	var (
		datExisted bool
		datBackup  string
	)
	if _, statErr := os.Stat(datPath); statErr == nil {
		datExisted = true
		datBackup, err = backupFileCopy(datPath)
		if err != nil {
			return DaeSnapshot{}, fmt.Errorf("备份原 cdn.dat 失败：%w", err)
		}
		defer func() {
			if datBackup != "" {
				_ = os.Remove(datBackup)
			}
		}()
	}
	restoreDat := func() {
		if !datExisted {
			_ = os.Remove(datPath)
			return
		}
		if datBackup != "" {
			_ = os.Rename(datBackup, datPath)
			datBackup = ""
		}
	}
	if err := writeFileAtomic(datPath, datBytes, 0o644); err != nil {
		return DaeSnapshot{}, fmt.Errorf("写入 cdn.dat 失败：%w", err)
	}

	hy := m.hysteriaInfo(ctx)
	cfgText, err := RenderDaeConfig(nodeLink, req.LogLevel, hy, m.directTCPPorts(ctx), activeTags, req.UpstreamSupportsIPv6)
	if err != nil {
		restoreDat()
		return DaeSnapshot{}, err
	}

	active, _ := m.probeServiceStatus()
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.configPath(),
		Content: []byte(cfgText),
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			out, rerr := m.run()(cctx, m.binPath(), "validate", "-c", tmpPath)
			if rerr != nil {
				return fmt.Errorf("dae validate 校验失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Reload: func() error {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if active {
				out, rerr := m.run()(cctx, m.binPath(), "reload")
				if rerr != nil {
					return fmt.Errorf("dae reload 热重载失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
				}
				return nil
			}
			out, rerr := m.run()(cctx, "systemctl", "enable", "--now", m.unitName())
			if rerr != nil {
				return fmt.Errorf("启动 dae 服务失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
		RollbackReload: func() error {
			restoreDat()
			if !active {
				return nil
			}
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			_, rerr := m.run()(cctx, m.binPath(), "reload")
			return rerr
		},
	}); err != nil {
		restoreDat()
		return DaeSnapshot{}, err
	}

	_ = os.Chmod(m.configPath(), 0o600)

	meta := DaeMeta{
		Enabled:              true,
		NodeLink:             nodeLink,
		LogLevel:             strings.TrimSpace(req.LogLevel),
		UpstreamSupportsIPv6: req.UpstreamSupportsIPv6,
	}
	if meta.LogLevel == "" {
		meta.LogLevel = "info"
	}
	if err := m.saveMeta(ctx, meta); err != nil {
		return DaeSnapshot{}, err
	}
	listMeta := m.loadListMeta(ctx)
	listMeta.ActiveDatTags = activeTags
	m.saveListMeta(ctx, listMeta)

	actionDesc := "启动并启用"
	if active {
		actionDesc = "热重载更新"
	}
	m.audit(ctx, req.Actor, req.ClientIP, "dae_save", fmt.Sprintf("%s dae v1.1.0 分流配置（Hysteria 联动=%v）", actionDesc, hy.Configured))
	return m.Snapshot(ctx)
}

// UpdateCDNLists 按首选源（或用户明确确认后的临时备选源）拉取 dae-cdn-ips.md 与 lists-sha256.txt，
// 强校验 SHA-256，保留用户自定义 CIDR，重编 cdn.dat 并事务性 validate + reload，失败双文件回滚。
func (m *DaeManager) UpdateCDNLists(ctx context.Context, sourceOverride, actor, clientIP string) (DaeSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.Downloader == nil {
		return DaeSnapshot{}, errors.New("未配置清单下载器")
	}

	src := strings.TrimSpace(sourceOverride)
	if src == "" && m.Store != nil {
		if s, err := m.Store.LoadSettings(ctx); err == nil && s.PreferredSource != "" {
			src = s.PreferredSource
		}
	}
	if src == "" {
		src = "alwaysdata"
	}

	shaRaw, err := m.Downloader.FetchListFile(ctx, src, CDNSHA256FileName)
	if err != nil {
		return DaeSnapshot{}, wrapSourceError(err)
	}
	if len(m.Downloader.PublicKey) == ed25519.PublicKeySize {
		sigRaw, serr := m.Downloader.FetchListFile(ctx, src, CDNSHA256FileName+".sig")
		if serr == nil {
			if verr := verify.VerifyBytesBase64Sig(m.Downloader.PublicKey, shaRaw, sigRaw); verr != nil {
				return DaeSnapshot{}, fmt.Errorf("清单校验文件 %s Ed25519 验签失败：%w", CDNSHA256FileName, verr)
			}
		} else {
			var srcErr *verify.SourceError
			if !errors.As(serr, &srcErr) || srcErr.StatusCode != 404 {
				return DaeSnapshot{}, wrapSourceError(serr)
			}
		}
	}
	expectedSHA, err := ParseSHA256FromListsFile(string(shaRaw), CDNListFileName)
	if err != nil {
		return DaeSnapshot{}, err
	}
	listRaw, err := m.Downloader.FetchListFile(ctx, src, CDNListFileName)
	if err != nil {
		return DaeSnapshot{}, wrapSourceError(err)
	}
	actualSHA, err := VerifySHA256(listRaw, expectedSHA)
	if err != nil {
		return DaeSnapshot{}, err
	}

	officialGroups, err := ParseCDNMarkdown(string(listRaw))
	if err != nil {
		return DaeSnapshot{}, err
	}
	customCIDRs := m.loadCustomCIDRs(ctx)

	activeTags, err := m.applyCDNDatAndConfigLocked(ctx, officialGroups, customCIDRs)
	if err != nil {
		return DaeSnapshot{}, err
	}

	if m.Store != nil {
		gb, _ := json.Marshal(officialGroups)
		_ = m.Store.SetSetting(ctx, SettingKeyCDNListGroups, string(gb))
	}
	listMeta := CDNListMeta{
		Source:    src,
		SHA256:    actualSHA,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		GroupCounts: map[string]int{
			"cloudflare": len(officialGroups["cloudflare"]),
			"fastly":     len(officialGroups["fastly"]),
			"akamai":     len(officialGroups["akamai"]),
			"custom":     len(customCIDRs),
		},
		ActiveDatTags: activeTags,
	}
	m.saveListMeta(ctx, listMeta)
	m.audit(ctx, actor, clientIP, "cdn_lists_update",
		fmt.Sprintf("已从源 [%s] 更新 CDN IP 清单（CF=%d Fastly=%d Akamai=%d Custom=%d）",
			src, len(officialGroups["cloudflare"]), len(officialGroups["fastly"]), len(officialGroups["akamai"]), len(customCIDRs)))
	return m.Snapshot(ctx)
}

// SaveCustomCIDRs 保存用户本机额外自定义 CIDR（自动更新官方列表时严格保留），重编 cdn.dat 并事务重载。
func (m *DaeManager) SaveCustomCIDRs(ctx context.Context, rawLines []string, actor, clientIP string) (DaeSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	norm, err := NormalizeCIDRs(rawLines)
	if err != nil {
		return DaeSnapshot{}, err
	}
	officialGroups := m.loadOfficialGroups(ctx)
	activeTags, err := m.applyCDNDatAndConfigLocked(ctx, officialGroups, norm)
	if err != nil {
		return DaeSnapshot{}, err
	}
	if m.Store != nil {
		b, _ := json.Marshal(norm)
		if err := m.Store.SetSetting(ctx, SettingKeyCustomCIDRs, string(b)); err != nil {
			return DaeSnapshot{}, err
		}
	}
	listMeta := m.loadListMeta(ctx)
	if listMeta.GroupCounts == nil {
		listMeta.GroupCounts = map[string]int{}
	}
	listMeta.GroupCounts["custom"] = len(norm)
	listMeta.ActiveDatTags = activeTags
	m.saveListMeta(ctx, listMeta)
	m.audit(ctx, actor, clientIP, "cdn_custom_save", fmt.Sprintf("已保存 %d 条自定义 CDN CIDR 并重编 cdn.dat", len(norm)))
	return m.Snapshot(ctx)
}

// applyCDNDatAndConfigLocked 双文件事务：先备份旧 cdn.dat → 写入新 cdn.dat → 原子更新/校验/重载 config.dae，失败则双文件回滚。
func (m *DaeManager) applyCDNDatAndConfigLocked(ctx context.Context, official map[string][]string, custom []string) ([]string, error) {
	merged := mergeCDNGroups(official, custom)
	datBytes, activeTags, err := EncodeGeoIPList(merged)
	if err != nil {
		return nil, err
	}

	datPath := m.cdnDatPath()
	var (
		datExisted bool
		datBackup  string
	)
	if _, statErr := os.Stat(datPath); statErr == nil {
		datExisted = true
		datBackup, err = backupFileCopy(datPath)
		if err != nil {
			return nil, fmt.Errorf("备份原 cdn.dat 失败：%w", err)
		}
		defer func() {
			if datBackup != "" {
				_ = os.Remove(datBackup)
			}
		}()
	}

	restoreDat := func() {
		if !datExisted {
			_ = os.Remove(datPath)
			return
		}
		if datBackup != "" {
			_ = os.Rename(datBackup, datPath)
			datBackup = ""
		}
	}

	if err := writeFileAtomic(datPath, datBytes, 0o644); err != nil {
		return nil, fmt.Errorf("写入新 cdn.dat 失败：%w", err)
	}

	meta := m.loadMeta(ctx)
	// 若用户尚未配置节点链接，仅落盘 cdn.dat 即可，等待后续配置节点。
	if strings.TrimSpace(meta.NodeLink) == "" {
		return activeTags, nil
	}

	hy := m.hysteriaInfo(ctx)
	cfgText, err := RenderDaeConfig(meta.NodeLink, meta.LogLevel, hy, m.directTCPPorts(ctx), activeTags, meta.UpstreamSupportsIPv6)
	if err != nil {
		restoreDat()
		return nil, err
	}

	installed := m.isInstalled()
	active, _ := m.probeServiceStatus()

	err = atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.configPath(),
		Content: []byte(cfgText),
		Perm:    0o600,
		Validate: func(tmpPath string) error {
			if !installed {
				return nil
			}
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			out, rerr := m.run()(cctx, m.binPath(), "validate", "-c", tmpPath)
			if rerr != nil {
				return fmt.Errorf("dae validate 校验失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Reload: func() error {
			if !installed || !meta.Enabled || !active {
				return nil
			}
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			out, rerr := m.run()(cctx, m.binPath(), "reload")
			if rerr != nil {
				return fmt.Errorf("dae reload 热重载失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
		RollbackReload: func() error {
			// 先恢复旧 cdn.dat，再让 dae 重新加载回滚后的 config.dae + cdn.dat。
			restoreDat()
			if !installed || !meta.Enabled || !active {
				return nil
			}
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			_, rerr := m.run()(cctx, m.binPath(), "reload")
			return rerr
		},
	})
	if err != nil {
		restoreDat()
		return nil, &RoutingError{
			HTTPStatus: 500,
			Code:       "APPLY_ROLLBACK",
			Message:    err.Error() + "（已自动回滚原 cdn.dat 与 config.dae，业务未中断）",
			RolledBack: true,
		}
	}
	_ = os.Chmod(m.configPath(), 0o600)
	return activeTags, nil
}

// TestNodeConnectivity 解析前置节点并执行带超时的 TCP 可达性探测。
// 对于 UDP/QUIC 协议（如 hysteria2/hy2/tuic），明确提示仅完成域名解析与端口校验，绝不伪造成功。
func (m *DaeManager) TestNodeConnectivity(ctx context.Context, rawLink string) (NodeTestResult, error) {
	parsed, err := ParseNodeLink(rawLink)
	if err != nil {
		return NodeTestResult{}, err
	}

	res := NodeTestResult{
		Scheme:    parsed.Scheme,
		Host:      parsed.Host,
		Port:      parsed.Port,
		Transport: parsed.Transport,
	}

	if parsed.Transport == "udp" {
		if net.ParseIP(parsed.Host) == nil {
			rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			if _, rerr := net.DefaultResolver.LookupHost(rctx, parsed.Host); rerr != nil {
				res.OK = false
				res.Message = fmt.Sprintf("UDP 节点域名 %s 解析失败：%v", parsed.Host, rerr)
				return res, nil
			}
		}
		res.OK = true
		res.Message = fmt.Sprintf("域名/地址与端口（%s:%d）格式校验及 DNS 解析通过。注意：%s 基于 UDP/QUIC，实际握手连通性需启动 dae 后实测验证。", parsed.Host, parsed.Port, parsed.Scheme)
		return res, nil
	}

	dial := m.DialTimeoutFn
	if dial == nil {
		dial = func(network, address string, timeout time.Duration) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, address)
		}
	}

	addr := net.JoinHostPort(parsed.Host, strconv.Itoa(parsed.Port))
	start := time.Now()
	conn, err := dial("tcp", addr, 5*time.Second)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		res.OK = false
		res.LatencyMS = elapsed
		res.Message = fmt.Sprintf("无法建立 TCP 连接到 %s（耗时 %d ms）：%v", addr, elapsed, err)
		return res, nil
	}
	_ = conn.Close()
	res.OK = true
	res.LatencyMS = elapsed
	res.Message = fmt.Sprintf("TCP 可达：%s 握手成功，延迟 %d ms（协议 %s）", addr, elapsed, parsed.Scheme)
	return res, nil
}

func (m *DaeManager) saveListMeta(ctx context.Context, meta CDNListMeta) {
	if m.Store == nil {
		return
	}
	b, err := json.Marshal(meta)
	if err == nil {
		_ = m.Store.SetSetting(ctx, SettingKeyCDNListMeta, string(b))
	}
}

func (m *DaeManager) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if m.Audit == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "admin"
	}
	_ = m.Audit.Log(ctx, actor, clientIP, "routing", action, detail)
}

func mergeCDNGroups(official map[string][]string, custom []string) map[string][]string {
	merged := map[string][]string{
		"cloudflare": append([]string(nil), official["cloudflare"]...),
		"fastly":     append([]string(nil), official["fastly"]...),
		"akamai":     append([]string(nil), official["akamai"]...),
		"custom":     append([]string(nil), custom...),
	}
	return merged
}

func wrapSourceError(err error) error {
	var srcErr *verify.SourceError
	if errors.As(err, &srcErr) {
		return &RoutingError{
			HTTPStatus:        502,
			Code:              "SOURCE_UNREACHABLE",
			Message:           srcErr.Error(),
			FailedSource:      srcErr.Source,
			SuggestedFallback: srcErr.SuggestedFallback,
		}
	}
	return err
}

func writeFileAtomic(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func backupFileCopy(src string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(src)
	dst, err := os.CreateTemp(dir, "."+filepath.Base(src)+".bak.*")
	if err != nil {
		return "", err
	}
	dstPath := dst.Name()
	if _, err := io.Copy(dst, in); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", err
	}
	_ = dst.Chmod(info.Mode().Perm())
	_ = dst.Sync()
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return "", err
	}
	return dstPath, nil
}
