package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

// HysteriaNFTRunner 抽象 nft / ip 等系统命令执行，方便单元测试无 root 完整验证。
type HysteriaNFTRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// HysteriaFirewallSyncFn 联动现有 firewall 模块同步 Hysteria 2 主 UDP 端口与跳跃端口段。
type HysteriaFirewallSyncFn func(ctx context.Context, oldSpecs []string, newMainPort int, newHopSpec string) (synced bool, notice string, err error)

// HysteriaShareLinkItem 描述单个 Hysteria 2 用户分享链接与离线二维码。
type HysteriaShareLinkItem struct {
	Label     string `json:"label"`
	Link      string `json:"link"`
	QRDataURL string `json:"qr_data_url"`
	HasHost   bool   `json:"has_host"`
}

// HysteriaSnapshot 返回前端「代理服务 -> Hysteria 2」所需的全部真实状态。
type HysteriaSnapshot struct {
	Installed           bool                    `json:"installed"`
	Configured          bool                    `json:"configured"`
	ServiceActive       bool                    `json:"service_active"`
	ServiceStatus       string                  `json:"service_status"`
	ServiceUser         string                  `json:"service_user"`
	UpdateCheckDisabled bool                    `json:"update_check_disabled"`
	PermissionWarning   string                  `json:"permission_warning,omitempty"`
	HysteriaVersion     string                  `json:"hysteria_version"`
	BinaryPath          string                  `json:"binary_path"`
	ConfigPath          string                  `json:"config_path"`
	NFTPath             string                  `json:"nft_path"`
	DetectedInterface   string                  `json:"detected_interface"`
	Config              *HysteriaConfig         `json:"config,omitempty"`
	Meta                HysteriaMeta            `json:"meta"`
	RawYAML             string                  `json:"raw_yaml"`
	CertOptions         []HysteriaCertOption    `json:"cert_options"`
	ShareLinks          []HysteriaShareLinkItem `json:"share_links"`
	FirewallNotice      string                  `json:"firewall_notice,omitempty"`
	BlockedWarn         string                  `json:"blocked_warn,omitempty"`
}

// HysteriaSimpleRequest 对应小白一键强抗审查模式保存请求。
type HysteriaSimpleRequest struct {
	Listen        string `json:"listen"`
	CertDomain    string `json:"cert_domain"`
	CertPath      string `json:"cert_path"`
	KeyPath       string `json:"key_path"`
	AuthPassword  string `json:"auth_password"`
	ObfsEnabled   bool   `json:"obfs_enabled"`
	ObfsPassword  string `json:"obfs_password"`
	MasqURL       string `json:"masq_url"`
	PortHopping   bool   `json:"port_hopping"`
	HopStart      int    `json:"hop_start"`
	HopEnd        int    `json:"hop_end"`
	HopInterface  string `json:"hop_interface"`
	ServerAddress string `json:"server_address"`
	Remark        string `json:"remark"`
	Actor         string `json:"-"`
	ClientIP      string `json:"-"`
}

// HysteriaAdvancedRequest 对应专业化配置模式保存请求。
type HysteriaAdvancedRequest struct {
	Config        HysteriaConfig `json:"config"`
	CertDomain    string         `json:"cert_domain"`
	PortHopping   bool           `json:"port_hopping"`
	HopStart      int            `json:"hop_start"`
	HopEnd        int            `json:"hop_end"`
	HopInterface  string         `json:"hop_interface"`
	ServerAddress string         `json:"server_address"`
	Remark        string         `json:"remark"`
	Actor         string         `json:"-"`
	ClientIP      string         `json:"-"`
}

// HysteriaRawRequest 对应原始 YAML 高级编辑器校验/保存请求。
type HysteriaRawRequest struct {
	RawYAML       string `json:"raw_yaml"`
	ValidateOnly  bool   `json:"validate_only"`
	PortHopping   bool   `json:"port_hopping"`
	HopStart      int    `json:"hop_start"`
	HopEnd        int    `json:"hop_end"`
	HopInterface  string `json:"hop_interface"`
	ServerAddress string `json:"server_address"`
	CertDomain    string `json:"cert_domain"`
	Remark        string `json:"remark"`
	Actor         string `json:"-"`
	ClientIP      string `json:"-"`
}

// HysteriaManager 管理模块 5.2 Hysteria 2（app/v2.14.1）全生命周期与端口跳跃联动。
type HysteriaManager struct {
	mu             sync.Mutex
	Store          *store.Store
	Audit          *audit.Logger
	BinaryPath     string
	ConfigPath     string
	UnitPath       string
	NFTPath        string
	NFTMainConf    string
	ProcRoutePath  string
	Run            HysteriaNFTRunner
	FirewallSyncFn HysteriaFirewallSyncFn
	RestartFn      func() error
	ServiceStatus  func() (bool, string)
	VersionFn      func() string
}

// NewHysteriaManager 创建默认系统路径的 Hysteria 2 管理器。
func NewHysteriaManager(st *store.Store, aud *audit.Logger) *HysteriaManager {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &HysteriaManager{
		Store:         st,
		Audit:         aud,
		BinaryPath:    DefaultHysteriaBin,
		ConfigPath:    DefaultHysteriaConfigPath,
		UnitPath:      DefaultHysteriaUnitPath,
		NFTPath:       DefaultHysteriaNFTPath,
		NFTMainConf:   DefaultNFTMainConfPath,
		ProcRoutePath: "/proc/net/route",
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
	}
}

func (m *HysteriaManager) binPath() string {
	if strings.TrimSpace(m.BinaryPath) != "" {
		return m.BinaryPath
	}
	return DefaultHysteriaBin
}

func (m *HysteriaManager) configPath() string {
	if strings.TrimSpace(m.ConfigPath) != "" {
		return m.ConfigPath
	}
	return DefaultHysteriaConfigPath
}

func (m *HysteriaManager) unitPath() string {
	if strings.TrimSpace(m.UnitPath) != "" {
		return m.UnitPath
	}
	return DefaultHysteriaUnitPath
}

func (m *HysteriaManager) nftPath() string {
	if strings.TrimSpace(m.NFTPath) != "" {
		return m.NFTPath
	}
	return DefaultHysteriaNFTPath
}

func (m *HysteriaManager) nftMainConf() string {
	if strings.TrimSpace(m.NFTMainConf) != "" {
		return m.NFTMainConf
	}
	return DefaultNFTMainConfPath
}

func (m *HysteriaManager) runner() HysteriaNFTRunner {
	if m.Run != nil {
		return m.Run
	}
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
}

// IsInstalled 检测 /usr/local/bin/hysteria 是否存在。
func (m *HysteriaManager) IsInstalled() bool {
	info, err := os.Stat(m.binPath())
	return err == nil && !info.IsDir()
}

// InspectUnit 读取 systemd 单元中的运行用户与 HYSTERIA_DISABLE_UPDATE_CHECK=1 状态。
func (m *HysteriaManager) InspectUnit() (svcUser string, disableUpdateCheck bool) {
	raw, err := os.ReadFile(m.unitPath())
	if err != nil {
		return "root", false
	}
	svcUser = "root"
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") || trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "User=") {
			u := strings.TrimSpace(strings.TrimPrefix(trim, "User="))
			if u != "" {
				svcUser = u
			}
		}
		if strings.Contains(trim, "HYSTERIA_DISABLE_UPDATE_CHECK=1") {
			disableUpdateCheck = true
		}
	}
	return svcUser, disableUpdateCheck
}

// DetectDefaultInterface 自动探测默认公网出口网卡（优先 ip route，回退 /proc/net/route）。
func (m *HysteriaManager) DetectDefaultInterface(ctx context.Context) string {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if out, err := m.runner()(cctx, "ip", "-o", "route", "show", "default"); err == nil {
		if iface := ParseDefaultInterfaceFromIPRoute(string(out)); iface != "" {
			return iface
		}
	}
	procPath := m.ProcRoutePath
	if procPath == "" {
		procPath = "/proc/net/route"
	}
	if b, err := os.ReadFile(procPath); err == nil {
		if iface := ParseDefaultInterfaceFromProcRoute(string(b)); iface != "" {
			return iface
		}
	}
	return ""
}

// GenerateSecrets 生成一组新的 Hysteria 2 认证密码与 Salamander 混淆密码（不落盘）。
func (m *HysteriaManager) GenerateSecrets() (map[string]string, error) {
	pw, err := GenerateHysteriaPassword(18)
	if err != nil {
		return nil, err
	}
	obfs, err := GenerateHysteriaPassword(16)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"auth_password": pw,
		"obfs_password": obfs,
	}, nil
}

// ListCertOptions 返回 acme.sh 已签发证书供下拉框直接复用。
func (m *HysteriaManager) ListCertOptions(ctx context.Context) ([]HysteriaCertOption, error) {
	if m.Store == nil {
		return []HysteriaCertOption{}, nil
	}
	certs, err := m.Store.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HysteriaCertOption, 0, len(certs))
	for _, c := range certs {
		_, err1 := os.Stat(c.CertPath)
		_, err2 := os.Stat(c.KeyPath)
		out = append(out, HysteriaCertOption{
			Domain:   c.Domain,
			CertPath: c.CertPath,
			KeyPath:  c.KeyPath,
			Exists:   err1 == nil && err2 == nil,
		})
	}
	return out, nil
}

func (m *HysteriaManager) loadMeta(ctx context.Context) HysteriaMeta {
	meta := HysteriaMeta{
		Mode:     "simple",
		HopStart: DefaultHopStart,
		HopEnd:   DefaultHopEnd,
	}
	if m.Store == nil {
		return meta
	}
	if raw, ok, err := m.Store.GetSetting(ctx, SettingKeyHysteriaMeta); err == nil && ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &meta)
	}
	if meta.HopStart <= 0 {
		meta.HopStart = DefaultHopStart
	}
	if meta.HopEnd <= 0 {
		meta.HopEnd = DefaultHopEnd
	}
	return meta
}

func (m *HysteriaManager) saveMeta(ctx context.Context, meta HysteriaMeta) error {
	if m.Store == nil {
		return nil
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(ctx, SettingKeyHysteriaMeta, string(b))
}

func (m *HysteriaManager) probeServiceStatus() (bool, string) {
	if m.ServiceStatus != nil {
		return m.ServiceStatus()
	}
	if !m.IsInstalled() {
		return false, "not_installed"
	}
	cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "systemctl", "is-active", DefaultHysteriaUnitName).Output()
	st := strings.TrimSpace(string(out))
	if st == "" && err != nil {
		return false, "inactive"
	}
	return st == "active", st
}

func (m *HysteriaManager) probeVersion() string {
	if m.VersionFn != nil {
		return m.VersionFn()
	}
	if !m.IsInstalled() {
		return ""
	}
	cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, m.binPath(), "version").CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trim), "version:") {
			v := strings.TrimSpace(trim[len("version:"):])
			if v != "" && !strings.HasPrefix(v, "app/") {
				if !strings.HasPrefix(v, "v") {
					v = "v" + v
				}
				return "app/" + v
			}
			return v
		}
	}
	return ""
}

// Snapshot 收集并返回前端展示所需全部状态。
func (m *HysteriaManager) Snapshot(ctx context.Context) (HysteriaSnapshot, error) {
	installed := m.IsInstalled()
	svcUser, disableUpdate := m.InspectUnit()
	active, status := m.probeServiceStatus()
	meta := m.loadMeta(ctx)
	certOpts, err := m.ListCertOptions(ctx)
	if err != nil {
		return HysteriaSnapshot{}, err
	}
	iface := meta.HopInterface
	if iface == "" {
		iface = m.DetectDefaultInterface(ctx)
	}

	snap := HysteriaSnapshot{
		Installed:           installed,
		ServiceActive:       active,
		ServiceStatus:       status,
		ServiceUser:         svcUser,
		UpdateCheckDisabled: disableUpdate,
		HysteriaVersion:     m.probeVersion(),
		BinaryPath:          m.binPath(),
		ConfigPath:          m.configPath(),
		NFTPath:             m.nftPath(),
		DetectedInterface:   iface,
		Meta:                meta,
		CertOptions:         certOpts,
		ShareLinks:          []HysteriaShareLinkItem{},
	}

	if rawBytes, err := os.ReadFile(m.configPath()); err == nil && len(strings.TrimSpace(string(rawBytes))) > 0 {
		snap.RawYAML = string(rawBytes)
		if cfg, perr := ParseHysteriaYAML(rawBytes); perr == nil {
			snap.Configured = true
			snap.Config = &cfg
			snap.PermissionWarning = checkCertPermissionWarning(svcUser, cfg)
			snap.ShareLinks = buildHysteriaShareLinks(cfg, meta)
		}
	}

	return snap, nil
}

// checkCertPermissionWarning 检查非 root 运行用户下证书私钥是否可能无法读取。
func checkCertPermissionWarning(svcUser string, cfg HysteriaConfig) string {
	if svcUser == "" || svcUser == "root" || cfg.TLS == nil || cfg.TLS.Key == "" {
		return ""
	}
	info, err := os.Stat(cfg.TLS.Key)
	if err != nil {
		return fmt.Sprintf("无法读取私钥文件 %s：%v", cfg.TLS.Key, err)
	}
	mode := info.Mode().Perm()
	if mode&0o044 == 0 {
		return fmt.Sprintf("当前 systemd 运行用户为 %s，但私钥 %s 权限为 %04o，可能导致启动报权限不足（建议放开同组读权限 0640 并对齐所属组）", svcUser, cfg.TLS.Key, mode)
	}
	return checkCertGroupAccess(svcUser, cfg.TLS.Key, info)
}

func buildHysteriaShareLinks(cfg HysteriaConfig, meta HysteriaMeta) []HysteriaShareLinkItem {
	port, err := ParseListenPort(cfg.Listen)
	if err != nil {
		return []HysteriaShareLinkItem{}
	}
	host := strings.TrimSpace(meta.ServerAddress)
	sni := strings.TrimSpace(meta.CertDomain)
	if host == "" && sni != "" && !strings.HasPrefix(sni, "*.") {
		host = sni
	}
	if strings.HasPrefix(host, "*.") {
		host = ""
	}
	if strings.HasPrefix(sni, "*.") {
		if host != "" && net.ParseIP(host) == nil {
			sni = host
		} else {
			sni = ""
		}
	}
	hasHost := host != ""
	obfsType, obfsPW := "", ""
	if cfg.Obfs != nil {
		switch strings.ToLower(cfg.Obfs.Type) {
		case "salamander":
			if cfg.Obfs.Salamander != nil {
				obfsType = "salamander"
				obfsPW = cfg.Obfs.Salamander.Password
			}
		case "gecko":
			if cfg.Obfs.Gecko != nil {
				obfsType = "gecko"
				obfsPW = cfg.Obfs.Gecko.Password
			}
		}
	}
	remark := strings.TrimSpace(meta.Remark)
	if remark == "" {
		remark = "VPSHub-Hy2"
	}

	var items []HysteriaShareLinkItem
	if cfg.Auth == nil {
		return items
	}
	switch strings.ToLower(cfg.Auth.Type) {
	case "password":
		link := BuildHysteriaShareLink(HysteriaShareLinkInput{
			Host:         host,
			Port:         port,
			Auth:         cfg.Auth.Password,
			AuthPassword: cfg.Auth.Password,
			SNI:          sni,
			ObfsType:     obfsType,
			ObfsPassword: obfsPW,
			PortHopping:  meta.PortHopping,
			HopStart:     meta.HopStart,
			HopEnd:       meta.HopEnd,
			Remark:       remark,
		})
		qr := ""
		if hasHost {
			qr, _ = GenerateQRDataURL(link, 220)
		}
		items = append(items, HysteriaShareLinkItem{
			Label:     "默认用户（password）",
			Link:      link,
			QRDataURL: qr,
			HasHost:   hasHost,
		})
	case "userpass":
		for u, p := range cfg.Auth.UserPass {
			link := BuildHysteriaShareLink(HysteriaShareLinkInput{
				Host:         host,
				Port:         port,
				AuthUsername: u,
				AuthPassword: p,
				IsUserPass:   true,
				SNI:          sni,
				ObfsType:     obfsType,
				ObfsPassword: obfsPW,
				PortHopping:  meta.PortHopping,
				HopStart:     meta.HopStart,
				HopEnd:       meta.HopEnd,
				Remark:       remark + "-" + u,
			})
			qr := ""
			if hasHost {
				qr, _ = GenerateQRDataURL(link, 220)
			}
			items = append(items, HysteriaShareLinkItem{
				Label:     "用户：" + u,
				Link:      link,
				QRDataURL: qr,
				HasHost:   hasHost,
			})
		}
	}
	return items
}

// SaveSimple 保存小白一键强抗审查模式配置（对已有专业配置做增量合并，避免互相覆盖）。
func (m *HysteriaManager) SaveSimple(ctx context.Context, req HysteriaSimpleRequest) (HysteriaSnapshot, error) {
	var existing *HysteriaConfig
	if raw, rerr := os.ReadFile(m.configPath()); rerr == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if parsed, perr := ParseHysteriaYAML(raw); perr == nil {
			existing = &parsed
		}
	}

	listen := strings.TrimSpace(req.Listen)
	if listen == "" {
		if existing != nil && strings.TrimSpace(existing.Listen) != "" {
			listen = strings.TrimSpace(existing.Listen)
		} else {
			listen = fmt.Sprintf(":%d", DefaultHysteriaPort)
		}
	}
	certPath := strings.TrimSpace(req.CertPath)
	keyPath := strings.TrimSpace(req.KeyPath)
	certDomain := strings.TrimSpace(req.CertDomain)

	if certDomain != "" && (certPath == "" || keyPath == "") {
		opts, _ := m.ListCertOptions(ctx)
		for _, o := range opts {
			if strings.EqualFold(o.Domain, certDomain) {
				certPath = o.CertPath
				keyPath = o.KeyPath
				break
			}
		}
	}
	if existing != nil && existing.TLS != nil {
		if certPath == "" {
			certPath = existing.TLS.Cert
		}
		if keyPath == "" {
			keyPath = existing.TLS.Key
		}
	}

	// TLS：保留既有 sniGuard / clientCA / minVersion / maxVersion
	tlsCfg := &HysteriaTLS{
		Cert:     certPath,
		Key:      keyPath,
		SNIGuard: "strict",
	}
	if existing != nil && existing.TLS != nil {
		copyTLS := *existing.TLS
		copyTLS.Cert = certPath
		copyTLS.Key = keyPath
		if copyTLS.SNIGuard == "" {
			copyTLS.SNIGuard = "strict"
		}
		tlsCfg = &copyTLS
	}

	// Auth：若用户已启用 userpass/http 且精简框未显式输入单密码，保留既有认证方式不覆盖
	authPW := strings.TrimSpace(req.AuthPassword)
	var authCfg *HysteriaAuth
	if authPW != "" {
		authCfg = &HysteriaAuth{
			Type:     "password",
			Password: authPW,
		}
	} else if existing != nil && existing.Auth != nil && strings.TrimSpace(existing.Auth.Type) != "" {
		authCopy := *existing.Auth
		authCfg = &authCopy
	} else {
		var err error
		authPW, err = GenerateHysteriaPassword(18)
		if err != nil {
			return HysteriaSnapshot{}, err
		}
		authCfg = &HysteriaAuth{
			Type:     "password",
			Password: authPW,
		}
	}

	// Obfs：保留 gecko 的 min/max 参数，关闭时才置 nil
	var obfs *HysteriaObfs
	if req.ObfsEnabled {
		obfsPW := strings.TrimSpace(req.ObfsPassword)
		if existing != nil && existing.Obfs != nil && strings.EqualFold(existing.Obfs.Type, "gecko") {
			g := HysteriaObfsGecko{}
			if existing.Obfs.Gecko != nil {
				g = *existing.Obfs.Gecko
			}
			if obfsPW != "" {
				g.Password = obfsPW
			} else if strings.TrimSpace(g.Password) == "" {
				var err error
				g.Password, err = GenerateHysteriaPassword(16)
				if err != nil {
					return HysteriaSnapshot{}, err
				}
			}
			obfs = &HysteriaObfs{Type: "gecko", Gecko: &g}
		} else {
			if obfsPW == "" && existing != nil && existing.Obfs != nil && existing.Obfs.Salamander != nil {
				obfsPW = strings.TrimSpace(existing.Obfs.Salamander.Password)
			}
			if obfsPW == "" {
				var err error
				obfsPW, err = GenerateHysteriaPassword(16)
				if err != nil {
					return HysteriaSnapshot{}, err
				}
			}
			obfs = &HysteriaObfs{
				Type: "salamander",
				Salamander: &HysteriaObfsPassword{
					Password: obfsPW,
				},
			}
		}
	}

	// Masquerade：若已有 file/string 模式且精简框未修改 proxy URL，保留原伪装模式；proxy 模式保留扩展属性
	reqMasqURL := strings.TrimSpace(req.MasqURL)
	var masq *HysteriaMasquerade
	if existing != nil && existing.Masquerade != nil && strings.TrimSpace(existing.Masquerade.Type) != "" {
		mt := strings.ToLower(strings.TrimSpace(existing.Masquerade.Type))
		if mt == "proxy" {
			mCopy := *existing.Masquerade
			pCopy := HysteriaMasqProxy{RewriteHost: true}
			if existing.Masquerade.Proxy != nil {
				pCopy = *existing.Masquerade.Proxy
			}
			if reqMasqURL != "" {
				pCopy.URL = reqMasqURL
			} else if pCopy.URL == "" {
				pCopy.URL = DefaultHysteriaMasqURL
			}
			mCopy.Proxy = &pCopy
			masq = &mCopy
		} else if reqMasqURL == "" || reqMasqURL == DefaultHysteriaMasqURL {
			mCopy := *existing.Masquerade
			masq = &mCopy
		}
	}
	if masq == nil {
		if reqMasqURL == "" {
			reqMasqURL = DefaultHysteriaMasqURL
		}
		masq = &HysteriaMasquerade{
			Type: "proxy",
			Proxy: &HysteriaMasqProxy{
				URL:         reqMasqURL,
				RewriteHost: true,
			},
		}
	}

	cfg := HysteriaConfig{
		Listen:                listen,
		TLS:                   tlsCfg,
		Auth:                  authCfg,
		Obfs:                  obfs,
		Masquerade:            masq,
		IgnoreClientBandwidth: true,
		Congestion: &HysteriaCongestion{
			Type:       "bbr",
			BBRProfile: "standard",
		},
		Outbounds: []any{
			map[string]any{
				"name": "direct",
				"type": "direct",
				"direct": map[string]any{
					"mode": 46,
				},
			},
		},
	}
	if existing != nil {
		cfg.ECH = existing.ECH
		cfg.IgnoreClientBandwidth = existing.IgnoreClientBandwidth
		cfg.Bandwidth = existing.Bandwidth
		if existing.Congestion != nil {
			cfg.Congestion = existing.Congestion
		}
		cfg.QUIC = existing.QUIC
		cfg.Mimic = existing.Mimic
		cfg.ACL = existing.ACL
		cfg.TrafficStats = existing.TrafficStats
		cfg.SpeedTest = existing.SpeedTest
		cfg.DisableUDP = existing.DisableUDP
		cfg.UDPIdleTimeout = existing.UDPIdleTimeout
		cfg.Sniff = existing.Sniff
		if len(existing.Outbounds) > 0 {
			cfg.Outbounds = existing.Outbounds
		}
		if existing.Resolver != nil {
			cfg.Resolver = existing.Resolver
		}
	}

	return m.applyConfig(ctx, cfg, applyMetaInput{
		Mode:          "simple",
		CertDomain:    certDomain,
		ServerAddress: req.ServerAddress,
		Remark:        req.Remark,
		PortHopping:   req.PortHopping,
		HopStart:      req.HopStart,
		HopEnd:        req.HopEnd,
		HopInterface:  req.HopInterface,
		Actor:         req.Actor,
		ClientIP:      req.ClientIP,
	})
}

// SaveAdvanced 保存专业化配置模式配置（保留既有 outbounds/resolver 等未覆盖字段）。
func (m *HysteriaManager) SaveAdvanced(ctx context.Context, req HysteriaAdvancedRequest) (HysteriaSnapshot, error) {
	cfg := req.Config
	if raw, rerr := os.ReadFile(m.configPath()); rerr == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if existing, perr := ParseHysteriaYAML(raw); perr == nil {
			if len(cfg.Outbounds) == 0 && len(existing.Outbounds) > 0 {
				cfg.Outbounds = existing.Outbounds
			}
			if cfg.Resolver == nil && existing.Resolver != nil {
				cfg.Resolver = existing.Resolver
			}
		}
	}
	if cfg.TLS != nil && strings.TrimSpace(cfg.TLS.SNIGuard) == "" {
		cfg.TLS.SNIGuard = "strict"
	}
	return m.applyConfig(ctx, cfg, applyMetaInput{
		Mode:          "advanced",
		CertDomain:    req.CertDomain,
		ServerAddress: req.ServerAddress,
		Remark:        req.Remark,
		PortHopping:   req.PortHopping,
		HopStart:      req.HopStart,
		HopEnd:        req.HopEnd,
		HopInterface:  req.HopInterface,
		Actor:         req.Actor,
		ClientIP:      req.ClientIP,
	})
}

// SaveRawYAML 严格校验并保存原始 YAML 高级编辑器内容。
func (m *HysteriaManager) SaveRawYAML(ctx context.Context, req HysteriaRawRequest) (HysteriaSnapshot, error) {
	cfg, err := ParseHysteriaYAML([]byte(req.RawYAML))
	if err != nil {
		return HysteriaSnapshot{}, err
	}
	hopStart := req.HopStart
	hopEnd := req.HopEnd
	if hopStart <= 0 {
		hopStart = DefaultHopStart
	}
	if hopEnd <= 0 {
		hopEnd = DefaultHopEnd
	}
	_, err = ValidateHysteriaConfig(cfg, ValidateHysteriaOptions{
		PortHopping:  req.PortHopping,
		HopStart:     hopStart,
		HopEnd:       hopEnd,
		HopInterface: req.HopInterface,
	})
	if err != nil {
		return HysteriaSnapshot{}, err
	}
	if req.ValidateOnly {
		return m.Snapshot(ctx)
	}
	return m.applyConfig(ctx, cfg, applyMetaInput{
		Mode:          "raw",
		RawOverride:   []byte(req.RawYAML),
		CertDomain:    req.CertDomain,
		ServerAddress: req.ServerAddress,
		Remark:        req.Remark,
		PortHopping:   req.PortHopping,
		HopStart:      hopStart,
		HopEnd:        hopEnd,
		HopInterface:  req.HopInterface,
		Actor:         req.Actor,
		ClientIP:      req.ClientIP,
	})
}

type applyMetaInput struct {
	Mode          string
	RawOverride   []byte
	CertDomain    string
	ServerAddress string
	Remark        string
	PortHopping   bool
	HopStart      int
	HopEnd        int
	HopInterface  string
	Actor         string
	ClientIP      string
}

func (m *HysteriaManager) applyConfig(ctx context.Context, cfg HysteriaConfig, in applyMetaInput) (HysteriaSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if in.HopStart <= 0 {
		in.HopStart = DefaultHopStart
	}
	if in.HopEnd <= 0 {
		in.HopEnd = DefaultHopEnd
	}
	iface := strings.TrimSpace(in.HopInterface)
	if in.PortHopping && iface == "" {
		iface = m.DetectDefaultInterface(ctx)
		if iface == "" {
			return HysteriaSnapshot{}, errors.New("未能自动探测到默认公网网卡，请手动填写网卡名（如 eth0 / ens3）")
		}
	}

	mainPort, err := ValidateHysteriaConfig(cfg, ValidateHysteriaOptions{
		PortHopping:  in.PortHopping,
		HopStart:     in.HopStart,
		HopEnd:       in.HopEnd,
		HopInterface: iface,
	})
	if err != nil {
		return HysteriaSnapshot{}, err
	}

	var yamlBytes []byte
	if len(in.RawOverride) > 0 {
		yamlBytes = in.RawOverride
	} else {
		yamlBytes, err = MarshalHysteriaYAML(cfg)
		if err != nil {
			return HysteriaSnapshot{}, fmt.Errorf("生成 YAML 配置失败：%w", err)
		}
	}

	svcUser, _ := m.InspectUnit()
	filePerm := os.FileMode(0o600)
	if svcUser != "" && svcUser != "root" {
		filePerm = 0o640
	}

	// 1. 先原子写入并校验 config.yaml，必要时执行重启，失败自动回滚。
	err = atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    m.configPath(),
		Content: yamlBytes,
		Perm:    filePerm,
		Validate: func(tmpPath string) error {
			b, rerr := os.ReadFile(tmpPath)
			if rerr != nil {
				return rerr
			}
			parsed, perr := ParseHysteriaYAML(b)
			if perr != nil {
				return perr
			}
			_, verr := ValidateHysteriaConfig(parsed, ValidateHysteriaOptions{
				PortHopping:  in.PortHopping,
				HopStart:     in.HopStart,
				HopEnd:       in.HopEnd,
				HopInterface: iface,
			})
			return verr
		},
		Reload: func() error {
			// 非 root 运行用户时尽力对齐组权限，避免启动报 permission denied。
			if svcUser != "" && svcUser != "root" {
				if u, lerr := user.Lookup(svcUser); lerr == nil {
					if gid, perr := strconv.Atoi(u.Gid); perr == nil {
						_ = os.Chown(m.configPath(), -1, gid)
					}
				}
			}
			return m.restartService(ctx)
		},
	})
	if err != nil {
		return HysteriaSnapshot{}, err
	}

	// 2. 应用或清理独立端口跳跃 nftables 表（含 /etc/nftables.conf 开机持久化 include）。
	prevMeta := m.loadMeta(ctx)
	var fwNotice string
	if in.PortHopping {
		if err := m.applyPortHoppingNFT(ctx, iface, in.HopStart, in.HopEnd, mainPort); err != nil {
			return HysteriaSnapshot{}, fmt.Errorf("Hysteria 2 配置已保存，但端口跳跃 nftables 加载失败：%w", err)
		}
	} else {
		if err := m.removePortHoppingNFT(ctx); err != nil {
			fwNotice = "清理旧端口跳跃 nftables 规则失败：" + err.Error()
		}
	}

	// 3. 联动防火墙放行主 UDP 端口与跳跃端口段（失败时不覆盖 prevMeta.SyncedFirewallUDP，便于下次保存重试清理）。
	newHopSpec := ""
	desiredSpecs := []string{strconv.Itoa(mainPort)}
	if in.PortHopping {
		newHopSpec = fmt.Sprintf("%d-%d", in.HopStart, in.HopEnd)
		desiredSpecs = append(desiredSpecs, newHopSpec)
	}

	syncedSpecs := append([]string{}, prevMeta.SyncedFirewallUDP...)
	if m.FirewallSyncFn != nil {
		synced, notice, ferr := m.FirewallSyncFn(ctx, prevMeta.SyncedFirewallUDP, mainPort, newHopSpec)
		if ferr != nil {
			msg := "防火墙规则联动失败：" + ferr.Error()
			if fwNotice != "" {
				fwNotice += "；" + msg
			} else {
				fwNotice = msg
			}
		} else {
			if synced {
				syncedSpecs = desiredSpecs
			}
			if notice != "" {
				fwNotice = notice
			} else if synced {
				fwNotice = "已同步更新防火墙 UDP 放行规则"
			}
		}
	} else {
		syncedSpecs = desiredSpecs
	}

	nextMeta := HysteriaMeta{
		Mode:              in.Mode,
		CertDomain:        strings.TrimSpace(in.CertDomain),
		ServerAddress:     strings.TrimSpace(in.ServerAddress),
		Remark:            strings.TrimSpace(in.Remark),
		PortHopping:       in.PortHopping,
		HopStart:          in.HopStart,
		HopEnd:            in.HopEnd,
		HopInterface:      iface,
		SyncedFirewallUDP: syncedSpecs,
	}
	if err := m.saveMeta(ctx, nextMeta); err != nil {
		return HysteriaSnapshot{}, err
	}

	if m.Audit != nil {
		actor := strings.TrimSpace(in.Actor)
		if actor == "" {
			actor = "admin"
		}
		detail := fmt.Sprintf("保存 Hysteria 2（%s 模式），监听 %s，端口跳跃=%v", in.Mode, cfg.Listen, in.PortHopping)
		if in.PortHopping {
			detail += fmt.Sprintf("（%s:%d-%d）", iface, in.HopStart, in.HopEnd)
		}
		_ = m.Audit.Log(ctx, actor, in.ClientIP, "proxy", "hysteria_save", detail)
	}

	snap, err := m.Snapshot(ctx)
	if err != nil {
		return HysteriaSnapshot{}, err
	}
	snap.FirewallNotice = fwNotice
	return snap, nil
}

func (m *HysteriaManager) restartService(ctx context.Context) error {
	if m.RestartFn != nil {
		return m.RestartFn()
	}
	if !m.IsInstalled() {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "systemctl", "restart", DefaultHysteriaUnitName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("重启 %s 失败：%w（%s）", DefaultHysteriaUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *HysteriaManager) applyPortHoppingNFT(ctx context.Context, iface string, hopStart, hopEnd, mainPort int) error {
	content, err := RenderHysteriaPortHoppingNFT(iface, hopStart, hopEnd, mainPort)
	if err != nil {
		return err
	}
	run := m.runner()
	nftPath := m.nftPath()

	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    nftPath,
		Content: []byte(content),
		Perm:    0o644,
		Validate: func(tmpPath string) error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, rerr := run(cctx, "nft", "-c", "-f", tmpPath)
			if rerr != nil {
				return fmt.Errorf("端口跳跃 nftables 语法校验失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Reload: func() error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, rerr := run(cctx, "nft", "-f", nftPath)
			if rerr != nil {
				return fmt.Errorf("加载端口跳跃 nftables 失败：%w（%s）", rerr, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}); err != nil {
		return err
	}

	// 持久化写入 /etc/nftables.conf 的 include 行，保障 VPS 重启后自动加载。
	return m.setNFTInclude(nftPath, true)
}

func (m *HysteriaManager) removePortHoppingNFT(ctx context.Context) error {
	nftPath := m.nftPath()
	_ = m.setNFTInclude(nftPath, false)

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = m.runner()(cctx, "nft", "delete", "table", "inet", "hysteria_porthopping")
	if err := os.Remove(nftPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// setNFTInclude 在 /etc/nftables.conf 中幂等添加或移除 include "<nftPath>" 行，绝不覆写其他内容。
func (m *HysteriaManager) setNFTInclude(nftPath string, add bool) error {
	confPath := m.nftMainConf()
	includeLine := fmt.Sprintf(`include "%s"`, nftPath)

	raw, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			if !add {
				return nil
			}
			content := "#!/usr/sbin/nft -f\n" + includeLine + "\n"
			if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
				return err
			}
			return os.WriteFile(confPath, []byte(content), 0o644)
		}
		return err
	}

	lines := strings.Split(string(raw), "\n")
	var out []string
	found := false
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == includeLine {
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
	newContent := strings.Join(out, "\n")
	if !strings.HasSuffix(newContent, "\n") {
		newContent += "\n"
	}
	if newContent == string(raw) {
		return nil
	}
	return atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    confPath,
		Content: []byte(newContent),
		Perm:    0o644,
	})
}

// EnsurePortHoppingOnStartup 在面板启动时幂等重载已启用的端口跳跃 nftables 表，双重保障 VPS 重启不丢失。
func (m *HysteriaManager) EnsurePortHoppingOnStartup(ctx context.Context) error {
	meta := m.loadMeta(ctx)
	if !meta.PortHopping {
		return nil
	}
	raw, err := os.ReadFile(m.configPath())
	if err != nil {
		return nil
	}
	cfg, err := ParseHysteriaYAML(raw)
	if err != nil {
		return nil
	}
	if cfg.Mimic != nil && cfg.Mimic.Enabled {
		return nil
	}
	mainPort, err := ParseListenPort(cfg.Listen)
	if err != nil {
		return nil
	}
	iface := strings.TrimSpace(meta.HopInterface)
	if iface == "" {
		iface = m.DetectDefaultInterface(ctx)
	}
	if iface == "" {
		return errors.New("启动重载端口跳跃失败：无法探测默认公网网卡")
	}
	return m.applyPortHoppingNFT(ctx, iface, meta.HopStart, meta.HopEnd, mainPort)
}
