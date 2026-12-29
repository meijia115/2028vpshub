package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

const (
	// DefaultReloadDelay 为防代理断连的默认后台平滑重启延迟（1.5 秒）。
	DefaultReloadDelay = 1500 * time.Millisecond
)

// SelfStealCandidate 表示可供 Xray 443 自偷的本机公开站点（严格排除 is_panel=true）。
type SelfStealCandidate struct {
	Domain     string `json:"domain"`
	Mode       string `json:"mode"`
	CertDomain string `json:"cert_domain"`
}

// ShareLinkItem 表示单个用户的客户端分享链接与离线二维码。
type ShareLinkItem struct {
	UUID      string `json:"uuid"`
	Email     string `json:"email"`
	Link      string `json:"link"`
	QRDataURL string `json:"qr_data_url"`
	HasHost   bool   `json:"has_host"`
}

// XraySnapshot 返回「代理服务」Xray 页初始化所需的全部真实状态。
type XraySnapshot struct {
	Configured           bool                  `json:"configured"`
	ServiceActive        bool                  `json:"service_active"`
	ServiceStatus        string                `json:"service_status"`
	XrayVersion          string                `json:"xray_version"`
	ConfigPath           string                `json:"config_path"`
	State                ParsedXrayState       `json:"state"`
	Meta                 MetaState             `json:"meta"`
	RawJSON              string                `json:"raw_json"`
	SelfStealCandidates  []SelfStealCandidate  `json:"self_steal_candidates"`
	BlockedPanelDomains  []string              `json:"blocked_panel_domains"`
	RecommendedDecoys    []ExternalDecoyPreset `json:"recommended_decoys"`
	AllowedFingerprints      []string              `json:"allowed_fingerprints"`
	AllowedXHTTPModes        []string              `json:"allowed_xhttp_modes"`
	AllowedDomainStrategies  []string              `json:"allowed_domain_strategies"`
	AllowedSniffDestOverride []string              `json:"allowed_sniff_dest_override"`
	ShareLinks               []ShareLinkItem       `json:"share_links"`
	ServerAddressMissing bool                  `json:"server_address_missing"`
	LastReloadError      string                `json:"last_reload_error,omitempty"`
	ReloadPending        bool                  `json:"reload_pending"`
}

// SimpleSaveRequest 对应小白一键强抗审查模式保存请求。
type SimpleSaveRequest struct {
	Scheme          string `json:"scheme"`      // vision | xhttp
	TargetType      string `json:"target_type"` // self_steal | external
	SelfStealDomain string `json:"self_steal_domain"`
	ExternalTarget  string `json:"external_target"`
	ServerAddress   string `json:"server_address"`
	Fingerprint     string `json:"fingerprint"`
	Remark          string `json:"remark"`
	UUID            string `json:"uuid"`
	PrivateKey      string `json:"private_key"`
	ShortID         string `json:"short_id"`
	Actor           string `json:"-"`
	ClientIP        string `json:"-"`
}

// AdvancedSaveRequest 对应专业化配置模式保存请求。
type AdvancedSaveRequest struct {
	Scheme                string               `json:"scheme"`
	TargetType            string               `json:"target_type"`
	SelfStealDomain       string               `json:"self_steal_domain"`
	ExternalTarget        string               `json:"external_target"`
	ServerAddress         string               `json:"server_address"`
	Fingerprint           string               `json:"fingerprint"`
	SpiderX               string               `json:"spider_x"`
	Remark                string               `json:"remark"`
	Xver                  *int                 `json:"xver"`
	Sniffing              *XraySniffing        `json:"sniffing"`
	DomainStrategy        string               `json:"domain_strategy"`
	Clients               []XrayClient         `json:"clients"`
	ServerNames           []string             `json:"server_names"`
	PrivateKey            string               `json:"private_key"`
	ShortIDs              []string             `json:"short_ids"`
	XHTTPMode             string               `json:"xhttp_mode"`
	XHTTPPath             string               `json:"xhttp_path"`
	MaxTimeDiff           int64                `json:"max_time_diff"`
	MinClientVer          string               `json:"min_client_ver"`
	MaxClientVer          string               `json:"max_client_ver"`
	MLDSA65Seed           string               `json:"mldsa65_seed"`
	LimitFallbackUpload   *LimitFallbackConfig `json:"limit_fallback_upload"`
	LimitFallbackDownload *LimitFallbackConfig `json:"limit_fallback_download"`
	Actor                 string               `json:"-"`
	ClientIP              string               `json:"-"`
}

// RawSaveRequest 对应原始 JSON 高级编辑器校验/保存请求。
type RawSaveRequest struct {
	RawJSON       string `json:"raw_json"`
	ValidateOnly  bool   `json:"validate_only"`
	ServerAddress string `json:"server_address"`
	Fingerprint   string `json:"fingerprint"`
	Remark        string `json:"remark"`
	Actor         string `json:"-"`
	ClientIP      string `json:"-"`
}

// SaveResult 返回保存与延迟重载调度结果。
type SaveResult struct {
	ReloadScheduled bool         `json:"reload_scheduled"`
	ReloadDelayMS   int64        `json:"reload_delay_ms"`
	Snapshot        XraySnapshot `json:"snapshot"`
}

// GeneratedSecrets 返回纯 Go 生成的新随机密钥、UUID 与 ShortID（不落盘）。
type GeneratedSecrets struct {
	UUID       string `json:"uuid"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
}

// Manager 封装模块 5.1（Xray v26.11.9）全部核心业务、防误拦与延迟平滑重启逻辑。
type Manager struct {
	Store           *store.Store
	Audit           *audit.Logger
	XrayConfigPath  string
	XrayBin         string
	ReloadDelay     time.Duration
	ValidateFn      func(tmpPath string) error
	RestartFn       func() error
	ServiceActiveFn func() (bool, string)
	VersionFn       func() string

	cfgMu           sync.Mutex
	mu              sync.Mutex
	reloadTimer     *time.Timer
	reloadGen       uint64
	reloadPending   bool
	pendingBackup   string
	pendingExisted  bool
	pendingPerm     os.FileMode
	pendingMeta     MetaState
	hasPendingMeta  bool
	lastReloadError string
	reloadWG        sync.WaitGroup
}

// NewManager 创建默认 Xray 管理器。
func NewManager(st *store.Store, aud *audit.Logger) *Manager {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Manager{
		Store:          st,
		Audit:          aud,
		XrayConfigPath: DefaultXrayConfigPath,
		XrayBin:        DefaultXrayBin,
		ReloadDelay:    DefaultReloadDelay,
	}
}

func (m *Manager) configPath() string {
	if strings.TrimSpace(m.XrayConfigPath) != "" {
		return m.XrayConfigPath
	}
	return DefaultXrayConfigPath
}

func (m *Manager) xrayBin() string {
	if strings.TrimSpace(m.XrayBin) != "" {
		return m.XrayBin
	}
	return DefaultXrayBin
}

func (m *Manager) reloadDelay() time.Duration {
	if m.ReloadDelay > 0 {
		return m.ReloadDelay
	}
	return DefaultReloadDelay
}

// GenerateSecrets 使用纯 Go 生成一套标准 X25519 密钥对、UUID 与 ShortID（不改动配置）。
func (m *Manager) GenerateSecrets() (GeneratedSecrets, error) {
	kp, err := GenerateX25519KeyPair()
	if err != nil {
		return GeneratedSecrets{}, err
	}
	uid, err := GenerateUUID()
	if err != nil {
		return GeneratedSecrets{}, err
	}
	sid, err := GenerateShortID(12)
	if err != nil {
		return GeneratedSecrets{}, err
	}
	return GeneratedSecrets{
		UUID:       uid,
		PrivateKey: kp.PrivateKey,
		PublicKey:  kp.PublicKey,
		ShortID:    sid,
	}, nil
}

// BlockedDomains 收集所有严禁作为 REALITY 伪装目标的面板后台域名。
func (m *Manager) BlockedDomains(ctx context.Context) (map[string]string, error) {
	blocked := map[string]string{}
	if m.Store == nil {
		return blocked, nil
	}
	sites, err := m.Store.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range sites {
		if s.IsPanel && strings.TrimSpace(s.Domain) != "" {
			blocked[strings.ToLower(strings.TrimSpace(s.Domain))] = "该域名已标记为 VPS Hub 面板后台站点"
		}
	}
	settings, err := m.Store.LoadSettings(ctx)
	if err == nil && strings.TrimSpace(settings.BoundDomain) != "" {
		d := strings.ToLower(strings.TrimSpace(settings.BoundDomain))
		if _, exists := blocked[d]; !exists {
			blocked[d] = "该域名为 VPS Hub 面板绑定域名"
		}
	}
	return blocked, nil
}

// ListSelfStealCandidates 列出已启用、已有证书且非面板后台的本机公开站点。
func (m *Manager) ListSelfStealCandidates(ctx context.Context) ([]SelfStealCandidate, map[string]string, error) {
	blocked, err := m.BlockedDomains(ctx)
	if err != nil {
		return nil, nil, err
	}
	if m.Store == nil {
		return []SelfStealCandidate{}, blocked, nil
	}
	sites, err := m.Store.ListSites(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := []SelfStealCandidate{}
	for _, s := range sites {
		d := strings.ToLower(strings.TrimSpace(s.Domain))
		if !s.Enabled || s.IsPanel || d == "" {
			continue
		}
		if strings.TrimSpace(s.CertPath) == "" || strings.TrimSpace(s.KeyPath) == "" {
			continue
		}
		if _, isBlocked := blocked[d]; isBlocked {
			continue
		}
		out = append(out, SelfStealCandidate{
			Domain:     s.Domain,
			Mode:       s.Mode,
			CertDomain: s.CertDomain,
		})
	}
	return out, blocked, nil
}

// Snapshot 读取当前磁盘 Xray 配置与元数据并返回完整状态快照。
// 若处于 M1 初始无节点状态，严格返回 Configured=false，绝不生成默认节点或分享链接。
func (m *Manager) Snapshot(ctx context.Context) (XraySnapshot, error) {
	candidates, blocked, err := m.ListSelfStealCandidates(ctx)
	if err != nil {
		return XraySnapshot{}, err
	}

	active, statusText := m.checkServiceActive()
	meta := m.loadMeta(ctx)

	var (
		parsed  ParsedXrayState
		rawText string
	)
	rawBytes, readErr := os.ReadFile(m.configPath())
	if readErr == nil {
		rawText = string(rawBytes)
		p, parseErr := ParseXrayConfig(rawBytes)
		if parseErr != nil {
			return XraySnapshot{}, parseErr
		}
		parsed = p
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return XraySnapshot{}, fmt.Errorf("读取 Xray 配置文件失败: %w", readErr)
	}

	if meta.Fingerprint == "" {
		meta.Fingerprint = DefaultFingerprint
	}
	if meta.Scheme == "" && parsed.Configured {
		meta.Scheme = parsed.Scheme
	}
	if meta.TargetType == "" && parsed.Configured {
		meta.TargetType = parsed.TargetType
	}
	if meta.SelfStealDomain == "" && parsed.Configured && parsed.TargetType == TargetSelfSteal && len(parsed.ServerNames) > 0 {
		meta.SelfStealDomain = parsed.ServerNames[0]
	}

	shareLinks := []ShareLinkItem{}
	addrMissing := false
	if parsed.Configured {
		serverAddr := strings.TrimSpace(meta.ServerAddress)
		if serverAddr == "" && parsed.TargetType == TargetSelfSteal && len(parsed.ServerNames) > 0 {
			serverAddr = parsed.ServerNames[0]
		}
		primarySNI := ""
		if len(parsed.ServerNames) > 0 {
			primarySNI = parsed.ServerNames[0]
		}
		primarySID := ""
		if len(parsed.ShortIDs) > 0 {
			primarySID = parsed.ShortIDs[0]
		}
		if serverAddr == "" {
			addrMissing = true
		}
		for idx, c := range parsed.Clients {
			hostForLink := serverAddr
			hasHost := true
			if hostForLink == "" {
				hostForLink = "<你的服务器IP或域名>"
				hasHost = false
			}
			remark := strings.TrimSpace(meta.Remark)
			if remark == "" {
				if parsed.Scheme == SchemeXHTTP {
					remark = "VPSHub-REALITY-XHTTP"
				} else {
					remark = "VPSHub-REALITY-Vision"
				}
			}
			if len(parsed.Clients) > 1 {
				label := strings.TrimSpace(c.Email)
				if label == "" {
					label = fmt.Sprintf("user-%d", idx+1)
				}
				remark = remark + "-" + label
			}
			link := BuildVLESSLink(ShareLinkInput{
				UUID:        c.ID,
				ServerAddr:  hostForLink,
				Port:        parsed.Port,
				Scheme:      parsed.Scheme,
				ServerName:  primarySNI,
				Fingerprint: meta.Fingerprint,
				PublicKey:   parsed.PublicKey,
				ShortID:     primarySID,
				XHTTPMode:   parsed.XHTTPMode,
				XHTTPPath:   parsed.XHTTPPath,
				SpiderX:     meta.SpiderX,
				Remark:      remark,
			})
			qr := ""
			if hasHost {
				if dataURL, qrErr := GenerateQRDataURL(link, 220); qrErr == nil {
					qr = dataURL
				}
			}
			shareLinks = append(shareLinks, ShareLinkItem{
				UUID:      c.ID,
				Email:     c.Email,
				Link:      link,
				QRDataURL: qr,
				HasHost:   hasHost,
			})
		}
	}

	m.mu.Lock()
	lastErr := m.lastReloadError
	pending := m.reloadPending
	m.mu.Unlock()

	return XraySnapshot{
		Configured:           parsed.Configured,
		ServiceActive:        active,
		ServiceStatus:        statusText,
		XrayVersion:          m.xrayVersion(),
		ConfigPath:           m.configPath(),
		State:                parsed,
		Meta:                 meta,
		RawJSON:              rawText,
		SelfStealCandidates:  candidates,
		BlockedPanelDomains:  BlockedDomainsList(blocked),
		RecommendedDecoys:    RecommendedExternalDecoys,
		AllowedFingerprints:      AllowedFingerprints,
		AllowedXHTTPModes:        AllowedXHTTPModes,
		AllowedDomainStrategies:  AllowedDomainStrategies,
		AllowedSniffDestOverride: AllowedSniffDestOverride,
		ShareLinks:               shareLinks,
		ServerAddressMissing: addrMissing,
		LastReloadError:      lastErr,
		ReloadPending:        pending,
	}, nil
}

// SaveSimple 保存基础一键强抗审查模式配置。
func (m *Manager) SaveSimple(ctx context.Context, req SimpleSaveRequest) (SaveResult, error) {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()

	candidates, blocked, err := m.ListSelfStealCandidates(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	existingParsed, existingRouting, existingLog := m.readExistingBase()
	existingMeta := m.loadMeta(ctx)

	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = SchemeVision
	}
	if scheme != SchemeVision && scheme != SchemeXHTTP {
		return SaveResult{}, fmt.Errorf("不支持的方案：%q（仅支持 vision 或 xhttp）", req.Scheme)
	}

	fp, err := ValidateFingerprint(req.Fingerprint)
	if err != nil {
		return SaveResult{}, err
	}

	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	if targetType == "" {
		if len(candidates) > 0 {
			targetType = TargetSelfSteal
		} else {
			targetType = TargetExternal
		}
	}

	var (
		target          string
		xver            int
		serverNames     []string
		selfStealDomain string
		externalTarget  string
	)
	switch targetType {
	case TargetSelfSteal:
		domain := strings.ToLower(strings.TrimSpace(req.SelfStealDomain))
		if domain == "" {
			return SaveResult{}, errors.New("请选择一个用于自偷伪装的本机公开站点")
		}
		if reason, isBlocked := blocked[domain]; isBlocked {
			return SaveResult{}, fmt.Errorf("严禁选择面板后台域名 %q 作为伪装目标：%s", domain, reason)
		}
		found := false
		for _, c := range candidates {
			if strings.EqualFold(c.Domain, domain) {
				domain = c.Domain
				found = true
				break
			}
		}
		if !found {
			return SaveResult{}, fmt.Errorf("站点 %q 不存在、未启用、未绑定证书或属于面板后台域名，无法用于自偷伪装", domain)
		}
		target = DefaultSelfStealTarget
		xver = 1
		serverNames = []string{domain}
		selfStealDomain = domain
	case TargetExternal:
		normTarget, host, normErr := NormalizeExternalTarget(req.ExternalTarget, req.ExternalTarget)
		if normErr != nil {
			return SaveResult{}, normErr
		}
		validatedNames, vErr := ValidateServerNames([]string{host}, blocked)
		if vErr != nil {
			return SaveResult{}, vErr
		}
		target = normTarget
		xver = 0
		serverNames = validatedNames
		externalTarget = normTarget
	default:
		return SaveResult{}, fmt.Errorf("不支持的伪装目标类型：%q", req.TargetType)
	}

	var clients []XrayClient
	uuid := strings.TrimSpace(req.UUID)
	if existingParsed.Configured && len(existingParsed.Clients) > 0 {
		clients = make([]XrayClient, len(existingParsed.Clients))
		copy(clients, existingParsed.Clients)
		if uuid != "" {
			if err := ValidateUUID(uuid); err != nil {
				return SaveResult{}, err
			}
			clients[0].ID = uuid
		} else if err := ValidateUUID(clients[0].ID); err != nil {
			return SaveResult{}, err
		}
		if scheme == SchemeXHTTP {
			for i := range clients {
				clients[i].Flow = ""
			}
		}
	} else {
		if uuid == "" {
			uuid, err = GenerateUUID()
			if err != nil {
				return SaveResult{}, err
			}
		}
		if err := ValidateUUID(uuid); err != nil {
			return SaveResult{}, err
		}
		clients = []XrayClient{{ID: uuid}}
	}

	privKey := strings.TrimSpace(req.PrivateKey)
	if privKey == "" {
		if existingParsed.Configured && existingParsed.PrivateKey != "" {
			privKey = existingParsed.PrivateKey
		} else {
			kp, kpErr := GenerateX25519KeyPair()
			if kpErr != nil {
				return SaveResult{}, kpErr
			}
			privKey = kp.PrivateKey
		}
	}

	var shortIDs []string
	shortID := strings.ToLower(strings.TrimSpace(req.ShortID))
	if existingParsed.Configured && len(existingParsed.ShortIDs) > 0 {
		shortIDs = append([]string{}, existingParsed.ShortIDs...)
		if shortID != "" {
			if err := ValidateShortID(shortID, false); err != nil {
				return SaveResult{}, err
			}
			shortIDs[0] = shortID
		}
	} else {
		if shortID == "" {
			shortID, err = GenerateShortID(12)
			if err != nil {
				return SaveResult{}, err
			}
		}
		if err := ValidateShortID(shortID, false); err != nil {
			return SaveResult{}, err
		}
		shortIDs = []string{shortID}
	}

	// 同类型切换时保留额外 serverNames，跨类型（如自偷切外部）则避免混用不匹配域名
	if existingParsed.Configured && existingParsed.TargetType == targetType && len(existingParsed.ServerNames) > 1 {
		mergedSNI := append([]string{}, serverNames...)
		for _, sn := range existingParsed.ServerNames {
			norm := strings.ToLower(strings.TrimSpace(sn))
			if norm == "" || strings.EqualFold(norm, serverNames[0]) {
				continue
			}
			if _, isBlocked := blocked[norm]; isBlocked {
				continue
			}
			mergedSNI = append(mergedSNI, norm)
		}
		serverNames = mergedSNI
	}

	xPath := DefaultXHTTPPath
	xMode := DefaultXHTTPMode
	var (
		sniffing       *XraySniffing
		domainStrategy string
		maxTimeDiff    int64
		minClientVer   string
		maxClientVer   string
		mldsa65Seed    string
		limitUp        *LimitFallbackConfig
		limitDown      *LimitFallbackConfig
	)
	if existingParsed.Configured {
		if existingParsed.XHTTPPath != "" {
			xPath = existingParsed.XHTTPPath
		}
		if existingParsed.XHTTPMode != "" {
			xMode = existingParsed.XHTTPMode
		}
		sniffing = existingParsed.Sniffing
		domainStrategy = existingParsed.DomainStrategy
		maxTimeDiff = existingParsed.MaxTimeDiff
		minClientVer = existingParsed.MinClientVer
		maxClientVer = existingParsed.MaxClientVer
		mldsa65Seed = existingParsed.MLDSA65Seed
		limitUp = existingParsed.LimitFallbackUpload
		limitDown = existingParsed.LimitFallbackDownload
	}

	cfgBytes, err := BuildXrayConfig(BuildXrayConfigSpec{
		Scheme:                scheme,
		Target:                target,
		Xver:                  xver,
		Clients:               clients,
		ServerNames:           serverNames,
		PrivateKey:            privKey,
		ShortIDs:              shortIDs,
		XHTTPMode:             xMode,
		XHTTPPath:             xPath,
		Sniffing:              sniffing,
		DomainStrategy:        domainStrategy,
		MaxTimeDiff:           maxTimeDiff,
		MinClientVer:          minClientVer,
		MaxClientVer:          maxClientVer,
		MLDSA65Seed:           mldsa65Seed,
		LimitFallbackUpload:   limitUp,
		LimitFallbackDownload: limitDown,
		ExistingRouting:       existingRouting,
		ExistingLog:           existingLog,
	})
	if err != nil {
		return SaveResult{}, err
	}

	meta := MetaState{
		Mode:            ModeSimple,
		Scheme:          scheme,
		TargetType:      targetType,
		SelfStealDomain: selfStealDomain,
		ExternalTarget:  externalTarget,
		ServerAddress:   strings.TrimSpace(req.ServerAddress),
		Fingerprint:     fp,
		SpiderX:         existingMeta.SpiderX,
		Remark:          strings.TrimSpace(req.Remark),
		UpdatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if meta.ServerAddress == "" && selfStealDomain != "" {
		meta.ServerAddress = selfStealDomain
	}

	detail := fmt.Sprintf("小白模式保存：scheme=%s target_type=%s target=%s xver=%d sni=%s",
		scheme, targetType, target, xver, strings.Join(serverNames, ","))
	return m.applyConfig(ctx, cfgBytes, meta, req.Actor, req.ClientIP, "xray_save_simple", detail)
}

// SaveAdvanced 保存专业化配置模式配置。
func (m *Manager) SaveAdvanced(ctx context.Context, req AdvancedSaveRequest) (SaveResult, error) {
	candidates, blocked, err := m.ListSelfStealCandidates(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	existingParsed, existingRouting, existingLog := m.readExistingBase()

	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = SchemeVision
	}
	fp, err := ValidateFingerprint(req.Fingerprint)
	if err != nil {
		return SaveResult{}, err
	}
	spiderX, err := ValidateSpiderX(req.SpiderX)
	if err != nil {
		return SaveResult{}, err
	}

	serverNames, err := ValidateServerNames(req.ServerNames, blocked)
	if err != nil {
		return SaveResult{}, err
	}

	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	var (
		target          string
		xver            int
		selfStealDomain string
		externalTarget  string
	)
	if targetType == TargetSelfSteal {
		domain := strings.ToLower(strings.TrimSpace(req.SelfStealDomain))
		if domain == "" {
			domain = serverNames[0]
		}
		if reason, isBlocked := blocked[domain]; isBlocked {
			return SaveResult{}, fmt.Errorf("严禁选择面板后台域名 %q 作为伪装目标：%s", domain, reason)
		}
		found := false
		for _, c := range candidates {
			if strings.EqualFold(c.Domain, domain) {
				domain = c.Domain
				found = true
				break
			}
		}
		if !found {
			return SaveResult{}, fmt.Errorf("站点 %q 不存在、未启用、未绑定证书或属于面板后台域名，无法用于自偷伪装", domain)
		}
		target = DefaultSelfStealTarget
		xver = 1
		selfStealDomain = domain
		// 确保所选站点域名位于 serverNames 首位
		merged := []string{domain}
		for _, sn := range serverNames {
			if !strings.EqualFold(sn, domain) {
				merged = append(merged, sn)
			}
		}
		serverNames = merged
	} else {
		targetType = TargetExternal
		normTarget, host, normErr := NormalizeExternalTarget(req.ExternalTarget, serverNames[0])
		if normErr != nil {
			return SaveResult{}, normErr
		}
		if reason, isBlocked := blocked[host]; isBlocked {
			return SaveResult{}, fmt.Errorf("严禁使用面板后台域名 %q 作为外部伪装目标：%s", host, reason)
		}
		target = normTarget
		xver = 0
		externalTarget = normTarget
	}

	privKey := strings.TrimSpace(req.PrivateKey)
	if privKey == "" && existingParsed.Configured {
		privKey = existingParsed.PrivateKey
	}
	if privKey == "" {
		return SaveResult{}, errors.New("X25519 私钥不能为空，请先点击“生成密钥”")
	}

	shortIDs := req.ShortIDs
	if len(shortIDs) == 0 && existingParsed.Configured {
		shortIDs = existingParsed.ShortIDs
	}

	if req.Xver != nil {
		if err := ValidateXver(*req.Xver); err != nil {
			return SaveResult{}, err
		}
		xver = *req.Xver
	}

	if req.MaxTimeDiff < 0 {
		return SaveResult{}, errors.New("maxTimeDiff 不能为负数")
	}

	cfgBytes, err := BuildXrayConfig(BuildXrayConfigSpec{
		Scheme:                scheme,
		Target:                target,
		Xver:                  xver,
		Clients:               req.Clients,
		ServerNames:           serverNames,
		PrivateKey:            privKey,
		ShortIDs:              shortIDs,
		XHTTPMode:             req.XHTTPMode,
		XHTTPPath:             req.XHTTPPath,
		Sniffing:              req.Sniffing,
		DomainStrategy:        req.DomainStrategy,
		MaxTimeDiff:           req.MaxTimeDiff,
		MinClientVer:          req.MinClientVer,
		MaxClientVer:          req.MaxClientVer,
		MLDSA65Seed:           req.MLDSA65Seed,
		LimitFallbackUpload:   req.LimitFallbackUpload,
		LimitFallbackDownload: req.LimitFallbackDownload,
		ExistingRouting:       existingRouting,
		ExistingLog:           existingLog,
	})
	if err != nil {
		return SaveResult{}, err
	}

	meta := MetaState{
		Mode:            ModeAdvanced,
		Scheme:          scheme,
		TargetType:      targetType,
		SelfStealDomain: selfStealDomain,
		ExternalTarget:  externalTarget,
		ServerAddress:   strings.TrimSpace(req.ServerAddress),
		Fingerprint:     fp,
		SpiderX:         spiderX,
		Remark:          strings.TrimSpace(req.Remark),
		UpdatedAt:       time.Now().UTC().Format(time.RFC3339),
	}

	detail := fmt.Sprintf("专业模式保存：scheme=%s clients=%d target=%s xver=%d sni=%s shortIds=%d",
		scheme, len(req.Clients), target, xver, strings.Join(serverNames, ","), len(shortIDs))
	return m.applyConfig(ctx, cfgBytes, meta, req.Actor, req.ClientIP, "xray_save_advanced", detail)
}

// SaveRawJSON 校验并（可选）保存原始 JSON 高级编辑器配置。
func (m *Manager) SaveRawJSON(ctx context.Context, req RawSaveRequest) (SaveResult, error) {
	blocked, err := m.BlockedDomains(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	pretty, err := ValidateRawXrayJSON([]byte(req.RawJSON), blocked)
	if err != nil {
		return SaveResult{}, err
	}

	// 若仅做校验，写入临时文件跑 xray run -test 后即删
	if req.ValidateOnly {
		dir := filepath.Dir(m.configPath())
		_ = os.MkdirAll(dir, 0o755)
		tmpFile, err := os.CreateTemp(dir, ".xray-check-*.json")
		if err != nil {
			// 在免 root 单测或只读目录场景下退回系统临时目录
			tmpFile, err = os.CreateTemp("", ".xray-check-*.json")
			if err != nil {
				return SaveResult{}, fmt.Errorf("创建校验临时文件失败: %w", err)
			}
		}
		tmpPath := tmpFile.Name()
		defer os.Remove(tmpPath)
		if _, err := tmpFile.Write(pretty); err != nil {
			_ = tmpFile.Close()
			return SaveResult{}, err
		}
		_ = tmpFile.Close()
		if err := m.validateFile(tmpPath); err != nil {
			return SaveResult{}, err
		}
		snap, err := m.Snapshot(ctx)
		if err != nil {
			return SaveResult{}, err
		}
		return SaveResult{ReloadScheduled: false, Snapshot: snap}, nil
	}

	fp, err := ValidateFingerprint(req.Fingerprint)
	if err != nil {
		return SaveResult{}, err
	}
	existingMeta := m.loadMeta(ctx)
	parsed, _ := ParseXrayConfig(pretty)
	meta := existingMeta
	meta.Mode = ModeRaw
	meta.Fingerprint = fp
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(req.ServerAddress) != "" {
		meta.ServerAddress = strings.TrimSpace(req.ServerAddress)
	}
	if strings.TrimSpace(req.Remark) != "" {
		meta.Remark = strings.TrimSpace(req.Remark)
	}
	if parsed.Configured {
		meta.Scheme = parsed.Scheme
		meta.TargetType = parsed.TargetType
		if parsed.TargetType == TargetSelfSteal && len(parsed.ServerNames) > 0 {
			meta.SelfStealDomain = parsed.ServerNames[0]
		}
	}

	detail := fmt.Sprintf("原始 JSON 保存：configured=%v scheme=%s sni=%s",
		parsed.Configured, parsed.Scheme, strings.Join(parsed.ServerNames, ","))
	return m.applyConfig(ctx, pretty, meta, req.Actor, req.ClientIP, "xray_save_raw", detail)
}

func (m *Manager) applyConfig(ctx context.Context, cfgBytes []byte, meta MetaState, actor, clientIP, action, detail string) (SaveResult, error) {
	targetPath := filepath.Clean(m.configPath())
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SaveResult{}, fmt.Errorf("创建配置目录 %s 失败: %w", dir, err)
	}

	// 保存一份前序备份，供后台延迟 1.5s 重启失败时自动回滚
	var (
		existed    bool
		perm       os.FileMode = 0o644
		backupPath string
	)
	if info, err := os.Stat(targetPath); err == nil {
		existed = true
		perm = info.Mode().Perm()
		bp, cpErr := copyFileTemp(targetPath, dir, ".xray-rollback-*.bak", perm)
		if cpErr != nil {
			return SaveResult{}, fmt.Errorf("创建回滚备份失败: %w", cpErr)
		}
		backupPath = bp
	}

	// 使用公共 AtomicWriteAndReload：写临时文件 -> xray run -test 校验 -> 原子替换
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    targetPath,
		Content: cfgBytes,
		Perm:    perm,
		Validate: func(tmpPath string) error {
			return m.validateFile(tmpPath)
		},
	}); err != nil {
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
		m.audit(ctx, actor, clientIP, action+"_failed", fmt.Sprintf("%s（失败：%v）", detail, err))
		return SaveResult{}, err
	}

	prevMeta := m.loadMeta(ctx)
	m.saveMeta(ctx, meta)
	m.audit(ctx, actor, clientIP, action, detail+"（已通过校验并计划 1.5s 后平滑重启）")

	delay := m.reloadDelay()
	m.scheduleDelayedRestart(targetPath, existed, backupPath, perm, prevMeta, actor, clientIP, delay)

	snap, err := m.Snapshot(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	return SaveResult{
		ReloadScheduled: true,
		ReloadDelayMS:   delay.Milliseconds(),
		Snapshot:        snap,
	}, nil
}

func (m *Manager) scheduleDelayedRestart(targetPath string, existed bool, backupPath string, perm os.FileMode, prevMeta MetaState, actor, clientIP string, delay time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.reloadTimer != nil {
		if m.reloadTimer.Stop() {
			m.reloadWG.Done()
		}
		// 连续快速保存时保留最早那份“尚未重启验证过”的备份与元数据，清理中间备份
		if backupPath != "" && m.pendingBackup != "" {
			_ = os.Remove(backupPath)
		}
	} else {
		m.pendingBackup = backupPath
		m.pendingExisted = existed
		m.pendingPerm = perm
		m.pendingMeta = prevMeta
		m.hasPendingMeta = true
	}
	if m.pendingBackup == "" && backupPath != "" {
		m.pendingBackup = backupPath
		m.pendingExisted = existed
		m.pendingPerm = perm
		if !m.hasPendingMeta {
			m.pendingMeta = prevMeta
			m.hasPendingMeta = true
		}
	}

	m.reloadGen++
	gen := m.reloadGen
	m.reloadPending = true
	m.lastReloadError = ""

	m.reloadWG.Add(1)
	timer := time.AfterFunc(delay, func() {
		defer m.reloadWG.Done()
		m.runScheduledRestart(gen, targetPath, actor, clientIP)
	})
	m.reloadTimer = timer
}

func (m *Manager) runScheduledRestart(gen uint64, targetPath, actor, clientIP string) {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()

	m.mu.Lock()
	if gen != m.reloadGen {
		m.mu.Unlock()
		return
	}
	backupPath := m.pendingBackup
	existed := m.pendingExisted
	perm := m.pendingPerm
	prevMeta := m.pendingMeta
	hasPrevMeta := m.hasPendingMeta
	m.pendingBackup = ""
	m.hasPendingMeta = false
	m.reloadTimer = nil
	m.reloadPending = false
	m.mu.Unlock()

	defer func() {
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
	}()

	restartFn := m.RestartFn
	if restartFn == nil {
		restartFn = func() error {
			cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(cctx, "systemctl", "restart", "xray")
			var buf bytes.Buffer
			cmd.Stdout = &buf
			cmd.Stderr = &buf
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("systemctl restart xray 失败: %s", strings.TrimSpace(buf.String()))
			}
			return nil
		}
	}

	if err := restartFn(); err != nil {
		rbErr := restoreBackupFile(targetPath, existed, backupPath, perm)
		if rbErr == nil && hasPrevMeta {
			m.saveMeta(context.Background(), prevMeta)
		}
		var retryErr error
		if rbErr == nil && existed {
			retryErr = restartFn()
		}
		errMsg := fmt.Sprintf("延迟重启 Xray 失败：%v（已尝试回滚原配置，fileErr=%v, retryErr=%v）", err, rbErr, retryErr)
		m.mu.Lock()
		m.lastReloadError = errMsg
		m.mu.Unlock()
		m.audit(context.Background(), actor, clientIP, "xray_restart_rollback", errMsg)
		return
	}

	if backupPath != "" {
		_ = os.Remove(backupPath)
	}
	m.mu.Lock()
	m.lastReloadError = ""
	m.mu.Unlock()
	m.audit(context.Background(), actor, clientIP, "xray_restarted", "Xray 已完成 1.5s 延迟平滑重启")
}

// WaitPendingReload 等待当前计划中的延迟重启任务执行完毕（供优雅退出或测试使用）。
func (m *Manager) WaitPendingReload() {
	m.reloadWG.Wait()
}

func (m *Manager) validateFile(tmpPath string) error {
	if m.ValidateFn != nil {
		return m.ValidateFn(tmpPath)
	}
	// 双保险：AtomicWriteAndReload 已保留 .json 后缀，同时显式指定 -format json，彻底杜绝 Failed to get format。
	cmd := exec.Command(m.xrayBin(), "run", "-test", "-format", "json", "-c", tmpPath)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("xray run -test 校验失败: %s", strings.TrimSpace(buf.String()))
	}
	return nil
}

func (m *Manager) checkServiceActive() (bool, string) {
	if m.ServiceActiveFn != nil {
		return m.ServiceActiveFn()
	}
	cmd := exec.Command("systemctl", "is-active", "xray")
	out, err := cmd.Output()
	state := strings.TrimSpace(string(out))
	if state == "" {
		if err != nil {
			return false, "unknown"
		}
	}
	return state == "active", state
}

func (m *Manager) xrayVersion() string {
	if m.VersionFn != nil {
		return m.VersionFn()
	}
	cmd := exec.Command(m.xrayBin(), "version")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	line := strings.SplitN(string(out), "\n", 2)[0]
	return strings.TrimSpace(line)
}

func (m *Manager) readExistingBase() (ParsedXrayState, map[string]any, map[string]any) {
	raw, err := os.ReadFile(m.configPath())
	if err != nil {
		return ParsedXrayState{}, nil, nil
	}
	parsed, _ := ParseXrayConfig(raw)
	var extra struct {
		Routing map[string]any `json:"routing"`
		Log     map[string]any `json:"log"`
	}
	_ = json.Unmarshal(raw, &extra)
	return parsed, extra.Routing, extra.Log
}

func (m *Manager) loadMeta(ctx context.Context) MetaState {
	if m.Store == nil {
		return MetaState{}
	}
	raw, ok, err := m.Store.GetSetting(ctx, MetaSettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return MetaState{}
	}
	var meta MetaState
	_ = json.Unmarshal([]byte(raw), &meta)
	return meta
}

func (m *Manager) saveMeta(ctx context.Context, meta MetaState) {
	if m.Store == nil {
		return
	}
	if b, err := json.Marshal(meta); err == nil {
		_ = m.Store.SetSetting(ctx, MetaSettingKey, string(b))
	}
}

func (m *Manager) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if m.Audit != nil {
		_ = m.Audit.Log(ctx, actor, clientIP, "proxy", action, detail)
	}
}

func copyFileTemp(srcPath, dir, pattern string, perm os.FileMode) (string, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	path := dst.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Close(); err != nil {
		return "", err
	}
	ok = true
	return path, nil
}

func restoreBackupFile(target string, existed bool, backupPath string, perm os.FileMode) error {
	if !existed {
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return err
		}
		if backupPath != "" {
			_ = os.Remove(backupPath)
		}
		return nil
	}
	if backupPath == "" {
		return errors.New("缺少回滚备份文件")
	}
	if perm != 0 {
		_ = os.Chmod(backupPath, perm)
	}
	return os.Rename(backupPath, target)
}
