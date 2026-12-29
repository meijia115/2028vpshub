package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/meijia115/2028vpshub/internal/modules/certs"
)

const (
	DefaultXrayConfigPath  = "/usr/local/etc/xray/config.json"
	DefaultXrayBin         = "/usr/local/bin/xray"
	DefaultSelfStealTarget = "127.0.0.1:8443"
	DefaultFingerprint     = "chrome"
	DefaultXHTTPMode       = "auto"
	DefaultXHTTPPath       = "/xhttp"
	DefaultDomainStrategy  = "UseIPv4v6"
	VisionFlow             = "xtls-rprx-vision"

	SchemeVision = "vision"
	SchemeXHTTP  = "xhttp"

	TargetSelfSteal = "self_steal"
	TargetExternal  = "external"

	ModeSimple   = "simple"
	ModeAdvanced = "advanced"
	ModeRaw      = "raw"

	MetaSettingKey = "proxy.xray.meta"
)

// ExternalDecoyPreset 为尚未建站时供小白选用的外部公共 TLS 1.3 伪装目标建议。
type ExternalDecoyPreset struct {
	Label      string `json:"label"`
	ServerName string `json:"server_name"`
	Target     string `json:"target"`
}

// RecommendedExternalDecoys 提供一组常见可信的外部伪装站点预设。
var RecommendedExternalDecoys = []ExternalDecoyPreset{
	{Label: "Microsoft（推荐）", ServerName: "www.microsoft.com", Target: "www.microsoft.com:443"},
	{Label: "Apple", ServerName: "www.apple.com", Target: "www.apple.com:443"},
	{Label: "AMD", ServerName: "www.amd.com", Target: "www.amd.com:443"},
	{Label: "Amazon", ServerName: "www.amazon.com", Target: "www.amazon.com:443"},
	{Label: "Google 下载域", ServerName: "dl.google.com", Target: "dl.google.com:443"},
}

// AllowedFingerprints 为可选的 uTLS 客户端指纹列表。
var AllowedFingerprints = []string{
	"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized",
}

// AllowedXHTTPModes 为 Xray v26.11.9 支持的 XHTTP 传输子模式。
var AllowedXHTTPModes = []string{
	"auto", "packet-up", "stream-up", "stream-one",
}

// AllowedDomainStrategies 为 Xray outbound sockopt.domainStrategy 可选值。
var AllowedDomainStrategies = []string{
	"AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4",
}

// AllowedSniffDestOverride 为 Xray 入站 sniffing.destOverride 可选协议列表。
var AllowedSniffDestOverride = []string{
	"http", "tls", "quic", "fakedns",
}

// DefaultSniffing 返回默认入站流量嗅探配置。
func DefaultSniffing() *XraySniffing {
	return &XraySniffing{
		Enabled:      true,
		DestOverride: []string{"http", "tls", "quic"},
		RouteOnly:    true,
	}
}

// LimitFallbackConfig 对应 Xray realitySettings 的 limitFallbackUpload/Download。
type LimitFallbackConfig struct {
	AfterBytes       int64 `json:"afterBytes,omitempty"`
	BytesPerSec      int64 `json:"bytesPerSec,omitempty"`
	BurstBytesPerSec int64 `json:"burstBytesPerSec,omitempty"`
}

// IsZero 判断限速配置是否为空。
func (l *LimitFallbackConfig) IsZero() bool {
	return l == nil || (l.AfterBytes <= 0 && l.BytesPerSec <= 0 && l.BurstBytesPerSec <= 0)
}

// XrayConfig 对应 Xray v26.11.9 核心 JSON 结构（保留可选路由等附加段）。
type XrayConfig struct {
	Log       map[string]any   `json:"log,omitempty"`
	Inbounds  []XrayInbound    `json:"inbounds"`
	Outbounds []map[string]any `json:"outbounds"`
	Routing   map[string]any   `json:"routing,omitempty"`
}

// XrayInbound 对应单个入站配置。
type XrayInbound struct {
	Tag            string             `json:"tag"`
	Listen         string             `json:"listen"`
	Port           int                `json:"port"`
	Protocol       string             `json:"protocol"`
	Settings       XrayVLESSSettings  `json:"settings"`
	StreamSettings XrayStreamSettings `json:"streamSettings"`
	Sniffing       *XraySniffing      `json:"sniffing,omitempty"`
}

// XrayVLESSSettings 对应 VLESS 入站 settings。
type XrayVLESSSettings struct {
	Clients    []XrayClient `json:"clients"`
	Decryption string       `json:"decryption"`
}

// XrayClient 对应单个 VLESS 用户。
type XrayClient struct {
	ID    string `json:"id"`
	Flow  string `json:"flow,omitempty"`
	Email string `json:"email,omitempty"`
}

// XrayStreamSettings 严格使用 Xray v26.11.9 的 method 与 xhttpSettings（禁用旧版 splithttp）。
type XrayStreamSettings struct {
	Method          string              `json:"method,omitempty"`
	Security        string              `json:"security,omitempty"`
	XHTTPSettings   *XrayXHTTPSettings  `json:"xhttpSettings,omitempty"`
	RealitySettings XrayRealitySettings `json:"realitySettings"`
}

// XrayXHTTPSettings 对应 Xray v26.11.9 官方 xhttpSettings。
type XrayXHTTPSettings struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
}

// XrayRealitySettings 对应 Xray v26.11.9 REALITY 参数。
type XrayRealitySettings struct {
	Show                  bool                 `json:"show"`
	Target                string               `json:"target,omitempty"`
	Dest                  string               `json:"dest,omitempty"` // 仅用于读取兼容旧配置
	Xver                  int                  `json:"xver"`
	ServerNames           []string             `json:"serverNames"`
	PrivateKey            string               `json:"privateKey"`
	ShortIds              []string             `json:"shortIds"`
	MaxTimeDiff           int64                `json:"maxTimeDiff,omitempty"`
	MinClientVer          string               `json:"minClientVer,omitempty"`
	MaxClientVer          string               `json:"maxClientVer,omitempty"`
	MLDSA65Seed           string               `json:"mldsa65Seed,omitempty"`
	LimitFallbackUpload   *LimitFallbackConfig `json:"limitFallbackUpload,omitempty"`
	LimitFallbackDownload *LimitFallbackConfig `json:"limitFallbackDownload,omitempty"`
}

// XraySniffing 对应入站流量嗅探。
type XraySniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
	RouteOnly    bool     `json:"routeOnly"`
}

// MetaState 保存与面板分享链接/界面模式相关的元信息（存 settings 表）。
type MetaState struct {
	Mode            string `json:"mode"` // simple | advanced | raw
	Scheme          string `json:"scheme"`
	TargetType      string `json:"target_type"` // self_steal | external
	SelfStealDomain string `json:"self_steal_domain"`
	ExternalTarget  string `json:"external_target"`
	ServerAddress   string `json:"server_address"`
	Fingerprint     string `json:"fingerprint"`
	SpiderX         string `json:"spider_x,omitempty"`
	Remark          string `json:"remark"`
	UpdatedAt       string `json:"updated_at"`
}

// ParsedXrayState 表示从 /usr/local/etc/xray/config.json 解析出的真实运行配置摘要。
type ParsedXrayState struct {
	Configured            bool                 `json:"configured"`
	Tag                   string               `json:"tag"`
	Listen                string               `json:"listen"`
	Port                  int                  `json:"port"`
	Scheme                string               `json:"scheme"`
	Method                string               `json:"method"`
	Target                string               `json:"target"`
	Dest                  string               `json:"dest,omitempty"`
	TargetType            string               `json:"target_type"`
	Xver                  int                  `json:"xver"`
	Clients               []XrayClient         `json:"clients"`
	ServerNames           []string             `json:"server_names"`
	PrivateKey            string               `json:"private_key"`
	PublicKey             string               `json:"public_key"`
	ShortIDs              []string             `json:"short_ids"`
	XHTTPMode             string               `json:"xhttp_mode"`
	XHTTPPath             string               `json:"xhttp_path"`
	Sniffing              *XraySniffing        `json:"sniffing,omitempty"`
	DomainStrategy        string               `json:"domain_strategy,omitempty"`
	MaxTimeDiff           int64                `json:"max_time_diff"`
	MinClientVer          string               `json:"min_client_ver"`
	MaxClientVer          string               `json:"max_client_ver"`
	MLDSA65Seed           string               `json:"mldsa65_seed"`
	LimitFallbackUpload   *LimitFallbackConfig `json:"limit_fallback_upload,omitempty"`
	LimitFallbackDownload *LimitFallbackConfig `json:"limit_fallback_download,omitempty"`
	LegacyWarning         string               `json:"legacy_warning,omitempty"`
}

// ParseXrayConfig 解析当前磁盘上的 Xray 配置文件。
// 铁律：当 inbounds 为空（M1 初始状态）时，严格返回 Configured=false，绝不伪造默认节点。
func ParseXrayConfig(raw []byte) (ParsedXrayState, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ParsedXrayState{Configured: false}, nil
	}

	var doc struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Listen   string `json:"listen"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Settings struct {
				Clients []XrayClient `json:"clients"`
			} `json:"settings"`
			StreamSettings struct {
				Method            string              `json:"method"`
				Network           string              `json:"network"`
				Security          string              `json:"security"`
				XHTTPSettings     *XrayXHTTPSettings  `json:"xhttpSettings"`
				SplitHTTPSettings *XrayXHTTPSettings  `json:"splithttpSettings"`
				RealitySettings   XrayRealitySettings `json:"realitySettings"`
			} `json:"streamSettings"`
			Sniffing *XraySniffing `json:"sniffing"`
		} `json:"inbounds"`
		Outbounds []struct {
			Tag            string `json:"tag"`
			Protocol       string `json:"protocol"`
			StreamSettings struct {
				Sockopt struct {
					DomainStrategy string `json:"domainStrategy"`
				} `json:"sockopt"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return ParsedXrayState{}, fmt.Errorf("解析 Xray 配置 JSON 失败: %w", err)
	}
	if len(doc.Inbounds) == 0 {
		return ParsedXrayState{Configured: false}, nil
	}

	// 优先选择监听 443 的 VLESS + REALITY 入站，否则回退至第一个 VLESS 入站
	chosenIdx := -1
	for i, inb := range doc.Inbounds {
		if strings.EqualFold(inb.Protocol, "vless") && inb.Port == 443 {
			chosenIdx = i
			break
		}
	}
	if chosenIdx < 0 {
		for i, inb := range doc.Inbounds {
			if strings.EqualFold(inb.Protocol, "vless") {
				chosenIdx = i
				break
			}
		}
	}
	if chosenIdx < 0 {
		return ParsedXrayState{Configured: false}, nil
	}

	inb := doc.Inbounds[chosenIdx]
	method := strings.ToLower(strings.TrimSpace(inb.StreamSettings.Method))
	legacyWarn := ""
	if method == "" {
		netField := strings.ToLower(strings.TrimSpace(inb.StreamSettings.Network))
		if netField == "splithttp" {
			method = SchemeXHTTP
			legacyWarn = "检测到旧版字段 network=splithttp，保存后将自动规范化为 Xray v26.11.9 官方的 method=\"xhttp\" 与 xhttpSettings。"
		} else if netField == "tcp" {
			method = "raw"
		} else if netField != "" {
			method = netField
		} else {
			method = "raw"
		}
	}
	if method == "splithttp" || inb.StreamSettings.SplitHTTPSettings != nil {
		method = SchemeXHTTP
		legacyWarn = "检测到旧版字段 splithttp，保存后将自动规范化为 Xray v26.11.9 官方的 method=\"xhttp\" 与 xhttpSettings。"
	}

	scheme := SchemeVision
	var xMode, xPath string
	if method == SchemeXHTTP {
		scheme = SchemeXHTTP
		if inb.StreamSettings.XHTTPSettings != nil {
			xMode = inb.StreamSettings.XHTTPSettings.Mode
			xPath = inb.StreamSettings.XHTTPSettings.Path
		} else if inb.StreamSettings.SplitHTTPSettings != nil {
			xMode = inb.StreamSettings.SplitHTTPSettings.Mode
			xPath = inb.StreamSettings.SplitHTTPSettings.Path
		}
		if xMode == "" {
			xMode = DefaultXHTTPMode
		}
		if xPath == "" {
			xPath = DefaultXHTTPPath
		}
	}

	rs := inb.StreamSettings.RealitySettings
	target := strings.TrimSpace(rs.Target)
	if target == "" {
		target = strings.TrimSpace(rs.Dest)
	}
	targetType := TargetExternal
	if target == DefaultSelfStealTarget && (rs.Xver == 1 || rs.Xver == 2) {
		targetType = TargetSelfSteal
	}

	pubKey := ""
	if strings.TrimSpace(rs.PrivateKey) != "" {
		if derived, err := DeriveX25519PublicKey(rs.PrivateKey); err == nil {
			pubKey = derived
		}
	}

	clients := inb.Settings.Clients
	if clients == nil {
		clients = []XrayClient{}
	}
	serverNames := rs.ServerNames
	if serverNames == nil {
		serverNames = []string{}
	}
	shortIDs := rs.ShortIds
	if shortIDs == nil {
		shortIDs = []string{}
	}

	domainStrategy := ""
	if len(doc.Outbounds) > 0 {
		outIdx := 0
		for i, ob := range doc.Outbounds {
			if strings.EqualFold(ob.Tag, "direct") {
				outIdx = i
				break
			}
		}
		domainStrategy = strings.TrimSpace(doc.Outbounds[outIdx].StreamSettings.Sockopt.DomainStrategy)
	}

	return ParsedXrayState{
		Configured:            true,
		Tag:                   inb.Tag,
		Listen:                inb.Listen,
		Port:                  inb.Port,
		Scheme:                scheme,
		Method:                method,
		Target:                target,
		Dest:                  strings.TrimSpace(rs.Dest),
		TargetType:            targetType,
		Xver:                  rs.Xver,
		Clients:               clients,
		ServerNames:           serverNames,
		PrivateKey:            strings.TrimSpace(rs.PrivateKey),
		PublicKey:             pubKey,
		ShortIDs:              shortIDs,
		XHTTPMode:             xMode,
		XHTTPPath:             xPath,
		Sniffing:              inb.Sniffing,
		DomainStrategy:        domainStrategy,
		MaxTimeDiff:           rs.MaxTimeDiff,
		MinClientVer:          rs.MinClientVer,
		MaxClientVer:          rs.MaxClientVer,
		MLDSA65Seed:           rs.MLDSA65Seed,
		LimitFallbackUpload:   rs.LimitFallbackUpload,
		LimitFallbackDownload: rs.LimitFallbackDownload,
		LegacyWarning:         legacyWarn,
	}, nil
}

// ValidateFingerprint 校验 uTLS 客户端指纹选项。
func ValidateFingerprint(raw string) (string, error) {
	fp := strings.ToLower(strings.TrimSpace(raw))
	if fp == "" {
		return DefaultFingerprint, nil
	}
	for _, a := range AllowedFingerprints {
		if fp == a {
			return fp, nil
		}
	}
	return "", fmt.Errorf("不支持的客户端指纹 %q", raw)
}

// ValidateXHTTPMode 校验 XHTTP 子模式。
func ValidateXHTTPMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" {
		return DefaultXHTTPMode, nil
	}
	for _, a := range AllowedXHTTPModes {
		if m == a {
			return m, nil
		}
	}
	return "", fmt.Errorf("不支持的 XHTTP 子模式 %q（仅允许 auto / packet-up / stream-up / stream-one）", raw)
}

// NormalizeXHTTPPath 规范化并校验 XHTTP 自定义路径。
func NormalizeXHTTPPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return DefaultXHTTPPath, nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if strings.ContainsAny(p, " \t\r\n?#") {
		return "", fmt.Errorf("XHTTP 路径 %q 不能包含空白字符、? 或 #", raw)
	}
	return p, nil
}

// ValidateSpiderX 校验客户端分享链接 spiderX（spx）参数。
func ValidateSpiderX(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 256 {
		return "", errors.New("spiderX 长度不能超过 256 个字符")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("spiderX %q 不能包含空白字符", raw)
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return s, nil
}

// ValidateXver 校验 REALITY Proxy Protocol 版本号（0/1/2）。
func ValidateXver(xver int) error {
	if xver < 0 || xver > 2 {
		return fmt.Errorf("xver 取值不合法：%d（仅允许 0 / 1 / 2）", xver)
	}
	return nil
}

// ValidateDomainStrategy 校验出站 sockopt.domainStrategy 枚举值。
func ValidateDomainStrategy(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultDomainStrategy, nil
	}
	for _, a := range AllowedDomainStrategies {
		if strings.EqualFold(s, a) {
			return a, nil
		}
	}
	return "", fmt.Errorf("不支持的 domainStrategy %q（仅允许 %s）", raw, strings.Join(AllowedDomainStrategies, " / "))
}

// ValidateSniffing 校验并规范化入站流量嗅探配置。
func ValidateSniffing(s *XraySniffing) (*XraySniffing, error) {
	if s == nil {
		return DefaultSniffing(), nil
	}
	out := &XraySniffing{
		Enabled:      s.Enabled,
		RouteOnly:    s.RouteOnly,
		DestOverride: []string{},
	}
	seen := map[string]bool{}
	for _, item := range s.DestOverride {
		norm := strings.ToLower(strings.TrimSpace(item))
		if norm == "" {
			continue
		}
		valid := false
		for _, allowed := range AllowedSniffDestOverride {
			if norm == allowed {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("不支持的 sniffing.destOverride 协议 %q（仅允许 %s）", item, strings.Join(AllowedSniffDestOverride, " / "))
		}
		if !seen[norm] {
			seen[norm] = true
			out.DestOverride = append(out.DestOverride, norm)
		}
	}
	if out.Enabled && len(out.DestOverride) == 0 {
		out.DestOverride = []string{"http", "tls", "quic"}
	}
	return out, nil
}

// NormalizeExternalTarget 规范化外部伪装目标为 host:port（默认补 :443）。
func NormalizeExternalTarget(raw string, fallbackSNI string) (target string, host string, err error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		t = strings.TrimSpace(fallbackSNI)
	}
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	if idx := strings.IndexByte(t, '/'); idx >= 0 {
		t = t[:idx]
	}
	if t == "" {
		return "", "", errors.New("外部伪装目标不能为空")
	}

	var portStr string
	if h, p, splitErr := net.SplitHostPort(t); splitErr == nil {
		host = h
		portStr = p
	} else {
		host = t
		portStr = "443"
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.Contains(host, "*") {
		return "", "", fmt.Errorf("伪装目标 %q 不允许使用通配符 *", raw)
	}
	if _, err := certs.ValidateCertDomain(host, false); err != nil {
		return "", "", fmt.Errorf("外部伪装目标域名不合法：%w", err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("外部伪装目标端口无效：%q", portStr)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), host, nil
}

// ValidateServerNames 严格校验 serverNames 列表：禁空、禁 * 通配符、禁面板后台域名、禁重复。
func ValidateServerNames(names []string, blocked map[string]string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range names {
		sn := strings.ToLower(strings.TrimSpace(raw))
		if sn == "" {
			continue
		}
		if strings.Contains(sn, "*") {
			return nil, fmt.Errorf("REALITY serverNames 不支持通配符域名：%q", raw)
		}
		validated, err := certs.ValidateCertDomain(sn, false)
		if err != nil {
			return nil, fmt.Errorf("serverName %q 格式不合法：%w", raw, err)
		}
		if reason, isBlocked := blocked[validated]; isBlocked {
			return nil, fmt.Errorf("严禁使用面板后台域名 %q 作为伪装目标：%s", validated, reason)
		}
		if seen[validated] {
			continue
		}
		seen[validated] = true
		out = append(out, validated)
	}
	if len(out) == 0 {
		return nil, errors.New("至少需要填写一个有效的伪装域名（serverNames）")
	}
	return out, nil
}

// ValidateRawXrayJSON 校验原始 JSON 高级编辑器提交的内容：
// 1. 必须是合法 JSON 对象；
// 2. 禁止出现已过时的 splithttp 配置；
// 3. 严格拦截任何入站 serverNames / target / dest 中的通配符 * 与面板后台域名。
func ValidateRawXrayJSON(raw []byte, blocked map[string]string) ([]byte, error) {
	return ValidateRawXrayJSONWithReserved(raw, blocked, 0)
}

// ValidateRawXrayJSONWithReserved 校验原始 Xray JSON，并拦截面板后台域名、保留端口碰撞（80/8443/面板端口）与本机回环面板回落。
func ValidateRawXrayJSONWithReserved(raw []byte, blocked map[string]string, panelPort int) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("原始 JSON 配置不能为空")
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, fmt.Errorf("JSON 语法错误：%w", err)
	}
	if root == nil {
		return nil, errors.New("JSON 根节点必须是对象（{ ... }）")
	}

	if inboundsRaw, ok := root["inbounds"]; ok && inboundsRaw != nil {
		inbounds, ok := inboundsRaw.([]any)
		if !ok {
			return nil, errors.New("inbounds 字段必须是数组")
		}
		for i, item := range inbounds {
			inb, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if portFloat, ok := inb["port"].(float64); ok {
				p := int(portFloat)
				if p == 80 || p == 8443 || (panelPort > 0 && p == panelPort) {
					return nil, fmt.Errorf("入站 #%d 的监听端口 %d 与系统/面板保留端口冲突，严禁占用", i+1, p)
				}
			}
			ss, ok := inb["streamSettings"].(map[string]any)
			if !ok {
				continue
			}
			if m, _ := ss["method"].(string); strings.EqualFold(strings.TrimSpace(m), "splithttp") {
				return nil, fmt.Errorf("入站 #%d 使用了已过时的 method=\"splithttp\"，请改为 method=\"xhttp\" 与 xhttpSettings", i+1)
			}
			if n, _ := ss["network"].(string); strings.EqualFold(strings.TrimSpace(n), "splithttp") {
				return nil, fmt.Errorf("入站 #%d 使用了已过时的 network=\"splithttp\"，请改为 method=\"xhttp\" 与 xhttpSettings", i+1)
			}
			if _, hasOld := ss["splithttpSettings"]; hasOld {
				return nil, fmt.Errorf("入站 #%d 使用了已过时的 splithttpSettings，请改为 xhttpSettings", i+1)
			}
			rs, ok := ss["realitySettings"].(map[string]any)
			if !ok {
				continue
			}
			if snRaw, exists := rs["serverNames"]; exists && snRaw != nil {
				snSlice, ok := snRaw.([]any)
				if !ok {
					return nil, fmt.Errorf("入站 #%d 的 realitySettings.serverNames 必须是字符串数组", i+1)
				}
				var names []string
				for _, x := range snSlice {
					s, ok := x.(string)
					if !ok {
						return nil, fmt.Errorf("入站 #%d 的 serverNames 存在非字符串项", i+1)
					}
					names = append(names, s)
				}
				if _, err := ValidateServerNames(names, blocked); err != nil {
					return nil, err
				}
			}
			for _, field := range []string{"target", "dest"} {
				if val, _ := rs[field].(string); strings.TrimSpace(val) != "" {
					host := strings.TrimSuffix(strings.ToLower(extractHostOnly(val)), ".")
					if reason, isBlocked := blocked[host]; isBlocked {
						return nil, fmt.Errorf("入站 #%d 的 realitySettings.%s 严禁指向面板后台域名 %q：%s", i+1, field, host, reason)
					}
					if panelPort > 0 {
						if _, pStr, err := net.SplitHostPort(strings.TrimSpace(val)); err == nil && pStr == strconv.Itoa(panelPort) {
							if host == "127.0.0.1" || host == "localhost" || host == "::1" {
								return nil, fmt.Errorf("入站 #%d 的 realitySettings.%s 严禁回落至本机面板端口 %d", i+1, field, panelPort)
							}
						}
					}
				}
			}
		}
	}

	pretty, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	pretty = append(pretty, '\n')
	return pretty, nil
}

func extractHostOnly(raw string) string {
	t := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(t); err == nil {
		return strings.TrimSpace(h)
	}
	return t
}

// BuildXrayConfigSpec 描述构建标准 Xray v26.11.9 配置所需的结构化参数。
type BuildXrayConfigSpec struct {
	Scheme                string
	Target                string
	Xver                  int
	Clients               []XrayClient
	ServerNames           []string
	PrivateKey            string
	ShortIDs              []string
	XHTTPMode             string
	XHTTPPath             string
	Sniffing              *XraySniffing
	DomainStrategy        string
	MaxTimeDiff           int64
	MinClientVer          string
	MaxClientVer          string
	MLDSA65Seed           string
	LimitFallbackUpload   *LimitFallbackConfig
	LimitFallbackDownload *LimitFallbackConfig
	ExistingRouting       map[string]any
	ExistingLog           map[string]any
}

// BuildXrayConfig 生成符合 Xray v26.11.9 官方规范的完整 config.json（严格使用 method: "raw" / "xhttp"）。
func BuildXrayConfig(spec BuildXrayConfigSpec) ([]byte, error) {
	scheme := strings.ToLower(strings.TrimSpace(spec.Scheme))
	if scheme != SchemeVision && scheme != SchemeXHTTP {
		return nil, fmt.Errorf("不支持的传输方案 %q（仅支持 vision 或 xhttp）", spec.Scheme)
	}
	if len(spec.Clients) == 0 {
		return nil, errors.New("至少需要一个用户 UUID")
	}
	if strings.TrimSpace(spec.PrivateKey) == "" {
		return nil, errors.New("X25519 私钥不能为空")
	}
	if _, err := DeriveX25519PublicKey(spec.PrivateKey); err != nil {
		return nil, err
	}
	if len(spec.ServerNames) == 0 {
		return nil, errors.New("至少需要一个伪装域名（serverNames）")
	}
	if len(spec.ShortIDs) == 0 {
		return nil, errors.New("至少需要一个 ShortID")
	}
	if err := ValidateXver(spec.Xver); err != nil {
		return nil, err
	}
	sniffCfg, err := ValidateSniffing(spec.Sniffing)
	if err != nil {
		return nil, err
	}
	domStrategy, err := ValidateDomainStrategy(spec.DomainStrategy)
	if err != nil {
		return nil, err
	}

	var clients []XrayClient
	for _, c := range spec.Clients {
		id := strings.TrimSpace(c.ID)
		if err := ValidateUUID(id); err != nil {
			return nil, err
		}
		client := XrayClient{
			ID:    id,
			Email: strings.TrimSpace(c.Email),
		}
		rawFlow := strings.TrimSpace(c.Flow)
		if scheme == SchemeVision {
			switch strings.ToLower(rawFlow) {
			case "":
				client.Flow = VisionFlow
			case "none":
				client.Flow = ""
			case VisionFlow:
				client.Flow = VisionFlow
			default:
				return nil, fmt.Errorf("Vision 模式下不支持的 flow %q（仅允许 %s 或留空/none）", c.Flow, VisionFlow)
			}
		} else if rawFlow != "" && !strings.EqualFold(rawFlow, "none") {
			return nil, fmt.Errorf("XHTTP 模式下不支持设置 flow=%q（请留空）", c.Flow)
		}
		clients = append(clients, client)
	}

	var shortIDs []string
	seenSID := map[string]bool{}
	for _, sid := range spec.ShortIDs {
		s := strings.ToLower(strings.TrimSpace(sid))
		if err := ValidateShortID(s, len(spec.ShortIDs) > 1); err != nil {
			return nil, err
		}
		if seenSID[s] {
			continue
		}
		seenSID[s] = true
		shortIDs = append(shortIDs, s)
	}

	rs := XrayRealitySettings{
		Show:         false,
		Target:       strings.TrimSpace(spec.Target),
		Xver:         spec.Xver,
		ServerNames:  spec.ServerNames,
		PrivateKey:   strings.TrimSpace(spec.PrivateKey),
		ShortIds:     shortIDs,
		MaxTimeDiff:  spec.MaxTimeDiff,
		MinClientVer: strings.TrimSpace(spec.MinClientVer),
		MaxClientVer: strings.TrimSpace(spec.MaxClientVer),
		MLDSA65Seed:  strings.TrimSpace(spec.MLDSA65Seed),
	}
	if !spec.LimitFallbackUpload.IsZero() {
		rs.LimitFallbackUpload = spec.LimitFallbackUpload
	}
	if !spec.LimitFallbackDownload.IsZero() {
		rs.LimitFallbackDownload = spec.LimitFallbackDownload
	}

	ss := XrayStreamSettings{
		Security:        "reality",
		RealitySettings: rs,
	}
	tag := "vless-reality-vision"
	if scheme == SchemeXHTTP {
		mode, err := ValidateXHTTPMode(spec.XHTTPMode)
		if err != nil {
			return nil, err
		}
		path, err := NormalizeXHTTPPath(spec.XHTTPPath)
		if err != nil {
			return nil, err
		}
		ss.Method = SchemeXHTTP
		ss.XHTTPSettings = &XrayXHTTPSettings{
			Path: path,
			Mode: mode,
		}
		tag = "vless-reality-xhttp"
	} else {
		ss.Method = "raw"
	}

	logCfg := spec.ExistingLog
	if len(logCfg) == 0 {
		logCfg = map[string]any{"loglevel": "warning"}
	}
	cfg := XrayConfig{
		Log: logCfg,
		Inbounds: []XrayInbound{
			{
				Tag:      tag,
				Listen:   "::",
				Port:     443,
				Protocol: "vless",
				Settings: XrayVLESSSettings{
					Clients:    clients,
					Decryption: "none",
				},
				StreamSettings: ss,
				Sniffing:       sniffCfg,
			},
		},
		Outbounds: []map[string]any{
			{
				"tag":      "direct",
				"protocol": "freedom",
				"streamSettings": map[string]any{
					"sockopt": map[string]any{
						"domainStrategy": domStrategy,
					},
				},
			},
		},
		Routing: spec.ExistingRouting,
	}

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	return out, nil
}

// BlockedDomainsList 返回排序后的被屏蔽面板域名切片（便于前端说明）。
func BlockedDomainsList(blocked map[string]string) []string {
	keys := make([]string, 0, len(blocked))
	for k := range blocked {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
