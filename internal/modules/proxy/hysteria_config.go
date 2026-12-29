package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultHysteriaBin        = "/usr/local/bin/hysteria"
	DefaultHysteriaConfigPath = "/etc/hysteria/config.yaml"
	DefaultHysteriaUnitPath   = "/etc/systemd/system/hysteria-server.service"
	DefaultHysteriaUnitName   = "hysteria-server.service"
	DefaultHysteriaNFTPath    = "/etc/nftables.d/hysteria_porthopping.nft"
	DefaultNFTMainConfPath    = "/etc/nftables.conf"
	DefaultHysteriaPort       = 443
	DefaultHopStart           = 20000
	DefaultHopEnd             = 50000
	DefaultHysteriaMasqURL    = "https://news.ycombinator.com/"
	SettingKeyHysteriaMeta    = "proxy_hysteria_meta"
)

var (
	ifaceNameRe     = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)
	bandwidthSpecRe = regexp.MustCompile(`^\d+(\.\d+)?\s*(b|kb|mb|gb|tb|bps|kbps|mbps|gbps|tbps)$`)
	durationSpecRe  = regexp.MustCompile(`^\d+(ms|s|m|h)$`)
)

// HysteriaConfig 严格对齐 Hysteria 2（app/v2.14.1）官方 Full Server Config 字段。
type HysteriaConfig struct {
	Listen                string               `yaml:"listen" json:"listen"`
	TLS                   *HysteriaTLS         `yaml:"tls,omitempty" json:"tls,omitempty"`
	ECH                   *HysteriaECH         `yaml:"ech,omitempty" json:"ech,omitempty"`
	Auth                  *HysteriaAuth        `yaml:"auth,omitempty" json:"auth,omitempty"`
	Obfs                  *HysteriaObfs        `yaml:"obfs,omitempty" json:"obfs,omitempty"`
	Masquerade            *HysteriaMasquerade  `yaml:"masquerade,omitempty" json:"masquerade,omitempty"`
	IgnoreClientBandwidth bool                 `yaml:"ignoreClientBandwidth,omitempty" json:"ignoreClientBandwidth,omitempty"`
	Bandwidth             *HysteriaBandwidth   `yaml:"bandwidth,omitempty" json:"bandwidth,omitempty"`
	Congestion            *HysteriaCongestion  `yaml:"congestion,omitempty" json:"congestion,omitempty"`
	QUIC                  *HysteriaQUIC        `yaml:"quic,omitempty" json:"quic,omitempty"`
	Mimic                 *HysteriaMimic       `yaml:"mimic,omitempty" json:"mimic,omitempty"`
	ACL                   *HysteriaACL         `yaml:"acl,omitempty" json:"acl,omitempty"`
	TrafficStats          *HysteriaTrafficStat `yaml:"trafficStats,omitempty" json:"trafficStats,omitempty"`
	SpeedTest             bool                 `yaml:"speedTest,omitempty" json:"speedTest,omitempty"`
	DisableUDP            bool                 `yaml:"disableUDP,omitempty" json:"disableUDP,omitempty"`
	UDPIdleTimeout        string               `yaml:"udpIdleTimeout,omitempty" json:"udpIdleTimeout,omitempty"`
	Sniff                 *HysteriaSniff       `yaml:"sniff,omitempty" json:"sniff,omitempty"`
	Outbounds             []any                `yaml:"outbounds,omitempty" json:"outbounds,omitempty"`
	Resolver              any                  `yaml:"resolver,omitempty" json:"resolver,omitempty"`
}

type HysteriaTLS struct {
	Cert          string `yaml:"cert,omitempty" json:"cert,omitempty"`
	Key           string `yaml:"key,omitempty" json:"key,omitempty"`
	SNIGuard      string `yaml:"sniGuard,omitempty" json:"sniGuard,omitempty"`
	ClientCA      string `yaml:"clientCA,omitempty" json:"clientCA,omitempty"`
	MinVersion    string `yaml:"minVersion,omitempty" json:"minVersion,omitempty"`
	MaxVersion    string `yaml:"maxVersion,omitempty" json:"maxVersion,omitempty"`
}

type HysteriaECH struct {
	KeyPath string `yaml:"keyPath,omitempty" json:"keyPath,omitempty"`
}

type HysteriaAuth struct {
	Type     string            `yaml:"type,omitempty" json:"type,omitempty"` // password | userpass | http
	Password string            `yaml:"password,omitempty" json:"password,omitempty"`
	UserPass map[string]string `yaml:"userpass,omitempty" json:"userpass,omitempty"`
	HTTP     *HysteriaAuthHTTP `yaml:"http,omitempty" json:"http,omitempty"`
}

type HysteriaAuthHTTP struct {
	URL      string `yaml:"url,omitempty" json:"url,omitempty"`
	Insecure bool   `yaml:"insecure,omitempty" json:"insecure,omitempty"`
}

type HysteriaObfs struct {
	Type       string                 `yaml:"type,omitempty" json:"type,omitempty"` // salamander | gecko
	Salamander *HysteriaObfsPassword  `yaml:"salamander,omitempty" json:"salamander,omitempty"`
	Gecko      *HysteriaObfsGecko     `yaml:"gecko,omitempty" json:"gecko,omitempty"`
}

type HysteriaObfsPassword struct {
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
}

type HysteriaObfsGecko struct {
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	Min      int    `yaml:"min,omitempty" json:"min,omitempty"`
	Max      int    `yaml:"max,omitempty" json:"max,omitempty"`
}

type HysteriaMasquerade struct {
	Type       string                   `yaml:"type,omitempty" json:"type,omitempty"` // proxy | file | string
	Proxy      *HysteriaMasqProxy       `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	File       *HysteriaMasqFile        `yaml:"file,omitempty" json:"file,omitempty"`
	String     *HysteriaMasqString      `yaml:"string,omitempty" json:"string,omitempty"`
	ListenHTTP string                   `yaml:"listenHTTP,omitempty" json:"listenHTTP,omitempty"`
	ListenHTTPS string                  `yaml:"listenHTTPS,omitempty" json:"listenHTTPS,omitempty"`
	ForceHTTPS bool                     `yaml:"forceHTTPS,omitempty" json:"forceHTTPS,omitempty"`
}

type HysteriaMasqProxy struct {
	URL         string `yaml:"url,omitempty" json:"url,omitempty"`
	RewriteHost bool   `yaml:"rewriteHost,omitempty" json:"rewriteHost,omitempty"`
	Insecure    bool   `yaml:"insecure,omitempty" json:"insecure,omitempty"`
	XForwarded  bool   `yaml:"xForwarded,omitempty" json:"xForwarded,omitempty"`
}

type HysteriaMasqFile struct {
	Dir string `yaml:"dir,omitempty" json:"dir,omitempty"`
}

type HysteriaMasqString struct {
	Content    string            `yaml:"content,omitempty" json:"content,omitempty"`
	Headers    map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	StatusCode int               `yaml:"statusCode,omitempty" json:"statusCode,omitempty"`
}

type HysteriaBandwidth struct {
	Up   string `yaml:"up,omitempty" json:"up,omitempty"`
	Down string `yaml:"down,omitempty" json:"down,omitempty"`
}

type HysteriaCongestion struct {
	Type       string `yaml:"type,omitempty" json:"type,omitempty"`             // bbr | reno
	BBRProfile string `yaml:"bbrProfile,omitempty" json:"bbrProfile,omitempty"` // standard | conservative | aggressive
}

type HysteriaQUIC struct {
	InitStreamReceiveWindow uint64 `yaml:"initStreamReceiveWindow,omitempty" json:"initStreamReceiveWindow,omitempty"`
	MaxStreamReceiveWindow  uint64 `yaml:"maxStreamReceiveWindow,omitempty" json:"maxStreamReceiveWindow,omitempty"`
	InitConnReceiveWindow   uint64 `yaml:"initConnReceiveWindow,omitempty" json:"initConnReceiveWindow,omitempty"`
	MaxConnReceiveWindow    uint64 `yaml:"maxConnReceiveWindow,omitempty" json:"maxConnReceiveWindow,omitempty"`
	MaxIdleTimeout          string `yaml:"maxIdleTimeout,omitempty" json:"maxIdleTimeout,omitempty"`
	MaxIncomingStreams      int64  `yaml:"maxIncomingStreams,omitempty" json:"maxIncomingStreams,omitempty"`
	DisablePathMTUDiscovery bool   `yaml:"disablePathMTUDiscovery,omitempty" json:"disablePathMTUDiscovery,omitempty"`
}

type HysteriaMimic struct {
	Enabled   bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Interface string `yaml:"interface,omitempty" json:"interface,omitempty"`
}

type HysteriaACL struct {
	File   string   `yaml:"file,omitempty" json:"file,omitempty"`
	Inline []string `yaml:"inline,omitempty" json:"inline,omitempty"`
	GeoIP  string   `yaml:"geoip,omitempty" json:"geoip,omitempty"`
	GeoSite string  `yaml:"geosite,omitempty" json:"geosite,omitempty"`
}

type HysteriaTrafficStat struct {
	Listen string `yaml:"listen,omitempty" json:"listen,omitempty"`
	Secret string `yaml:"secret,omitempty" json:"secret,omitempty"`
}

type HysteriaSniff struct {
	Enable      bool   `yaml:"enable,omitempty" json:"enable,omitempty"`
	Timeout     string `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	RewriteDomain bool `yaml:"rewriteDomain,omitempty" json:"rewriteDomain,omitempty"`
}

// HysteriaMeta 记录与 Hysteria 2 关联的面板元数据（端口跳跃、域名备注与上次同步的防火墙规则）。
type HysteriaMeta struct {
	Mode              string   `json:"mode"` // simple | advanced | raw
	CertDomain        string   `json:"cert_domain"`
	ServerAddress     string   `json:"server_address"`
	Remark            string   `json:"remark"`
	PortHopping       bool     `json:"port_hopping"`
	HopStart          int      `json:"hop_start"`
	HopEnd            int      `json:"hop_end"`
	HopInterface      string   `json:"hop_interface"`
	SyncedFirewallUDP []string `json:"synced_firewall_udp"`
}

// HysteriaCertOption 供下拉框复用的 acme.sh 证书选项。
type HysteriaCertOption struct {
	Domain    string `json:"domain"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	Exists    bool   `json:"exists"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// GenerateHysteriaPassword 生成 URL 安全、强随机的认证或混淆密码。
func GenerateHysteriaPassword(byteLen int) (string, error) {
	if byteLen < 12 {
		byteLen = 18
	}
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseListenPort 从 Hysteria 2 `listen`（如 `:443`、`0.0.0.0:443`、`[::]:443`）解析 UDP 端口。
func ParseListenPort(listen string) (int, error) {
	s := strings.TrimSpace(listen)
	if s == "" {
		return 0, errors.New("listen 监听地址不能为空（示例：:443）")
	}
	if strings.HasPrefix(s, ":") {
		p, err := strconv.Atoi(s[1:])
		if err != nil || p < 1 || p > 65535 {
			return 0, fmt.Errorf("listen 端口号不合法：%q（须在 1–65535 之间）", listen)
		}
		return p, nil
	}
	_, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return 0, fmt.Errorf("listen 地址格式不合法：%q（示例：:443）", listen)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("listen 端口号不合法：%q（须在 1–65535 之间）", listen)
	}
	return p, nil
}

// ParseHysteriaYAML 严格解析 Hysteria 2 YAML 配置（开启 KnownFields 捕获如 acl.rules 等拼写错误）。
func ParseHysteriaYAML(raw []byte) (HysteriaConfig, error) {
	var cfg HysteriaConfig
	if len(bytes.TrimSpace(raw)) == 0 {
		return cfg, errors.New("YAML 配置内容不能为空")
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "field rules not found in type proxy.HysteriaACL") {
			return cfg, errors.New("YAML 校验失败：Hysteria 2 官方 ACL 字段为 acl.inline（字符串数组）或 acl.file，不支持 acl.rules")
		}
		return cfg, fmt.Errorf("YAML 语法或字段校验失败：%s", msg)
	}
	return cfg, nil
}

// MarshalHysteriaYAML 将 HysteriaConfig 序列化为整洁的 2 空格缩进 YAML。
func MarshalHysteriaYAML(cfg HysteriaConfig) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&cfg); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

// ValidateHysteriaOptions 控制配置校验选项。
type ValidateHysteriaOptions struct {
	PortHopping    bool
	HopStart       int
	HopEnd         int
	HopInterface   string
	SkipFileExists bool // 供不落盘的纯字段校验测试按需跳过
}

// ValidateHysteriaConfig 对 Hysteria 2 配置与端口跳跃参数做严格合法性、证书存在性与互斥校验。
func ValidateHysteriaConfig(cfg HysteriaConfig, opts ValidateHysteriaOptions) (int, error) {
	mainPort, err := ParseListenPort(cfg.Listen)
	if err != nil {
		return 0, err
	}

	// TLS 校验
	if cfg.TLS == nil || strings.TrimSpace(cfg.TLS.Cert) == "" || strings.TrimSpace(cfg.TLS.Key) == "" {
		return 0, errors.New("必须配置 tls.cert 与 tls.key 证书路径（建议下拉复用 acme.sh 已签发证书）")
	}
	for _, p := range []struct {
		name string
		val  string
	}{
		{"tls.cert", cfg.TLS.Cert},
		{"tls.key", cfg.TLS.Key},
		{"tls.clientCA", cfg.TLS.ClientCA},
	} {
		if strings.TrimSpace(p.val) == "" {
			continue
		}
		if strings.ContainsAny(p.val, "\r\n\t\x00") {
			return 0, fmt.Errorf("%s 路径不能包含换行、制表或空字节", p.name)
		}
		if strings.Contains(filepath.ToSlash(p.val), "/.acme.sh/") {
			return 0, fmt.Errorf("%s 严禁直接引用 acme.sh 内部目录（/.acme.sh/），请填写导出目录 /etc/ssl/vpshub/ 下的证书", p.name)
		}
	}
	if cfg.TLS.SNIGuard != "" && cfg.TLS.SNIGuard != "strict" && cfg.TLS.SNIGuard != "dns-san" && cfg.TLS.SNIGuard != "disable" {
		return 0, fmt.Errorf("tls.sniGuard 取值不合法：%q（支持 strict / dns-san / disable）", cfg.TLS.SNIGuard)
	}
	for _, pair := range []struct {
		name string
		val  string
	}{
		{"tls.minVersion", cfg.TLS.MinVersion},
		{"tls.maxVersion", cfg.TLS.MaxVersion},
	} {
		v := strings.TrimSpace(pair.val)
		if v != "" && v != "1.2" && v != "1.3" {
			return 0, fmt.Errorf("%s 取值不合法：%q（支持 1.2 / 1.3）", pair.name, pair.val)
		}
	}
	if cfg.TLS.ClientCA != "" && strings.ContainsAny(cfg.TLS.ClientCA, "\r\n\t") {
		return 0, errors.New("tls.clientCA 路径不能包含换行或制表符")
	}
	if !opts.SkipFileExists {
		if _, err := os.Stat(cfg.TLS.Cert); err != nil {
			return 0, fmt.Errorf("TLS 证书文件不存在或无法读取：%s", cfg.TLS.Cert)
		}
		if _, err := os.Stat(cfg.TLS.Key); err != nil {
			return 0, fmt.Errorf("TLS 私钥文件不存在或无法读取：%s", cfg.TLS.Key)
		}
	}

	// ECH 校验
	if cfg.ECH != nil && strings.TrimSpace(cfg.ECH.KeyPath) != "" && !opts.SkipFileExists {
		if _, err := os.Stat(cfg.ECH.KeyPath); err != nil {
			return 0, fmt.Errorf("ECH 密钥文件不存在或无法读取：%s", cfg.ECH.KeyPath)
		}
	}

	// Auth 校验
	if cfg.Auth == nil || strings.TrimSpace(cfg.Auth.Type) == "" {
		return 0, errors.New("必须配置 auth 认证方式（password / userpass / http）")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Auth.Type)) {
	case "password":
		if strings.TrimSpace(cfg.Auth.Password) == "" {
			return 0, errors.New("auth.type 为 password 时，auth.password 不能为空")
		}
	case "userpass":
		if len(cfg.Auth.UserPass) == 0 {
			return 0, errors.New("auth.type 为 userpass 时，至少需要配置一个用户名与密码")
		}
		for u, p := range cfg.Auth.UserPass {
			if strings.TrimSpace(u) == "" || strings.TrimSpace(p) == "" {
				return 0, errors.New("userpass 中的用户名与密码均不能为空")
			}
		}
	case "http":
		if cfg.Auth.HTTP == nil || !isValidHTTPURL(cfg.Auth.HTTP.URL) {
			return 0, errors.New("auth.type 为 http 时，auth.http.url 必须是合法的 http:// 或 https:// 地址")
		}
	default:
		return 0, fmt.Errorf("不支持的认证类型 %q（仅支持 password / userpass / http）", cfg.Auth.Type)
	}

	// Obfs 校验
	if cfg.Obfs != nil && strings.TrimSpace(cfg.Obfs.Type) != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.Obfs.Type)) {
		case "salamander":
			if cfg.Obfs.Salamander == nil || strings.TrimSpace(cfg.Obfs.Salamander.Password) == "" {
				return 0, errors.New("开启 salamander 混淆时，obfs.salamander.password 不能为空")
			}
		case "gecko":
			if cfg.Obfs.Gecko == nil || strings.TrimSpace(cfg.Obfs.Gecko.Password) == "" {
				return 0, errors.New("开启 gecko 混淆时，obfs.gecko.password 不能为空")
			}
			if cfg.Obfs.Gecko.Min < 0 || cfg.Obfs.Gecko.Max < 0 {
				return 0, errors.New("gecko 混淆的 min / max 不能为负数")
			}
			if cfg.Obfs.Gecko.Min > 0 && cfg.Obfs.Gecko.Max > 0 && cfg.Obfs.Gecko.Min > cfg.Obfs.Gecko.Max {
				return 0, errors.New("gecko 混淆的 min 不能大于 max")
			}
		default:
			return 0, fmt.Errorf("不支持的混淆类型 %q（仅支持 salamander / gecko）", cfg.Obfs.Type)
		}
	}

	// Masquerade 校验
	if cfg.Masquerade != nil && strings.TrimSpace(cfg.Masquerade.Type) != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.Masquerade.Type)) {
		case "proxy":
			if cfg.Masquerade.Proxy == nil || !isValidHTTPURL(cfg.Masquerade.Proxy.URL) {
				return 0, errors.New("伪装模式为 proxy 时，masquerade.proxy.url 必须是合法的 http:// 或 https:// 地址")
			}
		case "file":
			if cfg.Masquerade.File == nil || strings.TrimSpace(cfg.Masquerade.File.Dir) == "" {
				return 0, errors.New("伪装模式为 file 时，masquerade.file.dir 不能为空")
			}
		case "string":
			if cfg.Masquerade.String == nil {
				return 0, errors.New("伪装模式为 string 时，需要配置 masquerade.string.content")
			}
			if code := cfg.Masquerade.String.StatusCode; code != 0 && (code < 100 || code > 599) {
				return 0, fmt.Errorf("masquerade.string.statusCode 取值不合法：%d（须在 100–599 之间）", code)
			}
		default:
			return 0, fmt.Errorf("不支持的伪装模式 %q（仅支持 proxy / file / string）", cfg.Masquerade.Type)
		}
		for _, pair := range []struct {
			name string
			addr string
		}{
			{"masquerade.listenHTTP", cfg.Masquerade.ListenHTTP},
			{"masquerade.listenHTTPS", cfg.Masquerade.ListenHTTPS},
		} {
			if strings.TrimSpace(pair.addr) != "" {
				if _, err := ParseListenPort(pair.addr); err != nil {
					return 0, fmt.Errorf("%s 不合法：%w", pair.name, err)
				}
			}
		}
	}

	// Bandwidth / Congestion 校验
	if cfg.Bandwidth != nil {
		if cfg.Bandwidth.Up != "" && !bandwidthSpecRe.MatchString(strings.ToLower(strings.TrimSpace(cfg.Bandwidth.Up))) {
			return 0, fmt.Errorf("bandwidth.up 格式不合法：%q（示例：100 mbps）", cfg.Bandwidth.Up)
		}
		if cfg.Bandwidth.Down != "" && !bandwidthSpecRe.MatchString(strings.ToLower(strings.TrimSpace(cfg.Bandwidth.Down))) {
			return 0, fmt.Errorf("bandwidth.down 格式不合法：%q（示例：100 mbps）", cfg.Bandwidth.Down)
		}
	}
	if cfg.Congestion != nil && strings.TrimSpace(cfg.Congestion.Type) != "" {
		ct := strings.ToLower(strings.TrimSpace(cfg.Congestion.Type))
		if ct != "bbr" && ct != "reno" {
			return 0, fmt.Errorf("congestion.type 不合法：%q（仅支持 bbr / reno）", cfg.Congestion.Type)
		}
		if cfg.Congestion.BBRProfile != "" {
			bp := strings.ToLower(strings.TrimSpace(cfg.Congestion.BBRProfile))
			if bp != "standard" && bp != "conservative" && bp != "aggressive" {
				return 0, fmt.Errorf("congestion.bbrProfile 不合法：%q（仅支持 standard / conservative / aggressive）", cfg.Congestion.BBRProfile)
			}
		}
	}

	// QUIC 参数校验
	if cfg.QUIC != nil {
		if cfg.QUIC.MaxIdleTimeout != "" && !durationSpecRe.MatchString(strings.TrimSpace(cfg.QUIC.MaxIdleTimeout)) {
			return 0, fmt.Errorf("quic.maxIdleTimeout 格式不合法：%q（示例：30s）", cfg.QUIC.MaxIdleTimeout)
		}
		if cfg.QUIC.InitStreamReceiveWindow > 0 && cfg.QUIC.MaxStreamReceiveWindow > 0 && cfg.QUIC.InitStreamReceiveWindow > cfg.QUIC.MaxStreamReceiveWindow {
			return 0, errors.New("quic.initStreamReceiveWindow 不能大于 maxStreamReceiveWindow")
		}
		if cfg.QUIC.InitConnReceiveWindow > 0 && cfg.QUIC.MaxConnReceiveWindow > 0 && cfg.QUIC.InitConnReceiveWindow > cfg.QUIC.MaxConnReceiveWindow {
			return 0, errors.New("quic.initConnReceiveWindow 不能大于 maxConnReceiveWindow")
		}
	}

	// 强制互斥红线：mimic Fake TCP 与端口跳跃绝不可同时开启！
	mimicOn := cfg.Mimic != nil && cfg.Mimic.Enabled
	if mimicOn && opts.PortHopping {
		return 0, errors.New("冲突拦截：mimic（Fake TCP）与端口跳跃（Port Hopping）互斥，请先关闭其中一项后再保存")
	}
	if cfg.Mimic != nil && strings.TrimSpace(cfg.Mimic.Interface) != "" && !ifaceNameRe.MatchString(strings.TrimSpace(cfg.Mimic.Interface)) {
		return 0, fmt.Errorf("mimic.interface 网卡名不合法：%q", cfg.Mimic.Interface)
	}

	// ACL / TrafficStats / UDP / Sniff 校验
	if cfg.ACL != nil {
		for _, pair := range []struct {
			name string
			val  string
		}{
			{"acl.file", cfg.ACL.File},
			{"acl.geoip", cfg.ACL.GeoIP},
			{"acl.geosite", cfg.ACL.GeoSite},
		} {
			if strings.ContainsAny(pair.val, "\r\n\t") {
				return 0, fmt.Errorf("%s 路径不能包含换行或制表符", pair.name)
			}
		}
	}
	if cfg.TrafficStats != nil && strings.TrimSpace(cfg.TrafficStats.Listen) != "" {
		if _, err := ParseListenPort(cfg.TrafficStats.Listen); err != nil {
			return 0, fmt.Errorf("trafficStats.listen 不合法：%w", err)
		}
	}
	if strings.TrimSpace(cfg.UDPIdleTimeout) != "" && !durationSpecRe.MatchString(strings.TrimSpace(cfg.UDPIdleTimeout)) {
		return 0, fmt.Errorf("udpIdleTimeout 格式不合法：%q（示例：60s）", cfg.UDPIdleTimeout)
	}
	if cfg.Sniff != nil && strings.TrimSpace(cfg.Sniff.Timeout) != "" && !durationSpecRe.MatchString(strings.TrimSpace(cfg.Sniff.Timeout)) {
		return 0, fmt.Errorf("sniff.timeout 格式不合法：%q（示例：2s）", cfg.Sniff.Timeout)
	}

	// 端口跳跃参数校验
	if opts.PortHopping {
		if opts.HopStart < 1 || opts.HopEnd > 65535 || opts.HopStart >= opts.HopEnd {
			return 0, fmt.Errorf("端口跳跃范围不合法：%d-%d（须满足 1 <= 起始 < 结束 <= 65535）", opts.HopStart, opts.HopEnd)
		}
		if mainPort >= opts.HopStart && mainPort <= opts.HopEnd {
			return 0, fmt.Errorf("主 UDP 端口 %d 不能落在端口跳跃范围 %d-%d 内，请错开范围", mainPort, opts.HopStart, opts.HopEnd)
		}
		if strings.TrimSpace(opts.HopInterface) != "" && !ifaceNameRe.MatchString(strings.TrimSpace(opts.HopInterface)) {
			return 0, fmt.Errorf("端口跳跃网卡名不合法：%q", opts.HopInterface)
		}
	}

	return mainPort, nil
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// RenderHysteriaPortHoppingNFT 生成独立表 `table inet hysteria_porthopping` 的幂等原子重载配置。
func RenderHysteriaPortHoppingNFT(iface string, hopStart, hopEnd, mainPort int) (string, error) {
	cleanIface := strings.TrimSpace(iface)
	if !ifaceNameRe.MatchString(cleanIface) {
		return "", fmt.Errorf("无效的网络接口名称：%q", iface)
	}
	if hopStart < 1 || hopEnd > 65535 || hopStart >= hopEnd {
		return "", fmt.Errorf("无效的端口跳跃范围：%d-%d", hopStart, hopEnd)
	}
	if mainPort < 1 || mainPort > 65535 {
		return "", fmt.Errorf("无效的主端口：%d", mainPort)
	}

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Generated by VPS Hub (Module 5.2 Hysteria 2 Port Hopping)\n")
	b.WriteString("# 独立表管理，与 table inet vpshub 隔离，支持幂等原子重载。\n\n")
	b.WriteString("table inet hysteria_porthopping\n")
	b.WriteString("delete table inet hysteria_porthopping\n\n")
	b.WriteString("table inet hysteria_porthopping {\n")
	b.WriteString("    chain prerouting {\n")
	b.WriteString("        type nat hook prerouting priority dstnat; policy accept;\n")
	fmt.Fprintf(&b, "        iifname %q udp dport %d-%d counter redirect to :%d\n", cleanIface, hopStart, hopEnd, mainPort)
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// ParseDefaultInterfaceFromIPRoute 从 `ip -o route show default` 输出中提取默认公网网卡名。
func ParseDefaultInterfaceFromIPRoute(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" {
				cand := strings.TrimSpace(fields[i+1])
				if ifaceNameRe.MatchString(cand) && cand != "lo" {
					return cand
				}
			}
		}
	}
	return ""
}

// ParseDefaultInterfaceFromProcRoute 从 `/proc/net/route` 内容中提取默认网卡（Destination == 00000000）。
func ParseDefaultInterfaceFromProcRoute(content string) string {
	lines := strings.Split(content, "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) >= 2 && fields[1] == "00000000" {
			cand := strings.TrimSpace(fields[0])
			if ifaceNameRe.MatchString(cand) && cand != "lo" {
				return cand
			}
		}
	}
	return ""
}

// HysteriaShareLinkInput 描述生成单个 `hysteria2://` 分享链接所需参数。
type HysteriaShareLinkInput struct {
	Host         string
	Port         int
	Auth         string // 兼容旧单密码参数
	AuthUsername string
	AuthPassword string
	IsUserPass   bool
	SNI          string
	ObfsType     string
	ObfsPassword string
	PortHopping  bool
	HopStart     int
	HopEnd       int
	Remark       string
}

// BuildHysteriaShareLink 构建标准 Hysteria 2 分享链接（启用端口跳跃时自动附带 mport=起-止）。
func BuildHysteriaShareLink(in HysteriaShareLinkInput) string {
	host := strings.TrimSpace(in.Host)
	if host == "" {
		host = "YOUR_SERVER_IP"
	}
	q := url.Values{}
	if strings.TrimSpace(in.SNI) != "" {
		q.Set("sni", strings.TrimSpace(in.SNI))
	}
	if strings.TrimSpace(in.ObfsType) != "" && strings.TrimSpace(in.ObfsPassword) != "" {
		q.Set("obfs", strings.TrimSpace(in.ObfsType))
		q.Set("obfs-password", strings.TrimSpace(in.ObfsPassword))
	}
	if in.PortHopping && in.HopStart > 0 && in.HopEnd > in.HopStart {
		q.Set("mport", fmt.Sprintf("%d-%d", in.HopStart, in.HopEnd))
	}

	u := &url.URL{
		Scheme:   "hysteria2",
		Host:     net.JoinHostPort(host, strconv.Itoa(in.Port)),
		Path:     "/",
		RawQuery: q.Encode(),
	}
	if in.IsUserPass && in.AuthUsername != "" {
		u.User = url.UserPassword(in.AuthUsername, in.AuthPassword)
	} else if in.AuthPassword != "" {
		u.User = url.User(in.AuthPassword)
	} else if strings.Contains(in.Auth, ":") {
		parts := strings.SplitN(in.Auth, ":", 2)
		u.User = url.UserPassword(parts[0], parts[1])
	} else if in.Auth != "" {
		u.User = url.User(in.Auth)
	}
	if strings.TrimSpace(in.Remark) != "" {
		u.Fragment = strings.TrimSpace(in.Remark)
	}
	return u.String()
}
