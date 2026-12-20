package routing

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultDaeBinPath    = "/usr/local/bin/dae"
	DefaultDaeConfigPath = "/etc/dae/config.dae"
	DefaultDaeShareDir   = "/usr/local/share/dae"
	DefaultCDNDatPath    = "/usr/local/share/dae/cdn.dat"
	DefaultDaeUnitName   = "dae.service"
	DefaultDaeVersion    = "v1.1.0"

	SettingKeyDaeMeta        = "routing_dae_meta"
	SettingKeyCustomCIDRs    = "routing_cdn_custom_cidrs"
	SettingKeyCDNListMeta    = "routing_cdn_list_meta"
	SettingKeyCDNListGroups  = "routing_cdn_list_groups"
	SettingKeyTrafficConfig  = "routing_traffic_config"
	SettingKeyTrafficGuardOn = "routing_traffic_guard_active"

	CDNListFileName   = "dae-cdn-ips.md"
	CDNSHA256FileName = "lists-sha256.txt"
)

var (
	supportedNodeSchemes = map[string]bool{
		"socks5":     true,
		"socks5h":    true,
		"socks":      true,
		"http":       true,
		"https":      true,
		"vless":      true,
		"vmess":      true,
		"ss":         true,
		"ssr":        true,
		"trojan":     true,
		"hysteria2":  true,
		"hy2":        true,
		"tuic":       true,
		"juicity":    true,
		"anytls":     true,
	}
	privateCIDRBlockRe = regexp.MustCompile(`(?s)<!--\s*([A-Z]+):START\s*-->(.*?)<!--\s*([A-Z]+):END\s*-->`)
)

// CoreDirectProcesses 为必须直连放行的系统与管理进程列表。
// 注意：故意不包含 xray 与 hysteria，使代理转发访问 CDN 的出站流量可命中 cdn_out；
// 服务端入站回包防环路改由 TCP/UDP sport(...) -> must_direct 精准保障。
var CoreDirectProcesses = []string{
	"NetworkManager",
	"systemd-resolved",
	"caddy",
	"vpshub",
}

// NormalizeDirectTCPPorts 生成去重升序排列的服务端 TCP 源端口防环路放行列表。
// 固定包含 80、443，并合并当前面板端口与 SSH 端口列表。
func NormalizeDirectTCPPorts(extra ...int) []int {
	seen := map[int]bool{
		80:  true,
		443: true,
	}
	for _, p := range extra {
		if p >= 1 && p <= 65535 {
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// HysteriaPortInfo 描述从 Hysteria 2 模块动态读取的 UDP 监听与跳跃端口信息。
type HysteriaPortInfo struct {
	Configured  bool `json:"configured"`
	MainPort    int  `json:"main_port"`
	PortHopping bool `json:"port_hopping"`
	HopStart    int  `json:"hop_start"`
	HopEnd      int  `json:"hop_end"`
}

// DaeMeta 持久化在 SQLite settings 中的 dae 配置元数据。
type DaeMeta struct {
	Enabled              bool   `json:"enabled"`
	NodeLink             string `json:"node_link"`
	LogLevel             string `json:"log_level"`
	UpstreamSupportsIPv6 bool   `json:"upstream_supports_ipv6"`
	UpdatedAt            string `json:"updated_at"`
}

// CDNListMeta 记录最近一次成功更新的 CDN IP 清单来源与统计。
type CDNListMeta struct {
	Source         string         `json:"source"`
	SHA256         string         `json:"sha256"`
	UpdatedAt      string         `json:"updated_at"`
	GroupCounts    map[string]int `json:"group_counts"`
	ActiveDatTags  []string       `json:"active_dat_tags"`
}

// ParsedNodeLink 表示从单条节点链接解析出的安全摘要。
type ParsedNodeLink struct {
	Raw       string `json:"raw"`
	Scheme    string `json:"scheme"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // tcp | udp
}

// ParseNodeLink 校验并解析单条外部前置节点链接，严禁换行/单引号注入 config.dae。
func ParseNodeLink(raw string) (ParsedNodeLink, error) {
	link := strings.TrimSpace(raw)
	if link == "" {
		return ParsedNodeLink{}, errors.New("前置节点链接不能为空")
	}
	if strings.ContainsAny(link, "\r\n\t") {
		return ParsedNodeLink{}, errors.New("前置节点链接只能为单行，禁止包含换行或制表符")
	}
	if strings.Contains(link, "'") {
		return ParsedNodeLink{}, errors.New("前置节点链接禁止包含单引号字符（'）")
	}

	schemeRaw, _, ok := strings.Cut(link, "://")
	if !ok {
		return ParsedNodeLink{}, errors.New("节点链接格式无效，缺少协议前缀（示例：socks5://host:1080 或 vless://...）")
	}
	scheme := strings.ToLower(strings.TrimSpace(schemeRaw))
	if !supportedNodeSchemes[scheme] {
		return ParsedNodeLink{}, fmt.Errorf("暂不支持的节点协议 %q（支持 socks5/http/https/vless/vmess/ss/trojan/hysteria2/hy2/tuic 等）", scheme)
	}

	transport := "tcp"
	if scheme == "hysteria2" || scheme == "hy2" || scheme == "tuic" {
		transport = "udp"
	}

	host, port, err := extractHostPortFromNodeLink(scheme, link)
	if err != nil {
		return ParsedNodeLink{}, err
	}
	return ParsedNodeLink{
		Raw:       link,
		Scheme:    scheme,
		Host:      host,
		Port:      port,
		Transport: transport,
	}, nil
}

func extractHostPortFromNodeLink(scheme, link string) (string, int, error) {
	if scheme == "vmess" {
		rest := strings.TrimPrefix(link, link[:len("vmess://")])
		if idx := strings.IndexByte(rest, '#'); idx >= 0 {
			rest = rest[:idx]
		}
		if decoded, err := decodeBase64Flexible(strings.TrimSpace(rest)); err == nil {
			var obj struct {
				Add  string `json:"add"`
				Port any    `json:"port"`
			}
			if jerr := json.Unmarshal(decoded, &obj); jerr == nil && strings.TrimSpace(obj.Add) != "" {
				p := parseAnyPort(obj.Port)
				if p >= 1 && p <= 65535 {
					return strings.TrimSpace(obj.Add), p, nil
				}
			}
		}
	}

	u, err := url.Parse(link)
	if err != nil {
		return "", 0, fmt.Errorf("解析节点链接 URL 失败：%w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())

	// 兼容部分 SIP002 / 旧版 ss://base64(method:pass@host:port)#name 写法。
	if scheme == "ss" && (host == "" || portStr == "") {
		afterScheme := strings.TrimPrefix(link, link[:len("ss://")])
		afterScheme, _, _ = strings.Cut(afterScheme, "#")
		afterScheme, _, _ = strings.Cut(afterScheme, "?")
		if userPart, hpPart, hasAt := strings.Cut(afterScheme, "@"); hasAt {
			_ = userPart
			if h, p, serr := net.SplitHostPort(hpPart); serr == nil {
				host = h
				portStr = p
			}
		} else if decoded, derr := decodeBase64Flexible(afterScheme); derr == nil {
			if _, hpPart, ok := strings.Cut(string(decoded), "@"); ok {
				if h, p, serr := net.SplitHostPort(hpPart); serr == nil {
					host = h
					portStr = p
				}
			}
		}
	}

	if host == "" {
		return "", 0, errors.New("无法从节点链接中解析服务器地址（host）")
	}
	port := 0
	if portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("节点端口不合法：%q（须在 1–65535 之间）", portStr)
		}
		port = p
	} else {
		switch scheme {
		case "https", "vless", "vmess", "trojan", "hysteria2", "hy2", "tuic":
			port = 443
		case "http":
			port = 80
		case "socks5", "socks5h", "socks":
			port = 1080
		default:
			return "", 0, errors.New("节点链接缺少端口号")
		}
	}
	return host, port, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func parseAnyPort(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		p, _ := strconv.Atoi(strings.TrimSpace(t))
		return p
	default:
		return 0
	}
}

// RenderDaeConfig 生成严格对齐 docs/vps_hub_software_config_guide.md 7.1 节的精准白名单防环路 config.dae。
// 红线要求：
//   - 严禁依赖外部 geoip.dat（不写 geoip:private），直接展开为标准私有/保留 CIDR，仅依赖 cdn.dat 即可零依赖启动。
//   - 仅引用 cdn.dat 中实际存在且非空的分组标签，避免 dae validate 因缺失分组报错。
//   - pname 仅放行系统与管理进程（NetworkManager/systemd-resolved/caddy/vpshub），不放行 xray/hysteria，
//     使代理转发访问 CDN 的出站流量可命中 cdn_out；服务端回包防环路通过 TCP/UDP sport(...) -> must_direct 精准保障。
//   - 当 upstreamSupportsIPv6 == false 时，所有非空 *_v6 CDN 分组设为 -> block（瞬时阻断促成应用层/Happy Eyeballs
//     立刻回退 IPv4，绝不直连泄漏 CDN 流量），IPv4 CDN 分组走 -> cdn_out；非 CDN 流量仍走 fallback: direct。
func RenderDaeConfig(nodeLink string, logLevel string, hy HysteriaPortInfo, directTCPPorts []int, activeDatTags []string, upstreamSupportsIPv6 bool) (string, error) {
	parsed, err := ParseNodeLink(nodeLink)
	if err != nil {
		return "", err
	}
	lvl := strings.ToLower(strings.TrimSpace(logLevel))
	switch lvl {
	case "trace", "debug", "info", "warn", "error":
	default:
		lvl = "info"
	}

	var b strings.Builder
	b.WriteString("# Generated by VPS Hub (Module 6.1 - dae v1.1.0)\n")
	b.WriteString("# 权限必须锁定为 0600；精准白名单防环路模式，不依赖外部 geoip.dat。\n\n")
	b.WriteString("global {\n")
	b.WriteString("  tproxy_port: 12345\n")
	b.WriteString("  tproxy_port_protect: true\n")
	b.WriteString("  so_mark_from_dae: 0\n")
	fmt.Fprintf(&b, "  log_level: %s\n", lvl)
	b.WriteString("  wan_interface: auto\n")
	b.WriteString("  auto_config_kernel_parameter: true\n")
	b.WriteString("  dial_mode: ip\n")
	b.WriteString("}\n\n")

	b.WriteString("node {\n")
	fmt.Fprintf(&b, "  cdn_node: '%s'\n", parsed.Raw)
	b.WriteString("}\n\n")

	b.WriteString("group {\n")
	b.WriteString("  cdn_out {\n")
	b.WriteString("    policy: fixed(0)\n")
	b.WriteString("  }\n")
	b.WriteString("}\n\n")

	b.WriteString("routing {\n")
	b.WriteString("  # 1. 放行系统/管理进程与入站服务端源端口（放行 Xray/Hysteria 2 出站走前置节点，同时防回包死循环）\n")
	fmt.Fprintf(&b, "  pname(%s) -> must_direct\n", strings.Join(CoreDirectProcesses, ", "))
	tcpPorts := NormalizeDirectTCPPorts(directTCPPorts...)
	tcpParts := make([]string, 0, len(tcpPorts))
	for _, p := range tcpPorts {
		tcpParts = append(tcpParts, strconv.Itoa(p))
	}
	fmt.Fprintf(&b, "  l4proto(tcp) && sport(%s) -> must_direct\n", strings.Join(tcpParts, ", "))
	if hyRule := formatHysteriaDirectRule(hy); hyRule != "" {
		fmt.Fprintf(&b, "  %s\n", hyRule)
	}
	b.WriteString("\n")

	b.WriteString("  # 2. 本机回环、私有/保留网段与组播一律直连（显式 CIDR，零依赖外部 geoip.dat）\n")
	b.WriteString("  dip(10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, '::1/128', 'fc00::/7', 'fe80::/10') -> direct\n")
	b.WriteString("  dip(224.0.0.0/3, 'ff00::/8') -> direct\n\n")

	b.WriteString("  # 3. 放行 DNS 查询防循环\n")
	b.WriteString("  dport(53) -> must_direct\n\n")

	b.WriteString("  # 4. 精准白名单：仅命中自定义 cdn.dat（/usr/local/share/dae/cdn.dat）的 CDN 出站走前置节点\n")
	var v4Parts, v6Parts []string
	for _, tag := range activeDatTags {
		clean := strings.ToLower(strings.TrimSpace(tag))
		if clean == "" {
			continue
		}
		expr := fmt.Sprintf(`ext:"cdn.dat:%s"`, clean)
		if strings.HasSuffix(clean, "_v6") {
			v6Parts = append(v6Parts, expr)
		} else {
			v4Parts = append(v4Parts, expr)
		}
	}
	switch {
	case len(v4Parts) == 0 && len(v6Parts) == 0:
		b.WriteString("  # 当前 cdn.dat 暂无有效网段，请先更新 CDN IP 列表或添加自定义 CIDR\n")
	case upstreamSupportsIPv6:
		allParts := append(append([]string(nil), v4Parts...), v6Parts...)
		fmt.Fprintf(&b, "  dip(%s) -> cdn_out\n", strings.Join(allParts, ", "))
	default:
		if len(v6Parts) > 0 {
			b.WriteString("  # 上游前置节点未开启 IPv6 支持：瞬时阻断 IPv6 CDN 触发回退 IPv4，绝不直连泄漏\n")
			fmt.Fprintf(&b, "  dip(%s) -> block\n", strings.Join(v6Parts, ", "))
		}
		if len(v4Parts) > 0 {
			fmt.Fprintf(&b, "  dip(%s) -> cdn_out\n", strings.Join(v4Parts, ", "))
		}
	}

	b.WriteString("\n  # 5. 其余所有流量一律直连\n")
	b.WriteString("  fallback: direct\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func formatHysteriaDirectRule(hy HysteriaPortInfo) string {
	if !hy.Configured || hy.MainPort < 1 || hy.MainPort > 65535 {
		return ""
	}
	parts := []string{strconv.Itoa(hy.MainPort)}
	if hy.PortHopping && hy.HopStart >= 1 && hy.HopEnd <= 65535 && hy.HopStart <= hy.HopEnd {
		parts = append(parts, fmt.Sprintf("%d-%d", hy.HopStart, hy.HopEnd))
	}
	return fmt.Sprintf("l4proto(udp) && sport(%s) -> must_direct", strings.Join(parts, ", "))
}

// ParseCDNMarkdown 解析仓库 lists/dae-cdn-ips.md，返回 cloudflare / fastly / akamai 三组规范化 CIDR。
func ParseCDNMarkdown(raw string) (map[string][]string, error) {
	result := map[string][]string{
		"cloudflare": {},
		"fastly":     {},
		"akamai":     {},
	}
	matches := privateCIDRBlockRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return nil, errors.New("未在 dae-cdn-ips.md 中找到标准分区标记（<!-- CLOUDFLARE:START --> 等）")
	}

	for _, m := range matches {
		startTag := strings.ToLower(strings.TrimSpace(m[1]))
		endTag := strings.ToLower(strings.TrimSpace(m[3]))
		if startTag != endTag {
			continue
		}
		if _, ok := result[startTag]; !ok {
			continue
		}
		var lines []string
		sc := bufio.NewScanner(strings.NewReader(m[2]))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "```") {
				continue
			}
			lines = append(lines, line)
		}
		norm, err := NormalizeCIDRs(lines)
		if err != nil {
			return nil, fmt.Errorf("解析 %s 分区网段失败：%w", startTag, err)
		}
		result[startTag] = norm
	}
	return result, nil
}

// ParseSHA256FromListsFile 从 lists-sha256.txt 中提取指定文件的预期 SHA-256 摘要。
func ParseSHA256FromListsFile(raw, filename string) (string, error) {
	target := strings.TrimSpace(filename)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name == target {
			if len(sum) != 64 {
				return "", fmt.Errorf("lists-sha256.txt 中 %s 的摘要长度非法", target)
			}
			if _, err := hex.DecodeString(sum); err != nil {
				return "", fmt.Errorf("lists-sha256.txt 中 %s 的摘要不是有效十六进制", target)
			}
			return sum, nil
		}
	}
	return "", fmt.Errorf("lists-sha256.txt 中未找到 %s 的校验条目", target)
}

// VerifySHA256 使用恒定时间比较校验内容 SHA-256。
func VerifySHA256(data []byte, expectedHex string) (string, error) {
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return actual, fmt.Errorf("SHA-256 校验失败：预期 %s，实际 %s", expected, actual)
	}
	return actual, nil
}
