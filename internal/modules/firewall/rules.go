package firewall

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

const (
	DefaultNFTPath       = "/etc/nftables.d/vpshub.nft"
	DefaultSSHDConfig    = "/etc/ssh/sshd_config"
	DefaultSSHDConfigDir = "/etc/ssh/sshd_config.d"
)

var commentControlRe = regexp.MustCompile(`[\r\n\t"]+`)

// PortRange 描述单个端口或闭区间端口段（如 22 或 20000-50000）。
type PortRange struct {
	Start int
	End   int
}

func (p PortRange) Contains(port int) bool {
	return port >= p.Start && port <= p.End
}

func (p PortRange) String() string {
	if p.Start == p.End {
		return strconv.Itoa(p.Start)
	}
	return fmt.Sprintf("%d-%d", p.Start, p.End)
}

// ParsePortSpec 校验并规范化单端口或端口段（支持 "443"、"20000-50000"、"20000:50000"）。
func ParsePortSpec(raw string) (PortRange, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return PortRange{}, "", errors.New("端口不能为空")
	}
	s = strings.ReplaceAll(s, ":", "-")
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return PortRange{}, "", fmt.Errorf("端口段格式不合法：%q（示例：20000-50000）", raw)
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			return PortRange{}, "", fmt.Errorf("端口段必须为数字：%q", raw)
		}
		if start < 1 || end > 65535 || start > end {
			return PortRange{}, "", fmt.Errorf("端口段范围不合法：%q（须满足 1 <= 起始 <= 结束 <= 65535）", raw)
		}
		pr := PortRange{Start: start, End: end}
		return pr, pr.String(), nil
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return PortRange{}, "", fmt.Errorf("端口号不合法：%q（须在 1–65535 之间）", raw)
	}
	pr := PortRange{Start: port, End: port}
	return pr, pr.String(), nil
}

// ValidateProtocol 校验协议（仅允许 tcp / udp）。
func ValidateProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "tcp", "udp":
		return p, nil
	default:
		return "", fmt.Errorf("不支持的协议 %q，仅允许 tcp 或 udp", raw)
	}
}

// ValidateAction 校验规则动作（仅允许 accept / drop）。
func ValidateAction(raw string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(raw))
	if a == "" {
		return "accept", nil
	}
	switch a {
	case "accept", "drop":
		return a, nil
	default:
		return "", fmt.Errorf("不支持的动作 %q，仅允许 accept（放行）或 drop（封禁）", raw)
	}
}

// SanitizeComment 清理备注中的换行和引号，防止注入 nftables 配置语法。
func SanitizeComment(raw string) string {
	s := strings.TrimSpace(commentControlRe.ReplaceAllString(raw, " "))
	runes := []rune(s)
	if len(runes) > 80 {
		s = string(runes[:80])
	}
	return s
}

// ParseSSHPortsFromConfig 解析 sshd_config 文本中的 Port 指令（未匹配时返回 nil）。
func ParseSSHPortsFromConfig(raw string) []int {
	seen := map[int]bool{}
	var ports []int
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 忽略 Match 块后面的局部覆盖
		if strings.HasPrefix(strings.ToLower(line), "match ") {
			break
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p >= 1 && p <= 65535 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	sort.Ints(ports)
	return ports
}

// DetectSSHPorts 读取主 sshd_config 及 drop-in 目录探测当前 SSH 端口，读不到时回退 22。
func DetectSSHPorts(configPath, configDir string) []int {
	seen := map[int]bool{}
	var ports []int
	add := func(list []int) {
		for _, p := range list {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}

	if configPath != "" {
		if b, err := os.ReadFile(configPath); err == nil {
			add(ParseSSHPortsFromConfig(string(b)))
		}
	}
	if configDir != "" {
		if entries, err := os.ReadDir(configDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
					continue
				}
				if b, err := os.ReadFile(filepath.Join(configDir, e.Name())); err == nil {
					add(ParseSSHPortsFromConfig(string(b)))
				}
			}
		}
	}
	if len(ports) == 0 {
		return []int{22}
	}
	sort.Ints(ports)
	return ports
}

// ProtectedPorts 描述被硬锁定的 SSH 与面板端口集合。
type ProtectedPorts struct {
	SSHPorts  []int `json:"ssh_ports"`
	PanelPort int   `json:"panel_port"`
}

// IsProtectedTCP 检查指定 TCP 端口或端口段是否命中任何受保护端口。
func (pp ProtectedPorts) IsProtectedTCP(pr PortRange) (bool, string) {
	for _, ssh := range pp.SSHPorts {
		if pr.Contains(ssh) {
			return true, fmt.Sprintf("端口 %d 是当前 SSH 远程登录端口，已锁定禁止删除或封禁", ssh)
		}
	}
	if pp.PanelPort > 0 && pr.Contains(pp.PanelPort) {
		return true, fmt.Sprintf("端口 %d 是当前 VPS Hub 面板管理端口，已锁定禁止删除或封禁", pp.PanelPort)
	}
	return false, ""
}

// RuleView 为返回给前端的规则视图（合并了系统锁定规则和用户自定义规则）。
type RuleView struct {
	ID        int64  `json:"id"`
	Protocol  string `json:"protocol"`
	PortSpec  string `json:"port_spec"`
	Action    string `json:"action"`
	Comment   string `json:"comment"`
	Locked    bool   `json:"locked"`
	Source    string `json:"source"` // system_ssh | system_panel | user
	CreatedAt string `json:"created_at,omitempty"`
}

// RenderNFTables 生成独立表 `table inet vpshub` 的原子重载配置。
// 文件头采用：先声明 table inet vpshub -> delete table inet vpshub -> 重新定义完整表。
// 确保新机首次加载与后续重载均幂等生效，且绝不影响系统其他 nftables 表。
func RenderNFTables(protected ProtectedPorts, rules []store.FirewallRule) string {
	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Generated by VPS Hub (Module 10.1)\n")
	b.WriteString("# 仅管理独立表 table inet vpshub，绝不清空系统其他表，不与 ufw/iptables 混用。\n\n")
	b.WriteString("table inet vpshub\n")
	b.WriteString("delete table inet vpshub\n\n")
	b.WriteString("table inet vpshub {\n")
	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority 0; policy drop;\n\n")
	b.WriteString("        # 基础放行：本机回环、已建立连接、ICMP/ICMPv6\n")
	b.WriteString("        iifname \"lo\" accept\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        ct state invalid drop\n")
	b.WriteString("        ip protocol icmp accept\n")
	b.WriteString("        ip6 nexthdr ipv6-icmp accept\n\n")

	b.WriteString("        # 防锁死硬保护：无条件强制放行 SSH 与面板管理端口\n")
	sshPorts := protected.SSHPorts
	if len(sshPorts) == 0 {
		sshPorts = []int{22}
	}
	for _, p := range sshPorts {
		fmt.Fprintf(&b, "        tcp dport %d accept comment \"vpshub-locked-ssh\"\n", p)
	}
	if protected.PanelPort > 0 {
		fmt.Fprintf(&b, "        tcp dport %d accept comment \"vpshub-locked-panel\"\n", protected.PanelPort)
	}
	b.WriteString("\n        # 核心 Web 与代理端口（与 install.sh 保持一致，防重写规则时误删断网）\n")
	b.WriteString("        tcp dport 80 accept comment \"vpshub-http-acme\"\n")
	b.WriteString("        tcp dport 443 accept comment \"vpshub-xray-443\"\n")
	b.WriteString("\n        # 自定义规则\n")

	// 过滤掉任何可能尝试封禁 SSH/面板 TCP 端口的异常记录（规则生成层最后一道防线）
	var drops, accepts []store.FirewallRule
	for _, r := range rules {
		pr, normSpec, err := ParsePortSpec(r.PortSpec)
		if err != nil {
			continue
		}
		proto, err := ValidateProtocol(r.Protocol)
		if err != nil {
			continue
		}
		act, err := ValidateAction(r.Action)
		if err != nil {
			continue
		}
		if proto == "tcp" && act == "drop" {
			if blocked, _ := protected.IsProtectedTCP(pr); blocked {
				continue
			}
		}
		// 跳过与系统强制锁定 TCP accept 完全重复的条目，保持配置清爽
		if proto == "tcp" && act == "accept" && pr.Start == pr.End {
			isSys := false
			for _, sp := range sshPorts {
				if pr.Start == sp {
					isSys = true
					break
				}
			}
			if pr.Start == protected.PanelPort || pr.Start == 80 || pr.Start == 443 {
				isSys = true
			}
			if isSys {
				continue
			}
		}
		clean := r
		clean.Protocol = proto
		clean.PortSpec = normSpec
		clean.Action = act
		clean.Comment = SanitizeComment(r.Comment)
		if act == "drop" {
			drops = append(drops, clean)
		} else {
			accepts = append(accepts, clean)
		}
	}

	// drop 规则置于自定义 accept 之前（且在系统 SSH/面板锁定规则之后），保证封禁语义清晰且永不锁死
	for _, r := range drops {
		writeRuleLine(&b, r)
	}
	for _, r := range accepts {
		writeRuleLine(&b, r)
	}

	b.WriteString("    }\n\n")
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority 0; policy accept;\n")
	b.WriteString("    }\n\n")
	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority 0; policy accept;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func writeRuleLine(b *strings.Builder, r store.FirewallRule) {
	if r.Comment != "" {
		fmt.Fprintf(b, "        %s dport %s %s comment \"%s\"\n", r.Protocol, r.PortSpec, r.Action, r.Comment)
		return
	}
	fmt.Fprintf(b, "        %s dport %s %s\n", r.Protocol, r.PortSpec, r.Action)
}
