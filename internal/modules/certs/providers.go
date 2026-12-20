package certs

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	MethodWebroot = "webroot"
	MethodDNS     = "dns"

	ProviderCF       = "dns_cf"
	ProviderAli      = "dns_ali"
	ProviderTencent  = "dns_tencent"
	ProviderDP       = "dns_dp"
	ProviderNameSilo = "dns_namesilo"
)

var (
	domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	multiPartTLDs = map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true, "ac.cn": true,
		"co.uk": true, "org.uk": true, "me.uk": true, "gov.uk": true, "ac.uk": true,
		"com.hk": true, "edu.hk": true, "gov.hk": true, "net.hk": true, "org.hk": true,
		"com.tw": true, "net.tw": true, "org.tw": true, "edu.tw": true, "gov.tw": true,
		"co.jp": true, "or.jp": true, "ne.jp": true, "ac.jp": true, "go.jp": true,
		"com.au": true, "net.au": true, "org.au": true,
		"com.sg": true, "net.sg": true, "org.sg": true,
		"co.kr": true, "or.kr": true, "com.br": true, "co.nz": true, "co.in": true,
	}
)

// DNSFieldSpec 描述某个 DNS 服务商的表单字段及对应 acme.sh 环境变量名。
type DNSFieldSpec struct {
	EnvKey      string `json:"env_key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder"`
	Hint        string `json:"hint"`
	Required    bool   `json:"required"`
	Secret      bool   `json:"secret"`
}

// DNSProviderSpec 描述内置支持的 DNS API 服务商。
type DNSProviderSpec struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Tip    string         `json:"tip"`
	Fields []DNSFieldSpec `json:"fields"`
}

// DNSProviders 定义 M2.2 内置 5 家主流 DNS API 服务商及官方 acme.sh 环境变量。
var DNSProviders = []DNSProviderSpec{
	{
		ID:   ProviderCF,
		Name: "Cloudflare",
		Tip:  "推荐使用“Zone → DNS → Edit”最小权限 API Token，并可选填 Account ID。",
		Fields: []DNSFieldSpec{
			{EnvKey: "CF_Token", Label: "API Token", Placeholder: "粘贴 Cloudflare API Token", Hint: "只需 DNS 编辑权限，比 Global Key 更安全", Required: true, Secret: true},
			{EnvKey: "CF_Account_ID", Label: "Account ID（选填）", Placeholder: "留空也可正常签发", Hint: "多账号管理时建议填写", Required: false, Secret: false},
		},
	},
	{
		ID:   ProviderAli,
		Name: "阿里云 DNS",
		Tip:  "建议使用 RAM 子账号并仅授予 AliyunDNSFullAccess 权限。",
		Fields: []DNSFieldSpec{
			{EnvKey: "Ali_Key", Label: "AccessKey ID", Placeholder: "LTAI...", Hint: "阿里云 RAM AccessKey ID", Required: true, Secret: true},
			{EnvKey: "Ali_Secret", Label: "AccessKey Secret", Placeholder: "粘贴 Secret", Hint: "阿里云 RAM AccessKey Secret", Required: true, Secret: true},
		},
	},
	{
		ID:   ProviderTencent,
		Name: "腾讯云 DNSPod（国际/新 API）",
		Tip:  "对应腾讯云 CAM 密钥（SecretId / SecretKey），推荐最小 DNSPod 授权。",
		Fields: []DNSFieldSpec{
			{EnvKey: "Tencent_SecretId", Label: "SecretId", Placeholder: "AKID...", Hint: "腾讯云 API 密钥 SecretId", Required: true, Secret: true},
			{EnvKey: "Tencent_SecretKey", Label: "SecretKey", Placeholder: "粘贴 SecretKey", Hint: "腾讯云 API 密钥 SecretKey", Required: true, Secret: true},
		},
	},
	{
		ID:   ProviderDP,
		Name: "DNSPod 旧版 Token",
		Tip:  "使用 DNSPod 控制台生成的旧版 API Token（ID 与 Token 分开填写）。",
		Fields: []DNSFieldSpec{
			{EnvKey: "DP_Id", Label: "DP_Id", Placeholder: "例如 123456", Hint: "DNSPod Token 的 ID 部分", Required: true, Secret: false},
			{EnvKey: "DP_Key", Label: "DP_Key", Placeholder: "粘贴 Token 密钥", Hint: "DNSPod Token 的 Key 部分", Required: true, Secret: true},
		},
	},
	{
		ID:   ProviderNameSilo,
		Name: "NameSilo",
		Tip:  "在 NameSilo API Manager 生成 API Key；DNS 生效较慢，请耐心等待几分钟。",
		Fields: []DNSFieldSpec{
			{EnvKey: "Namesilo_Key", Label: "API Key", Placeholder: "粘贴 NameSilo API Key", Hint: "NameSilo 后台生成的 API Key", Required: true, Secret: true},
		},
	},
}

// FindProvider 按 ID 查找 DNS 服务商元数据。
func FindProvider(id string) (DNSProviderSpec, bool) {
	target := strings.TrimSpace(id)
	for _, p := range DNSProviders {
		if p.ID == target {
			return p, true
		}
	}
	return DNSProviderSpec{}, false
}

// ValidateCertDomain 校验单域名或一级泛域名（*.example.com）。
func ValidateCertDomain(raw string, allowWildcard bool) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", errors.New("域名不能为空")
	}

	isWildcard := strings.HasPrefix(d, "*.")
	if isWildcard {
		if !allowWildcard {
			return "", errors.New("80 端口 HTTP webroot 模式不支持泛域名，请切换为 DNS API 模式")
		}
		d = strings.TrimPrefix(d, "*.")
	}
	if strings.Contains(d, "*") {
		return "", fmt.Errorf("泛域名格式不合法：%q（仅允许 *.example.com 形式）", raw)
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("域名格式不合法：%q（至少包含主域名与后缀，如 example.com）", raw)
	}
	for i, lbl := range parts {
		if !domainLabelRe.MatchString(lbl) {
			return "", fmt.Errorf("域名格式不合法：%q", raw)
		}
		if i == len(parts)-1 && len(lbl) < 2 {
			return "", fmt.Errorf("域名顶级后缀过短：%q", raw)
		}
	}
	if isWildcard {
		return "*." + d, nil
	}
	return d, nil
}

// ExtractRootDomain 从任意域名或泛域名中提取归档用根域名（如 blog.example.com / *.example.com -> example.com）。
func ExtractRootDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if multiPartTLDs[lastTwo] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}

// SafeCertBaseName 将域名转换为安全的证书文件前缀（将泛域名 *. 转义为 _wildcard_.）。
func SafeCertBaseName(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.ReplaceAll(d, "*.", "_wildcard_.")
	d = strings.ReplaceAll(d, "/", "_")
	d = strings.ReplaceAll(d, "\\", "_")
	return d
}

// MaskSecret 对敏感 API 密钥进行脱敏展示，绝不泄露明文。
func MaskSecret(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	if len(s) <= 8 {
		return s[:2] + "****"
	}
	return s[:3] + "****" + s[len(s)-4:]
}

// ValidateProviderSecrets 校验 DNS 服务商必填字段并返回规范化后的环境变量 map。
func ValidateProviderSecrets(providerID string, input map[string]string) (DNSProviderSpec, map[string]string, error) {
	spec, ok := FindProvider(providerID)
	if !ok {
		return DNSProviderSpec{}, nil, fmt.Errorf("不支持的 DNS 服务商：%q", providerID)
	}
	cleaned := map[string]string{}
	for _, f := range spec.Fields {
		v := strings.TrimSpace(input[f.EnvKey])
		if f.Required && v == "" {
			return spec, nil, fmt.Errorf("%s 必填字段「%s」不能为空", spec.Name, f.Label)
		}
		if v != "" {
			cleaned[f.EnvKey] = v
		}
	}
	return spec, cleaned, nil
}
