package certs

import (
	"encoding/json"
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
	ProviderGCloud   = "dns_gcloud"

	GCloudActiveConfigKey     = "CLOUDSDK_ACTIVE_CONFIG_NAME"
	GCloudProjectKey          = "CLOUDSDK_CORE_PROJECT"
	GCloudSAKeyJSONKey        = "GCLOUD_SA_KEY_JSON"
	GCloudAuthFileOverrideKey = "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"
	GCloudADCEnvKey           = "GOOGLE_APPLICATION_CREDENTIALS"
	GCloudSAEmailMetaKey      = "GCLOUD_SA_EMAIL"
)

var (
	domainLabelRe        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	gcloudConfigNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	gcloudProjectIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$`)
	multiPartTLDs        = map[string]bool{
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
	InputType   string `json:"input_type,omitempty"` // "" | "textarea"
}

// DNSProviderSpec 描述内置支持的 DNS API 服务商。
type DNSProviderSpec struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Tip    string         `json:"tip"`
	Fields []DNSFieldSpec `json:"fields"`
}

// DNSProviders 定义内置主流 DNS API 服务商及官方 acme.sh 环境变量。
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
	{
		ID:   ProviderGCloud,
		Name: "Google Cloud DNS",
		Tip:  "适合 GCP 免费机或受限出站环境直连 Google Cloud DNS API。需已安装 gcloud CLI 且账号具备 DNS 管理员权限（roles/dns.admin）。",
		Fields: []DNSFieldSpec{
			{EnvKey: GCloudActiveConfigKey, Label: "gcloud 配置名（选填）", Placeholder: "留空默认使用 default", Hint: "GCP VM 已有 gcloud 认证环境时留空即可，默认注入 CLOUDSDK_ACTIVE_CONFIG_NAME=default", Required: false, Secret: false},
			{EnvKey: GCloudProjectKey, Label: "GCP 项目 ID（选填）", Placeholder: "例如 my-gcp-project-123", Hint: "留空则使用 gcloud 当前默认项目；多项目环境建议显式填写", Required: false, Secret: false},
			{EnvKey: GCloudSAKeyJSONKey, Label: "Service Account JSON 密钥（选填）", Placeholder: "粘贴服务账号 JSON 密钥内容（留空则复用系统现有 gcloud 认证）", Hint: "保存后将以 0600 权限落盘至 ~/.acme.sh/ 并自动脱敏，列表中绝不回显完整私钥", Required: false, Secret: true, InputType: "textarea"},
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

// GCloudServiceAccountInfo 保存校验后提取的 Service Account 摘要信息（不含敏感私钥明文对外回显）。
type GCloudServiceAccountInfo struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
}

// ParseGCloudServiceAccountJSON 校验粘贴/上传的 Google Cloud Service Account JSON 密钥格式。
func ParseGCloudServiceAccountJSON(raw string) (GCloudServiceAccountInfo, error) {
	var info GCloudServiceAccountInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &info); err != nil {
		return GCloudServiceAccountInfo{}, errors.New("Service Account JSON 格式不合法，请粘贴完整的官方 JSON 密钥文件内容")
	}
	if strings.TrimSpace(info.Type) != "service_account" {
		return GCloudServiceAccountInfo{}, errors.New("JSON 密钥缺少 \"type\": \"service_account\"，请确认是服务账号密钥而非 OAuth 客户端文件")
	}
	if strings.TrimSpace(info.ClientEmail) == "" {
		return GCloudServiceAccountInfo{}, errors.New("Service Account JSON 缺少 client_email 字段")
	}
	if strings.TrimSpace(info.PrivateKey) == "" {
		return GCloudServiceAccountInfo{}, errors.New("Service Account JSON 缺少 private_key 字段")
	}
	return info, nil
}

// MaskEmail 对服务账号邮箱做脱敏展示，避免在列表暴露完整身份标识。
func MaskEmail(email string) string {
	s := strings.TrimSpace(email)
	if s == "" {
		return ""
	}
	at := strings.IndexByte(s, '@')
	if at <= 0 {
		return MaskSecret(s)
	}
	local := s[:at]
	domain := s[at+1:]
	if len(local) <= 3 {
		return local[:1] + "****@" + domain
	}
	return local[:2] + "****" + local[len(local)-1:] + "@" + domain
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
			if f.EnvKey != GCloudSAKeyJSONKey && strings.ContainsAny(v, "\r\n\x00'") {
				return spec, nil, fmt.Errorf("%s 字段「%s」包含非法控制字符或单引号", spec.Name, f.Label)
			}
			cleaned[f.EnvKey] = v
		}
	}
	if spec.ID == ProviderGCloud {
		if cfgName := cleaned[GCloudActiveConfigKey]; cfgName != "" && !gcloudConfigNameRe.MatchString(cfgName) {
			return spec, nil, errors.New("gcloud 配置名格式不合法（仅允许字母、数字、点、下划线和短横线）")
		}
		if proj := cleaned[GCloudProjectKey]; proj != "" && !gcloudProjectIDRe.MatchString(proj) {
			return spec, nil, errors.New("GCP 项目 ID 格式不合法（仅允许字母、数字、冒号、点、下划线和短横线）")
		}
		if rawJSON := cleaned[GCloudSAKeyJSONKey]; rawJSON != "" {
			if _, err := ParseGCloudServiceAccountJSON(rawJSON); err != nil {
				return spec, nil, err
			}
		}
	}
	return spec, cleaned, nil
}
