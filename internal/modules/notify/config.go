package notify

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

const (
	EncryptionSSL      = "ssl"      // 隐式 TLS（通常 465 端口）
	EncryptionStartTLS = "starttls" // STARTTLS 显式升级（通常 587 端口）
	EncryptionNone     = "none"     // 明文（仅建议本机/内网中继调试）

	SettingKeySMTP   = "notify_smtp_config"
	SettingKeyEvents = "notify_alert_events"
)

// 7 类独立告警事件常量（供 M3.2 流量预警及 M4–M5 模块直接调用）。
const (
	EventKeepaliveFailed = "keepalive_failed"  // 网站保活失败（可附失败截图）
	EventBackupFailed    = "backup_failed"     // 备份失败（默认开，建议保持开启）
	EventBackupSuccess   = "backup_success"    // 备份成功（默认关）
	EventCertRenewFailed = "cert_renew_failed" // SSL 证书续签异常
	EventTrafficWarning  = "traffic_warning"   // 月流量预警/防超额保护
	EventServiceCrashed  = "service_crashed"   // 核心服务异常崩溃重启
	EventLoginBruteforce = "login_bruteforce"  // 面板登录爆破锁定
)

// EventMeta 描述单个告警事件的展示元信息。
type EventMeta struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	DefaultOn   bool   `json:"default_on"`
	Recommended bool   `json:"recommended"`
}

// AllEvents 列出全部 7 类告警事件（固定展示顺序）。
var AllEvents = []EventMeta{
	{
		Key:         EventKeepaliveFailed,
		Label:       "网站保活失败",
		Description: "站点保活连续失败或页面异常时发送告警（支持附带失败截图）。",
		DefaultOn:   true,
	},
	{
		Key:         EventBackupFailed,
		Label:       "备份失败告警",
		Description: "定时加密备份或上传云端失败时立即提醒，强烈建议保持开启。",
		DefaultOn:   true,
		Recommended: true,
	},
	{
		Key:         EventBackupSuccess,
		Label:       "备份成功通知",
		Description: "每次定时备份完成后发送成功摘要（默认关闭，避免邮件过多）。",
		DefaultOn:   false,
	},
	{
		Key:         EventCertRenewFailed,
		Label:       "SSL 证书续签异常",
		Description: "acme.sh 自动续签证书失败或即将过期时发送提醒。",
		DefaultOn:   true,
	},
	{
		Key:         EventTrafficWarning,
		Label:       "月流量预警 / 防超额保护",
		Description: "出站月流量达到阈值或触发限流/熔断保护时立即告警。",
		DefaultOn:   true,
	},
	{
		Key:         EventServiceCrashed,
		Label:       "核心服务异常崩溃",
		Description: "Xray、Caddy、Hysteria 2 或面板核心服务异常退出重启时告警。",
		DefaultOn:   true,
	},
	{
		Key:         EventLoginBruteforce,
		Label:       "面板登录爆破锁定",
		Description: "同一来源 IP 连续输错密码触发临时锁定时发送安全提醒。",
		DefaultOn:   true,
	},
}

// DefaultEventMap 返回 7 类告警事件的默认开关状态。
func DefaultEventMap() map[string]bool {
	m := make(map[string]bool, len(AllEvents))
	for _, ev := range AllEvents {
		m[ev.Key] = ev.DefaultOn
	}
	return m
}

// SMTPConfig 为持久化在数据库中的 SMTP 完整配置（含密码，严禁直接返回给前端）。
type SMTPConfig struct {
	Enabled    bool   `json:"enabled"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Encryption string `json:"encryption"` // ssl | starttls | none
	Username   string `json:"username"`
	Password   string `json:"password"`
	From       string `json:"from"`
	FromName   string `json:"from_name"`
	To         string `json:"to"` // 支持逗号或分号分隔多个收件人
}

// SMTPConfigView 为返回前端的脱敏配置视图（绝不透出明文密码）。
type SMTPConfigView struct {
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Encryption  string `json:"encryption"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"`
	From        string `json:"from"`
	FromName    string `json:"from_name"`
	To          string `json:"to"`
}

// UpdateConfigRequest 为前端保存 SMTP 配置与事件开关的请求结构。
type UpdateConfigRequest struct {
	Enabled       bool            `json:"enabled"`
	Host          string          `json:"host"`
	Port          int             `json:"port"`
	Encryption    string          `json:"encryption"`
	Username      string          `json:"username"`
	Password      string          `json:"password"`       // 留空表示保留原密码
	ClearPassword bool            `json:"clear_password"` // 显式清空已保存密码
	From          string          `json:"from"`
	FromName      string          `json:"from_name"`
	To            string          `json:"to"`
	Events        map[string]bool `json:"events"`
	Actor         string          `json:"-"`
	ClientIP      string          `json:"-"`
}

// StatusSnapshot 返回「邮件通知」页面初始化所需全部数据。
type StatusSnapshot struct {
	SMTP      SMTPConfigView  `json:"smtp"`
	Events    map[string]bool `json:"events"`
	EventMeta []EventMeta     `json:"event_meta"`
}

// ToView 将 SMTPConfig 转为脱敏视图。
func (c SMTPConfig) ToView() SMTPConfigView {
	enc := normalizeEncryption(c.Encryption)
	port := c.Port
	if port == 0 {
		port = defaultPortForEncryption(enc)
	}
	return SMTPConfigView{
		Enabled:     c.Enabled,
		Host:        c.Host,
		Port:        port,
		Encryption:  enc,
		Username:    c.Username,
		HasPassword: c.Password != "",
		From:        c.From,
		FromName:    c.FromName,
		To:          c.To,
	}
}

func normalizeEncryption(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", EncryptionSSL, "tls":
		return EncryptionSSL
	case EncryptionStartTLS:
		return EncryptionStartTLS
	case EncryptionNone, "plain":
		return EncryptionNone
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func defaultPortForEncryption(enc string) int {
	switch enc {
	case EncryptionStartTLS:
		return 587
	case EncryptionNone:
		return 25
	default:
		return 465
	}
}

// ParseRecipients 解析逗号/分号/换行分隔的收件人邮箱列表。
func ParseRecipients(raw string) ([]string, error) {
	replacer := strings.NewReplacer(";", ",", "\n", ",", "\r", ",")
	parts := strings.Split(replacer.Replace(raw), ",")
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		addr := strings.TrimSpace(p)
		if addr == "" {
			continue
		}
		parsed, err := mail.ParseAddress(addr)
		if err != nil {
			return nil, fmt.Errorf("收件人邮箱格式不正确：%q", addr)
		}
		lower := strings.ToLower(parsed.Address)
		if !seen[lower] {
			seen[lower] = true
			out = append(out, parsed.Address)
			if len(out) > 20 {
				return nil, errors.New("单次最多配置 20 个收件人邮箱")
			}
		}
	}
	return out, nil
}

// Validate 校验 SMTP 配置合法性；requireComplete=true 时强制要求主机、发件人与收件人齐全。
func (c *SMTPConfig) Validate(requireComplete bool) error {
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	c.From = strings.TrimSpace(c.From)
	c.FromName = strings.TrimSpace(c.FromName)
	c.To = strings.TrimSpace(c.To)
	c.Encryption = normalizeEncryption(c.Encryption)

	switch c.Encryption {
	case EncryptionSSL, EncryptionStartTLS, EncryptionNone:
	default:
		return fmt.Errorf("不支持的加密方式 %q，仅支持 ssl / starttls / none", c.Encryption)
	}

	if c.Port == 0 {
		c.Port = defaultPortForEncryption(c.Encryption)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("SMTP 端口号不合法：%d（须在 1–65535 之间）", c.Port)
	}

	if strings.ContainsAny(c.Host, "\r\n /\\") {
		return errors.New("SMTP 主机地址不能包含空格、斜杠或换行符")
	}

	if !requireComplete {
		if c.From != "" {
			parsed, err := mail.ParseAddress(c.From)
			if err != nil {
				return fmt.Errorf("发件人邮箱格式不正确：%q", c.From)
			}
			c.From = parsed.Address
		}
		if c.To != "" {
			if _, err := ParseRecipients(c.To); err != nil {
				return err
			}
		}
		return nil
	}

	if c.Host == "" {
		return errors.New("请填写 SMTP 服务器主机地址（例如 smtp.qq.com 或 smtp.gmail.com）")
	}
	if c.From == "" {
		if c.Username != "" {
			if parsed, err := mail.ParseAddress(c.Username); err == nil {
				c.From = parsed.Address
			}
		}
	}
	if c.From == "" {
		return errors.New("请填写发件人邮箱地址")
	}
	parsedFrom, err := mail.ParseAddress(c.From)
	if err != nil {
		return fmt.Errorf("发件人邮箱格式不正确：%q", c.From)
	}
	c.From = parsedFrom.Address
	recipients, err := ParseRecipients(c.To)
	if err != nil {
		return err
	}
	if len(recipients) == 0 {
		return errors.New("请至少填写一个默认收件人邮箱")
	}
	c.To = strings.Join(recipients, ", ")
	return nil
}
