package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"mime"
	"net"
	"net/smtp"
	"path/filepath"
	"strings"
	"time"
)

const defaultSMTPTimeout = 15 * time.Second

// Attachment 描述一封告警邮件中的 MIME 附件（供 M5 网站保活失败截图等模块复用）。
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// SendOptions 控制底层发送行为（便于单元测试注入自签 TLS 配置或超时）。
type SendOptions struct {
	Timeout     time.Duration
	TLSConfig   *tls.Config
	To          []string  // 为空时使用 cfg.To
	Event       string    // 可选事件类型（控制 HTML 色块主题与事件名，如 test_mail / traffic_warning）
	TriggeredAt time.Time // 可选触发时间（零值时取当前时间）
}

// SendMail 使用纯 Go net/smtp + crypto/tls 发送 UTF-8 邮件与可选 MIME 附件。
// 严格遵循安全顺序：
// - ssl：先完成隐式 TLS 握手，再执行 Auth 与发信。
// - starttls：先明文连接并调用 StartTLS 升级加密，升级成功后再调用 Auth。
func SendMail(ctx context.Context, cfg SMTPConfig, subject, body string, attachments []Attachment, opts SendOptions) error {
	if err := cfg.Validate(true); err != nil {
		return err
	}
	recipients := opts.To
	if len(recipients) == 0 {
		var err error
		recipients, err = ParseRecipients(cfg.To)
		if err != nil {
			return err
		}
	}
	if len(recipients) == 0 {
		return errors.New("没有可用的收件人邮箱")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	tlsCfg := buildTLSConfig(cfg.Host, opts.TLSConfig)

	dialer := &net.Dialer{Timeout: timeout}
	var (
		conn net.Conn
		err  error
	)
	if cfg.Encryption == EncryptionSSL {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return translateSMTPError(err, cfg)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return translateSMTPError(err, cfg)
	}
	defer func() {
		_ = client.Close()
	}()

	// STARTTLS 模式必须在任何 Auth 之前完成 TLS 升级！
	if cfg.Encryption == EncryptionStartTLS {
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			return errors.New("该 SMTP 服务器不支持 STARTTLS 加密升级，请改用 SSL（465）或确认端口设置")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return translateSMTPError(fmt.Errorf("STARTTLS 握手失败: %w", err), cfg)
		}
	}

	// 仅在填写用户名/密码时执行 AUTH（且在 STARTTLS/SSL 已生效后）。
	if cfg.Username != "" || cfg.Password != "" {
		if ok, _ := client.Extension("AUTH"); ok {
			auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
			if err := client.Auth(auth); err != nil {
				return translateSMTPError(err, cfg)
			}
		} else {
			return errors.New("SMTP 服务器未开启 AUTH 认证支持，请检查端口与加密方式")
		}
	}

	if err := client.Mail(cfg.From); err != nil {
		return translateSMTPError(err, cfg)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return translateSMTPError(err, cfg)
		}
	}

	msgBytes, err := BuildMIMEMessageWithOptions(cfg, recipients, subject, body, attachments, opts)
	if err != nil {
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return translateSMTPError(err, cfg)
	}
	if _, err := wc.Write(msgBytes); err != nil {
		_ = wc.Close()
		return translateSMTPError(err, cfg)
	}
	if err := wc.Close(); err != nil {
		return translateSMTPError(err, cfg)
	}

	_ = client.Quit()
	return nil
}

// BuildMIMEMessage 构建标准 UTF-8 MIME 邮件（multipart/alternative 含纯文本与手机端友好 HTML 色块卡片；有附件时外层包裹 multipart/mixed）。
func BuildMIMEMessage(cfg SMTPConfig, recipients []string, subject, body string, attachments []Attachment) ([]byte, error) {
	return BuildMIMEMessageWithOptions(cfg, recipients, subject, body, attachments, SendOptions{})
}

// BuildMIMEMessageWithOptions 按指定事件主题与触发时间构建 multipart/alternative（纯文本 + HTML 卡片）邮件；
// 若存在非空附件，外层自动包裹 multipart/mixed（兼容 M5 网站保活失败截图附件）。
func BuildMIMEMessageWithOptions(cfg SMTPConfig, recipients []string, subject, body string, attachments []Attachment, opts SendOptions) ([]byte, error) {
	var buf bytes.Buffer

	fromHeader := cfg.From
	if strings.TrimSpace(cfg.FromName) != "" {
		fromHeader = mime.QEncoding.Encode("UTF-8", strings.TrimSpace(cfg.FromName)) + " <" + cfg.From + ">"
	}

	cleanSubj := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(subject))
	triggered := opts.TriggeredAt
	if triggered.IsZero() {
		triggered = time.Now()
	}
	htmlBody := RenderHTMLEmail(opts.Event, cleanSubj, body, triggered)

	fmt.Fprintf(&buf, "From: %s\r\n", fromHeader)
	fmt.Fprintf(&buf, "To: %s\r\n", strings.Join(recipients, ", "))
	fmt.Fprintf(&buf, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", cleanSubj))
	fmt.Fprintf(&buf, "Date: %s\r\n", triggered.Format(time.RFC1123Z))
	buf.WriteString("MIME-Version: 1.0\r\n")

	var validAtts []Attachment
	for _, att := range attachments {
		if len(att.Data) > 0 {
			validAtts = append(validAtts, att)
		}
	}

	altBoundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}

	writeAlternative := func(w *bytes.Buffer, boundary string) {
		fmt.Fprintf(w, "--%s\r\n", boundary)
		w.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		w.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Wrapped(w, []byte(body))
		w.WriteString("\r\n")

		fmt.Fprintf(w, "--%s\r\n", boundary)
		w.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
		w.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Wrapped(w, []byte(htmlBody))
		w.WriteString("\r\n")

		fmt.Fprintf(w, "--%s--\r\n", boundary)
	}

	if len(validAtts) == 0 {
		fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", altBoundary)
		writeAlternative(&buf, altBoundary)
		return buf.Bytes(), nil
	}

	mixedBoundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(&buf, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", mixedBoundary)

	// 内层 multipart/alternative（text/plain 降级 + HTML 卡片）
	fmt.Fprintf(&buf, "--%s\r\n", mixedBoundary)
	fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", altBoundary)
	writeAlternative(&buf, altBoundary)
	buf.WriteString("\r\n")

	// 附件部分
	for _, att := range validAtts {
		filename := filepath.Base(strings.TrimSpace(att.Filename))
		if filename == "" || filename == "." || filename == "/" {
			filename = "attachment.bin"
		}
		ctype := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(att.ContentType))
		if ctype != "" {
			if mt, _, err := mime.ParseMediaType(ctype); err == nil {
				ctype = mt
			} else {
				ctype = ""
			}
		}
		if ctype == "" {
			ctype = mime.TypeByExtension(strings.ToLower(filepath.Ext(filename)))
		}
		if ctype == "" {
			ctype = "application/octet-stream"
		}
		encName := mime.QEncoding.Encode("UTF-8", filename)
		fmt.Fprintf(&buf, "--%s\r\n", mixedBoundary)
		fmt.Fprintf(&buf, "Content-Type: %s; name=%q\r\n", ctype, encName)
		buf.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&buf, "Content-Disposition: attachment; filename=%q\r\n\r\n", encName)
		writeBase64Wrapped(&buf, att.Data)
		buf.WriteString("\r\n")
	}

	fmt.Fprintf(&buf, "--%s--\r\n", mixedBoundary)
	return buf.Bytes(), nil
}

type emailTheme struct {
	Color      string
	BadgeLabel string
	EventName  string
}

func resolveEmailTheme(event, subject string) emailTheme {
	ev := strings.ToLower(strings.TrimSpace(event))
	switch ev {
	case "test_mail":
		return emailTheme{Color: "#16a34a", BadgeLabel: "测试正常", EventName: "SMTP 连通性测试"}
	case EventBackupSuccess:
		return emailTheme{Color: "#16a34a", BadgeLabel: "任务成功", EventName: "备份成功通知"}
	case EventTrafficWarning:
		return emailTheme{Color: "#d97706", BadgeLabel: "警告提醒", EventName: "月流量预警 / 防超额保护"}
	case EventCertRenewFailed:
		return emailTheme{Color: "#d97706", BadgeLabel: "警告提醒", EventName: "SSL 证书续签异常"}
	case EventKeepaliveFailed:
		return emailTheme{Color: "#dc2626", BadgeLabel: "紧急告警", EventName: "网站保活失败"}
	case EventBackupFailed:
		return emailTheme{Color: "#dc2626", BadgeLabel: "紧急告警", EventName: "备份失败告警"}
	case EventServiceCrashed:
		return emailTheme{Color: "#dc2626", BadgeLabel: "紧急告警", EventName: "核心服务异常崩溃"}
	case EventLoginBruteforce:
		return emailTheme{Color: "#dc2626", BadgeLabel: "安全告警", EventName: "面板登录爆破锁定"}
	}

	// 未显式传 Event 时根据主题做温和推断，保持调用兼容。
	if strings.Contains(subject, "测试邮件") || strings.Contains(subject, "备份成功") {
		return emailTheme{Color: "#16a34a", BadgeLabel: "状态正常", EventName: "系统通知"}
	}
	if strings.Contains(subject, "流量预警") || strings.Contains(subject, "证书") {
		return emailTheme{Color: "#d97706", BadgeLabel: "警告提醒", EventName: "系统预警"}
	}
	return emailTheme{Color: "#dc2626", BadgeLabel: "重要告警", EventName: "系统告警"}
}

// RenderHTMLEmail 生成手机端友好的响应式 HTML 色块卡片邮件（纯内联 CSS、零外部资源、自动 HTML 转义防 XSS）。
func RenderHTMLEmail(event, subject, body string, triggeredAt time.Time) string {
	theme := resolveEmailTheme(event, subject)
	if triggeredAt.IsZero() {
		triggeredAt = time.Now()
	}
	escapedSubj := html.EscapeString(strings.TrimSpace(subject))
	if escapedSubj == "" {
		escapedSubj = "VPS Hub 系统通知"
	}
	escapedTime := html.EscapeString(triggeredAt.Format("2006-01-02 15:04:05 MST"))
	escapedEvent := html.EscapeString(theme.EventName)
	escapedBadge := html.EscapeString(theme.BadgeLabel)

	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	escapedBody := strings.ReplaceAll(html.EscapeString(strings.TrimSpace(normalized)), "\n", "<br />")

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>%s</title>
</head>
<body style="margin:0;padding:16px 12px;background-color:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',Helvetica,Arial,sans-serif;color:#1f2937;">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="width:100%%;max-width:600px;margin:0 auto;border-collapse:collapse;">
  <tr>
    <td style="background-color:%s;padding:22px 24px;border-radius:12px 12px 0 0;color:#ffffff;">
      <div style="margin-bottom:10px;">
        <span style="display:inline-block;padding:3px 10px;border-radius:999px;background-color:rgba(255,255,255,0.22);font-size:12px;font-weight:600;line-height:1.4;color:#ffffff;letter-spacing:0.4px;">%s</span>
      </div>
      <div style="font-size:18px;font-weight:700;line-height:1.45;color:#ffffff;word-break:break-word;">%s</div>
    </td>
  </tr>
  <tr>
    <td style="background-color:#ffffff;padding:20px 24px;border:1px solid #e5e7eb;border-top:none;border-radius:0 0 12px 12px;">
      <table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="width:100%%;border-collapse:collapse;margin-bottom:14px;font-size:13px;">
        <tr>
          <td style="padding:5px 0;color:#6b7280;width:88px;vertical-align:top;">事件类型</td>
          <td style="padding:5px 0;color:#111827;font-weight:600;word-break:break-word;">%s</td>
        </tr>
        <tr>
          <td style="padding:5px 0;color:#6b7280;width:88px;vertical-align:top;">触发时间</td>
          <td style="padding:5px 0;color:#111827;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12.5px;">%s</td>
        </tr>
      </table>
      <div style="background-color:#f8fafc;border:1px solid #e5e7eb;border-radius:8px;padding:14px 16px;font-size:14px;line-height:1.7;color:#1f2937;word-break:break-word;">%s</div>
      <div style="margin-top:18px;padding-top:12px;border-top:1px solid #f1f5f9;font-size:12px;color:#9ca3af;text-align:center;">VPS Hub</div>
    </td>
  </tr>
</table>
</body>
</html>`,
		escapedSubj,
		theme.Color,
		escapedBadge,
		escapedSubj,
		escapedEvent,
		escapedTime,
		escapedBody,
	)
}

func writeBase64Wrapped(buf *bytes.Buffer, data []byte) {
	encoded := base64.StdEncoding.EncodeToString(data)
	for len(encoded) > 76 {
		buf.WriteString(encoded[:76])
		buf.WriteString("\r\n")
		encoded = encoded[76:]
	}
	if len(encoded) > 0 {
		buf.WriteString(encoded)
		buf.WriteString("\r\n")
	}
}

func randomBoundary() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "vpshub_" + hex.EncodeToString(b[:]), nil
}

func buildTLSConfig(host string, override *tls.Config) *tls.Config {
	if override != nil {
		cloned := override.Clone()
		if cloned.ServerName == "" {
			cloned.ServerName = host
		}
		return cloned
	}
	return &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
}

func translateSMTPError(err error, cfg SMTPConfig) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "535") || strings.Contains(low, "authentication failed") || strings.Contains(low, "auth"):
		return fmt.Errorf("SMTP 身份验证失败：请核对用户名与密码/授权码（QQ/163/Gmail 等需使用 SMTP 授权码而非登录密码）。原始信息：%s", msg)
	case strings.Contains(low, "certificate") || strings.Contains(low, "x509"):
		return fmt.Errorf("SMTP 服务器 TLS 证书校验失败：请确认主机域名与证书匹配。原始信息：%s", msg)
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		return fmt.Errorf("连接 SMTP 服务器 %s:%d 超时：请检查端口与加密方式（SSL 常用 465，STARTTLS 常用 587），并确认云厂商未封禁出站邮件端口", cfg.Host, cfg.Port)
	case strings.Contains(low, "connection refused"):
		return fmt.Errorf("SMTP 服务器 %s:%d 拒绝连接：请核对端口号与加密方式", cfg.Host, cfg.Port)
	case strings.Contains(low, "no such host"):
		return fmt.Errorf("无法解析 SMTP 主机域名 %q：请检查主机地址拼写", cfg.Host)
	default:
		return fmt.Errorf("邮件发送失败：%s", msg)
	}
}
