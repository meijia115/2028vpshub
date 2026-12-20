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
	Timeout   time.Duration
	TLSConfig *tls.Config
	To        []string // 为空时使用 cfg.To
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

	msgBytes, err := BuildMIMEMessage(cfg, recipients, subject, body, attachments)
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

// BuildMIMEMessage 构建标准 UTF-8 MIME 邮件（有附件时自动封装 multipart/mixed）。
func BuildMIMEMessage(cfg SMTPConfig, recipients []string, subject, body string, attachments []Attachment) ([]byte, error) {
	var buf bytes.Buffer

	fromHeader := cfg.From
	if strings.TrimSpace(cfg.FromName) != "" {
		fromHeader = mime.QEncoding.Encode("UTF-8", strings.TrimSpace(cfg.FromName)) + " <" + cfg.From + ">"
	}

	cleanSubj := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(subject))
	fmt.Fprintf(&buf, "From: %s\r\n", fromHeader)
	fmt.Fprintf(&buf, "To: %s\r\n", strings.Join(recipients, ", "))
	fmt.Fprintf(&buf, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", cleanSubj))
	fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	buf.WriteString("MIME-Version: 1.0\r\n")

	if len(attachments) == 0 {
		buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Wrapped(&buf, []byte(body))
		return buf.Bytes(), nil
	}

	boundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(&buf, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", boundary)

	// 正文部分
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Wrapped(&buf, []byte(body))
	buf.WriteString("\r\n")

	// 附件部分
	for _, att := range attachments {
		if len(att.Data) == 0 {
			continue
		}
		filename := filepath.Base(strings.TrimSpace(att.Filename))
		if filename == "" || filename == "." || filename == "/" {
			filename = "attachment.bin"
		}
		ctype := strings.TrimSpace(att.ContentType)
		if ctype == "" {
			ctype = mime.TypeByExtension(strings.ToLower(filepath.Ext(filename)))
		}
		if ctype == "" {
			ctype = "application/octet-stream"
		}
		encName := mime.QEncoding.Encode("UTF-8", filename)
		fmt.Fprintf(&buf, "--%s\r\n", boundary)
		fmt.Fprintf(&buf, "Content-Type: %s; name=%q\r\n", ctype, encName)
		buf.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&buf, "Content-Disposition: attachment; filename=%q\r\n\r\n", encName)
		writeBase64Wrapped(&buf, att.Data)
		buf.WriteString("\r\n")
	}

	fmt.Fprintf(&buf, "--%s--\r\n", boundary)
	return buf.Bytes(), nil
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
