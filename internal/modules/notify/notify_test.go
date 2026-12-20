package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

func generateTestTLSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

type smtpRecord struct {
	mu           sync.Mutex
	commands     []string
	authBeforeTL bool
	tlsUsed      bool
	data         string
}

func startMockSMTPServer(t *testing.T, implicitTLS bool, startTLS bool, serverCert tls.Certificate) (host string, port int, rec *smtpRecord) {
	t.Helper()
	rec = &smtpRecord{}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{serverCert}}

	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		isTLS := implicitTLS
		if implicitTLS {
			rec.mu.Lock()
			rec.tlsUsed = true
			rec.mu.Unlock()
		}

		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		writeLine := func(s string) {
			_, _ = rw.WriteString(s + "\r\n")
			_ = rw.Flush()
		}
		writeLine("220 localhost ESMTP Mock")

		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(cmd)

			rec.mu.Lock()
			rec.commands = append(rec.commands, upper)
			rec.mu.Unlock()

			switch {
			case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
				writeLine("250-localhost")
				if startTLS && !isTLS {
					writeLine("250-STARTTLS")
				}
				writeLine("250 AUTH PLAIN")
			case upper == "STARTTLS" && startTLS && !isTLS:
				writeLine("220 2.0.0 Ready to start TLS")
				tconn := tls.Server(conn, tlsCfg)
				if err := tconn.Handshake(); err != nil {
					return
				}
				conn = tconn
				isTLS = true
				rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
				rec.mu.Lock()
				rec.tlsUsed = true
				rec.mu.Unlock()
			case strings.HasPrefix(upper, "AUTH PLAIN"):
				if !isTLS && startTLS {
					rec.mu.Lock()
					rec.authBeforeTL = true
					rec.mu.Unlock()
				}
				writeLine("235 2.7.0 Authentication successful")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				writeLine("250 Ok")
			case strings.HasPrefix(upper, "RCPT TO:"):
				writeLine("250 Ok")
			case upper == "DATA":
				writeLine("354 End data with <CR><LF>.<CR><LF>")
				var body strings.Builder
				for {
					dl, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					if dl == ".\r\n" || dl == ".\n" {
						break
					}
					body.WriteString(dl)
				}
				rec.mu.Lock()
				rec.data = body.String()
				rec.mu.Unlock()
				writeLine("250 Ok: queued")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("502 Command not implemented")
			}
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcpAddr.Port, rec
}

func TestSendMailSTARTTLSOrderAndAttachment(t *testing.T) {
	cert, pool := generateTestTLSCert(t)
	host, port, rec := startMockSMTPServer(t, false, true, cert)

	cfg := SMTPConfig{
		Enabled:    true,
		Host:       host,
		Port:       port,
		Encryption: EncryptionStartTLS,
		Username:   "bot@example.com",
		Password:   "app-pass",
		From:       "bot@example.com",
		FromName:   "VPS Hub 告警",
		To:         "ops@example.com",
	}

	attPayload := []byte("FAKE_PNG_BINARY_DATA_12345")
	err := SendMail(context.Background(), cfg, "测试告警：保活失败", "中文正文测试", []Attachment{
		{Filename: "fail.png", ContentType: "image/png", Data: attPayload},
	}, SendOptions{
		TLSConfig:   &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"},
		Event:       EventKeepaliveFailed,
		TriggeredAt: time.Date(2026, 12, 20, 21, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("SendMail STARTTLS failed: %v", err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !rec.tlsUsed {
		t.Fatalf("expected real TLS handshake to occur")
	}
	if rec.authBeforeTL {
		t.Fatalf("SECURITY VIOLATION: AUTH was sent before STARTTLS!")
	}
	idxTLS, idxAuth := -1, -1
	for i, c := range rec.commands {
		if c == "STARTTLS" && idxTLS == -1 {
			idxTLS = i
		}
		if strings.HasPrefix(c, "AUTH PLAIN") && idxAuth == -1 {
			idxAuth = i
		}
	}
	if idxTLS == -1 || idxAuth == -1 || idxTLS > idxAuth {
		t.Fatalf("expected STARTTLS before AUTH, commands=%v", rec.commands)
	}
	wantB64 := base64.StdEncoding.EncodeToString(attPayload)
	if !strings.Contains(rec.data, "multipart/mixed") || !strings.Contains(rec.data, "multipart/alternative") || !strings.Contains(rec.data, "text/html; charset=UTF-8") || !strings.Contains(rec.data, "text/plain; charset=UTF-8") || !strings.Contains(rec.data, wantB64) {
		t.Fatalf("expected MIME multipart/mixed wrapping multipart/alternative (text+html) with attachment base64 payload")
	}
}

func TestHTMLCardThemesAndXSSEscape(t *testing.T) {
	ts := time.Date(2026, 12, 20, 21, 10, 0, 0, time.UTC)
	cases := []struct {
		event     string
		subject   string
		wantColor string
	}{
		{"test_mail", "[VPS Hub] SMTP 测试邮件", "#16a34a"},
		{EventBackupSuccess, "[VPS Hub] 备份成功", "#16a34a"},
		{EventTrafficWarning, "[VPS Hub 流量预警] 80%", "#d97706"},
		{EventCertRenewFailed, "[VPS Hub] SSL 证书续签异常", "#d97706"},
		{EventKeepaliveFailed, "[VPS Hub] 网站保活失败", "#dc2626"},
		{EventBackupFailed, "[VPS Hub] 备份失败", "#dc2626"},
		{EventServiceCrashed, "[VPS Hub] 服务崩溃", "#dc2626"},
		{EventLoginBruteforce, "[VPS Hub] 登录爆破锁定", "#dc2626"},
	}

	for _, tc := range cases {
		htmlOut := RenderHTMLEmail(tc.event, tc.subject, "第一行 <script>alert(1)</script>\n第二行 & OK", ts)
		if !strings.Contains(htmlOut, tc.wantColor) {
			t.Errorf("event %s expected color %s", tc.event, tc.wantColor)
		}
		if !strings.Contains(htmlOut, "max-width:600px") || !strings.Contains(htmlOut, "VPS Hub") {
			t.Errorf("event %s missing responsive layout or footer", tc.event)
		}
		if strings.Contains(htmlOut, "<script>") {
			t.Errorf("event %s failed XSS escape!", tc.event)
		}
		if !strings.Contains(htmlOut, "&lt;script&gt;alert(1)&lt;/script&gt;<br />第二行 &amp; OK") {
			t.Errorf("event %s expected escaped HTML and <br /> newline", tc.event)
		}
	}

	// 无附件时应为纯 multipart/alternative（含 text/plain + text/html）
	msg, err := BuildMIMEMessageWithOptions(SMTPConfig{
		From: "bot@example.com",
		To:   "ops@example.com",
	}, []string{"ops@example.com"}, "流量预警", "正文", nil, SendOptions{
		Event:       EventTrafficWarning,
		TriggeredAt: ts,
	})
	if err != nil {
		t.Fatalf("BuildMIMEMessageWithOptions failed: %v", err)
	}
	raw := string(msg)
	if !strings.Contains(raw, "Content-Type: multipart/alternative;") || strings.Contains(raw, "multipart/mixed") {
		t.Fatalf("expected multipart/alternative without multipart/mixed when no attachments")
	}
	if !strings.Contains(raw, "text/plain; charset=UTF-8") || !strings.Contains(raw, "text/html; charset=UTF-8") {
		t.Fatalf("expected both text/plain and text/html parts")
	}
}

func TestSendMailImplicitSSL(t *testing.T) {
	cert, pool := generateTestTLSCert(t)
	host, port, rec := startMockSMTPServer(t, true, false, cert)

	cfg := SMTPConfig{
		Enabled:    true,
		Host:       host,
		Port:       port,
		Encryption: EncryptionSSL,
		Username:   "bot@example.com",
		Password:   "app-pass",
		From:       "bot@example.com",
		To:         "ops@example.com",
	}
	err := SendMail(context.Background(), cfg, "SSL 测试", "hello", nil, SendOptions{
		TLSConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("SendMail SSL failed: %v", err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !rec.tlsUsed {
		t.Fatalf("expected implicit TLS handshake")
	}
}

func TestNotifyServiceMaskingAndEventToggles(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "notify.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var sentCount int
	svc := NewService(st, audit.New(st))
	svc.Sender = func(ctx context.Context, cfg SMTPConfig, subject, body string, attachments []Attachment, opts SendOptions) error {
		sentCount++
		return nil
	}

	// 验证默认事件开关：backup_success 默认关，其余 6 类默认开
	snap, err := svc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.EventMeta) != 7 {
		t.Fatalf("expected 7 events, got %d", len(snap.EventMeta))
	}
	if snap.Events[EventBackupSuccess] {
		t.Fatalf("expected backup_success default false")
	}
	if !snap.Events[EventBackupFailed] || !snap.Events[EventLoginBruteforce] {
		t.Fatalf("expected backup_failed & login_bruteforce default true")
	}

	// 保存配置并验证密码脱敏与留空保留
	snap, err = svc.SaveConfig(ctx, UpdateConfigRequest{
		Enabled:    true,
		Host:       "smtp.example.com",
		Port:       465,
		Encryption: EncryptionSSL,
		Username:   "u@example.com",
		Password:   "super-secret",
		From:       "u@example.com",
		To:         "admin@example.com",
		Events:     snap.Events,
	})
	if err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if !snap.SMTP.HasPassword {
		t.Fatalf("expected has_password=true")
	}

	// 密码留空再保存，密码应保留
	_, err = svc.SaveConfig(ctx, UpdateConfigRequest{
		Enabled:    true,
		Host:       "smtp.example.com",
		Port:       465,
		Encryption: EncryptionSSL,
		Username:   "u@example.com",
		Password:   "",
		From:       "u@example.com",
		To:         "admin@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded, _, _ := svc.LoadConfig(ctx)
	if loaded.Password != "super-secret" {
		t.Fatalf("expected password preserved, got %q", loaded.Password)
	}

	// backup_success 默认关闭 -> 跳过发送
	if err := svc.SendAlert(ctx, EventBackupSuccess, "ok", "body"); err != nil {
		t.Fatal(err)
	}
	if sentCount != 0 {
		t.Fatalf("expected skipped alert for backup_success")
	}
	// traffic_warning 默认开启 -> 发送
	if err := svc.SendAlert(ctx, EventTrafficWarning, "warn", "body"); err != nil {
		t.Fatal(err)
	}
	if sentCount != 1 {
		t.Fatalf("expected 1 sent alert, got %d", sentCount)
	}
	// 清空密码
	snap, err = svc.SaveConfig(ctx, UpdateConfigRequest{
		Enabled:       true,
		Host:          "smtp.example.com",
		Port:          465,
		Encryption:    EncryptionSSL,
		Username:      "u@example.com",
		ClearPassword: true,
		From:          "u@example.com",
		To:            "admin@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap.SMTP.HasPassword {
		t.Fatalf("expected password cleared")
	}
}
