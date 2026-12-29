package backup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	pasvRe = regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)`)
	epsvRe = regexp.MustCompile(`\(\|\|\|(\d+)\|\)`)
)

type ftpReplyError struct {
	Op   string
	Code int
	Msg  string
}

func (e *ftpReplyError) Error() string {
	return fmt.Sprintf("%s (%d %s)", e.Op, e.Code, e.Msg)
}

func isFTPNotFoundErr(err error) bool {
	var re *ftpReplyError
	return errors.As(err, &re) && re.Code == 550
}

type deadlineConn struct {
	net.Conn
	idle time.Duration
}

func (d *deadlineConn) Read(p []byte) (int, error) {
	if d.idle > 0 {
		_ = d.Conn.SetReadDeadline(time.Now().Add(d.idle))
	}
	return d.Conn.Read(p)
}

func (d *deadlineConn) Write(p []byte) (int, error) {
	if d.idle > 0 {
		_ = d.Conn.SetWriteDeadline(time.Now().Add(d.idle))
	}
	return d.Conn.Write(p)
}

func (c *ftpClient) dataIdleTimeout() time.Duration {
	if c.timeout > 60*time.Second {
		return c.timeout
	}
	return 2 * time.Minute
}

// FTPEntry 描述远端目录中的一个条目。
type FTPEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
}

// ftpClient 是零 CGO 纯 Go FTP / 显式 FTPS / 隐式 FTPS 客户端。
// 关键细节（适配 Alwaysdata Pure-FTPd 防 522）：
// 控制连接与所有 PASV/EPSV 数据连接共享同一份 *tls.Config（内置 LRU ClientSessionCache 且保持相同 ServerName），确保 TLS 会话复用成功。
type ftpClient struct {
	cfg     FTPConfig
	conn    net.Conn
	tp      *textproto.Conn
	tlsCfg  *tls.Config // 控制连接与数据连接严格共享同一份实例，启用 TLS Session Reuse
	useTLS  bool
	timeout time.Duration
}

func dialFTP(ctx context.Context, cfg FTPConfig, timeout time.Duration) (*ftpClient, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	if cfg.Port <= 0 {
		if cfg.Protocol == FTPProtoFTPSImplicit {
			cfg.Port = 990
		} else {
			cfg.Port = 21
		}
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("FTP 主机地址不能为空")
	}

	// 关键：构造单一 tls.Config 并开启会话缓存（LRU 32），控制连接与数据连接共用，防止 Alwaysdata Pure-FTPd 报 522 SSL session reuse required
	sharedTLS := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		ClientSessionCache: tls.NewLRUClientSessionCache(32),
	}

	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 FTP 服务器 %s 失败: %w", addr, err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	c := &ftpClient{
		cfg:     cfg,
		conn:    rawConn,
		tlsCfg:  sharedTLS,
		timeout: timeout,
	}

	if cfg.Protocol == FTPProtoFTPSImplicit {
		tlsConn := tls.Client(rawConn, c.tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("隐式 FTPS TLS 握手失败: %w", err)
		}
		c.conn = tlsConn
		c.useTLS = true
	}

	c.tp = textproto.NewConn(c.conn)
	if _, _, err := c.tp.ReadResponse(220); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("读取 FTP 欢迎响应失败: %w", err)
	}

	// 显式 FTPS：AUTH TLS -> 共享 tlsCfg 升级控制连接
	if cfg.Protocol == FTPProtoFTPS {
		if _, _, err := c.cmd(234, "AUTH TLS"); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("服务端不支持显式 FTPS (AUTH TLS): %w", err)
		}
		tlsConn := tls.Client(c.conn, c.tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("显式 FTPS TLS 握手失败: %w", err)
		}
		c.conn = tlsConn
		c.tp = textproto.NewConn(tlsConn)
		c.useTLS = true
	}

	if err := c.login(); err != nil {
		_ = c.Close()
		return nil, err
	}

	if c.useTLS {
		if _, _, err := c.cmd(200, "PBSZ 0"); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("FTPS PBSZ 0 失败: %w", err)
		}
		if _, _, err := c.cmd(200, "PROT P"); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("FTPS PROT P 失败: %w", err)
		}
	}

	_, _, _ = c.cmd(200, "TYPE I")
	return c, nil
}

func (c *ftpClient) login() error {
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	code, msg, err := c.cmdAny("USER %s", c.cfg.Username)
	if err != nil {
		return fmt.Errorf("发送用户名失败: %w", err)
	}
	if code == 230 {
		return nil
	}
	if code != 331 {
		return fmt.Errorf("FTP 登录失败 (%d): %s", code, msg)
	}
	if _, msg, err := c.cmd(230, "PASS %s", c.cfg.Password); err != nil {
		return fmt.Errorf("FTP 认证失败（请检查用户名或密码）: %s", msg)
	}
	return nil
}

func (c *ftpClient) cmd(expect int, format string, args ...any) (int, string, error) {
	for _, a := range args {
		if s, ok := a.(string); ok && strings.ContainsAny(s, "\r\n\x00") {
			return 0, "", errors.New("FTP 参数包含非法控制字符")
		}
	}
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	id, err := c.tp.Cmd(format, args...)
	if err != nil {
		return 0, "", err
	}
	c.tp.StartResponse(id)
	defer c.tp.EndResponse(id)
	return c.tp.ReadResponse(expect)
}

func (c *ftpClient) cmdAny(format string, args ...any) (int, string, error) {
	for _, a := range args {
		if s, ok := a.(string); ok && strings.ContainsAny(s, "\r\n\x00") {
			return 0, "", errors.New("FTP 参数包含非法控制字符")
		}
	}
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	id, err := c.tp.Cmd(format, args...)
	if err != nil {
		return 0, "", err
	}
	c.tp.StartResponse(id)
	defer c.tp.EndResponse(id)
	return c.tp.ReadResponse(-1)
}

func (c *ftpClient) Close() error {
	if c.tp != nil {
		_, _, _ = c.cmdAny("QUIT")
		_ = c.tp.Close()
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *ftpClient) openDataConn(ctx context.Context) (net.Conn, error) {
	var dataHost string
	var dataPort int

	// 优先尝试 EPSV（现代 IPv4/IPv6 与 NAT 兼容更好）
	if code, msg, err := c.cmdAny("EPSV"); err == nil && code == 229 {
		if m := epsvRe.FindStringSubmatch(msg); len(m) == 2 {
			p, _ := strconv.Atoi(m[1])
			if p > 0 && p <= 65535 {
				dataPort = p
				// 使用控制连接主机，避免 PASV 返回内网地址且保证 TLS ServerName 一致
				dataHost = c.cfg.Host
			}
		}
	}

	if dataPort == 0 {
		code, msg, err := c.cmdAny("PASV")
		if err != nil || code != 227 {
			return nil, fmt.Errorf("进入被动传输模式失败 (%d %s): %v", code, msg, err)
		}
		m := pasvRe.FindStringSubmatch(msg)
		if len(m) != 7 {
			return nil, fmt.Errorf("无法解析 PASV 响应：%s", msg)
		}
		p1, _ := strconv.Atoi(m[5])
		p2, _ := strconv.Atoi(m[6])
		dataPort = p1*256 + p2
		// 始终使用控制连接远端主机名（避免 NAT 内网 IP 并确保 FTPS TLS ServerName 与控制连接一致）
		dataHost = c.cfg.Host
	}

	addr := net.JoinHostPort(dataHost, strconv.Itoa(dataPort))
	dialer := &net.Dialer{Timeout: c.timeout}
	dconn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("建立 FTP 数据连接 %s 失败: %w", addr, err)
	}
	_ = dconn.SetDeadline(time.Now().Add(c.dataIdleTimeout()))
	// 注意：按 RFC 4217 规范，此处先仅建立 TCP 数据连接，待发送 MLSD/LIST/STOR/RETR 并收到 150/125 响应后再执行 TLS 握手。
	return dconn, nil
}

func (c *ftpClient) drainControlAfterDataFail() string {
	if c.conn == nil || c.tp == nil {
		return ""
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	code, msg, err := c.tp.ReadResponse(-1)
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("服务端回复 %d %s", code, msg)
}

func (c *ftpClient) wrapDataTLS(ctx context.Context, raw net.Conn) (net.Conn, error) {
	idle := c.dataIdleTimeout()
	if !c.useTLS {
		return &deadlineConn{Conn: raw, idle: idle}, nil
	}
	// 必须复用同一个 c.tlsCfg（含相同 ServerName 与 ClientSessionCache），防止 Alwaysdata Pure-FTPd 报 522
	_ = raw.SetDeadline(time.Now().Add(c.timeout))
	tlsConn := tls.Client(raw, c.tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		extra := c.drainControlAfterDataFail()
		if extra != "" {
			return nil, fmt.Errorf("FTPS 数据连接 TLS 握手失败（%s）: %w", extra, err)
		}
		return nil, fmt.Errorf("FTPS 数据连接 TLS 握手失败（会话复用异常）: %w", err)
	}
	return &deadlineConn{Conn: tlsConn, idle: idle}, nil
}

func (c *ftpClient) readTransferReply() error {
	_ = c.conn.SetDeadline(time.Now().Add(c.timeout))
	code, msg, err := c.tp.ReadResponse(-1)
	if err != nil {
		return err
	}
	if code == 226 || code == 250 {
		return nil
	}
	return fmt.Errorf("FTP 传输完成响应异常 (%d): %s", code, msg)
}

func (c *ftpClient) MkdirAll(dir string) error {
	clean := NormalizeRemoteDir(dir)
	if clean == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		cur += "/" + p
		code, _, _ := c.cmdAny("CWD %s", cur)
		if code == 250 {
			continue
		}
		code, msg, err := c.cmdAny("MKD %s", cur)
		if err != nil {
			return fmt.Errorf("创建远端目录 %s 失败: %w", cur, err)
		}
		if code != 257 && code != 250 && code != 550 {
			return fmt.Errorf("创建远端目录 %s 失败 (%d): %s", cur, code, msg)
		}
		// 再确认一次可进入
		if ccode, cmsg, cerr := c.cmdAny("CWD %s", cur); cerr != nil || ccode != 250 {
			return fmt.Errorf("无法进入新建目录 %s (%d %s): %v", cur, ccode, cmsg, cerr)
		}
	}
	return nil
}

func (c *ftpClient) List(ctx context.Context, dir string) ([]FTPEntry, error) {
	clean := NormalizeRemoteDir(dir)
	if code, msg, err := c.cmdAny("CWD %s", clean); err != nil || code != 250 {
		return nil, fmt.Errorf("无法进入目录 %s (%d %s): %v", clean, code, msg, err)
	}

	// 优先 MLSD（结构化、精确区分目录与文件），失败再降级 LIST
	if entries, err := c.listMLSD(ctx, clean); err == nil {
		return entries, nil
	}
	return c.listFallback(ctx, clean)
}

func (c *ftpClient) listMLSD(ctx context.Context, baseDir string) ([]FTPEntry, error) {
	rawConn, err := c.openDataConn(ctx)
	if err != nil {
		return nil, err
	}
	code, msg, err := c.cmdAny("MLSD")
	if err != nil || (code != 150 && code != 125) {
		_ = rawConn.Close()
		return nil, fmt.Errorf("MLSD 不可用 (%d %s): %v", code, msg, err)
	}
	dconn, err := c.wrapDataTLS(ctx, rawConn)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(dconn, 4<<20))
	_ = dconn.Close()
	if err := c.readTransferReply(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	return parseMLSD(baseDir, string(raw)), nil
}

func (c *ftpClient) listFallback(ctx context.Context, baseDir string) ([]FTPEntry, error) {
	rawConn, err := c.openDataConn(ctx)
	if err != nil {
		return nil, err
	}
	code, msg, err := c.cmdAny("LIST")
	if err != nil || (code != 150 && code != 125) {
		_ = rawConn.Close()
		return nil, fmt.Errorf("LIST 失败 (%d %s): %v", code, msg, err)
	}
	dconn, err := c.wrapDataTLS(ctx, rawConn)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(dconn, 4<<20))
	_ = dconn.Close()
	if err := c.readTransferReply(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	return parseUNIXList(baseDir, string(raw)), nil
}

func parseMLSD(baseDir, raw string) []FTPEntry {
	var out []FTPEntry
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ' ')
		if idx <= 0 {
			continue
		}
		factsStr := line[:idx]
		name := strings.TrimSpace(line[idx+1:])
		if name == "" || name == "." || name == ".." {
			continue
		}
		var isDir bool
		var size int64
		for _, kv := range strings.Split(factsStr, ";") {
			eq := strings.IndexByte(kv, '=')
			if eq <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(kv[:eq]))
			v := strings.TrimSpace(kv[eq+1:])
			switch k {
			case "type":
				lv := strings.ToLower(v)
				if lv == "dir" || lv == "cdir" || lv == "pdir" {
					if lv == "cdir" || lv == "pdir" {
						name = ""
					}
					isDir = true
				}
			case "size":
				size, _ = strconv.ParseInt(v, 10, 64)
			}
		}
		if name == "" {
			continue
		}
		out = append(out, FTPEntry{
			Name:  name,
			Path:  path.Join(baseDir, name),
			IsDir: isDir,
			Size:  size,
		})
	}
	return out
}

func parseUNIXList(baseDir, raw string) []FTPEntry {
	var out []FTPEntry
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if len(line) < 10 || strings.HasPrefix(line, "total ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		isDir := strings.HasPrefix(fields[0], "d")
		size, _ := strconv.ParseInt(fields[4], 10, 64)
		name := strings.Join(fields[8:], " ")
		if arrow := strings.Index(name, " -> "); arrow > 0 {
			name = name[:arrow]
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "." || name == ".." {
			continue
		}
		out = append(out, FTPEntry{
			Name:  name,
			Path:  path.Join(baseDir, name),
			IsDir: isDir,
			Size:  size,
		})
	}
	return out
}

func (c *ftpClient) Store(ctx context.Context, remotePath string, r io.Reader) error {
	rawConn, err := c.openDataConn(ctx)
	if err != nil {
		return err
	}
	code, msg, err := c.cmdAny("STOR %s", remotePath)
	if err != nil || (code != 150 && code != 125) {
		_ = rawConn.Close()
		return fmt.Errorf("上传 %s 被拒绝 (%d %s): %v", remotePath, code, msg, err)
	}
	dconn, err := c.wrapDataTLS(ctx, rawConn)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dconn, r)
	_ = dconn.Close()
	repErr := c.readTransferReply()
	if copyErr != nil {
		return fmt.Errorf("写入远端数据失败: %w", copyErr)
	}
	return repErr
}

func (c *ftpClient) Retrieve(ctx context.Context, remotePath string, w io.Writer) error {
	rawConn, err := c.openDataConn(ctx)
	if err != nil {
		return err
	}
	code, msg, err := c.cmdAny("RETR %s", remotePath)
	if err != nil {
		_ = rawConn.Close()
		return fmt.Errorf("下载 %s 失败: %w", remotePath, err)
	}
	if code != 150 && code != 125 {
		_ = rawConn.Close()
		return &ftpReplyError{Op: fmt.Sprintf("下载 %s 失败", remotePath), Code: code, Msg: msg}
	}
	dconn, err := c.wrapDataTLS(ctx, rawConn)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(w, dconn)
	_ = dconn.Close()
	repErr := c.readTransferReply()
	if copyErr != nil {
		return copyErr
	}
	return repErr
}

func (c *ftpClient) Rename(fromPath, toPath string) error {
	if _, msg, err := c.cmd(350, "RNFR %s", fromPath); err != nil {
		return fmt.Errorf("RNFR 失败: %s (%v)", msg, err)
	}
	if _, msg, err := c.cmd(250, "RNTO %s", toPath); err != nil {
		return fmt.Errorf("RNTO 失败: %s (%v)", msg, err)
	}
	return nil
}

func (c *ftpClient) Delete(remotePath string) error {
	if _, msg, err := c.cmd(250, "DELE %s", remotePath); err != nil {
		return fmt.Errorf("删除远端文件失败: %s (%v)", msg, err)
	}
	return nil
}

func (c *ftpClient) RetrieveBytes(ctx context.Context, remotePath string, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	rawConn, err := c.openDataConn(ctx)
	if err != nil {
		return nil, err
	}
	code, msg, err := c.cmdAny("RETR %s", remotePath)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("RETR %s 失败: %w", remotePath, err)
	}
	if code != 150 && code != 125 {
		_ = rawConn.Close()
		return nil, &ftpReplyError{Op: fmt.Sprintf("RETR %s", remotePath), Code: code, Msg: msg}
	}
	dconn, err := c.wrapDataTLS(ctx, rawConn)
	if err != nil {
		return nil, err
	}
	_, copyErr := io.Copy(&buf, io.LimitReader(dconn, maxBytes))
	_ = dconn.Close()
	repErr := c.readTransferReply()
	if copyErr != nil {
		return nil, copyErr
	}
	if repErr != nil {
		return nil, repErr
	}
	return buf.Bytes(), nil
}
