package proxy

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	// X25519KeyBytes 为 Xray REALITY 使用的 X25519 原始密钥字节长度。
	X25519KeyBytes = 32
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	shortIDRe = regexp.MustCompile(`^[0-9a-fA-F]{0,16}$`)
)

// KeyPair 表示与 `xray x25519` 完全兼容的 Base64URL（无 padding）密钥对。
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateX25519KeyPair 使用纯 Go crypto/ecdh 生成标准 X25519 密钥对。
// 按 RFC 7748 与 Xray-core 规范显式规整私钥标量首尾位，并以 raw Base64URL（43 字符无 =）编码。
func GenerateX25519KeyPair() (KeyPair, error) {
	seed := make([]byte, X25519KeyBytes)
	if _, err := rand.Read(seed); err != nil {
		return KeyPair{}, fmt.Errorf("生成随机私钥失败: %w", err)
	}
	// 与 xray x25519 源码一致的 Curve25519 私钥 clamping
	seed[0] &= 248
	seed[31] &= 127
	seed[31] |= 64

	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return KeyPair{}, fmt.Errorf("构造 X25519 私钥失败: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// DeriveX25519PublicKey 从 raw Base64URL（或带 = 的标准 Base64URL）私钥推导对应公钥。
func DeriveX25519PublicKey(privateKeyB64 string) (string, error) {
	clean := strings.TrimSpace(privateKeyB64)
	if clean == "" {
		return "", errors.New("X25519 私钥不能为空")
	}
	clean = strings.TrimRight(clean, "=")
	raw, err := base64.RawURLEncoding.DecodeString(clean)
	if err != nil {
		return "", fmt.Errorf("X25519 私钥 Base64URL 解码失败: %w", err)
	}
	if len(raw) != X25519KeyBytes {
		return "", fmt.Errorf("X25519 私钥字节长度无效（期望 %d，实际 %d）", X25519KeyBytes, len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("X25519 私钥无效: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// GenerateUUID 生成 RFC 4122 v4 随机 UUID。
func GenerateUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("生成 UUID 失败: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ValidateUUID 校验标准 UUID 字符串格式。
func ValidateUUID(raw string) error {
	s := strings.TrimSpace(raw)
	if !uuidRe.MatchString(s) {
		return fmt.Errorf("UUID 格式不合法：%q", raw)
	}
	return nil
}

// GenerateShortID 生成指定十六进制长度（8–16 且为偶数，默认 12）的随机 ShortID。
func GenerateShortID(hexLen int) (string, error) {
	if hexLen < 8 || hexLen > 16 || hexLen%2 != 0 {
		hexLen = 12
	}
	buf := make([]byte, hexLen/2)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成 ShortID 失败: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// ValidateShortID 校验 ShortID（允许为空或最长 16 位的偶数十六进制字符串）。
func ValidateShortID(raw string, allowEmpty bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("ShortID 不能为空")
	}
	if !shortIDRe.MatchString(s) || len(s)%2 != 0 {
		return fmt.Errorf("ShortID %q 必须是 2–16 位的偶数十六进制字符（0-9, a-f）", raw)
	}
	return nil
}

// ShareLinkInput 定义生成 VLESS + REALITY 分享链接所需的字段。
type ShareLinkInput struct {
	UUID        string
	ServerAddr  string
	Port        int
	Scheme      string // vision | xhttp
	ServerName  string
	Fingerprint string
	PublicKey   string
	ShortID     string
	XHTTPMode   string
	XHTTPPath   string
	SpiderX     string
	Remark      string
}

// BuildVLESSLink 生成兼容主流客户端的标准 `vless://` REALITY 分享链接。
func BuildVLESSLink(in ShareLinkInput) string {
	port := in.Port
	if port <= 0 {
		port = 443
	}
	host := strings.TrimSpace(in.ServerAddr)
	if host == "" {
		host = in.ServerName
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	fp := strings.TrimSpace(in.Fingerprint)
	if fp == "" {
		fp = DefaultFingerprint
	}

	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("security", "reality")
	if in.ServerName != "" {
		q.Set("sni", in.ServerName)
	}
	q.Set("fp", fp)
	if in.PublicKey != "" {
		q.Set("pbk", in.PublicKey)
	}
	if in.ShortID != "" {
		q.Set("sid", in.ShortID)
	}
	if spx := strings.TrimSpace(in.SpiderX); spx != "" {
		q.Set("spx", spx)
	}
	if strings.EqualFold(in.Scheme, SchemeXHTTP) {
		q.Set("type", "xhttp")
		mode := strings.TrimSpace(in.XHTTPMode)
		if mode == "" {
			mode = DefaultXHTTPMode
		}
		q.Set("mode", mode)
		path := strings.TrimSpace(in.XHTTPPath)
		if path == "" {
			path = DefaultXHTTPPath
		}
		q.Set("path", path)
	} else {
		q.Set("type", "tcp")
		q.Set("flow", VisionFlow)
	}

	remark := strings.TrimSpace(in.Remark)
	if remark == "" {
		if strings.EqualFold(in.Scheme, SchemeXHTTP) {
			remark = "VPSHub-REALITY-XHTTP"
		} else {
			remark = "VPSHub-REALITY-Vision"
		}
	}

	u := fmt.Sprintf("vless://%s@%s:%s?%s#%s",
		url.QueryEscape(strings.TrimSpace(in.UUID)),
		host,
		strconv.Itoa(port),
		q.Encode(),
		url.PathEscape(remark),
	)
	return u
}

// GenerateQRDataURL 使用纯 Go go-qrcode 离线生成 PNG 二维码 Data URL。
func GenerateQRDataURL(content string, size int) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", errors.New("二维码内容不能为空")
	}
	if size <= 0 {
		size = 240
	}
	pngBytes, err := qrcode.Encode(content, qrcode.Medium, size)
	if err != nil {
		return "", fmt.Errorf("生成二维码失败: %w", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes), nil
}
