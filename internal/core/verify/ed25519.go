package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// decodeRawBase64Strict 与 M0 `scripts/ci/ed25519_tool.py` 的 `_decode_b64_strict` 100% 对齐：
// 去除空白字符、拒绝 PEM 头尾包装、执行严格标准 Base64 解码。
func decodeRawBase64Strict(raw []byte, label string) ([]byte, error) {
	var b strings.Builder
	for _, r := range string(raw) {
		switch r {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	if cleaned == "" {
		return nil, fmt.Errorf("%s 内容为空", label)
	}
	if strings.Contains(cleaned, "-----BEGIN") || strings.Contains(cleaned, "-----END") {
		return nil, fmt.Errorf("%s 必须是单行标准 Base64 原始字节，不支持 PEM 包装", label)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%s 不是合法的标准 Base64 字符串: %w", label, err)
	}
	return decoded, nil
}

// ParsePublicKeyBase64 解析单行 Base64 编码的 32 字节原始 Ed25519 公钥。
func ParsePublicKeyBase64(raw []byte) (ed25519.PublicKey, error) {
	pubBytes, err := decodeRawBase64Strict(raw, "Ed25519 公钥")
	if err != nil {
		return nil, err
	}
	if len(pubBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("Ed25519 公钥解码后长度必须为 %d 字节，实际 %d 字节", ed25519.PublicKeySize, len(pubBytes))
	}
	return ed25519.PublicKey(pubBytes), nil
}

// ParseSignatureBase64 解析单行 Base64 编码的 64 字节原始 Ed25519 签名（.sig）。
func ParseSignatureBase64(raw []byte) ([]byte, error) {
	sigBytes, err := decodeRawBase64Strict(raw, "Ed25519 签名")
	if err != nil {
		return nil, err
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("Ed25519 签名解码后长度必须为 %d 字节，实际 %d 字节", ed25519.SignatureSize, len(sigBytes))
	}
	return sigBytes, nil
}

// VerifyBytes 对原始字节内容执行纯 Ed25519（RFC 8032）验签，
// 与 `openssl pkeyutl -verify -rawin` 完全字节级一致。
func VerifyBytes(pub ed25519.PublicKey, payload, sigBytes []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("无效的 Ed25519 公钥长度: %d", len(pub))
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("无效的 Ed25519 签名长度: %d", len(sigBytes))
	}
	if !ed25519.Verify(pub, payload, sigBytes) {
		return errors.New("Ed25519 验签失败：文件可能被篡改或签名与公钥不匹配")
	}
	return nil
}

// VerifyBytesBase64Sig 对原始字节内容与单行 Base64 签名文件执行验签。
func VerifyBytesBase64Sig(pub ed25519.PublicKey, payload, sigB64 []byte) error {
	sigBytes, err := ParseSignatureBase64(sigB64)
	if err != nil {
		return err
	}
	return VerifyBytes(pub, payload, sigBytes)
}

// VerifyFile 校验磁盘上的文件与对应的 .sig 文件。
func VerifyFile(pub ed25519.PublicKey, dataPath, sigPath string) error {
	payload, err := os.ReadFile(dataPath)
	if err != nil {
		return fmt.Errorf("读取待验签文件失败: %w", err)
	}
	sigB64, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("读取签名文件失败: %w", err)
	}
	return VerifyBytesBase64Sig(pub, payload, sigB64)
}

// SHA256File 以流式方式计算文件 SHA-256（低内存占用）。
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("打开文件计算 SHA-256 失败: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("读取文件计算 SHA-256 失败: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifySHA256 校验文件 SHA-256 是否与预期十六进制摘要一致（恒定时间比较）。
func VerifySHA256(path, expectedHex string) error {
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(expected) != 64 {
		return fmt.Errorf("预期 SHA-256 摘要长度异常: %d", len(expected))
	}
	actual, err := SHA256File(path)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("SHA-256 校验失败：预期 %s，实际 %s", expected, actual)
	}
	return nil
}
