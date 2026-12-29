package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	sealKeyFileName = "secret.key"
	sealPrefixV1    = "enc:v1:"
	sealKeySize     = 32
)

var sensitiveSettingKeys = map[string]bool{
	"auth.totp_secret":         true,
	"auth.totp_pending_secret": true,
	"auth.captcha_secret_key":  true,
	"backup.config_json":       true,
	"notify_smtp_config":       true,
	"drive.aria2.config_json":  true,
	"drive.rclone.config_json": true,
	"drive.webdav.config_json": true,
	"drive.teldrive.config_json": true,
	"keepalive.settings_json":  true,
	"certs.ca.google.eab_kid":  true,
	"certs.ca.google.eab_hmac": true,
}

func isSensitiveSettingKey(key string) bool {
	return sensitiveSettingKeys[strings.TrimSpace(key)]
}

func (s *Store) initSealKey(dir string) error {
	keyPath := filepath.Join(dir, sealKeyFileName)
	if raw, err := os.ReadFile(keyPath); err == nil {
		if len(raw) == sealKeySize {
			_ = os.Chmod(keyPath, 0o600)
			s.sealKey = raw
			return nil
		}
		trimmed := strings.TrimSpace(string(raw))
		if decoded, derr := base64.RawStdEncoding.DecodeString(trimmed); derr == nil && len(decoded) == sealKeySize {
			_ = os.Chmod(keyPath, 0o600)
			s.sealKey = decoded
			return nil
		}
		return fmt.Errorf("面板密钥文件 %s 损坏或长度异常", keyPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("读取面板密钥文件失败: %w", err)
	}

	key := make([]byte, sealKeySize)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("生成面板信封主密钥失败: %w", err)
	}
	encoded := base64.RawStdEncoding.EncodeToString(key) + "\n"
	tmp, err := os.CreateTemp(dir, ".secret.key.*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时密钥文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		return err
	}
	_ = os.Chmod(keyPath, 0o600)
	ok = true
	s.sealKey = key
	return nil
}

// EncryptSecret 使用面板信封密钥（AES-256-GCM）加密敏感字符串。
func (s *Store) EncryptSecret(plain string) (string, error) {
	if plain == "" || len(s.sealKey) != sealKeySize {
		return plain, nil
	}
	if strings.HasPrefix(plain, sealPrefixV1) {
		return plain, nil
	}
	block, err := aes.NewCipher(s.sealKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return sealPrefixV1 + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret 解密由 EncryptSecret 封装的敏感字符串（兼容旧版未加密明文）。
func (s *Store) DecryptSecret(val string) (string, error) {
	if !strings.HasPrefix(val, sealPrefixV1) {
		return val, nil
	}
	if len(s.sealKey) != sealKeySize {
		return "", errors.New("缺少面板信封密钥，无法解密敏感配置")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(val, sealPrefixV1))
	if err != nil {
		return "", fmt.Errorf("密文 Base64 格式错误: %w", err)
	}
	block, err := aes.NewCipher(s.sealKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("密文长度不合法")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("敏感配置解密失败（密钥不匹配或数据已损坏）: %w", err)
	}
	return string(plain), nil
}

func (s *Store) sealSettingValue(key, val string) (string, error) {
	if !isSensitiveSettingKey(key) || val == "" {
		return val, nil
	}
	return s.EncryptSecret(val)
}

func (s *Store) unsealSettingValue(key, val string) (string, error) {
	if !isSensitiveSettingKey(key) || val == "" {
		return val, nil
	}
	return s.DecryptSecret(val)
}
