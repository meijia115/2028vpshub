package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

const (
	totpDigits   = 6
	totpPeriod   = 30
	totpIssuer   = "VPS Hub"
	recoveryNum  = 8
	recoveryAlph = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// GenerateTOTPSecret 生成 20 字节随机密钥并编码为无填充 Base32（RFC 6238 标准）。
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// BuildOTPAuthURI 生成兼容 Google/Microsoft Authenticator/Authy 的 otpauth URI。
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", totpDigits))
	q.Set("period", fmt.Sprintf("%d", totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// ComputeTOTPCode 计算指定时间戳对应的 6 位 TOTP 动态码（RFC 6238）。
func ComputeTOTPCode(secret string, at time.Time) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / totpPeriod)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyTOTPCode 允许前后各 1 个时间窗口（±30s）容差，防止 VPS 与手机轻微时钟偏移。
func VerifyTOTPCode(secret, code string, now time.Time) bool {
	ok, _ := VerifyTOTPCodeWithStep(secret, code, now)
	return ok
}

// VerifyTOTPCodeWithStep 校验动态码并返回命中的 TOTP 时间步长，便于防重放。
func VerifyTOTPCodeWithStep(secret, code string, now time.Time) (bool, int64) {
	c := strings.TrimSpace(code)
	if len(c) != totpDigits {
		return false, 0
	}
	baseStep := now.Unix() / totpPeriod
	for _, skew := range []int{-1, 0, 1} {
		expected, err := ComputeTOTPCode(secret, now.Add(time.Duration(skew*totpPeriod)*time.Second))
		if err != nil {
			return false, 0
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(c)) == 1 {
			return true, baseStep + int64(skew)
		}
	}
	return false, 0
}

// GenerateRecoveryCodes 生成一次性应急恢复码（明文返回用户保存一次，数据库只存 SHA-256 哈希）。
func GenerateRecoveryCodes(n int) (plain []string, hashes []string, err error) {
	if n <= 0 {
		n = recoveryNum
	}
	plain = make([]string, 0, n)
	hashes = make([]string, 0, n)
	for i := 0; i < n; i++ {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		var b strings.Builder
		for _, by := range raw {
			b.WriteByte(recoveryAlph[int(by)%len(recoveryAlph)])
		}
		s := b.String()
		formatted := s[:5] + "-" + s[5:]
		plain = append(plain, formatted)
		hashes = append(hashes, store.HashToken(store.NormalizeRecoveryCode(formatted)))
	}
	return plain, hashes, nil
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	_, _, enabled, err := s.store.GetTOTPSecrets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取 2FA 状态失败")
		return
	}
	if enabled {
		writeError(w, http.StatusBadRequest, "当前已启用 2FA，如需更换密钥请先验证并关闭当前 2FA")
		return
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 2FA 密钥失败")
		return
	}
	if err := s.store.SetTOTPPendingSecret(r.Context(), secret); err != nil {
		writeError(w, http.StatusInternalServerError, "保存待验证 2FA 密钥失败")
		return
	}
	uri := BuildOTPAuthURI(totpIssuer, sess.Username, secret)
	qrDataURL, err := GenerateQRDataURL(uri, 240)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 2FA 二维码失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "totp_setup_started", "已生成待验证的 TOTP 密钥（验证通过前尚未生效）")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"secret":      secret,
		"otpauth_uri": uri,
		"qr_data_url": qrDataURL,
		"active":      false,
	})
}

func (s *Server) handleTOTPVerifyEnable(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	clientIP := extractClientIP(r)
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取面板配置失败")
		return
	}
	if lock, lerr := s.store.GetLockout(r.Context(), clientIP); lerr == nil && lock.Locked {
		writeError(w, http.StatusTooManyRequests, "尝试过于频繁，请稍后再试")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	_, pending, enabled, err := s.store.GetTOTPSecrets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取待验证密钥失败")
		return
	}
	if enabled {
		writeError(w, http.StatusBadRequest, "当前已启用 2FA，请先验证关闭后再重新绑定")
		return
	}
	if pending == "" {
		writeError(w, http.StatusBadRequest, "请先生成 2FA 密钥，再输入动态码完成验证")
		return
	}
	if !VerifyTOTPCode(pending, req.Code, time.Now()) {
		_, _ = s.store.RecordLoginFailure(r.Context(), clientIP, settings.MaxLoginFailures, settings.LockoutMinutes)
		writeError(w, http.StatusBadRequest, "动态码校验失败，2FA 尚未启用，请确认手机时间准确后重试")
		return
	}
	_ = s.store.ResetLoginFailures(r.Context(), clientIP)
	plainCodes, hashedCodes, err := GenerateRecoveryCodes(recoveryNum)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成一次性应急恢复码失败")
		return
	}
	if err := s.store.EnableTOTP(r.Context(), pending, hashedCodes); err != nil {
		writeError(w, http.StatusInternalServerError, "启用 2FA 失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "totp_enabled", "已验证动态码并正式启用 TOTP 2FA")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"totp_enabled":   true,
		"recovery_codes": plainCodes,
		"message":        "2FA 已正式启用，请立即妥善保存以上一次性应急恢复码（仅显示本次）",
	})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	clientIP := extractClientIP(r)
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取面板配置失败")
		return
	}
	if lock, lerr := s.store.GetLockout(r.Context(), clientIP); lerr == nil && lock.Locked {
		writeError(w, http.StatusTooManyRequests, "验证失败次数过多，请稍后再试")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
		RecoveryCode    string `json:"recovery_code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	_, hash, err := s.store.GetAdminAuth(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取管理员信息失败")
		return
	}
	if !store.VerifyPassword(req.CurrentPassword, hash) {
		_, _ = s.store.RecordLoginFailure(r.Context(), clientIP, settings.MaxLoginFailures, settings.LockoutMinutes)
		_ = s.audit.Log(r.Context(), sess.Username, clientIP, "security", "totp_disable_failed", "关闭 2FA 时当前密码校验失败")
		writeError(w, http.StatusUnauthorized, "当前管理员密码不正确")
		return
	}
	active, _, enabled, err := s.store.GetTOTPSecrets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取 2FA 状态失败")
		return
	}
	if enabled {
		ok := false
		if strings.TrimSpace(req.Code) != "" {
			ok = VerifyTOTPCode(active, req.Code, time.Now())
		} else if strings.TrimSpace(req.RecoveryCode) != "" {
			ok, err = s.store.ConsumeRecoveryCode(r.Context(), req.RecoveryCode)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "校验应急恢复码失败")
				return
			}
		}
		if !ok {
			_, _ = s.store.RecordLoginFailure(r.Context(), clientIP, settings.MaxLoginFailures, settings.LockoutMinutes)
			_ = s.audit.Log(r.Context(), sess.Username, clientIP, "security", "totp_disable_failed", "关闭 2FA 时动态码/恢复码校验失败")
			writeError(w, http.StatusUnauthorized, "关闭 2FA 需要提供正确的动态码或应急恢复码")
			return
		}
	}
	_ = s.store.ResetLoginFailures(r.Context(), clientIP)
	if err := s.store.DisableTOTP(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "关闭 2FA 失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "totp_disabled", "已关闭 TOTP 2FA")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": false})
}
