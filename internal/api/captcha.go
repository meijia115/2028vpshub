package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/config"
)

const (
	turnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	recaptchaVerifyURL = "https://www.google.com/recaptcha/api/siteverify"
)

// HTTPCaptchaVerifier 通过官方 siteverify 接口校验 Turnstile / reCAPTCHA 令牌。
type HTTPCaptchaVerifier struct {
	Client       *http.Client
	TurnstileURL string
	ReCAPTCHAURL string
}

func (v *HTTPCaptchaVerifier) Verify(ctx context.Context, provider, secret, token, remoteIP string) error {
	p, err := config.ValidateCaptchaProvider(provider)
	if err != nil {
		return err
	}
	if p == config.CaptchaNone {
		return errors.New("未选择人机验证服务商")
	}
	if strings.TrimSpace(secret) == "" {
		return errors.New("缺少 Secret Key")
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("缺少人机验证 Token")
	}

	endpoint := v.TurnstileURL
	if p == config.CaptchaTurnstile && endpoint == "" {
		endpoint = turnstileVerifyURL
	}
	if p == config.CaptchaReCAPTCHA {
		endpoint = v.ReCAPTCHAURL
		if endpoint == "" {
			endpoint = recaptchaVerifyURL
		}
	}

	form := url.Values{}
	form.Set("secret", secret)
	form.Set("response", token)
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := v.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("连接人机验证服务失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("人机验证接口返回异常状态码: HTTP %d", resp.StatusCode)
	}

	var result struct {
		Success    bool     `json:"success"`
		ErrorCodes []string `json:"error-codes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("解析人机验证响应失败: %w", err)
	}
	if !result.Success {
		return fmt.Errorf("验证未通过（%s）", strings.Join(result.ErrorCodes, ", "))
	}
	return nil
}

func (s *Server) handleSaveCaptchaConfig(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		Provider  string `json:"provider"`
		SiteKey   string `json:"site_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	provider, err := config.ValidateCaptchaProvider(req.Provider)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if provider != config.CaptchaNone && (strings.TrimSpace(req.SiteKey) == "" || strings.TrimSpace(req.SecretKey) == "") {
		writeError(w, http.StatusBadRequest, "Site Key 和 Secret Key 均不能为空")
		return
	}
	if err := s.store.SaveCaptchaConfig(r.Context(), provider, req.SiteKey, req.SecretKey); err != nil {
		writeError(w, http.StatusInternalServerError, "保存人机验证配置失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "captcha_config_updated",
		fmt.Sprintf("已更新人机验证配置（provider=%s），需重新测试通过后方可启用", provider))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"tested":  false,
		"enabled": false,
		"message": "配置已保存；为防止误锁自己，请先在当前页完成一次测试验证后再开启开关",
	})
}

func (s *Server) handleTestCaptcha(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取人机验证配置失败")
		return
	}
	secret, err := s.store.GetCaptchaSecret(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取密钥失败")
		return
	}
	if settings.CaptchaProvider == config.CaptchaNone || settings.CaptchaSiteKey == "" || secret == "" {
		writeError(w, http.StatusBadRequest, "请先保存有效的人机验证服务商与密钥")
		return
	}
	if err := s.captchaVerifier.Verify(r.Context(), settings.CaptchaProvider, secret, req.Token, extractClientIP(r)); err != nil {
		_ = s.store.SetSetting(r.Context(), config.SettingCaptchaTested, "false")
		_ = s.store.SetSetting(r.Context(), config.SettingCaptchaEnabled, "false")
		_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "captcha_test_failed", err.Error())
		writeError(w, http.StatusBadRequest, "人机验证测试失败，仍禁止启用: "+err.Error())
		return
	}
	if err := s.store.SetSetting(r.Context(), config.SettingCaptchaTested, "true"); err != nil {
		writeError(w, http.StatusInternalServerError, "保存测试结果失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "captcha_test_passed",
		fmt.Sprintf("人机验证（%s）测试通过，已解锁启用开关", settings.CaptchaProvider))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"tested":  true,
		"message": "测试验证通过！现在可以安全启用人机验证了",
	})
}

func (s *Server) handleToggleCaptcha(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	if !req.Enabled {
		if err := s.store.DisableCaptcha(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, "关闭人机验证失败")
			return
		}
		_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "captcha_disabled", "已关闭人机验证")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": false})
		return
	}
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取人机验证配置失败")
		return
	}
	if settings.CaptchaProvider == config.CaptchaNone || settings.CaptchaSiteKey == "" || !settings.CaptchaHasSecret {
		writeError(w, http.StatusBadRequest, "尚未配置完整的人机验证服务商与密钥，禁止启用")
		return
	}
	if !settings.CaptchaTested {
		writeError(w, http.StatusBadRequest, "必须先通过一次“先测后启”测试验证，才能正式启用人机验证")
		return
	}
	if err := s.store.SetSetting(r.Context(), config.SettingCaptchaEnabled, "true"); err != nil {
		writeError(w, http.StatusInternalServerError, "启用人机验证失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "captcha_enabled", "已启用人机验证（"+settings.CaptchaProvider+"）")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true})
}
