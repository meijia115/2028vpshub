package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

type loginRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	TOTPCode     string `json:"totp_code"`
	RecoveryCode string `json:"recovery_code"`
	CaptchaToken string `json:"captcha_token"`
}

func extractSessionToken(r *http.Request) (token string, viaCookie bool) {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			return strings.TrimSpace(auth[7:]), false
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	return "", false
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings, err := s.store.LoadSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "读取面板配置失败")
			return
		}
		token, viaCookie := extractSessionToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		if viaCookie && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete) {
			if !verifySameOriginCSRF(r) {
				writeError(w, http.StatusForbidden, "CSRF 安全校验未通过，请刷新页面后重试")
				return
			}
		}
		sess, err := s.store.GetAndTouchSession(r.Context(), token, settings.SessionIdleMinutes)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				s.clearSessionCookie(w, r, settings.EntryPath)
				writeError(w, http.StatusUnauthorized, "登录已过期或因长时间无操作自动退出")
				return
			}
			writeError(w, http.StatusInternalServerError, "校验登录会话失败")
			return
		}
		ctx := context.WithValue(r.Context(), sessionContextKey, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func currentSession(r *http.Request) store.Session {
	if v, ok := r.Context().Value(sessionContextKey).(store.Session); ok {
		return v
	}
	return store.Session{}
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取认证状态失败")
		return
	}
	token, _ := extractSessionToken(r)
	authed := false
	username := ""
	if token != "" {
		if sess, err := s.store.GetAndTouchSession(r.Context(), token, settings.SessionIdleMinutes); err == nil {
			authed = true
			username = sess.Username
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"authenticated":    authed,
		"username":         username,
		"totp_required":    settings.TOTPEnabled,
		"captcha_enabled":  settings.CaptchaEnabled,
		"captcha_provider": settings.CaptchaProvider,
		"captcha_site_key": settings.CaptchaSiteKey,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	clientIP := extractClientIP(r)
	reqHost := extractRequestHost(r)

	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取面板配置失败")
		return
	}

	// 1. 防爆破锁定检查
	lock, err := s.store.GetLockout(r.Context(), clientIP)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "检查登录状态失败")
		return
	}
	if lock.Locked {
		remainSec := int(math.Ceil(time.Until(lock.LockedUntil).Seconds()))
		if remainSec < 1 {
			remainSec = 1
		}
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"ok":                  false,
			"error":               fmt.Sprintf("密码连续错误次数过多，已临时锁定，请 %d 秒后重试（或在终端运行 vps_reset 解锁）", remainSec),
			"retry_after_seconds": remainSec,
		})
		return
	}

	// 2. 人机验证（仅当已测试通过且正式启用）
	if settings.CaptchaEnabled {
		secret, err := s.store.GetCaptchaSecret(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "读取人机验证配置失败")
			return
		}
		if err := s.captchaVerifier.Verify(r.Context(), settings.CaptchaProvider, secret, req.CaptchaToken, clientIP); err != nil {
			_ = s.audit.Log(r.Context(), req.Username, clientIP, "auth", "login_captcha_failed", err.Error())
			writeError(w, http.StatusBadRequest, "人机验证未通过: "+err.Error())
			return
		}
	}

	// 3. 用户名 + 强密码校验
	adminUser, adminHash, err := s.store.GetAdminAuth(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取管理员信息失败")
		return
	}
	userMatch := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Username)), []byte(adminUser)) == 1
	pwMatch := store.VerifyPassword(req.Password, adminHash)
	if !userMatch || !pwMatch {
		nextLock, _ := s.store.RecordLoginFailure(r.Context(), clientIP, settings.MaxLoginFailures, settings.LockoutMinutes)
		detail := fmt.Sprintf("用户名或密码错误（当前连续失败 %d/%d 次）", nextLock.FailCount, settings.MaxLoginFailures)
		if nextLock.Locked {
			detail += "，已触发临时锁定"
		}
		_ = s.audit.Log(r.Context(), req.Username, clientIP, "auth", "login_failed", detail)
		if nextLock.Locked {
			if s.onLoginBruteforce != nil {
				go s.onLoginBruteforce(context.Background(), clientIP, req.Username, nextLock.FailCount, settings.LockoutMinutes)
			}
			remainSec := int(math.Ceil(time.Until(nextLock.LockedUntil).Seconds()))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"ok":                  false,
				"error":               fmt.Sprintf("连续失败次数已达上限，已临时锁定 %d 秒", remainSec),
				"retry_after_seconds": remainSec,
			})
			return
		}
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	// 4. TOTP 2FA 或一次性应急恢复码校验
	usedRecovery := false
	if settings.TOTPEnabled {
		secret, _, _, err := s.store.GetTOTPSecrets(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "读取 2FA 状态失败")
			return
		}
		codeOK := false
		var matchedStep int64
		if strings.TrimSpace(req.TOTPCode) != "" {
			ok, step := VerifyTOTPCodeWithStep(secret, req.TOTPCode, time.Now())
			if ok {
				lastStepStr, _, _ := s.store.GetSetting(r.Context(), "auth.totp_last_step")
				if lastStepStr == "" || fmt.Sprintf("%d", step) != lastStepStr {
					var lastStep int64
					_, _ = fmt.Sscanf(lastStepStr, "%d", &lastStep)
					if step > lastStep {
						codeOK = true
						matchedStep = step
					}
				}
			}
		} else if strings.TrimSpace(req.RecoveryCode) != "" {
			ok, err := s.store.ConsumeRecoveryCode(r.Context(), req.RecoveryCode)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "校验应急恢复码失败")
				return
			}
			codeOK = ok
			usedRecovery = ok
		}
		if !codeOK {
			nextLock, _ := s.store.RecordLoginFailure(r.Context(), clientIP, settings.MaxLoginFailures, settings.LockoutMinutes)
			detail := fmt.Sprintf("2FA 动态码或应急恢复码错误（失败 %d/%d 次）", nextLock.FailCount, settings.MaxLoginFailures)
			if nextLock.Locked {
				detail += "，已触发临时锁定"
			}
			_ = s.audit.Log(r.Context(), adminUser, clientIP, "auth", "login_2fa_failed", detail)
			if nextLock.Locked {
				if s.onLoginBruteforce != nil {
					go s.onLoginBruteforce(context.Background(), clientIP, adminUser, nextLock.FailCount, settings.LockoutMinutes)
				}
				remainSec := int(math.Ceil(time.Until(nextLock.LockedUntil).Seconds()))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"ok":                  false,
					"error":               fmt.Sprintf("连续失败次数已达上限，已临时锁定 %d 秒", remainSec),
					"retry_after_seconds": remainSec,
				})
				return
			}
			writeError(w, http.StatusUnauthorized, "请提供正确的 6 位动态码或未使用过的一次性应急恢复码")
			return
		}
		if matchedStep > 0 {
			_ = s.store.SetSetting(r.Context(), "auth.totp_last_step", fmt.Sprintf("%d", matchedStep))
		}
	}

	// 5. 登录成功：清除防爆破计数
	_ = s.store.ResetLoginFailures(r.Context(), clientIP)

	// 6. 判断本次是否通过已绑定的域名反代登录；若是，解锁“关闭原 IP+自签端口公网访问”开关
	viaDomain := isLoopbackPeer(r.RemoteAddr) && settings.BoundDomain != "" && strings.EqualFold(reqHost, settings.BoundDomain)
	if viaDomain && !settings.DomainLoginVerified {
		_ = s.store.MarkDomainLoginVerified(r.Context())
	}

	token, sess, err := s.store.CreateSession(r.Context(), adminUser, clientIP, viaDomain, reqHost, settings.SessionIdleMinutes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建登录会话失败")
		return
	}

	s.setSessionCookie(w, r, settings.EntryPath, token, settings.SessionIdleMinutes)

	action := "login_success"
	detail := "通过 IP 或本机入口登录成功"
	if viaDomain {
		detail = "通过已绑定域名 " + settings.BoundDomain + " 登录成功"
	}
	if usedRecovery {
		action = "login_recovery_code"
		detail += "（使用了一次性应急恢复码）"
	}
	_ = s.audit.Log(r.Context(), adminUser, clientIP, "auth", action, detail)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"token":                 token,
		"username":              adminUser,
		"expires_at":            sess.ExpiresAt.Format(time.RFC3339),
		"login_via_domain":      viaDomain,
		"domain_login_verified": settings.DomainLoginVerified || viaDomain,
		"used_recovery_code":    usedRecovery,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	settings, _ := s.store.LoadSettings(r.Context())
	token, _ := extractSessionToken(r)
	if token != "" {
		if sess, err := s.store.GetAndTouchSession(r.Context(), token, settings.SessionIdleMinutes); err == nil {
			_ = s.store.DeleteSession(r.Context(), token)
			_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "auth", "logout", "用户主动退出登录")
		} else {
			_ = s.store.DeleteSession(r.Context(), token)
		}
	}
	s.clearSessionCookie(w, r, settings.EntryPath)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, entryPath, token string, idleMinutes int) {
	cookiePath := entryPath
	if cookiePath == "" {
		cookiePath = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     cookiePath,
		MaxAge:   idleMinutes * 60,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPSRequest(r),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request, entryPath string) {
	cookiePath := entryPath
	if cookiePath == "" {
		cookiePath = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPSRequest(r),
	})
}
