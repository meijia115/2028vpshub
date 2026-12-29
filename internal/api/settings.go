package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取面板设置失败")
		return
	}
	remainCodes, _ := s.store.CountRemainingRecoveryCodes(r.Context())
	canDisableIP := settings.BoundDomain != "" && settings.DomainLoginVerified
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                       true,
		"settings":                 settings,
		"recovery_codes_remaining": remainCodes,
		"can_disable_ip_access":    canDisableIP,
	})
}

func (s *Server) handleUpdateCredentials(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	clientIP := extractClientIP(r)
	settings, _ := s.store.LoadSettings(r.Context())
	if lock, lerr := s.store.GetLockout(r.Context(), clientIP); lerr == nil && lock.Locked {
		writeError(w, http.StatusTooManyRequests, "密码校验失败次数过多，请稍后再试")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	curUser, curHash, err := s.store.GetAdminAuth(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取管理员信息失败")
		return
	}
	if !store.VerifyPassword(req.CurrentPassword, curHash) {
		_, _ = s.store.RecordLoginFailure(r.Context(), clientIP, settings.MaxLoginFailures, settings.LockoutMinutes)
		_ = s.audit.Log(r.Context(), sess.Username, clientIP, "security", "credentials_update_failed", "修改账号密码时当前密码校验失败")
		writeError(w, http.StatusUnauthorized, "当前密码不正确")
		return
	}
	_ = s.store.ResetLoginFailures(r.Context(), clientIP)

	nextUser := ""
	if strings.TrimSpace(req.NewUsername) != "" {
		u, err := config.ValidateUsername(req.NewUsername)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		nextUser = u
	}
	nextHash := ""
	if req.NewPassword != "" {
		if err := config.ValidatePassword(req.NewPassword); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h, err := store.HashPassword(req.NewPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "加密新密码失败")
			return
		}
		nextHash = h
	}
	if nextUser == "" && nextHash == "" {
		writeError(w, http.StatusBadRequest, "请填写需要修改的新用户名或新密码")
		return
	}
	if err := s.store.UpdateAdminCredentials(r.Context(), nextUser, nextHash); err != nil {
		writeError(w, http.StatusInternalServerError, "保存新账号密码失败")
		return
	}
	if nextHash != "" {
		// 修改密码后清空所有旧会话，强制重新登录
		_ = s.store.DeleteAllSessions(r.Context())
		if curSettings, sErr := s.store.LoadSettings(r.Context()); sErr == nil {
			s.clearSessionCookie(w, r, curSettings.EntryPath)
		} else {
			s.clearSessionCookie(w, r, "")
		}
	}
	displayUser := curUser
	if nextUser != "" {
		displayUser = nextUser
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "settings", "credentials_updated",
		fmt.Sprintf("已更新管理员账密（username=%s, password_changed=%v）", displayUser, nextHash != ""))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"username":         displayUser,
		"relogin_required": nextHash != "",
	})
}

func (s *Server) handlePreviewEndpoint(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port      int    `json:"port"`
		EntryPath string `json:"entry_path"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	cur, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取当前配置失败")
		return
	}
	targetPort := cur.Port
	if req.Port != 0 {
		if err := config.ValidatePort(req.Port); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Port != cur.Port {
			if err := s.portChecker("0.0.0.0", req.Port); err != nil {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
		}
		targetPort = req.Port
	}
	targetPath := cur.EntryPath
	if strings.TrimSpace(req.EntryPath) != "" {
		np, err := config.NormalizeEntryPath(req.EntryPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		targetPath = np
	}
	host := extractRequestHost(r)
	if host == "" {
		host = "<服务器IP>"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"port":               targetPort,
		"entry_path":         targetPath,
		"port_available":     true,
		"preview_url":        fmt.Sprintf("https://%s:%d%s", host, targetPort, targetPath),
		"countdown_seconds":  5,
		"restart_required":   targetPort != cur.Port,
		"firewall_sync_need": targetPort != cur.Port,
	})
}

func (s *Server) handleUpdateEndpoint(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		Port      int    `json:"port"`
		EntryPath string `json:"entry_path"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	cur, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取当前配置失败")
		return
	}
	updates := map[string]string{}
	targetPort := cur.Port
	if req.Port != 0 && req.Port != cur.Port {
		if err := config.ValidatePort(req.Port); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.portChecker("0.0.0.0", req.Port); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		updates[config.SettingPort] = strconv.Itoa(req.Port)
		targetPort = req.Port
	}
	targetPath := cur.EntryPath
	if strings.TrimSpace(req.EntryPath) != "" {
		np, err := config.NormalizeEntryPath(req.EntryPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if np != cur.EntryPath {
			updates[config.SettingEntryPath] = np
			targetPath = np
		}
	}
	if len(updates) == 0 {
		writeError(w, http.StatusBadRequest, "端口和入口路径均未发生变化")
		return
	}
	firewallSynced := false
	firewallNotice := ""
	if req.Port != 0 && req.Port != cur.Port && s.firewallPortSync != nil {
		synced, notice, err := s.firewallPortSync(r.Context(), req.Port)
		if err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("联动防火墙放行新端口 %d 失败，已取消修改：%v", req.Port, err))
			return
		}
		firewallSynced = synced
		firewallNotice = notice
	}
	if err := s.store.SetSettings(r.Context(), updates); err != nil {
		writeError(w, http.StatusInternalServerError, "保存新入口配置失败")
		return
	}
	host := extractRequestHost(r)
	if host == "" {
		host = "<服务器IP>"
	}
	newURL := fmt.Sprintf("https://%s:%d%s", host, targetPort, targetPath)
	detail := fmt.Sprintf("面板入口已变更为 port=%d, path=%s", targetPort, targetPath)
	if firewallSynced {
		detail += "（已联动 nftables 放行新端口）"
	} else if firewallNotice != "" {
		detail += "（" + firewallNotice + "）"
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "settings", "endpoint_updated", detail)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"port":              targetPort,
		"entry_path":        targetPath,
		"new_url":           newURL,
		"countdown_seconds": 5,
		"restart_required":  targetPort != cur.Port,
		"firewall_synced":   firewallSynced,
		"firewall_notice":   firewallNotice,
	})
}

func (s *Server) handleUpdateSource(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		PreferredSource string `json:"preferred_source"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	src, err := config.ValidatePreferredSource(req.PreferredSource)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetSetting(r.Context(), config.SettingPreferredSource, src); err != nil {
		writeError(w, http.StatusInternalServerError, "保存首选下载源失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "settings", "source_updated", "默认首选下载源已切换为 "+src)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "preferred_source": src})
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	domain, err := config.ValidateDomain(req.Domain)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetBoundDomain(r.Context(), domain); err != nil {
		writeError(w, http.StatusInternalServerError, "保存绑定域名失败")
		return
	}
	detail := "已解除面板绑定域名，并重新开放 IP 入口"
	if domain != "" {
		detail = fmt.Sprintf("面板绑定域名已设为 %s（需通过该域名成功登录一次后才解锁关闭原 IP 端口开关）", domain)
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "settings", "domain_updated", detail)
	settings, _ := s.store.LoadSettings(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"bound_domain":          settings.BoundDomain,
		"domain_login_verified": settings.DomainLoginVerified,
		"disable_ip_access":     settings.DisableIPAccess,
	})
}

func (s *Server) handleUpdateIPAccess(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		DisableIPAccess bool `json:"disable_ip_access"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	settings, err := s.store.LoadSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取当前配置失败")
		return
	}
	if req.DisableIPAccess {
		if settings.BoundDomain == "" {
			writeError(w, http.StatusBadRequest, "请先绑定面板自有域名，再关闭原 IP+自签端口访问")
			return
		}
		if !settings.DomainLoginVerified {
			writeError(w, http.StatusForbidden,
				fmt.Sprintf("为防止把自己锁在门外，必须先通过新域名 %s 成功登录一次面板后，才允许关闭原 IP+自签端口访问", settings.BoundDomain))
			return
		}
	}
	val := "false"
	if req.DisableIPAccess {
		val = "true"
	}
	if err := s.store.SetSetting(r.Context(), config.SettingDisableIPAccess, val); err != nil {
		writeError(w, http.StatusInternalServerError, "更新 IP 访问开关失败")
		return
	}
	msg := "已恢复允许通过原 IP+自签端口访问"
	if req.DisableIPAccess {
		msg = "已关闭原 IP+自签端口公网访问（仅保留域名 " + settings.BoundDomain + " 与本机反代）"
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "settings", "ip_access_updated", msg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "disable_ip_access": req.DisableIPAccess, "message": msg})
}

func (s *Server) handleUpdateSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	sess := currentSession(r)
	var req struct {
		SessionIdleMinutes int `json:"session_idle_minutes"`
		MaxLoginFailures   int `json:"max_login_failures"`
		LockoutMinutes     int `json:"lockout_minutes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	updates := map[string]string{}
	if req.SessionIdleMinutes != 0 {
		if req.SessionIdleMinutes < 5 || req.SessionIdleMinutes > 1440 {
			writeError(w, http.StatusBadRequest, "自动退出时长必须在 5–1440 分钟之间")
			return
		}
		updates[config.SettingSessionIdleMinutes] = strconv.Itoa(req.SessionIdleMinutes)
	}
	if req.MaxLoginFailures != 0 {
		if req.MaxLoginFailures < 3 || req.MaxLoginFailures > 20 {
			writeError(w, http.StatusBadRequest, "允许连续错误次数必须在 3–20 次之间")
			return
		}
		updates[config.SettingMaxLoginFailures] = strconv.Itoa(req.MaxLoginFailures)
	}
	if req.LockoutMinutes != 0 {
		if req.LockoutMinutes < 1 || req.LockoutMinutes > 1440 {
			writeError(w, http.StatusBadRequest, "临时锁定时长必须在 1–1440 分钟之间")
			return
		}
		updates[config.SettingLockoutMinutes] = strconv.Itoa(req.LockoutMinutes)
	}
	if len(updates) == 0 {
		writeError(w, http.StatusBadRequest, "没有可更新的安全策略参数")
		return
	}
	if err := s.store.SetSettings(r.Context(), updates); err != nil {
		writeError(w, http.StatusInternalServerError, "保存安全策略失败")
		return
	}
	_ = s.audit.Log(r.Context(), sess.Username, extractClientIP(r), "security", "policy_updated", "已更新会话超时与防爆破锁定策略")
	settings, _ := s.store.LoadSettings(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": settings})
}

func (s *Server) handleSearchAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	res, err := s.audit.Search(r.Context(), audit.Query{
		From:    q.Get("from"),
		To:      q.Get("to"),
		Module:  q.Get("module"),
		Actor:   q.Get("actor"),
		Keyword: q.Get("q"),
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询审计日志失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"total": res.Total,
		"items": res.Items,
	})
}
