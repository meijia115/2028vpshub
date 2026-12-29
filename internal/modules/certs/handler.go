package certs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

// Handler 提供模块 4（SSL 证书管理）全部 HTTP API 接口。
type Handler struct {
	Manager  *Manager
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建证书管理 HTTP 处理器。
func NewHandler(mgr *Manager, identity func(r *http.Request) (string, string)) *Handler {
	return &Handler{
		Manager:  mgr,
		Identity: identity,
	}
}

func (h *Handler) id(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", ""
}

// HandleStatus 返回 acme.sh 安装状态、服务商列表、脱敏 DNS 凭证与证书列表。
func (h *Handler) HandleStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Manager.Snapshot(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": snap,
	})
}

// HandleMatchCredential 按域名自动识别并匹配同根域名已保存的 DNS API 凭证（仅脱敏信息）。
func (h *Handler) HandleMatchCredential(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "请提供 domain 查询参数")
		return
	}
	cred, root, err := h.Manager.MatchCredentialForDomain(r.Context(), domain)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"root_domain": root,
		"credential":  cred,
	})
}

// HandleSaveCredential 新增或更新根域名 DNS API 凭证。
func (h *Handler) HandleSaveCredential(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RootDomain string            `json:"root_domain"`
		Provider   string            `json:"provider"`
		Label      string            `json:"label"`
		Secrets    map[string]string `json:"secrets"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	view, err := h.Manager.SaveCredential(r.Context(), body.RootDomain, body.Provider, body.Label, body.Secrets, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"credential": view,
	})
}

// HandleDeleteCredential 删除指定 DNS API 凭证。
func (h *Handler) HandleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "凭证 ID 不合法")
		return
	}
	actor, ip := h.id(r)
	if err := h.Manager.DeleteCredential(r.Context(), id, actor, ip); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "凭证不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// HandleSaveGoogleCA 保存或注册 Google Public CA（Google Trust Services）账户参数（严格脱敏返回）。
func (h *Handler) HandleSaveGoogleCA(w http.ResponseWriter, r *http.Request) {
	var req GoogleCAConfigRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, logText, err := h.Manager.SaveGoogleCAConfig(r.Context(), req)
	if err != nil {
		var issueErr *IssueError
		if errors.As(err, &issueErr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":        false,
				"error":     issueErr.Message,
				"log":       issueErr.Log,
				"google_ca": view,
			})
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"google_ca": view,
		"log":       logText,
	})
}

// HandleIssue 签发并安装新证书。
func (h *Handler) HandleIssue(w http.ResponseWriter, r *http.Request) {
	var req IssueRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	// 放宽单次签发/安装写超时至 5 分钟，并脱离 HTTP 请求取消信号，防止客户端断连或代理重启中途强杀 acme.sh 导致未入库。
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 4*time.Minute)
	defer cancel()

	view, err := h.Manager.Issue(ctx, req)
	if err != nil {
		var issueErr *IssueError
		if errors.As(err, &issueErr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": issueErr.Message,
				"log":   issueErr.Log,
			})
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"certificate": view,
		"log":         view.LastLog,
	})
}

// HandleRenew 手动续签指定证书。
func (h *Handler) HandleRenew(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "证书 ID 不合法")
		return
	}
	actor, ip := h.id(r)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 4*time.Minute)
	defer cancel()

	view, err := h.Manager.Renew(ctx, id, actor, ip)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "证书不存在")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"certificate": view,
	})
}

// HandleLog 查看指定证书最近一次操作日志。
func (h *Handler) HandleLog(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "证书 ID 不合法")
		return
	}
	domain, logText, err := h.Manager.GetCertificateLog(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "证书不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"domain": domain,
		"log":    logText,
	})
}

// HandleDelete 删除未被站点使用的证书记录（可选同时删除磁盘 PEM 文件）。
func (h *Handler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "证书 ID 不合法")
		return
	}
	delFiles := strings.EqualFold(r.URL.Query().Get("delete_files"), "true") || r.URL.Query().Get("delete_files") == "1"
	actor, ip := h.id(r)
	if err := h.Manager.DeleteCertificate(r.Context(), id, delFiles, actor, ip); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "证书不存在")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
