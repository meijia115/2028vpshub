package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

// IdentityFunc 由 API 层注入，返回当前登录用户名与真实客户端 IP。
type IdentityFunc func(r *http.Request) (actor, clientIP string)

// Handler 提供模块 10.1 防火墙管理 HTTP 接口。
type Handler struct {
	Service  *Service
	Audit    *audit.Logger
	Identity IdentityFunc
}

// NewHandler 创建防火墙 HTTP Handler。
func NewHandler(svc *Service, aud *audit.Logger, idFn IdentityFunc) *Handler {
	return &Handler{
		Service:  svc,
		Audit:    aud,
		Identity: idFn,
	}
}

func (h *Handler) actorAndIP(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", r.RemoteAddr
}

// HandleList 返回全部防火墙规则与受保护端口信息。
func (h *Handler) HandleList(w http.ResponseWriter, r *http.Request) {
	rules, pp, err := h.Service.ListRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取防火墙规则失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"nft_available": h.Service.CheckNFTAvailable(),
		"nft_path":      h.Service.NFTPath,
		"protected":     pp,
		"rules":         rules,
	})
}

// HandleAdd 新增防火墙规则（含防锁死校验 + nft -c -f 语法校验）。
func (h *Handler) HandleAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Protocol string `json:"protocol"`
		PortSpec string `json:"port_spec"`
		Action   string `json:"action"`
		Comment  string `json:"comment"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	created, err := h.Service.AddRule(r.Context(), req.Protocol, req.PortSpec, req.Action, req.Comment)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "已锁定") {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	actor, ip := h.actorAndIP(r)
	if h.Audit != nil {
		_ = h.Audit.Log(r.Context(), actor, ip, "firewall", "rule_added",
			fmt.Sprintf("新增防火墙规则：%s %s/%s（%s）", created.Action, created.Protocol, created.PortSpec, created.Comment))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"rule": created,
	})
}

// HandleDelete 删除指定 ID 的自定义防火墙规则（严禁删除 SSH 与面板端口）。
func (h *Handler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "非法的规则 ID")
		return
	}
	deleted, err := h.Service.DeleteRule(r.Context(), id)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, store.ErrNotFound):
			status = http.StatusNotFound
		case strings.Contains(err.Error(), "已锁定") || strings.Contains(err.Error(), "严禁删除"):
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	actor, ip := h.actorAndIP(r)
	if h.Audit != nil {
		_ = h.Audit.Log(r.Context(), actor, ip, "firewall", "rule_deleted",
			fmt.Sprintf("删除防火墙规则：%s %s/%s", deleted.Action, deleted.Protocol, deleted.PortSpec))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": deleted,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": message,
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}
