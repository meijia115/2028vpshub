package proxy

import (
	"encoding/json"
	"net/http"
)

// Handler 提供模块 5.1（Xray v26.11.9）全部 HTTP 接口。
type Handler struct {
	Manager  *Manager
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建代理服务（Xray）HTTP 处理器。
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

// HandleStatus 返回当前 Xray 配置状态、自偷候选站点、分享链接与二维码。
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

// HandleGenerate 纯 Go 生成一套新的 X25519 密钥对、UUID 与 ShortID（不落盘）。
func (h *Handler) HandleGenerate(w http.ResponseWriter, r *http.Request) {
	sec, err := h.Manager.GenerateSecrets()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": sec,
	})
}

// HandleSaveSimple 保存小白一键强抗审查模式配置。
func (h *Handler) HandleSaveSimple(w http.ResponseWriter, r *http.Request) {
	var req SimpleSaveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	res, err := h.Manager.SaveSimple(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"reload_scheduled": res.ReloadScheduled,
		"reload_delay_ms":  res.ReloadDelayMS,
		"data":             res.Snapshot,
	})
}

// HandleSaveAdvanced 保存专业化配置模式配置。
func (h *Handler) HandleSaveAdvanced(w http.ResponseWriter, r *http.Request) {
	var req AdvancedSaveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	res, err := h.Manager.SaveAdvanced(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"reload_scheduled": res.ReloadScheduled,
		"reload_delay_ms":  res.ReloadDelayMS,
		"data":             res.Snapshot,
	})
}

// HandleSaveRaw 校验并保存原始 JSON 高级编辑器配置。
func (h *Handler) HandleSaveRaw(w http.ResponseWriter, r *http.Request) {
	var req RawSaveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	res, err := h.Manager.SaveRawJSON(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"validate_only":    req.ValidateOnly,
		"reload_scheduled": res.ReloadScheduled,
		"reload_delay_ms":  res.ReloadDelayMS,
		"data":             res.Snapshot,
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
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
