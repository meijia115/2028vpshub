package proxy

import "net/http"

// HysteriaHandler 提供模块 5.2（Hysteria 2 app/v2.14.1）全部 HTTP 接口。
type HysteriaHandler struct {
	Manager  *HysteriaManager
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHysteriaHandler 创建 Hysteria 2 HTTP 处理器。
func NewHysteriaHandler(mgr *HysteriaManager, identity func(r *http.Request) (string, string)) *HysteriaHandler {
	return &HysteriaHandler{
		Manager:  mgr,
		Identity: identity,
	}
}

func (h *HysteriaHandler) id(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", ""
}

// HandleStatus 返回 Hysteria 2 状态、证书列表、端口跳跃网卡、分享链接与二维码。
func (h *HysteriaHandler) HandleStatus(w http.ResponseWriter, r *http.Request) {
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

// HandleGenerate 纯 Go 生成强随机认证密码与 Salamander 混淆密码。
func (h *HysteriaHandler) HandleGenerate(w http.ResponseWriter, r *http.Request) {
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
func (h *HysteriaHandler) HandleSaveSimple(w http.ResponseWriter, r *http.Request) {
	var req HysteriaSimpleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	snap, err := h.Manager.SaveSimple(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": snap,
	})
}

// HandleSaveAdvanced 保存专业化配置模式配置。
func (h *HysteriaHandler) HandleSaveAdvanced(w http.ResponseWriter, r *http.Request) {
	var req HysteriaAdvancedRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	snap, err := h.Manager.SaveAdvanced(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": snap,
	})
}

// HandleSaveRaw 校验并保存原始 YAML 高级编辑器内容。
func (h *HysteriaHandler) HandleSaveRaw(w http.ResponseWriter, r *http.Request) {
	var req HysteriaRawRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	snap, err := h.Manager.SaveRawYAML(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"validate_only": req.ValidateOnly,
		"data":          snap,
	})
}
