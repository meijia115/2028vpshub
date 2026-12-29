package routing

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Handler 提供模块 6.1（dae 分流）与模块 6.2（月流量统计与防超额）HTTP API。
type Handler struct {
	Dae      *DaeManager
	Traffic  *TrafficGuard
	Identity func(r *http.Request) (username, clientIP string)
}

// NewHandler 创建分流与防超额 HTTP 处理器。
func NewHandler(dae *DaeManager, traffic *TrafficGuard, identity func(r *http.Request) (string, string)) *Handler {
	return &Handler{
		Dae:      dae,
		Traffic:  traffic,
		Identity: identity,
	}
}

func (h *Handler) identity(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", ""
}

// HandleDaeStatus GET /api/routing/dae
func (h *Handler) HandleDaeStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Dae.Snapshot(r.Context())
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": snap})
}

// HandleDaeSave POST /api/routing/dae/save
func (h *Handler) HandleDaeSave(w http.ResponseWriter, r *http.Request) {
	var req SaveDaeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.identity(r)
	snap, err := h.Dae.SaveAndApply(r.Context(), req)
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	msg := "已保存并应用 dae 分流配置"
	if !req.Enabled {
		msg = "已关闭并停用 dae 透明分流服务"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "data": snap})
}

// HandleDaeTestNode POST /api/routing/dae/test-node
func (h *Handler) HandleDaeTestNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeLink string `json:"node_link"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误："+err.Error())
		return
	}
	res, err := h.Dae.TestNodeConnectivity(r.Context(), req.NodeLink)
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

// HandleDaeUpdateLists POST /api/routing/dae/update-lists
func (h *Handler) HandleDaeUpdateLists(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
	}
	// 允许空请求体（默认走首选源）
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误："+err.Error())
		return
	}
	actor, ip := h.identity(r)
	snap, err := h.Dae.UpdateCDNLists(r.Context(), req.Source, actor, ip)
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已更新 CDN IP 列表并重编 cdn.dat",
		"data":    snap,
	})
}

// HandleDaeSaveCustomCIDRs POST /api/routing/dae/custom-cidrs
func (h *Handler) HandleDaeSaveCustomCIDRs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text  string   `json:"text"`
		CIDRs []string `json:"cidrs"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误："+err.Error())
		return
	}
	lines := req.CIDRs
	if len(lines) == 0 && strings.TrimSpace(req.Text) != "" {
		for _, part := range strings.FieldsFunc(req.Text, func(c rune) bool {
			return c == '\n' || c == '\r' || c == ',' || c == ';'
		}) {
			if s := strings.TrimSpace(part); s != "" {
				lines = append(lines, s)
			}
		}
	}
	actor, ip := h.identity(r)
	snap, err := h.Dae.SaveCustomCIDRs(r.Context(), lines, actor, ip)
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已保存自定义 CIDR 并重编 cdn.dat",
		"data":    snap,
	})
}

// HandleTrafficStatus GET /api/routing/traffic
func (h *Handler) HandleTrafficStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Traffic.Snapshot(r.Context())
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": snap})
}

// HandleTrafficSaveConfig PUT /api/routing/traffic/config
func (h *Handler) HandleTrafficSaveConfig(w http.ResponseWriter, r *http.Request) {
	var cfg TrafficConfig
	if err := decodeJSON(w, r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误："+err.Error())
		return
	}
	actor, ip := h.identity(r)
	snap, err := h.Traffic.SaveConfig(r.Context(), cfg, actor, ip)
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已保存月流量统计与防超额策略",
		"data":    snap,
	})
}

// HandleTrafficSample POST /api/routing/traffic/sample
func (h *Handler) HandleTrafficSample(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Traffic.SampleOnce(r.Context())
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已立即采集最新网卡出站流量",
		"data":    snap,
	})
}

// HandleTrafficRelease POST /api/routing/traffic/release
func (h *Handler) HandleTrafficRelease(w http.ResponseWriter, r *http.Request) {
	actor, ip := h.identity(r)
	snap, err := h.Traffic.ReleaseGuard(r.Context(), actor, ip)
	if err != nil {
		writeRoutingErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已手动解除防超额出站限流保护",
		"data":    snap,
	})
}

func writeRoutingErr(w http.ResponseWriter, err error) {
	var re *RoutingError
	if errors.As(err, &re) {
		status := re.HTTPStatus
		if status <= 0 {
			status = http.StatusBadRequest
		}
		payload := map[string]any{
			"ok":    false,
			"code":  re.Code,
			"error": re.Message,
		}
		if re.FailedSource != "" {
			payload["failed_source"] = re.FailedSource
		}
		if re.SuggestedFallback != "" {
			payload["suggested_fallback"] = re.SuggestedFallback
		}
		if re.RolledBack {
			payload["rolled_back"] = true
		}
		writeJSON(w, status, payload)
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("请求体包含多余数据")
	}
	return nil
}

func decodeJSONOptional(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	err := decodeJSON(w, r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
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
