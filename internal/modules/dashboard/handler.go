package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/sysops"
)

// IdentityFunc 由 API 层注入，返回当前登录用户名与真实客户端 IP。
type IdentityFunc func(r *http.Request) (actor, clientIP string)

// Handler 提供模块 1（仪表盘、引导条、BBR、Swap、底座服务）HTTP 接口。
type Handler struct {
	Store     *store.Store
	Audit     *audit.Logger
	Collector *Collector
	Optimizer *Optimizer
	SysRunner sysops.Runner
	Identity  IdentityFunc
}

// NewHandler 创建一个装配完成的仪表盘 Handler。
func NewHandler(st *store.Store, aud *audit.Logger, idFn IdentityFunc) *Handler {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Handler{
		Store:     st,
		Audit:     aud,
		Collector: NewCollector(),
		Optimizer: NewOptimizer(),
		Identity:  idFn,
	}
}

func (h *Handler) actorAndIP(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", r.RemoteAddr
}

// HandleSnapshot 返回实时系统指标快照与警告。
func (h *Handler) HandleSnapshot(w http.ResponseWriter, r *http.Request) {
	dismissed := false
	if h.Store != nil {
		if settings, err := h.Store.LoadSettings(r.Context()); err == nil {
			dismissed = settings.OnboardingDismissed
		}
	}
	snap := h.Collector.Collect(r.Context(), dismissed, h.Optimizer)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"snapshot": snap,
	})
}

// HandleOnboarding 设置「新机 4 步开箱引导条」展开/关闭状态并持久化到 SQLite。
func (h *Handler) HandleOnboarding(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Open *bool `json:"open"`
	}
	if err := decodeJSON(w, r, &req); err != nil || req.Open == nil {
		writeError(w, http.StatusBadRequest, "请提供 open 布尔参数")
		return
	}
	dismissed := "true"
	if *req.Open {
		dismissed = "false"
	}
	if err := h.Store.SetSetting(r.Context(), config.SettingOnboardingDismissed, dismissed); err != nil {
		writeError(w, http.StatusInternalServerError, "保存引导条状态失败")
		return
	}
	actor, ip := h.actorAndIP(r)
	detail := "已关闭首页新机 4 步开箱引导条"
	if *req.Open {
		detail = "已重新展开首页新机 4 步开箱引导条"
	}
	if h.Audit != nil {
		_ = h.Audit.Log(r.Context(), actor, ip, "dashboard", "onboarding_toggled", detail)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"onboarding_open": *req.Open,
	})
}

// HandleEnableBBR 一键开启 BBR 并写入永久配置。
func (h *Handler) HandleEnableBBR(w http.ResponseWriter, r *http.Request) {
	st, err := h.Optimizer.EnableBBR(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	actor, ip := h.actorAndIP(r)
	if h.Audit != nil {
		_ = h.Audit.Log(r.Context(), actor, ip, "dashboard", "bbr_enabled",
			fmt.Sprintf("已写入 %s 并开启 BBR（当前算法：%s）", h.Optimizer.BBRConfPath, st.CongestionControl))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"bbr":     st,
		"message": "已写入永久配置并尝试生效 BBR",
	})
}

// HandleApplySwap 一键配置或关闭 /swapfile。
func (h *Handler) HandleApplySwap(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset   string `json:"preset"`
		CustomMB int    `json:"custom_mb"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	sizeMB, err := ParseSwapPreset(req.Preset, req.CustomMB)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	st, err := h.Optimizer.ApplySwap(r.Context(), sizeMB)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	actor, ip := h.actorAndIP(r)
	detail := fmt.Sprintf("已关闭并移除 %s", h.Optimizer.Swapfile)
	msg := "已关闭 Swap 并更新 /etc/fstab"
	if sizeMB > 0 {
		detail = fmt.Sprintf("已设置 Swap 为 %d MB（%s）并写入 /etc/fstab", sizeMB, h.Optimizer.Swapfile)
		msg = fmt.Sprintf("Swap 已设置为 %d MB 并设为开机自动挂载", sizeMB)
	}
	if h.Audit != nil {
		_ = h.Audit.Log(r.Context(), actor, ip, "dashboard", "swap_updated", detail)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"swap":    st,
		"message": msg,
	})
}

// HandleListServices 返回底座核心服务状态列表。
func (h *Handler) HandleListServices(w http.ResponseWriter, r *http.Request) {
	services := QueryBaseServices(r.Context(), h.SysRunner)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"services": services,
	})
}

// HandleControlService 启动/停止/重启/重载底座核心服务并记入审计日志。
func (h *Handler) HandleControlService(w http.ResponseWriter, r *http.Request) {
	serviceID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	meta, act, err := ValidateBaseServiceAction(serviceID, req.Action)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := sysops.ControlUnitWithRunner(r.Context(), meta.Unit, act, h.SysRunner); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	actor, ip := h.actorAndIP(r)
	if h.Audit != nil {
		_ = h.Audit.Log(r.Context(), actor, ip, "dashboard", "service_"+act,
			fmt.Sprintf("已对服务 %s（%s）执行 %s", meta.DisplayName, meta.Unit, act))
	}
	st, _ := sysops.QueryUnitStatusWithRunner(r.Context(), meta.Unit, h.SysRunner)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": meta.ID,
		"action":  act,
		"status":  st,
		"message": fmt.Sprintf("已对 %s 执行 %s", meta.DisplayName, act),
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
