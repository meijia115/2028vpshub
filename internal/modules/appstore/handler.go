package appstore

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/config"
)

// IdentityFunc 由 API 层注入，返回当前登录用户名与真实客户端 IP。
type IdentityFunc func(r *http.Request) (actor, clientIP string)

// Handler 提供模块 2 软件商城全部 HTTP 接口。
type Handler struct {
	Service  *Service
	Identity IdentityFunc
}

// NewHandler 创建软件商城 HTTP Handler。
func NewHandler(svc *Service, idFn IdentityFunc) *Handler {
	return &Handler{
		Service:  svc,
		Identity: idFn,
	}
}

func (h *Handler) actorAndIP(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", r.RemoteAddr
}

// HandleListApps 返回分类清单、首选源、宿主机硬件快照与每个应用的状态及前置自检。
func (h *Handler) HandleListApps(w http.ResponseWriter, r *http.Request) {
	pref, facts, apps := h.Service.ListApps(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"preferred_source": pref,
		"fallback_source":  alternateSource(pref),
		"host":             facts,
		"categories":       Categories,
		"apps":             apps,
	})
}

// HandlePrecheck 单独刷新某个应用的前置自检。
func (h *Handler) HandlePrecheck(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	spec, pre, facts, err := h.Service.PrecheckApp(id)
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"app_id":   spec.ID,
		"host":     facts,
		"precheck": pre,
	})
}

// HandleInstall 异步启动安装任务并立即返回 HTTP 202（防低配机触发 WriteTimeout）。
func (h *Handler) HandleInstall(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SourceOverride string `json:"source_override"`
		ConfirmRisk    bool   `json:"confirm_risk"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	actor, ip := h.actorAndIP(r)
	task, err := h.Service.StartInstall(r.Context(), id, InstallOptions{
		SourceOverride: req.SourceOverride,
		ConfirmRisk:    req.ConfirmRisk,
		Actor:          actor,
		ClientIP:       ip,
	})
	if err != nil {
		writeAppErrorWithTask(w, err, task)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":      true,
		"task_id": task.ID,
		"state":   task.State,
		"task":    task,
		"message": task.Message,
	})
}

// HandleGetTask 查询指定安装/升级/卸载任务进度。
func (h *Handler) HandleGetTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	task, ok := h.Service.GetTask(id)
	if !ok {
		writeError(w, http.StatusNotFound, "未找到该任务记录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"task": task,
	})
}

// HandleGetAppJob 查询指定应用当前正在运行或最近一次后台任务。
func (h *Handler) HandleGetAppJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	task, ok := h.Service.GetLatestTaskForApp(id)
	if !ok {
		writeError(w, http.StatusNotFound, "该应用暂无后台任务记录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"task": task,
	})
}

// HandleAction 启停/重启指定应用对应的 systemd 服务。
func (h *Handler) HandleAction(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	actor, ip := h.actorAndIP(r)
	st, err := h.Service.ControlApp(r.Context(), id, req.Action, actor, ip)
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"app_id":  id,
		"action":  strings.ToLower(strings.TrimSpace(req.Action)),
		"status":  st,
		"message": "服务操作已执行完成",
	})
}

// HandleLogs 读取指定应用的最近 journalctl 日志。
func (h *Handler) HandleLogs(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	lines := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			lines = n
		}
	}
	unit, text, err := h.Service.ReadServiceLogs(r.Context(), id, lines)
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"app_id": id,
		"unit":   unit,
		"lines":  lines,
		"logs":   text,
	})
}

// HandleUninstall 异步卸载指定应用（默认保留数据）并立即返回 HTTP 202。
func (h *Handler) HandleUninstall(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	req := struct {
		KeepData *bool `json:"keep_data"`
	}{}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	keepData := true
	if req.KeepData != nil {
		keepData = *req.KeepData
	}
	actor, ip := h.actorAndIP(r)
	task, err := h.Service.StartUninstall(r.Context(), id, keepData, actor, ip)
	if err != nil {
		writeAppErrorWithTask(w, err, task)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":        true,
		"task_id":   task.ID,
		"state":     task.State,
		"task":      task,
		"app_id":    id,
		"keep_data": keepData,
		"message":   task.Message,
	})
}

// HandleCheckUpgrade 检查受控升级白名单组件的最新稳定版本。
func (h *Handler) HandleCheckUpgrade(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SourceOverride string `json:"source_override"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	res, err := h.Service.CheckUpgrade(r.Context(), id, req.SourceOverride)
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"upgrade": res,
	})
}

// HandleUpgrade 异步执行受控升级（仅 xray / hysteria / acme，失败自动回滚）并立即返回 HTTP 202。
func (h *Handler) HandleUpgrade(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		SourceOverride string `json:"source_override"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	actor, ip := h.actorAndIP(r)
	task, err := h.Service.StartUpgrade(r.Context(), id, InstallOptions{
		SourceOverride: req.SourceOverride,
		Actor:          actor,
		ClientIP:       ip,
	})
	if err != nil {
		writeAppErrorWithTask(w, err, task)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":      true,
		"task_id": task.ID,
		"state":   task.State,
		"task":    task,
		"message": task.Message,
	})
}

func alternateSource(src string) string {
	if src == config.SourceAlwaysdata {
		return config.SourceGitHub
	}
	return config.SourceAlwaysdata
}

func writeAppError(w http.ResponseWriter, err error) {
	writeAppErrorWithTask(w, err, TaskStatus{})
}

func writeAppErrorWithTask(w http.ResponseWriter, err error, task TaskStatus) {
	var appErr *AppError
	if errors.As(err, &appErr) {
		status := appErr.HTTPStatus
		if status <= 0 {
			status = http.StatusBadRequest
		}
		payload := map[string]any{
			"ok":    false,
			"code":  appErr.Code,
			"error": appErr.Message,
		}
		if appErr.FailedSource != "" {
			payload["failed_source"] = appErr.FailedSource
		}
		if appErr.SuggestedFallback != "" {
			payload["suggested_fallback"] = appErr.SuggestedFallback
		}
		if appErr.Detail != "" {
			payload["detail"] = appErr.Detail
		}
		if appErr.ActionLabel != "" {
			payload["action_label"] = appErr.ActionLabel
		}
		if appErr.ActionTarget != "" {
			payload["action_target"] = appErr.ActionTarget
		}
		if appErr.RolledBack {
			payload["rolled_back"] = true
		}
		if task.ID != "" {
			payload["task"] = task
		}
		writeJSON(w, status, payload)
		return
	}
	writeError(w, http.StatusInternalServerError, err.Error())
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
