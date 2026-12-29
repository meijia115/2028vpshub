package keepalive

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

// Handler 提供模块 8 网站自动保活 HTTP 接口。
type Handler struct {
	Service  *Service
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建保活 HTTP 处理器。
func NewHandler(svc *Service, identity func(r *http.Request) (string, string)) *Handler {
	return &Handler{
		Service:  svc,
		Identity: identity,
	}
}

func (h *Handler) id(r *http.Request) (string, string) {
	if h.Identity != nil {
		return h.Identity(r)
	}
	return "admin", ""
}

// HandleStatus 返回环境自检、重任务互斥锁、2Captcha 状态、模板与任务列表。
func (h *Handler) HandleStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Service.Snapshot(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": snap})
}

// HandleSaveSettings 保存 2Captcha API Key（留空保留原值）与超时/顺延策略。
func (h *Handler) HandleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var req UpdateSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Service.SaveSettings(r.Context(), req)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": view, "message": "已保存 2Captcha 与保活调度配置"})
}

// HandleTestCaptcha 查询 2Captcha 余额并验证 Key 可用性。
func (h *Handler) HandleTestCaptcha(w http.ResponseWriter, r *http.Request) {
	var req struct {
		APIKey string `json:"api_key"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	bal, view, err := h.Service.TestTwoCaptcha(r.Context(), req.APIKey, actor, ip)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"balance":  bal,
		"settings": view,
		"message":  "2Captcha 接口可用",
	})
}

// HandleListTemplates 返回内置模板与热插拔插件模板列表。
func (h *Handler) HandleListTemplates(w http.ResponseWriter, r *http.Request) {
	tpls, errs := LoadTemplates(h.Service.pluginsDir())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"templates":     tpls,
		"plugin_errors": errs,
		"plugins_dir":   h.Service.pluginsDir(),
	})
}

// HandleCreateTask 新建保活任务。
func (h *Handler) HandleCreateTask(w http.ResponseWriter, r *http.Request) {
	var req SaveTaskRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Service.CreateTask(r.Context(), req)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": view, "message": "已创建保活任务"})
}

// HandleUpdateTask 编辑保活任务或切换启用开关。
func (h *Handler) HandleUpdateTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req SaveTaskRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Service.UpdateTask(r.Context(), id, req)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": view, "message": "已更新保活任务"})
}

// HandleDeleteTask 删除任务及隔离区。
func (h *Handler) HandleDeleteTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor, ip := h.id(r)
	if err := h.Service.DeleteTask(r.Context(), id, actor, ip); err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已删除保活任务与隔离区"})
}

// HandleRunTask 手动将任务加入串行保活队列。
func (h *Handler) HandleRunTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor, ip := h.id(r)
	if err := h.Service.EnqueueManualRun(r.Context(), id, actor, ip); err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已加入单任务串行队列，正在后台启动无头浏览器执行"})
}

// HandleResetProfile 重置指定任务的独立隔离区（默认保留固定设备指纹）。
func (h *Handler) HandleResetProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		ResetIdentity bool `json:"reset_identity"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	info, err := h.Service.ResetTaskProfile(r.Context(), id, req.ResetIdentity, actor, ip)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": info, "message": "已重置任务隔离区登录态"})
}

// HandleListRuns 返回指定任务最近的运行记录与脱敏日志。
func (h *Handler) HandleListRuns(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	runs, err := h.Service.ListRuns(r.Context(), id, 30)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "runs": runs})
}

// HandleScreenshot 返回指定任务最近一次运行留存的 PNG 凭证截图（需鉴权）。
func (h *Handler) HandleScreenshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	data, err := h.Service.GetLatestScreenshot(r.Context(), id)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeServiceErr(w http.ResponseWriter, err error) {
	var ke *KeepaliveError
	if errors.As(err, &ke) {
		status := ke.HTTPStatus
		if status == 0 {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]any{
			"ok":            false,
			"code":          ke.Code,
			"error":         ke.Message,
			"action_label":  ke.ActionLabel,
			"action_target": ke.ActionTarget,
		})
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "保活任务不存在")
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("请求体为空")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512*1024)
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
