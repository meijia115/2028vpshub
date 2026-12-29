package notify

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// Handler 提供模块 10.2 SMTP 邮件通知的全部 HTTP 接口。
type Handler struct {
	Service  *Service
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建邮件通知 HTTP 处理器。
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

// HandleGetConfig 返回 SMTP 脱敏配置与 7 类告警事件开关。
func (h *Handler) HandleGetConfig(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Service.Snapshot(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": snap,
	})
}

// HandleSaveConfig 保存 SMTP 配置与 7 类告警事件开关。
func (h *Handler) HandleSaveConfig(w http.ResponseWriter, r *http.Request) {
	var req UpdateConfigRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	snap, err := h.Service.SaveConfig(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": snap,
	})
}

type testMailRequest struct {
	To string `json:"to"`
}

// HandleSendTest 发送测试邮件。
func (h *Handler) HandleSendTest(w http.ResponseWriter, r *http.Request) {
	var req testMailRequest
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	if err := h.Service.SendTest(r.Context(), req.To, actor, ip); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "测试邮件已发送，请查收收件箱（如未收到请检查垃圾箱）",
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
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

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
