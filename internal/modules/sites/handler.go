package sites

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

// Handler 提供模块 3（网站管理）全部 HTTP 接口。
type Handler struct {
	Manager  *Manager
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建网站管理 HTTP 处理器。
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

// HandleSnapshot 返回站点列表、PHP 状态、模板、可用证书与 Xray 温和提示。
func (h *Handler) HandleSnapshot(w http.ResponseWriter, r *http.Request) {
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

// HandlePreviewCaddyfile 返回当前站点集合对应的完整 Caddyfile 预览。
func (h *Handler) HandlePreviewCaddyfile(w http.ResponseWriter, r *http.Request) {
	content, err := h.Manager.PreviewCaddyfile(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"caddyfile": content,
	})
}

// HandleCreate 新建站点。
func (h *Handler) HandleCreate(w http.ResponseWriter, r *http.Request) {
	var req SaveSiteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.ID = 0
	req.Actor, req.ClientIP = h.id(r)
	site, xrayHint, err := h.Manager.SaveSite(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"site":      site,
		"xray_hint": xrayHint,
	})
}

// HandleUpdate 编辑现有站点配置。
func (h *Handler) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "站点 ID 不合法")
		return
	}
	var req SaveSiteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.ID = id
	req.Actor, req.ClientIP = h.id(r)
	site, xrayHint, err := h.Manager.SaveSite(r.Context(), req)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "站点不存在")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"site":      site,
		"xray_hint": xrayHint,
	})
}

// HandleDelete 删除站点并重载 Caddy。
func (h *Handler) HandleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "站点 ID 不合法")
		return
	}
	rmFiles := strings.EqualFold(r.URL.Query().Get("remove_files"), "true") || r.URL.Query().Get("remove_files") == "1"
	actor, ip := h.id(r)
	if err := h.Manager.DeleteSite(r.Context(), id, rmFiles, actor, ip); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "站点不存在")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// HandleUploadArchive 接收 multipart 上传的网站压缩包并安全解压到 /var/www/<domain>。
func (h *Handler) HandleUploadArchive(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "站点 ID 不合法")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxArchiveUploadBytes+1024*1024)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "上传压缩包失败或超过 200MB 大小限制："+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "未检测到上传文件（字段名应为 file）")
		return
	}
	defer file.Close()

	tmpFile, err := os.CreateTemp("", "vpshub-site-upload-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建临时文件失败："+err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := io.Copy(tmpFile, io.LimitReader(file, MaxArchiveUploadBytes+1)); err != nil {
		_ = tmpFile.Close()
		writeErr(w, http.StatusInternalServerError, "写入临时上传文件失败："+err.Error())
		return
	}
	if err := tmpFile.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "关闭临时上传文件失败："+err.Error())
		return
	}

	actor, ip := h.id(r)
	res, err := h.Manager.ExtractUploadedArchive(r.Context(), id, tmpPath, header.Filename, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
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
