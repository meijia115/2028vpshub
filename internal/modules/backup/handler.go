package backup

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Handler 提供模块 9 加密备份与新机一键搬家 HTTP API。
type Handler struct {
	Service  *Service
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建备份 HTTP 处理器。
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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var be *BackupError
	if errors.As(err, &be) {
		code := be.HTTPStatus
		if code == 0 {
			code = http.StatusBadRequest
		}
		writeJSON(w, code, map[string]any{
			"ok":                 false,
			"code":               be.Code,
			"error":              be.Message,
			"failed_source":      be.FailedSource,
			"suggested_fallback": be.SuggestedFallback,
		})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"ok":    false,
		"error": err.Error(),
	})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("请求体包含多余数据")
	}
	return nil
}

func decodeOptional(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	err := decode(w, r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// HandleStatus GET /api/backup/status
func (h *Handler) HandleStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := h.Service.Snapshot(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": snap,
	})
}

// HandleSaveConfig PUT /api/backup/config
func (h *Handler) HandleSaveConfig(w http.ResponseWriter, r *http.Request) {
	var req UpdateConfigRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误："+err.Error()))
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Service.SaveConfig(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"config":  view,
		"message": "备份配置已保存",
	})
}

// HandleValidatePassword POST /api/backup/password/validate
func (h *Handler) HandleValidatePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": ValidatePassword(req.Password),
	})
}

// HandleGitHubTest POST /api/backup/github/test
func (h *Handler) HandleGitHubTest(w http.ResponseWriter, r *http.Request) {
	var in GitHubConfig
	if err := decodeOptional(w, r, &in); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	cfg, err := h.Service.MergeTempGitHubConfig(r.Context(), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	res, err := h.Service.gh().TestConnection(r.Context(), cfg)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

// HandleFTPTest POST /api/backup/ftp/test
func (h *Handler) HandleFTPTest(w http.ResponseWriter, r *http.Request) {
	var in FTPConfig
	if err := decodeOptional(w, r, &in); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	cfg, err := h.Service.MergeTempFTPConfig(r.Context(), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := h.Service.ftp().TestConnection(r.Context(), cfg); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "FTP/FTPS 连接与 TLS 会话复用验证成功",
	})
}

// HandleFTPDirs POST /api/backup/ftp/dirs
func (h *Handler) HandleFTPDirs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FTP FTPConfig `json:"ftp"`
		Dir string    `json:"dir"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	cfg, err := h.Service.MergeTempFTPConfig(r.Context(), req.FTP)
	if err != nil {
		writeErr(w, err)
		return
	}
	targetDir := req.Dir
	if strings.TrimSpace(targetDir) == "" {
		targetDir = cfg.RemoteDir
	}
	cur, dirs, err := h.Service.ftp().ListDirs(r.Context(), cfg, targetDir)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"current": cur,
		"dirs":    dirs,
	})
}

// HandleFTPMkdir POST /api/backup/ftp/mkdir
func (h *Handler) HandleFTPMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FTP    FTPConfig `json:"ftp"`
		Parent string    `json:"parent"`
		Name   string    `json:"name"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	cfg, err := h.Service.MergeTempFTPConfig(r.Context(), req.FTP)
	if err != nil {
		writeErr(w, err)
		return
	}
	created, err := h.Service.ftp().Mkdir(r.Context(), cfg, req.Parent, req.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"created": created,
		"message": "已创建远端目录：" + created,
	})
}

// HandleRunBackup POST /api/backup/run
func (h *Handler) HandleRunBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Modules []string `json:"modules"`
	}
	if err := decodeOptional(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	actor, ip := h.id(r)
	task, err := h.Service.StartBackup(r.Context(), "manual", req.Modules, actor, ip)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":   true,
		"task": task,
	})
}

// HandleGetTask GET /api/backup/tasks/{id}
func (h *Handler) HandleGetTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	task, ok := h.Service.GetTask(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": "未找到该任务",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"task": task,
	})
}

// HandleListVersions GET /api/backup/versions?source=all|github|ftp
func (h *Handler) HandleListVersions(w http.ResponseWriter, r *http.Request) {
	src := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	if src == "" {
		src = "all"
	}
	cfg, err := h.Service.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	var items []BackupVersionItem
	var warnings []string

	if (src == "all" || src == DestGitHub) && cfg.GitHub.Owner != "" && cfg.GitHub.Repo != "" && cfg.GitHub.Token != "" {
		ghItems, err := h.Service.gh().ListBackups(r.Context(), cfg.GitHub)
		if err != nil {
			warnings = append(warnings, "拉取 GitHub 备份列表失败："+err.Error())
		} else {
			items = append(items, ghItems...)
		}
	}
	if (src == "all" || src == DestFTP) && cfg.FTP.Host != "" && cfg.FTP.Username != "" {
		ftpItems, err := h.Service.ftp().ListBackups(r.Context(), cfg.FTP)
		if err != nil {
			warnings = append(warnings, "拉取 FTP/FTPS 备份列表失败："+err.Error())
		} else {
			items = append(items, ftpItems...)
		}
	}
	if items == nil {
		items = []BackupVersionItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"versions": items,
		"warnings": warnings,
	})
}

// HandleInspect POST /api/backup/inspect
func (h *Handler) HandleInspect(w http.ResponseWriter, r *http.Request) {
	var req RemoteRestoreRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	manifest, err := h.Service.InspectRemote(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"manifest": manifest,
	})
}

// HandleRestore POST /api/backup/restore
func (h *Handler) HandleRestore(w http.ResponseWriter, r *http.Request) {
	var req RemoteRestoreRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, errors.New("请求参数格式错误"))
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	task, err := h.Service.StartRestore(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":   true,
		"task": task,
	})
}
