package drive

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/meijia115/2028vpshub/internal/modules/appstore"
)

// Handler 提供 M4.1（Teldrive 2.0.17 + 专版 Rclone v1.76.1 + 透明 WebDAV 桥接）HTTP 路由。
type Handler struct {
	Manager  *Manager
	Identity func(r *http.Request) (actor, clientIP string)
}

// NewHandler 创建网盘向导 HTTP 处理器。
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

// HandleStatus 返回 M4.1 全量初始化状态。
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

// HandleTestDB 使用零 CGO pgx/v5 测试 PostgreSQL 连接串。
func (h *Handler) HandleTestDB(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DBURL    string `json:"db_url"`
		DBSchema string `json:"db_schema"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	dsn := strings.TrimSpace(req.DBURL)
	if dsn == "" {
		cfg := h.Manager.loadTeldriveConfig(r.Context(), h.Manager.hostFacts())
		dsn = cfg.DBURL
	}
	res := h.Manager.TestDB(r.Context(), dsn, req.DBSchema)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     res.OK,
		"result": res,
	})
}

// HandleInstallPG 复用软件商城安装本机轻量 PostgreSQL。
func (h *Handler) HandleInstallPG(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConfirmRisk bool `json:"confirm_risk"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	if h.Manager.AppStore == nil {
		writeErr(w, http.StatusInternalServerError, "软件商城服务未初始化")
		return
	}
	actor, ip := h.id(r)
	task, err := h.Manager.AppStore.InstallApp(r.Context(), "postgresql", appstore.InstallOptions{
		ConfirmRisk: req.ConfirmRisk,
		Actor:       actor,
		ClientIP:    ip,
	})
	if err != nil {
		var appErr *appstore.AppError
		if errors.As(err, &appErr) {
			writeJSON(w, appErr.HTTPStatus, map[string]any{
				"ok":            false,
				"code":          appErr.Code,
				"error":         appErr.Message,
				"action_label":  appErr.ActionLabel,
				"action_target": appErr.ActionTarget,
			})
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"task":    task,
		"message": task.Message,
	})
}

// HandleInitLocalPG 幂等创建 teldrive 角色、数据库与 schema 并返回连接串。
func (h *Handler) HandleInitLocalPG(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DBSchema string `json:"db_schema"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	dsn, testRes, err := h.Manager.InitLocalPG(r.Context(), req.DBSchema, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"db_url":      dsn,
		"test_result": testRes,
		"message":     "本机 PostgreSQL 初始化完成，连接串已自动填入",
	})
}

// HandleSaveTeldrive 保存 Teldrive 2.0.17 配置并按需重启健康检查。
func (h *Handler) HandleSaveTeldrive(w http.ResponseWriter, r *http.Request) {
	var req SaveTeldriveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Manager.SaveTeldrive(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"teldrive": view,
		"message":  "Teldrive 2.0.17 配置已原子保存（0600）",
	})
}

// HandleTeldriveService 控制 teldrive.service 启停/重启。
func (h *Handler) HandleTeldriveService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确")
		return
	}
	actor, ip := h.id(r)
	st, err := h.Manager.ControlTeldrive(r.Context(), req.Action, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
	})
}

// HandleRevealTeldriveKeys 二次确认后临时返回 security 密钥与连接串。
func (h *Handler) HandleRevealTeldriveKeys(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeJSON(w, r, &req); err != nil || !req.Confirm {
		writeErr(w, http.StatusBadRequest, "请先确认查看敏感密钥（请妥善离线备份，切勿泄露）")
		return
	}
	actor, ip := h.id(r)
	secrets, err := h.Manager.RevealTeldriveSecrets(r.Context(), actor, ip)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"secrets": secrets,
	})
}

// HandleBindTeldriveDomain 复用网站管理 Teldrive 反代模板一键绑定域名。
func (h *Handler) HandleBindTeldriveDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain     string `json:"domain"`
		CertDomain string `json:"cert_domain"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	site, xrayHint, err := h.Manager.BindTeldriveDomain(r.Context(), req.Domain, req.CertDomain, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"site":      site,
		"xray_hint": xrayHint,
		"message":   "已使用 Teldrive 反代模板（flush_interval -1）绑定域名 " + site.Domain,
	})
}

// HandleSaveRclone 原子保存专版 Rclone v1.76.1 [teldrive] 配置。
func (h *Handler) HandleSaveRclone(w http.ResponseWriter, r *http.Request) {
	var req SaveRcloneRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Manager.SaveRclone(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"rclone":  view,
		"message": "专版 Rclone 配置已原子保存（0600）",
	})
}

// HandleTestRclone 执行 rclone lsd teldrive: 测试网盘连通性。
func (h *Handler) HandleTestRclone(w http.ResponseWriter, r *http.Request) {
	res := h.Manager.TestRclone(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     res.OK,
		"result": res,
	})
}

// HandleSaveWebDAV 保存透明 WebDAV 桥接配置与 systemd 服务并按需启停。
func (h *Handler) HandleSaveWebDAV(w http.ResponseWriter, r *http.Request) {
	var req SaveWebDAVRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Manager.SaveWebDAV(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"webdav":  view,
		"message": "透明 WebDAV 桥接配置已保存并应用（webdav.env 权限 0600，--buffer-size 16M）",
	})
}

// HandleWebDAVService 控制 rclone-webdav.service 启停/重启。
func (h *Handler) HandleWebDAVService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确")
		return
	}
	actor, ip := h.id(r)
	st, err := h.Manager.ControlWebDAV(r.Context(), req.Action, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
	})
}

// HandleOpenListLockConfig 原子锁定 OpenList data/config.json 仅监听 127.0.0.1:5244。
func (h *Handler) HandleOpenListLockConfig(w http.ResponseWriter, r *http.Request) {
	actor, ip := h.id(r)
	view, err := h.Manager.LockOpenListConfig(r.Context(), actor, ip)
	if err != nil {
		writeDriveErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"openlist": view,
		"message":  "OpenList 已锁定监听 127.0.0.1:5244（0600，保留其他已有字段）",
	})
}

// HandleOpenListService 控制 openlist.service 启停/重启。
func (h *Handler) HandleOpenListService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确")
		return
	}
	actor, ip := h.id(r)
	st, err := h.Manager.ControlOpenList(r.Context(), req.Action, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
	})
}

// HandleBindOpenListDomain 复用网站管理 openlist 反代模板一键绑定域名。
func (h *Handler) HandleBindOpenListDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain     string `json:"domain"`
		CertDomain string `json:"cert_domain"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	site, xrayHint, err := h.Manager.BindOpenListDomain(r.Context(), req.Domain, req.CertDomain, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"site":      site,
		"xray_hint": xrayHint,
		"message":   "已使用 OpenList 反代模板绑定域名 " + site.Domain + "，请打开网页自助设置管理员账密",
	})
}

// HandleMountOpenListWebDAV 登录 OpenList API 并创建/更新 WebDAV 挂载。
func (h *Handler) HandleMountOpenListWebDAV(w http.ResponseWriter, r *http.Request) {
	var req MountWebDAVRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	res, err := h.Manager.MountOpenListWebDAV(r.Context(), req)
	if err != nil {
		writeDriveErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"result":  res,
		"message": res.Message,
	})
}

// HandleSaveAria2 保存低配 Aria2 配置并预建会话与缓存目录（保留 bt-tracker）。
func (h *Handler) HandleSaveAria2(w http.ResponseWriter, r *http.Request) {
	var req SaveAria2Request
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Manager.SaveAria2(r.Context(), req)
	if err != nil {
		writeDriveErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"aria2":   view,
		"message": "Aria2 1.37.0 低配配置已原子保存（0600，已保留 bt-tracker）",
	})
}

// HandleAria2Service 控制 aria2.service 启停/重启。
func (h *Handler) HandleAria2Service(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确")
		return
	}
	actor, ip := h.id(r)
	st, err := h.Manager.ControlAria2(r.Context(), req.Action, actor, ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
	})
}

// HandleAria2RevealSecret 返回 Aria2 RPC URI 与密钥供手动复制到 OpenList。
func (h *Handler) HandleAria2RevealSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeJSON(w, r, &req); err != nil || !req.Confirm {
		writeErr(w, http.StatusBadRequest, "请先确认查看 Aria2 RPC 密钥")
		return
	}
	actor, ip := h.id(r)
	res, err := h.Manager.RevealAria2Secret(r.Context(), actor, ip)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"secret": res,
	})
}

// HandleAria2TestRPC 执行 aria2.getVersion 健康检测（低空间附带警告不拦截）。
func (h *Handler) HandleAria2TestRPC(w http.ResponseWriter, r *http.Request) {
	res := h.Manager.TestAria2RPC(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     res.OK,
		"result": res,
	})
}

// HandleAria2SyncOpenList 同步 Aria2 RPC 参数到 OpenList（低空间硬拦截返回 DISK_LOW）。
func (h *Handler) HandleAria2SyncOpenList(w http.ResponseWriter, r *http.Request) {
	var req SyncAria2OpenListRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	req.Actor, req.ClientIP = h.id(r)
	view, err := h.Manager.SyncAria2ToOpenList(r.Context(), req)
	if err != nil {
		writeDriveErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"aria2":   view,
		"message": "已将 Aria2 RPC 地址与密钥同步至 OpenList 后台「设置 → 其他 → 离线下载 Aria2」",
	})
}

// HandleAria2UpdateTrackers 按首选源更新 BT Tracker（绝不静默切源）。
func (h *Handler) HandleAria2UpdateTrackers(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
	}
	if err := decodeJSONOptional(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数格式不正确："+err.Error())
		return
	}
	actor, ip := h.id(r)
	view, err := h.Manager.UpdateAria2Trackers(r.Context(), req.Source, actor, ip)
	if err != nil {
		writeDriveErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"aria2":   view,
		"message": "已校验 SHA-256 并更新 Aria2 BT Tracker 清单",
	})
}

func writeDriveErr(w http.ResponseWriter, err error) {
	var de *DriveError
	if errors.As(err, &de) {
		status := de.HTTPStatus
		if status <= 0 {
			status = http.StatusBadRequest
		}
		payload := map[string]any{
			"ok":    false,
			"code":  de.Code,
			"error": de.Message,
		}
		if de.FailedSource != "" {
			payload["failed_source"] = de.FailedSource
		}
		if de.SuggestedFallback != "" {
			payload["suggested_fallback"] = de.SuggestedFallback
		}
		if de.RolledBack {
			payload["rolled_back"] = true
		}
		writeJSON(w, status, payload)
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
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

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
