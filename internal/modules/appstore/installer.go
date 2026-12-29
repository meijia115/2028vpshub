package appstore

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/config"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/core/sysops"
	"github.com/meijia115/2028vpshub/internal/core/verify"
)

const (
	// ErrCodeSourceUnreachable 当选定下载源不可达时返回，提示前端弹出切源确认框（绝不静默切源）。
	ErrCodeSourceUnreachable = "SOURCE_UNREACHABLE"
	// ErrCodeSecurityVerifyFailed 当 Ed25519 验签或 SHA-256 校验失败时返回（硬拦截，不允许切源绕过）。
	ErrCodeSecurityVerifyFailed = "SECURITY_VERIFY_FAILED"
	// ErrCodePrecheckBlocked 当硬件/内核前置自检硬拦截时返回。
	ErrCodePrecheckBlocked = "PRECHECK_BLOCKED"
	// ErrCodeUpgradeForbidden 当对策略禁止升级的组件发起升级时返回。
	ErrCodeUpgradeForbidden = "UPGRADE_FORBIDDEN"
	// ErrCodeTaskRunning 当同一应用已有正在执行的安装/升级/卸载任务时返回。
	ErrCodeTaskRunning = "TASK_ALREADY_RUNNING"

	maxExtractedFileBytes = 256 * 1024 * 1024 // 256 MiB 单文件解压安全上限

	// 异步任务与 APT 命令超时上限（适配 e2-micro 等低 CPU 机型，避免被误杀）。
	taskTimeoutAPT       = 15 * time.Minute
	taskTimeoutManifest  = 15 * time.Minute
	taskTimeoutUninstall = 15 * time.Minute
	aptInstallTimeout    = 15 * time.Minute
	aptUninstallTimeout  = 15 * time.Minute
	aptUpdateTimeout     = 5 * time.Minute
	aptPPADepTimeout     = 10 * time.Minute
	dpkgConfigureTimeout = 5 * time.Minute
)

// AppError 表示带结构化错误码的软件商城业务错误。
type AppError struct {
	Code              string `json:"code"`
	Message           string `json:"error"`
	HTTPStatus        int    `json:"-"`
	FailedSource      string `json:"failed_source,omitempty"`
	SuggestedFallback string `json:"suggested_fallback,omitempty"`
	Detail            string `json:"detail,omitempty"`
	ActionLabel       string `json:"action_label,omitempty"`
	ActionTarget      string `json:"action_target,omitempty"`
	RolledBack        bool   `json:"rolled_back,omitempty"`
}

func (e *AppError) Error() string {
	return e.Message
}

// TaskStatus 表示单个安装/升级/卸载任务的实时进度快照。
type TaskStatus struct {
	ID                string `json:"id"`
	AppID             string `json:"app_id"`
	AppName           string `json:"app_name"`
	Kind              string `json:"kind"`  // install | upgrade | uninstall
	State             string `json:"state"` // running | succeeded | failed
	Step              string `json:"step"`
	Progress          int    `json:"progress"`
	Source            string `json:"source"`
	TempSwitched      bool   `json:"temp_switched,omitempty"`
	ManifestVerified  bool   `json:"manifest_verified"`
	SHA256Verified    bool   `json:"sha256_verified"`
	SHA256            string `json:"sha256,omitempty"`
	Version           string `json:"version,omitempty"`
	Message           string `json:"message"`
	LogTail           string `json:"log_tail,omitempty"`
	ErrorCode         string `json:"error_code,omitempty"`
	Detail            string `json:"detail,omitempty"`
	ActionLabel       string `json:"action_label,omitempty"`
	ActionTarget      string `json:"action_target,omitempty"`
	FailedSource      string `json:"failed_source,omitempty"`
	SuggestedFallback string `json:"suggested_fallback,omitempty"`
	RolledBack        bool   `json:"rolled_back,omitempty"`
	KeepData          *bool  `json:"keep_data,omitempty"`
	StartedAt         string `json:"started_at"`
	UpdatedAt         string `json:"updated_at"`
	FinishedAt        string `json:"finished_at,omitempty"`
	ElapsedSeconds    int64  `json:"elapsed_seconds"`
}

// AppView 返回给前端的单个应用完整状态。
type AppView struct {
	AppSpec
	Installed        bool              `json:"installed"`
	InstalledVersion string            `json:"installed_version,omitempty"`
	Running          bool              `json:"running"`
	ServiceStatus    sysops.UnitStatus `json:"service_status,omitempty"`
	MemoryRSSMB      float64           `json:"memory_rss_mb,omitempty"`
	Precheck         PrecheckResult    `json:"precheck"`
	UpgradeAllowed   bool              `json:"upgrade_allowed"`
	ConfigReady      bool              `json:"config_ready"`
	ActiveTask       *TaskStatus       `json:"active_task,omitempty"`
}

// InstallOptions 描述安装请求的可选显式参数。
type InstallOptions struct {
	SourceOverride string // 仅在用户明确弹窗同意临时切源后才传入
	ConfirmRisk    bool   // 用户确认低内存警告（如 1C1G 安装 PostgreSQL）
	Actor          string
	ClientIP       string
}

// Service 封装模块 2 软件商城全部业务逻辑（可注入测试替身实现免 root 单测）。
type Service struct {
	Store       *store.Store
	Audit       *audit.Logger
	Downloader  *verify.Downloader
	SysRunner   sysops.Runner
	HostProbe   HostProbe
	OSIDProbe   func() string // 可注入系统发行版 ID 探测（如 "debian" / "ubuntu"），方便单测
	RootDir     string        // 生产环境为空；单元测试设为临时目录实现零侵入隔离
	Arch        string
	UserExists  func(name string) bool
	Now         func() time.Time
	HealthWait  time.Duration
	HealthTries int

	mu         sync.RWMutex
	tasks      map[string]*TaskStatus
	taskStarts map[string]time.Time
	taskEnds   map[string]time.Time
	active     map[string]string // appID -> running taskID
	lastByApp  map[string]string // appID -> latest taskID
	order      []string
}

// NewService 创建默认生产配置的软件商城服务。
func NewService(st *store.Store, aud *audit.Logger, dl *verify.Downloader) *Service {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Service{
		Store:      st,
		Audit:      aud,
		Downloader: dl,
		SysRunner:  nil,
		HostProbe:  DetectHostFacts,
		Arch:       runtime.GOARCH,
		UserExists: func(name string) bool {
			_, err := user.Lookup(name)
			return err == nil
		},
		Now:         time.Now,
		HealthWait:  1 * time.Second,
		HealthTries: 3,
		tasks:       map[string]*TaskStatus{},
		taskStarts:  map[string]time.Time{},
		taskEnds:    map[string]time.Time{},
		active:      map[string]string{},
		lastByApp:   map[string]string{},
	}
}

func (s *Service) arch() string {
	a := strings.TrimSpace(s.Arch)
	if a == "" {
		return runtime.GOARCH
	}
	return a
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) hostFacts() HostFacts {
	if s.HostProbe != nil {
		return s.HostProbe()
	}
	return DetectHostFacts()
}

func (s *Service) hasUser(name string) bool {
	if s.UserExists != nil {
		return s.UserExists(name)
	}
	_, err := user.Lookup(name)
	return err == nil
}

func (s *Service) runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.SysRunner != nil {
		return s.SysRunner(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (s *Service) runCmdWithEnv(ctx context.Context, extraEnv []string, name string, args ...string) ([]byte, error) {
	if s.SysRunner != nil {
		return s.SysRunner(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.CombinedOutput()
}

// targetPath 在测试模式下把绝对路径重定向到 RootDir 下，生产环境原样返回。
func (s *Service) targetPath(absPath string) string {
	if s.RootDir == "" {
		return absPath
	}
	rel := strings.TrimPrefix(absPath, string(filepath.Separator))
	return filepath.Join(s.RootDir, rel)
}

func (s *Service) preferredSource(ctx context.Context) string {
	if s.Store != nil {
		if st, err := s.Store.LoadSettings(ctx); err == nil {
			if src, vErr := config.ValidatePreferredSource(st.PreferredSource); vErr == nil {
				return src
			}
		}
	}
	return config.SourceAlwaysdata
}

func (s *Service) resolveSource(ctx context.Context, override string) (active string, tempSwitched bool, err error) {
	pref := s.preferredSource(ctx)
	if strings.TrimSpace(override) == "" {
		return pref, false, nil
	}
	ov, err := config.ValidatePreferredSource(override)
	if err != nil {
		return "", false, &AppError{
			Code:       "INVALID_SOURCE",
			Message:    err.Error(),
			HTTPStatus: 400,
		}
	}
	return ov, ov != pref, nil
}

func (s *Service) ensureTaskMapsLocked() {
	if s.tasks == nil {
		s.tasks = map[string]*TaskStatus{}
	}
	if s.taskStarts == nil {
		s.taskStarts = map[string]time.Time{}
	}
	if s.taskEnds == nil {
		s.taskEnds = map[string]time.Time{}
	}
	if s.active == nil {
		s.active = map[string]string{}
	}
	if s.lastByApp == nil {
		s.lastByApp = map[string]string{}
	}
}

func (s *Service) snapshotTaskLocked(t *TaskStatus) TaskStatus {
	cp := *t
	if t.KeepData != nil {
		v := *t.KeepData
		cp.KeepData = &v
	}
	if st, ok := s.taskStarts[t.ID]; ok {
		end := s.now()
		if et, done := s.taskEnds[t.ID]; done {
			end = et
		}
		secs := int64(end.Sub(st).Seconds())
		if secs < 0 {
			secs = 0
		}
		cp.ElapsedSeconds = secs
	}
	return cp
}

func (s *Service) tryReserveTask(spec AppSpec, kind, source string, tempSwitched bool, keepData *bool) (TaskStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureTaskMapsLocked()

	if existingID, ok := s.active[spec.ID]; ok {
		if existing, exists := s.tasks[existingID]; exists && existing.State == "running" {
			snap := s.snapshotTaskLocked(existing)
			return snap, &AppError{
				Code:       ErrCodeTaskRunning,
				Message:    fmt.Sprintf("%s 当前正在执行%s任务，请等待完成后再操作。", spec.Name, taskKindLabel(existing.Kind)),
				HTTPStatus: 409,
			}
		}
		delete(s.active, spec.ID)
	}

	id := randomTaskID()
	now := s.now()
	nowStr := now.UTC().Format(time.RFC3339)
	initMsg := "正在初始化任务..."
	switch kind {
	case "install":
		initMsg = fmt.Sprintf("已提交 %s 安装任务，正在准备环境...", spec.Name)
	case "upgrade":
		initMsg = fmt.Sprintf("已提交 %s 升级任务，正在检查更新...", spec.Name)
	case "uninstall":
		initMsg = fmt.Sprintf("已提交 %s 卸载任务，正在停止相关服务...", spec.Name)
	}
	var kdCopy *bool
	if keepData != nil {
		v := *keepData
		kdCopy = &v
	}
	t := &TaskStatus{
		ID:           id,
		AppID:        spec.ID,
		AppName:      spec.Name,
		Kind:         kind,
		State:        "running",
		Step:         "准备就绪",
		Progress:     5,
		Source:       source,
		TempSwitched: tempSwitched,
		Message:      initMsg,
		LogTail:      initMsg,
		KeepData:     kdCopy,
		StartedAt:    nowStr,
		UpdatedAt:    nowStr,
	}
	s.tasks[id] = t
	s.taskStarts[id] = now
	s.active[spec.ID] = id
	s.lastByApp[spec.ID] = id
	s.order = append(s.order, id)
	if len(s.order) > 100 {
		old := s.order[0]
		s.order = s.order[1:]
		if oldTask, ok := s.tasks[old]; ok {
			if s.active[oldTask.AppID] == old {
				// 避免驱逐仍在运行的任务记录
				s.order = append(s.order, old)
				return s.snapshotTaskLocked(t), nil
			}
			if s.lastByApp[oldTask.AppID] == old {
				delete(s.lastByApp, oldTask.AppID)
			}
		}
		delete(s.tasks, old)
		delete(s.taskStarts, old)
		delete(s.taskEnds, old)
	}
	return s.snapshotTaskLocked(t), nil
}

func taskKindLabel(kind string) string {
	switch kind {
	case "install":
		return "安装"
	case "upgrade":
		return "升级"
	case "uninstall":
		return "卸载"
	default:
		return "后台"
	}
}

func (s *Service) updateTask(id string, fn func(t *TaskStatus)) TaskStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureTaskMapsLocked()
	t, ok := s.tasks[id]
	if !ok {
		return TaskStatus{}
	}
	prevMsg := t.Message
	fn(t)
	now := s.now()
	t.UpdatedAt = now.UTC().Format(time.RFC3339)
	if t.Message != "" && (t.LogTail == "" || t.Message != prevMsg) {
		t.LogTail = tailText(t.Message, 500)
	}
	if t.State != "running" {
		if _, done := s.taskEnds[id]; !done {
			s.taskEnds[id] = now
		}
		if t.FinishedAt == "" {
			t.FinishedAt = now.UTC().Format(time.RFC3339)
		}
		if s.active[t.AppID] == id {
			delete(s.active, t.AppID)
		}
	}
	return s.snapshotTaskLocked(t)
}

func (s *Service) releaseTaskSlot(appID, taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil && s.active[appID] == taskID {
		delete(s.active, appID)
	}
}

// GetTask 查询任务进度快照。
func (s *Service) GetTask(id string) (TaskStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[strings.TrimSpace(id)]
	if !ok {
		return TaskStatus{}, false
	}
	return s.snapshotTaskLocked(t), true
}

// GetActiveTaskForApp 返回指定应用当前正在运行的后台任务（若无则返回 false）。
func (s *Service) GetActiveTaskForApp(appID string) (TaskStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tid, ok := s.active[strings.TrimSpace(appID)]
	if !ok {
		return TaskStatus{}, false
	}
	t, ok := s.tasks[tid]
	if !ok || t.State != "running" {
		return TaskStatus{}, false
	}
	return s.snapshotTaskLocked(t), true
}

// GetLatestTaskForApp 返回指定应用最近一次任务（优先返回运行中的任务）。
func (s *Service) GetLatestTaskForApp(appID string) (TaskStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id := strings.TrimSpace(appID)
	if tid, ok := s.active[id]; ok {
		if t, exists := s.tasks[tid]; exists {
			return s.snapshotTaskLocked(t), true
		}
	}
	if tid, ok := s.lastByApp[id]; ok {
		if t, exists := s.tasks[tid]; exists {
			return s.snapshotTaskLocked(t), true
		}
	}
	return TaskStatus{}, false
}

func randomTaskID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("task-%d", time.Now().UnixNano())
	}
	return "task-" + hex.EncodeToString(b)
}

// ListApps 返回分类元数据、宿主机信息、全部应用状态与前置自检。
func (s *Service) ListApps(ctx context.Context) (preferredSource string, facts HostFacts, apps []AppView) {
	preferredSource = s.preferredSource(ctx)
	facts = s.hostFacts()
	apps = make([]AppView, 0, len(Catalog))

	for _, spec := range Catalog {
		view := s.inspectApp(ctx, spec, facts)
		apps = append(apps, view)
	}
	return preferredSource, facts, apps
}

// PrecheckApp 单独刷新某个应用的前置自检结果。
func (s *Service) PrecheckApp(id string) (AppSpec, PrecheckResult, HostFacts, error) {
	spec, ok := LookupApp(id)
	if !ok {
		return AppSpec{}, PrecheckResult{}, HostFacts{}, &AppError{
			Code:       "APP_NOT_FOUND",
			Message:    fmt.Sprintf("未找到应用 %q", id),
			HTTPStatus: 404,
		}
	}
	facts := s.hostFacts()
	return spec, EvaluatePrecheck(spec, facts), facts, nil
}

func (s *Service) inspectApp(ctx context.Context, spec AppSpec, facts HostFacts) AppView {
	var detectedChromiumPath string
	installed := false
	if spec.ID == "chromium" {
		// 与 keepalive.DetectChromiumBinary() 共享同一套原生 Chromium 探测口径，
		// 避免把 libnss3/libgbm1/fonts-noto-cjk 等系统常见共享库误判为 Chromium 已安装。
		detectedChromiumPath = DetectChromiumBinaryInRoot(s.RootDir)
		installed = detectedChromiumPath != ""
	} else {
		binPath := s.targetPath(spec.BinaryPath)
		_, statErr := os.Stat(binPath)
		installed = statErr == nil

		if spec.InstallKind == InstallKindAPT && (s.SysRunner != nil || s.RootDir == "") {
			if known, aptInst := s.isAPTInstalled(ctx, spec); known {
				installed = aptInst
			}
		}
	}

	view := AppView{
		AppSpec:        spec,
		Installed:      installed,
		Precheck:       EvaluatePrecheck(spec, facts),
		UpgradeAllowed: spec.AllowUpgrade,
	}

	if installed {
		if spec.ID == "chromium" {
			view.InstalledVersion = s.readInstalledVersionForPath(ctx, spec, detectedChromiumPath)
		} else {
			view.InstalledVersion = s.readInstalledVersion(ctx, spec)
		}
		if len(spec.ConfigPaths) > 0 {
			allExist := true
			for _, cp := range spec.ConfigPaths {
				if _, err := os.Stat(s.targetPath(cp)); err != nil {
					allExist = false
					break
				}
			}
			view.ConfigReady = allExist
		} else {
			view.ConfigReady = true
		}
	}

	if spec.HasService && spec.Unit != "" {
		st, err := sysops.QueryUnitStatusWithRunner(ctx, spec.Unit, s.SysRunner)
		if err == nil {
			view.ServiceStatus = st
			view.Running = st.IsRunning()
			if st.MainPID > 0 && s.RootDir == "" {
				view.MemoryRSSMB = readProcessRSSMB(st.MainPID)
			}
		}
	}
	if activeTask, ok := s.GetActiveTaskForApp(spec.ID); ok {
		cp := activeTask
		view.ActiveTask = &cp
	}
	return view
}

func (s *Service) readInstalledVersion(ctx context.Context, spec AppSpec) string {
	return s.readInstalledVersionForPath(ctx, spec, s.targetPath(spec.BinaryPath))
}

func (s *Service) readInstalledVersionForPath(ctx context.Context, spec AppSpec, binPath string) string {
	// 优先读取面板维护的版本标记文件（快、零子进程开销、免 root 可测）
	if s.Store != nil {
		if ver, ok, err := s.Store.GetSetting(ctx, "appstore.version."+spec.ID); err == nil && ok && strings.TrimSpace(ver) != "" {
			return strings.TrimSpace(ver)
		}
	}
	if s.RootDir != "" {
		return ""
	}
	return probeBinaryVersion(ctx, spec, binPath)
}

var versionTokenRe = regexp.MustCompile(`v?\d+\.\d+(?:\.\d+)?[A-Za-z0-9._-]*`)
var pgVersionRe = regexp.MustCompile(`PostgreSQL\)\s+(\d+\.\d+(?:\.\d+)?)`)

// aptQueryPatterns 返回用于 dpkg-query 判定 APT 软件是否仍处于 installed 状态的包名/通配列表。
func aptQueryPatterns(spec AppSpec) []string {
	switch spec.ID {
	case "postgresql":
		return []string{"postgresql", "postgresql-[0-9]*"}
	case "chromium":
		// 仅检查 chromium 主包，防止 libnss3/libgbm1/fonts-noto-cjk 等常见系统共享库造成误判。
		return []string{"chromium"}
	default:
		return spec.APTPackages
	}
}

// aptPurgePatterns 返回卸载 APT 软件时用于动态发现已安装关联包的通配列表。
func aptPurgePatterns(spec AppSpec) []string {
	if spec.ID == "chromium" {
		// Chromium 卸载严禁连带 purge fonts-noto-cjk/libnss3/libgbm1 等系统共享库
		return []string{"chromium"}
	}
	if spec.ID == "postgresql" {
		return []string{
			"postgresql",
			"postgresql-[0-9]*",
			"postgresql-client",
			"postgresql-client-[0-9]*",
			"postgresql-common",
			"postgresql-client-common",
		}
	}
	return spec.APTPackages
}

// listInstalledAPTPackages 调用 dpkg-query 查询匹配的已安装包名（仅返回 db:Status-Status == "installed"）。
func (s *Service) listInstalledAPTPackages(ctx context.Context, patterns []string) (known bool, installed []string) {
	if len(patterns) == 0 {
		return false, nil
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := append([]string{"-W", "-f=${Package}\t${db:Status-Status}\n"}, patterns...)
	out, err := s.runCmd(qctx, "dpkg-query", args...)
	if err != nil && len(out) == 0 {
		// dpkg-query 命令本身不可用（如非 Debian 测试环境）
		if errors.Is(err, exec.ErrNotFound) {
			return false, nil
		}
		// 没有任何包匹配时 dpkg-query 会返回 exit 1 且输出 "no packages found"
		return true, nil
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "dpkg-query:") {
			continue
		}
		pkg, status, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		pkg = strings.TrimSpace(pkg)
		status = strings.TrimSpace(status)
		if pkg != "" && status == "installed" && !seen[pkg] {
			seen[pkg] = true
			installed = append(installed, pkg)
		}
	}
	return true, installed
}

func (s *Service) isAPTInstalled(ctx context.Context, spec AppSpec) (known bool, installed bool) {
	known, pkgs := s.listInstalledAPTPackages(ctx, aptQueryPatterns(spec))
	if !known {
		return false, false
	}
	return true, len(pkgs) > 0
}

func (s *Service) resolveAPTUninstallPackages(ctx context.Context, spec AppSpec) []string {
	if spec.ID == "chromium" {
		return []string{"chromium"}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(spec.APTPackages))
	for _, p := range spec.APTPackages {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if s.SysRunner != nil || s.RootDir == "" {
		if known, installed := s.listInstalledAPTPackages(ctx, aptPurgePatterns(spec)); known {
			for _, p := range installed {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func probeBinaryVersion(ctx context.Context, spec AppSpec, binPath string) string {
	var args []string
	switch spec.ID {
	case "xray":
		args = []string{"version"}
	case "caddy":
		args = []string{"version"}
	case "acme":
		args = []string{"--version"}
	case "php":
		args = []string{"-v"}
	case "hysteria":
		args = []string{"version"}
	case "dae":
		args = []string{"--version"}
	case "teldrive":
		args = []string{"version"}
	case "rclone":
		args = []string{"version"}
	case "openlist":
		args = []string{"version"}
	case "aria2":
		args = []string{"--version"}
	case "postgresql":
		args = []string{"--version"}
	case "chromium":
		args = []string{"--version"}
	default:
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, binPath, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	text := string(out)
	if spec.ID == "postgresql" {
		if pm := pgVersionRe.FindStringSubmatch(text); len(pm) == 2 {
			return pm[1]
		}
	}
	if m := versionTokenRe.FindString(text); m != "" {
		if spec.ID == "hysteria" && !strings.HasPrefix(m, "app/") {
			if !strings.HasPrefix(m, "v") {
				m = "v" + m
			}
			return "app/" + m
		}
		return m
	}
	return ""
}

func readProcessRSSMB(pid int) float64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return float64(int(kb/1024*10)) / 10
				}
			}
		}
	}
	return 0
}

func (s *Service) prepareInstall(ctx context.Context, id string, opts InstallOptions) (spec AppSpec, activeSource string, tempSwitched bool, err error) {
	spec, ok := LookupApp(id)
	if !ok {
		return AppSpec{}, "", false, &AppError{
			Code:       "APP_NOT_FOUND",
			Message:    fmt.Sprintf("未找到应用 %q", id),
			HTTPStatus: 404,
		}
	}

	facts := s.hostFacts()
	pre := EvaluatePrecheck(spec, facts)
	if pre.Status == PrecheckBlock {
		return AppSpec{}, "", false, &AppError{
			Code:         ErrCodePrecheckBlocked,
			Message:      pre.Summary,
			HTTPStatus:   409,
			ActionLabel:  pre.ActionLabel,
			ActionTarget: pre.ActionTarget,
		}
	}
	if pre.Status == PrecheckWarn && pre.NeedsConfirm && !opts.ConfirmRisk {
		return AppSpec{}, "", false, &AppError{
			Code:         "PRECHECK_CONFIRM_REQUIRED",
			Message:      pre.Summary,
			HTTPStatus:   409,
			ActionLabel:  pre.ActionLabel,
			ActionTarget: pre.ActionTarget,
		}
	}

	activeSource = "apt"
	if spec.InstallKind == InstallKindManifest {
		activeSource, tempSwitched, err = s.resolveSource(ctx, opts.SourceOverride)
		if err != nil {
			return AppSpec{}, "", false, err
		}
	}
	return spec, activeSource, tempSwitched, nil
}

func (s *Service) executeInstallTask(ctx context.Context, spec AppSpec, taskID, activeSource string, tempSwitched bool, opts InstallOptions) (TaskStatus, error) {
	defer s.releaseTaskSlot(spec.ID, taskID)

	var installErr error
	if spec.InstallKind == InstallKindAPT {
		installErr = s.installFromAPT(ctx, spec, taskID)
	} else {
		installErr = s.installFromManifest(ctx, spec, taskID, activeSource)
	}

	if installErr != nil {
		var appErr *AppError
		if errors.As(installErr, &appErr) {
			final := s.updateTask(taskID, func(t *TaskStatus) {
				t.State = "failed"
				t.Step = "已中止"
				t.Message = appErr.Message
				t.ErrorCode = appErr.Code
				t.Detail = appErr.Detail
				t.ActionLabel = appErr.ActionLabel
				t.ActionTarget = appErr.ActionTarget
				t.FailedSource = appErr.FailedSource
				t.SuggestedFallback = appErr.SuggestedFallback
			})
			return final, appErr
		}
		final := s.updateTask(taskID, func(t *TaskStatus) {
			t.State = "failed"
			t.Step = "安装失败"
			t.Message = installErr.Error()
			t.ErrorCode = "INSTALL_FAILED"
		})
		return final, &AppError{
			Code:       "INSTALL_FAILED",
			Message:    installErr.Error(),
			HTTPStatus: 500,
		}
	}

	final, _ := s.GetTask(taskID)
	if s.Audit != nil {
		detail := fmt.Sprintf("安装 %s（版本：%s，来源：%s，验签：%v，SHA-256：%v）",
			spec.Name, final.Version, final.Source, final.ManifestVerified, final.SHA256Verified)
		if tempSwitched {
			detail += " [用户已确认临时切源]"
		}
		_ = s.Audit.Log(ctx, opts.Actor, opts.ClientIP, "appstore", "app_installed", detail)
	}
	return final, nil
}

// StartInstall 校验前置条件并异步启动后台安装任务，立即返回 running 状态（防止低配机触发 HTTP WriteTimeout）。
func (s *Service) StartInstall(ctx context.Context, id string, opts InstallOptions) (TaskStatus, error) {
	spec, activeSource, tempSwitched, err := s.prepareInstall(ctx, id, opts)
	if err != nil {
		return TaskStatus{}, err
	}
	task, err := s.tryReserveTask(spec, "install", activeSource, tempSwitched, nil)
	if err != nil {
		return task, err
	}

	timeout := taskTimeoutManifest
	if spec.InstallKind == InstallKindAPT {
		timeout = taskTimeoutAPT
	}
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.updateTask(task.ID, func(t *TaskStatus) {
					t.State = "failed"
					t.Step = "安装异常中断"
					t.ErrorCode = "INSTALL_PANIC"
					t.Message = fmt.Sprintf("后台安装任务出现异常：%v", rec)
				})
				s.releaseTaskSlot(spec.ID, task.ID)
			}
		}()
		bgCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_, _ = s.executeInstallTask(bgCtx, spec, task.ID, activeSource, tempSwitched, opts)
	}()
	return task, nil
}

// InstallApp 同步执行前置自检、清单验签、下载验哈希、安全解压、1C1G 默认配置与服务部署。
// 首选源失败绝不静默切源，立即返回 ErrCodeSourceUnreachable 并附带建议备选源。
func (s *Service) InstallApp(ctx context.Context, id string, opts InstallOptions) (TaskStatus, error) {
	spec, activeSource, tempSwitched, err := s.prepareInstall(ctx, id, opts)
	if err != nil {
		return TaskStatus{}, err
	}
	task, err := s.tryReserveTask(spec, "install", activeSource, tempSwitched, nil)
	if err != nil {
		return task, err
	}
	return s.executeInstallTask(ctx, spec, task.ID, activeSource, tempSwitched, opts)
}

const (
	chromiumPrefPath    = "/etc/apt/preferences.d/vpshub-chromium.pref"
	chromiumBinPath     = "/usr/bin/chromium"
	chromiumPrefContent = `Package: *
Pin: release o=LP-PPA-xtradeb-apps
Pin-Priority: 100

Package: chromium*
Pin: release o=LP-PPA-xtradeb-apps
Pin-Priority: 700
`
)

// detectOSID 解析 /etc/os-release 中的发行版 ID（小写，例如 "debian" 或 "ubuntu"）。
func (s *Service) detectOSID() string {
	if s.OSIDProbe != nil {
		return strings.ToLower(strings.TrimSpace(s.OSIDProbe()))
	}
	b, err := os.ReadFile(s.targetPath("/etc/os-release"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			val := strings.TrimPrefix(line, "ID=")
			val = strings.Trim(val, `"'`)
			return strings.ToLower(strings.TrimSpace(val))
		}
	}
	return ""
}

// verifyNativeChromiumBinary 检查 /usr/bin/chromium 存在且不是 Snap 包装脚本。
func (s *Service) verifyNativeChromiumBinary() error {
	p := s.targetPath(chromiumBinPath)
	fi, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("未检测到 %s，原生 .deb 版 Chromium 可能未正确安装", chromiumBinPath)
		}
		return fmt.Errorf("检查 %s 失败：%w", chromiumBinPath, err)
	}
	if fi.IsDir() {
		return fmt.Errorf("%s 异常为目录而非可执行文件", chromiumBinPath)
	}
	isSnap, err := isSnapChromiumWrapper(p, s.RootDir)
	if err != nil {
		return fmt.Errorf("无法读取 %s 以校验是否为 Snap 包装脚本：%w", chromiumBinPath, err)
	}
	if isSnap {
		return fmt.Errorf("检测到 %s 为 Snap 包装脚本而非原生 .deb 二进制，已拦截（Snap 沙盒会阻断保活隔离区访问）", chromiumBinPath)
	}
	return nil
}

func (s *Service) runDpkgConfigure(ctx context.Context, taskID string) {
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在检查并修复 dpkg 状态"
		t.Progress = 12
		t.Message = "正在执行 dpkg --configure -a 自动兜底修复可能中断的安装状态..."
	})
	cfgCtx, cancel := context.WithTimeout(ctx, dpkgConfigureTimeout)
	defer cancel()
	_, _ = s.runCmd(cfgCtx, "env", "DEBIAN_FRONTEND=noninteractive", "dpkg", "--configure", "-a")
}

func (s *Service) installChromiumUbuntu(ctx context.Context, spec AppSpec, taskID string) error {
	// a) 清理可能卡住的 chromium-browser 过渡包，并修复中断的 dpkg 状态
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在清理 Snap 过渡包"
		t.Progress = 10
		t.Message = "检测到 Ubuntu 系统，正在清理可能卡住的 chromium-browser 过渡包..."
	})
	rmCtx, cancelRm := context.WithTimeout(ctx, dpkgConfigureTimeout)
	_, _ = s.runCmd(rmCtx, "env", "DEBIAN_FRONTEND=noninteractive", "dpkg", "--remove", "--force-remove-reinstreq", "chromium-browser")
	cancelRm()

	s.runDpkgConfigure(ctx, taskID)

	// b) 更新索引并安装 PPA 管理工具依赖
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在准备 PPA 添加工具"
		t.Progress = 25
		t.Message = "正在安装 software-properties-common、ca-certificates 与 gnupg..."
	})
	up1Ctx, cancelUp1 := context.WithTimeout(ctx, aptUpdateTimeout)
	out, err := s.runCmd(up1Ctx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-y", "-o", "Acquire::Retries=2")
	cancelUp1()
	if err != nil {
		return fmt.Errorf("APT 更新索引失败：%w (%s)", err, tailText(string(out), 300))
	}
	depCtx, cancelDep := context.WithTimeout(ctx, aptPPADepTimeout)
	out, err = s.runCmd(depCtx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", "-o", "Acquire::Retries=2", "software-properties-common", "ca-certificates", "gnupg")
	cancelDep()
	if err != nil {
		return fmt.Errorf("安装 PPA 工具依赖失败：%w (%s)", err, tailText(string(out), 300))
	}

	// c) 添加原生 .deb 版 Chromium PPA 源
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在添加 xtradeb 原生源"
		t.Progress = 42
		t.Message = "正在添加原生 .deb 软件源 ppa:xtradeb/apps（绕开 Ubuntu Snap 沙盒）..."
	})
	ppaCtx, cancelPPA := context.WithTimeout(ctx, aptUpdateTimeout)
	out, err = s.runCmd(ppaCtx, "env", "DEBIAN_FRONTEND=noninteractive", "add-apt-repository", "-y", "ppa:xtradeb/apps")
	cancelPPA()
	if err != nil {
		return fmt.Errorf("添加 ppa:xtradeb/apps 失败：%w (%s)", err, tailText(string(out), 300))
	}

	// d) 写入 APT preference pinning：仅提升 chromium* 优先级，防止覆盖 Ubuntu 系统其他包
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在锁定软件源优先级"
		t.Progress = 52
		t.Message = "正在写入 /etc/apt/preferences.d/vpshub-chromium.pref（仅对 chromium* 提升 xtradeb 优先级）..."
	})
	prefDst := s.targetPath(chromiumPrefPath)
	if err := os.MkdirAll(filepath.Dir(prefDst), 0o755); err != nil {
		return fmt.Errorf("创建 APT preferences 目录失败：%w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    prefDst,
		Content: []byte(chromiumPrefContent),
		Perm:    0o644,
	}); err != nil {
		return fmt.Errorf("写入 %s 失败：%w", chromiumPrefPath, err)
	}

	// 刷新索引并安装原生 .deb 版 Chromium 与中文字体运行库
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在更新 PPA 索引"
		t.Progress = 62
		t.Message = "正在刷新 APT 软件索引以拉取原生 .deb 版 Chromium..."
	})
	up2Ctx, cancelUp2 := context.WithTimeout(ctx, aptUpdateTimeout)
	out, err = s.runCmd(up2Ctx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-y", "-o", "Acquire::Retries=2")
	cancelUp2()
	if err != nil {
		return fmt.Errorf("添加 PPA 后更新 APT 索引失败：%w (%s)", err, tailText(string(out), 300))
	}

	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在安装原生 Chromium"
		t.Progress = 78
		t.Message = fmt.Sprintf("正在安装：%s", strings.Join(spec.APTPackages, " "))
	})
	installArgs := append([]string{"DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", "-o", "Acquire::Retries=2"}, spec.APTPackages...)
	instCtx, cancelInst := context.WithTimeout(ctx, aptInstallTimeout)
	out, err = s.runCmd(instCtx, "env", installArgs...)
	cancelInst()
	if err != nil {
		return fmt.Errorf("APT 安装原生 Chromium 失败：%w (%s)", err, tailText(string(out), 400))
	}

	// e) 校验 /usr/bin/chromium 存在且不是 Snap 包装脚本
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在校验原生 Chromium 二进制"
		t.Progress = 92
		t.Message = "正在校验 /usr/bin/chromium 存在且非 Snap 包装脚本..."
	})
	if err := s.verifyNativeChromiumBinary(); err != nil {
		return err
	}
	return nil
}

func (s *Service) installFromAPT(ctx context.Context, spec AppSpec, taskID string) error {
	if spec.ID == "chromium" && s.detectOSID() == "ubuntu" {
		if err := s.installChromiumUbuntu(ctx, spec, taskID); err != nil {
			return err
		}
	} else {
		// 安装前先兜底修复可能中断的 dpkg 状态
		s.runDpkgConfigure(ctx, taskID)

		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在更新 APT 软件索引"
			t.Progress = 25
			t.Message = fmt.Sprintf("正在通过系统 APT 官方源准备安装 %s...", spec.Name)
		})
		updateCtx, cancel1 := context.WithTimeout(ctx, aptUpdateTimeout)
		defer cancel1()
		if out, err := s.runCmd(updateCtx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-y", "-o", "Acquire::Retries=2"); err != nil {
			return fmt.Errorf("APT 更新索引失败：%w (%s)", err, tailText(string(out), 300))
		}

		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在安装系统软件包"
			t.Progress = 65
			t.Message = fmt.Sprintf("正在安装：%s", strings.Join(spec.APTPackages, " "))
		})
		args := append([]string{"DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", "-o", "Acquire::Retries=2"}, spec.APTPackages...)
		installCtx, cancel2 := context.WithTimeout(ctx, aptInstallTimeout)
		defer cancel2()
		if out, err := s.runCmd(installCtx, "env", args...); err != nil {
			return fmt.Errorf("APT 安装 %s 失败：%w (%s)", spec.Name, err, tailText(string(out), 400))
		}

		if spec.ID == "chromium" {
			s.updateTask(taskID, func(t *TaskStatus) {
				t.Step = "正在校验原生 Chromium 二进制"
				t.Progress = 92
				t.Message = "正在校验 /usr/bin/chromium 存在且非 Snap 包装脚本..."
			})
			if err := s.verifyNativeChromiumBinary(); err != nil {
				return err
			}
		}
	}

	if spec.HasService && spec.Unit != "" {
		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在启用服务"
			t.Progress = 94
			t.Message = fmt.Sprintf("正在启动并设置 %s 开机自启...", spec.Unit)
		})
		_ = sysops.ControlUnitWithRunner(ctx, spec.Unit, "start", s.SysRunner)
	}

	ver := s.readInstalledVersion(ctx, spec)
	if ver == "" {
		ver = spec.TargetVersion
	}
	if s.Store != nil {
		_ = s.Store.SetSetting(ctx, "appstore.version."+spec.ID, ver)
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "succeeded"
		t.Step = "安装完成"
		t.Progress = 100
		t.Version = ver
		if spec.ID == "chromium" && s.detectOSID() == "ubuntu" {
			t.Message = "Chromium 原生 .deb 版已通过 xtradeb PPA 安装并校验完成。"
		} else {
			t.Message = fmt.Sprintf("%s 已通过系统 APT 安装完成。", spec.Name)
		}
	})
	return nil
}

func (s *Service) installFromManifest(ctx context.Context, spec AppSpec, taskID, source string) error {
	if s.Downloader == nil {
		return errors.New("下载器未初始化（缺少 Ed25519 公钥配置）")
	}

	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "拉取清单并执行 Ed25519 验签"
		t.Progress = 15
		t.Message = fmt.Sprintf("正在从 [%s] 拉取 deps-manifest.json 与签名...", source)
	})
	manifest, _, err := s.Downloader.FetchAndVerifyDepsManifest(ctx, source)
	if err != nil {
		return classifyVerifyError(err, source)
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.ManifestVerified = true
		t.Step = "匹配软件包资产"
		t.Progress = 30
		t.Message = fmt.Sprintf("清单 Ed25519 验签通过（来源：%s），正在匹配 %s/%s...", source, spec.ID, s.arch())
	})

	pkg, asset, err := manifest.FindAsset(spec.ID, s.arch())
	if err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "vpshub-appstore-*")
	if err != nil {
		return fmt.Errorf("创建临时工作目录失败: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	dlPath := filepath.Join(tmpDir, filepath.Base(asset.Filename))
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "下载安装包并校验 SHA-256"
		t.Progress = 50
		t.Version = pkg.Version
		t.Message = fmt.Sprintf("正在从 [%s] 下载 %s（%s）...", source, spec.Name, pkg.Version)
	})
	digest, err := s.Downloader.DownloadAndVerifyFile(
		ctx,
		source,
		asset.AlwaysdataPath,
		asset.GitHubPath,
		asset.SHA256,
		asset.SizeBytes,
		dlPath,
	)
	if err != nil {
		return classifyVerifyError(err, source)
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.SHA256Verified = true
		t.SHA256 = digest
		t.Step = "解压并部署文件"
		t.Progress = 72
		t.Message = fmt.Sprintf("SHA-256 校验通过，正在部署 %s...", spec.Name)
	})

	if err := s.deployPackage(ctx, spec, dlPath, tmpDir); err != nil {
		return err
	}

	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "写入默认配置与服务单元"
		t.Progress = 86
		t.Message = "正在应用 1C1G 低内存安全默认值..."
	})
	startedNote, err := s.configureAndRegister(ctx, spec)
	if err != nil {
		return err
	}

	if s.Store != nil {
		_ = s.Store.SetSetting(ctx, "appstore.version."+spec.ID, pkg.Version)
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "succeeded"
		t.Step = "安装完成"
		t.Progress = 100
		t.Version = pkg.Version
		t.Message = fmt.Sprintf("%s %s 安装并校验完成（来源：%s）。%s", spec.Name, pkg.Version, source, startedNote)
	})
	return nil
}

func classifyVerifyError(err error, source string) error {
	var srcErr *verify.SourceError
	if errors.As(err, &srcErr) {
		return &AppError{
			Code:              ErrCodeSourceUnreachable,
			Message:           srcErr.Error(),
			HTTPStatus:        502,
			FailedSource:      srcErr.Source,
			SuggestedFallback: srcErr.SuggestedFallback,
			Detail:            srcErr.Reason,
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "签名") || strings.Contains(msg, "SHA-256") || strings.Contains(msg, "大小校验") {
		return &AppError{
			Code:       ErrCodeSecurityVerifyFailed,
			Message:    "安全校验未通过，已硬拦截安装：" + msg,
			HTTPStatus: 422,
			Detail:     fmt.Sprintf("来源 %s 的文件未通过完整性/签名校验，出于安全考虑禁止自动切源。", source),
		}
	}
	return err
}

func (s *Service) deployPackage(ctx context.Context, spec AppSpec, archivePath, tmpDir string) error {
	if spec.ID == "acme" {
		return s.deployAcme(ctx, spec, archivePath, tmpDir)
	}

	extractDir := filepath.Join(tmpDir, "extract")
	if err := extractSafeOrSingle(archivePath, extractDir, spec.BinaryNames); err != nil {
		return fmt.Errorf("解压 %s 安装包失败: %w", spec.Name, err)
	}

	mainBin, err := findExtractedBinary(extractDir, spec.BinaryNames)
	if err != nil {
		return fmt.Errorf("未在 %s 安装包中找到可执行文件: %w", spec.Name, err)
	}
	destBin := s.targetPath(spec.BinaryPath)
	if err := installFileAtomic(mainBin, destBin, 0o755); err != nil {
		return fmt.Errorf("部署 %s 主程序失败: %w", spec.Name, err)
	}

	// 部署附属二进制（例如 PHP 的 cli `php`）
	for _, extra := range spec.ExtraBinaries {
		extraSrc, err := findExtractedBinary(extractDir, []string{extra})
		if err != nil {
			continue
		}
		destExtra := filepath.Join(filepath.Dir(destBin), extra)
		if err := installFileAtomic(extraSrc, destExtra, 0o755); err != nil {
			return fmt.Errorf("部署 %s 附属命令 %s 失败: %w", spec.Name, extra, err)
		}
	}

	// 部署附加 .dat 资源（如 Xray geoip/geosite）
	if spec.ShareDir != "" {
		shareDest := s.targetPath(spec.ShareDir)
		_ = os.MkdirAll(shareDest, 0o755)
		_ = copyDatFiles(extractDir, shareDest)
	}
	return nil
}

func (s *Service) deployAcme(ctx context.Context, spec AppSpec, archivePath, tmpDir string) error {
	extractDir := filepath.Join(tmpDir, "acme-extract")
	if err := extractSafeOrSingle(archivePath, extractDir, []string{"acme.sh"}); err != nil {
		return fmt.Errorf("解压 acme.sh 失败: %w", err)
	}
	acmeScript, err := findExtractedBinary(extractDir, []string{"acme.sh"})
	if err != nil {
		return err
	}
	srcRoot := filepath.Dir(acmeScript)
	destRoot := s.targetPath(spec.InstallDir)
	if err := copyDirRecursive(srcRoot, destRoot); err != nil {
		return fmt.Errorf("复制 acme.sh 至 %s 失败: %w", destRoot, err)
	}
	_ = os.Chmod(destRoot, 0o700)
	destBin := s.targetPath(spec.BinaryPath)
	_ = os.Chmod(destBin, 0o755)
	if accInfo, statErr := os.Stat(filepath.Join(destRoot, "account.conf")); statErr == nil && !accInfo.IsDir() {
		_ = os.Chmod(filepath.Join(destRoot, "account.conf"), 0o600)
	}

	// 确保独立证书输出目录存在（严禁直接引用 ~/.acme.sh 内部路径）
	_ = os.MkdirAll(s.targetPath("/etc/ssl/vpshub"), 0o755)

	// 切换到 Let's Encrypt 作为默认 CA（避开 ZeroSSL 注册邮箱坑）并尝试安装系统级 cron 续签任务
	if s.RootDir == "" {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if out, caErr := s.runCmdWithEnv(cctx, []string{"HOME=/root"}, destBin, "--home", destRoot, "--set-default-ca", "--server", "letsencrypt"); caErr != nil {
			return fmt.Errorf("初始化 acme.sh 默认 CA 失败: %v（%s）", caErr, strings.TrimSpace(string(out)))
		}
		cronCtx, cronCancel := context.WithTimeout(ctx, 15*time.Second)
		defer cronCancel()
		_, _ = s.runCmdWithEnv(cronCtx, []string{"HOME=/root"}, destBin, "--home", destRoot, "--install-cronjob")
	}
	return nil
}

func (s *Service) configureAndRegister(ctx context.Context, spec AppSpec) (string, error) {
	// 创建所有配置与数据目录
	for _, dir := range spec.DataDirs {
		mode := os.FileMode(0o755)
		if spec.ID == "dae" {
			mode = 0o700
		}
		if err := os.MkdirAll(s.targetPath(dir), mode); err != nil {
			return "", fmt.Errorf("创建目录 %s 失败: %w", dir, err)
		}
	}

	switch spec.ID {
	case "php":
		return s.configurePHP(ctx, spec)
	case "dae":
		confPath := s.targetPath("/etc/dae/config.dae")
		if _, err := os.Stat(confPath); err == nil {
			_ = os.Chmod(confPath, 0o600)
		}
		if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
			Description:     "dae transparent proxy (VPS Hub v1.1.0)",
			ExecStart:       spec.BinaryPath + " run -c /etc/dae/config.dae",
			ExecReload:      spec.BinaryPath + " reload",
			OOMScoreAdjust:  spec.OOMScore,
			Restart:         "on-failure",
			LimitNOFILE:     65536,
			NoNewPrivileges: false,
		}); err != nil {
			return "", err
		}
		return "待在「分流与防超额」完成配置后启动（配置目录已准备，config.dae 将锁定 0600）。", nil
	case "hysteria":
		if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
			Description:         "Hysteria 2 Server (VPS Hub)",
			ConditionPathExists: "/etc/hysteria/config.yaml",
			ExecStart:           spec.BinaryPath + " server -c /etc/hysteria/config.yaml",
			Environment:         []string{"HYSTERIA_DISABLE_UPDATE_CHECK=1"},
			OOMScoreAdjust:      spec.OOMScore,
			Restart:             "on-failure",
			LimitNOFILE:         65536,
		}); err != nil {
			return "", err
		}
		return "待在「代理服务」绑定证书与节点参数后启动（已加 ConditionPathExists 防空配置重启风暴）。", nil
	case "teldrive":
		if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
			Description:         "Teldrive 2.0 (VPS Hub 2.0.17)",
			ConditionPathExists: "/etc/teldrive/config.toml",
			WorkingDirectory:    "/var/lib/teldrive",
			Environment: []string{
				`"HOME=/var/lib/teldrive"`,
				`"XDG_CACHE_HOME=/var/lib/teldrive/.cache"`,
			},
			ExecStart:      spec.BinaryPath + " run --config /etc/teldrive/config.toml",
			OOMScoreAdjust: spec.OOMScore,
			Restart:        "on-failure",
			LimitNOFILE:    65536,
		}); err != nil {
			return "", err
		}
		return "待在 M4「网盘与离线下载」四步向导填写数据库与密钥后启动。", nil
	case "rclone":
		if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
			Description:         "Rclone WebDAV Bridge for Teldrive 2.0 (VPS Hub)",
			After:               []string{"network-online.target", "teldrive.service"},
			ConditionPathExists: "/etc/rclone/rclone.conf",
			WorkingDirectory:    "/var/lib/rclone",
			Environment: []string{
				`"HOME=/var/lib/rclone"`,
				`"XDG_CACHE_HOME=/var/lib/rclone/.cache"`,
			},
			ExecStart:      spec.BinaryPath + " serve webdav teldrive: --config /etc/rclone/rclone.conf --addr 127.0.0.1:5245 --buffer-size 16M --htpasswd /etc/rclone/webdav.htpasswd",
			OOMScoreAdjust: spec.OOMScore,
			Restart:        "on-failure",
			LimitNOFILE:    65536,
			ExtraService: []string{
				"EnvironmentFile=-/etc/rclone/webdav.env",
			},
		}); err != nil {
			return "", err
		}
		return "待在 M4「网盘与离线下载」核对透明表单并填入 api_key 后启动。", nil
	case "openlist":
		if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
			Description:      "OpenList (VPS Hub v4.2.10 musl)",
			After:            []string{"network-online.target", "rclone-webdav.service"},
			WorkingDirectory: "/opt/openlist",
			Environment: []string{
				`"HOME=/opt/openlist"`,
			},
			ExecStart:      spec.BinaryPath + " server --data /opt/openlist/data",
			OOMScoreAdjust: spec.OOMScore,
			Restart:        "on-failure",
			LimitNOFILE:    65536,
		}); err != nil {
			return "", err
		}
		return "已准备 musl 静态版与本机运行目录；建议在 M4 先绑定域名后再打开网页自助设置账号密码。", nil
	case "aria2":
		if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
			Description:         "Aria2 Offline Downloader (VPS Hub 1.37.0)",
			ConditionPathExists: "/etc/aria2/aria2.conf",
			WorkingDirectory:    "/var/lib/aria2",
			Environment: []string{
				`"HOME=/var/lib/aria2"`,
			},
			ExecStart:      spec.BinaryPath + " --conf-path=/etc/aria2/aria2.conf",
			OOMScoreAdjust: spec.OOMScore,
			MemoryHigh:     "256M",
			MemoryMax:      "384M",
			Restart:        "on-failure",
			LimitNOFILE:    32768,
		}); err != nil {
			return "", err
		}
		return "待在 M4「网盘与离线下载」生成随机 RPC 密钥与会话文件后启动。", nil
	case "acme":
		return "默认 CA 已切换为 Let's Encrypt；后续在「SSL 证书」零停机申请证书。", nil
	default:
		return "", nil
	}
}

func (s *Service) configurePHP(ctx context.Context, spec AppSpec) (string, error) {
	sockOwner := "www-data"
	sockGroup := "www-data"
	noteOwner := "www-data（当前系统未创建 caddy 用户，Caddy 以 root 运行可正常访问）"
	if s.hasUser("caddy") {
		sockOwner = "caddy"
		sockGroup = "caddy"
		noteOwner = "caddy:caddy"
	}
	fpmUser := "www-data"
	if !s.hasUser("www-data") {
		fpmUser = "nobody"
	}

	fpmConf := RenderPHPFPMConfig(fpmUser, fpmUser, sockOwner, sockGroup)
	phpIni := RenderPHPIniConfig()

	fpmPath := s.targetPath("/etc/php/8.3/php-fpm.conf")
	iniPath := s.targetPath("/etc/php/8.3/php.ini")

	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    fpmPath,
		Content: []byte(fpmConf),
		Perm:    0o644,
	}); err != nil {
		return "", fmt.Errorf("写入 php-fpm.conf 失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    iniPath,
		Content: []byte(phpIni),
		Perm:    0o644,
	}); err != nil {
		return "", fmt.Errorf("写入 php.ini 失败: %w", err)
	}

	// 真机细节：必须带 RuntimeDirectory=php + RuntimeDirectoryMode=0755，防止重启后 /run/php 消失导致启动失败
	if err := s.writeServiceUnit(ctx, spec, sysops.UnitTemplate{
		Description:    "PHP 8.3 FPM Static (VPS Hub 1C1G Profile)",
		ExecStart:      spec.BinaryPath + " --nodaemonize --fpm-config /etc/php/8.3/php-fpm.conf -c /etc/php/8.3/php.ini",
		OOMScoreAdjust: spec.OOMScore,
		Restart:        "on-failure",
		LimitNOFILE:    65536,
		ExtraService: []string{
			"RuntimeDirectory=php",
			"RuntimeDirectoryMode=0755",
		},
	}); err != nil {
		return "", err
	}

	if s.RootDir == "" {
		// 配置语法预检（失败不强行覆盖损坏服务）
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if out, err := s.runCmd(tctx, spec.BinaryPath, "-t", "-y", "/etc/php/8.3/php-fpm.conf", "-c", "/etc/php/8.3/php.ini"); err != nil {
			return "", fmt.Errorf("PHP-FPM 配置校验失败：%w (%s)", err, tailText(string(out), 300))
		}
		_ = sysops.ControlUnitWithRunner(ctx, spec.Unit, "restart", s.SysRunner)
	}
	return fmt.Sprintf("已写入 1C1G 配置（pm=ondemand、max_children=3、memory_limit=256M，Socket 属主 %s）并配置 RuntimeDirectory=php。", noteOwner), nil
}

// RenderPHPFPMConfig 生成 PHP 8.3.38 1C1G 低内存安全配置（严格对齐配置手册 §5.1）。
func RenderPHPFPMConfig(user, group, listenOwner, listenGroup string) string {
	return fmt.Sprintf(`; Generated by VPS Hub appstore (PHP 8.3.38 1C1G Profile)
[global]
pid = /run/php/php8.3-fpm.pid
error_log = /var/log/php8.3-fpm.log

[www]
user = %s
group = %s
listen = /run/php/php8.3-fpm.sock
listen.owner = %s
listen.group = %s
listen.mode = 0660

pm = ondemand
pm.max_children = 3
pm.process_idle_timeout = 10s
pm.max_requests = 500
`, user, group, listenOwner, listenGroup)
}

// RenderPHPIniConfig 生成 PHP 8.3.38 1C1G 优化 ini（保障高清手机照片直转 WebP 不报错）。
func RenderPHPIniConfig() string {
	return `; Generated by VPS Hub appstore (PHP 8.3.38 1C1G Profile)
memory_limit = 256M
upload_max_filesize = 32M
post_max_size = 36M
max_execution_time = 60
expose_php = Off

opcache.enable = 1
opcache.memory_consumption = 64
opcache.interned_strings_buffer = 8
opcache.max_accelerated_files = 4000
opcache.revalidate_freq = 60
`
}

func (s *Service) writeServiceUnit(ctx context.Context, spec AppSpec, tmpl sysops.UnitTemplate) error {
	content, err := sysops.RenderUnitTemplate(tmpl)
	if err != nil {
		return fmt.Errorf("生成 %s 服务单元失败: %w", spec.Unit, err)
	}
	unitPath := s.targetPath(filepath.Join("/etc/systemd/system", spec.Unit))
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    unitPath,
		Content: []byte(content),
		Perm:    0o644,
	}); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", unitPath, err)
	}
	if s.RootDir == "" {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, _ = s.runCmd(rctx, "systemctl", "daemon-reload")
		// Hysteria 2 若尚未生成配置文件，仅执行 daemon-reload，避免无配置时开机自启/立即启动触发崩溃重启风暴
		if spec.ID != "hysteria" {
			_, _ = s.runCmd(rctx, "systemctl", "enable", spec.Unit)
		} else if _, statErr := os.Stat("/etc/hysteria/config.yaml"); statErr == nil {
			_, _ = s.runCmd(rctx, "systemctl", "enable", spec.Unit)
		}
	}
	return nil
}

// ControlApp 执行启停/重启操作（严格白名单校验）。
func (s *Service) ControlApp(ctx context.Context, id, action, actor, clientIP string) (sysops.UnitStatus, error) {
	spec, ok := LookupApp(id)
	if !ok {
		return sysops.UnitStatus{}, &AppError{Code: "APP_NOT_FOUND", Message: fmt.Sprintf("未找到应用 %q", id), HTTPStatus: 404}
	}
	if !spec.HasService || spec.Unit == "" {
		return sysops.UnitStatus{}, &AppError{Code: "NO_SERVICE", Message: fmt.Sprintf("%s 为命令行工具，无常驻 systemd 服务", spec.Name), HTTPStatus: 400}
	}
	act, err := sysops.ValidateControlAction(action)
	if err != nil {
		return sysops.UnitStatus{}, &AppError{Code: "INVALID_ACTION", Message: err.Error(), HTTPStatus: 400}
	}
	if err := sysops.ControlUnitWithRunner(ctx, spec.Unit, act, s.SysRunner); err != nil {
		return sysops.UnitStatus{}, &AppError{Code: "CONTROL_FAILED", Message: err.Error(), HTTPStatus: 500}
	}
	if s.Audit != nil {
		_ = s.Audit.Log(ctx, actor, clientIP, "appstore", "service_"+act, fmt.Sprintf("对 %s（%s）执行 %s", spec.Name, spec.Unit, act))
	}
	st, _ := sysops.QueryUnitStatusWithRunner(ctx, spec.Unit, s.SysRunner)
	return st, nil
}

// StartUninstall 校验前置条件并异步启动后台卸载任务，立即返回 running 状态。
func (s *Service) StartUninstall(ctx context.Context, id string, keepData bool, actor, clientIP string) (TaskStatus, error) {
	spec, ok := LookupApp(id)
	if !ok {
		return TaskStatus{}, &AppError{Code: "APP_NOT_FOUND", Message: fmt.Sprintf("未找到应用 %q", id), HTTPStatus: 404}
	}
	if spec.IsBase {
		return TaskStatus{}, &AppError{Code: "BASE_PROTECTED", Message: fmt.Sprintf("%s 为面板核心底座组件，禁止在软件商城中卸载。", spec.Name), HTTPStatus: 403}
	}
	src := "local"
	if spec.InstallKind == InstallKindAPT {
		src = "apt"
	}
	kd := keepData
	task, err := s.tryReserveTask(spec, "uninstall", src, false, &kd)
	if err != nil {
		return task, err
	}

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.updateTask(task.ID, func(t *TaskStatus) {
					t.State = "failed"
					t.Step = "卸载异常中断"
					t.ErrorCode = "UNINSTALL_PANIC"
					t.Message = fmt.Sprintf("后台卸载任务出现异常：%v", rec)
				})
				s.releaseTaskSlot(spec.ID, task.ID)
			}
		}()
		bgCtx, cancel := context.WithTimeout(context.Background(), taskTimeoutUninstall)
		defer cancel()
		_ = s.executeUninstallTask(bgCtx, spec, task.ID, keepData, actor, clientIP)
	}()
	return task, nil
}

// UninstallApp 安全卸载软件商城应用（默认保留配置与数据，严禁卸载底座 Xray/Caddy）。
func (s *Service) UninstallApp(ctx context.Context, id string, keepData bool, actor, clientIP string) error {
	spec, ok := LookupApp(id)
	if !ok {
		return &AppError{Code: "APP_NOT_FOUND", Message: fmt.Sprintf("未找到应用 %q", id), HTTPStatus: 404}
	}
	if spec.IsBase {
		return &AppError{Code: "BASE_PROTECTED", Message: fmt.Sprintf("%s 为面板核心底座组件，禁止在软件商城中卸载。", spec.Name), HTTPStatus: 403}
	}
	src := "local"
	if spec.InstallKind == InstallKindAPT {
		src = "apt"
	}
	kd := keepData
	task, err := s.tryReserveTask(spec, "uninstall", src, false, &kd)
	if err != nil {
		return err
	}
	return s.executeUninstallTask(ctx, spec, task.ID, keepData, actor, clientIP)
}

func (s *Service) executeUninstallTask(ctx context.Context, spec AppSpec, taskID string, keepData bool, actor, clientIP string) error {
	defer s.releaseTaskSlot(spec.ID, taskID)

	failTask := func(err error) error {
		var appErr *AppError
		code := "UNINSTALL_FAILED"
		msg := err.Error()
		if errors.As(err, &appErr) {
			code = appErr.Code
			msg = appErr.Message
		}
		s.updateTask(taskID, func(t *TaskStatus) {
			t.State = "failed"
			t.Step = "卸载失败"
			t.ErrorCode = code
			t.Message = msg
		})
		return err
	}

	if spec.HasService && spec.Unit != "" {
		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在停止服务"
			t.Progress = 20
			t.Message = fmt.Sprintf("正在停止并移除服务单元 %s...", spec.Unit)
		})
		_ = sysops.ControlUnitWithRunner(ctx, spec.Unit, "stop", s.SysRunner)
		if s.RootDir == "" {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = s.runCmd(dctx, "systemctl", "disable", spec.Unit)
			cancel()
		}
		_ = os.Remove(s.targetPath(filepath.Join("/etc/systemd/system", spec.Unit)))
		if s.RootDir == "" {
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = s.runCmd(rctx, "systemctl", "daemon-reload")
			cancel()
		}
	}

	if spec.InstallKind == InstallKindAPT {
		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在卸载系统软件包"
			t.Progress = 50
			t.Message = fmt.Sprintf("正在通过 APT 卸载 %s...", spec.Name)
		})
		actx, cancel := context.WithTimeout(ctx, aptUninstallTimeout)
		defer cancel()
		cmd := "remove"
		if !keepData {
			cmd = "purge"
		}
		pkgs := s.resolveAPTUninstallPackages(ctx, spec)
		args := append([]string{"DEBIAN_FRONTEND=noninteractive", "apt-get", cmd, "-y"}, pkgs...)
		if out, err := s.runCmd(actx, "env", args...); err != nil {
			return failTask(&AppError{Code: "UNINSTALL_FAILED", Message: fmt.Sprintf("卸载 %s 失败：%s", spec.Name, tailText(string(out), 300)), HTTPStatus: 500})
		}
		if s.SysRunner != nil || s.RootDir == "" {
			if known, remaining := s.listInstalledAPTPackages(ctx, aptQueryPatterns(spec)); known && len(remaining) > 0 {
				return failTask(&AppError{
					Code:       "UNINSTALL_FAILED",
					Message:    fmt.Sprintf("卸载 %s 未彻底完成，系统中仍残留已安装包：%s", spec.Name, strings.Join(remaining, ", ")),
					HTTPStatus: 500,
				})
			}
		}
	} else {
		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在移除程序文件"
			t.Progress = 65
			t.Message = fmt.Sprintf("正在移除 %s 可执行文件...", spec.Name)
		})
		if spec.ID == "acme" {
			if !keepData {
				_ = os.RemoveAll(s.targetPath(spec.InstallDir))
			} else {
				_ = os.Remove(s.targetPath(spec.BinaryPath))
			}
		} else {
			_ = os.Remove(s.targetPath(spec.BinaryPath))
			for _, extra := range spec.ExtraBinaries {
				_ = os.Remove(filepath.Join(filepath.Dir(s.targetPath(spec.BinaryPath)), extra))
			}
		}
	}

	if !keepData {
		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "正在清理配置与数据"
			t.Progress = 90
			t.Message = fmt.Sprintf("正在清理 %s 自有配置与数据目录...", spec.Name)
		})
		for _, dir := range spec.DataDirs {
			// 安全护栏：绝不误删 /var/www、/var/lib/vpshub 或系统根目录
			clean := filepath.Clean(dir)
			if clean == "/" || clean == "/etc" || clean == "/var" || strings.HasPrefix(clean, "/var/www") || strings.HasPrefix(clean, "/var/lib/vpshub") {
				continue
			}
			// acme 卸载时保留独立证书目录 /etc/ssl/vpshub 以免影响仍在运行的网站或代理
			if spec.ID == "acme" && clean == "/etc/ssl/vpshub" {
				continue
			}
			_ = os.RemoveAll(s.targetPath(clean))
		}
	}

	if s.Store != nil {
		_ = s.Store.SetSetting(ctx, "appstore.version."+spec.ID, "")
	}
	msg := fmt.Sprintf("已卸载 %s 并保留配置与数据", spec.Name)
	mode := "保留数据"
	if !keepData {
		msg = fmt.Sprintf("已卸载 %s 并清理自有配置与数据", spec.Name)
		mode = "清理数据"
	}
	if s.Audit != nil {
		_ = s.Audit.Log(ctx, actor, clientIP, "appstore", "app_uninstalled", fmt.Sprintf("已卸载 %s（%s）", spec.Name, mode))
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "succeeded"
		t.Step = "卸载完成"
		t.Progress = 100
		t.Message = msg
	})
	return nil
}

// extractSafeOrSingle 安全解压 .tar.gz / .tgz / .zip，或将单二进制文件直接拷贝至 dstDir。
// 严格拦截任何 "../" 路径穿越与绝对路径条目。
func extractSafeOrSingle(srcPath, dstDir string, binaryNames []string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	lower := strings.ToLower(srcPath)
	switch {
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return extractTarGzSafe(srcPath, dstDir)
	case strings.HasSuffix(lower, ".zip"):
		return extractZipSafe(srcPath, dstDir)
	default:
		// 单文件直下（如 hysteria-linux-amd64）
		name := "bin"
		if len(binaryNames) > 0 {
			name = binaryNames[0]
		}
		return installFileAtomic(srcPath, filepath.Join(dstDir, name), 0o755)
	}
}

func safeJoin(baseDir, entryName string) (string, error) {
	cleaned := filepath.Clean(entryName)
	if cleaned == "." {
		return baseDir, nil
	}
	if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || cleaned == ".." {
		return "", fmt.Errorf("检测到不安全的压缩包路径（已拦截路径穿越）：%q", entryName)
	}
	full := filepath.Join(baseDir, cleaned)
	rel, err := filepath.Rel(baseDir, full)
	if err != nil || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return "", fmt.Errorf("检测到越界压缩包路径：%q", entryName)
	}
	return full, nil
}

func extractTarGzSafe(archivePath, dstDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		target, err := safeJoin(dstDir, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o755)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, maxExtractedFileBytes)); err != nil {
				_ = out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink, tar.TypeLink:
			// 出于安全考虑跳过符号链接/硬链接，防止链接逃逸
			continue
		}
	}
	return nil
}

func extractZipSafe(archivePath, dstDir string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, f := range r.File {
		target, err := safeJoin(dstDir, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, f.Mode().Perm()&0o755)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, maxExtractedFileBytes))
		_ = rc.Close()
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func findExtractedBinary(dir string, names []string) (string, error) {
	want := map[string]struct{}{}
	for _, n := range names {
		want[strings.ToLower(n)] = struct{}{}
	}
	var found string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if _, ok := want[strings.ToLower(d.Name())]; ok {
			found = path
			return io.EOF
		}
		return nil
	})
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if found == "" {
		return "", fmt.Errorf("未找到目标文件 %v", names)
	}
	return found, nil
}

func installFileAtomic(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

func copyDatFiles(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".dat") {
			return installFileAtomic(path, filepath.Join(dstDir, d.Name()), 0o644)
		}
		return nil
	})
}

func copyDirRecursive(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil || rel == "." {
			return nil
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		return installFileAtomic(path, target, mode)
	})
}

func tailText(s string, max int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= max {
		return trimmed
	}
	return trimmed[len(trimmed)-max:]
}
