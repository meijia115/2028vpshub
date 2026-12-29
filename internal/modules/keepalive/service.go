package keepalive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/heavylock"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
)

const (
	SettingKeyConfig = "keepalive.settings_json"

	ErrCodeLockBusy  = "LOCK_BUSY"
	ErrCodeAria2Busy = "ARIA2_BUSY"

	defaultRunTimeoutSec = 180
	defaultDeferMinutes  = 5
	maxAutoDefers        = 6
	keepRunsPerTask      = 50
)

// KeepaliveError 为带结构化错误码的保活业务错误（供前端弹窗或跳转引导）。
type KeepaliveError struct {
	HTTPStatus   int    `json:"-"`
	Code         string `json:"code"`
	Message      string `json:"error"`
	ActionLabel  string `json:"action_label,omitempty"`
	ActionTarget string `json:"action_target,omitempty"`
}

func (e *KeepaliveError) Error() string {
	return e.Message
}

// Settings 保存持久化在 settings 表中的 2Captcha 与调度公共配置。
type Settings struct {
	TwoCaptchaAPIKey  string `json:"two_captcha_api_key"`
	CaptchaTimeoutSec int    `json:"captcha_timeout_sec"`
	DeferMinutes      int    `json:"defer_minutes"`
	LastBalance       string `json:"last_balance,omitempty"`
	LastCheckedAt     string `json:"last_checked_at,omitempty"`
}

// SettingsView 返回给前端的脱敏配置视图。
type SettingsView struct {
	HasAPIKey         bool   `json:"has_api_key"`
	MaskedAPIKey      string `json:"masked_api_key"`
	CaptchaTimeoutSec int    `json:"captcha_timeout_sec"`
	DeferMinutes      int    `json:"defer_minutes"`
	LastBalance       string `json:"last_balance,omitempty"`
	LastCheckedAt     string `json:"last_checked_at,omitempty"`
}

// UpdateSettingsRequest 更新 2Captcha 与顺延配置请求。
type UpdateSettingsRequest struct {
	APIKey            string `json:"api_key"`
	ClearAPIKey       bool   `json:"clear_api_key"`
	CaptchaTimeoutSec int    `json:"captcha_timeout_sec"`
	DeferMinutes      int    `json:"defer_minutes"`
	Actor             string `json:"-"`
	ClientIP          string `json:"-"`
}

// TaskView 返回给前端的脱敏保活任务视图。
type TaskView struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	TemplateID        string            `json:"template_id"`
	TemplateName      string            `json:"template_name"`
	TemplateSource    string            `json:"template_source"`
	Enabled           bool              `json:"enabled"`
	ScheduleMode      string            `json:"schedule_mode"`
	ScheduleDays      []int             `json:"schedule_days"`
	IntervalDays      int               `json:"interval_days"`
	DayOfMonth        int               `json:"day_of_month"`
	DwellMinSec       int               `json:"dwell_min_sec"`
	DwellMaxSec       int               `json:"dwell_max_sec"`
	WindowStart       string            `json:"window_start"`
	WindowEnd         string            `json:"window_end"`
	Username          string            `json:"username"`
	SiteURL           string            `json:"site_url"`
	HasPassword       bool              `json:"has_password"`
	CheckURLOverride  string            `json:"check_url_override"`
	StepsOverride     []Step            `json:"steps_override,omitempty"`
	LastRunAt         string            `json:"last_run_at"`
	LastStatus        string            `json:"last_status"`
	LastMessage       string            `json:"last_message"`
	LastReusedSession bool              `json:"last_reused_session"`
	NextRunAt         string            `json:"next_run_at"`
	DeferCount        int               `json:"defer_count"`
	Running           bool              `json:"running"`
	Queued            bool              `json:"queued"`
	Profile           ProfileInfo       `json:"profile"`
	HasScreenshot     bool              `json:"has_screenshot"`
	CreatedAt         string            `json:"created_at"`
	UpdatedAt         string            `json:"updated_at"`
	ExtraFields       map[string]string `json:"extra_fields,omitempty"`
}

// SaveTaskRequest 新建或编辑任务请求。
type SaveTaskRequest struct {
	Name             string            `json:"name"`
	TemplateID       string            `json:"template_id"`
	Enabled          bool              `json:"enabled"`
	ScheduleMode     string            `json:"schedule_mode"`
	ScheduleDays     []int             `json:"schedule_days"`
	IntervalDays     int               `json:"interval_days"`
	DayOfMonth       int               `json:"day_of_month"`
	DwellMinSec      int               `json:"dwell_min_sec"`
	DwellMaxSec      int               `json:"dwell_max_sec"`
	WindowStart      string            `json:"window_start"`
	WindowEnd        string            `json:"window_end"`
	Username         string            `json:"username"`
	Password         string            `json:"password"` // 留空保留原值
	ClearPassword    bool              `json:"clear_password"`
	SiteURL          string            `json:"site_url"`
	CheckURLOverride string            `json:"check_url_override"`
	StepsOverride    []Step            `json:"steps_override"`
	ExtraFields      map[string]string `json:"extra_fields"`
	Actor            string            `json:"-"`
	ClientIP         string            `json:"-"`
}

// StatusSnapshot 返回「网站自动保活」页面完整初始化快照。
type StatusSnapshot struct {
	Environment  EnvCheckResult           `json:"environment"`
	HeavyLock    heavylock.StatusSnapshot `json:"heavy_lock"`
	Settings     SettingsView             `json:"settings"`
	Templates    []Template               `json:"templates"`
	PluginErrors []PluginError            `json:"plugin_errors"`
	PluginsDir   string                   `json:"plugins_dir"`
	Tasks        []TaskView               `json:"tasks"`
	RunningTask  string                   `json:"running_task,omitempty"`
	QueueLength  int                      `json:"queue_length"`
}

// AlertFn 对接 M3.1 notify.Service.SendAlert。
type AlertFn func(ctx context.Context, event, subject, body string, attachments ...notify.Attachment) error

// Aria2BusyFn 检查本机 Aria2 当前是否存在活跃下载任务。
type Aria2BusyFn func(ctx context.Context) (busy bool, detail string)

// BrowserLaunchFn 启动单个保活任务的浏览器会话（生产默认 LaunchChromium）。
type BrowserLaunchFn func(ctx context.Context, binaryPath, profileDir string, id DeviceIdentity, startTimeout time.Duration) (BrowserDriver, error)

// Service 管理模块 8 网站自动保活的全部状态、串行队列、调度器与告警联动。
type Service struct {
	Store             *store.Store
	Audit             *audit.Logger
	HeavyLock         *heavylock.Manager
	HostProbe         appstore.HostProbe
	ChromiumProbe     func() string
	Aria2BusyFn       Aria2BusyFn
	AlertFn           AlertFn
	LaunchFn          BrowserLaunchFn
	TwoCaptchaBaseURL string
	TwoCaptchaClient  *http.Client
	ProfilesRoot      string
	PluginsDir        string
	Now               func() time.Time
	PollEvery         time.Duration
	RandIntFn         func(int) int
	DwellSleepFn      func(ctx context.Context, d time.Duration) error

	mu          sync.Mutex
	runningTask string
	queue       []queuedJob
	queuedSet   map[string]bool
	wakeCh      chan struct{}
	stopCh      chan struct{}
	stopCtx     context.Context
	stopCancel  context.CancelFunc
	stopOnce    sync.Once
	wg          sync.WaitGroup
	started     bool
}

var extraFieldKeyRe = regexp.MustCompile(`^[a-zA-Z0-9_]{1,48}$`)

type queuedJob struct {
	taskID      string
	triggerMode string // scheduled | manual
}

// NewService 创建保活服务实例。
func NewService(st *store.Store, aud *audit.Logger, lock *heavylock.Manager) *Service {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	if lock == nil {
		lock = heavylock.New()
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &Service{
		Store:             st,
		Audit:             aud,
		HeavyLock:         lock,
		TwoCaptchaBaseURL: DefaultTwoCaptchaBaseURL,
		ProfilesRoot:      DefaultProfilesRoot,
		PluginsDir:        DefaultPluginsDir,
		PollEvery:         30 * time.Second,
		queuedSet:         make(map[string]bool),
		wakeCh:            make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
		stopCtx:           stopCtx,
		stopCancel:        stopCancel,
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) hostFacts() appstore.HostFacts {
	if s.HostProbe != nil {
		return s.HostProbe()
	}
	return appstore.DetectHostFacts()
}

func (s *Service) chromiumPath() string {
	if s.ChromiumProbe != nil {
		return strings.TrimSpace(s.ChromiumProbe())
	}
	return DetectChromiumBinary()
}

func (s *Service) profilesRoot() string {
	if strings.TrimSpace(s.ProfilesRoot) != "" {
		return s.ProfilesRoot
	}
	return DefaultProfilesRoot
}

func (s *Service) pluginsDir() string {
	if strings.TrimSpace(s.PluginsDir) != "" {
		return s.PluginsDir
	}
	return DefaultPluginsDir
}

func (s *Service) launchBrowser(ctx context.Context, bin, profileDir string, id DeviceIdentity) (BrowserDriver, error) {
	if s.LaunchFn != nil {
		return s.LaunchFn(ctx, bin, profileDir, id, defaultChromiumStartTimeout)
	}
	sess, err := LaunchChromium(ctx, bin, profileDir, id, defaultChromiumStartTimeout)
	if err != nil {
		return nil, err
	}
	return &chromiumDriverAdapter{sess: sess}, nil
}

type chromiumDriverAdapter struct {
	sess *ChromiumSession
}

func (a *chromiumDriverAdapter) Navigate(ctx context.Context, targetURL string, waitLoad time.Duration) error {
	return a.sess.Client().Navigate(ctx, targetURL, waitLoad)
}
func (a *chromiumDriverAdapter) EvalString(ctx context.Context, expr string) (string, error) {
	return a.sess.Client().EvalString(ctx, expr)
}
func (a *chromiumDriverAdapter) CaptureScreenshot(ctx context.Context) ([]byte, error) {
	return a.sess.Client().CaptureScreenshot(ctx)
}
func (a *chromiumDriverAdapter) Close() {
	a.sess.Close()
}

// Start 启动单任务串行队列与定时窗口调度器。
func (s *Service) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	s.wg.Add(1)
	go s.loop()
}

// Stop 优雅停止调度器，取消正在执行的保活任务并等待其安全退出。
func (s *Service) Stop() {
	s.stopOnce.Do(func() {
		if s.stopCancel != nil {
			s.stopCancel()
		}
		close(s.stopCh)
	})
	s.wg.Wait()
}

func (s *Service) baseRunContext() context.Context {
	if s.stopCtx != nil {
		return s.stopCtx
	}
	return context.Background()
}

func (s *Service) signalWake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Service) loop() {
	defer s.wg.Done()
	interval := s.PollEvery
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		s.enqueueDueTasks()
		for {
			job, ok := s.popJob()
			if !ok {
				break
			}
			s.runJob(s.baseRunContext(), job)
			select {
			case <-s.stopCh:
				return
			default:
			}
		}

		select {
		case <-s.stopCh:
			return
		case <-s.wakeCh:
		case <-ticker.C:
		}
	}
}

func (s *Service) enqueueDueTasks() {
	if s.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tasks, err := s.Store.ListKeepaliveTasks(ctx)
	if err != nil {
		return
	}
	now := s.now().UTC()
	for _, t := range tasks {
		if !t.Enabled {
			continue
		}
		if strings.TrimSpace(t.NextRunAt) == "" {
			next := ComputeNextRunEx(now, t.ScheduleMode, t.ScheduleDays, t.IntervalDays, t.DayOfMonth, t.WindowStart, t.WindowEnd, s.RandIntFn)
			_ = s.Store.UpdateKeepaliveTaskRuntime(ctx, t.ID, t.LastRunAt, t.LastStatus, t.LastMessage, t.LastReusedSession, next.Format(time.RFC3339), t.DeferCount)
			continue
		}
		due, err := time.Parse(time.RFC3339, t.NextRunAt)
		if err != nil {
			continue
		}
		if !now.Before(due) {
			s.enqueue(t.ID, "scheduled")
		}
	}
}

func (s *Service) enqueue(taskID, mode string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runningTask == taskID || s.queuedSet[taskID] {
		return false
	}
	s.queue = append(s.queue, queuedJob{taskID: taskID, triggerMode: mode})
	s.queuedSet[taskID] = true
	return true
}

func (s *Service) popJob() (queuedJob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return queuedJob{}, false
	}
	job := s.queue[0]
	s.queue = s.queue[1:]
	delete(s.queuedSet, job.taskID)
	s.runningTask = job.taskID
	return job, true
}

func (s *Service) finishJob() {
	s.mu.Lock()
	s.runningTask = ""
	s.mu.Unlock()
}

// CheckEnv 返回当前系统资源与 Chromium 可用性自检。
func (s *Service) CheckEnv() EnvCheckResult {
	return EvaluateEnvironment(s.hostFacts(), s.chromiumPath())
}

// LoadSettings 读取 2Captcha 与公共调度设置。
func (s *Service) LoadSettings(ctx context.Context) (Settings, error) {
	cfg := Settings{
		CaptchaTimeoutSec: 120,
		DeferMinutes:      defaultDeferMinutes,
	}
	if s.Store == nil {
		return cfg, nil
	}
	raw, ok, err := s.Store.GetSetting(ctx, SettingKeyConfig)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return cfg, err
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	if cfg.CaptchaTimeoutSec < 20 || cfg.CaptchaTimeoutSec > 300 {
		cfg.CaptchaTimeoutSec = 120
	}
	if cfg.DeferMinutes < 2 || cfg.DeferMinutes > 30 {
		cfg.DeferMinutes = defaultDeferMinutes
	}
	return cfg, nil
}

func (s *Service) saveSettingsRaw(ctx context.Context, cfg Settings) error {
	if s.Store == nil {
		return nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, SettingKeyConfig, string(b))
}

func (s *Service) toSettingsView(cfg Settings) SettingsView {
	return SettingsView{
		HasAPIKey:         strings.TrimSpace(cfg.TwoCaptchaAPIKey) != "",
		MaskedAPIKey:      maskSecret(cfg.TwoCaptchaAPIKey),
		CaptchaTimeoutSec: cfg.CaptchaTimeoutSec,
		DeferMinutes:      cfg.DeferMinutes,
		LastBalance:       cfg.LastBalance,
		LastCheckedAt:     cfg.LastCheckedAt,
	}
}

// SaveSettings 保存 2Captcha API Key（留空保留原值）与超时/顺延参数。
func (s *Service) SaveSettings(ctx context.Context, req UpdateSettingsRequest) (SettingsView, error) {
	cfg, err := s.LoadSettings(ctx)
	if err != nil {
		return SettingsView{}, err
	}
	if req.ClearAPIKey {
		cfg.TwoCaptchaAPIKey = ""
		cfg.LastBalance = ""
		cfg.LastCheckedAt = ""
	} else if trimmed := strings.TrimSpace(req.APIKey); trimmed != "" {
		cfg.TwoCaptchaAPIKey = trimmed
	}
	if req.CaptchaTimeoutSec > 0 {
		if req.CaptchaTimeoutSec < 20 || req.CaptchaTimeoutSec > 300 {
			return SettingsView{}, errors.New("2Captcha 超时时间须在 20–300 秒之间")
		}
		cfg.CaptchaTimeoutSec = req.CaptchaTimeoutSec
	}
	if req.DeferMinutes > 0 {
		if req.DeferMinutes < 2 || req.DeferMinutes > 30 {
			return SettingsView{}, errors.New("忙碌顺延基准时间须在 2–30 分钟之间")
		}
		cfg.DeferMinutes = req.DeferMinutes
	}
	if err := s.saveSettingsRaw(ctx, cfg); err != nil {
		return SettingsView{}, err
	}
	s.audit(ctx, req.Actor, req.ClientIP, "save_settings", fmt.Sprintf("更新保活设置（已配2Captcha=%v，超时=%ds，顺延=%dm）",
		cfg.TwoCaptchaAPIKey != "", cfg.CaptchaTimeoutSec, cfg.DeferMinutes))
	return s.toSettingsView(cfg), nil
}

// TestTwoCaptcha 查询余额并验证 Key 可用性；支持传入临时 api_key 或使用已保存 Key。
func (s *Service) TestTwoCaptcha(ctx context.Context, candidateKey, actor, clientIP string) (float64, SettingsView, error) {
	cfg, err := s.LoadSettings(ctx)
	if err != nil {
		return 0, SettingsView{}, err
	}
	key := strings.TrimSpace(candidateKey)
	usingSaved := false
	if key == "" {
		key = strings.TrimSpace(cfg.TwoCaptchaAPIKey)
		usingSaved = true
	}
	if key == "" {
		return 0, s.toSettingsView(cfg), errors.New("请先填写并保存 2Captcha API Key")
	}

	client := NewTwoCaptchaClient(s.TwoCaptchaBaseURL, key)
	if s.TwoCaptchaClient != nil {
		client.HTTPClient = s.TwoCaptchaClient
	}
	bal, err := client.GetBalance(ctx)
	if err != nil {
		return 0, s.toSettingsView(cfg), err
	}
	balStr := fmt.Sprintf("%.4f", bal)
	if usingSaved {
		cfg.LastBalance = balStr
		cfg.LastCheckedAt = s.now().UTC().Format(time.RFC3339)
		_ = s.saveSettingsRaw(ctx, cfg)
	}
	s.audit(ctx, actor, clientIP, "captcha_test_ok", "2Captcha 可用性测试通过，余额=$"+balStr)
	return bal, s.toSettingsView(cfg), nil
}

// Snapshot 返回前端页面所需的全部脱敏状态。
func (s *Service) Snapshot(ctx context.Context) (StatusSnapshot, error) {
	env := s.CheckEnv()
	cfg, err := s.LoadSettings(ctx)
	if err != nil {
		return StatusSnapshot{}, err
	}
	tpls, pluginErrs := LoadTemplates(s.pluginsDir())
	tplMap := make(map[string]Template, len(tpls))
	for _, t := range tpls {
		tplMap[t.ID] = t
	}

	var recs []store.KeepaliveTaskRecord
	if s.Store != nil {
		recs, err = s.Store.ListKeepaliveTasks(ctx)
		if err != nil {
			return StatusSnapshot{}, err
		}
	}

	s.mu.Lock()
	runningID := s.runningTask
	qLen := len(s.queue)
	qCopy := make(map[string]bool, len(s.queuedSet))
	for k, v := range s.queuedSet {
		qCopy[k] = v
	}
	s.mu.Unlock()

	views := make([]TaskView, 0, len(recs))
	for _, r := range recs {
		views = append(views, s.toTaskView(r, tplMap, runningID, qCopy))
	}

	return StatusSnapshot{
		Environment:  env,
		HeavyLock:    s.HeavyLock.Status(),
		Settings:     s.toSettingsView(cfg),
		Templates:    tpls,
		PluginErrors: pluginErrs,
		PluginsDir:   s.pluginsDir(),
		Tasks:        views,
		RunningTask:  runningID,
		QueueLength:  qLen,
	}, nil
}

func (s *Service) toTaskView(r store.KeepaliveTaskRecord, tplMap map[string]Template, runningID string, queued map[string]bool) TaskView {
	tplName := r.TemplateID
	tplSrc := "custom"
	if t, ok := tplMap[r.TemplateID]; ok {
		tplName = t.Name
		tplSrc = t.Source
	}
	var steps []Step
	if strings.TrimSpace(r.StepsOverrideJSON) != "" {
		_ = json.Unmarshal([]byte(r.StepsOverrideJSON), &steps)
	}
	extras := map[string]string{}
	for k, v := range r.Credentials {
		if k == "username" || k == "password" || k == "site_url" {
			continue
		}
		if strings.Contains(strings.ToLower(k), "pass") || strings.Contains(strings.ToLower(k), "secret") || strings.Contains(strings.ToLower(k), "token") {
			continue
		}
		extras[k] = v
	}
	dwellMin, dwellMax := NormalizeDwellRange(r.DwellMinSec, r.DwellMaxSec)
	return TaskView{
		ID:                r.ID,
		Name:              r.Name,
		TemplateID:        r.TemplateID,
		TemplateName:      tplName,
		TemplateSource:    tplSrc,
		Enabled:           r.Enabled,
		ScheduleMode:      r.ScheduleMode,
		ScheduleDays:      r.ScheduleDays,
		IntervalDays:      r.IntervalDays,
		DayOfMonth:        r.DayOfMonth,
		DwellMinSec:       dwellMin,
		DwellMaxSec:       dwellMax,
		WindowStart:       r.WindowStart,
		WindowEnd:         r.WindowEnd,
		Username:          r.Credentials["username"],
		SiteURL:           r.Credentials["site_url"],
		HasPassword:       strings.TrimSpace(r.Credentials["password"]) != "",
		CheckURLOverride:  r.CheckURLOverride,
		StepsOverride:     steps,
		LastRunAt:         r.LastRunAt,
		LastStatus:        r.LastStatus,
		LastMessage:       r.LastMessage,
		LastReusedSession: r.LastReusedSession,
		NextRunAt:         r.NextRunAt,
		DeferCount:        r.DeferCount,
		Running:           runningID == r.ID,
		Queued:            queued[r.ID],
		Profile:           InspectProfile(s.profilesRoot(), r.ID),
		HasScreenshot:     HasLatestScreenshot(s.profilesRoot(), r.ID),
		CreatedAt:         r.CreatedAt,
		UpdatedAt:         r.UpdatedAt,
		ExtraFields:       extras,
	}
}

// CreateTask 创建保活任务（若直接启用则强制通过资源与 Swap 硬拦截）。
func (s *Service) CreateTask(ctx context.Context, req SaveTaskRequest) (TaskView, error) {
	if req.Enabled {
		if err := s.enforceEnablePrecheck(); err != nil {
			return TaskView{}, err
		}
	}
	id, err := generateTaskID()
	if err != nil {
		return TaskView{}, err
	}
	rec, err := s.buildTaskRecord(id, store.KeepaliveTaskRecord{}, req)
	if err != nil {
		return TaskView{}, err
	}
	if rec.Enabled {
		rec.NextRunAt = ComputeNextRunEx(s.now(), rec.ScheduleMode, rec.ScheduleDays, rec.IntervalDays, rec.DayOfMonth, rec.WindowStart, rec.WindowEnd, s.RandIntFn).Format(time.RFC3339)
	}

	// 预先建立隔离区并持久化固定设备身份
	tpl, _ := FindTemplate(s.pluginsDir(), rec.TemplateID)
	if _, _, err := EnsureProfileAndIdentity(s.profilesRoot(), rec.ID, tpl.RecommendedLocale, tpl.RecommendedTimezone); err != nil {
		return TaskView{}, err
	}

	if err := s.Store.UpsertKeepaliveTask(ctx, rec); err != nil {
		return TaskView{}, err
	}
	s.audit(ctx, req.Actor, req.ClientIP, "create_task", fmt.Sprintf("新建保活任务：%s（模板=%s，启用=%v）", rec.Name, rec.TemplateID, rec.Enabled))
	return s.singleTaskView(ctx, rec)
}

// UpdateTask 更新已有保活任务（密码留空保留原值）。
func (s *Service) UpdateTask(ctx context.Context, id string, req SaveTaskRequest) (TaskView, error) {
	cleanID, err := ValidateTaskID(id)
	if err != nil {
		return TaskView{}, err
	}
	existing, err := s.Store.GetKeepaliveTask(ctx, cleanID)
	if err != nil {
		return TaskView{}, err
	}
	if req.Enabled {
		if err := s.enforceEnablePrecheck(); err != nil {
			return TaskView{}, err
		}
	}
	rec, err := s.buildTaskRecord(cleanID, existing, req)
	if err != nil {
		return TaskView{}, err
	}
	if rec.Enabled {
		if !existing.Enabled || existing.NextRunAt == "" || existing.ScheduleMode != rec.ScheduleMode ||
			!equalIntSlices(existing.ScheduleDays, rec.ScheduleDays) ||
			existing.IntervalDays != rec.IntervalDays || existing.DayOfMonth != rec.DayOfMonth ||
			existing.WindowStart != rec.WindowStart || existing.WindowEnd != rec.WindowEnd {
			rec.NextRunAt = ComputeNextRunEx(s.now(), rec.ScheduleMode, rec.ScheduleDays, rec.IntervalDays, rec.DayOfMonth, rec.WindowStart, rec.WindowEnd, s.RandIntFn).Format(time.RFC3339)
			rec.DeferCount = 0
		}
	} else {
		rec.NextRunAt = ""
		rec.DeferCount = 0
	}
	if err := s.Store.UpsertKeepaliveTask(ctx, rec); err != nil {
		return TaskView{}, err
	}
	s.audit(ctx, req.Actor, req.ClientIP, "update_task", fmt.Sprintf("更新保活任务：%s（启用=%v）", rec.Name, rec.Enabled))
	return s.singleTaskView(ctx, rec)
}

func (s *Service) enforceEnablePrecheck() error {
	env := s.CheckEnv()
	if !env.CanEnable {
		return &KeepaliveError{
			HTTPStatus:   http.StatusBadRequest,
			Code:         ErrCodePrecheckBlocked,
			Message:      env.Summary,
			ActionLabel:  env.ActionLabel,
			ActionTarget: env.ActionTarget,
		}
	}
	return nil
}

func (s *Service) enforceRunPrecheck() error {
	env := s.CheckEnv()
	if !env.CanRun {
		return &KeepaliveError{
			HTTPStatus:   http.StatusBadRequest,
			Code:         ErrCodePrecheckBlocked,
			Message:      env.Summary,
			ActionLabel:  env.ActionLabel,
			ActionTarget: env.ActionTarget,
		}
	}
	return nil
}

func (s *Service) buildTaskRecord(id string, existing store.KeepaliveTaskRecord, req SaveTaskRequest) (store.KeepaliveTaskRecord, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return store.KeepaliveTaskRecord{}, errors.New("任务名称不能为空")
	}
	if len(name) > 80 {
		return store.KeepaliveTaskRecord{}, errors.New("任务名称不能超过 80 个字符")
	}
	tplID := strings.ToLower(strings.TrimSpace(req.TemplateID))
	if tplID == "" {
		tplID = "custom"
	}
	if _, ok := FindTemplate(s.pluginsDir(), tplID); !ok {
		return store.KeepaliveTaskRecord{}, fmt.Errorf("未找到保活模板：%q", tplID)
	}

	mode := strings.ToLower(strings.TrimSpace(req.ScheduleMode))
	if mode == "" {
		mode = "daily"
	}
	if mode != "daily" && mode != "weekly" && mode != "interval_days" && mode != "monthly" {
		return store.KeepaliveTaskRecord{}, errors.New("调度周期仅支持 daily（每天）、weekly（按周）、interval_days（按间隔天数）或 monthly（每月指定日期）")
	}
	var days []int
	seen := map[int]bool{}
	for _, d := range req.ScheduleDays {
		if d >= 0 && d <= 6 && !seen[d] {
			seen[d] = true
			days = append(days, d)
		}
	}
	if mode == "weekly" && len(days) == 0 {
		return store.KeepaliveTaskRecord{}, errors.New("按周调度时请至少勾选一天")
	}
	intervalDays := req.IntervalDays
	if mode == "interval_days" {
		if intervalDays < 1 || intervalDays > 90 {
			return store.KeepaliveTaskRecord{}, errors.New("间隔天数须在 1–90 天之间")
		}
	} else if intervalDays < 0 || intervalDays > 90 {
		intervalDays = 0
	}
	dayOfMonth := req.DayOfMonth
	if mode == "monthly" {
		if dayOfMonth < 1 || dayOfMonth > 28 {
			return store.KeepaliveTaskRecord{}, errors.New("每月执行日期须在 1–28 日之间")
		}
	} else if dayOfMonth < 1 || dayOfMonth > 28 {
		dayOfMonth = 1
	}

	dwellMin, dwellMax, err := ValidateDwellRange(req.DwellMinSec, req.DwellMaxSec)
	if err != nil {
		return store.KeepaliveTaskRecord{}, err
	}

	winStart := strings.TrimSpace(req.WindowStart)
	if winStart == "" {
		winStart = "08:00"
	}
	winEnd := strings.TrimSpace(req.WindowEnd)
	if winEnd == "" {
		winEnd = "22:00"
	}
	sm, err := ParseHHMM(winStart)
	if err != nil {
		return store.KeepaliveTaskRecord{}, fmt.Errorf("窗口开始时间无效: %w", err)
	}
	em, err := ParseHHMM(winEnd)
	if err != nil {
		return store.KeepaliveTaskRecord{}, fmt.Errorf("窗口结束时间无效: %w", err)
	}
	if em < sm {
		return store.KeepaliveTaskRecord{}, errors.New("随机时间窗口的结束时间不能早于开始时间")
	}

	creds := map[string]string{}
	for k, v := range existing.Credentials {
		creds[k] = v
	}
	creds["username"] = strings.TrimSpace(req.Username)
	if siteURL := strings.TrimSpace(req.SiteURL); siteURL != "" {
		if err := ValidateConcreteHTTPURL(siteURL); err != nil {
			return store.KeepaliveTaskRecord{}, fmt.Errorf("目标站点 URL 无效：%w", err)
		}
		creds["site_url"] = siteURL
	} else if existing.Credentials["site_url"] != "" {
		creds["site_url"] = ""
	}
	if req.ClearPassword {
		delete(creds, "password")
	} else if req.Password != "" {
		creds["password"] = req.Password
	}
	if len(req.ExtraFields) > 16 {
		return store.KeepaliveTaskRecord{}, errors.New("扩展字段数量不能超过 16 项")
	}
	for k, v := range req.ExtraFields {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		if !extraFieldKeyRe.MatchString(key) {
			return store.KeepaliveTaskRecord{}, fmt.Errorf("扩展字段键名 %q 不合法（仅允许字母、数字、下划线，长度 1–48）", k)
		}
		lowKey := strings.ToLower(key)
		if lowKey == "username" || lowKey == "password" || lowKey == "site_url" || lowKey == "email" {
			continue
		}
		val := strings.TrimSpace(v)
		if len(val) > 512 || strings.ContainsAny(val, "\r\n\x00") {
			return store.KeepaliveTaskRecord{}, fmt.Errorf("扩展字段 %q 的值包含非法字符或超过 512 字节", key)
		}
		creds[key] = val
	}

	stepsJSON := ""
	if len(req.StepsOverride) > 0 {
		if err := ValidateSteps(req.StepsOverride); err != nil {
			return store.KeepaliveTaskRecord{}, err
		}
		b, err := json.Marshal(req.StepsOverride)
		if err != nil {
			return store.KeepaliveTaskRecord{}, err
		}
		stepsJSON = string(b)
	}

	checkURL := strings.TrimSpace(req.CheckURLOverride)
	if checkURL != "" {
		if err := validateSafeURLTemplate(checkURL); err != nil {
			return store.KeepaliveTaskRecord{}, fmt.Errorf("登录态检测页 URL 无效: %w", err)
		}
	}

	return store.KeepaliveTaskRecord{
		ID:                id,
		Name:              name,
		TemplateID:        tplID,
		Enabled:           req.Enabled,
		ScheduleMode:      mode,
		ScheduleDays:      days,
		IntervalDays:      intervalDays,
		DayOfMonth:        dayOfMonth,
		DwellMinSec:       dwellMin,
		DwellMaxSec:       dwellMax,
		WindowStart:       winStart,
		WindowEnd:         winEnd,
		Credentials:       creds,
		StepsOverrideJSON: stepsJSON,
		CheckURLOverride:  checkURL,
		LastRunAt:         existing.LastRunAt,
		LastStatus:        existing.LastStatus,
		LastMessage:       existing.LastMessage,
		LastReusedSession: existing.LastReusedSession,
		NextRunAt:         existing.NextRunAt,
		DeferCount:        existing.DeferCount,
		CreatedAt:         existing.CreatedAt,
	}, nil
}

func (s *Service) singleTaskView(ctx context.Context, r store.KeepaliveTaskRecord) (TaskView, error) {
	tpls, _ := LoadTemplates(s.pluginsDir())
	tplMap := make(map[string]Template, len(tpls))
	for _, t := range tpls {
		tplMap[t.ID] = t
	}
	s.mu.Lock()
	runningID := s.runningTask
	qCopy := make(map[string]bool, len(s.queuedSet))
	for k, v := range s.queuedSet {
		qCopy[k] = v
	}
	s.mu.Unlock()
	return s.toTaskView(r, tplMap, runningID, qCopy), nil
}

// DeleteTask 删除任务及其运行日志和隔离区目录。
func (s *Service) DeleteTask(ctx context.Context, id, actor, clientIP string) error {
	cleanID, err := ValidateTaskID(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	isRunning := s.runningTask == cleanID
	s.mu.Unlock()
	if isRunning {
		return errors.New("该任务正在运行中，请等待结束后再删除")
	}
	if err := s.Store.DeleteKeepaliveTask(ctx, cleanID); err != nil {
		return err
	}
	_ = RemoveProfile(s.profilesRoot(), cleanID)
	s.audit(ctx, actor, clientIP, "delete_task", "已删除保活任务及隔离区："+cleanID)
	return nil
}

// ResetTaskProfile 一键清空该任务隔离区登录态（默认保留固定设备指纹）。
func (s *Service) ResetTaskProfile(ctx context.Context, id string, resetIdentity bool, actor, clientIP string) (ProfileInfo, error) {
	cleanID, err := ValidateTaskID(id)
	if err != nil {
		return ProfileInfo{}, err
	}
	if _, err := s.Store.GetKeepaliveTask(ctx, cleanID); err != nil {
		return ProfileInfo{}, err
	}
	s.mu.Lock()
	isRunning := s.runningTask == cleanID
	s.mu.Unlock()
	if isRunning {
		return ProfileInfo{}, errors.New("该任务正在运行中，请等待结束后再重置隔离区")
	}
	if err := ResetProfile(s.profilesRoot(), cleanID, resetIdentity); err != nil {
		return ProfileInfo{}, err
	}
	s.audit(ctx, actor, clientIP, "reset_profile", fmt.Sprintf("重置保活隔离区：%s（重置设备指纹=%v）", cleanID, resetIdentity))
	return InspectProfile(s.profilesRoot(), cleanID), nil
}

// EnqueueManualRun 手动触发单个保活任务加入单任务串行队列（受资源硬拦截与互斥锁检查保护）。
func (s *Service) EnqueueManualRun(ctx context.Context, id, actor, clientIP string) error {
	cleanID, err := ValidateTaskID(id)
	if err != nil {
		return err
	}
	if err := s.enforceRunPrecheck(); err != nil {
		return err
	}
	task, err := s.Store.GetKeepaliveTask(ctx, cleanID)
	if err != nil {
		return err
	}
	if st := s.HeavyLock.Status(); st.Busy {
		return &KeepaliveError{
			HTTPStatus: http.StatusConflict,
			Code:       ErrCodeLockBusy,
			Message:    fmt.Sprintf("重任务互斥锁当前正被占用（%s：%s），为防止 1C1G 内存尖峰，请稍后再试。", st.Owner, st.Description),
		}
	}
	if s.Aria2BusyFn != nil {
		if busy, detail := s.Aria2BusyFn(ctx); busy {
			return &KeepaliveError{
				HTTPStatus: http.StatusConflict,
				Code:       ErrCodeAria2Busy,
				Message:    fmt.Sprintf("检测到 Aria2 存在活跃下载任务（%s），请待下载空闲后再手动运行保活。", detail),
			}
		}
	}
	if !s.enqueue(cleanID, "manual") {
		return errors.New("该任务已在队列中或正在运行，请勿重复触发")
	}
	s.audit(ctx, actor, clientIP, "manual_run", "手动入队保活任务："+task.Name)
	s.signalWake()
	return nil
}

// runJob 严格单任务执行（定时任务遇锁/Aria2忙碌自动顺延几分钟重试；失败附带 PNG 截图发告警邮件）。
func (s *Service) runJob(parentCtx context.Context, job queuedJob) {
	defer s.finishJob()

	fetchCtx, fetchCancel := context.WithTimeout(parentCtx, 5*time.Second)
	task, err := s.Store.GetKeepaliveTask(fetchCtx, job.taskID)
	fetchCancel()
	if err != nil {
		return
	}

	startedAt := s.now().UTC()
	defer func() {
		if rec := recover(); rec != nil {
			pCtx, pCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer pCancel()
			s.recordRunResult(pCtx, task, job.triggerMode, startedAt, RunOutcome{
				OK:      false,
				Summary: fmt.Sprintf("保活执行发生异常中断：%v", rec),
				Logs:    []string{fmt.Sprintf("PANIC recovered: %v", rec)},
				Err:     fmt.Errorf("panic: %v", rec),
			}, 0, Settings{})
		}
	}()

	runTimeout := time.Duration(defaultRunTimeoutSec) * time.Second
	if task.DwellMaxSec > 0 {
		need := time.Duration(task.DwellMaxSec+defaultRunTimeoutSec) * time.Second
		if need > runTimeout {
			runTimeout = need
		}
	}
	ctx, cancel := context.WithTimeout(parentCtx, runTimeout)
	defer cancel()
	cfg, _ := s.LoadSettings(ctx)

	// 1. 运行前资源与 Chromium 强自检
	env := s.CheckEnv()
	if !env.CanRun {
		nextStr := task.NextRunAt
		if task.Enabled {
			nextStr = ComputeNextRunEx(startedAt, task.ScheduleMode, task.ScheduleDays, task.IntervalDays, task.DayOfMonth, task.WindowStart, task.WindowEnd, s.RandIntFn).Format(time.RFC3339)
		}
		_, _ = s.Store.AppendKeepaliveRun(ctx, store.KeepaliveRunRecord{
			TaskID:      task.ID,
			TriggerMode: job.triggerMode,
			Status:      "skipped",
			StartedAt:   startedAt.Format(time.RFC3339),
			FinishedAt:  s.now().UTC().Format(time.RFC3339),
			Summary:     "资源/环境自检未通过：" + env.Summary,
			LogsText:    env.Summary,
		}, keepRunsPerTask)
		_ = s.Store.UpdateKeepaliveTaskRuntime(ctx, task.ID, startedAt.Format(time.RFC3339), "skipped", env.Summary, task.LastReusedSession, nextStr, 0)
		return
	}

	// 2. 重任务互斥锁抢占；被占用则自动顺延几分钟重试
	owner := "keepalive:" + task.ID
	acquired, holder := s.HeavyLock.TryAcquire(owner, "网站保活："+task.Name)
	if !acquired {
		s.deferOrSkipBusy(ctx, task, job.triggerMode, startedAt, cfg.DeferMinutes,
			fmt.Sprintf("重任务互斥锁被占用（%s：%s）", holder.Owner, holder.Description))
		return
	}
	defer s.HeavyLock.Release(owner)

	// 3. 检测 Aria2 活跃下载任务；若忙碌则立即释放锁并自动顺延
	if s.Aria2BusyFn != nil {
		if busy, detail := s.Aria2BusyFn(ctx); busy {
			s.deferOrSkipBusy(ctx, task, job.triggerMode, startedAt, cfg.DeferMinutes,
				fmt.Sprintf("Aria2 正在高速下载（%s）", detail))
			return
		}
	}

	// 4. 加载模板与独立隔离区/固定设备身份
	tpl, ok := FindTemplate(s.pluginsDir(), task.TemplateID)
	if !ok {
		tpl = BuiltinTemplates()[len(BuiltinTemplates())-1]
	}
	profileDir, identity, err := EnsureProfileAndIdentity(s.profilesRoot(), task.ID, tpl.RecommendedLocale, tpl.RecommendedTimezone)
	if err != nil {
		s.recordRunResult(ctx, task, job.triggerMode, startedAt, RunOutcome{
			OK:      false,
			Summary: "准备隔离区失败：" + err.Error(),
			Logs:    []string{err.Error()},
			Err:     err,
		}, 0, cfg)
		return
	}

	// 5. 按需启动 Chromium 进程组（结束后 defer 彻底销毁并清理大体积静态缓存）
	drv, err := s.launchBrowser(ctx, env.ChromiumPath, profileDir, identity)
	if err != nil {
		s.recordRunResult(ctx, task, job.triggerMode, startedAt, RunOutcome{
			OK:      false,
			Summary: "启动 Chromium 失败：" + err.Error(),
			Logs:    []string{err.Error()},
			Err:     err,
		}, 0, cfg)
		return
	}

	var solver CaptchaSolver
	if strings.TrimSpace(cfg.TwoCaptchaAPIKey) != "" {
		tc := NewTwoCaptchaClient(s.TwoCaptchaBaseURL, cfg.TwoCaptchaAPIKey)
		if s.TwoCaptchaClient != nil {
			tc.HTTPClient = s.TwoCaptchaClient
		}
		solver = tc
	}

	var stepsOverride []Step
	if strings.TrimSpace(task.StepsOverrideJSON) != "" {
		_ = json.Unmarshal([]byte(task.StepsOverrideJSON), &stepsOverride)
	}

	outcome := func() RunOutcome {
		defer drv.Close()
		return ExecuteKeepaliveRun(ctx, RunInput{
			TaskName:       task.Name,
			Template:       tpl,
			Credentials:    task.Credentials,
			CheckURL:       task.CheckURLOverride,
			StepsOverride:  stepsOverride,
			DefaultTimeout: time.Duration(cfg.CaptchaTimeoutSec) * time.Second,
			DwellMinSec:    task.DwellMinSec,
			DwellMaxSec:    task.DwellMaxSec,
			RandIntFn:      s.RandIntFn,
			SleepFn:        s.DwellSleepFn,
			Solver:         solver,
			Driver:         drv,
		})
	}()

	// 6. 每次运行结束强制清理大体积静态缓存（保留 Cookie 与固定设备身份）
	freedBytes, _ := CleanProfileCache(profileDir)
	if freedBytes > 0 {
		outcome.Logs = append(outcome.Logs, fmt.Sprintf("[%s] 已自动清理缓存目录，释放 %d 字节（已保留 Cookie 与固定身份）",
			s.now().Format("15:04:05"), freedBytes))
	}

	s.recordRunResult(ctx, task, job.triggerMode, startedAt, outcome, freedBytes, cfg)
}

func (s *Service) deferOrSkipBusy(_ context.Context, task store.KeepaliveTaskRecord, triggerMode string, startedAt time.Time, deferMinutes int, reason string) {
	pCtx, pCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pCancel()

	if triggerMode == "manual" {
		summary := fmt.Sprintf("%s，手动运行已跳过，原定时计划未受影响", reason)
		_, _ = s.Store.AppendKeepaliveRun(pCtx, store.KeepaliveRunRecord{
			TaskID:      task.ID,
			TriggerMode: triggerMode,
			Status:      "skipped",
			StartedAt:   startedAt.Format(time.RFC3339),
			FinishedAt:  s.now().UTC().Format(time.RFC3339),
			DeferCount:  task.DeferCount,
			Summary:     summary,
			LogsText:    summary,
		}, keepRunsPerTask)
		_ = s.Store.UpdateKeepaliveTaskRuntime(pCtx, task.ID, startedAt.Format(time.RFC3339), "skipped", summary, task.LastReusedSession, task.NextRunAt, task.DeferCount)
		return
	}

	newDefer := task.DeferCount + 1
	var nextTime time.Time
	summary := ""
	if newDefer <= maxAutoDefers {
		nextTime = ComputeDeferTime(startedAt, deferMinutes, s.RandIntFn)
		summary = fmt.Sprintf("%s，已自动顺延至 %s 重试（第 %d/%d 次）",
			reason, nextTime.In(time.Local).Format("15:04"), newDefer, maxAutoDefers)
	} else {
		newDefer = 0
		nextTime = ComputeNextRunEx(startedAt, task.ScheduleMode, task.ScheduleDays, task.IntervalDays, task.DayOfMonth, task.WindowStart, task.WindowEnd, s.RandIntFn)
		summary = fmt.Sprintf("%s，连续顺延已达上限（%d 次），跳过本轮并安排至下次正常窗口", reason, maxAutoDefers)
	}
	nextStr := task.NextRunAt
	if task.Enabled {
		nextStr = nextTime.Format(time.RFC3339)
	}
	_, _ = s.Store.AppendKeepaliveRun(pCtx, store.KeepaliveRunRecord{
		TaskID:      task.ID,
		TriggerMode: triggerMode,
		Status:      "skipped",
		StartedAt:   startedAt.Format(time.RFC3339),
		FinishedAt:  s.now().UTC().Format(time.RFC3339),
		DeferCount:  newDefer,
		Summary:     summary,
		LogsText:    summary,
	}, keepRunsPerTask)
	_ = s.Store.UpdateKeepaliveTaskRuntime(pCtx, task.ID, startedAt.Format(time.RFC3339), "skipped", summary, task.LastReusedSession, nextStr, newDefer)
}

func (s *Service) recordRunResult(_ context.Context, task store.KeepaliveTaskRecord, triggerMode string, startedAt time.Time, out RunOutcome, freedBytes int64, _ Settings) {
	pCtx, pCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer pCancel()

	finishedAt := s.now().UTC()
	durMs := finishedAt.Sub(startedAt).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}
	status := "ok"
	alertSent := false
	if !out.OK {
		status = "failed"
		if s.AlertFn != nil {
			subj := fmt.Sprintf("[VPS Hub 告警] 网站保活失败：%s", task.Name)
			body := fmt.Sprintf("保活任务：%s\n模板：%s\n触发方式：%s\n失败原因：%s\n执行时间：%s\n\n%s",
				task.Name, task.TemplateID, triggerMode, out.Summary,
				finishedAt.In(time.Local).Format("2006-01-02 15:04:05 MST"),
				tailString(strings.Join(out.Logs, "\n"), 1800))
			var atts []notify.Attachment
			if len(out.ScreenshotPNG) > 0 {
				atts = append(atts, notify.Attachment{
					Filename:    fmt.Sprintf("keepalive-fail-%s.png", task.ID),
					ContentType: "image/png",
					Data:        out.ScreenshotPNG,
				})
			}
			if aerr := s.AlertFn(pCtx, notify.EventKeepaliveFailed, subj, body, atts...); aerr == nil {
				alertSent = true
			} else {
				out.Logs = append(out.Logs, fmt.Sprintf("[%s] 失败告警邮件发送失败：%v", s.now().Format("15:04:05"), aerr))
			}
		}
	}

	hasScreenshot := false
	if len(out.ScreenshotPNG) > 0 {
		if serr := SaveLatestScreenshot(s.profilesRoot(), task.ID, out.ScreenshotPNG); serr == nil {
			hasScreenshot = true
		} else {
			out.Logs = append(out.Logs, fmt.Sprintf("[%s] 保存凭证截图失败：%v", s.now().Format("15:04:05"), serr))
		}
	}

	nextStr := ""
	if task.Enabled {
		if triggerMode == "manual" && strings.TrimSpace(task.NextRunAt) != "" {
			if prevNext, perr := time.Parse(time.RFC3339, task.NextRunAt); perr == nil && prevNext.After(finishedAt) {
				nextStr = task.NextRunAt
			}
		}
		if nextStr == "" {
			nextStr = ComputeNextRunEx(finishedAt, task.ScheduleMode, task.ScheduleDays, task.IntervalDays, task.DayOfMonth, task.WindowStart, task.WindowEnd, s.RandIntFn).Format(time.RFC3339)
		}
	}
	_, _ = s.Store.AppendKeepaliveRun(pCtx, store.KeepaliveRunRecord{
		TaskID:          task.ID,
		TriggerMode:     triggerMode,
		Status:          status,
		StartedAt:       startedAt.Format(time.RFC3339),
		FinishedAt:      finishedAt.Format(time.RFC3339),
		DurationMs:      durMs,
		ReusedSession:   out.ReusedSession,
		DeferCount:      0,
		CacheFreedBytes: freedBytes,
		AlertSent:       alertSent,
		Summary:         out.Summary,
		LogsText:        strings.Join(out.Logs, "\n"),
		FinalURL:        out.FinalURL,
		PageTitle:       out.PageTitle,
		HasScreenshot:   hasScreenshot,
	}, keepRunsPerTask)
	_ = s.Store.UpdateKeepaliveTaskRuntime(pCtx, task.ID, finishedAt.Format(time.RFC3339), status, out.Summary, out.ReusedSession, nextStr, 0)
	s.audit(pCtx, "system", "", "run_"+status, fmt.Sprintf("任务=%s 复用登录态=%v 释放缓存=%dB 告警=%v 落地页=%s 摘要=%s",
		task.Name, out.ReusedSession, freedBytes, alertSent, out.FinalURL, out.Summary))
}

// GetLatestScreenshot 读取指定任务最近一次留存的凭证截图（PNG）。
func (s *Service) GetLatestScreenshot(ctx context.Context, id string) ([]byte, error) {
	cleanID, err := ValidateTaskID(id)
	if err != nil {
		return nil, err
	}
	if s.Store != nil {
		if _, err := s.Store.GetKeepaliveTask(ctx, cleanID); err != nil {
			return nil, err
		}
	}
	p, err := ScreenshotPath(s.profilesRoot(), cleanID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return data, nil
}

// ListRuns 返回指定任务最近的运行历史。
func (s *Service) ListRuns(ctx context.Context, id string, limit int) ([]store.KeepaliveRunRecord, error) {
	cleanID, err := ValidateTaskID(id)
	if err != nil {
		return nil, err
	}
	return s.Store.ListKeepaliveRuns(ctx, cleanID, limit)
}

func (s *Service) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if s.Audit == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	_ = s.Audit.Log(ctx, actor, clientIP, "keepalive", action, detail)
}

func generateTaskID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ka_" + hex.EncodeToString(b[:]), nil
}

func maskSecret(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return ""
	}
	if len(t) <= 6 {
		return "******"
	}
	return t[:3] + "****" + t[len(t)-3:]
}

func equalIntSlices(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func tailString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "...\n" + s[len(s)-max:]
}
