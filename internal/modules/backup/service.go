package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/heavylock"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/appstore"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
)

// Service 管理模块 9 多地 AES-256 加密备份、定时轮转与换机一键搬家还原。
type Service struct {
	Store          *store.Store
	Audit          *audit.Logger
	HeavyLock      *heavylock.Manager
	AppStore       *appstore.Service
	Paths          Paths
	PanelVersion   string
	GitHub         *GitHubClient
	FTP            *FTPDest
	AlertFn        func(ctx context.Context, event, subject, body string, attachments ...notify.Attachment) error
	Aria2BusyFn    func(ctx context.Context) (bool, string)
	PublicIPFn     func(ctx context.Context) string
	PGDumpFn       func(ctx context.Context, dbURL, outPath string) error
	PGRestoreFn    func(ctx context.Context, dbURL, dumpPath string) error
	ServiceCtrlFn  func(ctx context.Context, unit string) ServiceCheckItem
	FirewallSyncFn func(ctx context.Context) error
	FreeDiskFn     func(path string) (uint64, error)
	NowFn          func() time.Time

	tasksMu      sync.Mutex
	tasks        map[string]*TaskStatus
	activeTaskID string

	schedMu         sync.Mutex
	schedRunning    bool
	schedCancel     context.CancelFunc
	metaMu          sync.Mutex
	lastDiskAlertAt time.Time
}

// NewService 创建默认配置的多地加密备份服务。
func NewService(st *store.Store, aud *audit.Logger, lock *heavylock.Manager, dataDir, version string) *Service {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Service{
		Store:        st,
		Audit:        aud,
		HeavyLock:    lock,
		Paths:        DefaultPaths(dataDir),
		PanelVersion: version,
		GitHub:       &GitHubClient{},
		FTP:          &FTPDest{Timeout: 25 * time.Second},
		tasks:        map[string]*TaskStatus{},
	}
}

func (s *Service) now() time.Time {
	if s.NowFn != nil {
		return s.NowFn()
	}
	return time.Now()
}

func (s *Service) gh() *GitHubClient {
	if s.GitHub != nil {
		return s.GitHub
	}
	return &GitHubClient{}
}

func (s *Service) ftp() *FTPDest {
	if s.FTP != nil {
		return s.FTP
	}
	return &FTPDest{Timeout: 25 * time.Second}
}

func (s *Service) freeDiskBytes(dir string) (uint64, error) {
	if s.FreeDiskFn != nil {
		return s.FreeDiskFn(dir)
	}
	checkDir := dir
	for checkDir != "/" && !fileExists(checkDir) {
		checkDir = filepath.Dir(checkDir)
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(checkDir, &stat); err != nil {
		return 0, err
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

// LoadConfig 读取持久化备份配置。
func (s *Service) LoadConfig(ctx context.Context) (Config, error) {
	cfg := DefaultConfig()
	if s.Store == nil {
		return cfg, nil
	}
	raw, ok, err := s.Store.GetSetting(ctx, SettingKeyConfig)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return DefaultConfig(), fmt.Errorf("解析已保存备份配置失败: %w", err)
	}
	if len(cfg.Modules) == 0 {
		cfg.Modules = DefaultModuleIDs()
	}
	if cfg.GitHub.LogPath == "" {
		cfg.GitHub.LogPath = DefaultLogFile
	}
	if cfg.FTP.Protocol == "" {
		cfg.FTP.Protocol = FTPProtoFTPS
	}
	if cfg.FTP.Port <= 0 {
		if cfg.FTP.Protocol == FTPProtoFTPSImplicit {
			cfg.FTP.Port = 990
		} else {
			cfg.FTP.Port = 21
		}
	}
	if cfg.FTP.RemoteDir == "" {
		cfg.FTP.RemoteDir = "/backups/vpshub"
	}
	if cfg.FTP.LogPath == "" {
		cfg.FTP.LogPath = DefaultLogFile
	}
	return cfg, nil
}

// LoadLastRunMeta 读取最近一次备份运行元信息。
func (s *Service) LoadLastRunMeta(ctx context.Context) (LastRunMeta, error) {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.loadLastRunMetaUnlocked(ctx)
}

func (s *Service) loadLastRunMetaUnlocked(ctx context.Context) (LastRunMeta, error) {
	var meta LastRunMeta
	if s.Store == nil {
		return meta, nil
	}
	raw, ok, err := s.Store.GetSetting(ctx, SettingKeyLastRunMeta)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return meta, err
	}
	_ = json.Unmarshal([]byte(raw), &meta)
	return meta, nil
}

func (s *Service) saveLastRunMeta(ctx context.Context, meta LastRunMeta) error {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.saveLastRunMetaUnlocked(ctx, meta)
}

func (s *Service) saveLastRunMetaUnlocked(ctx context.Context, meta LastRunMeta) error {
	if s.Store == nil {
		return nil
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, SettingKeyLastRunMeta, string(b))
}

func (s *Service) updateLastRunMeta(ctx context.Context, fn func(*LastRunMeta)) error {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	meta, _ := s.loadLastRunMetaUnlocked(ctx)
	fn(&meta)
	return s.saveLastRunMetaUnlocked(ctx, meta)
}

// UpdateConfigRequest 保存备份配置请求体（敏感字段留空代表保留旧值）。
type UpdateConfigRequest struct {
	ScheduleEnabled  bool         `json:"schedule_enabled"`
	ScheduleMode     string       `json:"schedule_mode"`
	Hour             int          `json:"hour"`
	Minute           int          `json:"minute"`
	DayOfWeek        int          `json:"day_of_week"`
	DayOfMonth       int          `json:"day_of_month"`
	CustomEveryHrs   int          `json:"custom_every_hrs"`
	KeepCount        int          `json:"keep_count"`
	Modules          []string     `json:"modules"`
	Password         string       `json:"password"`
	ClearPassword    bool         `json:"clear_password"`
	PasswordConfirm  bool         `json:"password_confirm"`
	GitHub           GitHubConfig `json:"github"`
	ClearGitHubToken bool         `json:"clear_github_token"`
	FTP              FTPConfig    `json:"ftp"`
	ClearFTPPassword bool         `json:"clear_ftp_password"`
	Actor            string       `json:"-"`
	ClientIP         string       `json:"-"`
}

// SaveConfig 保存备份配置与目的地凭证（修改密码时强制校验复杂度与二次确认）。
func (s *Service) SaveConfig(ctx context.Context, req UpdateConfigRequest) (ConfigView, error) {
	prev, err := s.LoadConfig(ctx)
	if err != nil {
		return ConfigView{}, err
	}

	next := Config{
		ScheduleEnabled: req.ScheduleEnabled,
		ScheduleMode:    req.ScheduleMode,
		Hour:            req.Hour,
		Minute:          req.Minute,
		DayOfWeek:       req.DayOfWeek,
		DayOfMonth:      req.DayOfMonth,
		CustomEveryHrs:  req.CustomEveryHrs,
		KeepCount:       req.KeepCount,
		Modules:         req.Modules,
		Password:        prev.Password,
		GitHub:          req.GitHub,
		FTP:             req.FTP,
	}

	if req.ClearPassword {
		next.Password = ""
	} else if req.Password != "" {
		chk := ValidatePassword(req.Password)
		if !chk.Valid {
			return ConfigView{}, errors.New(chk.Message)
		}
		if !req.PasswordConfirm {
			return ConfigView{}, errors.New("设置或修改备份密码时，必须勾选确认已离线抄录密码（遗忘后无法解密）")
		}
		next.Password = req.Password
	}

	if req.ClearGitHubToken {
		next.GitHub.Token = ""
	} else if next.GitHub.Token == "" {
		next.GitHub.Token = prev.GitHub.Token
	}

	if req.ClearFTPPassword {
		next.FTP.Password = ""
	} else if next.FTP.Password == "" {
		next.FTP.Password = prev.FTP.Password
	}

	if err := next.NormalizeAndValidate(); err != nil {
		return ConfigView{}, err
	}

	b, err := json.Marshal(next)
	if err != nil {
		return ConfigView{}, err
	}
	if s.Store != nil {
		if err := s.Store.SetSetting(ctx, SettingKeyConfig, string(b)); err != nil {
			return ConfigView{}, err
		}
	}

	meta, _ := s.LoadLastRunMeta(ctx)
	if next.ScheduleEnabled {
		meta.NextRunAt = ComputeNextRunTime(next, s.now()).Format(time.RFC3339)
		meta.DeferCount = 0
	} else {
		meta.NextRunAt = ""
	}
	_ = s.saveLastRunMeta(ctx, meta)

	s.auditLog(ctx, req.Actor, req.ClientIP, "save_config",
		fmt.Sprintf("已更新加密备份配置（定时=%v，频率=%s，保留=%d份，GitHub=%v，FTP=%v）",
			next.ScheduleEnabled, next.ScheduleMode, next.KeepCount, next.GitHub.Enabled, next.FTP.Enabled))
	return next.ToView(), nil
}

// StatusSnapshot 返回前端「加密备份与还原」页面初始化状态快照。
type StatusSnapshot struct {
	Config        ConfigView             `json:"config"`
	Meta          LastRunMeta            `json:"meta"`
	Modules       []ModuleMeta           `json:"modules"`
	HeavyLock     heavylock.StatusSnapshot `json:"heavy_lock"`
	FreeDiskBytes uint64                 `json:"free_disk_bytes"`
	EstimatedSize int64                  `json:"estimated_size_bytes"`
	ActiveTask    *TaskStatus            `json:"active_task,omitempty"`
	History       []store.BackupRunRecord `json:"history"`
}

// Snapshot 汇总当前备份系统全部状态。
func (s *Service) Snapshot(ctx context.Context) (StatusSnapshot, error) {
	cfg, err := s.LoadConfig(ctx)
	if err != nil {
		return StatusSnapshot{}, err
	}
	meta, _ := s.LoadLastRunMeta(ctx)
	freeBytes, _ := s.freeDiskBytes(s.Paths.DataDir)
	estSize := EstimateSizeBytes(s.Paths, cfg.Modules)
	var runs []store.BackupRunRecord
	if s.Store != nil {
		runs, _ = s.Store.ListBackupRuns(ctx, 30)
	}
	if runs == nil {
		runs = []store.BackupRunRecord{}
	}
	return StatusSnapshot{
		Config:        cfg.ToView(),
		Meta:          meta,
		Modules:       AllModules,
		HeavyLock:     s.HeavyLock.Status(),
		FreeDiskBytes: freeBytes,
		EstimatedSize: estSize,
		ActiveTask:    s.ActiveTask(),
		History:       runs,
	}, nil
}

// MergeTempGitHubConfig 将请求中的临时字段与已保存配置合并（仅当仓库目标一致时才复用已存 Token，防凭据外带）。
func (s *Service) MergeTempGitHubConfig(ctx context.Context, in GitHubConfig) (GitHubConfig, error) {
	saved, _ := s.LoadConfig(ctx)
	out := in
	if strings.TrimSpace(out.Owner) == "" {
		out.Owner = saved.GitHub.Owner
	}
	if strings.TrimSpace(out.Repo) == "" {
		out.Repo = saved.GitHub.Repo
	}
	if strings.TrimSpace(out.Token) == "" {
		if strings.EqualFold(strings.TrimSpace(out.Owner), strings.TrimSpace(saved.GitHub.Owner)) &&
			strings.EqualFold(strings.TrimSpace(out.Repo), strings.TrimSpace(saved.GitHub.Repo)) {
			out.Token = saved.GitHub.Token
		} else if strings.TrimSpace(saved.GitHub.Token) != "" {
			return GitHubConfig{}, errors.New("修改 GitHub 仓库归属或仓库名时，请重新填写 Token（禁止将已保存凭据发送至新仓库）")
		}
	}
	if strings.TrimSpace(out.LogPath) == "" {
		out.LogPath = saved.GitHub.LogPath
	}
	if out.LogPath == "" {
		out.LogPath = DefaultLogFile
	}
	return out, nil
}

// MergeTempFTPConfig 将请求中的临时字段与已保存配置合并（仅当目标主机、端口、协议、账号一致且未降级 TLS 时才复用已存密码）。
func (s *Service) MergeTempFTPConfig(ctx context.Context, in FTPConfig) (FTPConfig, error) {
	saved, _ := s.LoadConfig(ctx)
	out := in
	if out.Protocol == "" {
		out.Protocol = saved.FTP.Protocol
	}
	if out.Protocol == "" {
		out.Protocol = FTPProtoFTPS
	}
	if strings.TrimSpace(out.Host) == "" {
		out.Host = saved.FTP.Host
	}
	if out.Port <= 0 {
		out.Port = saved.FTP.Port
	}
	if out.Port <= 0 {
		if out.Protocol == FTPProtoFTPSImplicit {
			out.Port = 990
		} else {
			out.Port = 21
		}
	}
	if strings.TrimSpace(out.Username) == "" {
		out.Username = saved.FTP.Username
	}
	if out.Password == "" {
		savedPort := saved.FTP.Port
		if savedPort <= 0 {
			if saved.FTP.Protocol == FTPProtoFTPSImplicit {
				savedPort = 990
			} else {
				savedPort = 21
			}
		}
		sameTarget := strings.EqualFold(strings.TrimSpace(out.Host), strings.TrimSpace(saved.FTP.Host)) &&
			out.Port == savedPort &&
			strings.EqualFold(strings.TrimSpace(out.Username), strings.TrimSpace(saved.FTP.Username)) &&
			strings.EqualFold(strings.TrimSpace(out.Protocol), strings.TrimSpace(saved.FTP.Protocol)) &&
			!(out.InsecureSkipVerify && !saved.FTP.InsecureSkipVerify)
		if sameTarget {
			out.Password = saved.FTP.Password
		} else if saved.FTP.Password != "" {
			return FTPConfig{}, errors.New("修改 FTP 主机、端口、协议、用户名或禁用 TLS 校验时，请重新填写密码（禁止向新地址外带已保存凭据）")
		}
	}
	if strings.TrimSpace(out.RemoteDir) == "" {
		out.RemoteDir = saved.FTP.RemoteDir
	}
	out.RemoteDir = NormalizeRemoteDir(out.RemoteDir)
	if strings.TrimSpace(out.LogPath) == "" {
		out.LogPath = DefaultLogFile
	}
	return out, nil
}

// StartBackup 异步发起一次多地加密备份（抢占 heavylock + 检查 Aria2 忙碌 + 预检磁盘空间）。
func (s *Service) StartBackup(ctx context.Context, triggerMode string, modulesOverride []string, actor, clientIP string) (TaskStatus, error) {
	cfg, err := s.LoadConfig(ctx)
	if err != nil {
		return TaskStatus{}, err
	}
	if cfg.Password == "" {
		return TaskStatus{}, &BackupError{
			HTTPStatus: 400,
			Code:       ErrCodePasswordRequired,
			Message:    "尚未设置 AES-256 备份加密密码，请先在下方设置并确认备份密码。",
		}
	}
	if !cfg.GitHub.Enabled && !cfg.FTP.Enabled {
		return TaskStatus{}, errors.New("尚未启用任何备份目的地（GitHub 私有仓库或 FTP/FTPS），请先配置并启用至少一个。")
	}
	if s.Aria2BusyFn != nil {
		if busy, msg := s.Aria2BusyFn(ctx); busy {
			return TaskStatus{}, &BackupError{
				HTTPStatus: 409,
				Code:       ErrCodeAria2Busy,
				Message:    "Aria2 正在执行离线下载任务，为避免 1C1G 内存与磁盘冲突，请等待下载完成后再备份（" + msg + "）。",
			}
		}
	}
	if ok, holder := s.HeavyLock.TryAcquire(HeavyLockOwner, HeavyLockDesc); !ok {
		return TaskStatus{}, &BackupError{
			HTTPStatus: 409,
			Code:       ErrCodeLockBusy,
			Message:    fmt.Sprintf("当前重任务互斥锁正被「%s」占用（%s），请稍后重试。", holder.Owner, holder.Description),
		}
	}

	modules := cfg.Modules
	if len(modulesOverride) > 0 {
		modules = NormalizeModules(modulesOverride)
	}
	estBytes := EstimateSizeBytes(s.Paths, modules)
	requiredBytes := uint64(estBytes)*22/10 + 16*1024*1024
	if requiredBytes < MinFreeDiskBytes {
		requiredBytes = MinFreeDiskBytes
	}
	if freeBytes, derr := s.freeDiskBytes(s.Paths.DataDir); derr == nil && freeBytes < requiredBytes {
		s.HeavyLock.Release(HeavyLockOwner)
		msg := fmt.Sprintf("磁盘剩余空间不足（剩余 %s，建议预留 %s），已拦截本次备份以防撑爆硬盘。",
			formatBytesHuman(int64(freeBytes)), formatBytesHuman(int64(requiredBytes)))
		s.metaMu.Lock()
		shouldAlert := s.lastDiskAlertAt.IsZero() || s.now().Sub(s.lastDiskAlertAt) >= 6*time.Hour
		if shouldAlert {
			s.lastDiskAlertAt = s.now()
		}
		s.metaMu.Unlock()
		if shouldAlert {
			s.sendAlert(ctx, notify.EventBackupFailed, "[VPS Hub 告警] 加密备份因空间不足已拦截", msg)
		}
		return TaskStatus{}, &BackupError{
			HTTPStatus: 400,
			Code:       ErrCodeDiskLow,
			Message:    msg,
		}
	}

	task := s.createTask("backup", "正在准备备份临时空间与 SQLite 热备快照...")
	go s.runBackupJob(task.ID, cfg, modules, triggerMode, actor, clientIP)
	return *task, nil
}

func (s *Service) runBackupJob(taskID string, cfg Config, modules []string, triggerMode, actor, clientIP string) {
	defer s.HeavyLock.Release(HeavyLockOwner)
	ctx := context.Background()
	started := s.now()
	defer func() {
		if rec := recover(); rec != nil {
			s.finishBackupFailed(ctx, taskID, started, triggerMode, modules, "", 0, "", fmt.Sprintf("备份任务异常中断: %v", rec), actor, clientIP)
		}
	}()

	tmpDir, err := os.MkdirTemp(ensureParentDir(s.Paths.DataDir), "vpshub-backup-*")
	if err != nil {
		s.finishBackupFailed(ctx, taskID, started, triggerMode, modules, "", 0, "", "创建临时目录失败: "+err.Error(), actor, clientIP)
		return
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer os.RemoveAll(tmpDir)

	host, _ := os.Hostname()
	host = sanitizeFilePart(host)
	archiveName := fmt.Sprintf("%s%s-%s%s", ArchivePrefix, started.UTC().Format("20060102-150405"), host, ArchiveSuffix)
	outPath := filepath.Join(tmpDir, archiveName)

	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "正在执行 SQLite 原生热备并流式 AES-256-GCM 加密打包..."
		t.Progress = 20
		t.ArchiveName = archiveName
	})

	manifest, sizeBytes, shaHex, err := BuildEncryptedBackup(ctx, BuildEncryptedBackupArgs{
		Paths:        s.Paths,
		Store:        s.Store,
		WorkDir:      tmpDir,
		OutputPath:   outPath,
		Password:     cfg.Password,
		Modules:      modules,
		PanelVersion: s.PanelVersion,
		Arch:         runtime.GOARCH,
		PublicIPFn:   s.PublicIPFn,
		PGDumpFn:     s.PGDumpFn,
		Logf: func(format string, args ...any) {
			s.appendTaskLog(taskID, fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		s.finishBackupFailed(ctx, taskID, started, triggerMode, modules, archiveName, 0, "", "打包或加密失败: "+err.Error(), actor, clientIP)
		return
	}

	s.updateTask(taskID, func(t *TaskStatus) {
		t.SizeBytes = sizeBytes
		t.SHA256 = shaHex
		t.Progress = 55
		t.Step = "加密包构建完成，正在上传至已启用目的地..."
		t.Logs = append(t.Logs, fmt.Sprintf("加密包生成完成：%s（%s，SHA-256=%s，热备 SQLite %d 个）",
			archiveName, formatBytesHuman(sizeBytes), shaHex[:16]+"...", len(manifest.SQLiteHotList)))
	})

	var destSummary []string
	var okCount, failCount int
	var errMsgs []string

	if cfg.GitHub.Enabled {
		s.appendTaskLog(taskID, fmt.Sprintf("正在上传至 GitHub 私有仓库 %s/%s Releases ...", cfg.GitHub.Owner, cfg.GitHub.Repo))
		tag, pruned, err := s.gh().UploadBackup(ctx, cfg.GitHub, outPath, shaHex, sizeBytes, modules, cfg.KeepCount)
		if err != nil {
			failCount++
			destSummary = append(destSummary, "github:failed")
			errMsgs = append(errMsgs, "GitHub 上传失败: "+err.Error())
			s.appendTaskLog(taskID, "[失败] GitHub 上传失败: "+err.Error())
		} else {
			okCount++
			destSummary = append(destSummary, fmt.Sprintf("github:%s", tag))
			s.appendTaskLog(taskID, fmt.Sprintf("[成功] GitHub Release %s 上传并追加日志完成（清理旧包 %d 份）", tag, pruned))
		}
	}

	if cfg.FTP.Enabled {
		s.appendTaskLog(taskID, fmt.Sprintf("正在上传至 %s %s:%d%s ...", strings.ToUpper(cfg.FTP.Protocol), cfg.FTP.Host, cfg.FTP.Port, cfg.FTP.RemoteDir))
		remoteFile, pruned, err := s.ftp().UploadBackup(ctx, cfg.FTP, outPath, shaHex, sizeBytes, modules, cfg.KeepCount)
		if err != nil {
			failCount++
			destSummary = append(destSummary, "ftp:failed")
			errMsgs = append(errMsgs, "FTP/FTPS 上传失败: "+err.Error())
			s.appendTaskLog(taskID, "[失败] FTP/FTPS 上传失败: "+err.Error())
		} else {
			okCount++
			destSummary = append(destSummary, "ftp:"+remoteFile)
			s.appendTaskLog(taskID, fmt.Sprintf("[成功] FTP/FTPS 上传并追加日志完成：%s（清理旧包 %d 份）", remoteFile, pruned))
		}
	}

	finished := s.now()
	durMs := finished.Sub(started).Milliseconds()
	status := "ok"
	taskState := "succeeded"
	summary := fmt.Sprintf("备份完成（%s，%s，SHA-256=%s）", formatBytesHuman(sizeBytes), strings.Join(destSummary, " | "), shaHex[:16]+"...")
	if failCount > 0 && okCount > 0 {
		status = "partial"
		taskState = "partial"
		summary = "部分目的地上传失败：" + strings.Join(errMsgs, "；")
	} else if failCount > 0 {
		status = "failed"
		taskState = "failed"
		summary = "全部目的地上传失败：" + strings.Join(errMsgs, "；")
	}

	_ = s.updateLastRunMeta(ctx, func(meta *LastRunMeta) {
		meta.LastRunAt = finished.UTC().Format(time.RFC3339)
		meta.LastStatus = status
		meta.LastArchive = archiveName
		meta.LastSHA256 = shaHex
		meta.LastSizeBytes = sizeBytes
		meta.LastMessage = summary
		if status == "ok" || status == "partial" {
			meta.LastSuccessAt = finished.UTC().Format(time.RFC3339)
		}
	})

	var logsJoined string
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = taskState
		t.Progress = 100
		t.Step = "任务已完成"
		t.Message = summary
		t.UpdatedAt = finished.UTC().Format(time.RFC3339)
		logsJoined = strings.Join(t.Logs, "\n")
	})

	if s.Store != nil {
		_, _ = s.Store.InsertBackupRun(ctx, store.BackupRunRecord{
			Kind:         "backup",
			TriggerMode:  triggerMode,
			Status:       status,
			StartedAt:    started.UTC().Format(time.RFC3339),
			FinishedAt:   finished.UTC().Format(time.RFC3339),
			DurationMs:   durMs,
			ArchiveName:  archiveName,
			SizeBytes:    sizeBytes,
			SHA256:       shaHex,
			Modules:      modules,
			Destinations: destSummary,
			Source:       strings.Join(destSummary, ","),
			Summary:      summary,
			LogsText:     logsJoined,
		}, 100)
	}

	s.auditLog(ctx, actor, clientIP, "backup_"+status, summary)

	if failCount > 0 {
		s.sendAlert(ctx, notify.EventBackupFailed,
			"[VPS Hub 告警] 加密备份存在失败",
			fmt.Sprintf("时间：%s\n状态：%s\n文件：%s\n大小：%s\n失败原因：%s\n",
				finished.Format("2006-01-02 15:04:05 MST"), status, archiveName, formatBytesHuman(sizeBytes), strings.Join(errMsgs, "；")))
	} else {
		s.sendAlert(ctx, notify.EventBackupSuccess,
			"[VPS Hub 通知] 加密备份已成功完成",
			fmt.Sprintf("时间：%s\n文件：%s\n大小：%s\n模块：%s\n目的地：%s\nSHA-256：%s\n",
				finished.Format("2006-01-02 15:04:05 MST"), archiveName, formatBytesHuman(sizeBytes),
				strings.Join(modules, ", "), strings.Join(destSummary, ", "), shaHex))
	}
}

func (s *Service) finishBackupFailed(ctx context.Context, taskID string, started time.Time, triggerMode string, modules []string, archiveName string, sizeBytes int64, shaHex, msg, actor, clientIP string) {
	finished := s.now()
	var logsJoined string
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "failed"
		t.Progress = 100
		t.Step = "备份失败"
		t.Message = msg
		t.Logs = append(t.Logs, "[错误] "+msg)
		t.UpdatedAt = finished.UTC().Format(time.RFC3339)
		logsJoined = strings.Join(t.Logs, "\n")
	})
	_ = s.updateLastRunMeta(ctx, func(meta *LastRunMeta) {
		meta.LastRunAt = finished.UTC().Format(time.RFC3339)
		meta.LastStatus = "failed"
		meta.LastMessage = msg
	})
	if s.Store != nil {
		_, _ = s.Store.InsertBackupRun(ctx, store.BackupRunRecord{
			Kind:        "backup",
			TriggerMode: triggerMode,
			Status:      "failed",
			StartedAt:   started.UTC().Format(time.RFC3339),
			FinishedAt:  finished.UTC().Format(time.RFC3339),
			DurationMs:  finished.Sub(started).Milliseconds(),
			ArchiveName: archiveName,
			SizeBytes:   sizeBytes,
			SHA256:      shaHex,
			Modules:     modules,
			Summary:     msg,
			LogsText:    logsJoined,
		}, 100)
	}
	s.auditLog(ctx, actor, clientIP, "backup_failed", msg)
	s.sendAlert(ctx, notify.EventBackupFailed, "[VPS Hub 告警] 加密备份失败", msg)
}

// RemoteRestoreRequest 描述从 GitHub 或 FTP 拉取并预览/还原备份包的请求参数。
type RemoteRestoreRequest struct {
	Source         string        `json:"source"` // github | ftp
	ID             string        `json:"id"`     // GitHub Asset ID 或 FTP 文件全路径
	Name           string        `json:"name"`
	Password       string        `json:"password"`
	Modules        []string      `json:"modules"`
	AutoInstallApp bool          `json:"auto_install_app"`
	SourceOverride string        `json:"source_override"`
	ReplaceIP      bool          `json:"replace_ip"`
	StartServices  bool          `json:"start_services"`
	GitHub         *GitHubConfig `json:"github,omitempty"`
	FTP            *FTPConfig    `json:"ftp,omitempty"`
	Actor          string        `json:"-"`
	ClientIP       string        `json:"-"`
}

// DownloadRemoteArchive 将指定的远端备份包下载到本地目标路径。
func (s *Service) DownloadRemoteArchive(ctx context.Context, req RemoteRestoreRequest, dstPath string) error {
	switch strings.ToLower(strings.TrimSpace(req.Source)) {
	case DestGitHub:
		in := GitHubConfig{}
		if req.GitHub != nil {
			in = *req.GitHub
		}
		ghCfg, err := s.MergeTempGitHubConfig(ctx, in)
		if err != nil {
			return err
		}
		return s.gh().DownloadAsset(ctx, ghCfg, req.ID, dstPath)
	case DestFTP:
		in := FTPConfig{}
		if req.FTP != nil {
			in = *req.FTP
		}
		ftpCfg, err := s.MergeTempFTPConfig(ctx, in)
		if err != nil {
			return err
		}
		return s.ftp().DownloadFile(ctx, ftpCfg, req.ID, dstPath)
	default:
		return fmt.Errorf("不支持的备份来源：%s", req.Source)
	}
}

// InspectRemote 下载并流式解密校验指定远端备份包的 manifest.json。
func (s *Service) InspectRemote(ctx context.Context, req RemoteRestoreRequest) (Manifest, error) {
	if req.Password == "" {
		return Manifest{}, &BackupError{
			HTTPStatus: 400,
			Code:       ErrCodePasswordRequired,
			Message:    "请输入该备份包对应的 AES-256 解密密码",
		}
	}
	tmpDir, err := os.MkdirTemp(ensureParentDir(s.Paths.DataDir), "vpshub-inspect-*")
	if err != nil {
		return Manifest{}, err
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer os.RemoveAll(tmpDir)

	localPath := filepath.Join(tmpDir, "archive"+ArchiveSuffix)
	if err := s.DownloadRemoteArchive(ctx, req, localPath); err != nil {
		return Manifest{}, err
	}
	return InspectEncryptedBackup(ctx, localPath, req.Password)
}

// StartRestore 异步执行按需模块回滚或新机一键搬家还原。
func (s *Service) StartRestore(ctx context.Context, req RemoteRestoreRequest) (TaskStatus, error) {
	if req.Password == "" {
		return TaskStatus{}, &BackupError{
			HTTPStatus: 400,
			Code:       ErrCodePasswordRequired,
			Message:    "请输入 AES-256 解密密码",
		}
	}
	if ok, holder := s.HeavyLock.TryAcquire(HeavyLockOwner, "备份解密与换机还原"); !ok {
		return TaskStatus{}, &BackupError{
			HTTPStatus: 409,
			Code:       ErrCodeLockBusy,
			Message:    fmt.Sprintf("当前重任务互斥锁正被「%s」占用，请稍后再执行还原。", holder.Owner),
		}
	}
	task := s.createTask("restore", "正在下载加密备份包并准备校验...")
	go s.runRestoreJob(task.ID, req)
	return *task, nil
}

func (s *Service) runRestoreJob(taskID string, req RemoteRestoreRequest) {
	defer s.HeavyLock.Release(HeavyLockOwner)
	ctx := context.Background()
	started := s.now()
	defer func() {
		if rec := recover(); rec != nil {
			s.failRestoreTask(ctx, taskID, started, req, fmt.Sprintf("还原任务异常中断: %v", rec))
		}
	}()

	tmpDir, err := os.MkdirTemp(ensureParentDir(s.Paths.DataDir), "vpshub-dl-restore-*")
	if err != nil {
		s.failRestoreTask(ctx, taskID, started, req, "创建临时目录失败: "+err.Error())
		return
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer os.RemoveAll(tmpDir)

	fileName := filepath.Base(strings.TrimSpace(req.Name))
	if fileName == "" || fileName == "." || fileName == "/" {
		fileName = "restore" + ArchiveSuffix
	}
	localPath := filepath.Join(tmpDir, fileName)

	s.appendTaskLog(taskID, fmt.Sprintf("正在从 %s 下载加密备份包 %s ...", req.Source, fileName))
	if err := s.DownloadRemoteArchive(ctx, req, localPath); err != nil {
		s.failRestoreTask(ctx, taskID, started, req, "下载备份包失败: "+err.Error())
		return
	}

	s.updateTask(taskID, func(t *TaskStatus) {
		t.Progress = 35
		t.Step = "下载完成，正在解密校验并按依赖顺序恢复..."
	})

	var installFn func(ctx context.Context, appID, sourceOverride string) error
	if s.AppStore != nil {
		installFn = func(ictx context.Context, appID, sourceOverride string) error {
			task, err := s.AppStore.InstallApp(ictx, appID, appstore.InstallOptions{
				SourceOverride: sourceOverride,
				ConfirmRisk:    true,
				Actor:          req.Actor,
				ClientIP:       req.ClientIP,
			})
			if err != nil {
				return err
			}
			// 轮询等待异步安装完成
			for i := 0; i < 180; i++ {
				cur, ok := s.AppStore.GetTask(task.ID)
				if !ok {
					break
				}
				if cur.State == "succeeded" {
					return nil
				}
				if cur.State == "failed" {
					if cur.ErrorCode == appstore.ErrCodeSourceUnreachable {
						return &appstore.AppError{
							Code:              cur.ErrorCode,
							Message:           cur.Message,
							FailedSource:      cur.FailedSource,
							SuggestedFallback: cur.SuggestedFallback,
						}
					}
					return errors.New(cur.Message)
				}
				time.Sleep(1 * time.Second)
			}
			return fmt.Errorf("补装 %s 超时", appID)
		}
	}

	report, err := ExecuteRestore(ctx, s.Paths, s.Store, RestoreOptions{
		ArchivePath:    localPath,
		Password:       req.Password,
		Modules:        req.Modules,
		AutoInstallApp: req.AutoInstallApp,
		SourceOverride: req.SourceOverride,
		ReplaceIP:      req.ReplaceIP,
		StartServices:  req.StartServices,
		Actor:          req.Actor,
		ClientIP:       req.ClientIP,
		PublicIPFn:     s.PublicIPFn,
		InstallAppFn:   installFn,
		PGRestoreFn:    s.PGRestoreFn,
		ServiceCtrlFn:  s.ServiceCtrlFn,
		FirewallSyncFn: s.FirewallSyncFn,
		Logf: func(format string, args ...any) {
			s.appendTaskLog(taskID, fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		var be *BackupError
		if errors.As(err, &be) {
			s.updateTask(taskID, func(t *TaskStatus) {
				t.ErrorCode = be.Code
				t.FailedSource = be.FailedSource
				t.SuggestedFallback = be.SuggestedFallback
			})
		}
		s.failRestoreTask(ctx, taskID, started, req, err.Error())
		return
	}

	finished := s.now()
	summary := fmt.Sprintf("已恢复 %d 个模块（%s），补装 %d 个软件，生成 %d 条 DNS 收尾项",
		len(report.RestoredModules), strings.Join(report.RestoredModules, ", "), len(report.InstalledApps), len(report.DNSChecklist))
	var logsJoined string
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "succeeded"
		t.Progress = 100
		t.Step = "还原完成"
		t.Message = summary
		t.Report = &report
		t.UpdatedAt = finished.UTC().Format(time.RFC3339)
		logsJoined = strings.Join(t.Logs, "\n")
	})

	if s.Store != nil {
		_, _ = s.Store.InsertBackupRun(ctx, store.BackupRunRecord{
			Kind:        "restore",
			TriggerMode: "manual",
			Status:      "ok",
			StartedAt:   started.UTC().Format(time.RFC3339),
			FinishedAt:  finished.UTC().Format(time.RFC3339),
			DurationMs:  finished.Sub(started).Milliseconds(),
			ArchiveName: fileName,
			Modules:     report.RestoredModules,
			Source:      req.Source,
			Summary:     summary,
			LogsText:    logsJoined,
		}, 100)
	}
	s.auditLog(ctx, req.Actor, req.ClientIP, "restore_ok", summary)
}

func (s *Service) failRestoreTask(ctx context.Context, taskID string, started time.Time, req RemoteRestoreRequest, msg string) {
	finished := s.now()
	var logsJoined string
	s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "failed"
		t.Progress = 100
		t.Step = "还原失败"
		t.Message = msg
		t.Logs = append(t.Logs, "[错误] "+msg)
		t.UpdatedAt = finished.UTC().Format(time.RFC3339)
		logsJoined = strings.Join(t.Logs, "\n")
	})
	if s.Store != nil {
		_, _ = s.Store.InsertBackupRun(ctx, store.BackupRunRecord{
			Kind:        "restore",
			TriggerMode: "manual",
			Status:      "failed",
			StartedAt:   started.UTC().Format(time.RFC3339),
			FinishedAt:  finished.UTC().Format(time.RFC3339),
			DurationMs:  finished.Sub(started).Milliseconds(),
			ArchiveName: req.Name,
			Modules:     req.Modules,
			Source:      req.Source,
			Summary:     msg,
			LogsText:    logsJoined,
		}, 100)
	}
	s.auditLog(ctx, req.Actor, req.ClientIP, "restore_failed", msg)
}

func (s *Service) createTask(kind, msg string) *TaskStatus {
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	id := kind + "-" + hex.EncodeToString(rb[:])
	nowStr := s.now().UTC().Format(time.RFC3339)
	t := &TaskStatus{
		ID:        id,
		Kind:      kind,
		State:     "running",
		Step:      msg,
		Progress:  5,
		Message:   msg,
		Logs:      []string{msg},
		StartedAt: nowStr,
		UpdatedAt: nowStr,
	}
	s.tasksMu.Lock()
	if s.tasks == nil {
		s.tasks = map[string]*TaskStatus{}
	}
	if len(s.tasks) >= 30 {
		for k, old := range s.tasks {
			if k != s.activeTaskID && old != nil && old.State != "running" {
				delete(s.tasks, k)
				if len(s.tasks) < 30 {
					break
				}
			}
		}
	}
	s.tasks[id] = t
	s.activeTaskID = id
	s.tasksMu.Unlock()
	return t
}

func (s *Service) updateTask(id string, fn func(t *TaskStatus)) {
	s.tasksMu.Lock()
	defer s.tasksMu.Unlock()
	t, ok := s.tasks[id]
	if !ok {
		return
	}
	fn(t)
	t.UpdatedAt = s.now().UTC().Format(time.RFC3339)
}

func (s *Service) appendTaskLog(id, line string) {
	s.updateTask(id, func(t *TaskStatus) {
		t.Logs = append(t.Logs, line)
		if len(t.Logs) > 200 {
			t.Logs = t.Logs[len(t.Logs)-200:]
		}
		t.Step = line
	})
}

// GetTask 返回指定异步任务的深拷贝状态。
func (s *Service) GetTask(id string) (TaskStatus, bool) {
	s.tasksMu.Lock()
	defer s.tasksMu.Unlock()
	t, ok := s.tasks[id]
	if !ok {
		return TaskStatus{}, false
	}
	cp := *t
	if t.Logs != nil {
		cp.Logs = append([]string(nil), t.Logs...)
	}
	return cp, true
}

// ActiveTask 返回当前正在运行或最近一次的任务快照。
func (s *Service) ActiveTask() *TaskStatus {
	s.tasksMu.Lock()
	defer s.tasksMu.Unlock()
	if s.activeTaskID == "" {
		return nil
	}
	t, ok := s.tasks[s.activeTaskID]
	if !ok {
		return nil
	}
	cp := *t
	if t.Logs != nil {
		cp.Logs = append([]string(nil), t.Logs...)
	}
	return &cp
}

func (s *Service) sendAlert(ctx context.Context, event, subject, body string) {
	if s.AlertFn == nil {
		return
	}
	_ = s.AlertFn(ctx, event, subject, body)
}

func (s *Service) auditLog(ctx context.Context, actor, clientIP, action, detail string) {
	if s.Audit == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	_ = s.Audit.Log(ctx, actor, clientIP, "backup", action, detail)
}

func sanitizeFilePart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "vps"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 24 {
			break
		}
	}
	if b.Len() == 0 {
		return "vps"
	}
	return b.String()
}
