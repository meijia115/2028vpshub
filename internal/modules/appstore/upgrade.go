package appstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/sysops"
)

// UpgradeCheckResult 描述受控升级检查结果。
type UpgradeCheckResult struct {
	AppID             string `json:"app_id"`
	AppName           string `json:"app_name"`
	Source            string `json:"source"`
	TempSwitched      bool   `json:"temp_switched,omitempty"`
	CurrentVersion    string `json:"current_version"`
	LatestVersion     string `json:"latest_version"`
	HasUpdate         bool   `json:"has_update"`
	ManifestVerified  bool   `json:"manifest_verified"`
	AlwaysdataPath    string `json:"alwaysdata_path,omitempty"`
	GitHubPath        string `json:"github_path,omitempty"`
	AssetSizeBytes    int64  `json:"asset_size_bytes,omitempty"`
	Message           string `json:"message"`
}

// CheckUpgrade 检查受控升级白名单组件（仅 xray / hysteria / acme）的最新稳定版本。
// 首选源失败绝不静默切源，立即返回 ErrCodeSourceUnreachable。
func (s *Service) CheckUpgrade(ctx context.Context, id, sourceOverride string) (UpgradeCheckResult, error) {
	spec, ok := LookupApp(id)
	if !ok {
		return UpgradeCheckResult{}, &AppError{
			Code:       "APP_NOT_FOUND",
			Message:    fmt.Sprintf("未找到应用 %q", id),
			HTTPStatus: 404,
		}
	}
	if !spec.AllowUpgrade {
		return UpgradeCheckResult{}, &AppError{
			Code:       ErrCodeUpgradeForbidden,
			Message:    fmt.Sprintf("策略限制：%s 不允许在面板内随意升级（仅 Xray、Hysteria 2、acme.sh 开放受控升级）。", spec.Name),
			HTTPStatus: 403,
		}
	}
	if s.Downloader == nil {
		return UpgradeCheckResult{}, errors.New("下载器未初始化")
	}

	activeSource, tempSwitched, err := s.resolveSource(ctx, sourceOverride)
	if err != nil {
		return UpgradeCheckResult{}, err
	}

	manifest, _, err := s.Downloader.FetchAndVerifyDepsManifest(ctx, activeSource)
	if err != nil {
		return UpgradeCheckResult{}, classifyVerifyError(err, activeSource)
	}
	pkg, asset, err := manifest.FindAsset(spec.ID, s.arch())
	if err != nil {
		return UpgradeCheckResult{}, err
	}

	curVer := s.readInstalledVersion(ctx, spec)
	hasUpdate := normalizeVerForCompare(pkg.Version) != normalizeVerForCompare(curVer)
	msg := fmt.Sprintf("当前已安装 %s，远端稳定版 %s。", displayVer(curVer), pkg.Version)
	if !hasUpdate {
		msg = fmt.Sprintf("当前已是仓库最新稳定版（%s），无需升级。", pkg.Version)
	}

	return UpgradeCheckResult{
		AppID:            spec.ID,
		AppName:          spec.Name,
		Source:           activeSource,
		TempSwitched:     tempSwitched,
		CurrentVersion:   curVer,
		LatestVersion:    pkg.Version,
		HasUpdate:        hasUpdate,
		ManifestVerified: true,
		AlwaysdataPath:   asset.AlwaysdataPath,
		GitHubPath:       asset.GitHubPath,
		AssetSizeBytes:   asset.SizeBytes,
		Message:          msg,
	}, nil
}

func (s *Service) prepareUpgrade(ctx context.Context, id string, opts InstallOptions) (spec AppSpec, activeSource string, tempSwitched bool, err error) {
	spec, ok := LookupApp(id)
	if !ok {
		return AppSpec{}, "", false, &AppError{
			Code:       "APP_NOT_FOUND",
			Message:    fmt.Sprintf("未找到应用 %q", id),
			HTTPStatus: 404,
		}
	}
	if !spec.AllowUpgrade {
		return AppSpec{}, "", false, &AppError{
			Code:       ErrCodeUpgradeForbidden,
			Message:    fmt.Sprintf("策略限制：%s 不允许在面板内随意升级（仅 Xray、Hysteria 2、acme.sh 开放受控升级）。", spec.Name),
			HTTPStatus: 403,
		}
	}
	if s.Downloader == nil {
		return AppSpec{}, "", false, errors.New("下载器未初始化")
	}

	binPath := s.targetPath(spec.BinaryPath)
	if _, err := os.Stat(binPath); err != nil {
		return AppSpec{}, "", false, &AppError{
			Code:       "NOT_INSTALLED",
			Message:    fmt.Sprintf("%s 尚未安装，请先点击「一键安装」。", spec.Name),
			HTTPStatus: 400,
		}
	}

	activeSource, tempSwitched, err = s.resolveSource(ctx, opts.SourceOverride)
	if err != nil {
		return AppSpec{}, "", false, err
	}
	return spec, activeSource, tempSwitched, nil
}

// StartUpgrade 校验前置条件并异步启动受控升级任务，立即返回 running 状态。
func (s *Service) StartUpgrade(ctx context.Context, id string, opts InstallOptions) (TaskStatus, error) {
	spec, activeSource, tempSwitched, err := s.prepareUpgrade(ctx, id, opts)
	if err != nil {
		return TaskStatus{}, err
	}
	task, err := s.tryReserveTask(spec, "upgrade", activeSource, tempSwitched, nil)
	if err != nil {
		return task, err
	}
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.updateTask(task.ID, func(t *TaskStatus) {
					t.State = "failed"
					t.Step = "升级异常中断"
					t.ErrorCode = "UPGRADE_PANIC"
					t.Message = fmt.Sprintf("后台升级任务出现异常：%v", rec)
				})
				s.releaseTaskSlot(spec.ID, task.ID)
			}
		}()
		bgCtx, cancel := context.WithTimeout(context.Background(), taskTimeoutManifest)
		defer cancel()
		_, _ = s.executeUpgradeTask(bgCtx, spec, task.ID, activeSource, tempSwitched, opts)
	}()
	return task, nil
}

// UpgradeApp 执行受控升级：备份旧二进制 → 下载验签 → 原子替换 → 重启并检查 active → 失败自动回滚。
func (s *Service) UpgradeApp(ctx context.Context, id string, opts InstallOptions) (TaskStatus, error) {
	spec, activeSource, tempSwitched, err := s.prepareUpgrade(ctx, id, opts)
	if err != nil {
		return TaskStatus{}, err
	}
	task, err := s.tryReserveTask(spec, "upgrade", activeSource, tempSwitched, nil)
	if err != nil {
		return task, err
	}
	return s.executeUpgradeTask(ctx, spec, task.ID, activeSource, tempSwitched, opts)
}

func (s *Service) executeUpgradeTask(ctx context.Context, spec AppSpec, taskID, activeSource string, tempSwitched bool, opts InstallOptions) (TaskStatus, error) {
	defer s.releaseTaskSlot(spec.ID, taskID)
	binPath := s.targetPath(spec.BinaryPath)

	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "拉取清单并执行 Ed25519 验签"
		t.Progress = 15
		t.Message = fmt.Sprintf("正在从 [%s] 检查 %s 最新稳定版...", activeSource, spec.Name)
	})
	manifest, _, err := s.Downloader.FetchAndVerifyDepsManifest(ctx, activeSource)
	if err != nil {
		appErr := classifyVerifyError(err, activeSource)
		return s.failUpgradeTask(taskID, appErr, false), appErr
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.ManifestVerified = true
		t.Progress = 30
	})

	pkg, asset, err := manifest.FindAsset(spec.ID, s.arch())
	if err != nil {
		appErr := &AppError{Code: "ASSET_NOT_FOUND", Message: err.Error(), HTTPStatus: 404}
		return s.failUpgradeTask(taskID, appErr, false), appErr
	}

	tmpDir, err := os.MkdirTemp("", "vpshub-upgrade-*")
	if err != nil {
		appErr := &AppError{Code: "TMP_FAILED", Message: err.Error(), HTTPStatus: 500}
		return s.failUpgradeTask(taskID, appErr, false), appErr
	}
	defer os.RemoveAll(tmpDir)

	dlPath := filepath.Join(tmpDir, filepath.Base(asset.Filename))
	s.updateTask(taskID, func(t *TaskStatus) {
		t.Step = "下载新版本并校验 SHA-256"
		t.Progress = 50
		t.Version = pkg.Version
		t.Message = fmt.Sprintf("正在从 [%s] 下载 %s %s...", activeSource, spec.Name, pkg.Version)
	})
	digest, err := s.Downloader.DownloadAndVerifyFile(
		ctx,
		activeSource,
		asset.AlwaysdataPath,
		asset.GitHubPath,
		asset.SHA256,
		asset.SizeBytes,
		dlPath,
	)
	if err != nil {
		appErr := classifyVerifyError(err, activeSource)
		return s.failUpgradeTask(taskID, appErr, false), appErr
	}
	s.updateTask(taskID, func(t *TaskStatus) {
		t.SHA256Verified = true
		t.SHA256 = digest
		t.Step = "备份旧版本并原子替换"
		t.Progress = 72
		t.Message = fmt.Sprintf("校验通过，正在备份旧版 %s...", spec.Name)
	})

	// 1. 备份旧文件（保持在临时目录或同级备份文件中，升级失败可立即原子还原）
	backupDir := filepath.Join(tmpDir, "backup")
	backupBin := filepath.Join(backupDir, filepath.Base(binPath)+".bak")
	if err := installFileAtomic(binPath, backupBin, 0o755); err != nil {
		appErr := &AppError{Code: "BACKUP_FAILED", Message: fmt.Sprintf("备份旧版 %s 失败: %v", spec.Name, err), HTTPStatus: 500}
		return s.failUpgradeTask(taskID, appErr, false), appErr
	}
	oldVer := s.readInstalledVersion(ctx, spec)

	// 同时留存一份同目录带时间戳备份方便排错追溯
	stampedBak := fmt.Sprintf("%s.bak.%s", binPath, s.now().UTC().Format("20060102-150405"))
	_ = installFileAtomic(binPath, stampedBak, 0o755)

	// 2. 解压并原子替换新二进制
	if err := s.deployPackage(ctx, spec, dlPath, tmpDir); err != nil {
		_ = installFileAtomic(backupBin, binPath, 0o755)
		appErr := &AppError{
			Code:       "UPGRADE_ROLLED_BACK",
			Message:    fmt.Sprintf("替换新版本失败，已自动回滚至旧版本：%v", err),
			HTTPStatus: 500,
			RolledBack: true,
		}
		s.logAuditUpgradeRollback(ctx, opts, spec, oldVer, pkg.Version, appErr.Message)
		return s.failUpgradeTask(taskID, appErr, true), appErr
	}

	// 3. 若有 systemd 服务，重启并验证 active 状态；失败立即自动回滚并重新拉起旧服务
	if spec.HasService && spec.Unit != "" {
		s.updateTask(taskID, func(t *TaskStatus) {
			t.Step = "重启服务并验收健康状态"
			t.Progress = 88
			t.Message = fmt.Sprintf("正在重启 %s 并等待服务就绪...", spec.Unit)
		})
		if err := s.restartAndVerifyService(ctx, spec); err != nil {
			// 自动回滚旧二进制并尝试重新拉起旧服务
			_ = installFileAtomic(backupBin, binPath, 0o755)
			_ = sysops.ControlUnitWithRunner(ctx, spec.Unit, "restart", s.SysRunner)
			appErr := &AppError{
				Code:       "UPGRADE_ROLLED_BACK",
				Message:    fmt.Sprintf("新版本 %s 启动失败，已自动回滚至旧版本 %s：%v", pkg.Version, displayVer(oldVer), err),
				HTTPStatus: 500,
				RolledBack: true,
			}
			s.logAuditUpgradeRollback(ctx, opts, spec, oldVer, pkg.Version, appErr.Message)
			return s.failUpgradeTask(taskID, appErr, true), appErr
		}
	}

	// 升级成功，更新记录版本并清理临时时间戳备份（仅保留最新 1 份亦可，此处直接清理防占空间）
	_ = os.Remove(stampedBak)
	if s.Store != nil {
		_ = s.Store.SetSetting(ctx, "appstore.version."+spec.ID, pkg.Version)
	}
	final := s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "succeeded"
		t.Step = "升级完成"
		t.Progress = 100
		t.Version = pkg.Version
		t.Message = fmt.Sprintf("%s 已成功升级：%s → %s（来源：%s）。", spec.Name, displayVer(oldVer), pkg.Version, activeSource)
	})
	if s.Audit != nil {
		detail := fmt.Sprintf("升级 %s：%s → %s（来源：%s，验签与 SHA-256 通过）", spec.Name, displayVer(oldVer), pkg.Version, activeSource)
		if tempSwitched {
			detail += " [用户已确认临时切源]"
		}
		_ = s.Audit.Log(ctx, opts.Actor, opts.ClientIP, "appstore", "app_upgraded", detail)
	}
	return final, nil
}

func (s *Service) restartAndVerifyService(ctx context.Context, spec AppSpec) error {
	if err := sysops.ControlUnitWithRunner(ctx, spec.Unit, "restart", s.SysRunner); err != nil {
		return fmt.Errorf("restart %s 失败: %w", spec.Unit, err)
	}
	tries := s.HealthTries
	if tries <= 0 {
		tries = 3
	}
	wait := s.HealthWait
	if wait <= 0 {
		wait = 1 * time.Second
	}
	var lastState string
	for i := 0; i < tries; i++ {
		st, err := sysops.QueryUnitStatusWithRunner(ctx, spec.Unit, s.SysRunner)
		if err == nil && st.IsRunning() {
			return nil
		}
		if err != nil {
			lastState = err.Error()
		} else {
			lastState = fmt.Sprintf("%s/%s", st.ActiveState, st.SubState)
		}
		if i < tries-1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return fmt.Errorf("服务 %s 未进入 active 状态（当前：%s）", spec.Unit, lastState)
}

func (s *Service) failUpgradeTask(taskID string, err error, rolledBack bool) TaskStatus {
	var appErr *AppError
	if errors.As(err, &appErr) {
		return s.updateTask(taskID, func(t *TaskStatus) {
			t.State = "failed"
			t.Step = "升级失败"
			if rolledBack {
				t.Step = "启动失败，已自动回滚"
			}
			t.Message = appErr.Message
			t.ErrorCode = appErr.Code
			t.Detail = appErr.Detail
			t.FailedSource = appErr.FailedSource
			t.SuggestedFallback = appErr.SuggestedFallback
			t.RolledBack = rolledBack
		})
	}
	return s.updateTask(taskID, func(t *TaskStatus) {
		t.State = "failed"
		t.Step = "升级失败"
		t.Message = err.Error()
		t.RolledBack = rolledBack
	})
}

func (s *Service) logAuditUpgradeRollback(ctx context.Context, opts InstallOptions, spec AppSpec, oldVer, newVer, reason string) {
	if s.Audit != nil {
		_ = s.Audit.Log(ctx, opts.Actor, opts.ClientIP, "appstore", "app_upgrade_rollback",
			fmt.Sprintf("%s 升级 %s → %s 失败并自动回滚：%s", spec.Name, displayVer(oldVer), newVer, reason))
	}
}

func normalizeVerForCompare(v string) string {
	s := strings.TrimSpace(strings.ToLower(v))
	s = strings.TrimPrefix(s, "app/")
	s = strings.TrimPrefix(s, "v")
	return s
}

func displayVer(v string) string {
	if strings.TrimSpace(v) == "" {
		return "未知版本"
	}
	return strings.TrimSpace(v)
}
