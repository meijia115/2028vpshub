package appstore

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/sysops"
)

// ReadServiceLogs 安全读取应用最近 N 行 journalctl 日志（严格白名单防注入）。
func (s *Service) ReadServiceLogs(ctx context.Context, id string, lines int) (unit string, text string, err error) {
	spec, ok := LookupApp(id)
	if !ok {
		return "", "", &AppError{
			Code:       "APP_NOT_FOUND",
			Message:    fmt.Sprintf("未找到应用 %q", id),
			HTTPStatus: 404,
		}
	}
	if !spec.HasService || spec.Unit == "" {
		return "", "", &AppError{
			Code:       "NO_SERVICE",
			Message:    fmt.Sprintf("%s 为命令行工具，无常驻 systemd 服务日志", spec.Name),
			HTTPStatus: 400,
		}
	}
	unitName, err := sysops.ValidateUnitName(spec.Unit)
	if err != nil {
		return "", "", err
	}
	if lines <= 0 {
		lines = 120
	}
	if lines > 500 {
		lines = 500
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	out, runErr := s.runCmd(cctx, "journalctl", "-u", unitName, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	if runErr != nil {
		if errors.Is(runErr, exec.ErrNotFound) {
			return unitName, "", &AppError{
				Code:       "JOURNALCTL_MISSING",
				Message:    "当前系统未安装 journalctl，无法读取服务日志。",
				HTTPStatus: 500,
			}
		}
		if len(strings.TrimSpace(string(out))) > 0 {
			return unitName, string(out), nil
		}
		return unitName, "", &AppError{
			Code:       "LOGS_FAILED",
			Message:    fmt.Sprintf("读取 %s 日志失败：%v", unitName, runErr),
			HTTPStatus: 500,
		}
	}
	content := strings.TrimSpace(string(out))
	if content == "" {
		content = "（暂无该服务的日志记录）"
	}
	return unitName, content, nil
}
