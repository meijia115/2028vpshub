package sysops

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// 分级 OOMScoreAdjust 预设（遵循 AGENTS.md 第 7 节 1C1G 防杀进程铁律）。
	OOMScoreCoreProxy = -500 // Xray / Caddy / Hysteria 2
	OOMScorePanel     = -350 // VPS Hub 主面板
	OOMScoreDrive     = -200 // Teldrive / OpenList / Rclone WebDAV
	OOMScoreHeavyJob  = 500  // Chromium 保活 / 加密备份 / Aria2 临时高耗能任务
)

var (
	unitNameRe = regexp.MustCompile(`^[A-Za-z0-9@._:-]+\.service$|^[A-Za-z0-9@._:-]+$`)
)

// UnitStatus 表示 systemd 服务单元实时状态。
type UnitStatus struct {
	Unit          string `json:"unit"`
	LoadState     string `json:"load_state"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	UnitFileState string `json:"unit_file_state"`
	MainPID       int    `json:"main_pid"`
	ActiveSince   string `json:"active_since"`
	Description   string `json:"description"`
}

// IsRunning 返回服务是否处于 active/running 状态。
func (u UnitStatus) IsRunning() bool {
	return u.ActiveState == "active"
}

// UnitTemplate 描述需要生成的 systemd .service 文件关键参数。
type UnitTemplate struct {
	Description      string
	After            []string
	Wants            []string
	User             string
	WorkingDirectory string
	ExecStart        string
	ExecReload       string
	Environment      []string
	OOMScoreAdjust   int
	MemoryHigh       string
	MemoryMax        string
	CPUQuota         string
	Restart          string
	RestartSec       string
	LimitNOFILE      int
	ProtectSystem    string
	PrivateTmp       bool
	NoNewPrivileges  bool
	ExtraService        []string
	ConditionPathExists string
}

// ValidateUnitName 校验 systemd 单元名，防止命令注入。
func ValidateUnitName(unit string) (string, error) {
	u := strings.TrimSpace(unit)
	if u == "" || len(u) > 128 || !unitNameRe.MatchString(u) || strings.HasPrefix(u, "-") {
		return "", fmt.Errorf("非法的 systemd 服务名: %q", unit)
	}
	return u, nil
}

// Runner 抽象命令执行函数，便于单元测试在无 systemd 环境下验证白名单与解析逻辑。
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// ValidateControlAction 校验受允许的 systemctl 操作（严格白名单）。
func ValidateControlAction(action string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(action))
	switch a {
	case "start", "stop", "restart", "reload":
		return a, nil
	default:
		return "", fmt.Errorf("不支持的服务操作 %q，仅允许 start / stop / restart / reload", action)
	}
}

// QueryUnitStatus 通过 systemctl show 查询服务状态。
func QueryUnitStatus(ctx context.Context, unit string) (UnitStatus, error) {
	return QueryUnitStatusWithRunner(ctx, unit, defaultRunner)
}

// QueryUnitStatusWithRunner 使用指定执行器查询服务状态。
func QueryUnitStatusWithRunner(ctx context.Context, unit string, run Runner) (UnitStatus, error) {
	name, err := ValidateUnitName(unit)
	if err != nil {
		return UnitStatus{}, err
	}
	if run == nil {
		run = defaultRunner
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := run(
		cctx,
		"systemctl",
		"show",
		name,
		"--no-pager",
		"--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,ActiveEnterTimestamp,Description",
	)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return UnitStatus{Unit: name, LoadState: "unavailable"}, fmt.Errorf("系统未安装 systemctl，无法查询 %s", name)
		}
		return UnitStatus{Unit: name}, fmt.Errorf("查询服务 %s 状态失败: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return ParseSystemctlShow(name, string(out)), nil
}

// ControlUnit 通过 systemctl 执行受白名单约束的服务控制动作。
func ControlUnit(ctx context.Context, unit, action string) error {
	return ControlUnitWithRunner(ctx, unit, action, defaultRunner)
}

// ControlUnitWithRunner 使用指定执行器执行服务控制动作。
func ControlUnitWithRunner(ctx context.Context, unit, action string, run Runner) error {
	name, err := ValidateUnitName(unit)
	if err != nil {
		return err
	}
	act, err := ValidateControlAction(action)
	if err != nil {
		return err
	}
	if run == nil {
		run = defaultRunner
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	out, err := run(cctx, "systemctl", act, name)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return fmt.Errorf("系统未安装 systemctl，无法对 %s 执行 %s", name, act)
		}
		return fmt.Errorf("对服务 %s 执行 %s 失败: %w (%s)", name, act, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ParseSystemctlShow 解析 `systemctl show --property=...` 输出。
func ParseSystemctlShow(unit, output string) UnitStatus {
	st := UnitStatus{Unit: unit}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			st.LoadState = v
		case "ActiveState":
			st.ActiveState = v
		case "SubState":
			st.SubState = v
		case "UnitFileState":
			st.UnitFileState = v
		case "MainPID":
			if pid, err := strconv.Atoi(v); err == nil {
				st.MainPID = pid
			}
		case "ActiveEnterTimestamp":
			st.ActiveSince = v
		case "Description":
			st.Description = v
		}
	}
	return st
}

// RenderUnitTemplate 生成带 OOMScoreAdjust 与自愈策略的 systemd 单元文件内容。
func RenderUnitTemplate(t UnitTemplate) (string, error) {
	if err := noNewline("Description", t.Description); err != nil {
		return "", err
	}
	if strings.TrimSpace(t.ExecStart) == "" {
		return "", errors.New("ExecStart 不能为空")
	}
	if err := noNewline("ExecStart", t.ExecStart); err != nil {
		return "", err
	}
	if t.OOMScoreAdjust < -1000 || t.OOMScoreAdjust > 1000 {
		return "", fmt.Errorf("OOMScoreAdjust 必须在 -1000 到 1000 之间，当前值: %d", t.OOMScoreAdjust)
	}

	after := t.After
	if len(after) == 0 {
		after = []string{"network-online.target"}
	}
	restart := t.Restart
	if restart == "" {
		restart = "always"
	}
	restartSec := t.RestartSec
	if restartSec == "" {
		restartSec = "5s"
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	if t.Description != "" {
		if err := noNewline("Description", t.Description); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "Description=%s\n", t.Description)
	}
	afterLine := strings.Join(after, " ")
	if err := noNewline("After", afterLine); err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "After=%s\n", afterLine)
	if len(t.Wants) > 0 {
		wantsLine := strings.Join(t.Wants, " ")
		if err := noNewline("Wants", wantsLine); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "Wants=%s\n", wantsLine)
	}

	if t.ConditionPathExists != "" {
		if err := noNewline("ConditionPathExists", t.ConditionPathExists); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "ConditionPathExists=%s\n", strings.TrimSpace(t.ConditionPathExists))
	}

	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	if t.User != "" {
		if err := noNewline("User", t.User); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "User=%s\n", t.User)
	}
	if t.WorkingDirectory != "" {
		if err := noNewline("WorkingDirectory", t.WorkingDirectory); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "WorkingDirectory=%s\n", t.WorkingDirectory)
	}
	for _, env := range t.Environment {
		if err := noNewline("Environment", env); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "Environment=%s\n", env)
	}
	if err := noNewline("ExecStart", t.ExecStart); err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", t.ExecStart)
	if t.ExecReload != "" {
		if err := noNewline("ExecReload", t.ExecReload); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "ExecReload=%s\n", t.ExecReload)
	}
	if err := noNewline("Restart", restart); err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "Restart=%s\n", restart)
	if err := noNewline("RestartSec", restartSec); err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "RestartSec=%s\n", restartSec)
	fmt.Fprintf(&b, "OOMScoreAdjust=%d\n", t.OOMScoreAdjust)
	if t.MemoryHigh != "" {
		if err := noNewline("MemoryHigh", t.MemoryHigh); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "MemoryHigh=%s\n", strings.TrimSpace(t.MemoryHigh))
	}
	if t.MemoryMax != "" {
		if err := noNewline("MemoryMax", t.MemoryMax); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "MemoryMax=%s\n", strings.TrimSpace(t.MemoryMax))
	}
	if t.CPUQuota != "" {
		if err := noNewline("CPUQuota", t.CPUQuota); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "CPUQuota=%s\n", strings.TrimSpace(t.CPUQuota))
	}
	if t.LimitNOFILE > 0 {
		fmt.Fprintf(&b, "LimitNOFILE=%d\n", t.LimitNOFILE)
	}
	if t.ProtectSystem != "" {
		if err := noNewline("ProtectSystem", t.ProtectSystem); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "ProtectSystem=%s\n", strings.TrimSpace(t.ProtectSystem))
	}
	if t.PrivateTmp {
		b.WriteString("PrivateTmp=true\n")
	}
	if t.NoNewPrivileges {
		b.WriteString("NoNewPrivileges=true\n")
	}
	for _, extra := range t.ExtraService {
		if err := noNewline("ExtraService", extra); err != nil {
			return "", err
		}
		b.WriteString(extra + "\n")
	}

	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String(), nil
}

func noNewline(field, v string) error {
	if strings.ContainsAny(v, "\r\n") {
		return fmt.Errorf("systemd 字段 %s 不允许包含换行符", field)
	}
	return nil
}
