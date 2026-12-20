package keepalive

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/meijia115/2028vpshub/internal/modules/appstore"
)

const (
	// 对齐 appstore/precheck.go 阈值（兼容 1GB 云机约 950–1024MB 识别值与 2GB Swap 文件误差）
	LowMemThresholdMB  int64 = 1152
	MinSwapForLowMemMB int64 = 1950
	MinDiskFreeMB      int64 = 500

	ErrCodePrecheckBlocked = "PRECHECK_BLOCKED"
)

// EnvCheckItem 为单条环境自检明细。
type EnvCheckItem struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Value  string `json:"value"`
	Status string `json:"status"` // ok | warn | block
	Detail string `json:"detail"`
}

// EnvCheckResult 返回给前端与内部门禁的完整资源自检结果。
type EnvCheckResult struct {
	CanEnable         bool           `json:"can_enable"`
	CanRun            bool           `json:"can_run"`
	ChromiumInstalled bool           `json:"chromium_installed"`
	ChromiumPath      string         `json:"chromium_path,omitempty"`
	MemTotalMB        int64          `json:"mem_total_mb"`
	MemAvailableMB    int64          `json:"mem_available_mb"`
	SwapTotalMB       int64          `json:"swap_total_mb"`
	DiskFreeMB        int64          `json:"disk_free_mb"`
	Status            string         `json:"status"` // ok | warn | block
	Summary           string         `json:"summary"`
	ActionLabel       string         `json:"action_label,omitempty"`
	ActionTarget      string         `json:"action_target,omitempty"` // dashboard | appstore
	Items             []EnvCheckItem `json:"items"`
}

// DetectChromiumBinary 按常见路径与 PATH 探测本地 Chromium 可执行文件。
func DetectChromiumBinary() string {
	candidates := []string{
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/local/bin/chromium",
		"/snap/bin/chromium",
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil && strings.TrimSpace(p) != "" {
			return p
		}
	}
	return ""
}

// EvaluateEnvironment 综合物理内存、Swap、磁盘剩余空间与 Chromium 安装状态给出门禁结论。
func EvaluateEnvironment(facts appstore.HostFacts, chromiumPath string) EnvCheckResult {
	res := EnvCheckResult{
		CanEnable:         true,
		CanRun:            true,
		ChromiumInstalled: strings.TrimSpace(chromiumPath) != "",
		ChromiumPath:      strings.TrimSpace(chromiumPath),
		MemTotalMB:        facts.MemTotalMB,
		MemAvailableMB:    facts.MemAvailableMB,
		SwapTotalMB:       facts.SwapTotalMB,
		DiskFreeMB:        facts.DiskFreeMB,
		Status:            "ok",
		Summary:           "环境与资源自检通过，可安全启用并运行网站自动保活任务。",
		Items:             []EnvCheckItem{},
	}

	lowMem := facts.MemTotalMB > 0 && facts.MemTotalMB <= LowMemThresholdMB
	swapOK := facts.SwapTotalMB >= MinSwapForLowMemMB

	// 1. 物理内存与 Swap 硬拦截（最优先提示）
	if lowMem && !swapOK {
		res.CanEnable = false
		res.CanRun = false
		res.Status = "block"
		res.Summary = "检测到物理内存 ≤ 1GB 且 Swap 不足 2GB，已硬拦截启用与运行保活；请先去首页仪表盘一键开启 ≥ 2GB Swap。"
		res.ActionLabel = "一键去仪表盘开 2GB Swap"
		res.ActionTarget = "dashboard"
		res.Items = append(res.Items,
			EnvCheckItem{
				Key:    "memory",
				Label:  "物理内存",
				Value:  fmt.Sprintf("%d MB", facts.MemTotalMB),
				Status: "block",
				Detail: "无头浏览器瞬时内存占用较高，1GB 及以下内存主机必须开启 ≥ 2GB Swap 作为缓冲垫。",
			},
			EnvCheckItem{
				Key:    "swap",
				Label:  "Swap 交换空间",
				Value:  fmt.Sprintf("%d MB", facts.SwapTotalMB),
				Status: "block",
				Detail: "当前 Swap 小于 2GB（1950 MB），强行启动 Chromium 极易导致核心代理或网站被系统 OOM 杀掉。",
			},
		)
	} else {
		memVal := fmt.Sprintf("%d MB", facts.MemTotalMB)
		if facts.MemTotalMB == 0 {
			memVal = "未知"
		}
		res.Items = append(res.Items,
			EnvCheckItem{
				Key:    "memory",
				Label:  "物理内存",
				Value:  memVal,
				Status: "ok",
				Detail: "满足网站自动保活运行要求。",
			},
			EnvCheckItem{
				Key:    "swap",
				Label:  "Swap 交换空间",
				Value:  fmt.Sprintf("%d MB", facts.SwapTotalMB),
				Status: "ok",
				Detail: "Swap 缓冲条件已满足。",
			},
		)
	}

	// 2. 磁盘剩余空间检查
	if facts.DiskFreeMB > 0 && facts.DiskFreeMB < MinDiskFreeMB {
		res.CanEnable = false
		res.CanRun = false
		res.Status = "block"
		res.Summary = fmt.Sprintf("可用磁盘空间不足（剩余 %d MB，至少需要 %d MB），已拦截运行以免占满硬盘。", facts.DiskFreeMB, MinDiskFreeMB)
		res.Items = append(res.Items, EnvCheckItem{
			Key:    "disk",
			Label:  "剩余磁盘空间",
			Value:  fmt.Sprintf("%d MB", facts.DiskFreeMB),
			Status: "block",
			Detail: fmt.Sprintf("建议至少预留 %d MB 可用空间以供浏览器隔离区与截图临时文件使用。", MinDiskFreeMB),
		})
	} else {
		diskVal := fmt.Sprintf("%d MB", facts.DiskFreeMB)
		if facts.DiskFreeMB == 0 {
			diskVal = "未知"
		}
		res.Items = append(res.Items, EnvCheckItem{
			Key:    "disk",
			Label:  "剩余磁盘空间",
			Value:  diskVal,
			Status: "ok",
			Detail: fmt.Sprintf("高于最低 %d MB 安全空间阈值。", MinDiskFreeMB),
		})
	}

	// 3. Chromium 可执行文件检查
	if !res.ChromiumInstalled {
		res.CanRun = false
		if res.Status == "ok" {
			res.Status = "warn"
			res.Summary = "尚未检测到 Chromium 浏览器环境，请先前往软件商城一键安装后再运行保活任务。"
			res.ActionLabel = "去软件商城安装 Chromium"
			res.ActionTarget = "appstore"
		}
		res.Items = append(res.Items, EnvCheckItem{
			Key:    "chromium",
			Label:  "Chromium 浏览器",
			Value:  "未安装",
			Status: "warn",
			Detail: "保活模块按需拉起无头 Chromium，请先在「软件商城 → 保活依赖」安装 Chromium 浏览器环境。",
		})
	} else {
		res.Items = append(res.Items, EnvCheckItem{
			Key:    "chromium",
			Label:  "Chromium 浏览器",
			Value:  res.ChromiumPath,
			Status: "ok",
			Detail: "已就绪，运行时将自动采用低内存瘦身参数并在结束后彻底销毁进程组。",
		})
	}

	return res
}
