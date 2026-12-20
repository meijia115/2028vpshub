package appstore

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// PrecheckStatus 描述硬件与环境前置自检结论级别。
const (
	PrecheckOK    = "ok"    // 可直接安全安装
	PrecheckWarn  = "warn"  // 有风险提示，需用户确认后可继续
	PrecheckBlock = "block" // 硬拦截，必须先处理前置条件或更换方案
)

// PrecheckItem 表示单条检查项详情。
type PrecheckItem struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Value  string `json:"value"`
	Status string `json:"status"` // ok | warn | block
	Detail string `json:"detail"`
}

// PrecheckResult 描述某款应用的完整前置自检结果。
type PrecheckResult struct {
	Status       string         `json:"status"` // ok | warn | block
	Summary      string         `json:"summary"`
	NeedsConfirm bool           `json:"needs_confirm,omitempty"`
	ActionLabel  string         `json:"action_label,omitempty"`
	ActionTarget string         `json:"action_target,omitempty"`
	Items        []PrecheckItem `json:"items"`
}

// HostFacts 抽象宿主机硬件、内核与虚拟化信息，便于免 root 单元测试注入。
type HostFacts struct {
	Arch           string `json:"arch"`
	MemTotalMB     int64  `json:"mem_total_mb"`
	MemAvailableMB int64  `json:"mem_available_mb"`
	SwapTotalMB    int64  `json:"swap_total_mb"`
	DiskFreeMB     int64  `json:"disk_free_mb"`
	KernelRelease  string `json:"kernel_release"`
	KernelMajor    int    `json:"kernel_major"`
	KernelMinor    int    `json:"kernel_minor"`
	VirtType       string `json:"virt_type"`
	HasBTF         bool   `json:"has_btf"`
	IsOpenVZ       bool   `json:"is_openvz"`
}

// HostProbe 读取宿主机真实环境信息。
type HostProbe func() HostFacts

// DetectHostFacts 采集当前真实 Linux 主机内存、Swap、磁盘、内核与 BTF/虚拟化信息。
func DetectHostFacts() HostFacts {
	facts := HostFacts{
		Arch: runtime.GOARCH,
	}
	facts.MemTotalMB, facts.MemAvailableMB, facts.SwapTotalMB = readMeminfoMB("/proc/meminfo")
	facts.DiskFreeMB = readDiskFreeMB("/")
	facts.KernelRelease = readTrimmedFile("/proc/sys/kernel/osrelease")
	facts.KernelMajor, facts.KernelMinor = ParseKernelVersion(facts.KernelRelease)

	if _, err := os.Stat("/proc/vz"); err == nil {
		if _, err2 := os.Stat("/proc/bc"); err2 == nil {
			facts.IsOpenVZ = true
			facts.VirtType = "openvz"
		}
	}
	if facts.VirtType == "" {
		facts.VirtType = detectVirtHint()
	}
	if strings.Contains(strings.ToLower(facts.VirtType), "openvz") {
		facts.IsOpenVZ = true
	}

	facts.HasBTF = detectBTFSupport(facts.KernelRelease)
	return facts
}

func readMeminfoMB(path string) (totalMB, availMB, swapMB int64) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalMB = kb / 1024
		case "MemAvailable:":
			availMB = kb / 1024
		case "SwapTotal:":
			swapMB = kb / 1024
		}
	}
	return totalMB, availMB, swapMB
}

func readDiskFreeMB(path string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0
	}
	if st.Bsize <= 0 {
		return 0
	}
	return int64(st.Bavail) * int64(st.Bsize) / (1024 * 1024)
}

func readTrimmedFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func detectVirtHint() string {
	if raw := readTrimmedFile("/sys/class/dmi/id/sys_vendor"); raw != "" {
		return strings.ToLower(raw)
	}
	if b, err := os.ReadFile("/proc/1/environ"); err == nil {
		s := string(b)
		if strings.Contains(s, "container=lxc") {
			return "lxc"
		}
		if strings.Contains(s, "container=openvz") {
			return "openvz"
		}
	}
	return "unknown"
}

func detectBTFSupport(kernelRelease string) bool {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		return true
	}
	if hasKernelConfigBTF("/proc/config.gz") {
		return true
	}
	if kernelRelease != "" {
		if hasKernelConfigBTF(filepath.Join("/boot", "config-"+kernelRelease)) {
			return true
		}
	}
	return false
}

func hasKernelConfigBTF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return false
		}
		defer gz.Close()
		r = gz
	}
	data, err := io.ReadAll(io.LimitReader(r, 2*1024*1024))
	if err != nil {
		return false
	}
	content := string(data)
	return strings.Contains(content, "CONFIG_DEBUG_INFO_BTF=y") &&
		strings.Contains(content, "CONFIG_BPF_SYSCALL=y")
}

// ParseKernelVersion 从 `uname -r` 字符串解析主/次版本号（如 "6.1.0-28-amd64" -> 6, 1）。
func ParseKernelVersion(release string) (major, minor int) {
	s := strings.TrimSpace(release)
	if s == "" {
		return 0, 0
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return 0, 0
	}
	majStr := leadingDigits(parts[0])
	minStr := leadingDigits(parts[1])
	major, _ = strconv.Atoi(majStr)
	minor, _ = strconv.Atoi(minStr)
	return major, minor
}

func leadingDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			break
		}
	}
	return b.String()
}

// EvaluatePrecheck 针对指定应用和主机硬件信息执行人性化前置自检。
func EvaluatePrecheck(spec AppSpec, facts HostFacts) PrecheckResult {
	res := PrecheckResult{
		Status:  PrecheckOK,
		Summary: "硬件与系统环境检测通过，可安心安装。",
		Items:   []PrecheckItem{},
	}

	// 基础磁盘检查
	if spec.MinDiskMB > 0 && facts.DiskFreeMB > 0 {
		if facts.DiskFreeMB < spec.MinDiskMB {
			res.Items = append(res.Items, PrecheckItem{
				Key:    "disk",
				Label:  "可用磁盘空间",
				Value:  fmt.Sprintf("%d MB", facts.DiskFreeMB),
				Status: PrecheckBlock,
				Detail: fmt.Sprintf("建议至少剩余 %d MB 空间后再安装，避免占满硬盘导致服务异常。", spec.MinDiskMB),
			})
			res.Status = PrecheckBlock
			res.Summary = fmt.Sprintf("剩余磁盘空间不足（当前 %d MB，建议 ≥ %d MB）。", facts.DiskFreeMB, spec.MinDiskMB)
		} else {
			res.Items = append(res.Items, PrecheckItem{
				Key:    "disk",
				Label:  "可用磁盘空间",
				Value:  fmt.Sprintf("%d MB", facts.DiskFreeMB),
				Status: PrecheckOK,
				Detail: fmt.Sprintf("满足最低 %d MB 空间建议。", spec.MinDiskMB),
			})
		}
	}

	switch spec.PrecheckType {
	case "postgresql":
		return evaluatePostgreSQL(facts, res)
	case "chromium":
		return evaluateChromium(facts, res)
	case "dae":
		return evaluateDae(facts, res)
	default:
		return res
	}
}

func evaluatePostgreSQL(facts HostFacts, res PrecheckResult) PrecheckResult {
	lowMem := facts.MemTotalMB > 0 && facts.MemTotalMB <= 1152 // 兼容 1GB 云机约 950–1024MB 识别值
	hasSwap := facts.SwapTotalMB >= 1024

	if lowMem {
		memDetail := "1GB 及以下小内存主机建议优先使用外部免费云库（如 Neon / Supabase），省内存且换机不怕丢索引。"
		swapStatus := PrecheckOK
		swapDetail := fmt.Sprintf("已检测到 %d MB Swap，可缓解突发内存压力。", facts.SwapTotalMB)
		if !hasSwap {
			swapStatus = PrecheckWarn
			swapDetail = "当前未开启 ≥1GB Swap；如坚持在本机安装 PostgreSQL，强烈建议先去首页开启 2GB Swap。"
			res.ActionLabel = "去首页开启 Swap"
			res.ActionTarget = "dashboard"
		}
		res.Items = append(res.Items,
			PrecheckItem{
				Key:    "memory",
				Label:  "物理内存",
				Value:  fmt.Sprintf("%d MB", facts.MemTotalMB),
				Status: PrecheckWarn,
				Detail: memDetail,
			},
			PrecheckItem{
				Key:    "swap",
				Label:  "Swap 交换空间",
				Value:  fmt.Sprintf("%d MB", facts.SwapTotalMB),
				Status: swapStatus,
				Detail: swapDetail,
			},
		)
		if res.Status != PrecheckBlock {
			res.Status = PrecheckWarn
			res.NeedsConfirm = true
			if !hasSwap {
				res.Summary = "检测到低内存且未开启 ≥1GB Swap：建议优先用外部云库，若坚持本机安装请确认风险（推荐先开 Swap）。"
			} else {
				res.Summary = "检测到 ≤1GB 内存主机：建议优先使用外部免费云 PostgreSQL，如坚持本机安装请确认风险。"
			}
		}
		return res
	}

	res.Items = append(res.Items, PrecheckItem{
		Key:    "memory",
		Label:  "物理内存",
		Value:  fmt.Sprintf("%d MB", facts.MemTotalMB),
		Status: PrecheckOK,
		Detail: "内存充足（≥ 2GB 档位），可稳定运行本机轻量 PostgreSQL。",
	})
	if res.Status == PrecheckOK {
		res.Summary = "配置充足，可稳定运行本机轻量 PostgreSQL。"
	}
	return res
}

func evaluateChromium(facts HostFacts, res PrecheckResult) PrecheckResult {
	lowMem := facts.MemTotalMB > 0 && facts.MemTotalMB <= 1152
	swapOK := facts.SwapTotalMB >= 1950 // 留出 2048MB 文件实际分配误差（约 2000–2048MB）

	if lowMem && !swapOK {
		res.Items = append(res.Items,
			PrecheckItem{
				Key:    "memory",
				Label:  "物理内存",
				Value:  fmt.Sprintf("%d MB", facts.MemTotalMB),
				Status: PrecheckBlock,
				Detail: "Chromium 运行瞬时内存较高，1GB 及以下内存主机必须先开启 ≥ 2GB Swap。",
			},
			PrecheckItem{
				Key:    "swap",
				Label:  "Swap 交换空间",
				Value:  fmt.Sprintf("%d MB", facts.SwapTotalMB),
				Status: PrecheckBlock,
				Detail: "当前 Swap 不足 2GB，直接安装运行极易触发 OOM 杀进程导致网站或代理掉线。",
			},
		)
		res.Status = PrecheckBlock
		res.ActionLabel = "一键去首页开 2GB Swap"
		res.ActionTarget = "dashboard"
		res.Summary = "当前为 ≤1GB 内存且未开启 ≥2GB Swap，已拦截安装；请先前往首页一键开启 2GB Swap。"
		return res
	}

	res.Items = append(res.Items,
		PrecheckItem{
			Key:    "memory",
			Label:  "物理内存",
			Value:  fmt.Sprintf("%d MB", facts.MemTotalMB),
			Status: PrecheckOK,
			Detail: "满足保活浏览器基本内存要求。",
		},
		PrecheckItem{
			Key:    "swap",
			Label:  "Swap 交换空间",
			Value:  fmt.Sprintf("%d MB", facts.SwapTotalMB),
			Status: PrecheckOK,
			Detail: "Swap 缓冲条件已满足。",
		},
	)
	if res.Status == PrecheckOK {
		res.Summary = "内存、Swap 与磁盘条件通过，可按需安装 Chromium 保活环境。"
	}
	return res
}

func evaluateDae(facts HostFacts, res PrecheckResult) PrecheckResult {
	kernelStr := facts.KernelRelease
	if kernelStr == "" {
		kernelStr = "未知"
	}

	if facts.IsOpenVZ {
		res.Items = append(res.Items, PrecheckItem{
			Key:    "virt",
			Label:  "虚拟化环境",
			Value:  "OpenVZ 受限容器",
			Status: PrecheckBlock,
			Detail: "OpenVZ 共享宿主机旧内核，不支持 dae 所需的 eBPF/BTF 透明分流能力。",
		})
		res.Status = PrecheckBlock
		res.Summary = "当前服务器内核或虚拟化环境（OpenVZ）不支持 dae，已禁用安装以免装完报错。"
		return res
	}

	kernelOK := facts.KernelMajor > 5 || (facts.KernelMajor == 5 && facts.KernelMinor >= 17)
	if !kernelOK {
		res.Items = append(res.Items, PrecheckItem{
			Key:    "kernel",
			Label:  "Linux 内核版本",
			Value:  kernelStr,
			Status: PrecheckBlock,
			Detail: "dae 固定版 v1.1.0 要求 Linux 内核 ≥ 5.17（Debian 12 默认 6.1、Ubuntu 24.04 默认 6.8 均满足）。",
		})
		res.Status = PrecheckBlock
		res.Summary = fmt.Sprintf("当前服务器内核（%s）低于 5.17，不支持 dae，已拦截安装。", kernelStr)
		return res
	}

	res.Items = append(res.Items, PrecheckItem{
		Key:    "kernel",
		Label:  "Linux 内核版本",
		Value:  kernelStr,
		Status: PrecheckOK,
		Detail: "满足内核 ≥ 5.17 要求。",
	})

	if !facts.HasBTF {
		res.Items = append(res.Items, PrecheckItem{
			Key:    "btf",
			Label:  "eBPF / BTF 支持",
			Value:  "未检测到",
			Status: PrecheckBlock,
			Detail: "未检测到 /sys/kernel/btf/vmlinux 或内核 CONFIG_DEBUG_INFO_BTF=y，可能是受限 LXC/定制内核。",
		})
		res.Status = PrecheckBlock
		res.Summary = "当前服务器内核不支持 dae 所需的 eBPF/BTF 特性，已拦截安装防止报错。"
		return res
	}

	res.Items = append(res.Items, PrecheckItem{
		Key:    "btf",
		Label:  "eBPF / BTF 支持",
		Value:  "已支持",
		Status: PrecheckOK,
		Detail: "内核已启用 BTF 与 eBPF，可运行固定版 dae v1.1.0。",
	})
	if res.Status == PrecheckOK {
		res.Summary = fmt.Sprintf("内核（%s）与 eBPF/BTF 检测通过，可安装固定版 dae v1.1.0。", kernelStr)
	}
	return res
}
