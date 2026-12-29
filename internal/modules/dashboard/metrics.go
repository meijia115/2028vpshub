package dashboard

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	oneGiBBytes       = int64(1024 * 1024 * 1024)
	publicIPCacheTTL  = 30 * time.Minute
	memWarnPercent    = 85.0
	diskWarnPercent   = 90.0
)

// CPUStat 保存 /proc/stat 第一行汇总计数。
type CPUStat struct {
	User    uint64
	Nice    uint64
	System  uint64
	Idle    uint64
	IOWait  uint64
	IRQ     uint64
	SoftIRQ uint64
	Steal   uint64
}

func (c CPUStat) total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
}

func (c CPUStat) idleTotal() uint64 {
	return c.Idle + c.IOWait
}

// MemInfo 保存 /proc/meminfo 关键指标（字节）。
type MemInfo struct {
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	UsedPercent    float64 `json:"used_percent"`
	SwapTotalBytes uint64 `json:"swap_total_bytes"`
	SwapFreeBytes  uint64 `json:"swap_free_bytes"`
	SwapUsedBytes  uint64 `json:"swap_used_bytes"`
	SwapPercent    float64 `json:"swap_percent"`
}

// DiskInfo 描述单个挂载点磁盘占用（字节）。
type DiskInfo struct {
	Path        string  `json:"path"`
	TotalBytes  uint64  `json:"total_bytes"`
	FreeBytes   uint64  `json:"free_bytes"`
	AvailBytes  uint64  `json:"avail_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	UsedPercent float64 `json:"used_percent"`
}

// NetCounters 保存网卡累计收发字节数（已剔除回环口 lo）。
type NetCounters struct {
	RxBytes uint64
	TxBytes uint64
}

// NetRate 描述实时网卡速率与累计流量。
type NetRate struct {
	RxBytesPerSec float64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec float64 `json:"tx_bytes_per_sec"`
	TotalRxBytes  uint64  `json:"total_rx_bytes"`
	TotalTxBytes  uint64  `json:"total_tx_bytes"`
}

// LoadAvg 描述 /proc/loadavg 三个负载均值。
type LoadAvg struct {
	One     float64 `json:"one"`
	Five    float64 `json:"five"`
	Fifteen float64 `json:"fifteen"`
}

// Warning 描述首页标黄/标红提醒条目。
type Warning struct {
	Level   string `json:"level"`   // warn | danger
	Code    string `json:"code"`    // low_mem_no_swap | high_mem_usage | low_disk_space
	Title   string `json:"title"`
	Message string `json:"message"`
}

// Snapshot 表示返回给仪表盘前端的实时系统快照。
type Snapshot struct {
	Timestamp      string    `json:"timestamp"`
	Hostname       string    `json:"hostname"`
	Arch           string    `json:"arch"`
	OS             string    `json:"os"`
	KernelVersion  string    `json:"kernel_version"`
	PublicIP       string    `json:"public_ip"`
	CPUCores       int       `json:"cpu_cores"`
	CPUPercent     float64   `json:"cpu_percent"`
	Memory         MemInfo   `json:"memory"`
	DiskRoot       DiskInfo  `json:"disk_root"`
	DiskWWW        *DiskInfo `json:"disk_www,omitempty"`
	Network        NetRate   `json:"network"`
	Load           LoadAvg   `json:"load"`
	UptimeSeconds  uint64    `json:"uptime_seconds"`
	Warnings       []Warning `json:"warnings"`
	BBR            BBRStatus `json:"bbr"`
	Swap           SwapState `json:"swap"`
	OnboardingOpen bool      `json:"onboarding_open"`
}

// Collector 维护上一次 CPU 与网卡采样基线以及公网 IP 缓存。
type Collector struct {
	mu          sync.Mutex
	hasPrevCPU  bool
	prevCPU     CPUStat
	hasPrevNet  bool
	prevNet     NetCounters
	prevNetTime time.Time

	ipMu       sync.Mutex
	cachedIP   string
	ipCachedAt time.Time
	ipFetcher  func(ctx context.Context) (string, error)
}

// NewCollector 创建一个仪表盘指标采集器。
func NewCollector() *Collector {
	return &Collector{
		ipFetcher: defaultFetchPublicIP,
	}
}

// ParseCPUStat 解析 /proc/stat 第一行汇总 CPU 时间片。
func ParseCPUStat(raw string) (CPUStat, error) {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return CPUStat{}, fmt.Errorf("/proc/stat cpu 行字段不足: %q", line)
		}
		parse := func(idx int) uint64 {
			if idx >= len(fields) {
				return 0
			}
			v, _ := strconv.ParseUint(fields[idx], 10, 64)
			return v
		}
		return CPUStat{
			User:    parse(1),
			Nice:    parse(2),
			System:  parse(3),
			Idle:    parse(4),
			IOWait:  parse(5),
			IRQ:     parse(6),
			SoftIRQ: parse(7),
			Steal:   parse(8),
		}, nil
	}
	return CPUStat{}, fmt.Errorf("/proc/stat 未找到汇总 cpu 行")
}

// CalcCPUPercent 根据前后两次采样计算 CPU 使用率（0–100），防 uint64 下溢回绕。
func CalcCPUPercent(prev, cur CPUStat) float64 {
	prevTotal, curTotal := prev.total(), cur.total()
	if curTotal <= prevTotal {
		return 0
	}
	totalDelta := float64(curTotal - prevTotal)
	prevIdle, curIdle := prev.idleTotal(), cur.idleTotal()
	var idleDelta float64
	if curIdle > prevIdle {
		idleDelta = float64(curIdle - prevIdle)
	}
	pct := (totalDelta - idleDelta) / totalDelta * 100
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return round1(pct)
}

// ParseMemInfo 解析 /proc/meminfo 关键内存与 Swap 指标。
func ParseMemInfo(raw string) MemInfo {
	m := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		// /proc/meminfo 默认单位为 KiB
		if len(fields) >= 2 && strings.EqualFold(fields[1], "kB") {
			val *= 1024
		}
		m[strings.TrimSpace(k)] = val
	}

	total := m["MemTotal"]
	avail := m["MemAvailable"]
	if avail == 0 {
		// 兼容极少数环境缺失 MemAvailable
		avail = m["MemFree"] + m["Buffers"] + m["Cached"]
	}
	if avail > total {
		avail = total
	}
	used := total - avail
	usedPct := 0.0
	if total > 0 {
		usedPct = round1(float64(used) / float64(total) * 100)
	}

	swapTotal := m["SwapTotal"]
	swapFree := m["SwapFree"]
	if swapFree > swapTotal {
		swapFree = swapTotal
	}
	swapUsed := swapTotal - swapFree
	swapPct := 0.0
	if swapTotal > 0 {
		swapPct = round1(float64(swapUsed) / float64(swapTotal) * 100)
	}

	return MemInfo{
		TotalBytes:     total,
		AvailableBytes: avail,
		UsedBytes:      used,
		UsedPercent:    usedPct,
		SwapTotalBytes: swapTotal,
		SwapFreeBytes:  swapFree,
		SwapUsedBytes:  swapUsed,
		SwapPercent:    swapPct,
	}
}

// ParseUptime 解析 /proc/uptime 第一列秒数。
func ParseUptime(raw string) uint64 {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0
	}
	sec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || sec < 0 {
		return 0
	}
	return uint64(sec)
}

// ParseLoadAvg 解析 /proc/loadavg 前三列系统负载。
func ParseLoadAvg(raw string) LoadAvg {
	fields := strings.Fields(strings.TrimSpace(raw))
	var out LoadAvg
	if len(fields) >= 1 {
		out.One, _ = strconv.ParseFloat(fields[0], 64)
	}
	if len(fields) >= 2 {
		out.Five, _ = strconv.ParseFloat(fields[1], 64)
	}
	if len(fields) >= 3 {
		out.Fifteen, _ = strconv.ParseFloat(fields[2], 64)
	}
	return out
}

// ParseNetDev 解析 /proc/net/dev，汇总除回环口 lo 外的所有网卡收发字节。
func ParseNetDev(raw string) NetCounters {
	var total NetCounters
	sc := bufio.NewScanner(strings.NewReader(raw))
	lineIdx := 0
	for sc.Scan() {
		lineIdx++
		if lineIdx <= 2 {
			continue
		}
		line := strings.TrimSpace(sc.Text())
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(iface) == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		total.RxBytes += rx
		total.TxBytes += tx
	}
	return total
}

// EvaluateWarnings 按 spec 模块 1 规则生成标黄/标红健康提示。
func EvaluateWarnings(mem MemInfo, diskRoot DiskInfo) []Warning {
	var warnings []Warning
	// 内存 <= 1GB 且未开启 Swap
	if int64(mem.TotalBytes) > 0 && int64(mem.TotalBytes) <= oneGiBBytes && mem.SwapTotalBytes == 0 {
		warnings = append(warnings, Warning{
			Level:   "warn",
			Code:    "low_mem_no_swap",
			Title:   "低配内存未开启 Swap",
			Message: "检测到物理内存 ≤ 1 GB 且尚未启用 Swap 虚拟内存，高负载时容易被系统杀进程，建议立即在下方一键开启 2 GB Swap。",
		})
	}
	// 内存占用 > 85%
	if mem.UsedPercent > memWarnPercent {
		warnings = append(warnings, Warning{
			Level:   "warn",
			Code:    "high_mem_usage",
			Title:   "内存使用率偏高",
			Message: fmt.Sprintf("当前物理内存占用已达 %.1f%%（超过 85%% 警戒线），请留意服务内存占用或适当增大 Swap。", mem.UsedPercent),
		})
	}
	// 根分区剩余空间不足 10%
	if diskRoot.TotalBytes > 0 && diskRoot.UsedPercent >= diskWarnPercent {
		warnings = append(warnings, Warning{
			Level:   "danger",
			Code:    "low_disk_space",
			Title:   "磁盘剩余空间不足",
			Message: fmt.Sprintf("根分区已使用 %.1f%%（剩余不足 10%%），请及时清理无用文件或缓存以免影响建站与备份。", diskRoot.UsedPercent),
		})
	}
	if warnings == nil {
		warnings = []Warning{}
	}
	return warnings
}

// ReadDiskInfo 通过 syscall.Statfs 读取路径所在文件系统容量。
func ReadDiskInfo(path string) (DiskInfo, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return DiskInfo{Path: path}, err
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bfree * bsize
	avail := st.Bavail * bsize
	used := uint64(0)
	if total >= free {
		used = total - free
	}
	pct := 0.0
	if total > 0 {
		pct = round1(float64(used) / float64(total) * 100)
	}
	return DiskInfo{
		Path:        path,
		TotalBytes:  total,
		FreeBytes:   free,
		AvailBytes:  avail,
		UsedBytes:   used,
		UsedPercent: pct,
	}, nil
}

// Collect 采集一次完整系统快照。
func (c *Collector) Collect(ctx context.Context, onboardingDismissed bool, opt *Optimizer) Snapshot {
	now := time.Now()
	hostname, _ := os.Hostname()
	kernel := readTrimmedFile("/proc/sys/kernel/osrelease")

	var cpuPct float64
	if rawStat, err := os.ReadFile("/proc/stat"); err == nil {
		if cur, err := ParseCPUStat(string(rawStat)); err == nil {
			c.mu.Lock()
			if c.hasPrevCPU {
				cpuPct = CalcCPUPercent(c.prevCPU, cur)
			}
			c.prevCPU = cur
			c.hasPrevCPU = true
			c.mu.Unlock()
		}
	}

	var mem MemInfo
	if rawMem, err := os.ReadFile("/proc/meminfo"); err == nil {
		mem = ParseMemInfo(string(rawMem))
	}

	var uptime uint64
	if rawUp, err := os.ReadFile("/proc/uptime"); err == nil {
		uptime = ParseUptime(string(rawUp))
	}

	var load LoadAvg
	if rawLoad, err := os.ReadFile("/proc/loadavg"); err == nil {
		load = ParseLoadAvg(string(rawLoad))
	}

	var netRate NetRate
	if rawNet, err := os.ReadFile("/proc/net/dev"); err == nil {
		cur := ParseNetDev(string(rawNet))
		netRate.TotalRxBytes = cur.RxBytes
		netRate.TotalTxBytes = cur.TxBytes
		c.mu.Lock()
		if c.hasPrevNet {
			dt := now.Sub(c.prevNetTime).Seconds()
			if dt > 0 {
				if cur.RxBytes >= c.prevNet.RxBytes {
					netRate.RxBytesPerSec = round1(float64(cur.RxBytes-c.prevNet.RxBytes) / dt)
				}
				if cur.TxBytes >= c.prevNet.TxBytes {
					netRate.TxBytesPerSec = round1(float64(cur.TxBytes-c.prevNet.TxBytes) / dt)
				}
			}
		}
		c.prevNet = cur
		c.prevNetTime = now
		c.hasPrevNet = true
		c.mu.Unlock()
	}

	diskRoot, _ := ReadDiskInfo("/")
	var diskWWW *DiskInfo
	if fi, err := os.Stat("/var/www"); err == nil && fi.IsDir() {
		if d, err := ReadDiskInfo("/var/www"); err == nil {
			diskWWW = &d
		}
	}

	var bbr BBRStatus
	var swap SwapState
	if opt != nil {
		bbr = opt.DetectBBR()
		swap = opt.DetectSwap()
	}

	return Snapshot{
		Timestamp:      now.UTC().Format(time.RFC3339),
		Hostname:       hostname,
		Arch:           runtime.GOARCH,
		OS:             runtime.GOOS,
		KernelVersion:  kernel,
		PublicIP:       c.getPublicIP(ctx),
		CPUCores:       runtime.NumCPU(),
		CPUPercent:     cpuPct,
		Memory:         mem,
		DiskRoot:       diskRoot,
		DiskWWW:        diskWWW,
		Network:        netRate,
		Load:           load,
		UptimeSeconds:  uptime,
		Warnings:       EvaluateWarnings(mem, diskRoot),
		BBR:            bbr,
		Swap:           swap,
		OnboardingOpen: !onboardingDismissed,
	}
}

func (c *Collector) getPublicIP(ctx context.Context) string {
	c.ipMu.Lock()
	if c.cachedIP != "" && time.Since(c.ipCachedAt) < publicIPCacheTTL {
		ip := c.cachedIP
		c.ipMu.Unlock()
		return ip
	}
	c.ipMu.Unlock()

	if c.ipFetcher == nil {
		return ""
	}
	fctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ip, err := c.ipFetcher(fctx)
	if err != nil || strings.TrimSpace(ip) == "" {
		return ""
	}
	ip = strings.TrimSpace(ip)
	c.ipMu.Lock()
	c.cachedIP = ip
	c.ipCachedAt = time.Now()
	c.ipMu.Unlock()
	return ip
}

func defaultFetchPublicIP(ctx context.Context) (string, error) {
	endpoints := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
	}
	client := &http.Client{Timeout: 2 * time.Second}
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			s := strings.TrimSpace(string(body))
			if s != "" && len(s) <= 64 && !strings.ContainsAny(s, "<>\r\n\t ") {
				return s, nil
			}
		}
	}
	return "", fmt.Errorf("无法获取公网 IP")
}

func readTrimmedFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
