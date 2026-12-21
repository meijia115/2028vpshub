package keepalive

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultProfilesRoot  = "/var/lib/vpshub/keepalive/profiles"
	identityFileName     = "identity.json"
	latestScreenshotName = "latest_screenshot.png"
)

var taskIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{2,63}$`)

// DeviceIdentity 保存每个独立隔离区首次创建时绑定的固定“电脑身份”。
type DeviceIdentity struct {
	UserAgent  string `json:"user_agent"`
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	Locale     string `json:"locale"`
	Timezone   string `json:"timezone"`
	CreatedAt  string `json:"created_at"`
}

// ProfileInfo 返回隔离区摘要信息供前端展示。
type ProfileInfo struct {
	Dir       string         `json:"dir"`
	Exists    bool           `json:"exists"`
	SizeBytes int64          `json:"size_bytes"`
	Identity  DeviceIdentity `json:"identity"`
}

var defaultUserAgents = []string{
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
}

var defaultViewports = [][2]int{
	{1366, 768},
	{1440, 900},
	{1280, 800},
	{1920, 1080},
}

// 大体积静态缓存目录黑名单（严禁包含 Cookies / Local Storage / Session Storage / IndexedDB / Preferences / identity.json）。
var cacheDirsToPurge = []string{
	"Default/Cache",
	"Default/Code Cache",
	"Default/GPUCache",
	"Default/DawnCache",
	"Default/DawnWebGPUCache",
	"Default/DawnGraphiteCache",
	"Default/ShaderCache",
	"Default/Media Cache",
	"Default/Service Worker/CacheStorage",
	"Default/Service Worker/ScriptCache",
	"Default/Application Cache",
	"ShaderCache",
	"GrShaderCache",
	"GraphiteDawnCache",
	"component_crx_cache",
	"extensions_crx_cache",
	"Crashpad",
	"BrowserMetrics",
}

var staleSingletonFiles = []string{
	"DevToolsActivePort",
	"SingletonLock",
	"SingletonCookie",
	"SingletonSocket",
}

// ValidateTaskID 严格校验任务 ID，彻底杜绝目录穿越。
func ValidateTaskID(taskID string) (string, error) {
	id := strings.TrimSpace(taskID)
	if !taskIDRe.MatchString(id) || strings.Contains(id, "..") {
		return "", fmt.Errorf("非法的保活任务 ID：%q", taskID)
	}
	return id, nil
}

// ProfileDir 返回单个任务的独立隔离区目录路径（已做路径逃逸校验）。
func ProfileDir(root, taskID string) (string, error) {
	id, err := ValidateTaskID(taskID)
	if err != nil {
		return "", err
	}
	base := strings.TrimSpace(root)
	if base == "" {
		base = DefaultProfilesRoot
	}
	cleanBase := filepath.Clean(base)
	target := filepath.Join(cleanBase, id)
	rel, err := filepath.Rel(cleanBase, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.Contains(rel, string(filepath.Separator)) {
		return "", errors.New("隔离区路径非法")
	}
	return target, nil
}

// EnsureProfileAndIdentity 创建任务独立隔离区并加载/持久化固定设备身份。
func EnsureProfileAndIdentity(root, taskID, preferredLocale, preferredTimezone string) (string, DeviceIdentity, error) {
	dir, err := ProfileDir(root, taskID)
	if err != nil {
		return "", DeviceIdentity{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", DeviceIdentity{}, fmt.Errorf("创建保活隔离区目录失败: %w", err)
	}
	_ = os.Chmod(dir, 0o700)

	idPath := filepath.Join(dir, identityFileName)
	if b, err := os.ReadFile(idPath); err == nil && len(b) > 0 {
		var existing DeviceIdentity
		if err := json.Unmarshal(b, &existing); err == nil && existing.UserAgent != "" && existing.Width >= 800 && existing.Height >= 600 {
			if existing.Locale == "" {
				existing.Locale = defaultLocale(preferredLocale)
			}
			if existing.Timezone == "" {
				existing.Timezone = defaultTimezone(preferredTimezone)
			}
			return dir, existing, nil
		}
	}

	ua := defaultUserAgents[cryptoRandInt(len(defaultUserAgents))]
	vp := defaultViewports[cryptoRandInt(len(defaultViewports))]
	identity := DeviceIdentity{
		UserAgent: ua,
		Width:     vp[0],
		Height:    vp[1],
		Locale:    defaultLocale(preferredLocale),
		Timezone:  defaultTimezone(preferredTimezone),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := writeIdentityFile(idPath, identity); err != nil {
		return "", DeviceIdentity{}, err
	}
	return dir, identity, nil
}

func writeIdentityFile(path string, id DeviceIdentity) error {
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func defaultLocale(s string) string {
	v := strings.TrimSpace(s)
	if v == "" {
		return "en-US"
	}
	return v
}

func defaultTimezone(s string) string {
	v := strings.TrimSpace(s)
	if v == "" {
		return "UTC"
	}
	return v
}

func cryptoRandInt(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

// CleanupStaleLaunchFiles 启动 Chromium 前清理旧的 DevToolsActivePort 与残留 Singleton*，彻底防串端口。
func CleanupStaleLaunchFiles(profileDir string) {
	for _, name := range staleSingletonFiles {
		_ = os.Remove(filepath.Join(profileDir, name))
	}
}

// CleanProfileCache 运行结束后自动清理大体积缓存目录，严格保留 Cookies/Local Storage/Preferences/identity.json。
func CleanProfileCache(profileDir string) (int64, error) {
	if strings.TrimSpace(profileDir) == "" {
		return 0, nil
	}
	cleanBase := filepath.Clean(profileDir)
	var freed int64
	var firstErr error
	for _, rel := range cacheDirsToPurge {
		target := filepath.Join(cleanBase, filepath.FromSlash(rel))
		// 二次路径校验
		r, err := filepath.Rel(cleanBase, target)
		if err != nil || strings.HasPrefix(r, "..") {
			continue
		}
		if _, err := os.Stat(target); err != nil {
			continue
		}
		size := dirSizeBytes(target)
		if err := os.RemoveAll(target); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		freed += size
	}
	CleanupStaleLaunchFiles(cleanBase)
	return freed, firstErr
}

// ResetProfile 清空任务隔离区登录态；默认保留固定设备身份 identity.json（除非 resetIdentity=true）。
func ResetProfile(root, taskID string, resetIdentity bool) error {
	dir, err := ProfileDir(root, taskID)
	if err != nil {
		return err
	}
	var saved []byte
	idPath := filepath.Join(dir, identityFileName)
	if !resetIdentity {
		saved, _ = os.ReadFile(idPath)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("清理隔离区失败: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("重建隔离区失败: %w", err)
	}
	if len(saved) > 0 {
		if err := os.WriteFile(idPath, saved, 0o600); err != nil {
			return fmt.Errorf("恢复固定设备身份失败: %w", err)
		}
	}
	return nil
}

// RemoveProfile 删除任务对应的整个隔离区目录（删除任务时调用）。
func RemoveProfile(root, taskID string) error {
	dir, err := ProfileDir(root, taskID)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// ScreenshotPath 返回任务最近一次运行凭证截图的固定路径（每任务仅覆盖保留 1 张）。
func ScreenshotPath(root, taskID string) (string, error) {
	dir, err := ProfileDir(root, taskID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, latestScreenshotName), nil
}

// SaveLatestScreenshot 原子覆盖保存任务最近一次运行截图（0600）。
func SaveLatestScreenshot(root, taskID string, png []byte) error {
	if len(png) == 0 {
		return nil
	}
	dst, err := ScreenshotPath(root, taskID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".screenshot-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(png); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// HasLatestScreenshot 检查任务是否已留存最近一次运行凭证截图。
func HasLatestScreenshot(root, taskID string) bool {
	p, err := ScreenshotPath(root, taskID)
	if err != nil {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}

// InspectProfile 返回隔离区当前占用体积与固定设备身份。
func InspectProfile(root, taskID string) ProfileInfo {
	dir, err := ProfileDir(root, taskID)
	if err != nil {
		return ProfileInfo{}
	}
	info := ProfileInfo{Dir: dir}
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		info.Exists = true
		info.SizeBytes = dirSizeBytes(dir)
	}
	if b, err := os.ReadFile(filepath.Join(dir, identityFileName)); err == nil && len(b) > 0 {
		_ = json.Unmarshal(b, &info.Identity)
	}
	return info
}

func dirSizeBytes(path string) int64 {
	var total int64
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}
