package appstore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ChromiumCandidatePaths 是 appstore 与 keepalive 共享的原生 Chromium 可执行文件候选路径。
// 注意：有意不包含 /snap/bin/chromium（Snap 沙盒会阻断保活隔离区访问，安装校验也会明确拦截）。
var ChromiumCandidatePaths = []string{
	"/usr/bin/chromium",
	"/usr/bin/chromium-browser",
	"/usr/local/bin/chromium",
}

// ChromiumLookPathNames 是在固定候选路径均未命中时通过 PATH 回退探测的可执行文件名。
var ChromiumLookPathNames = []string{
	"chromium",
	"chromium-browser",
	"google-chrome",
}

// DetectChromiumBinary 按统一口径探测宿主机上的原生 Chromium 可执行文件。
// 任何不存在、目录、无执行权限或 Snap 路径/包装脚本均会被跳过。
func DetectChromiumBinary() string {
	return DetectChromiumBinaryInRoot("")
}

// DetectChromiumBinaryInRoot 按统一口径探测原生 Chromium 可执行文件。
// 当 rootDir 非空时仅检查 rootDir 下的固定候选路径（避免单元测试受宿主机环境污染）；
// 当 rootDir 为空时先查固定候选路径，再回退到 exec.LookPath。
func DetectChromiumBinaryInRoot(rootDir string) string {
	return detectChromiumBinaryWithLookPath(rootDir, exec.LookPath)
}

func detectChromiumBinaryWithLookPath(rootDir string, lookPath func(string) (string, error)) string {
	rootDir = strings.TrimSpace(rootDir)
	for _, cand := range ChromiumCandidatePaths {
		p := cand
		if rootDir != "" {
			p = filepath.Join(rootDir, strings.TrimPrefix(cand, "/"))
		}
		if isValidNativeChromiumBinary(p, rootDir) {
			return p
		}
	}
	if rootDir == "" && lookPath != nil {
		for _, name := range ChromiumLookPathNames {
			p, err := lookPath(name)
			if err != nil {
				continue
			}
			p = strings.TrimSpace(p)
			if p != "" && isValidNativeChromiumBinary(p, "") {
				return p
			}
		}
	}
	return ""
}

func isValidNativeChromiumBinary(path, rootDir string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
		return false
	}
	isSnap, err := isSnapChromiumWrapper(path, rootDir)
	if err != nil || isSnap {
		return false
	}
	return true
}

func isSnapPath(p, rootDir string) bool {
	slashed := filepath.ToSlash(p)
	if rootDir != "" {
		if rel, err := filepath.Rel(rootDir, p); err == nil {
			slashed = "/" + filepath.ToSlash(rel)
		}
	}
	return strings.Contains(slashed, "/snap/")
}

func isSnapChromiumWrapper(path, rootDir string) (bool, error) {
	if isSnapPath(path, rootDir) {
		return true, nil
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil && isSnapPath(resolved, rootDir) {
		return true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, 1024)
	n, _ := f.Read(buf)
	head := string(buf[:n])
	if strings.HasPrefix(head, "#!") {
		lower := strings.ToLower(head)
		if strings.Contains(lower, "/snap/") ||
			strings.Contains(lower, "snap run") ||
			strings.Contains(lower, "snap install") ||
			strings.Contains(lower, "requires the chromium snap") {
			return true, nil
		}
	}
	return false, nil
}
