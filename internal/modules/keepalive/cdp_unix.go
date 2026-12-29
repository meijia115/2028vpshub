//go:build unix

package keepalive

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

const browserLowPrivUser = "vpshub-browser"

func configureChromiumExec(binaryPath, profileDir string, args []string, id DeviceIdentity) (*exec.Cmd, bool) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	droppedPriv := false
	if os.Geteuid() == 0 {
		if uid, gid, ok := lookupOrCreateBrowserUIDGID(); ok {
			attr.Credential = &syscall.Credential{Uid: uid, Gid: gid}
			chownTree(profileDir, int(uid), int(gid))
			droppedPriv = true
		}
	} else {
		droppedPriv = true
	}

	finalArgs := append([]string{}, args...)
	if !droppedPriv {
		finalArgs = append([]string{"--no-sandbox"}, finalArgs...)
	}

	// 通过 /bin/sh 在 exec Chromium 前设置 /proc/self/oom_score_adj=500，
	// 确保主进程与所有渲染子进程都不会继承面板的 OOM 保护分值。
	shellArgs := append([]string{"-c", `echo 500 > /proc/self/oom_score_adj 2>/dev/null || true; exec "$@"`, "sh", binaryPath}, finalArgs...)
	cmd := exec.Command("/bin/sh", shellArgs...)
	cmd.SysProcAttr = attr

	lang := defaultLocale(id.Locale)
	tz := defaultTimezone(id.Timezone)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + profileDir,
		"XDG_CACHE_HOME=" + filepath.Join(profileDir, ".cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(profileDir, ".config"),
		"LANG=" + lang,
		"TZ=" + tz,
	}
	return cmd, droppedPriv
}

func lookupOrCreateBrowserUIDGID() (uint32, uint32, bool) {
	if u, err := user.Lookup(browserLowPrivUser); err == nil {
		if uid, gid, ok := parseUserIDs(u); ok {
			return uid, gid, true
		}
	}
	if _, err := exec.LookPath("useradd"); err == nil {
		_ = exec.Command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--home-dir", "/nonexistent", browserLowPrivUser).Run()
		if u, lerr := user.Lookup(browserLowPrivUser); lerr == nil {
			if uid, gid, ok := parseUserIDs(u); ok {
				return uid, gid, true
			}
		}
	}
	if u, err := user.Lookup("nobody"); err == nil {
		if uid, gid, ok := parseUserIDs(u); ok {
			return uid, gid, true
		}
	}
	return 0, 0, false
}

func parseUserIDs(u *user.User) (uint32, uint32, bool) {
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return 0, 0, false
	}
	return uint32(uid), uint32(gid), true
}

func chownTree(root string, uid, gid int) {
	if root == "" || uid <= 0 {
		return
	}
	_ = os.MkdirAll(filepath.Join(root, ".cache"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, ".config"), 0o755)
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		_ = os.Lchown(p, uid, gid)
		return nil
	})
	_ = fmt.Sprintf("")
}
