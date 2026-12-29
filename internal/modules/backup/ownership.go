//go:build unix

package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const defaultWebUser = "www-data"

func fileUIDGID(path string) (uid, gid int, ok bool) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func lookupWebUserIDs(name string) (uid, gid int, ok bool) {
	u, err := user.Lookup(name)
	if err != nil || u == nil {
		return 0, 0, false
	}
	parsedUID, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, false
	}
	parsedGID, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, false
	}
	return parsedUID, parsedGID, true
}

func syncSQLiteSidecarOwnership(srcDBPath string, targetUID, targetGID int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return syncSQLiteSidecarOwnershipWith(srcDBPath, targetUID, targetGID, os.Lchown)
}

func syncSQLiteSidecarOwnershipWith(srcDBPath string, targetUID, targetGID int, chownFn func(path string, uid, gid int) error) error {
	if chownFn == nil {
		return nil
	}
	var errs []error
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		sidecar := srcDBPath + suffix
		curUID, curGID, exists := fileUIDGID(sidecar)
		if !exists {
			continue
		}
		if curUID != targetUID || curGID != targetGID {
			if err := chownFn(sidecar, targetUID, targetGID); err != nil {
				errs = append(errs, fmt.Errorf("对齐 SQLite 附属文件属主 %s (%d:%d -> %d:%d) 失败: %w", sidecar, curUID, curGID, targetUID, targetGID, err))
			}
		}
	}
	return errors.Join(errs...)
}

func isAcmeRelPath(relSlash string) bool {
	return relSlash == "_acme" || strings.HasPrefix(relSlash, "_acme/")
}

func normalizeRestoredSitesOwnership(srcWWW, webRoot string, logf func(format string, args ...any)) error {
	uid, gid, hasUser := lookupWebUserIDs(defaultWebUser)
	var chownFn func(path string, uid, gid int) error
	if hasUser && os.Geteuid() == 0 {
		chownFn = os.Lchown
	} else if !hasUser && logf != nil {
		logf("提示：系统未找到 %s 用户，已跳过网站属主 chown，仅修正目录/数据库权限", defaultWebUser)
	}
	return normalizeRestoredSitesOwnershipWith(srcWWW, webRoot, uid, gid, chownFn)
}

func normalizeRestoredSitesOwnershipWith(srcWWW, webRoot string, uid, gid int, chownFn func(path string, uid, gid int) error) error {
	info, err := os.Stat(srcWWW)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	cleanWebRoot := filepath.Clean(webRoot)
	seenDirs := make(map[string]bool)
	var errs []error

	ensureDir := func(dir string) {
		cleanDir := filepath.Clean(dir)
		if cleanDir == cleanWebRoot || seenDirs[cleanDir] {
			return
		}
		seenDirs[cleanDir] = true
		fi, serr := os.Lstat(cleanDir)
		if serr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return
		}
		if fi.Mode().Perm() != 0o750 {
			if err := os.Chmod(cleanDir, 0o755); err != nil {
				errs = append(errs, fmt.Errorf("设置目录权限 %s 失败: %w", cleanDir, err))
			}
		}
		if chownFn != nil {
			if err := chownFn(cleanDir, uid, gid); err != nil {
				errs = append(errs, fmt.Errorf("设置目录属主 %s 失败: %w", cleanDir, err))
			}
		}
	}

	walkErr := filepath.WalkDir(srcWWW, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			errs = append(errs, werr)
			return nil
		}
		rel, rerr := filepath.Rel(srcWWW, path)
		if rerr != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if isAcmeRelPath(relSlash) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(cleanWebRoot, rel)
		if d.IsDir() {
			ensureDir(target)
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		// 确保从站点根目录到文件父目录的每一级目录均已修正属主与权限（tar 归档通常不含目录项）。
		for parent := filepath.Dir(target); filepath.Clean(parent) != cleanWebRoot && strings.HasPrefix(filepath.Clean(parent), cleanWebRoot+string(filepath.Separator)); parent = filepath.Dir(parent) {
			ensureDir(parent)
		}
		if lfi, serr := os.Lstat(target); serr != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return nil
		}
		if IsSQLiteFile(target) && IsRealSQLiteFile(target) {
			if err := os.Chmod(target, 0o640); err != nil {
				errs = append(errs, fmt.Errorf("设置数据库权限 %s 失败: %w", target, err))
			}
		}
		if chownFn != nil {
			if err := chownFn(target, uid, gid); err != nil {
				errs = append(errs, fmt.Errorf("设置文件属主 %s 失败: %w", target, err))
			}
		}
		return nil
	})
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	return errors.Join(errs...)
}
