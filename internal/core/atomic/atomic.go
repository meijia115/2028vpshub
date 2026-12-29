package atomic

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

var (
	pathLockMapMu sync.Mutex
	pathLocks     = map[string]*sync.Mutex{}
)

func lockForPath(cleanPath string) *sync.Mutex {
	pathLockMapMu.Lock()
	defer pathLockMapMu.Unlock()
	m, ok := pathLocks[cleanPath]
	if !ok {
		m = &sync.Mutex{}
		pathLocks[cleanPath] = m
	}
	return m
}

// WriteOptions 描述一次“临时写入 -> 校验 -> 原子替换 -> 重载 -> 失败回滚”事务。
type WriteOptions struct {
	Path           string
	Content        []byte
	Perm           os.FileMode
	Validate       func(tmpPath string) error
	Reload         func() error
	RollbackReload func() error
}

// AtomicWriteAndReload 以事务方式写入配置文件并执行校验与平滑重载。
// 任意步骤失败都会自动回滚到原有文件（或移除新建文件），避免配置损坏导致服务中断。
func AtomicWriteAndReload(opts WriteOptions) error {
	if opts.Path == "" {
		return fmt.Errorf("目标文件路径不能为空")
	}
	target := filepath.Clean(opts.Path)
	mu := lockForPath(target)
	mu.Lock()
	defer mu.Unlock()

	dir := filepath.Dir(target)
	base := filepath.Base(target)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建目标目录 %s 失败: %w", dir, err)
	}

	perm := opts.Perm
	if perm == 0 {
		perm = 0o644
	}

	// 若原文件存在，先在同一目录创建受限权限备份文件（使用 Lstat 拒绝符号链接覆盖）。
	var (
		existed    bool
		backupPath string
		backupPerm os.FileMode
	)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("目标路径 %s 是符号链接，拒绝覆写", target)
		}
		if info.IsDir() {
			return fmt.Errorf("目标路径 %s 是目录，拒绝覆盖", target)
		}
		existed = true
		backupPerm = info.Mode().Perm()
		backupPath, err = copyToTemp(target, dir, "."+base+".bak.*", backupPerm)
		if err != nil {
			return fmt.Errorf("备份原文件 %s 失败: %w", target, err)
		}
		defer func() {
			if backupPath != "" {
				_ = os.Remove(backupPath)
			}
		}()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("读取目标文件状态 %s 失败: %w", target, err)
	}

	// 1. 写入同目录临时文件（保留目标原始扩展名，兼容 Xray/yaml/dae/toml 等按后缀识别格式的校验器）
	tmpPattern := "." + base + ".*.tmp"
	if ext := filepath.Ext(base); ext != "" {
		tmpPattern += ext
	}
	tmpFile, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(opts.Content); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("设置临时文件权限失败: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("刷盘临时文件失败: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}

	// 2. 语法/合法性校验（失败则原文件纹丝不动）
	if opts.Validate != nil {
		if err := opts.Validate(tmpPath); err != nil {
			return fmt.Errorf("配置校验未通过，已放弃修改并保持原文件不变: %w", err)
		}
	}

	// 3. 原子替换正式文件
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("原子替换 %s 失败: %w", target, err)
	}
	cleanupTmp = false
	syncDir(dir)

	// 4. 平滑重载服务（失败自动回滚）
	if opts.Reload != nil {
		if reloadErr := opts.Reload(); reloadErr != nil {
			rollbackErr := rollbackFile(target, existed, backupPath, backupPerm, dir)
			if rollbackErr == nil {
				// 恢复备份后已消耗 backupPath，避免 defer 重复报错
				backupPath = ""
			}
			var rbReloadErr error
			if opts.RollbackReload != nil {
				rbReloadErr = opts.RollbackReload()
			} else if existed {
				rbReloadErr = opts.Reload()
			}
			if rollbackErr != nil || rbReloadErr != nil {
				return fmt.Errorf(
					"重载失败(%v)，且回滚出现异常(file=%v, reload=%v)",
					reloadErr, rollbackErr, rbReloadErr,
				)
			}
			return fmt.Errorf("重载失败，已自动回滚至原配置: %w", reloadErr)
		}
	}

	return nil
}

func copyToTemp(srcPath, dir, pattern string, perm os.FileMode) (string, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer src.Close()

	dst, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	dstPath := dst.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(dstPath)
		}
	}()

	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Close(); err != nil {
		return "", err
	}
	success = true
	return dstPath, nil
}

func rollbackFile(target string, existed bool, backupPath string, backupPerm os.FileMode, dir string) error {
	if !existed {
		err := os.Remove(target)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		syncDir(dir)
		return nil
	}
	if backupPerm != 0 {
		_ = os.Chmod(backupPath, backupPerm)
	}
	if err := os.Rename(backupPath, target); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}
