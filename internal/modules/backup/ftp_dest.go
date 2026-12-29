package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FTPDest 提供基于纯 Go FTP/FTPS 的目录选择、新建目录、原子上传、日志追加与旧包轮转。
type FTPDest struct {
	Timeout time.Duration
}

// TestConnection 验证 FTP/FTPS 连接与目标目录可访问性。
func (d *FTPDest) TestConnection(ctx context.Context, cfg FTPConfig) error {
	c, err := dialFTP(ctx, cfg, d.Timeout)
	if err != nil {
		return err
	}
	defer c.Close()

	_, err = c.List(ctx, "/")
	return err
}

// ListDirs 浏览远端目录，仅返回子目录供可视化目录选择器展示。
func (d *FTPDest) ListDirs(ctx context.Context, cfg FTPConfig, dir string) (current string, dirs []FTPEntry, err error) {
	c, err := dialFTP(ctx, cfg, d.Timeout)
	if err != nil {
		return "", nil, err
	}
	defer c.Close()

	clean := NormalizeRemoteDir(dir)
	entries, err := c.List(ctx, clean)
	if err != nil {
		return clean, nil, err
	}
	dirs = make([]FTPEntry, 0)
	for _, e := range entries {
		if e.IsDir {
			dirs = append(dirs, e)
		}
	}
	sort.Slice(dirs, func(i, j int) bool {
		return strings.ToLower(dirs[i].Name) < strings.ToLower(dirs[j].Name)
	})
	return clean, dirs, nil
}

// Mkdir 在远端父目录下创建新子目录并返回完整规范化路径。
func (d *FTPDest) Mkdir(ctx context.Context, cfg FTPConfig, parentDir, name string) (string, error) {
	child := strings.TrimSpace(name)
	if child == "" || child == "." || child == ".." || strings.ContainsAny(child, "/\\\r\n") {
		return "", errors.New("目录名不能为空，且不能包含斜杠或 ..")
	}
	target := NormalizeRemoteDir(path.Join(NormalizeRemoteDir(parentDir), child))

	c, err := dialFTP(ctx, cfg, d.Timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()

	if err := c.MkdirAll(target); err != nil {
		return "", err
	}
	return target, nil
}

// UploadBackup 原子上传加密备份包、增量追加远端 BACKUP_LOG.md 并按保留份数清理旧包。
func (d *FTPDest) UploadBackup(ctx context.Context, cfg FTPConfig, localPath, shaHex string, sizeBytes int64, modules []string, keepCount int) (remoteFile string, pruned int, err error) {
	if cfg.Host == "" || cfg.Username == "" {
		return "", 0, errors.New("FTP/FTPS 目的地配置不完整")
	}
	c, err := dialFTP(ctx, cfg, d.Timeout)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()

	remoteDir := NormalizeRemoteDir(cfg.RemoteDir)
	if err := c.MkdirAll(remoteDir); err != nil {
		return "", 0, err
	}
	fileName := filepath.Base(localPath)
	remoteFile = path.Join(remoteDir, fileName)
	tmpRemote := remoteFile + ".uploading"

	f, err := os.Open(localPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	if err := c.Store(ctx, tmpRemote, f); err != nil {
		_ = c.Delete(tmpRemote)
		return "", 0, err
	}
	if err := c.Rename(tmpRemote, remoteFile); err != nil {
		// 少数精简 FTP 可能不支持同目录原子重命名，尝试直接覆盖回退
		if _, serr := f.Seek(0, 0); serr != nil {
			_ = c.Delete(tmpRemote)
			return "", 0, err
		}
		if err2 := c.Store(ctx, remoteFile, f); err2 != nil {
			_ = c.Delete(tmpRemote)
			return "", 0, err2
		}
		_ = c.Delete(tmpRemote)
	}

	// 增量追加远端 BACKUP_LOG.md（仅在确认 550 不存在时视为首次创建，避免网络错误清空历史日志）
	logName := strings.Trim(strings.TrimSpace(cfg.LogPath), "/")
	if logName == "" {
		logName = DefaultLogFile
	}
	logPath := path.Join(remoteDir, logName)
	existingBytes, rerr := c.RetrieveBytes(ctx, logPath, 4<<20)
	if rerr != nil {
		if !isFTPNotFoundErr(rerr) {
			return remoteFile, 0, fmt.Errorf("加密包已上传，但读取远端 %s 失败（已中止覆写以保护历史日志）: %w", logName, rerr)
		}
		existingBytes = nil
	}
	now := time.Now().UTC()
	row := formatBackupLogRow(now, fileName, modules, sizeBytes, shaHex, "成功")
	updated := appendLogRowText(string(existingBytes), row)
	if err := c.Store(ctx, logPath, bytes.NewReader([]byte(updated))); err != nil {
		return remoteFile, 0, fmt.Errorf("加密包已上传，但追加远端 %s 失败: %w", logName, err)
	}

	// 按保留份数自动清理旧备份包
	if keepCount > 0 {
		if entries, lerr := c.List(ctx, remoteDir); lerr == nil {
			var backups []FTPEntry
			for _, e := range entries {
				if !e.IsDir && strings.HasPrefix(e.Name, ArchivePrefix) && strings.HasSuffix(e.Name, ArchiveSuffix) {
					backups = append(backups, e)
				}
			}
			sort.Slice(backups, func(i, j int) bool {
				return backups[i].Name > backups[j].Name
			})
			if len(backups) > keepCount {
				for _, old := range backups[keepCount:] {
					if derr := c.Delete(old.Path); derr == nil {
						pruned++
					}
				}
			}
		}
	}
	return remoteFile, pruned, nil
}

// ListBackups 列出远端目录中的全部加密备份包（按文件名倒序，最新在前）。
func (d *FTPDest) ListBackups(ctx context.Context, cfg FTPConfig) ([]BackupVersionItem, error) {
	c, err := dialFTP(ctx, cfg, d.Timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	remoteDir := NormalizeRemoteDir(cfg.RemoteDir)
	entries, err := c.List(ctx, remoteDir)
	if err != nil {
		return nil, err
	}
	var items []BackupVersionItem
	for _, e := range entries {
		if !e.IsDir && strings.HasPrefix(e.Name, ArchivePrefix) && strings.HasSuffix(e.Name, ArchiveSuffix) {
			items = append(items, BackupVersionItem{
				Source:    DestFTP,
				ID:        e.Path,
				Name:      e.Name,
				SizeBytes: e.Size,
				CreatedAt: parseBackupTimeFromFilename(e.Name),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Name > items[j].Name
	})
	return items, nil
}

// DownloadFile 从 FTP/FTPS 下载指定加密备份包到本地路径（严格限定在 cfg.RemoteDir 且匹配备份包前后缀）。
func (d *FTPDest) DownloadFile(ctx context.Context, cfg FTPConfig, remotePath, dstPath string) error {
	if strings.ContainsAny(remotePath, "\r\n\x00") {
		return errors.New("远端备份路径包含非法控制字符")
	}
	baseDir := NormalizeRemoteDir(cfg.RemoteDir)
	clean := NormalizeRemoteDir(remotePath)
	prefix := baseDir
	if prefix != "/" {
		prefix += "/"
	}
	baseName := path.Base(clean)
	if !strings.HasPrefix(clean, prefix) || !strings.HasPrefix(baseName, ArchivePrefix) || !strings.HasSuffix(baseName, ArchiveSuffix) {
		return fmt.Errorf("安全拦截：远端路径 %q 不在允许的备份目录 %q 内", clean, baseDir)
	}
	c, err := dialFTP(ctx, cfg, d.Timeout)
	if err != nil {
		return err
	}
	defer c.Close()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := c.Retrieve(ctx, clean, out); err != nil {
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	return out.Close()
}

func parseBackupTimeFromFilename(name string) string {
	// vpshub-backup-20261220-033000-host.tar.gz.vhsb
	trimmed := strings.TrimPrefix(name, ArchivePrefix)
	if len(trimmed) >= 15 {
		ts := trimmed[:15]
		if t, err := time.Parse("20060102-150405", ts); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}
