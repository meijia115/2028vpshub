package backup

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

var sqliteMagicHeader = []byte("SQLite format 3\x00")

// IsRealSQLiteFile 通过文件头魔数（SQLite format 3\x00）判断是否为真实 SQLite 数据库，防止 Thumbs.db 等非库文件打断热备。
func IsRealSQLiteFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var buf [16]byte
	if _, err := io.ReadFull(f, buf[:]); err != nil {
		return false
	}
	return bytes.Equal(buf[:], sqliteMagicHeader)
}

func encodeSQLiteFileURI(absPath, query string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: query,
	}
	return u.String()
}

// IsSQLiteFile 判断文件名是否为需要在线热备的 SQLite 数据库后缀。
func IsSQLiteFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".db", ".sqlite", ".sqlite3":
		return true
	default:
		return false
	}
}

// IsSQLiteSidecar 判断是否为 WAL / SHM / Journal 临时附属文件（热备后不应再打包旧 WAL）。
func IsSQLiteSidecar(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, "-wal") || strings.HasSuffix(lower, "-shm") || strings.HasSuffix(lower, "-journal")
}

// HotBackupSQLite 使用面板内置纯 Go modernc.org/sqlite 执行在线热备（VACUUM INTO），不依赖外部 sqlite3 CLI。
// 若以 root 运行且源库归属其他用户（如 www-data），完成后会核对并对齐原库目录的 -wal/-shm/-journal 属主，
// 防止因 root 打开导致后续业务进程写库失败。
func HotBackupSQLite(ctx context.Context, srcPath, dstPath string) (retErr error) {
	srcAbs, err := filepath.Abs(srcPath)
	if err != nil {
		return err
	}
	dstAbs, err := filepath.Abs(dstPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o700); err != nil {
		return err
	}
	_ = os.Remove(dstAbs)

	srcUID, srcGID, hasSrcOwner := fileUIDGID(srcAbs)
	if hasSrcOwner {
		// 注册在外层 defer：db.Close() 先执行完，再核对并对齐 -wal/-shm/-journal 属主。
		defer func() {
			if alignErr := syncSQLiteSidecarOwnership(srcAbs, srcUID, srcGID); alignErr != nil && retErr == nil {
				retErr = alignErr
			}
		}()
	}

	dsn := encodeSQLiteFileURI(srcAbs, "_pragma=busy_timeout(5000)")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("打开源 SQLite 数据库 %s 失败: %w", srcPath, err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	escapedDst := strings.ReplaceAll(filepath.ToSlash(dstAbs), "'", "''")
	if _, err := db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escapedDst)); err != nil {
		return fmt.Errorf("执行 SQLite 在线热备 %s 失败: %w", srcPath, err)
	}
	_ = os.Chmod(dstAbs, 0o600)

	// 校验热备快照完整性
	if err := VerifySQLiteIntegrity(ctx, dstAbs); err != nil {
		_ = os.Remove(dstAbs)
		return fmt.Errorf("热备快照完整性校验失败 %s: %w", srcPath, err)
	}
	return nil
}

// VerifySQLiteIntegrity 对热备后的 SQLite 快照文件执行 PRAGMA integrity_check(1)。
func VerifySQLiteIntegrity(ctx context.Context, dbPath string) error {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return err
	}
	dsn := encodeSQLiteFileURI(absPath, "mode=ro&_pragma=busy_timeout(5000)")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&result); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(result), "ok") {
		return fmt.Errorf("integrity_check=%s", result)
	}
	return nil
}

// ScanSQLiteFiles 递归扫描指定目录下的 SQLite 数据库文件（跳过 _acme 等忽略目录）。
func ScanSQLiteFiles(rootDir string, skipDirs map[string]bool) ([]string, error) {
	info, err := os.Stat(rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}
	var found []string
	err = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if IsSQLiteFile(path) && IsRealSQLiteFile(path) {
			found = append(found, path)
		}
		return nil
	})
	return found, err
}
