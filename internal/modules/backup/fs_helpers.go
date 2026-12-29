package backup

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
)

func ensureParentDir(dir string) string {
	d := strings.TrimSpace(dir)
	if d == "" {
		return os.TempDir()
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return os.TempDir()
	}
	return d
}

func removeSQLiteSidecars(dbPath string) {
	if strings.TrimSpace(dbPath) == "" {
		return
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		_ = os.Remove(dbPath + suffix)
	}
}

func atomicWriteFile(dstPath, srcPath string, perm os.FileMode) error {
	return atomicWriteFileWithDirPerm(dstPath, srcPath, perm, 0o755)
}

func atomicWriteFileWithDirPerm(dstPath, srcPath string, perm, dirPerm os.FileMode) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	if perm == 0 {
		if info, serr := os.Stat(srcPath); serr == nil {
			perm = info.Mode().Perm()
		} else {
			perm = 0o600
		}
	}
	if dirPerm == 0 {
		dirPerm = 0o755
	}
	parent := filepath.Dir(dstPath)
	if err := os.MkdirAll(parent, dirPerm); err != nil {
		return err
	}
	if dirPerm == 0o700 {
		_ = os.Chmod(parent, 0o700)
	}
	return atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    dstPath,
		Content: data,
		Perm:    perm,
	})
}

func copyFileStream(srcPath, dstPath string, perm os.FileMode) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	if lfi, lerr := os.Lstat(dstPath); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("安全拦截：拒绝覆盖符号链接目标 %s", dstPath)
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func copyDirContents(srcDir, dstDir string, forceDirPerm os.FileMode) error {
	info, err := os.Stat(srcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	dirPerm := os.FileMode(0o755)
	if forceDirPerm != 0 {
		dirPerm = forceDirPerm
	}
	if err := os.MkdirAll(dstDir, dirPerm); err != nil {
		return err
	}
	if forceDirPerm != 0 {
		_ = os.Chmod(dstDir, forceDirPerm)
	}
	return filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil || rel == "." {
			return nil
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, dirPerm)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), dirPerm); err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		if lfi, lerr := os.Lstat(target); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("安全拦截：拒绝覆盖符号链接目标 %s", target)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fi.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}

func copySQLiteTable(ctx context.Context, src, dst *sql.DB, table, cols string) error {
	// 按行全量覆盖同步单个业务表（事务内执行，确保一致性且不破坏正在运行的 *sql.DB 句柄）
	rows, err := src.QueryContext(ctx, fmt.Sprintf("SELECT %s FROM %s", cols, table))
	if err != nil {
		return err
	}
	defer rows.Close()

	colNames := strings.Split(cols, ",")
	nCols := len(colNames)
	placeholders := make([]string, nCols)
	for i := range placeholders {
		placeholders[i] = "?"
	}
	insertSQL := fmt.Sprintf("INSERT OR REPLACE INTO %s (%s) VALUES (%s)", table, cols, strings.Join(placeholders, ","))

	tx, err := dst.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s", table)); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, insertSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()

	vals := make([]any, nCols)
	ptrs := make([]any, nCols)
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, vals...); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return tx.Commit()
}
